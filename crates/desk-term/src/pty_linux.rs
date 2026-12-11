//! A PTY with a child process on its slave side, async on the master side (tokio `AsyncFd`).

use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::process::CommandExt as _;
use std::process::Stdio;
use std::sync::Arc;

use tokio::io::unix::AsyncFd;

pub struct Pty {
    master: Arc<AsyncFd<OwnedFd>>,
    child: tokio::process::Child,
}

#[derive(Clone)]
pub struct PtyReader(Arc<AsyncFd<OwnedFd>>);
#[derive(Clone)]
pub struct PtyWriter(Arc<AsyncFd<OwnedFd>>);

fn winsize(cols: u16, rows: u16) -> libc::winsize {
    libc::winsize {
        ws_row: rows.max(1),
        ws_col: cols.max(1),
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

impl Pty {
    /// Starts `argv` on a new PTY of `cols` x `rows`, as its session leader with the PTY as its terminal.
    pub fn spawn(argv: &[String], cols: u16, rows: u16) -> io::Result<Self> {
        let (prog, args) = argv.split_first().ok_or_else(|| io::Error::other("empty argv"))?;
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        let ws = winsize(cols, rows);
        // SAFETY: openpty writes two fds into the given ints; the name and termios pointers may be null.
        let r = unsafe { libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), &ws) };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: both fds were just returned by openpty and are owned by nobody else.
        let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
            // SAFETY: fcntl on fds we own.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        let mut cmd = std::process::Command::new(prog);
        cmd.args(args)
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave));
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = tokio::process::Command::from(cmd).kill_on_drop(true).spawn()?;
        // SAFETY: fcntl on the master fd we own.
        unsafe {
            let fl = libc::fcntl(master.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(master.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
        // SAFETY: `master` is an OwnedFd we own; it stays open and is the same fd until the AsyncFd drops.
        let master = unsafe { AsyncFd::register(master) }.map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Self {
            master: Arc::new(master),
            child,
        })
    }

    pub fn reader(&self) -> PtyReader {
        PtyReader(Arc::clone(&self.master))
    }

    pub fn writer(&self) -> PtyWriter {
        PtyWriter(Arc::clone(&self.master))
    }

    pub fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        let ws = winsize(cols, rows);
        // SAFETY: TIOCSWINSZ with a valid winsize on the master fd.
        let r = unsafe { libc::ioctl(self.master.get_ref().as_fd().as_raw_fd(), libc::TIOCSWINSZ, &ws) };
        if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// Ends the client: SIGHUP (as a closed terminal would), then SIGKILL after 2 s.
    pub async fn close(mut self) {
        if let Some(pid) = self.child.id() {
            // SAFETY: kill on our own child's pid.
            unsafe { libc::kill(pid as i32, libc::SIGHUP) };
        }
        if tokio::time::timeout(std::time::Duration::from_secs(2), self.child.wait())
            .await
            .is_err()
        {
            let _ = self.child.kill().await;
        }
    }

    pub async fn wait(&mut self) -> io::Result<std::process::ExitStatus> {
        self.child.wait().await
    }
}

impl PtyReader {
    /// Reads some bytes; Ok(0) when the child side is gone (EIO on Linux).
    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.0.readable().await?;
            match guard.try_io(|fd| {
                // SAFETY: read into a valid buffer from our fd.
                let n = unsafe { libc::read(fd.get_ref().as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(e)) if e.raw_os_error() == Some(libc::EIO) => return Ok(0),
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }
}

impl PtyWriter {
    pub async fn write_all(&self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let mut guard = self.0.writable().await?;
            match guard.try_io(|fd| {
                // SAFETY: write from a valid buffer to our fd.
                let n = unsafe { libc::write(fd.get_ref().as_raw_fd(), buf.as_ptr().cast(), buf.len()) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(n)) => buf = &buf[n..],
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn echo_through_a_pty() {
        let argv: Vec<String> = ["sh", "-c", "stty -echo; read x; echo got:$x; stty size"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut p = Pty::spawn(&argv, 100, 30).unwrap();
        let (r, w) = (p.reader(), p.writer());
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        w.write_all(b"hello\n").await.unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = tokio::time::timeout(std::time::Duration::from_secs(5), r.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("got:hello"), "{s}");
        assert!(s.contains("30 100"), "{s}");
        assert!(p.wait().await.unwrap().success());
    }
}
