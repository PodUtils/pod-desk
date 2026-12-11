//! pod-desk terminal (B1f; `*_windows.rs` B1w): a PTY running a tmux client (Linux), ConPTY (Windows).
//!
//! Linux (spec §4.1, V7): the tmux server runs in the session user's user manager (`pod-desk-tmux.service`,
//! `tmux -D -S /run/user/UID/pod-desk-tmux`), never in the front's cgroup. Before attaching, the front starts that unit; if it
//! fails, `systemd-run --user -M USER@ --unit pod-desk-tmux-fallback tmux -D -S ...` (still in the user
//! manager). The front's PTY runs `runuser -u USER -- tmux -N -S /run/user/UID/pod-desk-tmux new-session -A -s TAB`: `-N` never
//! starts a server, so the client is the only thing that dies with the front.

#[cfg(target_os = "linux")]
mod pty_linux;
#[cfg(target_os = "linux")]
pub use pty_linux::{Pty, PtyReader, PtyWriter};

#[cfg(target_os = "linux")]
pub mod tmux {
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::time::Duration;

    use tokio::process::Command;

    pub const SOCKET_NAME: &str = "pod-desk-tmux";

    /// The tmux of one session user.
    #[derive(Debug, Clone)]
    pub struct Tmux {
        pub user: String,
        pub uid: u32,
    }

    /// How the server was found or started (the fallback is drift for `pod-desk check`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Started {
        Running,
        Unit,
        Fallback,
    }

    /// A tmux session name the front made (`t-` + 12 hex); nothing else reaches a tmux command line.
    pub fn valid_session(name: &str) -> bool {
        name.len() == 14
            && name.starts_with("t-")
            && name[2..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    impl Tmux {
        pub fn new(user: &str) -> std::io::Result<Self> {
            let uid = uid_of(user)?;
            Ok(Self {
                user: user.to_string(),
                uid,
            })
        }

        /// `/run/user/UID/pod-desk-tmux`: in the user's own runtime directory, not under `/tmp`, where any
        /// local user could create `/tmp/tmux-UID` first and deny every terminal.
        pub fn socket_path(&self) -> PathBuf {
            PathBuf::from(format!("/run/user/{}/{SOCKET_NAME}", self.uid))
        }

        fn sock(&self) -> String {
            self.socket_path().to_string_lossy().into_owned()
        }

        async fn server_up(&self) -> bool {
            let sock = self.sock();
            // `ls` exits 0 with sessions, 1 with "no sessions" (server up) or "no server": tell them apart.
            let out = Command::new("runuser")
                .args(["-u", &self.user, "--", "tmux", "-N", "-S", &sock, "list-sessions"])
                .stdin(Stdio::null())
                .output()
                .await;
            match out {
                Ok(o) if o.status.success() => true,
                Ok(o) => {
                    let e = String::from_utf8_lossy(&o.stderr);
                    !(e.contains("no server running") || e.contains("error connecting"))
                }
                Err(_) => false,
            }
        }

        async fn wait_up(&self, ms: u64) -> bool {
            for _ in 0..(ms / 100) {
                if self.server_up().await {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            false
        }

        /// Makes sure the server runs in the user's manager.
        pub async fn ensure_server(&self) -> std::io::Result<Started> {
            let sock = self.sock();
            if self.server_up().await {
                return Ok(Started::Running);
            }
            let machine = format!("{}@", self.user);
            let st = Command::new("systemctl")
                .args(["--user", "-M", &machine, "start", "pod-desk-tmux.service"])
                .stdin(Stdio::null())
                .status()
                .await?;
            if st.success() && self.wait_up(3000).await {
                return Ok(Started::Unit);
            }
            tracing::warn!(user = %self.user, "pod-desk-tmux.service did not start; using the fallback unit");
            // A fallback unit left from before (another socket, an older version) would make the name taken;
            // our socket is not up, so it serves nothing here: stop it first.
            for verb in ["stop", "reset-failed"] {
                let _ = Command::new("systemctl")
                    .args(["--user", "-M", &machine, verb, "pod-desk-tmux-fallback.service"])
                    .stdin(Stdio::null())
                    .status()
                    .await;
            }
            let st = Command::new("systemd-run")
                .args([
                    "--user",
                    "-M",
                    &machine,
                    "--unit",
                    "pod-desk-tmux-fallback",
                    "tmux",
                    "-D",
                    "-S",
                    &sock,
                ])
                .stdin(Stdio::null())
                .status()
                .await?;
            if st.success() && self.wait_up(3000).await {
                return Ok(Started::Fallback);
            }
            Err(std::io::Error::other(
                "the tmux server did not start (unit and fallback)",
            ))
        }

        /// The argv of the attaching client (run on a PTY).
        pub fn attach_argv(&self, session: &str) -> Vec<String> {
            let sock = self.sock();
            [
                "runuser",
                "-u",
                &self.user,
                "--",
                "env",
                "TERM=xterm-256color",
                "tmux",
                "-N",
                "-S",
                &sock,
                "new-session",
                "-A",
                "-s",
                session,
            ]
            .iter()
            .map(|s| s.to_string())
            .collect()
        }

        pub async fn kill_session(&self, session: &str) -> std::io::Result<bool> {
            let sock = self.sock();
            if !valid_session(session) {
                return Ok(false);
            }
            let st = Command::new("runuser")
                .args([
                    "-u",
                    &self.user,
                    "--",
                    "tmux",
                    "-N",
                    "-S",
                    &sock,
                    "kill-session",
                    "-t",
                    session,
                ])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await?;
            Ok(st.success())
        }
    }

    fn uid_of(user: &str) -> std::io::Result<u32> {
        let passwd = std::fs::read_to_string("/etc/passwd")?;
        passwd
            .lines()
            .filter_map(|l| {
                let mut f = l.split(':');
                let name = f.next()?;
                let uid = f.nth(1)?.parse().ok()?;
                (name == user).then_some(uid)
            })
            .next()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, format!("no user {user}")))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn session_names() {
            assert!(valid_session("t-0123456789ab"));
            assert!(!valid_session("t-0123456789AB"));
            assert!(!valid_session("x; rm -rf /"));
        }

        #[test]
        fn root_uid() {
            assert_eq!(uid_of("root").unwrap(), 0);
        }
    }
}

// ConPTY as agent (B1w, M7).
#[cfg(windows)]
pub mod asuser_windows;
#[cfg(windows)]
pub mod conpty_windows;
