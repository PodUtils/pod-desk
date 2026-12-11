//! The terminal tab on Windows (spec §4.1): the front (LocalSystem) logs
//! `agent` on with the password it holds (`LogonUserW`, interactive), and
//! starts `pwsh` (or `powershell.exe`) in a pseudo console with
//! `CreateProcessAsUserW` and `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`. No SSH
//! hop, no new key, no new credential.
//!
//! `agent` is a local administrator. With UAC, an interactive logon gives a
//! filtered token; `elevated` takes its linked (full) token, as the Linux
//! console's `agent` has passwordless sudo. The front holds SeTcbPrivilege,
//! so the linked token is a primary token.
//!
//! In v1 the terminal does not survive a front restart or a closed tab (the
//! desktop does: TermService keeps the session).
//!
//! I/O: [`Terminal::input`] and [`Terminal::output`] are the two ends of
//! anonymous pipes (blocking); the front reads and writes them from
//! `spawn_blocking` threads. The pseudo console speaks VT sequences.

use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, LogonUserW, TOKEN_LINKED_TOKEN,
    TokenLinkedToken,
};
use windows_sys::Win32::System::Console::{COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{GetUserProfileDirectoryW, LoadUserProfileW, PROFILEINFOW, UnloadUserProfile};
use zeroize::Zeroizing;

/// What to start, and as whom.
pub struct Spawn<'a> {
    /// The local account (`agent`); `None`: the caller itself (tests).
    pub user: Option<&'a str>,
    /// The account's password (the front's one-time password, under its
    /// lock). Never logged.
    pub password: &'a str,
    /// The command line, for example `pwsh.exe -NoLogo` or `wsl.exe -- tmux
    /// new-session -A -s TAB`.
    pub command: &'a str,
    pub cols: u16,
    pub rows: u16,
    /// Use the full (linked) token of an administrator.
    pub elevated: bool,
    /// The desktop of the process, for example `winsta0\default`; `None`:
    /// the default of the caller.
    pub desktop: Option<&'a str>,
}

/// A running terminal.
pub struct Terminal {
    pc: HPCON,
    input: Option<File>,
    output: Option<File>,
    process: OwnedHandle,
    profile: Option<(OwnedHandle, HANDLE)>,
}

// SAFETY: the pseudo console handle and the profile handle are plain kernel
// handles, usable from any thread.
#[allow(unsafe_code)]
unsafe impl Send for Terminal {}
#[allow(unsafe_code)]
unsafe impl Sync for Terminal {}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn last() -> io::Error {
    io::Error::last_os_error()
}

fn coord(cols: u16, rows: u16) -> COORD {
    COORD {
        X: cols.clamp(1, i16::MAX as u16) as i16,
        Y: rows.clamp(1, i16::MAX as u16) as i16,
    }
}

#[allow(unsafe_code)]
fn owned(h: HANDLE) -> OwnedHandle {
    // SAFETY: `h` is a valid handle that the caller owns and gives away.
    unsafe { OwnedHandle::from_raw_handle(h) }
}

/// Logs `user` on (interactive) and gives the token to use: the linked one
/// when `elevated` and the logon gave a filtered token.
#[allow(unsafe_code)]
pub fn logon(user: &str, password: &str, elevated: bool) -> io::Result<OwnedHandle> {
    let (u, dot) = (wide(user), wide("."));
    let pw = Zeroizing::new(wide(password));
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: NUL-terminated buffers that outlive the call.
    let ok = unsafe {
        LogonUserW(
            u.as_ptr(),
            dot.as_ptr(),
            pw.as_ptr(),
            LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        )
    };
    if ok == 0 {
        return Err(last());
    }
    let token = owned(token);
    if !elevated {
        return Ok(token);
    }
    let mut linked = TOKEN_LINKED_TOKEN {
        LinkedToken: ptr::null_mut(),
    };
    let mut n = 0u32;
    // SAFETY: `linked` has the size given; the linked token is ours to close.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenLinkedToken,
            (&raw mut linked).cast(),
            std::mem::size_of::<TOKEN_LINKED_TOKEN>() as u32,
            &mut n,
        )
    };
    if ok == 0 || linked.LinkedToken.is_null() {
        // No UAC split (UAC off, or the built-in Administrator): the token is full.
        return Ok(token);
    }
    Ok(owned(linked.LinkedToken))
}

#[allow(unsafe_code)]
fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let (mut r, mut w): (HANDLE, HANDLE) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: two out-pointers; default security, default size.
    if unsafe { CreatePipe(&mut r, &mut w, ptr::null(), 0) } == 0 {
        return Err(last());
    }
    Ok((owned(r), owned(w)))
}

struct AttrList(Vec<u8>);

impl AttrList {
    #[allow(unsafe_code)]
    fn with_pseudoconsole(pc: &HPCON) -> io::Result<Self> {
        let mut size = 0usize;
        // SAFETY: the size query: a null list is allowed and fails with
        // ERROR_INSUFFICIENT_BUFFER, setting `size`.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut size) };
        let mut buf = vec![0u8; size];
        let list: LPPROC_THREAD_ATTRIBUTE_LIST = buf.as_mut_ptr().cast();
        // SAFETY: `buf` has the size that the query gave.
        if unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut size) } == 0 {
            return Err(last());
        }
        let me = Self(buf);
        // SAFETY: the value is the HPCON itself (by value, as documented),
        // which outlives the process creation.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                me.ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                (*pc) as *const core::ffi::c_void,
                std::mem::size_of::<HPCON>(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if ok == 0 {
            return Err(last());
        }
        Ok(me)
    }

    fn ptr(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_ptr().cast_mut().cast()
    }
}

impl Drop for AttrList {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: the list was initialised in `with_pseudoconsole`.
        unsafe { DeleteProcThreadAttributeList(self.ptr()) };
    }
}

impl Terminal {
    /// Starts `spawn.command` in a new pseudo console, as `spawn.user`.
    #[allow(unsafe_code)]
    pub fn spawn(spawn: &Spawn<'_>) -> io::Result<Self> {
        let token = match spawn.user {
            Some(u) => Some(logon(u, spawn.password, spawn.elevated)?),
            None => None,
        };

        // The user's profile (HKCU, %USERPROFILE%) and environment.
        let mut profile = None;
        let mut env: *mut core::ffi::c_void = ptr::null_mut();
        let mut cwd: Option<Vec<u16>> = None;
        if let (Some(t), Some(u)) = (&token, spawn.user) {
            let mut name = wide(u);
            let mut pi: PROFILEINFOW = unsafe { std::mem::zeroed() };
            pi.dwSize = std::mem::size_of::<PROFILEINFOW>() as u32;
            pi.lpUserName = name.as_mut_ptr();
            // SAFETY: `pi` is initialised with its size and the user name,
            // which outlives the call.
            if unsafe { LoadUserProfileW(t.as_raw_handle(), &mut pi) } == 0 {
                return Err(last());
            }
            profile = Some(pi.hProfile);
            // SAFETY: a token and an out-pointer; destroyed below.
            if unsafe { CreateEnvironmentBlock(&mut env, t.as_raw_handle(), 0) } == 0 {
                env = ptr::null_mut();
            }
            let mut buf = vec![0u16; 512];
            let mut n = buf.len() as u32;
            // SAFETY: `buf` holds `n` units.
            if unsafe { GetUserProfileDirectoryW(t.as_raw_handle(), buf.as_mut_ptr(), &mut n) } != 0 {
                buf.truncate(n as usize);
                cwd = Some(buf);
            }
        }
        let result = Self::start(spawn, token.as_ref(), env, cwd.as_deref());
        if !env.is_null() {
            // SAFETY: the block that CreateEnvironmentBlock made, once.
            unsafe { DestroyEnvironmentBlock(env) };
        }
        let mut term = match result {
            Ok(t) => t,
            Err(e) => {
                if let (Some(t), Some(h)) = (&token, profile) {
                    // SAFETY: the profile loaded above for this token.
                    unsafe { UnloadUserProfile(t.as_raw_handle(), h) };
                }
                return Err(e);
            }
        };
        term.profile = token.zip(profile);
        Ok(term)
    }

    #[allow(unsafe_code)]
    fn start(
        spawn: &Spawn<'_>,
        token: Option<&OwnedHandle>,
        env: *mut core::ffi::c_void,
        cwd: Option<&[u16]>,
    ) -> io::Result<Self> {
        let (in_read, in_write) = pipe()?;
        let (out_read, out_write) = pipe()?;
        let mut pc: HPCON = 0;
        // SAFETY: the pseudo console duplicates the two pipe ends it gets;
        // ours are closed when they drop at the end of this function.
        let hr = unsafe {
            CreatePseudoConsole(
                coord(spawn.cols, spawn.rows),
                in_read.as_raw_handle(),
                out_write.as_raw_handle(),
                0,
                &mut pc,
            )
        };
        if hr < 0 {
            return Err(io::Error::from_raw_os_error(hr));
        }
        let attrs = match AttrList::with_pseudoconsole(&pc) {
            Ok(a) => a,
            Err(e) => {
                // SAFETY: the console made above, closed once.
                unsafe { ClosePseudoConsole(pc) };
                return Err(e);
            }
        };
        let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.lpAttributeList = attrs.ptr();
        // Null std handles: the child takes the pseudo console's, not the
        // front's own (redirected) handles.
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        let mut desktop = spawn.desktop.map(wide);
        if let Some(d) = desktop.as_mut() {
            si.StartupInfo.lpDesktop = d.as_mut_ptr();
        }
        let mut cmd = wide(spawn.command);
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let flags = EXTENDED_STARTUPINFO_PRESENT | if env.is_null() { 0 } else { CREATE_UNICODE_ENVIRONMENT };
        let cwd_ptr = cwd.map_or(ptr::null(), <[u16]>::as_ptr);
        // SAFETY: every pointer refers to a buffer that outlives the call;
        // `cmd` is writable, as CreateProcess*W requires.
        let ok = unsafe {
            match token {
                Some(t) => CreateProcessAsUserW(
                    t.as_raw_handle(),
                    ptr::null(),
                    cmd.as_mut_ptr(),
                    ptr::null(),
                    ptr::null(),
                    0,
                    flags,
                    env,
                    cwd_ptr,
                    &si.StartupInfo,
                    &mut pi,
                ),
                None => CreateProcessW(
                    ptr::null(),
                    cmd.as_mut_ptr(),
                    ptr::null(),
                    ptr::null(),
                    0,
                    flags,
                    env,
                    cwd_ptr,
                    &si.StartupInfo,
                    &mut pi,
                ),
            }
        };
        drop(attrs);
        if ok == 0 {
            let e = last();
            // SAFETY: the console made above, closed once.
            unsafe { ClosePseudoConsole(pc) };
            return Err(e);
        }
        // SAFETY: the thread handle is not needed.
        unsafe { CloseHandle(pi.hThread) };
        Ok(Self {
            pc,
            input: Some(File::from(in_write)),
            output: Some(File::from(out_read)),
            process: owned(pi.hProcess),
            profile: None,
        })
    }

    /// The writer of the keys (VT input). Taken once.
    pub fn input(&mut self) -> Option<File> {
        self.input.take()
    }

    /// The reader of the screen (VT output). Taken once. It ends (0 bytes)
    /// when the pseudo console closes.
    pub fn output(&mut self) -> Option<File> {
        self.output.take()
    }

    #[allow(unsafe_code)]
    pub fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        // SAFETY: the console is open until Drop.
        let hr = unsafe { ResizePseudoConsole(self.pc, coord(cols, rows)) };
        if hr < 0 {
            Err(io::Error::from_raw_os_error(hr))
        } else {
            Ok(())
        }
    }

    /// The exit code, once the process ended (blocks up to `ms`).
    #[allow(unsafe_code)]
    pub fn wait(&self, ms: u32) -> Option<u32> {
        // SAFETY: the process handle is open until Drop.
        if unsafe { WaitForSingleObject(self.process.as_raw_handle(), ms) } != 0 {
            return None;
        }
        let mut code = 0u32;
        // SAFETY: as above.
        (unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut code) } != 0).then_some(code)
    }
}

impl Drop for Terminal {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: each handle is ours and closed once. Closing the console
        // ends its clients; a process that stays is ended.
        unsafe {
            ClosePseudoConsole(self.pc);
            if WaitForSingleObject(self.process.as_raw_handle(), 2000) != 0 {
                TerminateProcess(self.process.as_raw_handle(), 1);
            }
            if let Some((t, h)) = self.profile.take() {
                UnloadUserProfile(t.as_raw_handle(), h);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;

    /// The pseudo console plumbing, as the caller itself (no logon).
    #[test]
    fn a_command_in_a_pseudo_console_prints_through_the_pipe() {
        let mut t = Terminal::spawn(&Spawn {
            user: None,
            password: "",
            command: "cmd.exe /c echo pod-desk-conpty",
            cols: 80,
            rows: 25,
            elevated: false,
            desktop: None,
        })
        .expect("spawn");
        let mut out = t.output().unwrap();
        let _input = t.input();
        t.resize(100, 30).expect("resize");
        // Read while the command runs: the pseudo console blocks on a full pipe.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = out.read(&mut buf) {
                if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        let mut all = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !String::from_utf8_lossy(&all).contains("pod-desk-conpty") && std::time::Instant::now() < deadline {
            if let Ok(chunk) = rx.recv_timeout(std::time::Duration::from_millis(200)) {
                all.extend(chunk);
            }
        }
        assert_eq!(t.wait(10_000), Some(0), "{:?}", String::from_utf8_lossy(&all));
        drop(t);
        let all = String::from_utf8_lossy(&all);
        assert!(all.contains("pod-desk-conpty"), "{all:?}");
    }
}
