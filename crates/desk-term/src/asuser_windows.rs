//! A command as `agent`, with no console and no window, its stdout and stderr in one pipe: the per-user
//! steps of a Windows dev machine (winget, WSL) once the front holds `agent`'s password, through
//! `pod-desk agent-run` (B5's review 1 #4, option b). The token comes from [`crate::conpty_windows::logon`];
//! the profile is loaded for the run (HKCU, %USERPROFILE%), the environment is the user's.

use std::fs::File;
use std::io::{self, Read as _};
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{GetUserProfileDirectoryW, LoadUserProfileW, PROFILEINFOW, UnloadUserProfile};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Runs `command` as the user of `token` (named `user`), streams its output to `out`, and gives its exit
/// code. Blocks until it ends.
#[allow(unsafe_code)]
pub fn run_as(token: &OwnedHandle, user: &str, command: &str, mut out: impl FnMut(&[u8])) -> io::Result<u32> {
    let t = token.as_raw_handle();
    let mut name = wide(user);
    // SAFETY: zeroed is a valid PROFILEINFOW; size and name set below.
    let mut pi: PROFILEINFOW = unsafe { std::mem::zeroed() };
    pi.dwSize = std::mem::size_of::<PROFILEINFOW>() as u32;
    pi.lpUserName = name.as_mut_ptr();
    // SAFETY: `pi` initialised; `name` outlives the call; unloaded below.
    if unsafe { LoadUserProfileW(t, &mut pi) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let r = run_loaded(t, command, &mut out);
    // SAFETY: the profile loaded above, once.
    unsafe { UnloadUserProfile(t, pi.hProfile) };
    r
}

#[allow(unsafe_code)]
fn run_loaded(t: HANDLE, command: &str, out: &mut dyn FnMut(&[u8])) -> io::Result<u32> {
    let mut env: *mut core::ffi::c_void = ptr::null_mut();
    // SAFETY: a token and an out-pointer; destroyed below.
    if unsafe { CreateEnvironmentBlock(&mut env, t, 0) } == 0 {
        env = ptr::null_mut();
    }
    let mut cwd = vec![0u16; 512];
    let mut n = cwd.len() as u32;
    // SAFETY: `cwd` holds `n` units.
    let have_cwd = unsafe { GetUserProfileDirectoryW(t, cwd.as_mut_ptr(), &mut n) } != 0;
    cwd.truncate(n as usize);

    let (mut r, mut w): (HANDLE, HANDLE) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: two out-pointers; default security.
    if unsafe { CreatePipe(&mut r, &mut w, ptr::null(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both handles are ours; they are owned from here on.
    let (r, w) = unsafe { (OwnedHandle::from_raw_handle(r), OwnedHandle::from_raw_handle(w)) };
    // Only the write end is inherited, and only by this child (the handle list).
    // SAFETY: `w` is a valid handle.
    if unsafe { SetHandleInformation(w.as_raw_handle(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut size = 0usize;
    // SAFETY: the size query (fails with the size set).
    unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut size) };
    let mut attrs = vec![0u8; size];
    let list: LPPROC_THREAD_ATTRIBUTE_LIST = attrs.as_mut_ptr().cast();
    // SAFETY: `attrs` has the queried size.
    if unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut size) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let inherit = [w.as_raw_handle()];
    // SAFETY: `inherit` outlives the process creation; the list is deleted below.
    let ok = unsafe {
        UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            inherit.as_ptr().cast(),
            std::mem::size_of_val(&inherit),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    let result = if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: zeroed is a valid STARTUPINFOEXW.
        let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = ptr::null_mut();
        si.StartupInfo.hStdOutput = w.as_raw_handle();
        si.StartupInfo.hStdError = w.as_raw_handle();
        si.lpAttributeList = list;
        let mut cmd = wide(command);
        // SAFETY: zeroed is a valid PROCESS_INFORMATION.
        let mut p: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let flags = EXTENDED_STARTUPINFO_PRESENT
            | CREATE_NO_WINDOW
            | if env.is_null() { 0 } else { CREATE_UNICODE_ENVIRONMENT };
        let cwd_ptr = if have_cwd { cwd.as_ptr() } else { ptr::null() };
        // SAFETY: every pointer refers to a buffer that outlives the call; `cmd` is writable.
        let ok = unsafe {
            CreateProcessAsUserW(
                t,
                ptr::null(),
                cmd.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1,
                flags,
                env,
                cwd_ptr,
                &si.StartupInfo,
                &mut p,
            )
        };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            // SAFETY: the thread handle is not needed.
            unsafe { CloseHandle(p.hThread) };
            // SAFETY: the process handle is ours from here on.
            let proc = unsafe { OwnedHandle::from_raw_handle(p.hProcess) };
            // Our copy of the write end goes, so the read ends when the child (and its children) close it.
            drop(w);
            let mut rd = File::from(r);
            let mut buf = [0u8; 8192];
            while let Ok(n) = rd.read(&mut buf) {
                if n == 0 {
                    break;
                }
                out(&buf[..n]);
            }
            let mut code = 0u32;
            // SAFETY: the process handle is open.
            unsafe {
                WaitForSingleObject(proc.as_raw_handle(), INFINITE);
                GetExitCodeProcess(proc.as_raw_handle(), &mut code);
            }
            Ok(code)
        }
    };
    // SAFETY: the list initialised above; the block from CreateEnvironmentBlock.
    unsafe {
        DeleteProcThreadAttributeList(list);
        if !env.is_null() {
            DestroyEnvironmentBlock(env);
        }
    }
    result
}
