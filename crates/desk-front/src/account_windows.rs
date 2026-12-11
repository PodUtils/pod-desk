//! The local account `agent`: check a password (a network logon), the
//! user's own change (`NetUserChangePassword`), and the administrator's
//! reset (`NetUserSetInfo` level 1003, at install only). Each password is a
//! wiped UTF-16 buffer that lives only for the call.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::NetworkManagement::NetManagement::{NetUserChangePassword, NetUserSetInfo, USER_INFO_1003};
use windows_sys::Win32::Security::{LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, LogonUserW};
use windows_sys::Win32::System::SystemInformation::{ComputerNameNetBIOS, GetComputerNameExW};
use zeroize::Zeroizing;

use crate::otp_windows::Account;

const ERROR_LOGON_FAILURE: u32 = 1326;
/// The password is right; the account must change it, or it expired.
const ERROR_PASSWORD_MUST_CHANGE: u32 = 1907;
const ERROR_PASSWORD_EXPIRED: u32 = 1330;
/// The password is right; the logon type is not granted (for example
/// "Deny access to this computer from the network: Local account").
const ERROR_LOGON_TYPE_NOT_GRANTED: u32 = 1385;

/// A local account of this machine.
#[derive(Clone, Debug)]
pub struct LocalAccount {
    user: Vec<u16>,
    /// The target of NetUserChangePassword: this computer's NetBIOS name.
    computer: Vec<u16>,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn secret_wide(s: &str) -> Zeroizing<Vec<u16>> {
    Zeroizing::new(wide(s))
}

#[allow(unsafe_code)]
fn computer_name() -> io::Result<Vec<u16>> {
    let mut buf = vec![0u16; 64];
    let mut n = buf.len() as u32;
    // SAFETY: `buf` holds `n` units; the call writes at most that and sets `n`.
    let ok = unsafe { GetComputerNameExW(ComputerNameNetBIOS, buf.as_mut_ptr(), &mut n) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(n as usize);
    buf.push(0);
    Ok(buf)
}

fn net_err(code: u32, what: &str) -> io::Error {
    // NERR_* codes (2100 and up) have no system text; the number is enough.
    let e = io::Error::from_raw_os_error(code as i32);
    io::Error::new(e.kind(), format!("{what} failed with {code}: {e}"))
}

impl LocalAccount {
    pub fn new(user: &str) -> io::Result<Self> {
        Ok(Self {
            user: wide(user),
            computer: computer_name()?,
        })
    }
}

impl Account for LocalAccount {
    #[allow(unsafe_code)]
    fn verify(&self, password: &str) -> io::Result<bool> {
        let pw = secret_wide(password);
        let dot = wide(".");
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: NUL-terminated buffers that outlive the call; the token is
        // closed below.
        let ok = unsafe {
            LogonUserW(
                self.user.as_ptr(),
                dot.as_ptr(),
                pw.as_ptr(),
                LOGON32_LOGON_NETWORK,
                LOGON32_PROVIDER_DEFAULT,
                &mut token,
            )
        };
        if ok != 0 {
            // SAFETY: the token that LogonUserW gave, closed once.
            unsafe { CloseHandle(token) };
            return Ok(true);
        }
        // SAFETY: reads the calling thread's last error.
        match unsafe { GetLastError() } {
            ERROR_LOGON_FAILURE => Ok(false),
            ERROR_PASSWORD_MUST_CHANGE | ERROR_PASSWORD_EXPIRED | ERROR_LOGON_TYPE_NOT_GRANTED => Ok(true),
            code => Err(net_err(code, "LogonUserW")),
        }
    }

    #[allow(unsafe_code)]
    fn change(&self, old: &str, new: &str) -> io::Result<()> {
        let (old, new) = (secret_wide(old), secret_wide(new));
        // SAFETY: NUL-terminated buffers that outlive the call.
        let rc =
            unsafe { NetUserChangePassword(self.computer.as_ptr(), self.user.as_ptr(), old.as_ptr(), new.as_ptr()) };
        if rc != 0 {
            return Err(net_err(rc, "NetUserChangePassword"));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn reset(&self, new: &str) -> io::Result<()> {
        let mut new = secret_wide(new);
        let info = USER_INFO_1003 {
            usri1003_password: new.as_mut_ptr(),
        };
        let mut parm_err = 0u32;
        // SAFETY: a null server is this machine; `info` points into `new`,
        // which outlives the call.
        let rc = unsafe {
            NetUserSetInfo(
                ptr::null(),
                self.user.as_ptr(),
                1003,
                (&raw const info).cast(),
                &mut parm_err,
            )
        };
        if rc != 0 {
            return Err(net_err(rc, "NetUserSetInfo(1003)"));
        }
        Ok(())
    }
}
