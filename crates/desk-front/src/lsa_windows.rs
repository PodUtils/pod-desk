//! The LSA private-data secrets of the one-time password (spec §3.1):
//! `L$pod-desk-agent-current` and `L$pod-desk-agent-pending`. `L$` makes
//! a local secret: readable only through `LsaRetrievePrivateData` by
//! administrators and SYSTEM (who could reset the password anyway), never
//! replicated, kept across a reboot.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{NTSTATUS, STATUS_OBJECT_NAME_NOT_FOUND};
use windows_sys::Win32::Security::Authentication::Identity::{
    LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, LsaClose, LsaFreeMemory, LsaNtStatusToWinError,
    LsaOpenPolicy, LsaRetrievePrivateData, LsaStorePrivateData, POLICY_CREATE_SECRET, POLICY_GET_PRIVATE_INFORMATION,
};
use zeroize::Zeroizing;

use crate::otp_windows::{Secret, Secrets, Slot};

/// The secrets of one account.
#[derive(Clone, Debug)]
pub struct LsaSecrets {
    current: String,
    pending: String,
}

impl LsaSecrets {
    /// `L$pod-desk-<user>-current` and `L$pod-desk-<user>-pending`.
    pub fn for_user(user: &str) -> Self {
        Self {
            current: format!("L$pod-desk-{user}-current"),
            pending: format!("L$pod-desk-{user}-pending"),
        }
    }

    fn name(&self, slot: Slot) -> &str {
        match slot {
            Slot::Current => &self.current,
            Slot::Pending => &self.pending,
        }
    }
}

fn nt_err(status: NTSTATUS, what: &str) -> io::Error {
    // SAFETY: a pure conversion of a status code.
    #[allow(unsafe_code)]
    let code = unsafe { LsaNtStatusToWinError(status) };
    let e = io::Error::from_raw_os_error(code as i32);
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// A UTF-16 string for LSA; `Length` and `MaximumLength` are in bytes.
fn unicode(buf: &[u16]) -> io::Result<LSA_UNICODE_STRING> {
    let bytes = u16::try_from(buf.len() * 2).map_err(|_| io::Error::other("LSA string over 32 KiB"))?;
    Ok(LSA_UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: buf.as_ptr().cast_mut(),
    })
}

/// Create, set and read private data (the POLICY_* masks are i32 in windows-sys).
const ACCESS: u32 = (POLICY_CREATE_SECRET | POLICY_GET_PRIVATE_INFORMATION) as u32;

struct Policy(LSA_HANDLE);

impl Policy {
    #[allow(unsafe_code)]
    fn open() -> io::Result<Self> {
        // SAFETY: zeroed attributes with their length set is the documented
        // input; the handle is closed by Drop.
        let mut attrs: LSA_OBJECT_ATTRIBUTES = unsafe { std::mem::zeroed() };
        attrs.Length = std::mem::size_of::<LSA_OBJECT_ATTRIBUTES>() as u32;
        let mut h: LSA_HANDLE = 0;
        // SAFETY: a null system name is the local machine; `attrs` and `h`
        // outlive the call.
        let st = unsafe { LsaOpenPolicy(ptr::null(), &attrs, ACCESS, &mut h) };
        if st != 0 {
            return Err(nt_err(st, "LsaOpenPolicy"));
        }
        Ok(Self(h))
    }
}

impl Drop for Policy {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: the handle that LsaOpenPolicy gave, closed once.
        unsafe { LsaClose(self.0) };
    }
}

impl Secrets for LsaSecrets {
    #[allow(unsafe_code)]
    fn get(&self, slot: Slot) -> io::Result<Option<Secret>> {
        let policy = Policy::open()?;
        let name: Vec<u16> = self.name(slot).encode_utf16().collect();
        let key = unicode(&name)?;
        let mut data: *mut LSA_UNICODE_STRING = ptr::null_mut();
        // SAFETY: `key` points into `name`, which outlives the call; LSA
        // allocates `data`, freed below.
        let st = unsafe { LsaRetrievePrivateData(policy.0, &key, &mut data) };
        if st == STATUS_OBJECT_NAME_NOT_FOUND {
            return Ok(None);
        }
        if st != 0 {
            return Err(nt_err(st, "LsaRetrievePrivateData"));
        }
        if data.is_null() {
            return Ok(None);
        }
        // SAFETY: on success `data` is a valid LSA_UNICODE_STRING whose
        // buffer holds `Length` bytes; it is wiped and freed once.
        let value = unsafe {
            let d = &*data;
            let n = usize::from(d.Length) / 2;
            let units = Zeroizing::new(std::slice::from_raw_parts(d.Buffer, n).to_vec());
            std::ptr::write_bytes(d.Buffer, 0, n);
            LsaFreeMemory(data.cast());
            String::from_utf16(&units).map_err(|_| io::Error::other("LSA secret is not UTF-16"))
        }?;
        Ok(Some(Zeroizing::new(value)))
    }

    #[allow(unsafe_code)]
    fn put(&self, slot: Slot, value: Option<&str>) -> io::Result<()> {
        let policy = Policy::open()?;
        let name: Vec<u16> = self.name(slot).encode_utf16().collect();
        let key = unicode(&name)?;
        let units: Zeroizing<Vec<u16>> = Zeroizing::new(value.map(|v| v.encode_utf16().collect()).unwrap_or_default());
        let data = unicode(&units)?;
        let data_ptr = if value.is_some() { &raw const data } else { ptr::null() };
        // SAFETY: `key` and `data` point into buffers that outlive the call;
        // a null `data` deletes the secret.
        let st = unsafe { LsaStorePrivateData(policy.0, &key, data_ptr) };
        if st == STATUS_OBJECT_NAME_NOT_FOUND && value.is_none() {
            return Ok(());
        }
        if st != 0 {
            return Err(nt_err(st, "LsaStorePrivateData"));
        }
        Ok(())
    }
}
