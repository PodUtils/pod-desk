//! The certificate that TermService shows, read locally: never from the
//! connection, never trusted on first use (spec §3.1).
//!
//! 1. `Win32_TSGeneralSetting` (WMI namespace `ROOT\CIMV2\TerminalServices`)
//!    names the certificate of the listener `RDP-Tcp` by its SHA-1
//!    thumbprint (`SSLCertificateSHA1Hash`).
//! 2. The certificate itself comes from the local machine store
//!    `Remote Desktop` (the self-signed one that TermService makes), or `My`
//!    (one that an administrator set), found by that thumbprint.
//! 3. The pin is the SHA-256 of its DER ([`Pin::of_certificate`]).
//!
//! Both reads need an administrator or SYSTEM (the front is LocalSystem).
//! They block: call them from `spawn_blocking`.

use std::io;
use std::sync::Mutex;

use serde::Deserialize;
use windows_sys::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_FIND_SHA1_HASH, CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W,
    CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_LOCAL_MACHINE, CRYPT_INTEGER_BLOB, CertCloseStore,
    CertFindCertificateInStore, CertFreeCertificateContext, CertOpenStore, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};

use crate::pin::Pin;

/// The listener whose certificate the front pins.
const LISTENER: &str = "RDP-Tcp";
/// The stores that may hold it, in this order.
const STORES: [&str; 2] = ["Remote Desktop", "My"];

#[derive(Deserialize)]
#[serde(rename = "Win32_TSGeneralSetting")]
struct TsGeneralSetting {
    #[serde(rename = "TerminalName")]
    terminal_name: String,
    #[serde(rename = "SSLCertificateSHA1Hash")]
    thumbprint: Option<String>,
}

/// The SHA-1 thumbprint of the certificate of `RDP-Tcp`, from WMI.
pub fn rdp_thumbprint() -> io::Result<[u8; 20]> {
    let con = wmi::WMIConnection::with_namespace_path("ROOT\\CIMV2\\TerminalServices").map_err(io::Error::other)?;
    let rows: Vec<TsGeneralSetting> = con
        .raw_query("SELECT TerminalName, SSLCertificateSHA1Hash FROM Win32_TSGeneralSetting")
        .map_err(io::Error::other)?;
    let text = rows
        .into_iter()
        .find(|r| r.terminal_name.eq_ignore_ascii_case(LISTENER))
        .and_then(|r| r.thumbprint)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Win32_TSGeneralSetting has no RDP-Tcp thumbprint",
            )
        })?;
    parse_sha1(&text).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "SSLCertificateSHA1Hash is not 40 hex"))
}

fn parse_sha1(text: &str) -> Option<[u8; 20]> {
    let hex: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if hex.len() != 40 {
        return None;
    }
    let mut out = [0u8; 20];
    for (i, pair) in hex.chunks(2).enumerate() {
        let s = std::str::from_utf8(pair).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

/// The DER of the certificate with this SHA-1 thumbprint, from the local
/// machine stores `Remote Desktop`, then `My`.
pub fn certificate_by_thumbprint(sha1: &[u8; 20]) -> io::Result<Vec<u8>> {
    for store in STORES {
        if let Some(der) = find_in_store(store, sha1)? {
            return Ok(der);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "the RDP certificate is in no local machine store",
    ))
}

#[allow(unsafe_code)]
fn find_in_store(store: &str, sha1: &[u8; 20]) -> io::Result<Option<Vec<u8>>> {
    let name: Vec<u16> = store.encode_utf16().chain(Some(0)).collect();
    // SAFETY: `name` is a NUL-terminated UTF-16 string that outlives the call.
    let h = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            0,
            0,
            CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG,
            name.as_ptr().cast(),
        )
    };
    if h.is_null() {
        // A store that does not exist (no RDP listener ever started).
        return Ok(None);
    }
    let blob = CRYPT_INTEGER_BLOB {
        cbData: 20,
        pbData: sha1.as_ptr().cast_mut(),
    };
    // SAFETY: `h` is an open store; `blob` points to 20 bytes that outlive the call.
    let ctx: *const CERT_CONTEXT = unsafe {
        CertFindCertificateInStore(
            h,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SHA1_HASH,
            (&raw const blob).cast(),
            std::ptr::null(),
        )
    };
    let der = if ctx.is_null() {
        None
    } else {
        // SAFETY: a non-null context from CertFindCertificateInStore holds
        // `cbCertEncoded` bytes at `pbCertEncoded` until it is freed below.
        let der = unsafe {
            let c = &*ctx;
            std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize).to_vec()
        };
        // SAFETY: `ctx` is the context that the find returned, freed once.
        unsafe { CertFreeCertificateContext(ctx) };
        Some(der)
    };
    // SAFETY: `h` is the store opened above, closed once.
    unsafe { CertCloseStore(h, 0) };
    Ok(der)
}

/// The pin of TermService's certificate and its DER, read now.
pub fn read_rdp_pin() -> io::Result<(Pin, Vec<u8>)> {
    let der = certificate_by_thumbprint(&rdp_thumbprint()?)?;
    Ok((Pin::of_certificate(&der), der))
}

/// The pin, read once and kept; read again after a mismatch (TermService
/// renews its self-signed certificate).
#[derive(Debug, Default)]
pub struct RdpPin {
    kept: Mutex<Option<Pin>>,
}

impl RdpPin {
    pub fn new() -> Self {
        Self::default()
    }

    /// The kept pin, or a new read. Blocking.
    pub fn current(&self) -> io::Result<Pin> {
        if let Some(p) = *self.kept.lock().unwrap_or_else(|e| e.into_inner()) {
            return Ok(p);
        }
        self.reread()
    }

    /// A new read, kept. Blocking.
    pub fn reread(&self) -> io::Result<Pin> {
        let (pin, _) = read_rdp_pin()?;
        *self.kept.lock().unwrap_or_else(|e| e.into_inner()) = Some(pin);
        Ok(pin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_thumbprint_text_is_parsed() {
        let t = "0123456789ABCDEF0123456789abcdef01234567";
        let b = parse_sha1(t).unwrap();
        assert_eq!(b[0], 0x01);
        assert_eq!(b[19], 0x67);
        assert!(parse_sha1("0123").is_none());
        assert!(parse_sha1(&"z".repeat(40)).is_none());
    }

    /// Reads this machine's RDP certificate (an administrator, and an RDP
    /// listener that has started once). Run by hand:
    /// `cargo test -p desk-rdcleanpath -- --ignored this_machine`.
    #[test]
    #[ignore]
    fn this_machine_has_an_rdp_pin() {
        let (pin, der) = read_rdp_pin().expect("read");
        assert!(pin.matches(&der));
        println!("RDP-Tcp: {pin} ({} bytes)", der.len());
    }
}
