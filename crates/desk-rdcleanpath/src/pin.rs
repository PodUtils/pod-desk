//! The pin of an RDP server: the SHA-256 of its leaf certificate (DER).
//!
//! The caller reads the pin from a source that is not the connection (on
//! Windows: the certificate that `Win32_TSGeneralSetting` names, from the
//! local store). A gateway takes only the certificate with this hash, and
//! the TLS handshake must also prove its key (`proxy`).

use std::fmt;

use sha2::{Digest as _, Sha256};

/// The SHA-256 of a leaf certificate.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct Pin([u8; 32]);

/// A pin text that is not `sha256/HEX` or 64 hex digits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinError;

impl fmt::Display for PinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a pin is sha256/ and 64 hex digits")
    }
}

impl std::error::Error for PinError {}

impl Pin {
    pub fn from_bytes(sha256: [u8; 32]) -> Self {
        Self(sha256)
    }

    /// The pin of a certificate (DER).
    pub fn of_certificate(der: &[u8]) -> Self {
        let mut out = [0u8; 32];
        out.copy_from_slice(&Sha256::digest(der));
        Self(out)
    }

    /// `sha256/HEX` or `HEX`: 64 hex digits, any case, `:` or space between
    /// the bytes allowed.
    pub fn parse(s: &str) -> Result<Self, PinError> {
        let s = s.trim();
        let s = s.strip_prefix("sha256/").unwrap_or(s);
        let mut out = [0u8; 32];
        let mut n = 0usize;
        let mut hi: Option<u8> = None;
        for c in s.chars() {
            if c == ':' || c == ' ' {
                continue;
            }
            let v = c.to_digit(16).ok_or(PinError)? as u8;
            match hi.take() {
                None => hi = Some(v),
                Some(h) => {
                    *out.get_mut(n).ok_or(PinError)? = (h << 4) | v;
                    n += 1;
                }
            }
        }
        if n != 32 || hi.is_some() {
            return Err(PinError);
        }
        Ok(Self(out))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// True when `der` is the pinned certificate.
    pub fn matches(&self, der: &[u8]) -> bool {
        Self::of_certificate(der) == *self
    }
}

impl fmt::Display for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sha256/")?;
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pin_reads_back_its_own_text() {
        let p = Pin::of_certificate(b"certificate");
        assert_eq!(Pin::parse(&p.to_string()), Ok(p));
        let hex = p.to_string()["sha256/".len()..].to_ascii_uppercase();
        assert_eq!(Pin::parse(&hex), Ok(p));
        assert!(p.matches(b"certificate"));
        assert!(!p.matches(b"certificatf"));
    }

    #[test]
    fn the_sha256_of_empty_input_is_known() {
        let p = Pin::of_certificate(b"");
        assert_eq!(
            p.to_string(),
            "sha256/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn bad_texts_are_refused() {
        for s in [
            "",
            "sha256/00",
            &"0".repeat(63),
            &"0".repeat(66),
            &"g".repeat(64),
            "sha1/00",
        ] {
            assert_eq!(Pin::parse(s), Err(PinError), "{s}");
        }
    }
}
