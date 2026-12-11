//! The TPKT frame (RFC 1006) and the negotiation result of an X.224
//! connection confirm ([MS-RDPBCGR] 2.2.1.2): enough for a gateway to read
//! one confirm, to know whether the server refused, and to know whether the
//! server goes on with TLS.

use std::fmt;

/// `PROTOCOL_RDP`: standard RDP security, no TLS. A gateway cannot take it.
pub const PROTOCOL_RDP: u32 = 0;
/// `PROTOCOL_SSL`: TLS.
pub const PROTOCOL_SSL: u32 = 1;
/// `PROTOCOL_HYBRID`: TLS and CredSSP.
pub const PROTOCOL_HYBRID: u32 = 2;
/// `PROTOCOL_HYBRID_EX`: TLS, CredSSP and the Early User Authorization PDU.
pub const PROTOCOL_HYBRID_EX: u32 = 8;

const TPKT_VERSION: u8 = 3;
/// TPKT (4) + LI, CC code, DST-REF, SRC-REF, class (7).
const CC_HEADER: usize = 11;
const TYPE_NEG_RSP: u8 = 0x02;
const TYPE_NEG_FAILURE: u8 = 0x03;

/// What the server answered to the negotiation of the security protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Negotiation {
    /// `RDP_NEG_RSP`: the protocol that the server selected.
    Selected(u32),
    /// `RDP_NEG_FAILURE`: the failure code (for example 5,
    /// `HYBRID_REQUIRED_BY_SERVER`).
    Failure(u32),
    /// No negotiation data: an old server with standard RDP security.
    Absent,
}

impl Negotiation {
    /// True when the connection goes on with TLS (each protocol but
    /// standard RDP security starts with a TLS handshake).
    pub fn uses_tls(self) -> bool {
        matches!(self, Self::Selected(p) if p != PROTOCOL_RDP)
    }
}

/// A TPKT or a confirm that is not valid.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum X224Error {
    /// The first byte is not TPKT version 3.
    NotTpkt,
    /// The length is shorter than a confirm or longer than the bound.
    Length { len: usize, max: usize },
    /// The TPDU is not a connection confirm.
    NotConfirm,
}

impl fmt::Display for X224Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotTpkt => f.write_str("the RDP server did not answer with a TPKT"),
            Self::Length { len, max } => write!(f, "TPKT of {len} bytes from the RDP server (max {max})"),
            Self::NotConfirm => f.write_str("the RDP server did not answer with an X.224 connection confirm"),
        }
    }
}

impl std::error::Error for X224Error {}

/// The whole length of a TPKT from its 4-byte header.
pub fn tpkt_len(header: [u8; 4], max: usize) -> Result<usize, X224Error> {
    if header[0] != TPKT_VERSION {
        return Err(X224Error::NotTpkt);
    }
    let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if !(CC_HEADER..=max).contains(&len) {
        return Err(X224Error::Length { len, max });
    }
    Ok(len)
}

/// The negotiation result of a whole connection confirm (a TPKT).
pub fn negotiation(confirm: &[u8]) -> Result<Negotiation, X224Error> {
    if confirm.len() < CC_HEADER {
        return Err(X224Error::Length {
            len: confirm.len(),
            max: usize::MAX,
        });
    }
    if confirm[0] != TPKT_VERSION {
        return Err(X224Error::NotTpkt);
    }
    if confirm[5] & 0xF0 != 0xD0 {
        return Err(X224Error::NotConfirm);
    }
    let neg = &confirm[CC_HEADER..];
    if neg.len() < 8 {
        return Ok(Negotiation::Absent);
    }
    let value = u32::from_le_bytes([neg[4], neg[5], neg[6], neg[7]]);
    match neg[0] {
        TYPE_NEG_RSP => Ok(Negotiation::Selected(value)),
        TYPE_NEG_FAILURE => Ok(Negotiation::Failure(value)),
        _ => Ok(Negotiation::Absent),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A connection confirm with `RDP_NEG_RSP` (or `RDP_NEG_FAILURE`).
    pub(crate) fn confirm(kind: u8, value: u32) -> Vec<u8> {
        let mut v = vec![3, 0, 0, 19, 14, 0xD0, 0, 0, 0x12, 0x34, 0, kind, 0, 8, 0];
        v.extend_from_slice(&value.to_le_bytes());
        v
    }

    #[test]
    fn a_selected_protocol_is_read() {
        let c = confirm(TYPE_NEG_RSP, PROTOCOL_HYBRID);
        assert_eq!(tpkt_len([c[0], c[1], c[2], c[3]], 1024), Ok(19));
        assert_eq!(negotiation(&c), Ok(Negotiation::Selected(PROTOCOL_HYBRID)));
        assert!(negotiation(&c).unwrap().uses_tls());
        assert!(!Negotiation::Selected(PROTOCOL_RDP).uses_tls());
    }

    #[test]
    fn a_failure_is_read() {
        let c = confirm(TYPE_NEG_FAILURE, 5);
        assert_eq!(negotiation(&c), Ok(Negotiation::Failure(5)));
        assert!(!negotiation(&c).unwrap().uses_tls());
    }

    #[test]
    fn a_confirm_with_no_negotiation_is_absent() {
        let c = [3, 0, 0, 11, 6, 0xD0, 0, 0, 0, 0, 0];
        assert_eq!(negotiation(&c), Ok(Negotiation::Absent));
    }

    #[test]
    fn bad_frames_are_refused() {
        assert_eq!(tpkt_len([4, 0, 0, 19], 1024), Err(X224Error::NotTpkt));
        assert_eq!(
            tpkt_len([3, 0, 0, 5], 1024),
            Err(X224Error::Length { len: 5, max: 1024 })
        );
        assert_eq!(
            tpkt_len([3, 0, 0xFF, 0xFF], 1024),
            Err(X224Error::Length { len: 65535, max: 1024 })
        );
        let mut c = confirm(TYPE_NEG_RSP, 1);
        c[5] = 0xE0;
        assert_eq!(negotiation(&c), Err(X224Error::NotConfirm));
    }
}
