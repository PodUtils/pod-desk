//! The sans-IO acceptor: bytes of the client in, one whole RDCleanPath
//! request out.
//!
//! A request can span several WebSocket messages. The acceptor keeps the
//! bytes until the DER header gives the length and the whole PDU is there.
//! A PDU longer than [`Limits::max_pdu`] is refused before its body is read.
//! Bytes after the PDU are the first bytes of RDP: they are given back in
//! [`Request::leftover`].

use std::fmt;
use std::time::Duration;

use ironrdp_rdcleanpath::{DetectionResult, RDCleanPathPdu, VERSION_1};

/// The bounds of one request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// The largest PDU that is read. A request of IronRDP's web client is
    /// about 300 bytes; a preconnection blob adds its own length.
    pub max_pdu: usize,
    /// The time from the accept of the WebSocket to the whole request, and
    /// the time for the RDP server's X.224 confirm and TLS handshake
    /// (each one, in `io` and `proxy`).
    pub deadline: Duration,
    /// The largest TPKT (X.224 confirm) that is read from the RDP server.
    pub max_tpkt: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_pdu: 64 * 1024,
            deadline: Duration::from_secs(15),
            max_tpkt: 1024,
        }
    }
}

/// A whole request, as the client sent it.
#[derive(Clone, Eq, PartialEq)]
pub struct Request {
    /// The destination that the client names. The [`Policy`](crate::Policy)
    /// decides; it is never dialled as is.
    pub destination: String,
    /// The `proxy_auth` field: the token (ticket) of the client. The caller
    /// checks it.
    pub token: String,
    /// The `server_auth` field (not used by IronRDP).
    pub server_auth: Option<String>,
    /// The preconnection blob (Hyper-V's VM id, for example).
    pub preconnection_blob: Option<String>,
    /// The X.224 connection request (a whole TPKT).
    pub x224: Vec<u8>,
    /// The bytes that followed the PDU: the start of RDP.
    pub leftover: Vec<u8>,
}

impl fmt::Debug for Request {
    // The token and the blob are credentials: their length only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("destination", &self.destination)
            .field("token_len", &self.token.len())
            .field("server_auth", &self.server_auth.as_ref().map(String::len))
            .field(
                "preconnection_blob_len",
                &self.preconnection_blob.as_ref().map(String::len),
            )
            .field("x224_len", &self.x224.len())
            .field("leftover_len", &self.leftover.len())
            .finish()
    }
}

/// Why a request was refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcceptError {
    /// The PDU is longer than the bound.
    TooLarge { len: usize, max: usize },
    /// The bytes are not an RDCleanPath PDU of version 1.
    NotRdCleanPath,
    /// The DER is not valid.
    Decode(String),
    /// A field that a request must have is absent.
    Missing(&'static str),
    /// The PDU is a form that this acceptor does not take (a response, an
    /// error, or a VMConnect request with no X.224).
    Unsupported(&'static str),
    /// [`Acceptor::push`] was called after it gave the request.
    Finished,
    /// The client closed before the whole request.
    Closed,
    /// The request did not come in time (`io`).
    TimedOut,
}

impl AcceptError {
    /// The HTTP status of the error PDU that answers this failure.
    pub fn http_status(&self) -> u16 {
        match self {
            Self::TooLarge { .. } => 413,
            Self::TimedOut => 408,
            _ => 400,
        }
    }
}

impl fmt::Display for AcceptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { len, max } => write!(f, "RDCleanPath request of {len} bytes (max {max})"),
            Self::NotRdCleanPath => f.write_str("not an RDCleanPath PDU of version 1"),
            Self::Decode(e) => write!(f, "RDCleanPath DER: {e}"),
            Self::Missing(field) => write!(f, "RDCleanPath request without {field}"),
            Self::Unsupported(what) => write!(f, "RDCleanPath {what} is not accepted"),
            Self::Finished => f.write_str("RDCleanPath request already read"),
            Self::Closed => f.write_str("closed before the RDCleanPath request"),
            Self::TimedOut => f.write_str("no RDCleanPath request in time"),
        }
    }
}

impl std::error::Error for AcceptError {}

/// The acceptor of one connection.
#[derive(Debug)]
pub struct Acceptor {
    limits: Limits,
    buf: Vec<u8>,
    finished: bool,
}

impl Acceptor {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            buf: Vec::new(),
            finished: false,
        }
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Adds bytes of the client. `Ok(None)`: more bytes are necessary.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Option<Request>, AcceptError> {
        if self.finished {
            return Err(AcceptError::Finished);
        }
        self.buf.extend_from_slice(bytes);
        // The DER header alone gives the length: the bound holds before the
        // body comes.
        match sequence_len(&self.buf) {
            Header::NotSequence => return Err(AcceptError::NotRdCleanPath),
            Header::Short => return Ok(None),
            Header::Len(total) if total > self.limits.max_pdu => {
                return Err(AcceptError::TooLarge {
                    len: total,
                    max: self.limits.max_pdu,
                });
            }
            Header::Len(_) => {}
        }
        let total = match RDCleanPathPdu::detect(&self.buf) {
            DetectionResult::Detected { total_length, .. } => total_length,
            DetectionResult::NotEnoughBytes => {
                return if self.buf.len() > self.limits.max_pdu {
                    Err(AcceptError::TooLarge {
                        len: self.buf.len(),
                        max: self.limits.max_pdu,
                    })
                } else {
                    Ok(None)
                };
            }
            DetectionResult::Failed => return Err(AcceptError::NotRdCleanPath),
        };
        if total > self.limits.max_pdu {
            return Err(AcceptError::TooLarge {
                len: total,
                max: self.limits.max_pdu,
            });
        }
        if self.buf.len() < total {
            return Ok(None);
        }
        let leftover = self.buf.split_off(total);
        let pdu = RDCleanPathPdu::from_der(&self.buf).map_err(|e| AcceptError::Decode(e.to_string()))?;
        self.buf = Vec::new();
        self.finished = true;
        request_of(pdu, leftover)
    }
}

enum Header {
    NotSequence,
    Short,
    Len(usize),
}

/// The whole length of a DER SEQUENCE from its first bytes.
fn sequence_len(buf: &[u8]) -> Header {
    const SEQUENCE: u8 = 0x30;
    match buf {
        [] => Header::Short,
        [t, ..] if *t != SEQUENCE => Header::NotSequence,
        [_] => Header::Short,
        [_, l, ..] if *l < 0x80 => Header::Len(2 + usize::from(*l)),
        // Long form: 1 to 3 bytes of length (a PDU of 16 MiB at most).
        [_, l, rest @ ..] => {
            let n = usize::from(*l & 0x7F);
            if n == 0 || n > 3 {
                return Header::NotSequence;
            }
            if rest.len() < n {
                return Header::Short;
            }
            let len = rest[..n].iter().fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
            Header::Len(2 + n + len)
        }
    }
}

fn request_of(pdu: RDCleanPathPdu, leftover: Vec<u8>) -> Result<Option<Request>, AcceptError> {
    if pdu.version != VERSION_1 {
        return Err(AcceptError::NotRdCleanPath);
    }
    if pdu.error.is_some() || pdu.server_cert_chain.is_some() || pdu.server_addr.is_some() {
        return Err(AcceptError::Unsupported("response or error"));
    }
    let Some(x224) = pdu.x224_connection_pdu else {
        return Err(AcceptError::Unsupported("VMConnect request"));
    };
    let destination = pdu.destination.ok_or(AcceptError::Missing("destination"))?;
    let token = pdu.proxy_auth.ok_or(AcceptError::Missing("proxy_auth"))?;
    Ok(Some(Request {
        destination,
        token,
        server_auth: pdu.server_auth,
        preconnection_blob: pdu.preconnection_blob,
        x224: x224.as_bytes().to_vec(),
        leftover,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_bytes(token: &str) -> Vec<u8> {
        let x224 = vec![3, 0, 0, 19, 14, 0xE0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0];
        RDCleanPathPdu::new_request(x224, "127.0.0.1:3389".into(), token.into(), None)
            .and_then(|p| p.to_der())
            .expect("encode")
    }

    #[test]
    fn a_request_in_one_piece_is_read() {
        let mut a = Acceptor::new(Limits::default());
        let r = a.push(&request_bytes("t1")).unwrap().expect("whole");
        assert_eq!(r.destination, "127.0.0.1:3389");
        assert_eq!(r.token, "t1");
        assert_eq!(r.x224.len(), 19);
        assert!(r.leftover.is_empty());
        assert_eq!(a.push(b"x"), Err(AcceptError::Finished));
    }

    #[test]
    fn a_request_in_single_bytes_is_read_and_the_rest_is_kept() {
        let mut bytes = request_bytes("t2");
        let n = bytes.len();
        bytes.extend_from_slice(b"RDP");
        let mut a = Acceptor::new(Limits::default());
        for b in &bytes[..n - 1] {
            assert_eq!(a.push(std::slice::from_ref(b)), Ok(None));
        }
        let r = a.push(&bytes[n - 1..]).unwrap().expect("whole");
        assert_eq!(r.leftover, b"RDP");
    }

    #[test]
    fn a_pdu_over_the_bound_is_refused_from_its_header() {
        let bytes = request_bytes(&"x".repeat(4000));
        let mut a = Acceptor::new(Limits {
            max_pdu: 1000,
            ..Limits::default()
        });
        let e = a.push(&bytes[..8]).unwrap_err();
        assert!(matches!(e, AcceptError::TooLarge { max: 1000, .. }), "{e:?}");
        assert_eq!(e.http_status(), 413);
    }

    #[test]
    fn other_bytes_are_refused() {
        let mut a = Acceptor::new(Limits::default());
        assert_eq!(a.push(b"GET / HTTP/1.1\r\n"), Err(AcceptError::NotRdCleanPath));
    }

    #[test]
    fn a_response_is_refused() {
        let bytes = RDCleanPathPdu::new_response("a".into(), vec![1, 2], [vec![3]])
            .unwrap()
            .to_der()
            .unwrap();
        let mut a = Acceptor::new(Limits::default());
        assert_eq!(a.push(&bytes), Err(AcceptError::Unsupported("response or error")));
    }

    #[test]
    fn a_vmconnect_request_is_refused() {
        let bytes = RDCleanPathPdu::new_vmconnect_request("h".into(), "t".into(), "vm".into())
            .unwrap()
            .to_der()
            .unwrap();
        let mut a = Acceptor::new(Limits::default());
        assert_eq!(a.push(&bytes), Err(AcceptError::Unsupported("VMConnect request")));
    }

    #[test]
    fn the_debug_form_hides_the_token() {
        let mut a = Acceptor::new(Limits::default());
        let r = a.push(&request_bytes("secret-ticket")).unwrap().unwrap();
        let shown = format!("{r:?}");
        assert!(!shown.contains("secret-ticket"), "{shown}");
        assert!(shown.contains("token_len: 13"), "{shown}");
    }
}
