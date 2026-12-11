//! The bytes of each answer to a request. The client reads one PDU: the
//! response, or one error.

use std::fmt;
use std::io;

use ironrdp_rdcleanpath::RDCleanPathPdu;

/// The PDU could not be encoded (a field over the limits of DER).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplyError(pub String);

impl fmt::Display for ReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RDCleanPath answer: {}", self.0)
    }
}

impl std::error::Error for ReplyError {}

fn der(pdu: Result<RDCleanPathPdu, ironrdp_rdcleanpath::der::Error>) -> Result<Vec<u8>, ReplyError> {
    pdu.and_then(|p| p.to_der()).map_err(|e| ReplyError(e.to_string()))
}

/// The response: the X.224 confirm of the RDP server, its certificate chain
/// (the leaf first, DER), and the address that the server has.
pub fn response(server_addr: &str, x224_confirm: Vec<u8>, chain: Vec<Vec<u8>>) -> Result<Vec<u8>, ReplyError> {
    der(RDCleanPathPdu::new_response(
        server_addr.to_owned(),
        x224_confirm,
        chain,
    ))
}

/// An error with an HTTP status: 401/403 for a bad token, 400 for a bad
/// request, 502 when the server did not answer.
pub fn http_error(status: u16) -> Result<Vec<u8>, ReplyError> {
    der(Ok(RDCleanPathPdu::new_http_error(status)))
}

/// The server refused the negotiation: its X.224 confirm goes back, so that
/// the client can show the reason (for example "CredSSP required").
pub fn negotiation_error(x224_confirm: Vec<u8>) -> Result<Vec<u8>, ReplyError> {
    der(RDCleanPathPdu::new_negotiation_error(x224_confirm))
}

/// The TLS handshake with the server failed with this alert.
pub fn tls_error(alert: u8) -> Result<Vec<u8>, ReplyError> {
    der(Ok(RDCleanPathPdu::new_tls_error(alert)))
}

/// The connection to the server failed with this WSA code.
pub fn wsa_error(code: u16) -> Result<Vec<u8>, ReplyError> {
    der(Ok(RDCleanPathPdu::new_wsa_error(code)))
}

/// A failure with no more detail.
pub fn general_error() -> Result<Vec<u8>, ReplyError> {
    der(Ok(RDCleanPathPdu::new_general_error()))
}

/// The WSA code that a client shows for a failed connect.
pub fn wsa_of(e: &io::Error) -> u16 {
    match e.kind() {
        io::ErrorKind::ConnectionRefused => 10061,
        io::ErrorKind::TimedOut => 10060,
        io::ErrorKind::HostUnreachable => 10065,
        io::ErrorKind::NetworkUnreachable => 10051,
        io::ErrorKind::ConnectionReset => 10054,
        io::ErrorKind::AddrNotAvailable => 10049,
        _ => 10050,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironrdp_rdcleanpath::{GENERAL_ERROR_CODE, NEGOTIATION_ERROR_CODE};

    #[test]
    fn each_answer_decodes_as_the_client_reads_it() {
        let r =
            RDCleanPathPdu::from_der(&response("127.0.0.1:3389", vec![3, 0, 0, 4], vec![vec![9; 5]]).unwrap()).unwrap();
        assert_eq!(r.server_addr.as_deref(), Some("127.0.0.1:3389"));
        assert_eq!(r.server_cert_chain.unwrap().len(), 1);

        let e = RDCleanPathPdu::from_der(&http_error(403).unwrap())
            .unwrap()
            .error
            .unwrap();
        assert_eq!((e.error_code, e.http_status_code), (GENERAL_ERROR_CODE, Some(403)));

        let e = RDCleanPathPdu::from_der(&negotiation_error(vec![3, 0, 0, 4]).unwrap()).unwrap();
        assert_eq!(e.error.unwrap().error_code, NEGOTIATION_ERROR_CODE);

        let e = RDCleanPathPdu::from_der(&tls_error(42).unwrap())
            .unwrap()
            .error
            .unwrap();
        assert_eq!(e.tls_alert_code, Some(42));

        let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
        let e = RDCleanPathPdu::from_der(&wsa_error(wsa_of(&refused)).unwrap())
            .unwrap()
            .error
            .unwrap();
        assert_eq!(e.wsa_last_error, Some(10061));

        assert!(
            RDCleanPathPdu::from_der(&general_error().unwrap())
                .unwrap()
                .error
                .is_some()
        );
    }
}
