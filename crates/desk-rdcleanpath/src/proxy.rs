//! The gateway's side toward the RDP server: the X.224 exchange, then the
//! TLS client handshake with the server's certificate pinned. The caller
//! dials the address of its [`Policy`](crate::Policy) and gives the stream
//! (with `TCP_NODELAY` set), then answers the client with
//! [`Opened::reply`] and splices the client with [`Opened::tls`].

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::accept::Limits;
use crate::io::{ConfirmError, exchange_x224};
use crate::pin::Pin;
use crate::reply::{self, ReplyError};
use crate::verify::pinned_config;
use crate::x224::{Negotiation, negotiation};

/// The settings of the gateway toward one RDP server.
#[derive(Clone, Debug)]
pub struct Upstream {
    /// The pin of the server's leaf certificate.
    pub pin: Pin,
    /// The crypto provider of the binary.
    pub provider: Arc<CryptoProvider>,
    /// The bounds; `deadline` applies to the X.224 exchange and to the TLS
    /// handshake, each one.
    pub limits: Limits,
    /// The address that the caller dialled: it goes in the response, and its
    /// IP address is the TLS server name (no SNI is sent).
    pub server_addr: SocketAddr,
}

/// A connection to the RDP server, ready for the splice.
pub struct Opened<S> {
    /// The TLS stream: the plaintext of RDP from here on.
    pub tls: TlsStream<S>,
    /// The server's X.224 confirm.
    pub x224_confirm: Vec<u8>,
    /// The protocol that the server selected (`x224::PROTOCOL_*`).
    pub protocol: u32,
    /// The certificate chain that the server showed, the leaf first (DER).
    pub chain: Vec<Vec<u8>>,
    server_addr: String,
}

impl<S> fmt::Debug for Opened<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opened")
            .field("protocol", &self.protocol)
            .field("chain_len", &self.chain.len())
            .field("server_addr", &self.server_addr)
            .finish_non_exhaustive()
    }
}

impl<S> Opened<S> {
    /// The response PDU for the client.
    pub fn reply(&self) -> Result<Vec<u8>, ReplyError> {
        reply::response(&self.server_addr, self.x224_confirm.clone(), self.chain.clone())
    }
}

/// Why the gateway could not open the server.
#[derive(Debug)]
pub enum ProxyError {
    /// The X.224 exchange failed (I/O, a bad TPKT, no answer in time).
    Confirm(ConfirmError),
    /// The server refused the negotiation; its confirm goes back.
    Refused { code: u32, x224_confirm: Vec<u8> },
    /// The server selected standard RDP security (no TLS): a gateway that
    /// pins the certificate cannot carry it.
    NoTls(Negotiation),
    /// The server's certificate is not the pinned one. `seen` is the pin of
    /// the certificate that it showed (the caller can read its pin again and
    /// try once more, after a renewal of the certificate).
    PinMismatch { seen: Pin },
    /// The TLS handshake failed for another reason (for example a signature
    /// that the pinned certificate's key did not make).
    Tls(io::Error),
    /// The TLS handshake did not end in time.
    TlsTimedOut,
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Confirm(e) => fmt::Display::fmt(e, f),
            Self::Refused { code, .. } => write!(f, "the RDP server refused the negotiation (failure code {code})"),
            Self::NoTls(n) => write!(f, "the RDP server selected no TLS ({n:?})"),
            Self::PinMismatch { seen } => write!(f, "the RDP server's certificate {seen} is not the pinned one"),
            Self::Tls(e) => write!(f, "TLS with the RDP server: {e}"),
            Self::TlsTimedOut => f.write_str("TLS with the RDP server did not end in time"),
        }
    }
}

impl std::error::Error for ProxyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Confirm(e) => Some(e),
            Self::Tls(e) => Some(e),
            _ => None,
        }
    }
}

/// The TLS alert `bad_certificate`.
const ALERT_BAD_CERTIFICATE: u8 = 42;
/// The TLS alert `handshake_failure`.
const ALERT_HANDSHAKE_FAILURE: u8 = 40;

impl ProxyError {
    /// The error PDU for the client.
    pub fn reply(&self) -> Result<Vec<u8>, ReplyError> {
        match self {
            Self::Confirm(ConfirmError::Io(e)) => reply::wsa_error(reply::wsa_of(e)),
            Self::Confirm(ConfirmError::TimedOut) | Self::TlsTimedOut => reply::http_error(504),
            Self::Confirm(ConfirmError::X224(_)) | Self::NoTls(_) => reply::http_error(502),
            Self::Refused { x224_confirm, .. } => reply::negotiation_error(x224_confirm.clone()),
            Self::PinMismatch { .. } => reply::tls_error(ALERT_BAD_CERTIFICATE),
            Self::Tls(_) => reply::tls_error(ALERT_HANDSHAKE_FAILURE),
        }
    }
}

/// Sends the client's X.224 request to the server, reads its confirm, and
/// runs the TLS handshake with the certificate pinned.
pub async fn open<S>(mut server: S, x224_request: &[u8], up: &Upstream) -> Result<Opened<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let x224_confirm = exchange_x224(&mut server, x224_request, up.limits)
        .await
        .map_err(ProxyError::Confirm)?;
    let protocol = match negotiation(&x224_confirm).map_err(|e| ProxyError::Confirm(ConfirmError::X224(e)))? {
        Negotiation::Failure(code) => return Err(ProxyError::Refused { code, x224_confirm }),
        n @ Negotiation::Selected(p) if n.uses_tls() => p,
        n => return Err(ProxyError::NoTls(n)),
    };

    let (config, seen) = pinned_config(up.pin, &up.provider).map_err(|e| ProxyError::Tls(io::Error::other(e)))?;
    let connector = TlsConnector::from(Arc::new(config));
    let name = ServerName::IpAddress(up.server_addr.ip().into());
    let tls = match timeout(up.limits.deadline, connector.connect(name, server)).await {
        Err(_) => return Err(ProxyError::TlsTimedOut),
        Ok(Err(e)) => {
            let seen = seen.lock().ok().and_then(|s| *s);
            return Err(match seen {
                Some(seen) if seen != up.pin => ProxyError::PinMismatch { seen },
                _ => ProxyError::Tls(e),
            });
        }
        Ok(Ok(tls)) => tls,
    };
    // The verifier took the pinned leaf, so the chain holds it.
    let chain = tls
        .get_ref()
        .1
        .peer_certificates()
        .map(|c| c.iter().map(|d| d.as_ref().to_vec()).collect::<Vec<_>>())
        .unwrap_or_default();
    Ok(Opened {
        tls,
        x224_confirm,
        protocol,
        chain,
        server_addr: up.server_addr.to_string(),
    })
}
