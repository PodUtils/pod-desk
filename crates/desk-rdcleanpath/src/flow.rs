//! One whole connection, from the first WebSocket message to the end of
//! the splice, for each topology: [`serve_own`] (a server that is its own
//! gateway) and [`serve_gateway`] (feature `proxy`: a gateway in front of an
//! RDP server). The caller gives the WebSocket as a stream and a sink of
//! binary messages, the check of the token, and the way to the server.
//!
//! Each failure before the splice is answered with an error PDU, then the
//! function returns the failure: the caller closes the WebSocket and logs.

use std::fmt;
use std::future::Future;
use std::io;

use futures_util::{Sink, SinkExt as _, Stream};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::accept::{AcceptError, Limits, Request};
use crate::io::{ConfirmError, Counters, Ended, exchange_x224, read_request, splice};
use crate::reply::{self, ReplyError};

/// Why a connection ended before the splice, or in it.
#[derive(Debug)]
pub enum FlowError {
    /// The request was not valid, or did not come in time.
    Accept(AcceptError),
    /// The check of the token refused it, with this HTTP status.
    Token(u16),
    /// The policy refused the destination (`serve_gateway`).
    Destination(String),
    /// The way to the server failed (the pipe, the dial).
    Connect(io::Error),
    /// The server's X.224 confirm failed (`serve_own`).
    Confirm(ConfirmError),
    /// The gateway could not open the server (`serve_gateway`).
    #[cfg(feature = "proxy")]
    Proxy(crate::proxy::ProxyError),
    /// An answer could not be encoded.
    Reply(ReplyError),
    /// The WebSocket or the server failed during the splice, or the answer
    /// could not be sent.
    Io(io::Error),
}

impl fmt::Display for FlowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accept(e) => fmt::Display::fmt(e, f),
            Self::Token(status) => write!(f, "RDCleanPath token refused ({status})"),
            Self::Destination(d) => write!(f, "RDCleanPath destination {d:?} is not allowed"),
            Self::Connect(e) => write!(f, "connect to the RDP server: {e}"),
            Self::Confirm(e) => fmt::Display::fmt(e, f),
            #[cfg(feature = "proxy")]
            Self::Proxy(e) => fmt::Display::fmt(e, f),
            Self::Reply(e) => fmt::Display::fmt(e, f),
            Self::Io(e) => write!(f, "RDCleanPath connection: {e}"),
        }
    }
}

impl std::error::Error for FlowError {}

async fn answer<W>(tx: &mut W, pdu: Result<Vec<u8>, ReplyError>) -> Result<(), FlowError>
where
    W: Sink<Vec<u8>, Error = io::Error> + Unpin,
{
    let pdu = pdu.map_err(FlowError::Reply)?;
    tx.send(pdu).await.map_err(FlowError::Io)
}

/// Answers `err` with its PDU (best effort), and gives it back.
async fn refuse<W>(tx: &mut W, pdu: Result<Vec<u8>, ReplyError>, err: FlowError) -> FlowError
where
    W: Sink<Vec<u8>, Error = io::Error> + Unpin,
{
    let _ = answer(tx, pdu).await;
    err
}

/// A server that is its own gateway: read the request, check its token,
/// open the pipe to the server, give the server the X.224 request, answer
/// with its confirm and `cert_chain` (the server's own certificate, DER),
/// then splice the client and the pipe.
///
/// `check` gets the request and gives `Err(http_status)` to refuse it.
/// `connect` opens the pipe (for `ironrdp-server`: one end of a
/// `tokio::io::duplex`, the other end handed to the server with
/// `TransportTls::AlreadyDone`); it runs only after the token passed.
#[allow(clippy::too_many_arguments)]
pub async fn serve_own<R, W, S, C, F>(
    mut rx: R,
    mut tx: W,
    limits: Limits,
    check: C,
    connect: impl FnOnce() -> F,
    cert_chain: Vec<Vec<u8>>,
    server_addr: &str,
    counters: &Counters,
) -> Result<(Request, Ended), FlowError>
where
    R: Stream<Item = io::Result<Vec<u8>>> + Unpin,
    W: Sink<Vec<u8>, Error = io::Error> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
    C: FnOnce(&Request) -> Result<(), u16>,
    F: Future<Output = io::Result<S>>,
{
    let mut req = match read_request(&mut rx, limits).await {
        Ok(r) => r,
        Err(e) => return Err(refuse(&mut tx, reply::http_error(e.http_status()), FlowError::Accept(e)).await),
    };
    if let Err(status) = check(&req) {
        return Err(refuse(&mut tx, reply::http_error(status), FlowError::Token(status)).await);
    }
    let mut pipe = match connect().await {
        Ok(p) => p,
        Err(e) => return Err(refuse(&mut tx, reply::http_error(503), FlowError::Connect(e)).await),
    };
    let confirm = match exchange_x224(&mut pipe, &req.x224, limits).await {
        Ok(c) => c,
        Err(e) => return Err(refuse(&mut tx, reply::http_error(502), FlowError::Confirm(e)).await),
    };
    answer(&mut tx, reply::response(server_addr, confirm, cert_chain)).await?;
    let leftover = std::mem::take(&mut req.leftover);
    let ended = splice(rx, tx, pipe, &leftover, counters).await.map_err(FlowError::Io)?;
    Ok((req, ended))
}

/// A gateway in front of an RDP server: read the request, check its token
/// and its destination, dial the policy's address, open the server with the
/// pin (`proxy::open`), answer with the server's confirm and chain, then
/// splice the client and the TLS stream.
///
/// `dial` gets the address of the policy and gives a connected stream
/// (with `TCP_NODELAY` set). On [`ProxyError::PinMismatch`] the caller can
/// read the pin again and run a new connection: the client reconnects.
///
/// [`ProxyError::PinMismatch`]: crate::proxy::ProxyError::PinMismatch
#[cfg(feature = "proxy")]
pub async fn serve_gateway<R, W, S, C, F>(
    mut rx: R,
    mut tx: W,
    policy: &crate::Policy,
    upstream: &crate::proxy::Upstream,
    check: C,
    dial: impl FnOnce(std::net::SocketAddr) -> F,
    counters: &Counters,
) -> Result<(Request, Ended), FlowError>
where
    R: Stream<Item = io::Result<Vec<u8>>> + Unpin,
    W: Sink<Vec<u8>, Error = io::Error> + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
    C: FnOnce(&Request) -> Result<(), u16>,
    F: Future<Output = io::Result<S>>,
{
    let limits = upstream.limits;
    let mut req = match read_request(&mut rx, limits).await {
        Ok(r) => r,
        Err(e) => return Err(refuse(&mut tx, reply::http_error(e.http_status()), FlowError::Accept(e)).await),
    };
    if let Err(status) = check(&req) {
        return Err(refuse(&mut tx, reply::http_error(status), FlowError::Token(status)).await);
    }
    let addr = match policy.check(&req.destination) {
        Ok(a) => a,
        Err(r) => return Err(refuse(&mut tx, reply::http_error(403), FlowError::Destination(r.destination)).await),
    };
    let stream = match tokio::time::timeout(limits.deadline, dial(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(refuse(&mut tx, reply::wsa_error(reply::wsa_of(&e)), FlowError::Connect(e)).await),
        Err(_) => {
            let e = io::Error::from(io::ErrorKind::TimedOut);
            return Err(refuse(&mut tx, reply::wsa_error(reply::wsa_of(&e)), FlowError::Connect(e)).await);
        }
    };
    let opened = match crate::proxy::open(stream, &req.x224, upstream).await {
        Ok(o) => o,
        Err(e) => return Err(refuse(&mut tx, e.reply(), FlowError::Proxy(e)).await),
    };
    answer(&mut tx, opened.reply()).await?;
    let leftover = std::mem::take(&mut req.leftover);
    let ended = splice(rx, tx, opened.tls, &leftover, counters)
        .await
        .map_err(FlowError::Io)?;
    Ok((req, ended))
}
