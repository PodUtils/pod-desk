//! The tokio helpers. The WebSocket is the caller's: it gives a stream of
//! the binary messages of the client and a sink for binary messages, so
//! that any WebSocket library fits (axum, tungstenite, `pod-ws`).

use std::fmt;
use std::io;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use futures_util::future::{Either, select};
use futures_util::{Sink, SinkExt as _, Stream, StreamExt as _};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::time::timeout;

use crate::accept::{AcceptError, Acceptor, Limits, Request};
use crate::x224::{X224Error, tpkt_len};

/// The size of one message to the client: one read of the server.
const DOWN_CHUNK: usize = 64 * 1024;

/// Reads one request from the client's binary messages, within
/// `limits.deadline`.
pub async fn read_request<S>(rx: &mut S, limits: Limits) -> Result<Request, AcceptError>
where
    S: Stream<Item = io::Result<Vec<u8>>> + Unpin,
{
    let mut acceptor = Acceptor::new(limits);
    let read = async {
        loop {
            match rx.next().await {
                Some(Ok(msg)) => {
                    if let Some(req) = acceptor.push(&msg)? {
                        return Ok(req);
                    }
                }
                Some(Err(_)) | None => return Err(AcceptError::Closed),
            }
        }
    };
    timeout(limits.deadline, read)
        .await
        .unwrap_or(Err(AcceptError::TimedOut))
}

/// The RDP server's answer to the X.224 request failed.
#[derive(Debug)]
pub enum ConfirmError {
    Io(io::Error),
    X224(X224Error),
    TimedOut,
}

impl fmt::Display for ConfirmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "X.224 exchange with the RDP server: {e}"),
            Self::X224(e) => fmt::Display::fmt(e, f),
            Self::TimedOut => f.write_str("no X.224 confirm from the RDP server in time"),
        }
    }
}

impl std::error::Error for ConfirmError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::X224(e) => Some(e),
            Self::TimedOut => None,
        }
    }
}

/// Sends the X.224 request and reads one whole TPKT (the confirm), within
/// `limits.deadline`, at most `limits.max_tpkt` bytes.
pub async fn exchange_x224<S>(server: &mut S, x224_request: &[u8], limits: Limits) -> Result<Vec<u8>, ConfirmError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let run = async {
        server.write_all(x224_request).await.map_err(ConfirmError::Io)?;
        server.flush().await.map_err(ConfirmError::Io)?;
        let mut hdr = [0u8; 4];
        server.read_exact(&mut hdr).await.map_err(ConfirmError::Io)?;
        let len = tpkt_len(hdr, limits.max_tpkt).map_err(ConfirmError::X224)?;
        let mut confirm = vec![0u8; len];
        confirm[..4].copy_from_slice(&hdr);
        server.read_exact(&mut confirm[4..]).await.map_err(ConfirmError::Io)?;
        Ok(confirm)
    };
    timeout(limits.deadline, run)
        .await
        .unwrap_or(Err(ConfirmError::TimedOut))
}

/// The bytes of one spliced connection.
#[derive(Debug, Default)]
pub struct Counters {
    /// Client to server.
    pub up: AtomicU64,
    /// Server to client.
    pub down: AtomicU64,
}

/// Which side ended the splice first.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ended {
    Client,
    Server,
}

/// Moves bytes both ways until one side ends: the client's binary messages
/// to `server` (first `leftover`, the bytes that followed the request), and
/// the server's bytes to the client, one message for each read. The caller
/// sends its Close after this returns.
pub async fn splice<R, W, S>(mut rx: R, mut tx: W, server: S, leftover: &[u8], counters: &Counters) -> io::Result<Ended>
where
    R: Stream<Item = io::Result<Vec<u8>>> + Unpin,
    W: Sink<Vec<u8>, Error = io::Error> + Unpin,
    S: AsyncRead + AsyncWrite,
{
    let (mut rd, mut wr) = tokio::io::split(server);
    let up = async {
        if !leftover.is_empty() {
            wr.write_all(leftover).await?;
            counters.up.fetch_add(leftover.len() as u64, Relaxed);
        }
        while let Some(msg) = rx.next().await {
            let msg = msg?;
            wr.write_all(&msg).await?;
            counters.up.fetch_add(msg.len() as u64, Relaxed);
        }
        // Best effort: the server may have gone already.
        let _ = wr.shutdown().await;
        io::Result::Ok(())
    };
    let down = async {
        let mut buf = vec![0u8; DOWN_CHUNK];
        loop {
            let n = match rd.read(&mut buf).await {
                Ok(n) => n,
                // A TLS peer that closes TCP with no close_notify (TermService
                // does): the end of the server's side, not a failure.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0,
                Err(e) => return Err(e),
            };
            if n == 0 {
                return io::Result::Ok(());
            }
            tx.send(buf[..n].to_vec()).await?;
            counters.down.fetch_add(n as u64, Relaxed);
        }
    };
    match select(pin!(up), pin!(down)).await {
        Either::Left((r, _)) => r.map(|()| Ended::Client),
        Either::Right((r, _)) => r.map(|()| Ended::Server),
    }
}
