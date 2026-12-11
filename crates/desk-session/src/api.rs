//! What the session does with the socket API's messages (`sock::Handler`): an attach takes the front's
//! fd (the upgraded WebSocket), answers the RDCleanPath request the front read (desk-rdcleanpath's
//! `serve_own`: X.224 to ironrdp-server through a duplex pipe, the confirm and this server's certificate
//! back) and splices the rest; road updates move the flow controller's bounds.

use std::io;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use desk_rdcleanpath::Limits;
use desk_rdcleanpath::flow::serve_own;
use desk_rdcleanpath::io::Counters;
use futures_util::StreamExt as _;
use ironrdp_server::{IncomingConnection, TransportTls};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::desk::Shared;
use crate::flow::{Bounds, Road};
use crate::sock::{Attach, Ended, Handler};
use crate::stats::Stats;
use crate::ws;

trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

pub struct SessionApi {
    pub shared: Arc<Shared>,
    pub stats: Arc<Stats>,
    pub display: String,
    pub cert_der: Vec<u8>,
    pub conn_tx: mpsc::Sender<IncomingConnection<DuplexStream>>,
    pub rt: tokio::runtime::Handle,
}

/// The passed fd as a tokio stream: a Unix stream from tailscaled (serve road) or TCP (relay lane).
fn stream_of(fd: OwnedFd) -> io::Result<Box<dyn Io>> {
    let mut domain: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: getsockopt into an int.
    let r = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            (&raw mut domain).cast(),
            &mut len,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    if domain == libc::AF_UNIX {
        let s = std::os::unix::net::UnixStream::from(fd);
        s.set_nonblocking(true)?;
        Ok(Box::new(tokio::net::UnixStream::from_std(s)?))
    } else if domain == libc::AF_INET || domain == libc::AF_INET6 {
        let s = std::net::TcpStream::from(fd);
        s.set_nonblocking(true)?;
        s.set_nodelay(true)?;
        Ok(Box::new(tokio::net::TcpStream::from_std(s)?))
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidInput, "fd is not a stream socket"))
    }
}

impl Handler for SessionApi {
    fn hello(&self) -> (String, (u16, u16), Vec<String>) {
        (self.display.clone(), self.shared.x_size(), vec!["openh264".into()])
    }

    fn attach(&self, a: Attach, fd: OwnedFd, ended: Ended) -> Result<(), String> {
        // The stream is set up here (inside the runtime) so a bad fd is refused, not attached.
        let _guard = self.rt.enter();
        let stream = stream_of(fd).map_err(|e| format!("fd: {e}"))?;
        info!(conn = %a.conn, login = %a.login, peer = %a.peer, road = a.road.as_str(), caps = ?a.client_caps, "attach");
        // Bounds before the RDP connection starts, so the initial size and the first target follow the road.
        self.shared.set_road(a.road, a.bounds);
        self.shared
            .set_idr_on_request(a.client_caps.iter().any(|c| c == "idr-request"));
        self.stats.connections.fetch_add(1, Relaxed);
        *self.stats.user.lock().unwrap() = a.login.clone();
        *self.stats.path.lock().unwrap() = a.road.as_str().to_string();
        let (rx, tx) = ws::split(stream, a.ws_leftover);
        let first = futures_util::stream::once(std::future::ready(Ok(a.rdcleanpath_req)));
        let rx = first.chain(rx);
        let conn_tx = self.conn_tx.clone();
        let cert = self.cert_der.clone();
        let conn = a.conn;
        self.rt.spawn(async move {
            let counters = Counters::default();
            let connect = || async move {
                let (server_side, ours) = tokio::io::duplex(256 * 1024);
                conn_tx
                    .send(IncomingConnection::new(server_side, TransportTls::AlreadyDone, None))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "RDP server gone"))?;
                Ok(ours)
            };
            // The front checked the ticket (RDCleanPath token or Pod-Desk-Ticket) before the hand-off.
            let r = serve_own(
                Box::pin(rx),
                tx,
                Limits::default(),
                |_| Ok(()),
                connect,
                vec![cert],
                "127.0.0.1:3389",
                &counters,
            )
            .await;
            let reason = match r {
                Ok((_, e)) => format!("{e:?} closed").to_lowercase(),
                Err(e) => {
                    warn!(%conn, %e, "connection failed");
                    format!("error: {e}")
                }
            };
            ended.report(&reason);
        });
        Ok(())
    }

    fn road(&self, conn: &str, road: Road, bounds: Bounds) {
        info!(%conn, road = road.as_str(), ?bounds, "road update from the front");
        *self.stats.path.lock().unwrap() = road.as_str().to_string();
        self.shared.set_road(road, bounds);
    }

    fn stats(&self) -> Value {
        self.stats.json()
    }
}

/// The connections the API hands to ironrdp-server (`RdpServer::serve`).
pub struct ConnSource {
    pub rx: mpsc::Receiver<IncomingConnection<DuplexStream>>,
}

#[async_trait::async_trait]
impl ironrdp_server::ConnectionSource for ConnSource {
    type Stream = DuplexStream;

    async fn accept(&mut self) -> io::Result<Option<IncomingConnection<DuplexStream>>> {
        Ok(self.rx.recv().await)
    }
}
