//! HTTP + WebSocket front, in the same process as the RDP server (no gateway):
//! - `tailscale serve --https=PORT unix:SOCKET` -> Unix socket (only root/tailscaled and the session
//!   user can connect, so the Tailscale-User-Login header cannot be forged by another local user);
//! - GET  /            the web client (static files);
//! - POST /api/ticket  single-use, 60 s ticket for the caller's Tailscale login (no password anywhere);
//! - GET  /rdp         WebSocket: RDCleanPath request (ticket in proxy_auth, X.224 inside), answered by
//!                     this server's own X.224 confirm + its certificate, then plain RDP over the socket
//!                     (TLS is the browser's HTTPS to tailscaled; RdpServer runs with TransportTls::AlreadyDone).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use futures_util::{SinkExt as _, StreamExt as _};
use ironrdp_rdcleanpath::{DetectionResult, RDCleanPathMessage, RDCleanPathPdu};
use ironrdp_server::{ConnectionSource, IncomingConnection, TransportTls};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::sync::mpsc;
use tower_http::services::ServeDir;
use tracing::{info, warn};

use crate::Config;
use crate::stats::Stats;

pub struct App {
    cfg: Config,
    tickets: Mutex<HashMap<String, (String, Instant)>>,
    conn_tx: mpsc::Sender<IncomingConnection<DuplexStream>>,
    cert_der: Vec<u8>,
    stats: Arc<Stats>,
}

impl App {
    pub fn new(
        cfg: Config,
        conn_tx: mpsc::Sender<IncomingConnection<DuplexStream>>,
        cert_der: Vec<u8>,
        stats: Arc<Stats>,
    ) -> Self {
        Self {
            cfg,
            tickets: Mutex::default(),
            conn_tx,
            cert_der,
            stats,
        }
    }
}

#[derive(Clone)]
struct Ctx {
    app: Arc<App>,
    /// true on the Unix socket behind tailscale serve; false on the local test listener.
    tailscale: bool,
}

fn identity(ctx: &Ctx, headers: &HeaderMap) -> Option<String> {
    if !ctx.tailscale {
        return Some("test@local".into());
    }
    let login = headers.get("tailscale-user-login")?.to_str().ok()?.trim().to_string();
    if login.is_empty() {
        return None;
    }
    let allow = &ctx.app.cfg.allow_users;
    (allow.is_empty() || allow.iter().any(|u| u == &login)).then_some(login)
}

pub struct WsSource {
    pub rx: mpsc::Receiver<IncomingConnection<DuplexStream>>,
}

#[async_trait::async_trait]
impl ConnectionSource for WsSource {
    type Stream = DuplexStream;

    async fn accept(&mut self) -> std::io::Result<Option<IncomingConnection<DuplexStream>>> {
        Ok(self.rx.recv().await)
    }
}

fn router(ctx: Ctx) -> Router {
    Router::new()
        .route("/api/ticket", post(ticket))
        .route("/api/stats", get(stats))
        .route("/rdp", get(ws))
        .fallback_service(ServeDir::new(&ctx.app.cfg.web_dir))
        .with_state(ctx)
}

pub async fn spawn(app: Arc<App>) -> anyhow::Result<()> {
    if let Some(path) = app.cfg.socket.clone() {
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path)?;
        // 0600: tailscaled (root) and this user only.
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        let r = router(Ctx {
            app: Arc::clone(&app),
            tailscale: true,
        });
        info!(?path, "listening (tailscale serve)");
        tokio::spawn(async move { axum::serve(listener, r).await });
    }
    if let Some(addr) = app.cfg.tcp {
        let listener = match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => l,
            Err(e) => {
                warn!(%addr, %e, "test listener not started");
                return Ok(());
            }
        };
        let r = router(Ctx {
            app: Arc::clone(&app),
            tailscale: false,
        });
        info!(%addr, "listening (local test, no Tailscale identity)");
        tokio::spawn(async move { axum::serve(listener, r).await });
    }
    Ok(())
}

async fn ticket(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    let Some(user) = identity(&ctx, &headers) else {
        return (StatusCode::FORBIDDEN, "no Tailscale user login, or not allowed").into_response();
    };
    let mut raw = [0u8; 24];
    rand::fill(&mut raw);
    let t = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
    {
        let mut m = ctx.app.tickets.lock().unwrap();
        m.retain(|_, (_, at)| at.elapsed() < Duration::from_secs(60));
        m.insert(t.clone(), (user.clone(), Instant::now()));
    }
    Json(serde_json::json!({ "ticket": t, "user": user, "display": ctx.app.cfg.display })).into_response()
}

async fn stats(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if identity(&ctx, &headers).is_none() {
        return StatusCode::FORBIDDEN.into_response();
    }
    Json(ctx.app.stats.json()).into_response()
}

async fn ws(State(ctx): State<Ctx>, headers: HeaderMap, upgrade: WebSocketUpgrade) -> Response {
    let Some(user) = identity(&ctx, &headers) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let client_ip: Option<IpAddr> = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .and_then(|v| v.trim().parse().ok());
    upgrade.max_message_size(16 << 20).on_upgrade(move |socket| async move {
        if let Err(e) = rdp_over_ws(socket, ctx, user, client_ip).await {
            warn!(%e, "RDP WebSocket ended");
        }
    })
}

/// Which way the tailnet carries this client: direct (and from where) or a DERP relay.
async fn tailnet_path(ip: IpAddr) -> String {
    let Ok(out) = tokio::process::Command::new("tailscale")
        .args(["status", "--json"])
        .output()
        .await
    else {
        return "unknown".into();
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
        return "unknown".into();
    };
    let ip = ip.to_string();
    for peer in v["Peer"].as_object().into_iter().flat_map(|m| m.values()) {
        let ips = peer["TailscaleIPs"].as_array().cloned().unwrap_or_default();
        if ips.iter().any(|x| x.as_str() == Some(&ip)) {
            let name = peer["HostName"].as_str().unwrap_or("?");
            let cur = peer["CurAddr"].as_str().unwrap_or("");
            let relay = peer["Relay"].as_str().unwrap_or("");
            return if cur.is_empty() {
                format!("{name}: DERP {relay}")
            } else {
                format!("{name}: direct")
            };
        }
    }
    if v["Self"]["TailscaleIPs"]
        .as_array()
        .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(&ip)))
    {
        return "this host".into();
    }
    "not a peer".into()
}

async fn rdp_over_ws(socket: WebSocket, ctx: Ctx, user: String, client_ip: Option<IpAddr>) -> anyhow::Result<()> {
    let (mut ws_tx, mut ws_rx) = socket.split();

    // 1. The RDCleanPath request (may span several WebSocket messages).
    let mut buf = Vec::new();
    let total = loop {
        match ws_rx.next().await {
            Some(Ok(Message::Binary(b))) => buf.extend_from_slice(&b),
            Some(Ok(_)) => continue,
            _ => anyhow::bail!("closed before the RDCleanPath request"),
        }
        match RDCleanPathPdu::detect(&buf) {
            DetectionResult::Detected { total_length, .. } if buf.len() >= total_length => {
                break total_length;
            }
            DetectionResult::Failed => anyhow::bail!("not an RDCleanPath PDU"),
            _ => {}
        }
    };
    let pdu = RDCleanPathPdu::from_der(&buf[..total]).map_err(|e| anyhow::anyhow!("RDCleanPath DER: {e}"))?;
    let leftover = buf[total..].to_vec();
    let RDCleanPathMessage::Request {
        proxy_auth,
        x224_connection_request,
        ..
    } = pdu.into_message().map_err(|e| anyhow::anyhow!("RDCleanPath: {e:?}"))?
    else {
        anyhow::bail!("unexpected RDCleanPath message");
    };

    // 2. The ticket must be one this user got from /api/ticket, unused, younger than 60 s.
    let ok = ctx
        .app
        .tickets
        .lock()
        .unwrap()
        .remove(&proxy_auth)
        .is_some_and(|(u, at)| u == user && at.elapsed() < Duration::from_secs(60));
    if !ok {
        let err = RDCleanPathPdu::new_http_error(403)
            .to_der()
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let _ = ws_tx.send(Message::Binary(err.into())).await;
        anyhow::bail!("bad or reused ticket for {user}");
    }

    // 3. Hand a byte pipe to the RDP server, the X.224 request first.
    let (server_side, mut ours) = tokio::io::duplex(256 * 1024);
    ours.write_all(x224_connection_request.as_bytes()).await?;
    ctx.app
        .conn_tx
        .send(IncomingConnection::new(server_side, TransportTls::AlreadyDone, None))
        .await
        .map_err(|_| anyhow::anyhow!("RDP server gone"))?;

    // 4. The server's X.224 confirm (one TPKT) goes back inside the RDCleanPath response.
    let mut hdr = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(15), ours.read_exact(&mut hdr)).await??;
    let len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
    let mut x224 = hdr.to_vec();
    x224.resize(len.max(4), 0);
    ours.read_exact(&mut x224[4..]).await?;
    let resp = RDCleanPathPdu::new_response("127.0.0.1:3389".into(), x224, [ctx.app.cert_der.clone()])
        .and_then(|p| p.to_der())
        .map_err(|e| anyhow::anyhow!("RDCleanPath response: {e}"))?;
    ws_tx.send(Message::Binary(resp.into())).await?;

    ctx.app.stats.connections.fetch_add(1, Relaxed);
    *ctx.app.stats.user.lock().unwrap() = user.clone();
    let path = match client_ip {
        Some(ip) => tailnet_path(ip).await,
        None => "local test listener".into(),
    };
    info!(%user, ?client_ip, %path, "RDP session over WebSocket");
    *ctx.app.stats.path.lock().unwrap() = path;

    // 5. Pump bytes both ways until either side closes.
    let (mut rd, mut wr) = tokio::io::split(ours);
    if !leftover.is_empty() {
        wr.write_all(&leftover).await?;
    }
    let up = async {
        while let Some(Ok(m)) = ws_rx.next().await {
            match m {
                Message::Binary(b) => wr.write_all(&b).await?,
                Message::Close(_) => break,
                _ => {}
            }
        }
        wr.shutdown().await?;
        anyhow::Ok(())
    };
    let down = async {
        let mut b = vec![0u8; 64 * 1024];
        loop {
            let n = rd.read(&mut b).await?;
            if n == 0 {
                break;
            }
            ws_tx.send(Message::Binary(b[..n].to_vec().into())).await?;
        }
        let _ = ws_tx.send(Message::Close(None)).await;
        anyhow::Ok(())
    };
    tokio::select! {
        r = up => r?,
        r = down => r?,
    }
    info!(%user, "RDP WebSocket closed");
    Ok(())
}
