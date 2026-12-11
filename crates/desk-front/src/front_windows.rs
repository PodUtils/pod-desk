//! The Windows front (spec §3.1, §3.5, §4.1): the serve road on loopback TCP for `tailscaled.exe` only, `/rdp`
//! as an RDCleanPath gateway to TermService (pinned), `/term` as ConPTY as `agent`, and the one-time
//! password in `desk` tickets. B1f's `lib.rs`/`server.rs` call [`serve`], [`rdp_handler`],
//! [`term_handler`] and [`desk_credentials`] behind `cfg(windows)`.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use desk_rdcleanpath::io::Counters;
use desk_term::conpty_windows::{Spawn, Terminal};
use futures_util::{SinkExt as _, StreamExt as _};
use serde::Deserialize;
use tokio::net::{TcpListener, TcpStream};

use crate::guard::Refusal;
use crate::identity::{Caller, WhoisSource};
use crate::otp_windows::Secret;
use crate::rdp_windows::WindowsDesk;
use crate::server::App;
use crate::tickets::Kind;

/// How often an open desktop or terminal re-checks its caller (spec §3.5).
const RECHECK: Duration = Duration::from_secs(60);

static DESK: OnceLock<Arc<WindowsDesk>> = OnceLock::new();

fn desk() -> Result<&'static Arc<WindowsDesk>, Refusal> {
    DESK.get().ok_or(Refusal {
        status: StatusCode::SERVICE_UNAVAILABLE,
        reason: "agent's password is not available (see the front's log)",
    })
}

/// The listener of the serve road: loopback only, and only `tailscaled.exe` on the other end.
struct TailscaledOnly {
    listener: TcpListener,
    local: SocketAddr,
    tailscaled: PathBuf,
}

impl axum::serve::Listener for TailscaledOnly {
    type Io = TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (TcpStream, SocketAddr) {
        loop {
            let (s, peer) = match self.listener.accept().await {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!(error = %e, "accept");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let (local, ts) = (self.local, self.tailscaled.clone());
            match tokio::task::spawn_blocking(move || crate::peer_windows::peer_is(peer, local, &ts)).await {
                Ok(Ok(true)) => {
                    let _ = s.set_nodelay(true);
                    return (s, peer);
                }
                Ok(Ok(false)) => tracing::warn!(%peer, "refused: the peer process is not tailscaled"),
                Ok(Err(e)) => tracing::warn!(%peer, error = %e, "refused: the peer process is unknown"),
                Err(e) => tracing::warn!(%peer, error = %e, "refused: peer check"),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}

/// Starts the Windows parts and serves until stopped.
pub async fn serve<W: WhoisSource + 'static>(app: Arc<App<W>>) -> anyhow::Result<()> {
    let addr = app
        .cfg
        .loopback
        .ok_or_else(|| anyhow::anyhow!("front.toml: `loopback` (127.0.0.1:PORT) is required on Windows"))?;
    anyhow::ensure!(
        addr.ip().is_loopback() && addr.is_ipv4(),
        "loopback must be 127.0.0.1:PORT, not {addr}"
    );
    let (user, machine) = (app.cfg.session_user.clone(), app.cfg.machine.clone());
    #[allow(deprecated)] // ring has no post-quantum group; TermService has none either.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    match tokio::task::spawn_blocking(move || WindowsDesk::start(&user, &machine, provider)).await? {
        Ok(d) => {
            d.spawn_rotation();
            // `pod-desk agent-run` (administrators): agent's per-user setup steps through the front.
            if let Err(e) = crate::agentrun_windows::spawn_server(Arc::clone(&d)) {
                tracing::error!(error = %e, "agent-run pipe not started");
            }
            let _ = DESK.set(d);
        }
        // The front still serves the page and whoami; desk and term answer 503 until a re-install.
        Err(e) => tracing::error!(error = %e, "agent's one-time password: not available"),
    }
    let listener = TcpListener::bind(addr).await?;
    let l = TailscaledOnly {
        local: listener.local_addr()?,
        listener,
        tailscaled: crate::peer_windows::default_tailscaled(),
    };
    tracing::info!(%addr, machine = %app.cfg.machine, origin = %app.cfg.origin, "front listening (serve road, loopback, tailscaled only)");
    axum::serve(l, crate::server::router(app)).await?;
    Ok(())
}

/// `user` and `password` for a `desk` ticket (the same password within its window).
pub async fn desk_credentials() -> Result<(String, Secret), Refusal> {
    let d = desk()?;
    match d.ticket_password().await {
        Ok(i) => Ok((d.user.clone(), i.password)),
        Err(e) => {
            tracing::error!(error = %e, "one-time password");
            Err(Refusal {
                status: StatusCode::SERVICE_UNAVAILABLE,
                reason: "agent's password could not be issued",
            })
        }
    }
}

/// The 60 s re-check: same login, untagged, the capability still grants this right here.
async fn allowed<W: WhoisSource>(app: &App<W>, c: &Caller, desktop: bool) -> bool {
    match app.whois.whois(c.ip).await {
        Ok(w) => {
            w.user_profile.login_name == c.login
                && !w.is_tagged()
                && w.cap(&app.cfg.cap_name).is_some_and(|v| {
                    let g = crate::identity::grant_for(v, &app.cfg.machine);
                    if desktop { g.desktop } else { g.terminal }
                })
        }
        Err(e) => {
            tracing::warn!(error = %e, "re-check whois failed; closing");
            false
        }
    }
}

async fn revoked<W: WhoisSource>(app: &App<W>, c: &Caller, desktop: bool) {
    let mut t = tokio::time::interval(RECHECK);
    t.tick().await;
    loop {
        t.tick().await;
        if !allowed(app, c, desktop).await {
            return;
        }
    }
}

/// `GET /rdp`: RDCleanPath, the ticket in its token, to TermService.
pub async fn rdp_handler<W: WhoisSource + 'static>(
    State(app): State<Arc<App<W>>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, Refusal> {
    let c = crate::server::caller(&app, &headers).await?;
    if !c.grant.desktop {
        return Err(Refusal::forbidden("no desktop right"));
    }
    let d = Arc::clone(desk()?);
    Ok(ws
        .max_message_size(16 << 20)
        .on_upgrade(move |socket| async move {
            let (tx, rx) = socket.split();
            let rx = rx
                .take_while(|m| std::future::ready(matches!(m, Ok(m) if !matches!(m, Message::Close(_)))))
                .filter_map(|m| {
                    std::future::ready(match m {
                        Ok(Message::Binary(b)) => Some(Ok(b.to_vec())),
                        _ => None,
                    })
                });
            let tx = tx
                .sink_map_err(io::Error::other)
                .with(|b: Vec<u8>| std::future::ready(Ok::<_, io::Error>(Message::Binary(b.into()))));
            let key = c.registry_key();
            let check = |r: &desk_rdcleanpath::Request| {
                if app.tickets.take(&r.token, &key, Kind::Desk, None) {
                    Ok(())
                } else {
                    Err(403)
                }
            };
            let counters = Counters::default();
            tokio::select! {
                r = d.serve(Box::pin(rx), Box::pin(tx), check, &counters) => match r {
                    Ok((_, ended)) => tracing::info!(login = %c.login, ?ended, "desktop ended"),
                    Err(e) => tracing::info!(login = %c.login, error = %e, "desktop refused or failed"),
                },
                () = revoked(&app, &c, true) => {
                    tracing::info!(login = %c.login, "desktop closed: the console capability is gone");
                    d.otp.disconnected();
                }
            }
        })
        .into_response())
}

#[derive(Deserialize)]
struct First {
    ticket: String,
    #[serde(default)]
    tab: Option<String>,
    cols: u16,
    rows: u16,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Control {
    Resize { cols: u16, rows: u16 },
    Ping,
}

/// `GET /term`: the protocol of the Linux `/term` (first text frame, binary bytes, text control), with
/// `pwsh` (or Windows PowerShell) in a pseudo console as `agent`, elevated. Not persistent in v1.
pub async fn term_handler<W: WhoisSource + 'static>(
    State(app): State<Arc<App<W>>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, Refusal> {
    let c = crate::server::caller(&app, &headers).await?;
    if !c.grant.terminal {
        return Err(Refusal::forbidden("no terminal right"));
    }
    let d = Arc::clone(desk()?);
    Ok(ws
        .max_message_size(1 << 20)
        .on_upgrade(move |socket| async move {
            let login = c.login.clone();
            if let Err(e) = term(app, d, c, socket).await {
                tracing::info!(%login, error = %e, "terminal ended");
            }
        })
        .into_response())
}

async fn close(tx: &mut futures_util::stream::SplitSink<WebSocket, Message>, code: u16, why: &'static str) {
    let _ = tx
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: why.into(),
        })))
        .await;
}

fn shell() -> String {
    let pf = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    let pwsh = std::path::Path::new(&pf).join(r"PowerShell\7\pwsh.exe");
    if pwsh.is_file() {
        format!("\"{}\" -NoLogo", pwsh.display())
    } else {
        "powershell.exe -NoLogo".into()
    }
}

async fn term<W: WhoisSource>(
    app: Arc<App<W>>,
    d: Arc<WindowsDesk>,
    c: Caller,
    socket: WebSocket,
) -> anyhow::Result<()> {
    let (mut tx, mut rx) = socket.split();
    let first = match tokio::time::timeout(Duration::from_secs(10), rx.next()).await {
        Ok(Some(Ok(Message::Text(t)))) => serde_json::from_str::<First>(&t).ok(),
        _ => None,
    };
    let Some(first) = first else {
        close(&mut tx, 4400, "first frame: {ticket,tab,cols,rows}").await;
        anyhow::bail!("no first frame");
    };
    let key = c.registry_key();
    if first.tab.as_deref().is_some_and(|t| !crate::tabs::valid_id(t)) {
        close(&mut tx, 4400, "bad tab id").await;
        anyhow::bail!("bad tab id");
    }
    if !app.tickets.take(&first.ticket, &key, Kind::Term, first.tab.as_deref()) {
        close(&mut tx, 4401, "ticket refused").await;
        anyhow::bail!("ticket refused for {}", c.login);
    }
    let Some(tab) = app.tabs.attach(&key, first.tab.as_deref(), "term") else {
        close(&mut tx, 4404, "no such tab").await;
        anyhow::bail!("no such tab");
    };
    let (cols, rows, cmd) = (first.cols, first.rows, shell());
    let d2 = Arc::clone(&d);
    let spawned = tokio::task::spawn_blocking(move || {
        d2.otp.with_current(|pw| {
            Terminal::spawn(&Spawn {
                user: Some(&d2.user),
                password: pw,
                command: &cmd,
                cols,
                rows,
                elevated: true,
                desktop: None,
            })
        })
    })
    .await?;
    let mut t = match spawned {
        Ok(t) => t,
        Err(e) => {
            close(&mut tx, 1011, "the terminal did not start").await;
            return Err(e.into());
        }
    };
    let (Some(mut out), Some(mut inp)) = (t.output(), t.input()) else {
        anyhow::bail!("terminal pipes");
    };
    let t = Arc::new(t);
    // The pipes are blocking: one thread each way.
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    std::thread::spawn(move || {
        use std::io::Read as _;
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok(n) = out.read(&mut buf) {
            if n == 0 || out_tx.blocking_send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let (in_tx, in_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        use std::io::Write as _;
        while let Ok(b) = in_rx.recv() {
            if inp.write_all(&b).is_err() {
                break;
            }
        }
    });
    tracing::info!(login = %c.login, node = %c.node, tab = %tab.id, "terminal started");
    let hello = serde_json::json!({"type": "tab", "id": tab.id, "tmux_session": tab.tmux_session});
    tx.send(Message::Text(hello.to_string().into())).await?;
    let mut recheck = tokio::time::interval(RECHECK);
    recheck.tick().await;
    let reason = loop {
        tokio::select! {
            m = rx.next() => match m {
                Some(Ok(Message::Binary(b))) => { if in_tx.send(b.to_vec()).is_err() { break "input closed"; } }
                Some(Ok(Message::Text(s))) => match serde_json::from_str::<Control>(&s) {
                    Ok(Control::Resize { cols, rows }) => { let _ = t.resize(cols, rows); }
                    Ok(Control::Ping) => tx.send(Message::Text(r#"{"type":"pong"}"#.into())).await?,
                    Err(_) => {}
                },
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break "client closed",
                Some(Ok(_)) => {}
            },
            o = out_rx.recv() => match o {
                Some(b) => tx.send(Message::Binary(b.into())).await?,
                None => { close(&mut tx, 1000, "terminal exited").await; break "terminal exited"; }
            },
            _ = recheck.tick() => {
                if !allowed(&app, &c, false).await {
                    close(&mut tx, 4403, "the console capability is gone").await;
                    break "revoked";
                }
            }
        }
    };
    tracing::info!(login = %c.login, tab = %tab.id, %reason, "terminal ended");
    // In v1 a Windows terminal does not outlive its socket: the tab goes too.
    let _ = app.tabs.remove(&key, &tab.id);
    drop(in_tx);
    // Drop closes the console and waits for the shell (blocking).
    let _ = tokio::task::spawn_blocking(move || drop(t)).await;
    Ok(())
}
