//! `/term` (spec §3.4, §4.1): a WebSocket to a tmux session of the session user, through a PTY.
//!
//! The upgrade has passed the guard (exact Origin) and identity (headers + whois + CapMap, `terminal: true`).
//! The first text frame is `{"ticket","tab","cols","rows"}` (within 10 s); the ticket must be a single-use
//! `term` ticket of the same caller and tab. Then binary frames are terminal bytes both ways and text frames
//! are control: `{"type":"resize","cols","rows"}`, `{"type":"ping"}` (answered `{"type":"pong"}`). The front
//! sends `{"type":"tab","id","tmux_session"}` once attached. The caller's right is checked again every 60 s
//! (whois); when it is gone the socket closes with code 4403.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use desk_term::tmux::Tmux;
use futures_util::{SinkExt as _, StreamExt as _};
use serde::Deserialize;

use crate::guard::Refusal;
use crate::identity::{Caller, WhoisSource};
use crate::server::App;
use crate::tickets::Kind;

pub const RECHECK: Duration = Duration::from_secs(60);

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

pub async fn handler<W: WhoisSource + 'static>(
    State(app): State<Arc<App<W>>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, Refusal> {
    let c = crate::server::caller(&app, &headers).await?;
    if !c.grant.terminal {
        return Err(Refusal::forbidden("no terminal right"));
    }
    Ok(ws
        .max_message_size(1 << 20)
        .on_upgrade(move |socket| async move {
            let login = c.login.clone();
            if let Err(e) = run(app, c, socket).await {
                tracing::info!(%login, error = %e, "terminal ended");
            }
        })
        .into_response())
}

async fn close(ws: &mut futures_util::stream::SplitSink<WebSocket, Message>, code: u16, why: &'static str) {
    let _ = ws
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: why.into(),
        })))
        .await;
}

async fn run<W: WhoisSource>(app: Arc<App<W>>, c: Caller, socket: WebSocket) -> anyhow::Result<()> {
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
    if let Some(t) = &first.tab
        && !crate::tabs::valid_id(t)
    {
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
    let tmux = Tmux::new(&app.cfg.session_user)?;
    match tmux.ensure_server().await {
        Ok(desk_term::tmux::Started::Fallback) => tracing::warn!("tmux server started by the fallback unit (drift)"),
        Ok(_) => {}
        Err(e) => {
            close(&mut tx, 1011, "tmux server did not start").await;
            return Err(e.into());
        }
    }
    let pty = desk_term::Pty::spawn(&tmux.attach_argv(&tab.tmux_session), first.cols, first.rows)?;
    let (pr, pw) = (pty.reader(), pty.writer());
    tracing::info!(login = %c.login, node = %c.node, tab = %tab.id, "terminal attached");
    let hello = serde_json::json!({"type": "tab", "id": tab.id, "tmux_session": tab.tmux_session});
    tx.send(Message::Text(hello.to_string().into())).await?;

    let mut recheck = tokio::time::interval(RECHECK);
    recheck.tick().await;
    let mut buf = vec![0u8; 64 * 1024];
    let reason = loop {
        tokio::select! {
            m = rx.next() => match m {
                Some(Ok(Message::Binary(b))) => pw.write_all(&b).await?,
                Some(Ok(Message::Text(t))) => match serde_json::from_str::<Control>(&t) {
                    Ok(Control::Resize { cols, rows }) => { let _ = pty.resize(cols, rows); }
                    Ok(Control::Ping) => tx.send(Message::Text(r#"{"type":"pong"}"#.into())).await?,
                    Err(_) => {}
                },
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break "client closed",
                Some(Ok(_)) => {}
            },
            n = pr.read(&mut buf) => match n {
                Ok(0) | Err(_) => { close(&mut tx, 1000, "terminal exited").await; break "pty closed"; }
                Ok(n) => tx.send(Message::Binary(buf[..n].to_vec().into())).await?,
            },
            _ = recheck.tick() => {
                if !still_allowed(&app, &c).await {
                    close(&mut tx, 4403, "the console capability is gone").await;
                    break "revoked";
                }
            }
        }
    };
    tracing::info!(login = %c.login, tab = %tab.id, %reason, "terminal detached");
    pty.close().await;
    Ok(())
}

/// The 60 s re-check (spec §3.5): same login, untagged, the capability still grants the terminal here.
pub async fn still_allowed<W: WhoisSource>(app: &App<W>, c: &Caller) -> bool {
    still_allowed_kind(app, c, false).await
}

/// The same for the terminal (`desktop` false) or the desktop (`desktop` true).
pub async fn still_allowed_kind<W: WhoisSource>(app: &App<W>, c: &Caller, desktop: bool) -> bool {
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
