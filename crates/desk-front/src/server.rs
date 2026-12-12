//! The front's HTTP surface behind `tailscale serve` (spec §3.4). Every request passes `guard::check`
//! (origin, fetch metadata, JSON-only POSTs) and every response gets `guard::secure_headers`.
//! Every API request resolves its caller with `identity::resolve` (headers + whois + CapMap).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use axum::Router;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{delete, get, post};
use serde::Deserialize;
use tower_http::services::{ServeDir, ServeFile};

use crate::config::FrontConfig;
use crate::guard::{self, Refusal};
use crate::identity::{self, Caller, WhoisSource};
use crate::tabs::{self, Tabs};
use crate::tickets::{Desktop, Kind, Tickets};

pub struct App<W> {
    pub cfg: FrontConfig,
    pub whois: W,
    pub localapi: desk_localapi::LocalApi,
    pub tickets: Tickets,
    // Orders the hand-off and the publication of its generation. An automatic retry must
    // still match when the fd changes hands, even if its ticket predates another viewer.
    pub(crate) desktop: tokio::sync::Mutex<String>,
    pub tabs: Tabs,
    pub counters: Counters,
}

#[derive(Debug, Default)]
pub struct Counters {
    pub tickets_issued: AtomicU64,
    pub refused: AtomicU64,
}

impl<W: WhoisSource> App<W> {
    pub fn new(cfg: FrontConfig, whois: W) -> Self {
        let localapi = desk_localapi::LocalApi::new(cfg.localapi.clone());
        let tabs = Tabs::open(cfg.state_dir.join("tabs.json"));
        Self {
            desktop: tokio::sync::Mutex::new(
                std::fs::read_to_string(cfg.state_dir.join("desktop-generation"))
                    .ok()
                    .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                    .unwrap_or_default(),
            ),
            cfg,
            whois,
            localapi,
            tickets: Tickets::default(),
            tabs,
            counters: Counters::default(),
        }
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        (self.status, Json(serde_json::json!({ "error": self.reason }))).into_response()
    }
}

pub fn router<W: WhoisSource + 'static>(app: Arc<App<W>>) -> Router {
    let web: PathBuf = app.cfg.web_dir.clone();
    let api = Router::new()
        .route("/api/whoami", get(whoami::<W>))
        .route("/api/ticket", post(ticket::<W>))
        .route("/api/tabs", get(tabs_list::<W>))
        .route("/api/tabs/{id}", delete(tabs_delete::<W>))
        .route("/api/stats", get(stats::<W>))
        .route("/term", term_route::<W>())
        .route("/rdp", rdp_route::<W>())
        .route("/healthz", get(|| async { "ok" }));
    Router::new()
        .merge(api)
        .route_service("/", ServeFile::new(web.join("index.html")))
        .route_service("/index.html", ServeFile::new(web.join("index.html")))
        .nest_service("/assets", ServeDir::new(web.join("assets")))
        .fallback(|| async { (StatusCode::NOT_FOUND, "not found") })
        .layer(middleware::from_fn_with_state(Arc::clone(&app), guard_layer::<W>))
        .with_state(app)
}

async fn guard_layer<W: WhoisSource>(State(app): State<Arc<App<W>>>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let api = !guard::exempt(req.method(), &path);
    let mut resp = match guard::check(req.method(), &path, req.headers(), &app.cfg.origin) {
        Ok(()) => next.run(req).await,
        Err(r) => {
            app.counters.refused.fetch_add(1, Relaxed);
            tracing::info!(%path, reason = r.reason, "refused");
            r.into_response()
        }
    };
    guard::secure_headers(resp.headers_mut(), api);
    resp
}

pub(crate) async fn caller<W: WhoisSource>(app: &App<W>, headers: &HeaderMap) -> Result<Caller, Refusal> {
    let r = identity::resolve(headers, &app.whois, &app.cfg.cap_name, &app.cfg.machine).await;
    if let Err(e) = &r {
        app.counters.refused.fetch_add(1, Relaxed);
        tracing::info!(reason = e.reason, "caller refused");
    }
    r
}

pub(crate) async fn road_of<W>(app: &App<W>, ip: std::net::IpAddr) -> &'static str {
    match app.localapi.status().await {
        Ok(st) => st
            .peer_by_ip(ip)
            .map(|p| p.road(&app.cfg.private_derp_regions).as_str())
            .unwrap_or("unknown"),
        Err(_) => "unknown",
    }
}

async fn whoami<W: WhoisSource>(State(app): State<Arc<App<W>>>, headers: HeaderMap) -> Result<Response, Refusal> {
    let c = caller(&app, &headers).await?;
    let road = road_of(&app, c.ip).await;
    Ok(Json(serde_json::json!({
        "login": c.login,
        "name": c.name,
        "caps": c.grant,
        "road": road,
        "rtt_ms": null,
        "machine": app.cfg.machine,
        "audience": app.cfg.audience,
        "desktop_generation": if cfg!(target_os = "linux") && c.grant.desktop {
            Some(app.desktop.lock().await.clone())
        } else { None },
        "os": std::env::consts::OS,
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TicketReq {
    kind: Kind,
    #[serde(default)]
    tab: Option<String>,
    #[serde(default)]
    resume: Option<String>,
}

async fn ticket<W: WhoisSource>(
    State(app): State<Arc<App<W>>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, Refusal> {
    let c = caller(&app, &headers).await?;
    let Ok(req) = serde_json::from_slice::<TicketReq>(&body) else {
        return Err(Refusal {
            status: StatusCode::BAD_REQUEST,
            reason: "body: {\"kind\":\"desk|term\",\"tab\":\"ID?\"}",
        });
    };
    match req.kind {
        Kind::Desk if !c.grant.desktop => return Err(Refusal::forbidden("no desktop right")),
        Kind::Term if !c.grant.terminal => return Err(Refusal::forbidden("no terminal right")),
        _ => {}
    }
    if let Some(t) = &req.tab
        && !tabs::valid_id(t)
    {
        return Err(Refusal {
            status: StatusCode::BAD_REQUEST,
            reason: "bad tab id",
        });
    }
    let desktop = if req.kind == Kind::Desk && cfg!(target_os = "linux") {
        Desktop {
            generation: format!("{:032x}", rand::random::<u128>()),
            resume: req.resume,
        }
    } else if req.resume.is_some() {
        return Err(Refusal {
            status: StatusCode::BAD_REQUEST,
            reason: "unexpected resume",
        });
    } else {
        Desktop::default()
    };
    if desktop.resume.is_some() && !desktop.permits(&app.desktop.lock().await) {
        return Err(Refusal {
            status: StatusCode::CONFLICT,
            reason: "desktop superseded",
        });
    }
    let key = c.registry_key();
    // Windows: a desk ticket carries agent's one-time password (spec §3.4), fetched before the ticket exists.
    #[cfg(windows)]
    let creds = match req.kind {
        Kind::Desk => Some(crate::front_windows::desk_credentials().await?),
        Kind::Term => None,
    };
    let Some((t, exp)) = app.tickets.issue_for(&key, req.kind, req.tab.clone(), desktop.clone()) else {
        return Err(Refusal {
            status: StatusCode::TOO_MANY_REQUESTS,
            reason: "too many live tickets",
        });
    };
    app.counters.tickets_issued.fetch_add(1, Relaxed);
    tracing::info!(login = %c.login, node = %c.node, kind = ?req.kind, tab = ?req.tab, "ticket issued");
    #[cfg(windows)]
    if let Some((user, password)) = creds {
        return Ok(Json(
            serde_json::json!({ "ticket": t, "expires": exp, "user": user, "password": password.as_str() }),
        )
        .into_response());
    }
    let mut response = serde_json::json!({ "ticket": t, "expires": exp });
    if cfg!(target_os = "linux") && req.kind == Kind::Desk {
        response["desktop_generation"] = desktop.generation.into();
    }
    Ok(Json(response).into_response())
}

async fn tabs_list<W: WhoisSource>(State(app): State<Arc<App<W>>>, headers: HeaderMap) -> Result<Response, Refusal> {
    let c = caller(&app, &headers).await?;
    Ok(Json(app.tabs.list(&c.registry_key())).into_response())
}

#[derive(Deserialize, Default)]
struct DeleteQuery {
    #[serde(default)]
    kill: Option<u8>,
}

async fn tabs_delete<W: WhoisSource>(
    State(app): State<Arc<App<W>>>,
    Path(id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<DeleteQuery>,
    headers: HeaderMap,
) -> Result<Response, Refusal> {
    let c = caller(&app, &headers).await?;
    if !tabs::valid_id(&id) {
        return Err(Refusal {
            status: StatusCode::BAD_REQUEST,
            reason: "bad tab id",
        });
    }
    match app.tabs.remove(&c.registry_key(), &id) {
        Some(tab) => {
            #[cfg(target_os = "linux")]
            if q.kill == Some(1)
                && let Ok(t) = desk_term::tmux::Tmux::new(&app.cfg.session_user)
            {
                let _ = t.kill_session(&tab.tmux_session).await;
            }
            #[cfg(not(target_os = "linux"))]
            let _ = q.kill;
            tracing::info!(login = %c.login, tab = %tab.id, kill = ?q.kill, "tab closed");
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        None => Err(Refusal {
            status: StatusCode::NOT_FOUND,
            reason: "no such tab",
        }),
    }
}

async fn stats<W: WhoisSource>(State(app): State<Arc<App<W>>>, headers: HeaderMap) -> Result<Response, Refusal> {
    let _c = caller(&app, &headers).await?;
    Ok(Json(serde_json::json!({
        "tickets_issued": app.counters.tickets_issued.load(Relaxed),
        "refused": app.counters.refused.load(Relaxed),
        "live_tickets": app.tickets.live(),
    }))
    .into_response())
}

#[cfg(target_os = "linux")]
fn rdp_route<W: WhoisSource + 'static>() -> axum::routing::MethodRouter<Arc<App<W>>> {
    get(crate::rdp::handler::<W>)
}
#[cfg(windows)]
fn rdp_route<W: WhoisSource + 'static>() -> axum::routing::MethodRouter<Arc<App<W>>> {
    get(crate::front_windows::rdp_handler::<W>)
}
#[cfg(not(any(target_os = "linux", windows)))]
fn rdp_route<W: WhoisSource + 'static>() -> axum::routing::MethodRouter<Arc<App<W>>> {
    get(not_yet)
}

#[cfg(target_os = "linux")]
fn term_route<W: WhoisSource + 'static>() -> axum::routing::MethodRouter<Arc<App<W>>> {
    get(crate::term::handler::<W>)
}
#[cfg(windows)]
fn term_route<W: WhoisSource + 'static>() -> axum::routing::MethodRouter<Arc<App<W>>> {
    get(crate::front_windows::term_handler::<W>)
}
#[cfg(not(any(target_os = "linux", windows)))]
fn term_route<W: WhoisSource + 'static>() -> axum::routing::MethodRouter<Arc<App<W>>> {
    get(not_yet)
}

#[cfg(not(any(target_os = "linux", windows)))]
async fn not_yet() -> Response {
    (StatusCode::NOT_IMPLEMENTED, "not built yet (M2)").into_response()
}
