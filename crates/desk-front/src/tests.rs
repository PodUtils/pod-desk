//! Router-level tests: the §3.5 rules end to end through the HTTP surface (the in-process half of T6/T8).

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

use crate::config::FrontConfig;
use crate::identity::tests::{Table, table};
use crate::server::{App, router};

const ORIGIN: &str = "https://m1.example.ts.net";

fn app() -> Arc<App<Table>> {
    let dir = std::env::temp_dir().join(format!(
        "pd-front-test-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(dir.join("web/assets")).unwrap();
    std::fs::write(dir.join("web/index.html"), "<!doctype html><title>pod-desk</title>").unwrap();
    std::fs::write(dir.join("web/assets/app.js"), "// app").unwrap();
    let cfg = FrontConfig::parse(&format!(
        "machine = \"m1\"\norigin = \"{ORIGIN}\"\nweb_dir = '{}'\nstate_dir = '{}'\nlocalapi = '{}'\n",
        dir.join("web").display(),
        dir.display(),
        dir.join("no-tailscaled").display()
    ))
    .unwrap();
    Arc::new(App::new(cfg, table()))
}

fn req(method: &str, path: &str, hdrs: &[(&str, &str)], body: &str) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(path);
    for (k, v) in hdrs {
        b = b.header(*k, *v);
    }
    b.body(Body::from(body.to_string())).unwrap()
}

const OP: [(&str, &str); 2] = [
    ("tailscale-user-login", "op@example.com"),
    ("x-forwarded-for", "100.64.0.1"),
];

async fn send(app: &Arc<App<Table>>, r: Request<Body>) -> (StatusCode, axum::http::HeaderMap, String) {
    let resp = router(Arc::clone(app)).oneshot(r).await.unwrap();
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    (
        parts.status,
        parts.headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn with(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    let mut v = OP.to_vec();
    v.extend_from_slice(extra);
    v
}

#[tokio::test]
async fn page_and_assets_with_frame_headers() {
    let a = app();
    let (s, h, body) = send(&a, req("GET", "/", &[("origin", "https://evil.example")], "")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("pod-desk"));
    assert_eq!(h["x-frame-options"], "DENY");
    assert!(
        h["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'")
    );
    let (s, _, _) = send(&a, req("GET", "/assets/app.js", &[], "")).await;
    assert_eq!(s, StatusCode::OK);
    let (s, h, _) = send(&a, req("GET", "/nope", &[], "")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(h["x-frame-options"], "DENY");
}

#[tokio::test]
async fn operator_gets_ticket_same_origin() {
    let a = app();
    let h = with(&[
        ("origin", ORIGIN),
        ("sec-fetch-site", "same-origin"),
        ("content-type", "application/json"),
    ]);
    let (s, _, body) = send(&a, req("POST", "/api/ticket", &h, r#"{"kind":"term"}"#)).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ticket"].as_str().unwrap().len(), 43);
    assert_eq!(a.counters.tickets_issued.load(Relaxed), 1);
}

#[tokio::test]
async fn cross_site_attempts_issue_no_ticket() {
    let a = app();
    let attempts: Vec<Vec<(&str, &str)>> = vec![
        // a form POST from another machine's page
        with(&[
            ("origin", "https://other.example.ts.net"),
            ("sec-fetch-site", "same-site"),
            ("content-type", "application/x-www-form-urlencoded"),
        ]),
        // a text/plain "simple" POST
        with(&[
            ("origin", "https://other.example.ts.net"),
            ("content-type", "text/plain"),
        ]),
        // fetch with JSON from the internet (preflight never answered; the request itself refused)
        with(&[
            ("origin", "https://evil.example"),
            ("sec-fetch-site", "cross-site"),
            ("content-type", "application/json"),
        ]),
        // same-site sub-domain without Origin but with fetch metadata
        with(&[("sec-fetch-site", "same-site"), ("content-type", "application/json")]),
        // right origin, wrong content type
        with(&[("origin", ORIGIN), ("content-type", "text/plain")]),
    ];
    for h in attempts {
        let (s, _, _) = send(&a, req("POST", "/api/ticket", &h, r#"{"kind":"term"}"#)).await;
        assert!(
            s == StatusCode::FORBIDDEN || s == StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{h:?} -> {s}"
        );
    }
    assert_eq!(a.counters.tickets_issued.load(Relaxed), 0);
}

#[tokio::test]
async fn websocket_upgrades_need_exact_origin() {
    let a = app();
    for (path, origin) in [
        ("/term", "https://other.example.ts.net"),
        ("/rdp", "https://evil.example"),
    ] {
        let h = with(&[
            ("origin", origin),
            ("upgrade", "websocket"),
            ("connection", "upgrade"),
            ("sec-websocket-version", "13"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ]);
        let (s, _, _) = send(&a, req("GET", path, &h, "")).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{path}");
    }
}

#[tokio::test]
async fn identity_refusals_through_the_router() {
    let a = app();
    let json = [("origin", ORIGIN), ("content-type", "application/json")];
    let cases: Vec<Vec<(&str, &str)>> = vec![
        // tagged device (serve sends it no login header)
        vec![("x-forwarded-for", "100.64.0.2")],
        // a forged login: whois says otherwise
        vec![
            ("tailscale-user-login", "op@example.com"),
            ("x-forwarded-for", "100.64.0.3"),
        ],
        // member without the capability
        vec![
            ("tailscale-user-login", "member@example.com"),
            ("x-forwarded-for", "100.64.0.3"),
        ],
        // capability for another machine
        vec![
            ("tailscale-user-login", "sharee@other.com"),
            ("x-forwarded-for", "100.64.0.4"),
        ],
        // funnel
        vec![
            ("tailscale-funnel-request", "?1"),
            ("tailscale-user-login", "op@example.com"),
            ("x-forwarded-for", "100.64.0.1"),
        ],
    ];
    for mut h in cases {
        h.extend_from_slice(&json);
        let (s, _, _) = send(&a, req("POST", "/api/ticket", &h, r#"{"kind":"desk"}"#)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{h:?}");
        let (s, _, _) = send(&a, req("GET", "/api/whoami", &h, "")).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{h:?}");
    }
    assert_eq!(a.counters.tickets_issued.load(Relaxed), 0);
}

#[tokio::test]
async fn terminal_only_grant_gets_no_desk_ticket() {
    let a = app();
    let h = [
        ("tailscale-user-login", "t@example.com"),
        ("x-forwarded-for", "100.64.0.5"),
        ("origin", ORIGIN),
        ("content-type", "application/json"),
    ];
    let (s, _, _) = send(&a, req("POST", "/api/ticket", &h, r#"{"kind":"desk"}"#)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = send(&a, req("POST", "/api/ticket", &h, r#"{"kind":"term"}"#)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(&a, req("POST", "/api/ticket", &h, r#"{"kind":"term","tab":"../x"}"#)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = send(&a, req("POST", "/api/ticket", &h, r#"{"kind":"term","extra":1}"#)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn whoami_and_tabs() {
    let a = app();
    let (s, h, body) = send(&a, req("GET", "/api/whoami", &OP, "")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["cache-control"], "no-store");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["login"], "op@example.com");
    assert_eq!(v["caps"]["desktop"], true);
    assert_eq!(v["machine"], "m1");
    assert_eq!(v["audience"], "shared", "no audience in front.toml: the safe side");
    let tab = a.tabs.attach("tailnet:op@example.com", None, "term").unwrap();
    let (_, _, body) = send(&a, req("GET", "/api/tabs", &OP, "")).await;
    assert!(body.contains(&tab.id));
    let other = [
        ("tailscale-user-login", "t@example.com"),
        ("x-forwarded-for", "100.64.0.5"),
    ];
    let (_, _, body) = send(&a, req("GET", "/api/tabs", &other, "")).await;
    assert_eq!(body, "[]");
    let del = with(&[("origin", ORIGIN)]);
    let path = format!("/api/tabs/{}", tab.id);
    let (s, _, _) = send(&a, req("DELETE", &path, &other, "")).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "another login cannot close it");
    let (s, _, _) = send(&a, req("DELETE", &path, &del, "")).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn cookies_are_ignored_and_never_set() {
    let a = app();
    let h = with(&[("cookie", "session=forged; login=admin")]);
    let (s, hdrs, _) = send(&a, req("GET", "/api/whoami", &h, "")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!hdrs.contains_key("set-cookie"));
    // a cookie alone is no identity
    let (s, _, _) = send(&a, req("GET", "/api/whoami", &[("cookie", "login=op@example.com")], "")).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

// Exercise the same axum listener as the front. Router-only requests cannot test the
// hyper-util upgrade wrapper or preservation of bytes pipelined with the HTTP headers.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn desktop_upgrade_preserves_the_socket_and_buffered_ping() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let app = app();
    let dir = app.cfg.state_dir.clone();
    let path = dir.join("front.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router(app)).await.unwrap() });
    let mut stream = tokio::net::UnixStream::connect(path).await.unwrap();
    let request = format!(
        "GET /rdp HTTP/1.1\r\nHost: m1.example.ts.net\r\nOrigin: {ORIGIN}\r\n\
         Tailscale-User-Login: op@example.com\r\nX-Forwarded-For: 100.64.0.1\r\n\
         Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    let ping = [0x89, 0x81, 1, 2, 3, 4, b'x' ^ 1];
    stream.write_all(&[request.as_bytes(), &ping].concat()).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while !response.ends_with(&[0x8a, 1, b'x']) {
            response.push(stream.read_u8().await.unwrap());
        }
    })
    .await
    .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 101 "));
    server.abort();
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn only_the_latest_desktop_can_resume() {
    let a = app();
    let headers = with(&[("origin", ORIGIN), ("content-type", "application/json")]);
    let issue = |body| req("POST", "/api/ticket", &headers, body);
    let body = r#"{"kind":"desk","resume":""}"#;
    let (status, _, json) = send(&a, issue(body)).await;
    assert_eq!(status, StatusCode::OK);
    let response: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(response["desktop_generation"].as_str().unwrap().len(), 32);
    // Issuance alone cannot preempt. Simulate a later viewer attaching before the first
    // one's upgrade. Its once-valid retry must fail at the second check.
    assert!(a.desktop.lock().await.is_empty());
    let next = "abcd".repeat(8);
    *a.desktop.lock().await = next.clone();
    let claim = a
        .tickets
        .consume(
            response["ticket"].as_str().unwrap(),
            "tailnet:op@example.com",
            crate::tickets::Kind::Desk,
            None,
        )
        .unwrap();
    assert!(!claim.permits(&next));
    assert_eq!(send(&a, issue(body)).await.0, StatusCode::CONFLICT);
    assert_eq!(a.counters.tickets_issued.load(Relaxed), 1);
    let fresh = serde_json::json!({"kind":"desk","resume":next});
    let fresh = fresh.to_string();
    assert_eq!(send(&a, issue(&fresh)).await.0, StatusCode::OK);
    assert_eq!(send(&a, issue(r#"{"kind":"desk"}"#)).await.0, StatusCode::OK);
}
