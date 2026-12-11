//! Cross-site and framing rules (spec §3.5). serve attaches the caller's identity to every request from
//! the caller's device, whatever page sent it, and every machine under the tailnet's `ts.net` name is
//! same-site with every other one. So, on every endpoint except `GET /` and `GET /assets/*`:
//! - an `Origin` header that is present and not exactly the configured origin: 403;
//! - a `Sec-Fetch-Site` header that is present and not `same-origin`: 403;
//! - a `POST` must carry `Content-Type: application/json`;
//! - a WebSocket upgrade must carry the exact `Origin` (browsers always send it);
//! - no CORS headers, never relaxed to same-site.
//!
//! A `Tailscale-Funnel-Request` header is refused everywhere. Every response carries
//! `Content-Security-Policy: frame-ancestors 'none'` and `X-Frame-Options: DENY`. Cookies are never read.

use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub status: StatusCode,
    pub reason: &'static str,
}

impl Refusal {
    pub const fn forbidden(reason: &'static str) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            reason,
        }
    }
}

/// The page and its static assets: the only requests exempt from the origin rule.
pub fn exempt(method: &Method, path: &str) -> bool {
    (method == Method::GET || method == Method::HEAD)
        && (path == "/" || path == "/index.html" || path.starts_with("/assets/"))
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

fn is_json(headers: &HeaderMap) -> bool {
    let Some(ct) = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let media = ct.split(';').next().unwrap_or_default().trim();
    media.eq_ignore_ascii_case("application/json")
}

/// The request-side rules. `origin` is front.toml's `origin` (exact, lower case).
pub fn check(method: &Method, path: &str, headers: &HeaderMap, origin: &str) -> Result<(), Refusal> {
    if headers.contains_key("tailscale-funnel-request") {
        return Err(Refusal::forbidden("funnel requests are refused"));
    }
    if exempt(method, path) {
        return Ok(());
    }
    // More than one Origin or Sec-Fetch-Site header: refuse rather than pick one.
    if headers.get_all(header::ORIGIN).iter().count() > 1 || headers.get_all("sec-fetch-site").iter().count() > 1 {
        return Err(Refusal::forbidden("repeated Origin or Sec-Fetch-Site"));
    }
    let req_origin = headers.get(header::ORIGIN).map(|v| v.as_bytes());
    if let Some(o) = req_origin
        && o != origin.as_bytes()
    {
        return Err(Refusal::forbidden("cross-origin request"));
    }
    if let Some(site) = headers.get("sec-fetch-site")
        && site.as_bytes() != b"same-origin"
    {
        return Err(Refusal::forbidden("Sec-Fetch-Site is not same-origin"));
    }
    if is_websocket_upgrade(headers) && req_origin.is_none() {
        return Err(Refusal::forbidden("WebSocket upgrade without Origin"));
    }
    if method == Method::POST && !is_json(headers) {
        return Err(Refusal {
            status: StatusCode::UNSUPPORTED_MEDIA_TYPE,
            reason: "POST must be application/json",
        });
    }
    Ok(())
}

/// Headers on every response of the front (and of the relay).
pub fn secure_headers(h: &mut HeaderMap, api: bool) {
    let set = |h: &mut HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(
        h,
        "content-security-policy",
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; \
         connect-src 'self'; img-src 'self' data: blob:; worker-src 'self' blob:; font-src 'self'; \
         frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'none'",
    );
    set(h, "x-frame-options", "DENY");
    set(h, "x-content-type-options", "nosniff");
    set(h, "referrer-policy", "no-referrer");
    set(h, "cross-origin-opener-policy", "same-origin");
    set(h, "cross-origin-resource-policy", "same-origin");
    if api {
        set(h, "cache-control", "no-store");
    }
    // Never CORS, never a cookie.
    h.remove(header::ACCESS_CONTROL_ALLOW_ORIGIN);
    h.remove(header::ACCESS_CONTROL_ALLOW_CREDENTIALS);
    h.remove(header::SET_COOKIE);
}

#[cfg(test)]
mod tests {
    use super::*;

    const O: &str = "https://m1.example.ts.net";

    fn h(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.append(*k, HeaderValue::from_str(v).unwrap());
        }
        m
    }

    #[test]
    fn page_is_exempt_api_is_not() {
        let evil = h(&[
            ("origin", "https://other.example.ts.net"),
            ("sec-fetch-site", "same-site"),
        ]);
        assert!(check(&Method::GET, "/", &evil, O).is_ok());
        assert!(check(&Method::GET, "/assets/app.js", &evil, O).is_ok());
        assert!(check(&Method::GET, "/api/whoami", &evil, O).is_err());
        assert!(check(&Method::GET, "/api/tabs", &evil, O).is_err());
    }

    #[test]
    fn origin_exact() {
        for bad in [
            "https://other.example.ts.net",
            "https://m1.example.ts.net:443",
            "http://m1.example.ts.net",
            "null",
            "https://M1.example.ts.net",
            "https://m1.example.ts.net.evil.com",
        ] {
            let r = check(&Method::GET, "/api/whoami", &h(&[("origin", bad)]), O);
            assert_eq!(r.unwrap_err().status, StatusCode::FORBIDDEN, "{bad}");
        }
        assert!(check(&Method::GET, "/api/whoami", &h(&[("origin", O)]), O).is_ok());
        // No Origin on a plain GET (top-level navigation, non-browser client): allowed.
        assert!(check(&Method::GET, "/api/whoami", &h(&[]), O).is_ok());
        assert!(check(&Method::GET, "/api/whoami", &h(&[("origin", O), ("origin", O)]), O).is_err());
    }

    #[test]
    fn sec_fetch_site() {
        for bad in ["same-site", "cross-site", "none"] {
            assert!(
                check(&Method::GET, "/api/stats", &h(&[("sec-fetch-site", bad)]), O).is_err(),
                "{bad}"
            );
        }
        assert!(check(&Method::GET, "/api/stats", &h(&[("sec-fetch-site", "same-origin")]), O).is_ok());
    }

    #[test]
    fn post_json_only() {
        let ok = h(&[("origin", O), ("content-type", "application/json; charset=utf-8")]);
        assert!(check(&Method::POST, "/api/ticket", &ok, O).is_ok());
        for ct in [
            "text/plain",
            "application/x-www-form-urlencoded",
            "multipart/form-data; boundary=x",
            "application/jsonx",
        ] {
            let r = check(
                &Method::POST,
                "/api/ticket",
                &h(&[("origin", O), ("content-type", ct)]),
                O,
            );
            assert_eq!(r.unwrap_err().status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{ct}");
        }
        assert!(check(&Method::POST, "/api/ticket", &h(&[("origin", O)]), O).is_err());
    }

    #[test]
    fn websocket_needs_exact_origin() {
        let up = |o: Option<&str>| {
            let mut m = h(&[("upgrade", "websocket"), ("connection", "upgrade")]);
            if let Some(o) = o {
                m.insert("origin", HeaderValue::from_str(o).unwrap());
            }
            check(&Method::GET, "/term", &m, O)
        };
        assert!(up(Some(O)).is_ok());
        assert!(up(None).is_err());
        assert!(up(Some("https://other.example.ts.net")).is_err());
    }

    #[test]
    fn funnel_refused_everywhere() {
        let f = h(&[("tailscale-funnel-request", "?1")]);
        assert!(check(&Method::GET, "/", &f, O).is_err());
        assert!(check(&Method::GET, "/api/whoami", &f, O).is_err());
    }

    #[test]
    fn response_headers() {
        let mut m = HeaderMap::new();
        m.insert("set-cookie", HeaderValue::from_static("a=b"));
        m.insert("access-control-allow-origin", HeaderValue::from_static("*"));
        secure_headers(&mut m, true);
        assert!(
            m["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'none'")
        );
        assert_eq!(m["x-frame-options"], "DENY");
        let csp = m["content-security-policy"].to_str().unwrap();
        assert!(csp.contains("default-src 'self'") && csp.contains("script-src 'self' 'wasm-unsafe-eval'"));
        assert!(!csp.contains("unsafe-inline';") || !csp.contains("script-src 'self' 'unsafe-inline'"));
        assert!(!m.contains_key("set-cookie"));
        assert!(!m.contains_key("access-control-allow-origin"));
        assert_eq!(m["cache-control"], "no-store");
    }
}
