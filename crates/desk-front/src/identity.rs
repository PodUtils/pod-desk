//! Who is calling, and what may they do (spec §3.5, §4.2).
//!
//! Identity is serve's `Tailscale-User-Login`, trusted only because it came over the front's socket, and
//! confirmed by LocalAPI `whois(X-Forwarded-For)`: the same `UserProfile.LoginName` and no `Node.Tags`.
//! whois's top-level CapMap is the authority for rights: the capability `cap_name` (front.toml) with values
//! `{"machines": ["*"|NAME], "terminal": bool, "desktop": bool}`. No capability: 403, even for a logged-in
//! user. There is no login allow-list anywhere. Tagged devices never get a session.

use std::future::Future;
use std::net::IpAddr;

use axum::http::HeaderMap;
use desk_localapi::WhoIs;
use serde::Serialize;

use crate::guard::Refusal;

/// What a caller may open on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
pub struct Grant {
    pub terminal: bool,
    pub desktop: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Caller {
    /// The tailnet login (a sharee's login on its own tailnet).
    pub login: String,
    /// Display name (decoded), for the page only.
    pub name: String,
    #[serde(skip)]
    pub ip: IpAddr,
    /// The caller's node (whois `Node.Name`), for logs.
    pub node: String,
    pub grant: Grant,
}

impl Caller {
    /// The tab registry key on the serve road (spec §4.1).
    pub fn registry_key(&self) -> String {
        format!("tailnet:{}", self.login)
    }
}

/// A whois lookup (LocalAPI in production; a table in tests).
pub trait WhoisSource: Send + Sync {
    fn whois(&self, ip: IpAddr) -> impl Future<Output = Result<WhoIs, String>> + Send;
}

impl WhoisSource for desk_localapi::LocalApi {
    async fn whois(&self, ip: IpAddr) -> Result<WhoIs, String> {
        desk_localapi::LocalApi::whois(self, ip)
            .await
            .map_err(|e| e.to_string())
    }
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut it = h.get_all(name).iter();
    let first = it.next()?;
    if it.next().is_some() {
        return None; // repeated identity headers are never trusted
    }
    first.to_str().ok().map(str::trim).filter(|s| !s.is_empty())
}

/// The grant for `machine` from the capability's values (one per matching policy grant, OR-merged).
pub fn grant_for(values: &[serde_json::Value], machine: &str) -> Grant {
    let mut g = Grant::default();
    for v in values {
        let names = v.get("machines").and_then(|m| m.as_array());
        let matches = names.is_some_and(|a| a.iter().any(|n| n.as_str() == Some("*") || n.as_str() == Some(machine)));
        if !matches {
            continue;
        }
        g.terminal |= v.get("terminal").and_then(|b| b.as_bool()).unwrap_or(false);
        g.desktop |= v.get("desktop").and_then(|b| b.as_bool()).unwrap_or(false);
    }
    g
}

/// Resolves the caller of a request that came through serve. Every refusal is a 403 with a short reason.
pub async fn resolve<W: WhoisSource>(
    headers: &HeaderMap,
    whois: &W,
    cap_name: &str,
    machine: &str,
) -> Result<Caller, Refusal> {
    if headers.contains_key("tailscale-funnel-request") {
        return Err(Refusal::forbidden("funnel requests are refused"));
    }
    let Some(login_h) = header(headers, "tailscale-user-login") else {
        // Tagged devices, local callers and funnel get no login header from serve.
        return Err(Refusal::forbidden(
            "no tailnet user login (tagged devices never get a session)",
        ));
    };
    let login_h = decode_rfc2047(login_h);
    let ip: IpAddr = header(headers, "x-forwarded-for")
        .and_then(|v| v.parse().ok())
        .ok_or(Refusal::forbidden("no caller address"))?;
    let w = whois.whois(ip).await.map_err(|e| {
        tracing::warn!(%ip, error = %e, "whois failed");
        Refusal::forbidden("whois failed")
    })?;
    if w.user_profile.login_name != login_h {
        tracing::warn!(%ip, header = %login_h, whois = %w.user_profile.login_name, "login header does not match whois");
        return Err(Refusal::forbidden("login does not match whois"));
    }
    if w.is_tagged() {
        return Err(Refusal::forbidden("tagged devices never get a session"));
    }
    let Some(values) = w.cap(cap_name) else {
        return Err(Refusal::forbidden("no console capability"));
    };
    let grant = grant_for(values, machine);
    if !grant.terminal && !grant.desktop {
        return Err(Refusal::forbidden("the console capability does not cover this machine"));
    }
    let name = header(headers, "tailscale-user-name")
        .map(decode_rfc2047)
        .unwrap_or_default();
    Ok(Caller {
        login: login_h,
        name,
        ip,
        node: w.node.name.trim_end_matches('.').to_string(),
        grant,
    })
}

/// serve Q-encodes non-ASCII logins and names (`=?utf-8?q?...?=`, RFC 2047).
pub fn decode_rfc2047(s: &str) -> String {
    let Some(rest) = s.strip_prefix("=?utf-8?q?").or_else(|| s.strip_prefix("=?UTF-8?Q?")) else {
        return s.to_string();
    };
    let Some(body) = rest.strip_suffix("?=") else {
        return s.to_string();
    };
    let b = body.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'_' => out.push(b' '),
            b'=' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                match hex {
                    Some(v) => {
                        out.push(v);
                        i += 2;
                    }
                    None => out.push(b'='),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;

    use axum::http::HeaderValue;

    use super::*;

    pub struct Table(pub HashMap<IpAddr, WhoIs>);

    impl WhoisSource for Table {
        async fn whois(&self, ip: IpAddr) -> Result<WhoIs, String> {
            self.0.get(&ip).cloned().ok_or_else(|| "peer not found".to_string())
        }
    }

    pub fn whois_json(login: &str, tags: Option<&[&str]>, cap: Option<serde_json::Value>) -> WhoIs {
        serde_json::from_value(serde_json::json!({
            "Node": {"Name": "pc.example.ts.net.", "Tags": tags},
            "UserProfile": {"LoginName": login, "DisplayName": "X"},
            "CapMap": cap.map(|c| serde_json::json!({"ajam.dev/cap/console": [c]})),
        }))
        .unwrap()
    }

    pub fn table() -> Table {
        let mut m = HashMap::new();
        let all = serde_json::json!({"machines": ["*"], "terminal": true, "desktop": true});
        m.insert(
            "100.64.0.1".parse().unwrap(),
            whois_json("op@example.com", None, Some(all.clone())),
        );
        m.insert(
            "100.64.0.2".parse().unwrap(),
            whois_json("tagged-devices", Some(&["tag:w"]), Some(all)),
        );
        m.insert(
            "100.64.0.3".parse().unwrap(),
            whois_json("member@example.com", None, None),
        );
        let other = serde_json::json!({"machines": ["m2"], "terminal": true, "desktop": true});
        m.insert(
            "100.64.0.4".parse().unwrap(),
            whois_json("sharee@other.com", None, Some(other)),
        );
        let term = serde_json::json!({"machines": ["m1"], "terminal": true});
        m.insert(
            "100.64.0.5".parse().unwrap(),
            whois_json("t@example.com", None, Some(term)),
        );
        Table(m)
    }

    fn h(login: Option<&str>, xff: &str) -> HeaderMap {
        let mut m = HeaderMap::new();
        if let Some(l) = login {
            m.insert("tailscale-user-login", HeaderValue::from_str(l).unwrap());
        }
        m.insert("x-forwarded-for", HeaderValue::from_str(xff).unwrap());
        m
    }

    async fn r(login: Option<&str>, xff: &str) -> Result<Caller, Refusal> {
        resolve(&h(login, xff), &table(), "ajam.dev/cap/console", "m1").await
    }

    #[tokio::test]
    async fn operator_with_grant() {
        let c = r(Some("op@example.com"), "100.64.0.1").await.unwrap();
        assert_eq!(
            c.grant,
            Grant {
                terminal: true,
                desktop: true
            }
        );
        assert_eq!(c.registry_key(), "tailnet:op@example.com");
    }

    #[tokio::test]
    async fn refusals() {
        assert!(r(None, "100.64.0.1").await.is_err(), "no login header");
        assert!(
            r(Some("op@example.com"), "100.64.0.2").await.is_err(),
            "header vs whois mismatch"
        );
        assert!(r(Some("tagged-devices"), "100.64.0.2").await.is_err(), "tagged");
        assert!(
            r(Some("member@example.com"), "100.64.0.3").await.is_err(),
            "no capability"
        );
        assert!(
            r(Some("sharee@other.com"), "100.64.0.4").await.is_err(),
            "capability for another machine"
        );
        assert!(r(Some("op@example.com"), "100.64.0.9").await.is_err(), "whois fails");
        assert!(r(Some("op@example.com"), "not-an-ip").await.is_err(), "bad XFF");
    }

    #[tokio::test]
    async fn repeated_login_header_refused() {
        let mut m = h(Some("op@example.com"), "100.64.0.1");
        m.append("tailscale-user-login", HeaderValue::from_static("op@example.com"));
        assert!(resolve(&m, &table(), "ajam.dev/cap/console", "m1").await.is_err());
    }

    #[tokio::test]
    async fn terminal_only_grant() {
        let c = r(Some("t@example.com"), "100.64.0.5").await.unwrap();
        assert_eq!(
            c.grant,
            Grant {
                terminal: true,
                desktop: false
            }
        );
    }

    #[test]
    fn rfc2047() {
        assert_eq!(decode_rfc2047("plain@example.com"), "plain@example.com");
        assert_eq!(decode_rfc2047("=?utf-8?q?Ren=C3=A9_X?="), "René X");
        assert_eq!(decode_rfc2047("=?utf-8?q?bad=ZZ?="), "bad=ZZ");
    }
}
