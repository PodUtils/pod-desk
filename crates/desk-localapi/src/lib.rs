//! tailscaled LocalAPI client (B1f): `whois` (identity + CapMap) and `status` (the caller's road).
//!
//! Linux: the Unix socket `/var/run/tailscale/tailscaled.sock` (readable by any local user; whois is a lookup,
//! not a secret, spec §3.5). Windows: the named pipe `\\.\pipe\ProtectedPrefix\Administrators\Tailscale\tailscaled`.
//! The request is HTTP/1.0 with `Connection: close`, so the answer is never chunked and ends at EOF.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

#[cfg(unix)]
pub const DEFAULT_SOCKET: &str = "/var/run/tailscale/tailscaled.sock";
#[cfg(windows)]
pub const DEFAULT_SOCKET: &str = r"\\.\pipe\ProtectedPrefix\Administrators\Tailscale\tailscaled";

/// The largest LocalAPI answer we read (status on a big tailnet is a few hundred KiB).
const MAX_BODY: usize = 16 << 20;
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("LocalAPI I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("LocalAPI timed out")]
    Timeout,
    #[error("LocalAPI answered HTTP {status}: {body}")]
    Status { status: u16, body: String },
    #[error("LocalAPI answer malformed: {0}")]
    Malformed(String),
    #[error("LocalAPI JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// An app capability map: capability name -> the grants' JSON values (one element per matching grant).
pub type CapMap = BTreeMap<String, Vec<serde_json::Value>>;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct WhoIs {
    pub node: Node,
    pub user_profile: UserProfile,
    #[serde(default, rename = "CapMap")]
    pub cap_map: Option<CapMap>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Node {
    #[serde(default)]
    pub name: String,
    #[serde(default, rename = "StableID")]
    pub stable_id: String,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct UserProfile {
    #[serde(default)]
    pub login_name: String,
    #[serde(default)]
    pub display_name: String,
}

impl WhoIs {
    pub fn is_tagged(&self) -> bool {
        self.node.tags.as_ref().is_some_and(|t| !t.is_empty())
    }
    /// The values granted for `cap`, or None when the capability is absent.
    pub fn cap(&self, cap: &str) -> Option<&[serde_json::Value]> {
        self.cap_map.as_ref()?.get(cap).map(Vec::as_slice)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Status {
    #[serde(default)]
    pub version: String,
    #[serde(rename = "Self")]
    pub self_: Option<PeerStatus>,
    #[serde(default)]
    pub peer: Option<BTreeMap<String, PeerStatus>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PeerStatus {
    #[serde(default, rename = "DNSName")]
    pub dns_name: String,
    #[serde(default)]
    pub host_name: String,
    #[serde(default, rename = "TailscaleIPs")]
    pub tailscale_ips: Vec<IpAddr>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub cur_addr: String,
    #[serde(default)]
    pub relay: String,
    #[serde(default)]
    pub peer_relay: String,
}

/// How the tailnet carries a peer (spec §3.1 item 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Road {
    Direct,
    PrivateDerp,
    PublicDerp,
    PeerRelay,
    Unknown,
}

impl Road {
    pub fn as_str(self) -> &'static str {
        match self {
            Road::Direct => "direct",
            Road::PrivateDerp => "private-derp",
            Road::PublicDerp => "public-derp",
            Road::PeerRelay => "peer-relay",
            Road::Unknown => "unknown",
        }
    }
}

impl PeerStatus {
    /// `CurAddr` set = direct; a peer relay when reported; DERP split by region code.
    pub fn road(&self, private_derp_regions: &[String]) -> Road {
        if !self.cur_addr.is_empty() {
            Road::Direct
        } else if !self.peer_relay.is_empty() {
            Road::PeerRelay
        } else if self.relay.is_empty() {
            Road::Unknown
        } else if private_derp_regions.iter().any(|r| r == &self.relay) {
            Road::PrivateDerp
        } else {
            Road::PublicDerp
        }
    }
}

impl Status {
    /// The machine's own short name (`HostName`; the first label of `DNSName` when that differs).
    pub fn self_name(&self) -> Option<String> {
        let s = self.self_.as_ref()?;
        let dns = s.dns_name.split('.').next().unwrap_or_default();
        Some(if dns.is_empty() {
            s.host_name.clone()
        } else {
            dns.to_string()
        })
    }
    /// The self node's MagicDNS name without the trailing dot.
    pub fn self_fqdn(&self) -> Option<String> {
        Some(self.self_.as_ref()?.dns_name.trim_end_matches('.').to_string())
    }
    pub fn peer_by_ip(&self, ip: IpAddr) -> Option<&PeerStatus> {
        self.peer.as_ref()?.values().find(|p| p.tailscale_ips.contains(&ip))
    }
}

#[derive(Debug, Clone)]
pub struct LocalApi {
    path: String,
}

impl Default for LocalApi {
    fn default() -> Self {
        Self::new(DEFAULT_SOCKET)
    }
}

impl LocalApi {
    pub fn new(path: impl Into<String>) -> Self {
        Self { path: path.into() }
    }

    pub async fn whois(&self, addr: IpAddr) -> Result<WhoIs, Error> {
        let body = self.get(&format!("/localapi/v0/whois?addr={addr}")).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    pub async fn status(&self) -> Result<Status, Error> {
        let body = self.get("/localapi/v0/status").await?;
        Ok(serde_json::from_slice(&body)?)
    }

    async fn get(&self, path_q: &str) -> Result<Vec<u8>, Error> {
        tokio::time::timeout(TIMEOUT, async {
            #[cfg(unix)]
            let stream = tokio::net::UnixStream::connect(&self.path).await?;
            #[cfg(windows)]
            let stream = tokio::net::windows::named_pipe::ClientOptions::new().open(&self.path)?;
            request(stream, path_q).await
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
}

async fn request<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, path_q: &str) -> Result<Vec<u8>, Error> {
    let req = format!(
        "GET {path_q} HTTP/1.0\r\nHost: local-tailscaled.sock\r\nSec-Tailscale: localapi\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await?;
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 16384];
    loop {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if buf.len() + n > MAX_BODY {
            return Err(Error::Malformed("answer too large".into()));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    parse_response(&buf)
}

fn parse_response(buf: &[u8]) -> Result<Vec<u8>, Error> {
    let end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| Error::Malformed("no header end".into()))?;
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| Error::Malformed("header not UTF-8".into()))?;
    let status_line = head.lines().next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| Error::Malformed(format!("status line {status_line:?}")))?;
    if head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:"))
    {
        return Err(Error::Malformed("chunked answer to an HTTP/1.0 request".into()));
    }
    let body = buf[end + 4..].to_vec();
    if status != 200 {
        let text = String::from_utf8_lossy(&body[..body.len().min(200)]).trim().to_string();
        return Err(Error::Status { status, body: text });
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WHOIS_USER: &str = r#"{"Node":{"ID":1,"StableID":"nX","Name":"pc.example.ts.net.","Tags":null},
        "UserProfile":{"ID":5,"LoginName":"someone@example.com","DisplayName":"Some One"},
        "CapMap":{"ajam.dev/cap/console":[{"machines":["*"],"terminal":true,"desktop":true}]}}"#;
    const WHOIS_TAGGED: &str = r#"{"Node":{"Name":"w.example.ts.net.","Tags":["tag:primary-worker-vps"]},
        "UserProfile":{"LoginName":"tagged-devices","DisplayName":"Tagged Devices"},"CapMap":null}"#;

    #[test]
    fn whois_parses() {
        let w: WhoIs = serde_json::from_str(WHOIS_USER).unwrap();
        assert_eq!(w.user_profile.login_name, "someone@example.com");
        assert!(!w.is_tagged());
        assert_eq!(w.cap("ajam.dev/cap/console").unwrap()[0]["desktop"], true);
        assert!(w.cap("other").is_none());
        let t: WhoIs = serde_json::from_str(WHOIS_TAGGED).unwrap();
        assert!(t.is_tagged());
        assert!(t.cap("ajam.dev/cap/console").is_none());
    }

    #[test]
    fn status_finds_the_direct_peer_by_ip() {
        let status: Status = serde_json::from_str(
            r#"{"Peer":{"example":{"TailscaleIPs":["192.0.2.1","2001:db8::1"],"CurAddr":"192.0.2.2:41641"}}}"#,
        )
        .unwrap();
        for ip in ["192.0.2.1", "2001:db8::1"] {
            assert_eq!(status.peer_by_ip(ip.parse().unwrap()).unwrap().road(&[]), Road::Direct);
        }
    }

    #[test]
    fn roads() {
        let p = |cur: &str, relay: &str, pr: &str| PeerStatus {
            dns_name: String::new(),
            host_name: String::new(),
            tailscale_ips: vec![],
            tags: None,
            cur_addr: cur.into(),
            relay: relay.into(),
            peer_relay: pr.into(),
        };
        let private = vec!["ajm".to_string()];
        assert_eq!(p("1.2.3.4:41641", "nyc", "").road(&private), Road::Direct);
        assert_eq!(p("", "nyc", "").road(&private), Road::PublicDerp);
        assert_eq!(p("", "ajm", "").road(&private), Road::PrivateDerp);
        assert_eq!(p("", "nyc", "10.0.0.1:7").road(&private), Road::PeerRelay);
        assert_eq!(p("", "", "").road(&private), Road::Unknown);
    }

    #[test]
    fn http_parsing() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":1}";
        assert_eq!(parse_response(ok).unwrap(), b"{\"a\":1}");
        let nf = b"HTTP/1.1 404 Not Found\r\n\r\nno match for IP:port";
        assert!(matches!(parse_response(nf), Err(Error::Status { status: 404, .. })));
        let ch = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"a\":1}\r\n0\r\n\r\n";
        assert!(parse_response(ch).is_err());
        assert!(parse_response(b"garbage").is_err());
    }
}
