//! Which destination a request may name. The policy holds one address to
//! dial; the destination of a request only has to name it. The crate never
//! dials a destination that a request gives.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// The destination policy of a gateway.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy {
    dial: SocketAddr,
    names: Vec<String>,
}

/// A destination that the policy does not hold.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Refusal {
    pub destination: String,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RDCleanPath destination {:?} is not allowed", self.destination)
    }
}

impl std::error::Error for Refusal {}

impl Policy {
    /// Only the server at `dial` on the loopback. A request may name it as
    /// `127.0.0.1`, `::1` or `localhost`, with the port of `dial` or with
    /// no port.
    pub fn local_only(dial: SocketAddr) -> Self {
        Self {
            dial,
            names: Vec::new(),
        }
    }

    /// Also accept these host names for `dial` (for example the machine's
    /// own name, which a page can put in the destination). Compared with no
    /// case.
    pub fn with_names(mut self, names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.names
            .extend(names.into_iter().map(|n| n.into().to_ascii_lowercase()));
        self
    }

    /// The address to dial.
    pub fn dial(&self) -> SocketAddr {
        self.dial
    }

    /// The address to dial for this destination, or the refusal.
    pub fn check(&self, destination: &str) -> Result<SocketAddr, Refusal> {
        let refuse = || Refusal {
            destination: destination.to_owned(),
        };
        let (host, port) = split_host_port(destination.trim()).ok_or_else(refuse)?;
        if port.is_some_and(|p| p != self.dial.port()) {
            return Err(refuse());
        }
        let host = host.to_ascii_lowercase();
        let named = match host.parse::<IpAddr>() {
            Ok(ip) => ip == self.dial.ip() || (ip.is_loopback() && self.dial.ip().is_loopback()),
            Err(_) => (host == "localhost" && self.dial.ip().is_loopback()) || self.names.contains(&host),
        };
        if named { Ok(self.dial) } else { Err(refuse()) }
    }
}

/// `host`, `host:port`, `[v6]`, `[v6]:port`, or a bare IPv6 address.
/// A scheme (`tcp://`) is allowed and dropped.
fn split_host_port(s: &str) -> Option<(&str, Option<u16>)> {
    let s = s.strip_prefix("tcp://").unwrap_or(s);
    if s.is_empty() || s.contains('/') {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        return match after {
            "" => Some((host, None)),
            _ => Some((host, Some(after.strip_prefix(':')?.parse().ok()?))),
        };
    }
    if s.matches(':').count() > 1 {
        return s.parse::<IpAddr>().ok().map(|_| (s, None));
    }
    match s.split_once(':') {
        Some((host, port)) => Some((host, Some(port.parse().ok()?))),
        None => Some((s, None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local() -> Policy {
        Policy::local_only("127.0.0.1:3389".parse().unwrap())
    }

    #[test]
    fn loopback_names_are_taken() {
        let p = local();
        for d in [
            "127.0.0.1:3389",
            "127.0.0.1",
            "localhost:3389",
            "LOCALHOST",
            "[::1]:3389",
            "::1",
            "tcp://127.0.0.1:3389",
        ] {
            assert_eq!(p.check(d), Ok("127.0.0.1:3389".parse().unwrap()), "{d}");
        }
    }

    #[test]
    fn other_destinations_are_refused() {
        let p = local();
        for d in [
            "10.0.0.5:3389",
            "127.0.0.1:3390",
            "example.com:3389",
            "",
            "127.0.0.1:x",
            "[::1",
            "http://127.0.0.1/",
            "169.254.169.254:80",
        ] {
            assert!(p.check(d).is_err(), "{d}");
        }
    }

    #[test]
    fn the_machine_name_is_taken_when_given() {
        let p = local().with_names(["Eph-1.example.ts.net"]);
        assert!(p.check("eph-1.example.ts.net:3389").is_ok());
        assert!(p.check("eph-2.example.ts.net:3389").is_err());
    }
}
