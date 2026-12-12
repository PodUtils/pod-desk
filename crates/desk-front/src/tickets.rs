//! Serve-road tickets (spec §3.5): single use, 60 s, bound to login + kind + tab + machine, never in a
//! URL. `POST /api/ticket` issues one; `/rdp` takes it as the RDCleanPath token, `/term` in the first frame.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};

pub const TTL: Duration = Duration::from_secs(60);
/// At most this many live tickets (a caller looping on /api/ticket cannot grow the map without bound).
const MAX_LIVE: usize = 4096;
/// At most this many live tickets per caller (one caller cannot starve the others).
const MAX_PER_KEY: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Desk,
    Term,
}

/// An opaque version of the desktop for ordering browser retries. Never a credential.
#[derive(Clone, Debug, Default)]
pub(crate) struct Desktop {
    pub generation: String,
    pub resume: Option<String>,
}

impl Desktop {
    pub(crate) fn permits(&self, generation: &str) -> bool {
        self.resume.as_deref().is_none_or(|old| old == generation)
    }
}

#[derive(Debug)]
struct Entry {
    desktop: Desktop,
    key: String,
    kind: Kind,
    tab: Option<String>,
    issued: Instant,
}

#[derive(Debug, Default)]
pub struct Tickets {
    live: Mutex<HashMap<String, Entry>>,
}

impl Tickets {
    /// Issues a ticket for `key` (the caller's registry key: `tailnet:LOGIN`). Returns (ticket, expiry unix s).
    pub fn issue(&self, key: &str, kind: Kind, tab: Option<String>) -> Option<(String, u64)> {
        self.issue_for(key, kind, tab, Desktop::default())
    }

    pub(crate) fn issue_for(
        &self,
        key: &str,
        kind: Kind,
        tab: Option<String>,
        desktop: Desktop,
    ) -> Option<(String, u64)> {
        let mut raw = [0u8; 32];
        rand::fill(&mut raw);
        let t = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        let mut m = self.live.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, e| e.issued.elapsed() < TTL);
        if m.len() >= MAX_LIVE || m.values().filter(|e| e.key == key).count() >= MAX_PER_KEY {
            return None;
        }
        m.insert(
            t.clone(),
            Entry {
                desktop,
                key: key.to_string(),
                kind,
                tab,
                issued: Instant::now(),
            },
        );
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            + TTL.as_secs();
        Some((t, exp))
    }

    /// Takes a ticket: true only once, within 60 s, for the same caller, kind and tab. A ticket presented
    /// with the wrong binding is burnt too (no second try).
    pub fn take(&self, ticket: &str, key: &str, kind: Kind, tab: Option<&str>) -> bool {
        self.consume(ticket, key, kind, tab).is_some()
    }

    pub(crate) fn consume(&self, ticket: &str, key: &str, kind: Kind, tab: Option<&str>) -> Option<Desktop> {
        let mut m = self.live.lock().unwrap_or_else(|e| e.into_inner());
        let e = m.remove(ticket)?;
        (e.issued.elapsed() < TTL && e.key == key && e.kind == kind && e.tab.as_deref() == tab).then_some(e.desktop)
    }

    pub fn live(&self) -> usize {
        self.live.lock().map(|m| m.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_use_and_bound() {
        let t = Tickets::default();
        let (a, _) = t.issue("tailnet:a@x", Kind::Term, Some("t1".into())).unwrap();
        assert!(!t.take(&a, "tailnet:b@x", Kind::Term, Some("t1")), "other login");
        assert!(
            !t.take(&a, "tailnet:a@x", Kind::Term, Some("t1")),
            "burnt by the wrong try"
        );
        let (b, _) = t.issue("tailnet:a@x", Kind::Term, Some("t1".into())).unwrap();
        assert!(!t.take(&b, "tailnet:a@x", Kind::Desk, None), "other kind");
        let (c, _) = t.issue("tailnet:a@x", Kind::Desk, None).unwrap();
        assert!(t.take(&c, "tailnet:a@x", Kind::Desk, None));
        assert!(!t.take(&c, "tailnet:a@x", Kind::Desk, None), "replay");
        assert!(!t.take("nope", "tailnet:a@x", Kind::Desk, None));
    }

    #[test]
    fn tickets_are_distinct_and_long() {
        let t = Tickets::default();
        let (a, _) = t.issue("k", Kind::Desk, None).unwrap();
        let (b, _) = t.issue("k", Kind::Desk, None).unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), 43);
    }

    #[test]
    fn per_caller_cap() {
        let t = Tickets::default();
        for _ in 0..MAX_PER_KEY {
            assert!(t.issue("tailnet:greedy@x", Kind::Term, None).is_some());
        }
        assert!(t.issue("tailnet:greedy@x", Kind::Term, None).is_none());
        assert!(
            t.issue("tailnet:other@x", Kind::Term, None).is_some(),
            "others still get tickets"
        );
    }
}
