//! The server-side tab registry (spec §4.1): `/var/lib/pod-desk/tabs.json`, keyed by road + login
//! (`tailnet:LOGIN` or `access:EMAIL`), so a browser with no storage left still gets its tabs back.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// At most this many tabs per key (tmux sessions are cheap, but a loop should not fill the disk).
pub const MAX_TABS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tab {
    pub id: String,
    pub kind: String,
    pub tmux_session: String,
    pub created: u64,
    pub last_attach: u64,
}

#[derive(Debug)]
pub struct Tabs {
    path: PathBuf,
    map: Mutex<BTreeMap<String, Vec<Tab>>>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A tab id is 12 lower-case hex characters; the tmux session is `t-ID`.
pub fn valid_id(id: &str) -> bool {
    id.len() == 12 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Tabs {
    pub fn open(path: PathBuf) -> Self {
        let map = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Self {
            path,
            map: Mutex::new(map),
        }
    }

    pub fn list(&self, key: &str) -> Vec<Tab> {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .cloned()
            .unwrap_or_default()
    }

    /// The tab `id` of `key`, created when `id` is None. Updates `last_attach`. None: unknown id or full.
    pub fn attach(&self, key: &str, id: Option<&str>, kind: &str) -> Option<Tab> {
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let tabs = m.entry(key.to_string()).or_default();
        let t = now();
        let tab = match id {
            Some(id) => {
                let tab = tabs.iter_mut().find(|x| x.id == id && x.kind == kind)?;
                tab.last_attach = t;
                tab.clone()
            }
            None => {
                if tabs.len() >= MAX_TABS {
                    return None;
                }
                let mut raw = [0u8; 6];
                rand::fill(&mut raw);
                let id: String = raw.iter().map(|b| format!("{b:02x}")).collect();
                let tab = Tab {
                    tmux_session: format!("t-{id}"),
                    id,
                    kind: kind.to_string(),
                    created: t,
                    last_attach: t,
                };
                tabs.push(tab.clone());
                tab
            }
        };
        self.save(&m);
        Some(tab)
    }

    pub fn remove(&self, key: &str, id: &str) -> Option<Tab> {
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let tabs = m.get_mut(key)?;
        let i = tabs.iter().position(|x| x.id == id)?;
        let tab = tabs.remove(i);
        if tabs.is_empty() {
            m.remove(key);
        }
        self.save(&m);
        Some(tab)
    }

    fn save(&self, m: &BTreeMap<String, Vec<Tab>>) {
        let tmp = self.path.with_extension("json.tmp");
        let r = serde_json::to_vec_pretty(m)
            .map_err(std::io::Error::other)
            .and_then(|b| std::fs::write(&tmp, b))
            .and_then(|()| std::fs::rename(&tmp, &self.path));
        if let Err(e) = r {
            tracing::warn!(path = %self.path.display(), error = %e, "tab registry not saved");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_round_trip() {
        let dir = std::env::temp_dir().join(format!("pd-tabs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("tabs.json");
        let _ = std::fs::remove_file(&p);
        let t = Tabs::open(p.clone());
        let a = t.attach("tailnet:a@x", None, "term").unwrap();
        assert!(valid_id(&a.id));
        assert_eq!(a.tmux_session, format!("t-{}", a.id));
        assert!(t.attach("tailnet:a@x", Some(&a.id), "term").is_some());
        assert!(
            t.attach("tailnet:b@x", Some(&a.id), "term").is_none(),
            "another login's tab"
        );
        assert!(
            t.attach("access:a@x", Some(&a.id), "term").is_none(),
            "same string, other road"
        );
        // survives a restart of the front
        let t2 = Tabs::open(p.clone());
        assert_eq!(t2.list("tailnet:a@x").len(), 1);
        assert!(t2.remove("tailnet:a@x", &a.id).is_some());
        assert!(Tabs::open(p).list("tailnet:a@x").is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ids() {
        assert!(valid_id("0123456789ab"));
        assert!(!valid_id("0123456789AB"));
        assert!(!valid_id("../etc"));
    }
}
