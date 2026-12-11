//! Relay-lane tickets (spec §3.4; the Access road, §7.2), signed by the Worker, verified here.
//!
//! `v1.KID.BASE64URL(JSON).BASE64URL(SIG)`; SIG is Ed25519 over the ASCII bytes `v1.KID.BASE64URL(JSON)`
//! (the first three dot-separated parts, as JWS does). BASE64URL is unpadded. The JSON:
//! `{"m":"NAME","u":"agent","p":"email","k":"desk|term|tabs|stats","iat":…,"exp":iat+60,"n":"32 hex"}`.
//! Checks: KID known (ticket-keys.json, at most two keys), signature, `m` = this machine, `k` = the request's
//! kind, `u` = the session user, `exp - iat` <= 60, now within [iat - 30 s, exp + 30 s], `iat` not before the
//! front's start (no skew: the nonce set is in memory), and the nonce unseen until `exp` (in memory).
//! Draft for the week-2 freeze with B3: docs/relay-ticket.md.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use base64::Engine as _;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use serde::Deserialize;

pub const SKEW: i64 = 30;
pub const MAX_LIFETIME: i64 = 60;
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    pub m: String,
    pub u: String,
    pub p: String,
    pub k: String,
    pub iat: i64,
    pub exp: i64,
    pub n: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    Format,
    UnknownKey,
    Signature,
    Claims,
    Machine,
    Kind,
    User,
    Time,
    BeforeStart,
    Replay,
}

/// The accepted public keys by KID (ticket-keys.json, JWK form:
/// `{"keys":[{"kid":"…","kty":"OKP","crv":"Ed25519","x":"B64URL(32 bytes)"}]}`, at most two).
#[derive(Debug, Clone, Default)]
pub struct KeySet(HashMap<String, VerifyingKey>);

#[derive(Deserialize)]
struct KeyFile {
    keys: Vec<KeyEntry>,
}
#[derive(Deserialize)]
struct KeyEntry {
    kid: String,
    // B3's file form: "alg": "ed25519", "pub"; the JWK form: "kty": "OKP", "crv": "Ed25519", "x".
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, rename = "pub")]
    public: Option<String>,
    #[serde(default)]
    kty: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
}

impl KeySet {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        Self::parse(&std::fs::read_to_string(path)?)
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let f: KeyFile = serde_json::from_str(text)?;
        anyhow::ensure!(
            !f.keys.is_empty() && f.keys.len() <= 2,
            "ticket-keys.json holds one or two keys"
        );
        let mut m = HashMap::new();
        for k in f.keys {
            let raw = match (&k.alg, &k.public, &k.kty, &k.crv, &k.x) {
                (Some(a), Some(p), None, None, None) if a == "ed25519" => p,
                (None, None, Some(t), Some(c), Some(x)) if t == "OKP" && c == "Ed25519" => x,
                _ => anyhow::bail!("key {}: {{alg: ed25519, pub}} or {{kty: OKP, crv: Ed25519, x}}", k.kid),
            };
            anyhow::ensure!(
                !k.kid.is_empty()
                    && k.kid
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "bad kid"
            );
            let raw: [u8; 32] = B64
                .decode(raw.as_bytes())?
                .try_into()
                .map_err(|_| anyhow::anyhow!("key {}: 32 bytes", k.kid))?;
            m.insert(k.kid, VerifyingKey::from_bytes(&raw)?);
        }
        Ok(Self(m))
    }
}

/// Seen nonces until their expiry; the front refuses replays.
#[derive(Debug, Default)]
pub struct Nonces(Mutex<HashMap<String, i64>>);

pub struct Verifier<'a> {
    pub keys: &'a KeySet,
    pub machine: &'a str,
    pub session_user: &'a str,
    /// The front's start (unix seconds): tickets issued before it are refused (no replay across a restart).
    pub started: i64,
    pub nonces: &'a Nonces,
}

impl Verifier<'_> {
    pub fn verify(&self, ticket: &str, kind: &str, now: i64) -> Result<Claims, Refused> {
        if ticket.len() > 2048 {
            return Err(Refused::Format);
        }
        let mut parts = ticket.split('.');
        let (Some(v), Some(kid), Some(body), Some(sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Refused::Format);
        };
        if v != "v1" {
            return Err(Refused::Format);
        }
        let key = self.keys.0.get(kid).ok_or(Refused::UnknownKey)?;
        let sig: [u8; 64] = B64
            .decode(sig.as_bytes())
            .map_err(|_| Refused::Format)?
            .try_into()
            .map_err(|_| Refused::Format)?;
        let signed_len = v.len() + 1 + kid.len() + 1 + body.len();
        key.verify(&ticket.as_bytes()[..signed_len], &Signature::from_bytes(&sig))
            .map_err(|_| Refused::Signature)?;
        let json = B64.decode(body.as_bytes()).map_err(|_| Refused::Format)?;
        let c: Claims = serde_json::from_slice(&json).map_err(|_| Refused::Claims)?;
        if c.m != self.machine {
            return Err(Refused::Machine);
        }
        if c.k != kind {
            return Err(Refused::Kind);
        }
        if c.u != self.session_user {
            return Err(Refused::User);
        }
        if c.p.is_empty() || c.n.len() != 32 || !c.n.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Refused::Claims);
        }
        if c.exp <= c.iat || c.exp - c.iat > MAX_LIFETIME || now < c.iat - SKEW || now > c.exp + SKEW {
            return Err(Refused::Time);
        }
        // No skew here: a ticket minted before the front started may have been used before it (the nonce set
        // is in memory), so it is refused; the page asks for a new one.
        if c.iat < self.started {
            return Err(Refused::BeforeStart);
        }
        let mut seen = self.nonces.0.lock().unwrap_or_else(|e| e.into_inner());
        seen.retain(|_, exp| *exp + SKEW >= now);
        if seen.insert(c.n.clone(), c.exp).is_some() {
            return Err(Refused::Replay);
        }
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer as _, SigningKey};

    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn keyset(sk: &SigningKey, kid: &str) -> KeySet {
        let pubk = B64.encode(sk.verifying_key().to_bytes());
        KeySet::parse(&format!(
            r#"{{"keys":[{{"kid":"{kid}","kty":"OKP","crv":"Ed25519","x":"{pubk}"}}]}}"#
        ))
        .unwrap()
    }

    fn mint(sk: &SigningKey, kid: &str, claims: serde_json::Value) -> String {
        let body = B64.encode(serde_json::to_vec(&claims).unwrap());
        let input = format!("v1.{kid}.{body}");
        let sig = B64.encode(sk.sign(input.as_bytes()).to_bytes());
        format!("{input}.{sig}")
    }

    fn claims(iat: i64, k: &str, n: &str) -> serde_json::Value {
        serde_json::json!({"m": "m1", "u": "agent", "p": "a@example.com", "k": k, "iat": iat, "exp": iat + 60, "n": n})
    }

    const N1: &str = "00112233445566778899aabbccddeeff";
    const N2: &str = "ffeeddccbbaa99887766554433221100";

    #[test]
    fn verify_paths() {
        let sk = key();
        let ks = keyset(&sk, "k1");
        let nonces = Nonces::default();
        let v = Verifier {
            keys: &ks,
            machine: "m1",
            session_user: "agent",
            started: 1000,
            nonces: &nonces,
        };
        let t = mint(&sk, "k1", claims(1010, "term", N1));
        assert_eq!(v.verify(&t, "term", 1020).unwrap().p, "a@example.com");
        assert_eq!(v.verify(&t, "term", 1021), Err(Refused::Replay));
        let t2 = mint(&sk, "k1", claims(1010, "term", N2));
        assert_eq!(v.verify(&t2, "desk", 1020), Err(Refused::Kind));
        // a forged signature, an unknown kid, a tampered body
        let other = SigningKey::from_bytes(&[9u8; 32]);
        assert_eq!(
            v.verify(&mint(&other, "k1", claims(1010, "term", N2)), "term", 1020),
            Err(Refused::Signature)
        );
        assert_eq!(
            v.verify(&mint(&sk, "k2", claims(1010, "term", N2)), "term", 1020),
            Err(Refused::UnknownKey)
        );
        let mut parts: Vec<String> = mint(&sk, "k1", claims(1010, "term", N2))
            .split('.')
            .map(String::from)
            .collect();
        parts[2] = B64.encode(serde_json::to_vec(&claims(1010, "desk", N2)).unwrap());
        assert_eq!(v.verify(&parts.join("."), "desk", 1020), Err(Refused::Signature));
    }

    #[test]
    fn time_rules() {
        let sk = key();
        let ks = keyset(&sk, "k1");
        let nonces = Nonces::default();
        let v = Verifier {
            keys: &ks,
            machine: "m1",
            session_user: "agent",
            started: 1000,
            nonces: &nonces,
        };
        // iat 31 s in the future (T10)
        assert_eq!(
            v.verify(&mint(&sk, "k1", claims(1051, "term", N1)), "term", 1020),
            Err(Refused::Time)
        );
        // expired beyond the skew
        assert_eq!(
            v.verify(&mint(&sk, "k1", claims(1010, "term", N1)), "term", 1101),
            Err(Refused::Time)
        );
        // issued before the front started (a restart forgets nonces): refused, even inside the skew
        assert_eq!(
            v.verify(&mint(&sk, "k1", claims(995, "term", N2)), "term", 1001),
            Err(Refused::BeforeStart)
        );
        assert_eq!(
            v.verify(&mint(&sk, "k1", claims(960, "term", N1)), "term", 1001),
            Err(Refused::BeforeStart)
        );
        // lifetime longer than 60 s
        let mut c = claims(1010, "term", N2);
        c["exp"] = 1080.into();
        assert_eq!(v.verify(&mint(&sk, "k1", c), "term", 1020), Err(Refused::Time));
    }

    #[test]
    fn claims_rules() {
        let sk = key();
        let ks = keyset(&sk, "k1");
        let nonces = Nonces::default();
        let v = Verifier {
            keys: &ks,
            machine: "m1",
            session_user: "agent",
            started: 1000,
            nonces: &nonces,
        };
        let mut c = claims(1010, "term", N1);
        c["m"] = "m2".into();
        assert_eq!(v.verify(&mint(&sk, "k1", c), "term", 1020), Err(Refused::Machine));
        let mut c = claims(1010, "term", N1);
        c["u"] = "root".into();
        assert_eq!(v.verify(&mint(&sk, "k1", c), "term", 1020), Err(Refused::User));
        let mut c = claims(1010, "term", N1);
        c["x"] = 1.into();
        assert_eq!(v.verify(&mint(&sk, "k1", c), "term", 1020), Err(Refused::Claims));
        assert_eq!(
            v.verify(&mint(&sk, "k1", claims(1010, "term", "short")), "term", 1020),
            Err(Refused::Claims)
        );
        assert_eq!(v.verify("v1.k1.x", "term", 1020), Err(Refused::Format));
        assert_eq!(v.verify("v2.k1.x.y", "term", 1020), Err(Refused::Format));
    }

    #[test]
    fn both_key_file_forms() {
        let p = B64.encode(key().verifying_key().to_bytes());
        assert!(
            KeySet::parse(&format!(
                r#"{{"keys":[{{"kid":"t1-20261211","alg":"ed25519","pub":"{p}"}}]}}"#
            ))
            .is_ok()
        );
        assert!(
            KeySet::parse(&format!(
                r#"{{"keys":[{{"kid":"a","alg":"ed25519","pub":"{p}","x":"{p}"}}]}}"#
            ))
            .is_err()
        );
    }

    #[test]
    fn keyset_limits() {
        assert!(KeySet::parse(r#"{"keys":[]}"#).is_err());
        let p = B64.encode(key().verifying_key().to_bytes());
        let three = format!(
            r#"{{"keys":[{{"kid":"a","kty":"OKP","crv":"Ed25519","x":"{p}"}},{{"kid":"b","kty":"OKP","crv":"Ed25519","x":"{p}"}},{{"kid":"c","kty":"OKP","crv":"Ed25519","x":"{p}"}}]}}"#
        );
        assert!(KeySet::parse(&three).is_err());
        assert!(
            KeySet::parse(&format!(
                r#"{{"keys":[{{"kid":"a","kty":"RSA","crv":"Ed25519","x":"{p}"}}]}}"#
            ))
            .is_err()
        );
    }
}
