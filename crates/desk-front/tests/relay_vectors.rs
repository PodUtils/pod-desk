//! B3's relay-ticket vectors (vps-setup eph-ssh/worker/test/fixtures/relay-ticket-vectors.json, signed by the
//! Worker's signTicket with fixed test seeds): every valid ticket verifies, every invalid one is refused.

use desk_front::lane_ticket::{KeySet, Nonces, Verifier};

#[test]
fn worker_vectors() {
    let v: serde_json::Value = serde_json::from_str(include_str!("data/relay-ticket-vectors.json")).unwrap();
    let keys = KeySet::parse(&v["keys"].to_string()).unwrap();
    let valid = v["valid"].as_array().unwrap();
    assert!(!valid.is_empty());
    for case in valid {
        let c = &case["claims"];
        let iat = c["iat"].as_i64().unwrap();
        let nonces = Nonces::default();
        let ver = Verifier {
            keys: &keys,
            machine: c["m"].as_str().unwrap(),
            session_user: c["u"].as_str().unwrap(),
            started: iat - 10,
            nonces: &nonces,
        };
        let got = ver
            .verify(case["ticket"].as_str().unwrap(), c["k"].as_str().unwrap(), iat)
            .unwrap();
        assert_eq!(got.p, c["p"].as_str().unwrap());
        assert_eq!(got.n, c["n"].as_str().unwrap());
    }
    let m = valid[0]["claims"]["m"].as_str().unwrap();
    let iat = valid[0]["claims"]["iat"].as_i64().unwrap();
    for case in v["invalid"].as_array().unwrap() {
        for kind in ["desk", "term", "tabs", "stats"] {
            let nonces = Nonces::default();
            let ver = Verifier {
                keys: &keys,
                machine: m,
                session_user: "agent",
                started: iat - 10,
                nonces: &nonces,
            };
            assert!(
                ver.verify(case["ticket"].as_str().unwrap(), kind, iat).is_err(),
                "{}",
                case["why"]
            );
        }
    }
}
