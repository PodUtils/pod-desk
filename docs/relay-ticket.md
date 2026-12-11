# Relay-lane tickets: FROZEN v1 (B3 signs, B1f verifies)

Frozen 2026-12-11 between B3's proposal (status/B3.md) and this text: identical format and signing input; the
key file is the form B3's files use (`eph-ssh/worker/ticket-keys*.json`: `kid`, `alg`, `pub`); the verifier also
accepts the JWK spelling (`kty: OKP`, `crv: Ed25519`, `x`) that status/B3.md mentions.

Spec v1.0 §3.4 ("Relay-lane tickets"), §7.2. The verifier is `crates/desk-front/src/lane_ticket.rs` (tests
there are the vectors' first draft). Frozen when B3 and B1f write "FROZEN relay-ticket v1" in their status
files.

## Format

```text
v1.KID.BASE64URL(JSON).BASE64URL(SIG)
```

- BASE64URL: RFC 4648 §5, **unpadded**.
- `SIG`: Ed25519 (RFC 8032, pure) over the ASCII bytes of `v1.KID.BASE64URL(JSON)` (the first three
  dot-separated parts with their dots, as JWS's signing input).
- `KID`: `[A-Za-z0-9_-]+`, names the signing key.
- `JSON` (UTF-8, no extra keys: the verifier refuses unknown keys):

  ```json
  {"m":"NAME","u":"agent","p":"email","k":"desk|term|tabs|stats","iat":1765440000,"exp":1765440060,"n":"32 lowercase hex"}
  ```

  `m` the machine's short name; `u` the session user; `p` the Access e-mail (the registry key is
  `access:` + `p`); `k` the kind; `iat`/`exp` unix seconds, `exp - iat` <= 60; `n` 16 random bytes, hex.
- Whole ticket <= 2048 bytes. It travels only in the `Pod-Desk-Ticket` request header on the lane.

## Keys

`/etc/pod-desk/ticket-keys.json` (public, 0644), at most two keys (current and next):

```json
{"keys":[{"kid":"t1-20261211","alg":"ed25519","pub":"BASE64URL(32-byte public key)"}]}
```

Rotation: add the next key everywhere (`keep update --all`, images, hosts), switch the Worker, drop the old.

## The front's checks (in this order; any failure: 403, never HTML)

1. Shape: four parts, `v1`, KID known, signature valid.
2. `m` = this machine, `k` = the request's kind (`/rdp` desk, `/term` term, `GET /api/tabs` tabs,
   `GET /api/stats` stats), `u` = front.toml `session_user`, `p` non-empty, `n` 32 hex.
3. Time: `exp > iat`, `exp - iat <= 60`, now in `[iat - 30 s, exp + 30 s]` (±30 s skew).
4. `iat` not before the front's start (no skew: the nonce set is in memory, so no replay across a restart;
   a ticket minted in the seconds before a restart is lost and the page asks again).
5. `n` unseen (kept until `exp + 30 s`).

Open for B3: the Worker's signing library emits exactly this signing input (Web Crypto `Ed25519` sign over
the UTF-8 string `v1.KID.BODY`); a shared test vector file (`docs/relay-ticket-vectors.json`: key seed,
claims, expected ticket) once B3 has the Worker side.
