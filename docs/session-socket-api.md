# The session socket API (front -> session): FROZEN v1 (B1s and B1f, 2026-12-11)

Between `pod-desk front` (root) and `pod-desk session` (one per Linux user, fleet: `agent`). Spec v1.0 §3.1
("the front hands a desktop connection to the session"). Starting point: B1s's proposal (status/B1s.md);
B1f's amendments are marked **[B1f]**. Frozen when both B1s and B1f write "FROZEN session-socket-api vN" in
their status files; changes after that bump `v`.

## Socket

- `/run/pod-desk-USER/session.sock`, `SOCK_SEQPACKET`, the directory 0700 owned by USER (the session unit's
  `RuntimeDirectory=pod-desk-%i`), the socket 0600. The front (root) connects. **[B1f]** Not
  `/run/pod-desk/session-USER.sock`: `/run/pod-desk` is the front's 0700 root directory (§3.5), where `agent`
  cannot create a socket.
- The session checks the peer with `SO_PEERCRED`: uid 0 only.
- One datagram = one JSON object (<= 64 KiB), optionally with one fd (`SCM_RIGHTS`). `"v":1` in every message.

## Messages

| direction | message | notes |
| --- | --- | --- |
| front -> session | `{"op":"hello","v":1}` | answer `{"op":"hello","v":1,"pid","display","size":[w,h],"encoders":["openh264","x264"?]}` |
| front -> session | `{"op":"attach","v":1,"conn":"ID","login":"tailnet:LOGIN"\|"access:EMAIL","peer":"IP","road":ROAD,"bounds":{...},"client_caps":[...],"rdcleanpath_req":"B64 DER","ws_leftover":"B64"}` + fd | answer `{"op":"attached","conn"}` or `{"op":"refused","conn","reason"}` |
| front -> session | `{"op":"road","v":1,"conn","road","bounds":{...}}` | on every change (the front polls LocalAPI status every 2 s; A12: bounds follow within 3 s) |
| front -> session | `{"op":"revoke","v":1,"conn","reason"}` | the 60 s re-check lost the capability; the front also `shutdown(SHUT_RDWR)`s its kept dup of the fd |
| front -> session | `{"op":"stats","v":1}` | answer: the counters JSON (`/api/stats`) |
| session -> front | `{"op":"ended","v":1,"conn","reason"}` | the connection ended (client close, preempt, error) |

- `ROAD`: `direct|private-derp|public-derp|peer-relay|access`. `bounds`: `{"start_kbps","cap_kbps","min_kbps",
  "fps_cap","max_w","max_h"}`; the numbers come from front.toml (§3.4 `bounds`) and the table of §3.1 item 4;
  the session never derives them.
- `conn`: 16 hex characters, chosen by the front.
- A new `attach` preempts the open connection (`ConnectionPolicy::Preempt`); the session sends `ended` for it.

## The fd and the WebSocket **[B1f]**

- The fd is the front's accepted serve connection (a Unix stream from tailscaled; on the relay lane a TCP
  stream), **after** the HTTP/1.1 `101 Switching Protocols` the front wrote. The session owns WebSocket framing
  from there on: it reads masked client frames and writes unmasked server frames (RFC 6455), answers pings, and
  closes with a close frame.
- The front reads the first RDCleanPath request itself, frame by frame with an exact reader (it never reads a
  byte past the last frame it consumed), checks the ticket in it (the RDCleanPath token on the serve road; the
  `Pod-Desk-Ticket` header on the relay lane, where the token is ignored), and passes the request's DER in
  `rdcleanpath_req`. `ws_leftover` carries any bytes the front's HTTP layer had read past the request (normally
  empty: the client waits for the 101). The session answers the RDCleanPath response (it holds the RDP TLS
  identity) and runs RDP; B1w's acceptor (`desk-rdcleanpath`) is the code for that answer.
- The front keeps a `dup` of the fd only to `shutdown()` it on revoke; it never reads or writes it after the
  hand-off. A front restart therefore does not end an open desktop connection (the session holds the stream);
  the restarted front has no dup, and its re-check resumes when the page reconnects.

## Settled at the freeze

`client_caps` values the session acts on: `idr-request` (C-2), `decoder-reset`; others are ignored.

## Open points (settled)

1. B1s: `tokio-tungstenite` over the fd (server role, `WebSocketStream::from_raw_socket`) is fine for the
   session; the front does not use it for the hand-off phase.
2. Stats aggregation across preempts: the session's counters are per process; the front adds its own.
3. Max datagram: 64 KiB; `rdcleanpath_req` is < 8 KiB in practice.
