# desk-rdcleanpath (pod-rdcleanpath of podcrates, with the Windows pin reader)

RDCleanPath, server side (PodUtils/podcrates#336). RDCleanPath is the
preamble of browser RDP: IronRDP's web client (`iron-remote-desktop`)
sends it as the first WebSocket message, and Devolutions Gateway answers
it. This crate gives the server side for two topologies:

| topology | who does TLS with the browser | who does TLS with the RDP server | the crate gives |
| --- | --- | --- | --- |
| gateway in front of an RDP server (Windows TermService, xrdp) | the HTTPS front (`tailscale serve`, a reverse proxy) | the gateway, with the server's certificate pinned | `Acceptor`, `Policy`, `proxy::open`, `io::splice` |
| a server that is its own gateway (an `ironrdp-server` embedder) | the HTTPS front | none (the server runs with `TransportTls::AlreadyDone`) | `Acceptor`, `io::exchange_x224` over a pipe to the server, the server's own certificate in the response |

## The PDUs

| PDU | direction | fields that this crate reads or writes |
| --- | --- | --- |
| request | client to gateway | version 3390, `destination`, `proxy_auth` (the token), `server_auth`, `preconnection_blob`, `x224_connection_pdu` (the X.224 connection request) |
| response | gateway to client | `x224_connection_pdu` (the server's confirm), `server_cert_chain` (DER, the leaf first), `server_addr` |
| error | gateway to client | `error_code` 1 (general) with an HTTP status, a WSA code or a TLS alert; or 2 (negotiation) with the server's confirm |

The codec is `ironrdp-rdcleanpath` 0.3.1 (MIT OR Apache-2.0, pure Rust over
`der` 0.8, about 800 lines). It is the codec of the web client and of
Devolutions Gateway, so the bytes are the same on each side. A codec of our
own would have to follow each change of that format; the dependency is
small and has no C. VMConnect requests (no X.224) are refused.

## API

| item | what |
| --- | --- |
| `Acceptor::new(Limits)`, `push(bytes)` | sans-IO: bytes in, `Ok(None)` until a whole `Request`; refuses a PDU over `Limits::max_pdu` from its DER header, before its body comes |
| `Request` | `destination`, `token`, `server_auth`, `preconnection_blob`, `x224`, `leftover` (the RDP bytes after the PDU); `Debug` shows the length of the token, not the token |
| `Policy::local_only(addr)`, `with_names(..)`, `check(destination)` | the address to dial, or a `Refusal`; the destination of a request is never dialled as is |
| `reply::{response, http_error, negotiation_error, tls_error, wsa_error, general_error, wsa_of}` | the bytes of each answer |
| `x224::{tpkt_len, negotiation, Negotiation}` | one TPKT frame, and what the server selected or refused |
| `Pin::of_certificate`, `Pin::parse`, `Display` (`sha256/HEX`) | the SHA-256 of the RDP server's leaf certificate |
| `io::read_request(rx, limits)` (feature `io`) | a request from a stream of binary messages, within `limits.deadline` |
| `io::exchange_x224(server, x224, limits)` (feature `io`) | send the X.224 request, read one whole TPKT (at most `limits.max_tpkt`), within the deadline |
| `io::splice(rx, tx, server, leftover, counters)` (feature `io`) | both ways until one side ends; `Counters` (bytes up and down); returns which side ended |
| `flow::serve_own(rx, tx, limits, check, connect, cert_chain, server_addr, counters)` (feature `io`) | one whole connection into a server that is its own gateway: request, token check (`Err(status)` refuses), the pipe opens only after the check, X.224 over the pipe, the response with the server's own certificate, the splice |
| `flow::serve_gateway(rx, tx, &policy, &upstream, check, dial, counters)` (feature `proxy`) | one whole connection through a gateway: request, token check, destination policy, dial of the policy's address, `proxy::open`, the response, the splice; each failure before the splice is answered with its error PDU |
| `proxy::open(stream, x224, &Upstream)` (feature `proxy`) | the X.224 exchange, then TLS with the pin; `Opened { tls, x224_confirm, protocol, chain }`, `Opened::reply()`; `ProxyError::reply()` gives the error PDU |

The WebSocket is the caller's: `rx` is a `Stream` of binary messages and
`tx` a `Sink` of binary messages, so axum, tungstenite and `pod-ws` fit
with a map.

## Features

| feature | adds | dependencies |
| --- | --- | --- |
| (none) | the codec, the acceptor, the policy, X.224, the pin | `ironrdp-rdcleanpath`, `sha2` |
| `io` | the tokio helpers | `tokio` (`io-util`, `time`), `futures-util` |
| `proxy` | the gateway's TLS | `rustls`, `tokio-rustls`; the caller gives the provider |

## Rules

* **The pin.** The gateway takes only the leaf certificate whose SHA-256 is
  the pin, and the handshake signature must verify with that certificate's
  key (`tests/proxy.rs`: `another_certificate_is_refused_and_named`,
  `the_pinned_certificate_without_its_key_is_refused`). The caller reads
  the pin from the server's own configuration, not from the connection: on
  Windows, the certificate that `Win32_TSGeneralSetting` names
  (`SSLCertificateSHA1Hash`), read from the local machine store. There is
  no trust on first use and no "accept any certificate". On
  `ProxyError::PinMismatch { seen }` the caller can read the pin again
  (the server renewed its certificate) and try once more.
* **No dial.** The caller dials the address of its `Policy` and gives the
  stream, with `TCP_NODELAY` set. The crate never dials the destination of
  a request.
* **Bounds.** `Limits::max_pdu` (64 KiB), `Limits::max_tpkt` (1 KiB),
  `Limits::deadline` (15 s) for the request, for the X.224 exchange and for
  the TLS handshake, each.
* **The plaintext of RDP.** A gateway holds it between the WebSocket and the
  TLS stream. The crate does not log it, and `Request`'s `Debug` hides the
  token and the preconnection blob.
* **The end of a TLS server.** TermService closes TCP with no TLS
  `close_notify`; the splice takes that as the end of the server's side.
* **TLS versions.** TLS 1.2 and 1.3 (`with_safe_default_protocol_versions`):
  TermService on Windows Server 2016 and older has no TLS 1.3. No SNI is
  sent (the server name is the dialled IP address).

## Not in this crate yet

* The RDPGFX tap of #336 (frame and acknowledgement counters, a rewrite of
  `queueDepth`): a later entry.
* A fuzz target of `Acceptor::push`, and the `wasm32-unknown-unknown` build
  of the codec in CI: a later entry. The default build has no tokio and no
  rustls.
* Vectors captured from a real session of the web client and of Devolutions
  Gateway: a later entry. The tests encode with the same codec.
