//! RDCleanPath, server side. RDCleanPath is the preamble that IronRDP's web
//! client sends over a WebSocket before RDP: the destination, a token for
//! the proxy, and the X.224 connection request. The answer holds the X.224
//! confirm of the RDP server and its certificate chain, so that the browser
//! can do CredSSP with the server's public key. Two topologies use it:
//!
//! * **a gateway** in front of an RDP server (Windows TermService, xrdp):
//!   the gateway dials the server, does the TLS client handshake, and then
//!   moves the plaintext of RDP between the WebSocket and the TLS stream;
//! * **a server that is its own gateway** (an `ironrdp-server` embedder):
//!   the X.224 request goes into the server through a pipe, the server's
//!   confirm comes back, and the TLS of the browser's HTTPS is the only TLS.
//!
//! The parts:
//!
//! * [`accept`]: a sans-IO acceptor ([`Acceptor`]): bytes in, a whole
//!   [`Request`] out, with a size bound;
//! * [`reply`]: the bytes of each answer (the response, and each error);
//! * [`policy`]: which destination a request may name ([`Policy`]); the
//!   crate never dials the destination of a request;
//! * [`x224`]: the TPKT frame and the negotiation result of an X.224
//!   connection confirm;
//! * [`pin`]: the SHA-256 of the RDP server's leaf certificate ([`Pin`]);
//! * `io` (feature `io`): a request from a stream of WebSocket messages with
//!   a time bound, the confirm of a local server, and the splice;
//! * `proxy` (feature `proxy`): the gateway's TLS to the RDP server, with
//!   the certificate pinned and the handshake signature checked;
//! * `flow` (feature `io`): one whole connection for each topology,
//!   `serve_own` and `serve_gateway` (feature `proxy`);
//! * `rdp_cert_windows` (Windows only, pod-desk): the pin of TermService's
//!   certificate, read from `Win32_TSGeneralSetting` and the local store.
//!
//! **Rules.** No trust on first use and no "accept any certificate": the
//! caller gives the pin, from a source that is not the connection itself.
//! The crate does not dial: the caller connects to the address that the
//! policy gives and passes the stream. The crate keeps no global state,
//! reads no environment variable and prints nothing. The plaintext of RDP
//! is not logged.

// Unsafe code only in the Windows module, each block with its SAFETY line.
#![deny(unsafe_code)]

pub mod accept;
pub mod pin;
pub mod policy;
pub mod reply;
pub mod x224;

#[cfg(feature = "io")]
pub mod flow;
#[cfg(feature = "io")]
pub mod io;
#[cfg(feature = "proxy")]
pub mod proxy;
#[cfg(feature = "proxy")]
mod verify;

#[cfg(windows)]
pub mod rdp_cert_windows;

pub use accept::{AcceptError, Acceptor, Limits, Request};
pub use pin::Pin;
pub use policy::{Policy, Refusal};
pub use x224::Negotiation;

/// The codec under the crate, for a caller that needs a field that the crate
/// does not wrap.
pub use ironrdp_rdcleanpath as codec;
