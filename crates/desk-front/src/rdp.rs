//! `/rdp` on the serve road (spec §3.1, §3.4): the front checks the caller and the ticket, then hands the
//! accepted WebSocket's file descriptor to `pod-desk session` (docs/session-socket-api.md, FROZEN v1).
//!
//! 1. The upgrade passed the guard (exact Origin) and identity (`desktop: true`). The front answers the 101
//!    itself and takes the raw Unix stream from hyper (no WebSocket library: nothing may read past a frame).
//! 2. It reads client frames exactly, frame by frame, until the first RDCleanPath request is complete, and
//!    takes the ticket from its token (single use, kind `desk`, this caller). A refused ticket gets an
//!    RDCleanPath HTTP 403 and a close.
//! 3. It connects to `/run/pod-desk-USER/session.sock` (SOCK_SEQPACKET), sends `hello`, then `attach` with the
//!    request's DER and the stream's fd (SCM_RIGHTS), and keeps a dup of the fd only to `shutdown()` it.
//! 4. While the session holds the connection: the road every 2 s (`road` on a change), the right every 60 s
//!    (`revoke` + shutdown when it is gone); `ended` from the session stops the watch.

use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use ironrdp_rdcleanpath::{DetectionResult, RDCleanPathMessage, RDCleanPathPdu};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;

use crate::guard::Refusal;
use crate::identity::{Caller, WhoisSource};
use crate::server::App;
use crate::tickets::Kind;

const MAX_FIRST_PDU: usize = 64 << 10;
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

pub async fn handler<W: WhoisSource + 'static>(
    State(app): State<Arc<App<W>>>,
    mut req: Request,
) -> Result<Response, Refusal> {
    let c = crate::server::caller(&app, req.headers()).await?;
    if !c.grant.desktop {
        return Err(Refusal::forbidden("no desktop right"));
    }
    let h = req.headers();
    let ws = h
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let v13 = h.get(header::SEC_WEBSOCKET_VERSION).is_some_and(|v| v == "13");
    let Some(key) = h.get(header::SEC_WEBSOCKET_KEY).map(|k| k.as_bytes().to_vec()) else {
        return Err(Refusal {
            status: StatusCode::BAD_REQUEST,
            reason: "not a WebSocket upgrade",
        });
    };
    if !ws || !v13 {
        return Err(Refusal {
            status: StatusCode::BAD_REQUEST,
            reason: "not a WebSocket 13 upgrade",
        });
    }
    let Some(on) = req.extensions_mut().remove::<OnUpgrade>() else {
        return Err(Refusal {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            reason: "no upgrade",
        });
    };
    let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(&key);
    tokio::spawn(async move {
        let login = c.login.clone();
        let r = async {
            let up = on.await?;
            // axum::serve uses hyper-util's auto builder, which wraps the stream to
            // replay protocol detection bytes. Recover both the socket and its unread prefix.
            let parts = hyper_util::server::conn::auto::upgrade::downcast::<TokioIo<UnixStream>>(up)
                .map_err(|_| anyhow::anyhow!("the upgraded connection is not the serve socket"))?;
            hand_off(app, c, parts.io.into_inner(), parts.read_buf.to_vec()).await
        }
        .await;
        if let Err(e) = r {
            tracing::info!(%login, error = %e, "desktop connection ended");
        }
    });
    let mut resp = StatusCode::SWITCHING_PROTOCOLS.into_response();
    let hm = resp.headers_mut();
    hm.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    hm.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    hm.insert(
        header::SEC_WEBSOCKET_ACCEPT,
        HeaderValue::from_str(&accept).map_err(|_| Refusal::forbidden("key"))?,
    );
    Ok(resp)
}

/// Reads exactly `n` bytes, the bytes hyper had buffered first.
async fn read_exact(s: &mut UnixStream, pre: &mut Vec<u8>, n: usize) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(n);
    let take = n.min(pre.len());
    out.extend(pre.drain(..take));
    if out.len() < n {
        let mut rest = vec![0u8; n - out.len()];
        s.read_exact(&mut rest).await?;
        out.extend_from_slice(&rest);
    }
    Ok(out)
}

/// One client frame (RFC 6455: masked), read exactly. Returns (opcode, payload).
async fn read_frame(s: &mut UnixStream, pre: &mut Vec<u8>, max: usize) -> anyhow::Result<(u8, Vec<u8>)> {
    let h = read_exact(s, pre, 2).await?;
    let opcode = h[0] & 0x0f;
    anyhow::ensure!(h[0] & 0x70 == 0, "reserved bits set (no extensions are negotiated)");
    anyhow::ensure!(h[1] & 0x80 != 0, "client frame not masked");
    let mut len = u64::from(h[1] & 0x7f);
    if len == 126 {
        let b = read_exact(s, pre, 2).await?;
        len = u64::from(u16::from_be_bytes([b[0], b[1]]));
    } else if len == 127 {
        let b = read_exact(s, pre, 8).await?;
        len = u64::from_be_bytes(b.try_into().map_err(|_| anyhow::anyhow!("len"))?);
    }
    anyhow::ensure!(len as usize <= max, "frame too large before the RDCleanPath request");
    let mask = read_exact(s, pre, 4).await?;
    let mut p = read_exact(s, pre, len as usize).await?;
    for (i, b) in p.iter_mut().enumerate() {
        *b ^= mask[i % 4];
    }
    Ok((opcode, p))
}

async fn write_frame(s: &mut UnixStream, opcode: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut f = vec![0x80 | opcode];
    match payload.len() {
        n if n < 126 => f.push(n as u8),
        n if n < 65536 => {
            f.push(126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            f.push(127);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    f.extend_from_slice(payload);
    s.write_all(&f).await
}

async fn refuse(s: &mut UnixStream, status: u16) {
    if let Ok(der) = RDCleanPathPdu::new_http_error(status).to_der() {
        let _ = write_frame(s, 0x2, &der).await;
    }
    let _ = write_frame(s, 0x8, &1008u16.to_be_bytes()).await;
}

/// The bounds for a road (spec §3.1 item 4; numbers from front.toml).
pub fn bounds(cfg: &crate::config::FrontConfig, road: &str) -> serde_json::Value {
    let b = &cfg.bounds;
    let (start, cap, fps, w, h) = match road {
        "direct" => (8000, b.cap_direct_kbps, 60, 0, 0),
        "private-derp" => (6000, b.cap_private_derp_kbps, 60, 0, 0),
        "access" => (4000, b.cap_relay_kbps, 30, 1920, 1080),
        _ => (3000, b.cap_derp_kbps, 30, 1920, 1080),
    };
    serde_json::json!({"start_kbps": start.min(cap), "cap_kbps": cap, "min_kbps": b.min_kbps, "fps_cap": fps, "max_w": w, "max_h": h})
}

async fn hand_off<W: WhoisSource>(
    app: Arc<App<W>>,
    c: Caller,
    mut s: UnixStream,
    mut pre: Vec<u8>,
) -> anyhow::Result<()> {
    // 2. the first RDCleanPath request, frame by frame
    let mut buf = Vec::new();
    let total = loop {
        let (op, p) =
            tokio::time::timeout(Duration::from_secs(15), read_frame(&mut s, &mut pre, MAX_FIRST_PDU)).await??;
        match op {
            0x0 | 0x2 => buf.extend_from_slice(&p),
            0x9 => write_frame(&mut s, 0xA, &p).await?,
            0x8 => anyhow::bail!("closed before the RDCleanPath request"),
            _ => {}
        }
        anyhow::ensure!(buf.len() <= MAX_FIRST_PDU, "RDCleanPath request too large");
        match RDCleanPathPdu::detect(&buf) {
            DetectionResult::Detected { total_length, .. } if buf.len() >= total_length => break total_length,
            DetectionResult::Failed => {
                refuse(&mut s, 400).await;
                anyhow::bail!("not an RDCleanPath PDU");
            }
            _ => {}
        }
    };
    anyhow::ensure!(
        buf.len() == total,
        "bytes after the RDCleanPath request before its answer"
    );
    let pdu = RDCleanPathPdu::from_der(&buf).map_err(|e| anyhow::anyhow!("RDCleanPath DER: {e}"))?;
    let Ok(RDCleanPathMessage::Request { proxy_auth, .. }) = pdu.into_message() else {
        refuse(&mut s, 400).await;
        anyhow::bail!("not an RDCleanPath request");
    };
    let key = c.registry_key();
    let Some(viewer) = app.tickets.consume(&proxy_auth, &key, Kind::Desk, None) else {
        refuse(&mut s, 403).await;
        anyhow::bail!("ticket refused for {}", c.login);
    };

    // 3. the session
    let road = crate::server::road_of(&app, c.ip).await.to_string();
    let path = format!("/run/pod-desk-{}/session.sock", app.cfg.session_user);
    let conn: String = {
        let mut r = [0u8; 8];
        rand::fill(&mut r);
        r.iter().map(|b| format!("{b:02x}")).collect()
    };
    let mut generation = app.desktop.lock().await;
    if !viewer.permits(&generation) {
        drop(generation);
        refuse(&mut s, 409).await;
        anyhow::bail!("desktop superseded");
    }
    let std_stream = s.into_std()?;
    std_stream.set_nonblocking(false)?;
    let ws_fd: OwnedFd = std_stream.into();
    let keep = ws_fd.try_clone()?; // the dup kept for revoke
    let attach = serde_json::json!({
        "op": "attach", "v": 1, "conn": conn, "login": key, "peer": c.ip.to_string(), "road": road,
        "bounds": bounds(&app.cfg, &road), "client_caps": [],
        "rdcleanpath_req": B64.encode(&buf), "ws_leftover": B64.encode(&pre),
    });
    let user = app.cfg.session_user.clone();
    let ctl = tokio::task::spawn_blocking(move || -> anyhow::Result<OwnedFd> {
        let uid = desk_term::tmux::Tmux::new(&user)?.uid;
        let ctl = seqpacket_connect(&path)?;
        check_peer(&ctl, uid)?;
        send_msg(&ctl, br#"{"op":"hello","v":1}"#, None)?;
        let hello = recv_msg(&ctl, true)?;
        tracing::debug!(hello = %String::from_utf8_lossy(&hello), "session hello");
        send_msg(&ctl, attach.to_string().as_bytes(), Some(ws_fd.as_raw_fd()))?;
        drop(ws_fd); // the session holds its own copy now
        let r: serde_json::Value = serde_json::from_slice(&recv_msg(&ctl, true)?)?;
        anyhow::ensure!(r["op"] == "attached", "session refused: {}", r["reason"]);
        Ok(ctl)
    })
    .await??;
    // Keep displacement across front restarts, even for an offline viewer. Never store
    // the ticket or an identity here. A dropped control connection revokes its attach.
    let path = app.cfg.state_dir.join("desktop-generation");
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, &viewer.generation)?;
    std::fs::rename(tmp, path)?;
    *generation = viewer.generation;
    drop(generation);
    tracing::info!(login = %c.login, node = %c.node, %conn, %road, "desktop handed to the session");

    // 4. watch: road every 2 s, right every 60 s, `ended` from the session
    let ctl = Arc::new(ctl);
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    let mut last_check = Instant::now();
    let mut cur_road = road;
    loop {
        tick.tick().await;
        let c2 = Arc::clone(&ctl);
        let msg = tokio::task::spawn_blocking(move || recv_msg(&c2, false)).await?;
        match msg {
            Ok(m) if !m.is_empty() => {
                let v: serde_json::Value = serde_json::from_slice(&m).unwrap_or_default();
                if v["op"] == "ended" {
                    tracing::info!(login = %c.login, %conn, reason = %v["reason"], "desktop connection ended");
                    return Ok(());
                }
            }
            Ok(_) => {}
            Err(e) => anyhow::bail!("session socket: {e}"),
        }
        let road = crate::server::road_of(&app, c.ip).await.to_string();
        if road != cur_road {
            let m = serde_json::json!({"op": "road", "v": 1, "conn": conn, "road": road, "bounds": bounds(&app.cfg, &road)});
            let c2 = Arc::clone(&ctl);
            tokio::task::spawn_blocking(move || send_msg(&c2, m.to_string().as_bytes(), None)).await??;
            tracing::info!(%conn, from = %cur_road, to = %road, "road changed");
            cur_road = road;
        }
        if last_check.elapsed() >= crate::term::RECHECK {
            last_check = Instant::now();
            if !crate::term::still_allowed_kind(&app, &c, true).await {
                let m = serde_json::json!({"op": "revoke", "v": 1, "conn": conn, "reason": "capability gone"});
                let c2 = Arc::clone(&ctl);
                let _ = tokio::task::spawn_blocking(move || send_msg(&c2, m.to_string().as_bytes(), None)).await;
                // SAFETY: shutdown on the dup we own; the session's copy sees EOF/EPIPE.
                unsafe { libc::shutdown(keep.as_raw_fd(), libc::SHUT_RDWR) };
                tracing::info!(login = %c.login, %conn, "desktop revoked");
                return Ok(());
            }
        }
    }
}

fn check_peer(sock: &OwnedFd, expected: u32) -> anyhow::Result<()> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let size = std::mem::size_of_val(&cred) as libc::socklen_t;
    let mut len = size;
    // SAFETY: sock is live, cred and len are writable and sized for SO_PEERCRED.
    if unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    anyhow::ensure!(len == size && cred.uid == expected, "unexpected session socket peer");
    Ok(())
}

fn seqpacket_connect(path: &str) -> std::io::Result<OwnedFd> {
    // SAFETY: plain socket(2)/connect(2) with a sockaddr_un we fill and bound-check.
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let owned = OwnedFd::from_raw_fd(fd);
        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let p = path.as_bytes();
        if p.len() >= addr.sun_path.len() {
            return Err(std::io::Error::other("socket path too long"));
        }
        for (i, b) in p.iter().enumerate() {
            addr.sun_path[i] = *b as libc::c_char;
        }
        let len = (std::mem::size_of::<libc::sa_family_t>() + p.len() + 1) as libc::socklen_t;
        if libc::connect(fd, (&raw const addr).cast(), len) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let tv = libc::timeval { tv_sec: 10, tv_usec: 0 };
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast(),
            std::mem::size_of::<libc::timeval>() as _,
        );
        Ok(owned)
    }
}

/// One datagram, optionally with one fd (SCM_RIGHTS).
fn send_msg(sock: &OwnedFd, data: &[u8], fd: Option<RawFd>) -> std::io::Result<()> {
    // SAFETY: sendmsg with an iovec over `data` and, when given, a control buffer sized by CMSG_SPACE.
    unsafe {
        let mut iov = libc::iovec {
            iov_base: data.as_ptr() as *mut _,
            iov_len: data.len(),
        };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        let space = libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize;
        let mut cbuf = vec![0u8; space];
        if let Some(fd) = fd {
            msg.msg_control = cbuf.as_mut_ptr().cast();
            msg.msg_controllen = space as _;
            let cm = libc::CMSG_FIRSTHDR(&raw const msg);
            (*cm).cmsg_level = libc::SOL_SOCKET;
            (*cm).cmsg_type = libc::SCM_RIGHTS;
            (*cm).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(cm).cast::<RawFd>(), fd);
        }
        if libc::sendmsg(sock.as_raw_fd(), &raw const msg, libc::MSG_NOSIGNAL) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// One datagram; with `wait` false, an empty Vec when nothing is queued. A closed peer is an error.
fn recv_msg(sock: &OwnedFd, wait: bool) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; 64 << 10];
    let flags = if wait { 0 } else { libc::MSG_DONTWAIT };
    // SAFETY: recv into a buffer we own.
    let n = unsafe { libc::recv(sock.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), flags) };
    if n < 0 {
        let e = std::io::Error::last_os_error();
        if !wait && e.kind() == std::io::ErrorKind::WouldBlock {
            return Ok(Vec::new());
        }
        return Err(e);
    }
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "session closed the socket",
        ));
    }
    buf.truncate(n as usize);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_session_peer_before_handing_over_an_fd() {
        let (left, _right) = std::os::unix::net::UnixStream::pair().unwrap();
        let fd = OwnedFd::from(left);
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        check_peer(&fd, uid).unwrap();
        assert!(check_peer(&fd, uid ^ 1).is_err());
    }

    #[tokio::test]
    async fn frames_are_read_exactly() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        // two masked frames: "hello" then "x", then raw bytes that must stay unread
        let mk = |p: &[u8]| {
            let m = [1u8, 2, 3, 4];
            let mut f = vec![0x82, 0x80 | p.len() as u8];
            f.extend_from_slice(&m);
            f.extend(p.iter().enumerate().map(|(i, x)| x ^ m[i % 4]));
            f
        };
        let mut all = mk(b"hello");
        all.extend(mk(b"x"));
        all.extend_from_slice(b"REST");
        a.write_all(&all).await.unwrap();
        let mut pre = all[..3].to_vec(); // as if hyper had buffered 3 bytes
        b.read_exact(&mut [0u8; 3]).await.unwrap();
        let (op, p) = read_frame(&mut b, &mut pre, 1024).await.unwrap();
        assert_eq!((op, p.as_slice()), (2, &b"hello"[..]));
        let (_, p) = read_frame(&mut b, &mut pre, 1024).await.unwrap();
        assert_eq!(p, b"x");
        let mut rest = [0u8; 4];
        b.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"REST");
    }

    #[tokio::test]
    async fn unmasked_and_oversized_frames_refused() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        a.write_all(&[0x82, 0x05, b'h', b'e', b'l', b'l', b'o']).await.unwrap();
        assert!(read_frame(&mut b, &mut Vec::new(), 1024).await.is_err());
        let (mut a, mut b) = UnixStream::pair().unwrap();
        a.write_all(&[0x82, 0xFE, 0xFF, 0xFF]).await.unwrap();
        assert!(read_frame(&mut b, &mut Vec::new(), 1024).await.is_err());
    }

    #[test]
    fn seqpacket_fd_passing() {
        let mut sv = [0; 2];
        // SAFETY: socketpair into a 2-int array.
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, sv.as_mut_ptr()) },
            0
        );
        // SAFETY: both fds are fresh from socketpair.
        let (x, y) = unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };
        assert!(recv_msg(&y, false).unwrap().is_empty());
        let (p, _q) = std::os::unix::net::UnixStream::pair().unwrap();
        send_msg(&x, b"{\"op\":\"attach\"}", Some(p.as_raw_fd())).unwrap();
        assert_eq!(recv_msg(&y, true).unwrap(), b"{\"op\":\"attach\"}");
    }
}
