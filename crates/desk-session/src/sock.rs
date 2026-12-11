//! The session socket API v1 (frozen with B1f; pod-desk docs/session-socket-api.md): the front (root)
//! hands desktop connections to this session over `/run/pod-desk-USER/session.sock`, a SOCK_SEQPACKET
//! socket. One datagram = one JSON object (<= 64 KiB), with at most one fd (SCM_RIGHTS); `"v":1` in every
//! message. The peer must be the front's uid (SO_PEERCRED; root in production).
//!
//! | front -> session | answer |
//! | `hello` | `hello` with pid, display, size, encoders |
//! | `attach` + fd | `attached` or `refused`; later `ended` when the connection ends |
//! | `road` | none (bounds move within one pipeline pass) |
//! | `revoke` | none (the connection ends; `ended` with reason "revoked") |
//! | `stats` | `{"op":"stats","v":1,"stats":{...}}` |
//!
//! This module is the protocol and the descriptor passing; what an attach does is the [`Handler`]'s.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::{info, warn};

use crate::flow::{Bounds, Road};

pub const MAX_DATAGRAM: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct WireBounds {
    pub start_kbps: u32,
    pub cap_kbps: u32,
    pub min_kbps: u32,
    pub fps_cap: u32,
    pub max_w: u16,
    pub max_h: u16,
}

impl From<WireBounds> for Bounds {
    fn from(b: WireBounds) -> Self {
        Bounds {
            start_kbps: b.start_kbps,
            cap_kbps: b.cap_kbps.max(1),
            min_kbps: b.min_kbps.min(b.cap_kbps),
            fps_cap: b.fps_cap.max(1),
            max_w: b.max_w,
            max_h: b.max_h,
        }
    }
}

/// One `attach`, decoded and checked.
#[derive(Debug)]
pub struct Attach {
    pub conn: String,
    pub login: String,
    pub peer: String,
    pub road: Road,
    pub bounds: Bounds,
    pub client_caps: Vec<String>,
    /// The RDCleanPath request the front read (DER).
    pub rdcleanpath_req: Vec<u8>,
    /// Bytes the front read past the upgrade (normally none).
    pub ws_leftover: Vec<u8>,
}

/// What the session does with the API's messages.
pub trait Handler: Send + Sync + 'static {
    /// `(display, (w, h), encoders)` for `hello`.
    fn hello(&self) -> (String, (u16, u16), Vec<String>);
    /// Starts the connection on `fd` (the upgraded WebSocket stream). `ended` must be called exactly once
    /// when it ends (also when it fails to start after `Ok`). `Err(reason)` refuses it.
    fn attach(&self, a: Attach, fd: OwnedFd, ended: Ended) -> Result<(), String>;
    fn road(&self, conn: &str, road: Road, bounds: Bounds);
    fn stats(&self) -> Value;
}

/// Reports the end of one connection to the front that attached it.
pub struct Ended {
    conn: String,
    front: Arc<FrontConn>,
    registry: Arc<Registry>,
}

impl Ended {
    pub fn report(self, reason: &str) {
        let reason = self.registry.take(&self.conn).unwrap_or_else(|| reason.to_string());
        info!(conn = %self.conn, %reason, "connection ended");
        let _ = self
            .front
            .send(&json!({"op":"ended","v":1,"conn":self.conn,"reason":reason}), None);
    }
}

/// The open connections: conn -> a dup of its fd (to shut down on revoke) and, once revoked, the reason.
/// (the front connection that attached it, a dup of its fd, the revoke reason once revoked)
type Entry = (u64, OwnedFd, Option<String>);

#[derive(Default)]
struct Registry {
    /// conn -> (the front connection that attached it, a dup of its fd, the revoke reason once revoked)
    conns: Mutex<HashMap<String, Entry>>,
}

impl Registry {
    fn add(&self, front: u64, conn: &str, dup: OwnedFd) {
        self.conns.lock().unwrap().insert(conn.to_string(), (front, dup, None));
    }

    fn revoke(&self, conn: &str, reason: &str) -> bool {
        let mut m = self.conns.lock().unwrap();
        let Some((_, fd, why)) = m.get_mut(conn) else {
            return false;
        };
        shut(fd, why, reason);
        true
    }

    /// The front connection that attached these connections closed (the front restarted or died): no one
    /// re-checks their rights any more, so they end; the page reconnects through a fresh attach, which
    /// passes identity, ticket and the capability check again (front review 1, MAJOR 1).
    fn revoke_front(&self, front: u64) -> usize {
        let mut m = self.conns.lock().unwrap();
        let mut n = 0;
        for (f, fd, why) in m.values_mut() {
            if *f == front && why.is_none() {
                shut(fd, why, "the front's control connection closed");
                n += 1;
            }
        }
        n
    }

    /// Forgets the connection; gives the revoke reason when it was revoked.
    fn take(&self, conn: &str) -> Option<String> {
        self.conns.lock().unwrap().remove(conn).and_then(|(_, _, why)| why)
    }

    fn has(&self, conn: &str) -> bool {
        self.conns.lock().unwrap().contains_key(conn)
    }
}

fn shut(fd: &OwnedFd, why: &mut Option<String>, reason: &str) {
    *why = Some(format!("revoked: {reason}"));
    // SAFETY: shutdown on an fd we own; the session's other copy sees EOF, so the connection ends.
    unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_RDWR) };
}

struct FrontConn {
    id: u64,
    fd: OwnedFd,
}

impl FrontConn {
    fn send(&self, msg: &Value, fd: Option<RawFd>) -> io::Result<()> {
        send_msg(self.fd.as_raw_fd(), msg.to_string().as_bytes(), fd)
    }
}

fn last_err() -> io::Error {
    io::Error::last_os_error()
}

/// Sends one datagram with an optional fd.
pub fn send_msg(sock: RawFd, data: &[u8], fd: Option<RawFd>) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut _,
        iov_len: data.len(),
    };
    let mut cbuf = [0u8; 64];
    // SAFETY: msghdr/cmsg set up as cmsg(3) describes; every pointer outlives the call.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        if let Some(fd) = fd {
            msg.msg_control = cbuf.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<RawFd>(), fd);
        }
        if libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) < 0 {
            return Err(last_err());
        }
    }
    Ok(())
}

/// Receives one datagram and at most one fd. `Ok(None)` at the peer's end. Extra fds are closed; a
/// truncated datagram is an error (the front never sends more than 64 KiB).
pub fn recv_msg(sock: RawFd) -> io::Result<Option<(Vec<u8>, Option<OwnedFd>)>> {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut cbuf = [0u64; 32];
    // SAFETY: as in send_msg; the received fds are taken into OwnedFd at once.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&cbuf) as _;
        let n = libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC);
        if n < 0 {
            return Err(last_err());
        }
        let mut fds = Vec::new();
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(c).cast::<RawFd>();
                let count = ((*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / std::mem::size_of::<RawFd>();
                for i in 0..count {
                    fds.push(OwnedFd::from_raw_fd(std::ptr::read_unaligned(data.add(i))));
                }
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
        if n == 0 && fds.is_empty() {
            return Ok(None);
        }
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "datagram or its fds truncated",
            ));
        }
        buf.truncate(n as usize);
        let fd = fds.into_iter().next();
        Ok(Some((buf, fd)))
    }
}

fn peer_uid(fd: RawFd) -> io::Result<u32> {
    // SAFETY: getsockopt into a ucred of the right size.
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        ) < 0
        {
            return Err(last_err());
        }
        Ok(cred.uid)
    }
}

/// Binds the API socket (0600, replacing a stale one) and serves fronts from `front_uid`, one thread per
/// front connection (the front connects once and keeps the socket open).
pub fn serve(path: &Path, front_uid: u32, handler: Arc<dyn Handler>) -> io::Result<()> {
    let _ = std::fs::remove_file(path);
    // SAFETY: plain socket calls, every result checked; the fd goes into OwnedFd at once.
    let listener = unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(last_err());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let p = path.as_os_str().as_bytes();
        if p.len() >= addr.sun_path.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "socket path too long"));
        }
        for (d, s) in addr.sun_path.iter_mut().zip(p) {
            *d = *s as libc::c_char;
        }
        let old = libc::umask(0o177);
        let r = libc::bind(
            fd.as_raw_fd(),
            (&raw const addr).cast(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        );
        libc::umask(old);
        if r < 0 || libc::listen(fd.as_raw_fd(), 8) < 0 {
            return Err(last_err());
        }
        fd
    };
    info!(path = %path.display(), front_uid, "session socket API v1 listening");
    let registry = Arc::new(Registry::default());
    std::thread::Builder::new().name("session-api".into()).spawn(move || {
        let mut next_front = 0u64;
        loop {
            // SAFETY: accept4 on our listener; the result goes into OwnedFd.
            let c = unsafe {
                libc::accept4(
                    listener.as_raw_fd(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_CLOEXEC,
                )
            };
            if c < 0 {
                warn!(e = %last_err(), "session API accept");
                std::thread::sleep(std::time::Duration::from_millis(200));
                continue;
            }
            // SAFETY: c is a new fd from accept4.
            let c = unsafe { OwnedFd::from_raw_fd(c) };
            match peer_uid(c.as_raw_fd()) {
                Ok(uid) if uid == front_uid => {}
                Ok(uid) => {
                    warn!(uid, "session API: peer is not the front; closed");
                    continue;
                }
                Err(e) => {
                    warn!(%e, "session API: SO_PEERCRED");
                    continue;
                }
            }
            next_front += 1;
            let id = next_front;
            let (h, r) = (Arc::clone(&handler), Arc::clone(&registry));
            let _ = std::thread::Builder::new()
                .name("session-api-front".into())
                .spawn(move || {
                    front_loop(Arc::new(FrontConn { id, fd: c }), &*h, &r);
                    let n = r.revoke_front(id);
                    if n > 0 {
                        info!(front = id, n, "front control connection closed: its connections end");
                    }
                });
        }
    })?;
    Ok(())
}

fn front_loop(front: Arc<FrontConn>, h: &dyn Handler, registry: &Arc<Registry>) {
    loop {
        let (data, fd) = match recv_msg(front.fd.as_raw_fd()) {
            Ok(Some(m)) => m,
            Ok(None) => return,
            Err(e) => {
                warn!(%e, "session API: receive");
                return;
            }
        };
        let reply = match serde_json::from_slice::<Value>(&data) {
            Ok(msg) => dispatch(&msg, fd, h, &front, registry),
            Err(e) => Some(json!({"op":"error","v":1,"reason":format!("not JSON: {e}")})),
        };
        if let Some(r) = reply
            && let Err(e) = front.send(&r, None)
        {
            warn!(%e, "session API: send");
            return;
        }
    }
}

fn conn_id_ok(c: &str) -> bool {
    c.len() == 16 && c.bytes().all(|b| b.is_ascii_hexdigit())
}

fn dispatch(
    msg: &Value,
    fd: Option<OwnedFd>,
    h: &dyn Handler,
    front: &Arc<FrontConn>,
    registry: &Arc<Registry>,
) -> Option<Value> {
    let op = msg["op"].as_str().unwrap_or("");
    if msg["v"].as_u64() != Some(1) {
        return Some(json!({"op":"error","v":1,"reason":"unsupported version (v must be 1)"}));
    }
    if op != "attach" && fd.is_some() {
        return Some(json!({"op":"error","v":1,"reason":format!("{op} carries no fd")}));
    }
    let conn = msg["conn"].as_str().unwrap_or("").to_string();
    match op {
        "hello" => {
            let (display, (w, h_), encoders) = h.hello();
            Some(
                json!({"op":"hello","v":1,"pid":std::process::id(),"display":display,"size":[w,h_],"encoders":encoders}),
            )
        }
        "attach" => {
            let refuse = |reason: String| Some(json!({"op":"refused","v":1,"conn":conn,"reason":reason}));
            let Some(fd) = fd else {
                return refuse("attach needs the connection's fd".into());
            };
            let a = match parse_attach(msg) {
                Ok(a) => a,
                Err(e) => return refuse(e),
            };
            if registry.has(&a.conn) {
                return refuse("conn already attached".into());
            }
            let dup = match fd.try_clone() {
                Ok(d) => d,
                Err(e) => return refuse(format!("dup: {e}")),
            };
            registry.add(front.id, &a.conn, dup);
            let ended = Ended {
                conn: a.conn.clone(),
                front: Arc::clone(front),
                registry: Arc::clone(registry),
            };
            match h.attach(a, fd, ended) {
                Ok(()) => Some(json!({"op":"attached","v":1,"conn":conn})),
                Err(reason) => {
                    registry.take(&conn);
                    refuse(reason)
                }
            }
        }
        "road" => {
            match (
                msg["road"].as_str().map(str::parse::<Road>),
                serde_json::from_value::<WireBounds>(msg["bounds"].clone()),
            ) {
                (Some(Ok(road)), Ok(b)) if registry.has(&conn) => h.road(&conn, road, b.into()),
                (Some(Ok(_)), Ok(_)) => info!(%conn, "road update for a connection that is not open; ignored"),
                _ => return Some(json!({"op":"error","v":1,"conn":conn,"reason":"road: bad road or bounds"})),
            }
            None
        }
        "revoke" => {
            let reason = msg["reason"].as_str().unwrap_or("revoked");
            if !registry.revoke(&conn, reason) {
                info!(%conn, "revoke for a connection that is not open; ignored");
            }
            None
        }
        "stats" => Some(json!({"op":"stats","v":1,"stats":h.stats()})),
        _ => Some(json!({"op":"error","v":1,"reason":format!("unknown op {op:?}")})),
    }
}

fn parse_attach(msg: &Value) -> Result<Attach, String> {
    let s = |k: &str| {
        msg[k]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("attach: {k} missing"))
    };
    let conn = s("conn")?;
    if !conn_id_ok(&conn) {
        return Err("attach: conn must be 16 hex characters".into());
    }
    let road = s("road")?.parse::<Road>().map_err(|e| e.to_string())?;
    let bounds: WireBounds =
        serde_json::from_value(msg["bounds"].clone()).map_err(|e| format!("attach: bounds: {e}"))?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let rdcleanpath_req = b64
        .decode(s("rdcleanpath_req")?)
        .map_err(|e| format!("attach: rdcleanpath_req: {e}"))?;
    if rdcleanpath_req.is_empty() {
        return Err("attach: rdcleanpath_req is empty".into());
    }
    let ws_leftover = match msg["ws_leftover"].as_str() {
        None | Some("") => Vec::new(),
        Some(v) => b64.decode(v).map_err(|e| format!("attach: ws_leftover: {e}"))?,
    };
    let client_caps = msg["client_caps"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    Ok(Attach {
        conn,
        login: s("login")?,
        peer: msg["peer"].as_str().unwrap_or("").to_string(),
        road,
        bounds: bounds.into(),
        client_caps,
        rdcleanpath_req,
        ws_leftover,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[derive(Default)]
    struct Fake {
        events: Mutex<Vec<String>>,
        ended: Mutex<Vec<Ended>>,
        fds: Mutex<Vec<OwnedFd>>,
    }

    impl Handler for Fake {
        fn hello(&self) -> (String, (u16, u16), Vec<String>) {
            (":61".into(), (1920, 1080), vec!["openh264".into()])
        }
        fn attach(&self, a: Attach, fd: OwnedFd, ended: Ended) -> Result<(), String> {
            self.events.lock().unwrap().push(format!(
                "attach {} {} {:?} {} {} caps={:?}",
                a.conn,
                a.road.as_str(),
                a.bounds,
                a.rdcleanpath_req.len(),
                a.ws_leftover.len(),
                a.client_caps
            ));
            self.fds.lock().unwrap().push(fd);
            self.ended.lock().unwrap().push(ended);
            Ok(())
        }
        fn road(&self, conn: &str, road: Road, bounds: Bounds) {
            self.events
                .lock()
                .unwrap()
                .push(format!("road {conn} {} {}", road.as_str(), bounds.cap_kbps));
        }
        fn stats(&self) -> Value {
            json!({"frames_sent": 7})
        }
    }

    fn connect(path: &Path) -> OwnedFd {
        // SAFETY: test-only socket setup, results checked.
        unsafe {
            let fd = OwnedFd::from_raw_fd(libc::socket(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
            ));
            let mut addr: libc::sockaddr_un = std::mem::zeroed();
            addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
            for (d, s) in addr.sun_path.iter_mut().zip(path.as_os_str().as_bytes()) {
                *d = *s as libc::c_char;
            }
            for _ in 0..50 {
                if libc::connect(
                    fd.as_raw_fd(),
                    (&raw const addr).cast(),
                    std::mem::size_of::<libc::sockaddr_un>() as _,
                ) == 0
                {
                    return fd;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            panic!("connect: {}", last_err());
        }
    }

    fn ask(fd: &OwnedFd, v: Value, pass: Option<RawFd>) -> Value {
        send_msg(fd.as_raw_fd(), v.to_string().as_bytes(), pass).unwrap();
        let (data, _) = recv_msg(fd.as_raw_fd()).unwrap().unwrap();
        serde_json::from_slice(&data).unwrap()
    }

    fn bounds() -> Value {
        json!({"start_kbps":3000,"cap_kbps":6000,"min_kbps":500,"fps_cap":30,"max_w":1920,"max_h":1080})
    }

    #[test]
    fn the_whole_protocol() {
        let dir = std::env::temp_dir().join(format!("pd-sock-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session.sock");
        let fake = Arc::new(Fake::default());
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        serve(&path, me, Arc::clone(&fake) as Arc<dyn Handler>).unwrap();
        let mode = std::fs::metadata(&path).map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777);
        assert_eq!(mode.unwrap(), 0o600);
        let front = connect(&path);

        let r = ask(&front, json!({"op":"hello","v":1}), None);
        assert_eq!(
            (r["op"].as_str(), r["display"].as_str(), r["size"][0].as_u64()),
            (Some("hello"), Some(":61"), Some(1920))
        );
        assert_eq!(ask(&front, json!({"op":"hello","v":2}), None)["op"], "error");

        // attach with the client end of a socketpair as the WebSocket stream
        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let req = base64::engine::general_purpose::STANDARD.encode([0x30, 0x03, 0x02, 0x01, 0x01]);
        let attach = json!({"op":"attach","v":1,"conn":"0123456789abcdef","login":"tailnet:a@b","peer":"100.64.0.1",
            "road":"public-derp","bounds":bounds(),"client_caps":["idr-request"],"rdcleanpath_req":req,"ws_leftover":""});
        assert_eq!(ask(&front, attach.clone(), None)["op"], "refused", "no fd");
        let r = ask(&front, attach.clone(), Some(theirs.as_raw_fd()));
        assert_eq!(
            (r["op"].as_str(), r["conn"].as_str()),
            (Some("attached"), Some("0123456789abcdef"))
        );
        assert_eq!(
            ask(&front, attach, Some(theirs.as_raw_fd()))["op"],
            "refused",
            "same conn twice"
        );
        drop(theirs);
        let bad = json!({"op":"attach","v":1,"conn":"xyz","login":"l","road":"direct","bounds":bounds(),"rdcleanpath_req":req});
        let (_o2, t2) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(ask(&front, bad, Some(t2.as_raw_fd()))["op"], "refused", "bad conn id");

        // the session got a working fd
        {
            use std::io::{Read as _, Write as _};
            let fds = fake.fds.lock().unwrap();
            let mut s = std::os::unix::net::UnixStream::from(fds[0].try_clone().unwrap());
            s.write_all(b"ping").unwrap();
            let mut b = [0u8; 4];
            ours.read_exact(&mut b).unwrap();
            assert_eq!(&b, b"ping");
        }

        // road (no answer), stats
        send_msg(
            front.as_raw_fd(),
            json!({"op":"road","v":1,"conn":"0123456789abcdef","road":"direct","bounds":bounds()})
                .to_string()
                .as_bytes(),
            None,
        )
        .unwrap();
        let r = ask(&front, json!({"op":"stats","v":1}), None);
        assert_eq!(r["stats"]["frames_sent"], 7);

        // revoke: the session's fd is shut down (the client side sees EOF), then `ended` carries the reason
        send_msg(
            front.as_raw_fd(),
            json!({"op":"revoke","v":1,"conn":"0123456789abcdef","reason":"cap lost"})
                .to_string()
                .as_bytes(),
            None,
        )
        .unwrap();
        {
            use std::io::Read as _;
            let mut b = [0u8; 1];
            ours.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
            assert_eq!(ours.read(&mut b).unwrap(), 0);
        }
        let e = fake.ended.lock().unwrap().pop().unwrap();
        e.report("client closed");
        let (data, _) = recv_msg(front.as_raw_fd()).unwrap().unwrap();
        let v: Value = serde_json::from_slice(&data).unwrap();
        assert_eq!(
            (v["op"].as_str(), v["reason"].as_str()),
            (Some("ended"), Some("revoked: cap lost"))
        );

        let ev = fake.events.lock().unwrap().clone();
        assert!(ev[0].starts_with("attach 0123456789abcdef public-derp"), "{ev:?}");
        assert!(ev[0].ends_with("5 0 caps=[\"idr-request\"]"), "{ev:?}");
        assert_eq!(ev[1], "road 0123456789abcdef direct 6000");

        // MAJOR 1: a second front connection attaches; when it closes, its connection is shut down and
        // `ended` (to that front, now gone) is not needed: the stream itself ends.
        {
            let f2 = connect(&path);
            let (mut o3, t3) = std::os::unix::net::UnixStream::pair().unwrap();
            let a3 = json!({"op":"attach","v":1,"conn":"fedcba9876543210","login":"tailnet:a@b","road":"direct",
                "bounds":bounds(),"rdcleanpath_req":req});
            assert_eq!(ask(&f2, a3, Some(t3.as_raw_fd()))["op"], "attached");
            drop(t3);
            drop(f2);
            use std::io::Read as _;
            let mut b = [0u8; 1];
            o3.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
            assert_eq!(o3.read(&mut b).unwrap(), 0, "the stream ends when its front goes");
            let e = fake.ended.lock().unwrap().pop().unwrap();
            assert_eq!(e.conn, "fedcba9876543210");
            assert_eq!(
                e.registry.take(&e.conn).as_deref(),
                Some("revoked: the front's control connection closed")
            );
        }

        // a peer with another uid is closed at once
        let (tx, rx) = mpsc::channel();
        let p2 = dir.join("other.sock");
        serve(&p2, me.wrapping_add(1), Arc::new(Fake::default())).unwrap();
        let f2 = connect(&p2);
        std::thread::spawn(move || tx.send(recv_msg(f2.as_raw_fd()).map(|m| m.is_none())).unwrap());
        assert!(
            rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap().unwrap(),
            "closed without data"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
