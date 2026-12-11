//! The serve road on Windows: V1b(c) failed (tailscale 1.106.4: "unix socket serve target is not supported
//! on Windows"), so `tailscale serve` proxies to a loopback TCP port, and the front accepts a connection
//! only when the process on its other end is `tailscaled.exe` (spec §3.5, review 1 #16). Any local process
//! can connect to a loopback port and send `Tailscale-User-Login` and `X-Forwarded-For` of its choice; whois
//! would then confirm the forgery, so this rule is the only guard on that road.
//!
//! For each accepted connection: `GetExtendedTcpTable` (IPv4, owner PID) finds the row whose local end is
//! the connection's peer and whose remote end is the listener; `QueryFullProcessImageNameW` gives that
//! process's image path, which must equal the configured `tailscaled.exe` (default
//! `%ProgramFiles%\Tailscale\tailscaled.exe`, a directory only administrators can write). A local
//! administrator can still replace it (R14); that is the accepted residue.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

/// The default path of tailscaled on Windows.
pub fn default_tailscaled() -> PathBuf {
    let pf = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    Path::new(&pf).join("Tailscale").join("tailscaled.exe")
}

fn v4(sa: SocketAddr) -> Option<SocketAddrV4> {
    match sa {
        SocketAddr::V4(a) => Some(a),
        SocketAddr::V6(a) => a.ip().to_ipv4_mapped().map(|ip| SocketAddrV4::new(ip, a.port())),
    }
}

/// The PID of the process that owns the TCP endpoint `peer` connected to `local`.
#[allow(unsafe_code)]
pub fn owner_pid(peer: SocketAddr, local: SocketAddr) -> io::Result<u32> {
    let (peer, local) = (
        v4(peer).ok_or_else(|| io::Error::other("IPv4 loopback only"))?,
        v4(local).ok_or_else(|| io::Error::other("IPv4 loopback only"))?,
    );
    let mut size = 0u32;
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..4 {
        // SAFETY: `buf` holds `size` bytes (u64 for the table's alignment); the call writes at most that.
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc == ERROR_INSUFFICIENT_BUFFER {
            buf = vec![0u64; (size as usize).div_ceil(8) + 64];
            size = (buf.len() * 8) as u32;
            continue;
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        // MIB_TCPTABLE_OWNER_PID: dwNumEntries (u32), then the rows (each 24 bytes, 4-aligned).
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), size as usize) };
        let n = u32::from_ne_bytes(bytes[..4].try_into().unwrap_or_default()) as usize;
        let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        for i in 0..n {
            let off = 4 + i * row_size;
            let Some(raw) = bytes.get(off..off + row_size) else {
                break;
            };
            // SAFETY: `raw` is one whole row of the table; read unaligned.
            let row: MIB_TCPROW_OWNER_PID = unsafe { std::ptr::read_unaligned(raw.as_ptr().cast()) };
            let addr = |a: u32, p: u32| SocketAddrV4::new(Ipv4Addr::from(a.to_ne_bytes()), u16::from_be(p as u16));
            if addr(row.dwLocalAddr, row.dwLocalPort) == peer && addr(row.dwRemoteAddr, row.dwRemotePort) == local {
                return Ok(row.dwOwningPid);
            }
        }
        return Err(io::Error::new(io::ErrorKind::NotFound, "no TCP row for the peer"));
    }
    Err(io::Error::other("the TCP table kept growing"))
}

/// The image path of a process.
#[allow(unsafe_code)]
pub fn image_path(pid: u32) -> io::Result<PathBuf> {
    // SAFETY: a plain open; the handle is closed below.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u16; 1024];
    let mut n = buf.len() as u32;
    // SAFETY: `buf` holds `n` units.
    let ok = unsafe { QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut n) };
    let err = io::Error::last_os_error();
    // SAFETY: the handle opened above, closed once.
    unsafe { CloseHandle(h) };
    if ok == 0 {
        return Err(err);
    }
    Ok(PathBuf::from(String::from_utf16_lossy(&buf[..n as usize])))
}

/// True when the process on the other end of `peer` -> `local` is `tailscaled`.
pub fn peer_is(peer: SocketAddr, local: SocketAddr, tailscaled: &Path) -> io::Result<bool> {
    let pid = owner_pid(peer, local)?;
    let path = image_path(pid)?;
    Ok(path
        .to_string_lossy()
        .eq_ignore_ascii_case(&tailscaled.to_string_lossy()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_process_is_found_as_the_peer_and_is_not_tailscaled() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = l.local_addr().unwrap();
        let _c = std::net::TcpStream::connect(local).unwrap();
        let (_s, peer) = l.accept().unwrap();
        assert_eq!(owner_pid(peer, local).unwrap(), std::process::id());
        let me = std::env::current_exe().unwrap();
        assert!(peer_is(peer, local, &me).unwrap());
        assert!(!peer_is(peer, local, &default_tailscaled()).unwrap());
    }
}
