//! `pod-desk agent-run`: a command as `agent` through the running front (B5's review 1 #4, option b). The per-user
//! steps of a Windows dev machine (winget, WSL) need `agent`'s logon once the front owns its password: S4U is
//! refused from SSH and SYSTEM, and a reset would lose agent's DPAPI data. The front (LocalSystem) logs `agent`
//! on with the password it holds, under its rotation lock (no race with a rotation), and runs the command with
//! no console; output and exit code go back to the caller.
//!
//! The channel is the named pipe `\\.\pipe\ProtectedPrefix\Administrators\pod-desk\agent-run`: only
//! administrators can create a pipe under `ProtectedPrefix\Administrators` (no squatting), and its DACL admits
//! SYSTEM and Administrators only. Request: one JSON line `{"command":"…","elevated":bool}`. Answer: frames of
//! `[type u8][len u32 LE][data]`: 1 output, 2 exit code (u32 LE), 3 error text.

use std::io;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};

use crate::rdp_windows::WindowsDesk;

pub const PIPE: &str = r"\\.\pipe\ProtectedPrefix\Administrators\pod-desk\agent-run";
/// SYSTEM and Administrators, full access; nothing inherited.
const SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
const OUT: u8 = 1;
const EXIT: u8 = 2;
const ERR: u8 = 3;
/// The longest request line.
const MAX_LINE: usize = 32 * 1024;

#[derive(Serialize, Deserialize)]
struct Req {
    command: String,
    #[serde(default)]
    elevated: bool,
}

#[allow(unsafe_code)]
fn create(first: bool) -> io::Result<NamedPipeServer> {
    use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    let sddl: Vec<u16> = SDDL.encode_utf16().chain(Some(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: a NUL-terminated SDDL string; `sd` is freed below with LocalFree.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    // SAFETY: `sa` and its descriptor are valid for the call; the pipe copies the descriptor.
    let r = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(PIPE, (&raw mut sa).cast())
    };
    // SAFETY: the descriptor that the conversion allocated, freed once.
    unsafe { LocalFree(sd as HLOCAL) };
    r
}

async fn frame(p: &mut NamedPipeServer, t: u8, data: &[u8]) -> io::Result<()> {
    let mut h = [0u8; 5];
    h[0] = t;
    h[1..].copy_from_slice(&(data.len() as u32).to_le_bytes());
    p.write_all(&h).await?;
    p.write_all(data).await
}

/// The server, in the front: one connection at a time per instance, a new instance after each connect.
pub fn spawn_server(desk: Arc<WindowsDesk>) -> io::Result<tokio::task::JoinHandle<()>> {
    let mut server = create(true)?;
    Ok(tokio::spawn(async move {
        loop {
            if let Err(e) = server.connect().await {
                tracing::warn!(error = %e, "agent-run pipe");
                continue;
            }
            let conn = server;
            server = match create(false) {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!(error = %e, "agent-run pipe: no new instance; agent-run stops");
                    return;
                }
            };
            let d = Arc::clone(&desk);
            tokio::spawn(async move {
                if let Err(e) = handle(d, conn).await {
                    tracing::info!(error = %e, "agent-run ended");
                }
            });
        }
    }))
}

async fn handle(desk: Arc<WindowsDesk>, mut p: NamedPipeServer) -> io::Result<()> {
    let mut line = Vec::new();
    {
        let mut r = BufReader::new((&mut p).take(MAX_LINE as u64));
        r.read_until(b'\n', &mut line).await?;
    }
    let req: Req = match serde_json::from_slice(&line) {
        Ok(r) => r,
        Err(_) => return frame(&mut p, ERR, b"request: one JSON line {\"command\",\"elevated\"}").await,
    };
    tracing::info!(elevated = req.elevated, "agent-run");
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let user = desk.user.clone();
    let job = tokio::task::spawn_blocking(move || {
        // The logon under the rotation lock; the run after it (no password needed then).
        let token = desk
            .otp
            .with_current(|pw| desk_term::conpty_windows::logon(&user, pw, req.elevated))?;
        desk_term::asuser_windows::run_as(&token, &user, &req.command, |b| {
            let _ = tx.blocking_send(b.to_vec());
        })
    });
    while let Some(b) = rx.recv().await {
        frame(&mut p, OUT, &b).await?;
    }
    match job.await {
        Ok(Ok(code)) => frame(&mut p, EXIT, &code.to_le_bytes()).await?,
        Ok(Err(e)) => frame(&mut p, ERR, e.to_string().as_bytes()).await?,
        Err(e) => frame(&mut p, ERR, e.to_string().as_bytes()).await?,
    }
    p.flush().await
}

/// The client (`pod-desk agent-run`): sends the command, copies the output to stdout, gives the exit code.
pub async fn run(command: &str, elevated: bool) -> io::Result<u32> {
    let mut p = ClientOptions::new().open(PIPE).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("{PIPE}: {e} (is the pod-desk front running? administrators only)"),
        )
    })?;
    let mut req = serde_json::to_vec(&Req {
        command: command.into(),
        elevated,
    })
    .map_err(io::Error::other)?;
    req.push(b'\n');
    p.write_all(&req).await?;
    let mut stdout = tokio::io::stdout();
    loop {
        let mut h = [0u8; 5];
        p.read_exact(&mut h).await?;
        let n = u32::from_le_bytes([h[1], h[2], h[3], h[4]]) as usize;
        let mut data = vec![0u8; n.min(16 << 20)];
        p.read_exact(&mut data).await?;
        match h[0] {
            OUT => {
                stdout.write_all(&data).await?;
                stdout.flush().await?;
            }
            EXIT if data.len() == 4 => return Ok(u32::from_le_bytes([data[0], data[1], data[2], data[3]])),
            ERR => return Err(io::Error::other(String::from_utf8_lossy(&data).into_owned())),
            _ => return Err(io::Error::other("agent-run: a bad frame from the front")),
        }
    }
}
