//! The desktop on Windows (spec §3.1): `/rdp` is an RDCleanPath gateway to
//! TermService on 127.0.0.1:3389 with its certificate pinned (read locally,
//! never trusted on first use), and `/api/ticket` kind `desk` adds the
//! one-time password of `agent` for the browser's CredSSP.
//!
//! B1f's router calls [`WindowsDesk::ticket_password`] for a `desk` ticket
//! and [`WindowsDesk::serve`] for the `/rdp` WebSocket, and starts
//! [`WindowsDesk::spawn_rotation`] once.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use desk_rdcleanpath::flow::{FlowError, serve_gateway};
use desk_rdcleanpath::io::{Counters, Ended};
use desk_rdcleanpath::proxy::{ProxyError, Upstream};
use desk_rdcleanpath::rdp_cert_windows::RdpPin;
use desk_rdcleanpath::{Limits, Policy, Request};
use futures_util::{Sink, Stream};
use rustls::crypto::CryptoProvider;
use tracing::{info, warn};

use crate::account_windows::LocalAccount;
use crate::lsa_windows::LsaSecrets;
use crate::otp_windows::{Issued, Otp, OtpError, Secret, new_password};

/// The rotation engine of `agent` on Windows.
pub type AgentOtp = Otp<LocalAccount, LsaSecrets>;

/// TermService's listener.
pub const TERMSERVICE: &str = "127.0.0.1:3389";
/// How often the rotation runs its check.
const TICK: Duration = Duration::from_secs(15);

/// A password from the OS's random source.
pub fn os_password() -> io::Result<Secret> {
    new_password(|b| getrandom::fill(b).map_err(io::Error::other))
}

/// The install step's administrator reset of `user` and the first secret.
pub fn install_agent_password(user: &str) -> io::Result<()> {
    Otp::install(&LocalAccount::new(user)?, &LsaSecrets::for_user(user), os_password)
}

/// `pod-desk front --init-agent-password [--force]` (install-front.ps1):
/// the reset only when the front has no password that logs `user` on (a new
/// install), or with `force`. A re-run (an update) keeps the password, so
/// `agent`'s DPAPI data stays. Returns true when it reset.
pub fn init_agent_password(user: &str, force: bool) -> io::Result<bool> {
    if !force {
        match Otp::recover(LocalAccount::new(user)?, LsaSecrets::for_user(user), os_password) {
            Ok(_) => return Ok(false),
            Err(OtpError::Lost) => {}
            Err(OtpError::Io(e)) => return Err(e),
            Err(OtpError::Busy) => return Ok(false),
        }
    }
    install_agent_password(user)?;
    Ok(true)
}

/// `pod-desk front --init-agent-password [--user U] [--force]` (install-front.ps1): the password as
/// [`init_agent_password`], then no secure screen saver in `user`'s own hive (its profile is made if it
/// does not exist yet). Returns true when it reset the password.
pub fn init_agent(user: &str, force: bool) -> io::Result<bool> {
    let reset = init_agent_password(user, force)?;
    let otp = Otp::recover(LocalAccount::new(user)?, LsaSecrets::for_user(user), os_password)
        .map_err(|e| io::Error::other(e.to_string()))?;
    otp.with_current(|pw| crate::account_windows::no_screen_lock(user, pw))?;
    Ok(reset)
}

/// The Windows desktop of the front.
pub struct WindowsDesk {
    pub user: String,
    pub otp: AgentOtp,
    pin: RdpPin,
    policy: Policy,
    provider: Arc<CryptoProvider>,
    limits: Limits,
}

impl WindowsDesk {
    /// The start of the front (blocking: LSA, a network logon of `user`).
    /// `machine` is this node's name, which the page may put in the
    /// destination.
    pub fn start(user: &str, machine: &str, provider: Arc<CryptoProvider>) -> Result<Arc<Self>, OtpError> {
        let otp = Otp::recover(LocalAccount::new(user)?, LsaSecrets::for_user(user), os_password)?;
        // The no-lock of agent's hive, again at each start (a profile reset brings the lock back).
        if let Err(e) = otp.with_current(|pw| crate::account_windows::no_screen_lock(user, pw)) {
            warn!(%e, "agent's screen saver policy not written");
        }
        let addr: SocketAddr = TERMSERVICE.parse().map_err(io::Error::other)?;
        Ok(Arc::new(Self {
            user: user.to_owned(),
            otp,
            pin: RdpPin::new(),
            policy: Policy::local_only(addr).with_names([machine]),
            provider,
            limits: Limits::default(),
        }))
    }

    /// The password for a `desk` ticket: `{"user": self.user, "password": ...}`.
    pub async fn ticket_password(self: &Arc<Self>) -> Result<Issued, OtpError> {
        let me = Arc::clone(self);
        tokio::task::spawn_blocking(move || me.otp.issue(Instant::now()))
            .await
            .map_err(|e| OtpError::Io(io::Error::other(e)))?
    }

    /// One `/rdp` WebSocket: RDCleanPath, the token check (`check` gives
    /// `Err(http_status)`), the pinned TLS to TermService, the splice.
    pub async fn serve<R, W>(
        self: &Arc<Self>,
        rx: R,
        tx: W,
        check: impl FnOnce(&Request) -> Result<(), u16>,
        counters: &Counters,
    ) -> Result<(Request, Ended), FlowError>
    where
        R: Stream<Item = io::Result<Vec<u8>>> + Unpin,
        W: Sink<Vec<u8>, Error = io::Error> + Unpin,
    {
        let me = Arc::clone(self);
        let pin = tokio::task::spawn_blocking(move || me.pin.current())
            .await
            .map_err(|e| FlowError::Connect(io::Error::other(e)))?
            .map_err(FlowError::Connect)?;
        let up = Upstream {
            pin,
            provider: Arc::clone(&self.provider),
            limits: self.limits,
            server_addr: self.policy.dial(),
        };
        let otp = &self.otp;
        let started = std::sync::atomic::AtomicBool::new(false);
        let check = |r: &Request| {
            check(r)?;
            // The browser's CredSSP starts once the gateway answers: no
            // rotation for the login window.
            otp.login_started(Instant::now());
            started.store(true, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        };
        let dial = |a: SocketAddr| async move {
            let s = tokio::net::TcpStream::connect(a).await?;
            s.set_nodelay(true)?;
            Ok(s)
        };
        let r = serve_gateway(rx, tx, &self.policy, &up, check, dial, counters).await;
        // Every end after the ticket passed rotates (an I/O error too): the
        // password may have reached the browser.
        if started.load(std::sync::atomic::Ordering::Relaxed) {
            self.otp.disconnected();
        }
        match &r {
            Ok(_) => {}
            Err(FlowError::Proxy(ProxyError::PinMismatch { seen })) => {
                warn!(%seen, "TermService shows another certificate: reading the pin again");
                let me = Arc::clone(self);
                if let Ok(Ok(p)) = tokio::task::spawn_blocking(move || me.pin.reread()).await {
                    info!(pin = %p, "RDP pin read again");
                }
            }
            Err(_) => {}
        }
        r
    }

    /// The rotation task: every 15 s, rotate when the window ended or a
    /// desktop disconnected, and no login is in flight.
    pub fn spawn_rotation(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let mut every = tokio::time::interval(TICK);
            loop {
                every.tick().await;
                let m = Arc::clone(&me);
                match tokio::task::spawn_blocking(move || m.otp.tick(Instant::now())).await {
                    Ok(Ok(true)) => info!(rotations = me.otp.rotations(), "agent's password rotated"),
                    Ok(Ok(false)) | Ok(Err(OtpError::Busy)) => {}
                    Ok(Err(e)) => warn!(%e, "agent's password did not rotate"),
                    Err(e) => warn!(%e, "rotation task"),
                }
            }
        })
    }
}
