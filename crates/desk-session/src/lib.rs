//! pod-desk session (seeded from the prototype, 2026-12-10): one ironrdp-server per desktop session,
//! H.264 (OpenH264) over EGFX AVC420. Owner: B1s.
//!
//! Seed state: `proto_web` is the prototype's own front (RDCleanPath acceptor + tickets on a Unix
//! socket). B1w extracts the acceptor into `desk-rdcleanpath`, and M2 replaces the socket front with
//! the session socket API (front -> session: fd + bounds + road, docs/session-socket-api.md).
#![cfg(target_os = "linux")]

mod audio;
mod clip;
mod desk;
mod encoder;
mod flow;
#[allow(dead_code)] // wired in M3
mod flow2;
mod input;
mod proto_web;
mod stats;
mod xconn;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context as _;
use ironrdp_server::{ConnectionPolicy, DesktopSize, RdpServer, TlsIdentityCtx};
use tracing::info;

#[derive(Clone, Debug)]
pub struct Config {
    /// X display of the desktop session (Xvnc/Xvfb/Xorg-dummy), e.g. ":51".
    pub display: String,
    /// Unix socket for `tailscale serve --https=PORT unix:SOCKET` (identity from Tailscale headers).
    pub socket: Option<PathBuf>,
    /// Optional TCP listener for local tests (no Tailscale headers: identity "test@local").
    pub tcp: Option<SocketAddr>,
    pub web_dir: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
    /// Tailscale logins allowed; empty = any user login tailscale serve passes through.
    pub allow_users: Vec<String>,
    pub max_fps: u32,
    pub max_kbps: u32,
    pub min_kbps: u32,
    pub start_kbps: u32,
    /// Fixed frames-in-flight window (e.g. 3 = upstream's default); None = adaptive (RTT x fps).
    pub fixed_window: Option<u32>,
    /// Disable the delay-based bitrate controller (bitrate stays at start_kbps).
    pub fixed_bitrate: bool,
    pub threads: u16,
    pub screen_content: bool,
    /// OpenH264 rate control: "bitrate" (fills the target) or "quality" (spends bits only where needed).
    pub rc_quality: bool,
    pub audio: bool,
    /// During motion, an IDR at most every gop_ms (bounds the web client's replay after a decoder flush
    /// and its recovery after it gives pictures up). 0 = IDR only on demand.
    pub gop_ms: u64,
    pub max_width: u16,
    pub max_height: u16,
}

impl Config {
    pub fn from_args(args: impl IntoIterator<Item = String>) -> anyhow::Result<Self> {
        let mut c = Config {
            display: ":51".into(),
            socket: None,
            tcp: None,
            web_dir: "web".into(),
            cert: "cert.pem".into(),
            key: "key.pem".into(),
            allow_users: Vec::new(),
            max_fps: 60,
            max_kbps: 20_000,
            min_kbps: 500,
            start_kbps: 6_000,
            fixed_window: None,
            fixed_bitrate: false,
            threads: 4,
            screen_content: false,
            rc_quality: false,
            audio: true,
            gop_ms: 2000,
            max_width: 3840,
            max_height: 2160,
        };
        let mut args = args.into_iter();
        while let Some(a) = args.next() {
            let mut val = || args.next().with_context(|| format!("{a} needs a value"));
            match a.as_str() {
                "--display" => c.display = val()?,
                "--socket" => c.socket = Some(val()?.into()),
                "--tcp" => c.tcp = Some(val()?.parse()?),
                "--web" => c.web_dir = val()?.into(),
                "--cert" => c.cert = val()?.into(),
                "--key" => c.key = val()?.into(),
                "--allow" => c.allow_users = val()?.split(',').filter(|s| !s.is_empty()).map(String::from).collect(),
                "--max-fps" => c.max_fps = val()?.parse()?,
                "--max-kbps" => c.max_kbps = val()?.parse()?,
                "--min-kbps" => c.min_kbps = val()?.parse()?,
                "--start-kbps" => c.start_kbps = val()?.parse()?,
                "--window" => c.fixed_window = Some(val()?.parse()?),
                "--fixed-bitrate" => c.fixed_bitrate = true,
                "--threads" => c.threads = val()?.parse()?,
                "--screen-content" => c.screen_content = true,
                "--rc" => c.rc_quality = val()? == "quality",
                "--no-audio" => c.audio = false,
                "--gop-ms" => c.gop_ms = val()?.parse()?,
                other => anyhow::bail!("unknown argument {other}"),
            }
        }
        Ok(c)
    }
}

/// Runs the session (prototype behaviour: its own web front on `cfg.socket` / `cfg.tcp`).
pub async fn run(cfg: Config) -> anyhow::Result<()> {
    // ring, as ironrdp-server's `rustls-ring` feature uses (deprecated upstream for lacking PQ key exchange;
    // the TLS here is never on the wire: tailscaled terminates the browser's TLS).
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let identity = TlsIdentityCtx::init_from_paths(&cfg.cert, &cfg.key).context("TLS identity")?;
    let acceptor = identity.make_acceptor().context("TLS acceptor")?;
    let cert_der = identity.certs.first().context("no certificate")?.to_vec();

    let stats = Arc::new(stats::Stats::default());
    let shared = desk::Shared::new(cfg.clone(), Arc::clone(&stats))?;
    let display = desk::Desk::new(Arc::clone(&shared));
    let gfx = desk::GfxFactory::new(Arc::clone(&shared));
    let input = input::Input::new(&cfg.display, Arc::clone(&shared.held))?;
    let clip = clip::ClipFactory::new(cfg.display.clone());
    let sound = audio::SoundFactory::new(cfg.audio, Arc::clone(&stats));

    let mut server = RdpServer::builder()
        .with_addr(([127, 0, 0, 1], 0))
        .with_tls(acceptor)
        .with_input_handler(input)
        .with_display_handler(display)
        .with_cliprdr_factory(Some(Box::new(clip)))
        .with_sound_factory(Some(Box::new(sound)))
        .with_gfx_factory(Some(Box::new(gfx)))
        .with_connection_policy(ConnectionPolicy::Preempt)
        .with_honor_client_desktop_size(Some(DesktopSize {
            width: cfg.max_width,
            height: cfg.max_height,
        }))
        .build();

    let (conn_tx, conn_rx) = tokio::sync::mpsc::channel(4);
    let app = Arc::new(proto_web::App::new(cfg.clone(), conn_tx, cert_der, Arc::clone(&stats)));
    proto_web::spawn(Arc::clone(&app)).await?;
    info!(display = %cfg.display, "pod-desk ready");

    let mut source = proto_web::WsSource { rx: conn_rx };
    server.serve(&mut source).await?;
    Ok(())
}
