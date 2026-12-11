//! pod-desk session (seeded from the prototype, 2026-12-10): one ironrdp-server per desktop session,
//! H.264 (OpenH264) over EGFX AVC420. Owner: B1s.
//!
//! The way in: the session socket API v1 (`--session-socket PATH`, default `/run/pod-desk-USER/session.sock`
//! with `--user USER`): the front (root, checked by SO_PEERCRED) hands over each connection's fd after it
//! checked identity, capability and ticket (`sock` + `api`). The prototype's own HTTP front (`proto_web`)
//! exists only with the bench feature `proto-front`.
//!
//! The unit runs `pod-desk session --config /etc/pod-desk/front.toml --user %i`; the X display comes from
//! `POD_DESK_DISPLAY` (the desktop unit's env file), then `DISPLAY`, then `:51`.
#![cfg(target_os = "linux")]

mod api;
mod audio;
mod clip;
mod desk;
mod encoder;
mod flow;
mod input;
#[cfg(feature = "proto-front")]
mod proto_web;
mod sock;
mod stats;
mod ws;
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
    /// The session socket API (`/run/pod-desk-USER/session.sock`): the front hands connections over.
    pub session_socket: Option<PathBuf>,
    /// The uid the API accepts as the front (SO_PEERCRED); root in production.
    pub front_uid: u32,
    /// Optional TCP listener for local tests (no Tailscale headers: identity "test@local").
    pub tcp: Option<SocketAddr>,
    pub web_dir: PathBuf,
    /// The RDP TLS identity (its certificate goes into the RDCleanPath answer; the browser's TLS is
    /// tailscaled's). None: a self-signed one is made at start in the socket's runtime directory.
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    /// The session user (`--user`, the unit's %i); with it the socket path defaults to
    /// /run/pod-desk-USER/session.sock.
    pub user: Option<String>,
    /// Tailscale logins allowed; empty = any user login tailscale serve passes through.
    pub allow_users: Vec<String>,
    /// The road of the connection until the front says otherwise (M2: the session socket API's `road`).
    /// Its bounds are the spec's table (§3.1 item 4); the four options below override single values.
    pub road: flow::Road,
    /// Quality ceiling in bits per pixel per frame (0: none, only the road's cap).
    pub max_bpp: f64,
    pub max_fps: Option<u32>,
    pub max_kbps: Option<u32>,
    pub min_kbps: Option<u32>,
    pub start_kbps: Option<u32>,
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
            session_socket: None,
            front_uid: 0,
            tcp: None,
            web_dir: "web".into(),
            cert: None,
            key: None,
            user: None,
            allow_users: Vec::new(),
            road: flow::Road::Unknown,
            max_bpp: flow::DEFAULT_MAX_BPP,
            max_fps: None,
            max_kbps: None,
            min_kbps: None,
            start_kbps: None,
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
        let (mut display_given, mut web_given) = (false, false);
        let mut args = args.into_iter();
        while let Some(a) = args.next() {
            let mut val = || args.next().with_context(|| format!("{a} needs a value"));
            match a.as_str() {
                "--display" => {
                    c.display = val()?;
                    display_given = true;
                }
                "--socket" => c.socket = Some(val()?.into()),
                "--session-socket" => c.session_socket = Some(val()?.into()),
                "--front-uid" => c.front_uid = val()?.parse()?,
                "--tcp" => c.tcp = Some(val()?.parse()?),
                "--web" => {
                    c.web_dir = val()?.into();
                    web_given = true;
                }
                "--cert" => c.cert = Some(val()?.into()),
                "--key" => c.key = Some(val()?.into()),
                "--user" => c.user = Some(val()?),
                "--config" => c.apply_front_toml(&std::fs::read_to_string(val()?)?)?,
                "--allow" => c.allow_users = val()?.split(',').filter(|s| !s.is_empty()).map(String::from).collect(),
                "--road" => c.road = val()?.parse()?,
                "--max-bpp" => c.max_bpp = val()?.parse()?,
                "--max-fps" => c.max_fps = Some(val()?.parse()?),
                "--max-kbps" => c.max_kbps = Some(val()?.parse()?),
                "--min-kbps" => c.min_kbps = Some(val()?.parse()?),
                "--start-kbps" => c.start_kbps = Some(val()?.parse()?),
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
        if !display_given {
            c.display = std::env::var("POD_DESK_DISPLAY")
                .or_else(|_| std::env::var("DISPLAY"))
                .unwrap_or_else(|_| ":51".into());
        }
        let proto = c.socket.is_some() || c.tcp.is_some() || !c.allow_users.is_empty() || web_given;
        if proto && !cfg!(feature = "proto-front") {
            anyhow::bail!(
                "--socket/--tcp/--web/--allow are the prototype's front, not in this build: \
                 the front hands connections over the session socket (--user USER or --session-socket PATH)"
            );
        }
        if c.session_socket.is_none()
            && let Some(u) = &c.user
        {
            anyhow::ensure!(
                !u.is_empty() && u.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)),
                "--user: not a user name"
            );
            c.session_socket = Some(format!("/run/pod-desk-{u}/session.sock").into());
        }
        if c.session_socket.is_none() && !proto {
            anyhow::bail!("no way in: --user USER (or --session-socket PATH)");
        }
        Ok(c)
    }

    /// The session's part of /etc/pod-desk/front.toml: `session_user` (must match --user when both are
    /// given), `bounds.min_kbps`, `encoder` (openh264 until x264 lands; anything else falls back with a
    /// warning). The rest is the front's.
    fn apply_front_toml(&mut self, text: &str) -> anyhow::Result<()> {
        let t: toml::Table = text.parse().context("front.toml")?;
        if let Some(u) = t.get("session_user").and_then(|v| v.as_str()) {
            match &self.user {
                Some(mine) if mine != u => anyhow::bail!("front.toml session_user {u} is not --user {mine}"),
                _ => self.user = Some(u.to_string()),
            }
        }
        if let Some(m) = t
            .get("bounds")
            .and_then(|b| b.get("min_kbps"))
            .and_then(|v| v.as_integer())
            && self.min_kbps.is_none()
        {
            self.min_kbps = Some(u32::try_from(m).context("bounds.min_kbps")?);
        }
        if let Some(e) = t.get("encoder").and_then(|v| v.as_str())
            && e != "openh264"
        {
            tracing::warn!(encoder = e, "encoder not built yet; using openh264");
        }
        Ok(())
    }
}

impl Config {
    /// The bounds of the configured road, with the single-value overrides applied.
    pub fn bounds(&self) -> flow::Bounds {
        let mut b = flow::Bounds::default_for(self.road);
        if let Some(v) = self.max_fps {
            b.fps_cap = v.max(1);
        }
        if let Some(v) = self.max_kbps {
            b.cap_kbps = v;
        }
        if let Some(v) = self.min_kbps {
            b.min_kbps = v;
        }
        if let Some(v) = self.start_kbps {
            b.start_kbps = v;
        }
        b.min_kbps = b.min_kbps.min(b.cap_kbps);
        b
    }
}

/// A self-signed RDP identity in the socket's runtime directory (0700, the session user's), made with
/// `openssl` at each start. Only CredSSP would bind to it, and pod-desk's RDP runs TLS-only inside
/// tailscaled's (or the relay's) TLS; nothing verifies it.
fn self_signed(cfg: &Config) -> anyhow::Result<(PathBuf, PathBuf)> {
    let dir = cfg
        .session_socket
        .as_deref()
        .and_then(|p| p.parent())
        .context("--cert/--key, or a session socket whose directory holds a generated identity")?;
    let (cert, key) = (dir.join("rdp-cert.pem"), dir.join("rdp-key.pem"));
    let st = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "3650",
            "-subj",
            "/CN=pod-desk-session",
        ])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .context("openssl (for the session's self-signed RDP identity)")?;
    anyhow::ensure!(st.success(), "openssl req failed");
    Ok((cert, key))
}

/// Runs the session.
pub async fn run(cfg: Config) -> anyhow::Result<()> {
    // ring, as ironrdp-server's `rustls-ring` feature uses (deprecated upstream for lacking PQ key exchange;
    // the TLS here is never on the wire: tailscaled terminates the browser's TLS).
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (cert, key) = match (&cfg.cert, &cfg.key) {
        (Some(c), Some(k)) => (c.clone(), k.clone()),
        _ => self_signed(&cfg)?,
    };
    let identity = TlsIdentityCtx::init_from_paths(&cert, &key).context("TLS identity")?;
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
    if let Some(path) = &cfg.session_socket {
        let api = api::SessionApi {
            shared: Arc::clone(&shared),
            stats: Arc::clone(&stats),
            display: cfg.display.clone(),
            cert_der,
            conn_tx,
            rt: tokio::runtime::Handle::current(),
        };
        sock::serve(path, cfg.front_uid, Arc::new(api))
            .with_context(|| format!("session socket {}", path.display()))?;
    } else {
        #[cfg(feature = "proto-front")]
        {
            let app = Arc::new(proto_web::App::new(cfg.clone(), conn_tx, cert_der, Arc::clone(&stats)));
            proto_web::spawn(Arc::clone(&app)).await?;
        }
        #[cfg(not(feature = "proto-front"))]
        anyhow::bail!("no session socket");
    }
    info!(display = %cfg.display, "pod-desk ready");

    let mut source = api::ConnSource { rx: conn_rx };
    server.serve(&mut source).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(args: &[&str]) -> Config {
        let mut v = vec!["--user", "agent", "--display", ":61"];
        v.extend_from_slice(args);
        Config::from_args(v.iter().map(|s| s.to_string())).unwrap()
    }

    fn err(args: &[&str]) -> String {
        Config::from_args(args.iter().map(|s| s.to_string()))
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn the_unit_s_arguments() {
        let dir = std::env::temp_dir().join(format!("pd-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let toml = dir.join("front.toml");
        std::fs::write(
            &toml,
            "machine = \"m\"\nsession_user = \"agent\"\nbounds = { cap_direct_kbps = 30000, min_kbps = 700 }\nencoder = \"openh264\"\n",
        )
        .unwrap();
        let t = toml.to_str().unwrap();
        let c = Config::from_args(["--config", t, "--user", "agent"].iter().map(|s| s.to_string())).unwrap();
        assert_eq!(
            c.session_socket.as_deref(),
            Some(std::path::Path::new("/run/pod-desk-agent/session.sock"))
        );
        assert_eq!(c.min_kbps, Some(700));
        assert!(err(&["--user", "bob", "--config", t]).contains("session_user agent is not --user bob"));
        let c = Config::from_args(["--config", t].iter().map(|s| s.to_string())).unwrap();
        assert_eq!(c.user.as_deref(), Some("agent"));
        assert!(err(&["--user", "../x"]).contains("not a user name"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_unauthenticated_way_in() {
        assert!(err(&[]).contains("no way in"));
        if !cfg!(feature = "proto-front") {
            for a in [
                &["--tcp", "127.0.0.1:1"][..],
                &["--socket", "/tmp/x"],
                &["--allow", "a@b"],
                &["--web", "w"],
            ] {
                let mut v = vec!["--user", "agent"];
                v.extend_from_slice(a);
                assert!(err(&v).contains("prototype's front, not in this build"), "{a:?}");
            }
        }
    }

    #[test]
    fn bounds_from_road_and_overrides() {
        let b = cfg(&[]).bounds();
        assert_eq!((b.start_kbps, b.cap_kbps, b.fps_cap), (8_000, 30_000, 60));
        let b = cfg(&["--road", "public-derp"]).bounds();
        assert_eq!((b.start_kbps, b.cap_kbps, b.fps_cap, b.max_w), (3_000, 6_000, 30, 1920));
        let b = cfg(&[
            "--road",
            "direct",
            "--max-kbps",
            "20000",
            "--start-kbps",
            "6000",
            "--max-fps",
            "50",
        ])
        .bounds();
        assert_eq!((b.start_kbps, b.cap_kbps, b.fps_cap), (6_000, 20_000, 50));
        assert!(err(&["--user", "agent", "--road", "moon"]).contains("unknown road"));
    }
}
