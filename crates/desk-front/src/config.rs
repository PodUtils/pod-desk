//! `front.toml` (spec §3.4): `/etc/pod-desk/front.toml` on Linux, `C:\ProgramData\pod-desk\front.toml` on Windows.

use std::path::{Path, PathBuf};

use anyhow::Context as _;
use serde::Deserialize;

#[cfg(windows)]
pub const DEFAULT_PATH: &str = r"C:\ProgramData\pod-desk\front.toml";
#[cfg(not(windows))]
pub const DEFAULT_PATH: &str = "/etc/pod-desk/front.toml";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrontConfig {
    /// This node's name (checked against LocalAPI status).
    pub machine: String,
    #[serde(default = "default_session_user")]
    pub session_user: String,
    /// The only source of rights; there is no login allow-list.
    #[serde(default = "default_cap_name")]
    pub cap_name: String,
    /// The one origin accepted (exact match, spec §3.5).
    pub origin: String,
    #[serde(default = "default_serve_port")]
    pub serve_https_port: u16,
    /// The serve socket (`tailscale serve ... unix:PATH`).
    #[serde(default = "default_socket")]
    pub socket: PathBuf,
    /// The page and its assets.
    #[serde(default = "default_web_dir")]
    pub web_dir: PathBuf,
    /// Who may reach this machine's console: `private` (the operator's machines) or `shared` (a shared-*
    /// machine whose root is someone else). Default `shared`: the safe side when the installer did not say.
    /// On `shared` the page never syncs the local clipboard to the remote by itself (spec §3.2).
    #[serde(default = "default_audience")]
    pub audience: String,
    /// The tab registry.
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    pub relay_lane: Option<RelayLane>,
    #[serde(default)]
    pub bounds: Bounds,
    #[serde(default = "default_encoder")]
    pub encoder: String,
    #[serde(default = "default_x264_sonames")]
    pub x264_sonames: Vec<String>,
    /// 0: never end a desktop session on idle.
    #[serde(default)]
    pub idle_close_min: u32,
    /// DERP region codes counted as `private-derp` (our region 901, spec §10.2); others are `public-derp`.
    #[serde(default)]
    pub private_derp_regions: Vec<String>,
    /// tailscaled's LocalAPI (Unix socket path on Linux, named pipe on Windows).
    #[serde(default = "default_localapi")]
    pub localapi: String,
    /// The session sockets' directory (`session-USER.sock`).
    #[serde(default = "default_run_dir")]
    pub run_dir: PathBuf,
    /// Windows: the loopback address that `tailscale serve` proxies to (`127.0.0.1:PORT`). V1b(c) failed:
    /// serve has no AF_UNIX target on Windows, so the front accepts only `tailscaled.exe` as the peer
    /// process (spec §3.5). Unused on Linux (the serve road is `socket`).
    #[serde(default)]
    pub loopback: Option<std::net::SocketAddr>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayLane {
    pub listen_port: u16,
    #[serde(default)]
    pub from: Vec<String>,
    pub ticket_keys: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Bounds {
    pub cap_direct_kbps: u32,
    pub cap_private_derp_kbps: u32,
    pub cap_derp_kbps: u32,
    pub cap_relay_kbps: u32,
    pub min_kbps: u32,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            cap_direct_kbps: 30_000,
            cap_private_derp_kbps: 20_000,
            cap_derp_kbps: 6_000,
            cap_relay_kbps: 10_000,
            min_kbps: 500,
        }
    }
}

fn default_session_user() -> String {
    "agent".into()
}
fn default_cap_name() -> String {
    "ajam.dev/cap/console".into()
}
fn default_serve_port() -> u16 {
    443
}
fn default_socket() -> PathBuf {
    "/run/pod-desk/front.sock".into()
}
fn default_web_dir() -> PathBuf {
    "/opt/pod-desk/current/share/pod-desk/web".into()
}
fn default_state_dir() -> PathBuf {
    "/var/lib/pod-desk".into()
}
fn default_audience() -> String {
    "shared".into()
}
fn default_localapi() -> String {
    desk_localapi::DEFAULT_SOCKET.into()
}
fn default_run_dir() -> PathBuf {
    "/run/pod-desk".into()
}
fn default_encoder() -> String {
    "openh264".into()
}
fn default_x264_sonames() -> Vec<String> {
    ["libx264.so.164", "libx264.so.163", "libx264.so"]
        .map(String::from)
        .to_vec()
}

impl FrontConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        check_owner(path)?;
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let cfg: Self = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(!self.machine.is_empty(), "machine is empty");
        // The origin is compared byte for byte with the browser's Origin header: scheme + host
        // (+ port when not 443), no path, no trailing slash.
        anyhow::ensure!(
            self.origin.starts_with("https://")
                && !self.origin[8..].contains('/')
                && self.origin.len() > 8
                && self.origin == self.origin.to_ascii_lowercase(),
            "origin must be https://HOST[:PORT], lower case, no path: {}",
            self.origin
        );
        anyhow::ensure!(
            self.encoder == "openh264" || self.encoder == "x264",
            "encoder: openh264 or x264"
        );
        anyhow::ensure!(!self.cap_name.is_empty(), "cap_name is empty");
        anyhow::ensure!(
            self.audience == "private" || self.audience == "shared",
            "audience: private or shared"
        );
        anyhow::ensure!(
            !self.session_user.is_empty() && self.session_user != "root",
            "session_user must name an unprivileged user"
        );
        Ok(())
    }
}

/// front.toml decides who the front serves (origin, machine, cap name): only root (Linux) or SYSTEM /
/// Administrators (Windows) may own it, and nobody else may write it.
#[cfg(unix)]
pub fn check_owner(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let m = std::fs::metadata(path).with_context(|| format!("{}", path.display()))?;
    anyhow::ensure!(m.uid() == 0, "{} must be owned by root", path.display());
    anyhow::ensure!(
        m.mode() & 0o022 == 0,
        "{} must not be writable by group or others",
        path.display()
    );
    Ok(())
}

#[cfg(windows)]
pub fn check_owner(path: &Path) -> anyhow::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, WinBuiltinAdministratorsSid,
        WinLocalSystemSid,
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: a NUL-terminated path; out-pointers we own; the descriptor is freed below.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    anyhow::ensure!(rc == ERROR_SUCCESS, "{}: owner not readable ({rc})", path.display());
    // SAFETY: `owner` points into `sd`, valid until LocalFree.
    let ok = unsafe {
        IsWellKnownSid(owner, WinLocalSystemSid) != 0 || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
    };
    // SAFETY: `sd` came from GetNamedSecurityInfoW.
    unsafe { LocalFree(sd as _) };
    anyhow::ensure!(ok, "{} must be owned by SYSTEM or Administrators", path.display());
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn check_owner(_path: &Path) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC_EXAMPLE: &str = r#"
machine      = "eph-12111530-ab12"
session_user = "agent"
cap_name     = "ajam.dev/cap/console"
origin       = "https://eph-12111530-ab12.example.ts.net"
serve_https_port = 443
relay_lane   = { listen_port = 8460, from = ["tag:controller"], ticket_keys = "/etc/pod-desk/ticket-keys.json" }
bounds       = { cap_direct_kbps = 30000, cap_private_derp_kbps = 20000, cap_derp_kbps = 6000, cap_relay_kbps = 10000, min_kbps = 500 }
encoder      = "openh264"
x264_sonames = ["libx264.so.164", "libx264.so.163", "libx264.so"]
idle_close_min = 0
"#;

    #[test]
    fn spec_example_parses() {
        let c = FrontConfig::parse(SPEC_EXAMPLE).unwrap();
        assert_eq!(c.machine, "eph-12111530-ab12");
        assert_eq!(c.relay_lane.unwrap().listen_port, 8460);
        assert_eq!(c.bounds.cap_derp_kbps, 6000);
        assert_eq!(c.socket, PathBuf::from("/run/pod-desk/front.sock"));
    }

    #[test]
    fn bad_origins_refused() {
        for o in [
            "http://a.ts.net",
            "https://a.ts.net/",
            "https://A.ts.net",
            "https://",
            "https://a.ts.net/x",
        ] {
            let t = format!("machine = \"a\"\norigin = \"{o}\"\n");
            assert!(FrontConfig::parse(&t).is_err(), "{o}");
        }
    }

    #[test]
    fn unknown_key_refused() {
        assert!(FrontConfig::parse("machine = \"a\"\norigin = \"https://a.ts.net\"\nallow_users = []\n").is_err());
    }
}
