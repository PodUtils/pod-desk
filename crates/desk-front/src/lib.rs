//! pod-desk front (B1f): the `tailscale serve` Unix socket, identity, origin and framing checks,
//! tickets, the tab registry, `/term`, `/rdp` routing with fd hand-off, the relay lane (spec §3.1, §3.4, §3.5).

pub mod config;
pub mod guard;
pub mod identity;
pub mod lane_ticket;
#[cfg(target_os = "linux")]
pub mod rdp;
pub mod server;
pub mod tabs;
#[cfg(target_os = "linux")]
pub mod term;
pub mod tickets;

#[cfg(test)]
mod tests;

use std::sync::Arc;

use anyhow::Context as _;

/// Runs the front until it is stopped.
pub async fn run(cfg: config::FrontConfig) -> anyhow::Result<()> {
    let localapi = desk_localapi::LocalApi::new(cfg.localapi.clone());
    // The node's own name must be the configured machine (a copied front.toml would grant the wrong node).
    // Fail closed: wait for LocalAPI (boot order), never serve with an unchecked name.
    let mut wait = std::time::Duration::from_millis(500);
    loop {
        match localapi.status().await {
            Ok(st) if st.self_name().is_some_and(|n| !n.is_empty()) => {
                let name = st.self_name().unwrap_or_default();
                anyhow::ensure!(
                    name == cfg.machine,
                    "front.toml machine {} but this node is {name}",
                    cfg.machine
                );
                break;
            }
            Ok(_) => tracing::warn!("LocalAPI has no node name yet (not logged in); waiting"),
            Err(e) => tracing::warn!(error = %e, "LocalAPI not answering; waiting before serving"),
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(std::time::Duration::from_secs(10));
    }
    std::fs::create_dir_all(&cfg.state_dir).with_context(|| format!("{}", cfg.state_dir.display()))?;
    let app = Arc::new(server::App::new(cfg.clone(), localapi));
    serve(app).await
}

#[cfg(unix)]
async fn serve(app: Arc<server::App<desk_localapi::LocalApi>>) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let path = app.cfg.socket.clone();
    let _ = std::fs::remove_file(&path);
    // systemd gives the directory (RuntimeDirectory=pod-desk, 0700) and UMask=0077; the mode is set
    // again here so a manual start is no weaker.
    let listener = tokio::net::UnixListener::bind(&path).with_context(|| format!("bind {}", path.display()))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    tracing::info!(socket = %path.display(), machine = %app.cfg.machine, origin = %app.cfg.origin, "front listening (serve road)");
    axum::serve(listener, server::router(app)).await?;
    Ok(())
}

#[cfg(windows)]
async fn serve(app: Arc<server::App<desk_localapi::LocalApi>>) -> anyhow::Result<()> {
    front_windows::serve(app).await
}

// Windows parts (B1w, M7): one-time password for `agent` (LSA pending/current, user-change rotation), the /rdp
// gateway to TermService.
#[cfg(windows)]
mod account_windows;
#[cfg(windows)]
pub mod agentrun_windows;
#[cfg(windows)]
pub mod front_windows;
#[cfg(windows)]
mod lsa_windows;
#[cfg(windows)]
mod m7live_windows;
#[cfg(windows)]
pub mod otp_windows;
#[cfg(windows)]
mod peer_windows;
#[cfg(windows)]
pub mod rdp_windows;
#[cfg(windows)]
pub mod service_windows;
