//! The front as a Windows service (`pod-desk front --service --config PATH`, service `pod-desk-front`,
//! LocalSystem): the SCM dispatcher, Running/Stopped states, a stop that ends the front, and the log in
//! `C:\ProgramData\pod-desk\front.log` (the protected data directory; a service has no console). The log
//! never carries a password.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

/// The service name that install-front.ps1 registers.
pub const SERVICE: &str = "pod-desk-front";

static CONFIG: OnceLock<PathBuf> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

/// Runs the front under the SCM until it is stopped. Returns when the service ends.
pub fn run(config: PathBuf, log: PathBuf) -> anyhow::Result<()> {
    let file = std::fs::OpenOptions::new().create(true).append(true).open(&log)?;
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("POD_DESK_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .with_ansi(false)
        .with_writer(std::sync::Mutex::new(file))
        .init();
    let _ = CONFIG.set(config);
    service_dispatcher::start(SERVICE, ffi_service_main)?;
    Ok(())
}

fn status(state: ServiceState, accept: ServiceControlAccept, code: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    }
}

fn service_main(_args: Vec<OsString>) {
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let stop_tx = std::sync::Mutex::new(Some(stop_tx));
    let handler = move |c| match c {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(tx) = stop_tx.lock().ok().and_then(|mut g| g.take()) {
                let _ = tx.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(h) = service_control_handler::register(SERVICE, handler) else {
        return;
    };
    let _ = h.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        0,
    ));
    let code = match front(stop_rx) {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!(error = %format!("{e:#}"), "front stopped");
            1
        }
    };
    let _ = h.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty(), code));
}

fn front(stop: tokio::sync::oneshot::Receiver<()>) -> anyhow::Result<()> {
    let path = CONFIG
        .get()
        .cloned()
        .unwrap_or_else(|| crate::config::DEFAULT_PATH.into());
    let cfg = crate::config::FrontConfig::load(&path)?;
    tracing::info!(config = %path.display(), version = env!("CARGO_PKG_VERSION"), "front service starting");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    rt.block_on(async {
        tokio::select! {
            r = crate::run(cfg) => r,
            _ = stop => { tracing::info!("front service stopping"); Ok(()) }
        }
    })?;
    // The rotation task and open connections end with the runtime.
    rt.shutdown_timeout(Duration::from_secs(5));
    Ok(())
}
