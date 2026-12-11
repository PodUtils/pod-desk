//! pod-desk: one binary, subcommands (spec §3.1).
//!
//! | subcommand | runs as |
//! | --- | --- |
//! | `front`         | root (Linux unit); LocalSystem (Windows service) |
//! | `session`       | one per Linux user (fleet: `agent`) |
//! | `relay`         | an unprivileged user on the controller (phase 2) |
//! | `mcp --stdio`   | the SSH user (phase 3) |
//! | `check [--json]`| root |
//! | `version --json`| any |

use std::process::ExitCode;

const USAGE: &str = "usage: pod-desk <front|session|relay|mcp|check|version> [args]
  front   [--config /etc/pod-desk/front.toml]
  front   --service [--config PATH]   (Windows: under the SCM, service pod-desk-front; log front.log beside the config)
  front   --init-agent-password [--user agent] [--force]   (Windows: install-front.ps1)
  agent-run [--elevated] --command CMDLINE   (Windows, administrators: a command as agent, through the front)
  session [prototype args: --display :51 --socket PATH --web DIR --cert F --key F ...]
  version [--json]";

fn init_logging() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("POD_DESK_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .with_ansi(false)
        .init();
}

fn version_json() -> serde_json::Value {
    serde_json::json!({
        "name": "pod-desk",
        "version": env!("CARGO_PKG_VERSION"),
        "commit": env!("POD_DESK_GIT_COMMIT"),
        "ironrdp_commit": env!("POD_DESK_IRONRDP_COMMIT"),
        "target": std::env::consts::OS,
        "encoders": if cfg!(target_os = "linux") { vec!["openh264"] } else { vec![] },
    })
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let rest: Vec<String> = args.collect();
    match run(&cmd, rest) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("pod-desk {cmd}: {e:#}");
            ExitCode::from(1)
        }
    }
}

fn run(cmd: &str, rest: Vec<String>) -> anyhow::Result<ExitCode> {
    match cmd {
        "version" | "--version" | "-V" => {
            if rest.iter().any(|a| a == "--json") {
                println!("{}", version_json());
            } else {
                println!(
                    "pod-desk {} ({})",
                    env!("CARGO_PKG_VERSION"),
                    env!("POD_DESK_GIT_COMMIT")
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        "front" if rest.iter().any(|a| a == "--init-agent-password") => init_agent(&rest),
        #[cfg(windows)]
        "front" if rest.iter().any(|a| a == "--service") => {
            let args: Vec<String> = rest.into_iter().filter(|a| a != "--service").collect();
            let path = config_path(&args)?;
            let log = path.with_file_name("front.log");
            desk_front::service_windows::run(path, log)?;
            Ok(ExitCode::SUCCESS)
        }
        "front" => {
            let path = config_path(&rest)?;
            let cfg = desk_front::config::FrontConfig::load(&path)?;
            init_logging();
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?
                .block_on(desk_front::run(cfg))?;
            Ok(ExitCode::SUCCESS)
        }
        "session" => session(rest),
        "agent-run" => agent_run(&rest),
        "relay" | "mcp" | "check" => anyhow::bail!("{cmd}: not built yet"),
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        other => {
            eprintln!("unknown subcommand {other}\n{USAGE}");
            Ok(ExitCode::from(2))
        }
    }
}

fn config_path(args: &[String]) -> anyhow::Result<std::path::PathBuf> {
    let mut it = args.iter();
    let mut path = std::path::PathBuf::from(desk_front::config::DEFAULT_PATH);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--config" => {
                path = it
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--config needs a path"))?
                    .into()
            }
            other => anyhow::bail!("unknown argument {other}"),
        }
    }
    Ok(path)
}

/// `front --init-agent-password [--user U] [--force]`: the one administrator reset of the session user's
/// password, only on a new install (no front secret logs it on) or with `--force`; then its no-lock policy.
#[cfg(windows)]
fn init_agent(args: &[String]) -> anyhow::Result<ExitCode> {
    let (mut user, mut force) = ("agent".to_string(), false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--init-agent-password" => {}
            "--force" => force = true,
            "--user" => user = it.next().ok_or_else(|| anyhow::anyhow!("--user needs a name"))?.clone(),
            other => anyhow::bail!("unknown argument {other}"),
        }
    }
    let reset = desk_front::rdp_windows::init_agent(&user, force)?;
    println!(
        "{user}'s password: {}",
        if reset { "set (new install)" } else { "kept" }
    );
    Ok(ExitCode::SUCCESS)
}

/// `agent-run [--elevated] --command CMDLINE`: CMDLINE as the session user, run by the front (which holds its
/// password) through its administrators-only pipe; exits with CMDLINE's exit code.
#[cfg(windows)]
fn agent_run(args: &[String]) -> anyhow::Result<ExitCode> {
    let (mut elevated, mut command) = (false, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--elevated" => elevated = true,
            "--command" => {
                command = Some(
                    it.next()
                        .ok_or_else(|| anyhow::anyhow!("--command needs a line"))?
                        .clone(),
                )
            }
            other => anyhow::bail!("unknown argument {other}"),
        }
    }
    let command = command.ok_or_else(|| anyhow::anyhow!("--command CMDLINE is required"))?;
    let code = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(desk_front::agentrun_windows::run(&command, elevated))?;
    Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
}

#[cfg(not(windows))]
fn agent_run(_args: &[String]) -> anyhow::Result<ExitCode> {
    anyhow::bail!("agent-run: Windows only")
}

#[cfg(not(windows))]
fn init_agent(_args: &[String]) -> anyhow::Result<ExitCode> {
    anyhow::bail!("--init-agent-password: Windows only")
}

#[cfg(target_os = "linux")]
fn session(rest: Vec<String>) -> anyhow::Result<ExitCode> {
    let cfg = desk_session::Config::from_args(rest)?;
    init_logging();
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(desk_session::run(cfg))?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(target_os = "linux"))]
fn session(_rest: Vec<String>) -> anyhow::Result<ExitCode> {
    anyhow::bail!("session: Linux only (Windows desktops are TermService's)")
}
