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
