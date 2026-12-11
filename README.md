# pod-desk

A browser desktop (IronRDP web client, H.264 over EGFX) and terminal (tmux) for a machine, served by the
machine itself behind `tailscale serve` on a Unix socket. Identity is the tailnet's; rights are the
`ajam.dev/cap/console` app capability. Built from the 2026-12-10 prototype (vps-setup
`experiments/pod-desk-proto/`, report `research/pod-desk-ironrdp-server.md`); the design is vps-setup's
`docs/proposals/remote-access-spec.md` v1.0 (§3, §4, §7.2).

Repository: https://github.com/PodUtils/pod-desk (from M2; before it, a local repository).

## Layout and owners

| path | what | owner |
| --- | --- | --- |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `IRONRDP-COMMIT` | workspace, toolchain (= IronRDP's), upstream server crates' commit | B1f |
| `crates/pod-desk` | the binary: subcommands, `front.toml` | B1f |
| `crates/desk-front` | serve socket, identity, origin/framing checks, tickets, tabs, routing, relay lane | B1f (`*_windows.rs`: B1w) |
| `crates/desk-session` | capture, encoders, flow, input, clipboard, audio, cursor | B1s |
| `crates/desk-rdcleanpath` | RDCleanPath acceptor and proxy | B1w |
| `crates/desk-term` | PTY + tmux (Linux), ConPTY (Windows) | B1f (`*_windows.rs`: B1w) |
| `crates/desk-localapi`, `desk-relay`, `desk-mcp` | LocalAPI client, the Access-road relay, MCP | B1f |
| `web/page` | the page (index.html, app.js, term.js) | B1f |
| `web/patches`, `web/build-web.sh`, `web/IRONRDP-CLIENT-COMMIT` | the IronRDP web client fork | B1c |
| `deploy/` | units, Windows install, build container | B1f |
| `bench/` | the bench (from the prototype) | B1s |
| `tests/` | unit + end-to-end, cross-site tests | B1f |

Nobody writes another owner's files; dependencies and `#[cfg(windows)] mod` lines are handed to B1f as text
in the sender's own area (e.g. `crates/desk-session/DEPS.txt`).

## Worktrees

One worktree per builder, on its own branch, made from `main`:

```sh
git -C D:/_WORK_/PodUtils/pod-desk worktree add ../pod-desk-wt/<id> -b <id> main   # b1f b1s b1w b1c
```

Never commit on `main`; B1f merges `b1s`, `b1w`, `b1c` into `main` at each milestone. Before every
commit (no CI before M2): `cargo fmt --all --check`, `cargo clippy -p <your crates> --all-targets -- -D warnings`,
`cargo test -p <your crates>`. The Linux-only crate `desk-session` is empty on Windows; build and test it on
the Linux bed in the build container.

## Build

Release builds run in the Ubuntu 22.04 container on the Linux test bed, from a git bundle of one commit:
`deploy/build/build.sh BUNDLE COMMIT VERSION` (see `deploy/build/README.md`). The PC only checks.
