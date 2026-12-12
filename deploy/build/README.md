# deploy/build

- `Dockerfile.ubuntu2204`: the release build container (glibc 2.35 baseline, rustup at `rust-toolchain.toml`).
- `build.sh BUNDLE COMMIT VERSION [OUT]`: on the Linux bed. Clones COMMIT from a git bundle, builds in the
  container (nice 10, 4 jobs, shared bench lock), checks the glibc baseline, writes
  `pod-desk-VERSION-linux-amd64.tar.gz` + `SHA256SUMS`.
- `bed-linux.sh`: the bed setup for builds and the bench (Docker, netem namespaces, the untagged test node).

From the PC (before M2 there is no GitHub repo; the commit travels as a bundle, spec §13.7):

```sh
git bundle create pod-desk-COMMIT.bundle main          # or the branch holding COMMIT
scp pod-desk-COMMIT.bundle ubuntu@BED:pod-desk-build/
ssh ubuntu@BED 'bash -s' < deploy/build/build.sh ...   # or run the copy in the cloned source
```

The client build on the bed needs Node 22+, npm and rustup. For a fresh bed run
`BUILD_WEB_WORK=$HOME/pod-desk-build/web-release ra-lock s timeout 1500 nice -n 10 bash web/build-web.sh --setup`
from the same source commit first. That work directory belongs exclusively to the build helper, which resets
the IronRDP clone. The release script builds the pinned client with its patches, verifies SHA256SUMS, and
installs the same two JS modules in both packages under `web/assets/upstream/`. A missing client aborts the build.

Then on the PC: `state/artifacts/pod-desk/VERSION/` gets the tarball, `SHA256SUMS` and the bundle.

The Windows zip: `WINDOWS=1 build.sh ...` cross-compiles `pod-desk.exe` with `cargo xwin` for
`x86_64-pc-windows-msvc` in the same container. xwin downloads Microsoft's CRT and Windows SDK; **the operator
accepted that licence on 2026-12-11** (relayed by the orchestrator), so build.sh sets `XWIN_ACCEPT_LICENSE=1`
for that step only; the download is cached in `~/pod-desk-build/cargo-cache/xwin` on the bed.
(`x86_64-pc-windows-gnu` with mingw-w64 also builds, checked on the PC 2026-12-11; MSVC is the target.)
