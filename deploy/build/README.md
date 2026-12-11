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

Then on the PC: `state/artifacts/pod-desk/VERSION/` gets the tarball, `SHA256SUMS` and the bundle.

The Windows zip (`pod-desk.exe` by `cargo xwin`) is not wired yet: `cargo xwin` downloads the MSVC CRT and
Windows SDK and needs their licence accepted (`XWIN_ACCEPT_LICENSE`); that acceptance is asked of the
operator before it is added (M7 needs it, phase 2).
