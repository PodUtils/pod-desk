#!/bin/bash
# build.sh: build a pod-desk release on the Linux test bed, from a git bundle of one commit (spec §3.3, §13.7).
#
#   build.sh BUNDLE COMMIT VERSION [OUT_DIR]
#
# - clones COMMIT out of BUNDLE into a fresh directory (never a working tree synced from the PC);
# - builds the image deploy/build/Dockerfile.ubuntu2204 of that commit (tag pod-desk-build:ubuntu2204);
# - runs `cargo build --release --locked -p pod-desk` in it under nice -n 10, CARGO_BUILD_JOBS=4, waiting
#   on the bed's bench lock (flock -s /var/lock/ra-bench.lock) so no measurement runs under the compile;
# - packs pod-desk-VERSION-linux-amd64.tar.gz (bin/pod-desk, share/pod-desk/web/) and SHA256SUMS in OUT_DIR
#   (default ~/pod-desk-build/out/VERSION), and prints the SHA-256 lines. Layout: docs/install-desk.md §1.
#
# With WINDOWS=1 it also builds pod-desk.exe (cargo xwin, x86_64-pc-windows-msvc) and packs
# pod-desk-VERSION-windows-amd64.zip (pod-desk.exe, web\). XWIN_ACCEPT_LICENSE=1 is set for that step: the
# operator accepted Microsoft's CRT/Windows SDK licence for cargo-xwin on 2026-12-11.
set -euo pipefail
BUNDLE=${1:?bundle} COMMIT=${2:?commit} VER=${3:?version}
OUT=${4:-$HOME/pod-desk-build/out/$VER}
WORK=$HOME/pod-desk-build
SRC=$WORK/src-$COMMIT
CACHE=$WORK/cargo-cache
TARGET=$WORK/target
mkdir -p "$WORK" "$CACHE/registry" "$CACHE/git" "$CACHE/xwin" "$TARGET" "$OUT"

[[ $COMMIT =~ ^[0-9a-f]{40}$ ]] || { echo "COMMIT must be a full SHA-1" >&2; exit 2; }
[[ $VER =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "VERSION must be semver" >&2; exit 2; }

rm -rf "$SRC"
git clone -q --no-checkout "$BUNDLE" "$SRC"
git -C "$SRC" -c advice.detachedHead=false checkout -q "$COMMIT"
[[ $(git -C "$SRC" rev-parse HEAD) == "$COMMIT" ]]

# The crate version must match VERSION (the artefact name and `pod-desk version` agree).
crate_ver=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$SRC/Cargo.toml" | head -1)
[[ $crate_ver == "$VER" ]] || { echo "Cargo.toml version $crate_ver != $VER" >&2; exit 2; }

LOCK=(flock -s /var/lock/ra-bench.lock)
command -v ra-lock >/dev/null && LOCK=(ra-lock s)
IMG=pod-desk-build:ubuntu2204
toolchain=$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$SRC/rust-toolchain.toml")
"${LOCK[@]}" nice -n 10 docker build -t "$IMG" --build-arg RUST_TOOLCHAIN="$toolchain" \
  --build-arg UID="$(id -u)" --build-arg GID="$(id -g)" \
  -f "$SRC/deploy/build/Dockerfile.ubuntu2204" "$SRC/deploy/build" >&2

"${LOCK[@]}" nice -n 10 docker run --rm --cpus 4 \
  -e CARGO_BUILD_JOBS=4 -e POD_DESK_GIT_COMMIT="$COMMIT" -e CARGO_TARGET_DIR=/target \
  -v "$SRC":/src:ro -v "$TARGET":/target -v "$CACHE/registry":/home/build/.cargo/registry \
  -v "$CACHE/git":/home/build/.cargo/git \
  "$IMG" cargo build --release --locked -p pod-desk
if [ "${WINDOWS:-0}" = 1 ]; then
  "${LOCK[@]}" nice -n 10 docker run --rm --cpus 4 \
    -e CARGO_BUILD_JOBS=4 -e POD_DESK_GIT_COMMIT="$COMMIT" -e CARGO_TARGET_DIR=/target \
    -e XWIN_ACCEPT_LICENSE=1 -e XWIN_CACHE_DIR=/xwin \
    -v "$SRC":/src:ro -v "$TARGET":/target -v "$CACHE/registry":/home/build/.cargo/registry \
    -v "$CACHE/git":/home/build/.cargo/git -v "$CACHE/xwin":/xwin \
    "$IMG" cargo xwin build --release --locked --target x86_64-pc-windows-msvc -p pod-desk
fi

BIN=$TARGET/release/pod-desk
"$BIN" version --json
# glibc baseline: no symbol newer than 2.35
max_glibc=$(objdump -T "$BIN" | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1)
echo "glibc symbols up to $max_glibc"
[[ $(printf '%s\n' "$max_glibc" GLIBC_2.35 | sort -V | tail -1) == GLIBC_2.35 ]] || { echo "needs a glibc newer than 2.35" >&2; exit 1; }

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
# A source checkout has no generated JS. Build both ES modules from this commit's pin
# and patch queue. A missing or corrupt browser client must stop the release.
CLIENT=$STAGE/client
"${LOCK[@]}" timeout -k 10 1500 nice -n 10 env BUILD_WEB_WORK="$WORK/web-release" BUILD_WEB_JOBS=4 \
  bash "$SRC/web/build-web.sh" --out "$CLIENT"
(cd "$CLIENT" && sha256sum --check SHA256SUMS)
install_client() {
  mkdir -p "$1/assets/upstream"
  install -m 0644 "$CLIENT"/{iron-remote-desktop.js,iron-remote-desktop-rdp.js,BUILD-INFO,SHA256SUMS} "$1/assets/upstream/"
  (cd "$1/assets/upstream" && sha256sum --check SHA256SUMS)
}

NAME=pod-desk-$VER-linux-amd64
mkdir -p "$STAGE/$NAME/bin" "$STAGE/$NAME/share/pod-desk/web" "$STAGE/$NAME/share/pod-desk/deploy/linux"
install -m 0755 "$BIN" "$STAGE/$NAME/bin/pod-desk"
cp -r "$SRC/web/page/." "$STAGE/$NAME/share/pod-desk/web/"
install_client "$STAGE/$NAME/share/pod-desk/web"
cp "$SRC"/deploy/linux/* "$STAGE/$NAME/share/pod-desk/deploy/linux/"
chmod 0755 "$STAGE/$NAME/share/pod-desk/deploy/linux/desktop.sh"
# reproducible tar: sorted, fixed owner and mtime (the commit's time)
mtime=$(git -C "$SRC" log -1 --format=%ct)
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$mtime" -C "$STAGE" -cf - "$NAME" | gzip -n -9 > "$OUT/$NAME.tar.gz"
(cd "$OUT" && sha256sum "$NAME.tar.gz" > SHA256SUMS && cat SHA256SUMS)
if [ "${WINDOWS:-0}" = 1 ]; then
  WNAME=pod-desk-$VER-windows-amd64
  mkdir -p "$STAGE/$WNAME/web"
  cp "$TARGET/x86_64-pc-windows-msvc/release/pod-desk.exe" "$STAGE/$WNAME/"
  cp -r "$SRC/web/page/." "$STAGE/$WNAME/web/"
  install_client "$STAGE/$WNAME/web"
  mkdir -p "$STAGE/$WNAME/deploy" && cp "$SRC"/deploy/windows/* "$STAGE/$WNAME/deploy/"
  find "$STAGE/$WNAME" -exec touch -h -d "@$mtime" {} +
  (cd "$STAGE" && rm -f "$OUT/$WNAME.zip" && find "$WNAME" | LC_ALL=C sort | zip -X -q "$OUT/$WNAME.zip" -@)
  (cd "$OUT" && sha256sum "$NAME.tar.gz" "$WNAME.zip" > SHA256SUMS && cat SHA256SUMS)
fi
