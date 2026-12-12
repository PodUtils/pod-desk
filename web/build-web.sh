#!/usr/bin/env bash
# build-web.sh: the pod-desk page's two ES modules (iron-remote-desktop.js, iron-remote-desktop-rdp.js) from
# upstream IronRDP at web/IRONRDP-CLIENT-COMMIT plus the patch queue web/patches/ironrdp/NNNN-*.patch (C-1..C-6).
# What `cargo xtask web build` does, minus the Svelte demo (research/remote-desktop-prototype.md §9.4).
#
# usage: web/build-web.sh [--setup] [--src DIR] [--out DIR] [--no-patches] [--test] [--keep-going]
#   --setup       install what the build needs (rustup toolchain of the pinned commit + wasm32, wasm-pack 0.15.0);
#                 checks node >= 22 and npm; changes nothing else
#   --src DIR     the IronRDP work tree (default $BUILD_WEB_WORK/IronRDP, cloned on first use). It is reset to the
#                 pinned commit (git reset --hard; git clean -fd keeps target/ and node_modules/): do not point it
#                 at a tree with work in it
#   --out DIR     where the bundle goes (default $BUILD_WEB_WORK/dist, outside the repository): the two
#                 modules, BUILD-INFO, SHA256SUMS
#   --no-patches  upstream as pinned (V5 and A/B runs)
#   --test        after the build, run the patch queue's tests (web/patches/tests/run.sh)
# env: BUILD_WEB_JOBS (cargo jobs, default 4: the beds are shared), BUILD_WEB_WORK (default ~/.cache/pod-desk-web),
#      IRONRDP_URL (default https://github.com/Devolutions/IronRDP.git), NICE (default 10)
# On the shared Linux bed run it as `ra-lock s web/build-web.sh ...` (shared bench lock behind the writer gate;
# never under an exclusive lock or with a held sleep).
# Reproducible: --locked, npm ci, SOURCE_DATE_EPOCH = the commit's time, build paths remapped. Two builds of the
# same commit and patches on the same toolchain should give the same SHA256SUMS.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PIN_FILE=$HERE/IRONRDP-CLIENT-COMMIT
PATCH_DIR=$HERE/patches/ironrdp
WORK=${BUILD_WEB_WORK:-$HOME/.cache/pod-desk-web}
URL=${IRONRDP_URL:-https://github.com/Devolutions/IronRDP.git}
WASM_PACK_VERSION=0.15.0
export CARGO_BUILD_JOBS=${BUILD_WEB_JOBS:-4}   # not the shell's CARGO_BUILD_JOBS: the beds are shared
export BINARYEN_CORES=$CARGO_BUILD_JOBS
NICE=${NICE:-10}

setup=0 src='' out='' patches=1 test=0
while (($#)); do
    case $1 in
        --setup) setup=1 ;;
        --src) src=$2; shift ;;
        --out) out=$2; shift ;;
        --no-patches) patches=0 ;;
        --test) test=1 ;;
        -h|--help) sed -n '2,20p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) echo "build-web.sh: unknown argument $1" >&2; exit 2 ;;
    esac
    shift
done

die() { echo "build-web.sh: $*" >&2; exit 1; }
say() { printf '[build-web] %s\n' "$*"; }

read -r COMMIT < "$PIN_FILE" || die "cannot read $PIN_FILE"
[[ $COMMIT =~ ^[0-9a-f]{40}$ ]] || die "$PIN_FILE: not a full commit hash"

[[ -n $src ]] || src=$WORK/IronRDP
[[ -n $out ]] || out=$WORK/dist
if [[ ! -d $src/.git ]]; then
    say "cloning $URL into $src"
    mkdir -p "$(dirname "$src")"
    git clone --quiet "$URL" "$src"
fi
src=$(cd "$src" && pwd)
if ! git -C "$src" cat-file -e "$COMMIT^{commit}" 2>/dev/null; then
    git -C "$src" fetch --quiet origin "$COMMIT" || git -C "$src" fetch --quiet origin
fi

if ((setup)); then
    [[ -f $HOME/.cargo/env ]] && . "$HOME/.cargo/env"
    command -v rustup >/dev/null || die "rustup missing: install it from https://rustup.rs first"
    tc=$(git -C "$src" show "$COMMIT:rust-toolchain.toml" | sed -n 's/^channel *= *"\(.*\)"/\1/p')
    [[ -n $tc ]] || die "no channel in rust-toolchain.toml at $COMMIT"
    say "rustup toolchain $tc + wasm32-unknown-unknown"
    rustup toolchain install "$tc" --profile minimal --target wasm32-unknown-unknown
    if [[ $(wasm-pack --version 2>/dev/null) != "wasm-pack $WASM_PACK_VERSION" ]]; then
        say "cargo install wasm-pack $WASM_PACK_VERSION"
        cargo install --locked wasm-pack --version "$WASM_PACK_VERSION"
    fi
    node -e 'process.exit(+process.versions.node.split(".")[0] >= 22 ? 0 : 1)' || die "node >= 22 needed"
    command -v npm >/dev/null || die "npm missing"
    say "setup done"
    exit 0
fi

[[ -f $HOME/.cargo/env ]] && . "$HOME/.cargo/env"
[[ $(wasm-pack --version 2>/dev/null) == "wasm-pack $WASM_PACK_VERSION" ]] || die "wasm-pack $WASM_PACK_VERSION missing: run --setup"

say "IronRDP $COMMIT in $src"
git -C "$src" reset --quiet --hard "$COMMIT"
git -C "$src" clean -fdq -e target -e node_modules

applied=()
if ((patches)); then
    shopt -s nullglob
    for p in "$PATCH_DIR"/[0-9][0-9][0-9][0-9]-*.patch; do
        grep -q '^Drop-when: ' "$p" || die "$(basename "$p"): no 'Drop-when:' line"
        git -C "$src" apply --whitespace=nowarn "$p" || die "$(basename "$p") does not apply on $COMMIT"
        applied+=("$(sha256sum "$p" | cut -c1-64)  $(basename "$p")")
        say "applied $(basename "$p")"
    done
    shopt -u nullglob
fi

export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git -C "$src" log -1 --format=%ct "$COMMIT")
cargo_home=${CARGO_HOME:-$HOME/.cargo}
rustflags="-Ctarget-feature=+simd128,+bulk-memory --cfg getrandom_backend=\"wasm_js\" -Copt-level=s -Ccodegen-units=1 -Cllvm-args=-enable-dfa-jump-thread"
rustflags+=" --remap-path-prefix=$src=/ironrdp --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$HOME/.rustup=/rustup"

say "wasm-pack (CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS, nice $NICE)"
(cd "$src/crates/ironrdp-web" && RUSTFLAGS=$rustflags nice -n "$NICE" wasm-pack build --target web -- --locked)

js=$src/crates/ironrdp-web/pkg/ironrdp_web.js
grep -q "^import wasmUrl from './ironrdp_web_bg.wasm?url';" "$js" \
    || sed -i "1i import wasmUrl from './ironrdp_web_bg.wasm?url';\n" "$js"
sed -i "s|new URL('ironrdp_web_bg.wasm', import.meta.url)|wasmUrl|" "$js"

# Vite embeds the WASM as a data URL. Give wasm-bindgen its bytes directly so the page needs
# only connect-src 'self'. Fail the build if the generated loader changes.
grep -Fq 'module_or_path = wasmUrl;' "$js" || die "unrecognised wasm-bindgen loader"
sed -i "s|module_or_path = wasmUrl;|module_or_path = wasmUrl.startsWith('data:') ? Uint8Array.from(atob(wasmUrl.split(',')[1]), c => c.charCodeAt(0)) : wasmUrl;|" "$js"

say "npm ci + vite"
(cd "$src/web-client/iron-remote-desktop" && npm ci --no-audit --no-fund --loglevel=error && nice -n "$NICE" npm run build)
(cd "$src/web-client/iron-remote-desktop-rdp" && npm ci --no-audit --no-fund --loglevel=error && nice -n "$NICE" npm run build-alone)

mkdir -p "$out"
rm -f "$out"/iron-remote-desktop.js "$out"/iron-remote-desktop-rdp.js "$out"/BUILD-INFO "$out"/SHA256SUMS
cp "$src/web-client/iron-remote-desktop/dist/iron-remote-desktop.js" "$out/"
cp "$src/web-client/iron-remote-desktop-rdp/dist/iron-remote-desktop-rdp.js" "$out/"
{
    echo "ironrdp $COMMIT"
    echo "patches ${#applied[@]}"
    for a in "${applied[@]}"; do echo "patch $a"; done
    echo "rustc $(cd "$src" && rustc --version)"
    echo "wasm-pack $WASM_PACK_VERSION"
    echo "node $(node --version)"
} > "$out/BUILD-INFO"
(cd "$out" && sha256sum iron-remote-desktop.js iron-remote-desktop-rdp.js BUILD-INFO > SHA256SUMS)
say "bundle in $out"
cat "$out/SHA256SUMS"

if ((test)); then
    "$HERE/patches/tests/run.sh" --src "$src" --bundle "$out"
fi
