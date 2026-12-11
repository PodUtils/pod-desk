#!/usr/bin/env bash
# The patch queue's tests, on the patched IronRDP tree build-web.sh left behind (build-web.sh --test calls this).
# usage: web/patches/tests/run.sh --src IRONRDP_TREE [--bundle DIR] [--chrome PATH] [--quick]
#   1. cargo fmt --check, clippy -D warnings (native + wasm32) of the crates the queue touches
#   2. cargo test of those crates (each C-n adds unit tests; their names are in patches/README.md)
#   3. iron-remote-desktop-rdp: tsc check, lint, vitest
#   4. with --bundle: the page tests (page/*.test.mjs) in headless Chrome against the built bundle
# env: BUILD_WEB_JOBS (cargo jobs, default 4), NICE (default 10)
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export CARGO_BUILD_JOBS=${BUILD_WEB_JOBS:-4}   # not the shell's CARGO_BUILD_JOBS: the beds are shared
NICE=${NICE:-10}
src='' bundle='' chrome=${CHROME:-} quick=0
while (($#)); do
    case $1 in
        --src) src=$2; shift ;;
        --bundle) bundle=$2; shift ;;
        --chrome) chrome=$2; shift ;;
        --quick) quick=1 ;;
        *) echo "run.sh: unknown argument $1" >&2; exit 2 ;;
    esac
    shift
done
[[ -d $src/crates/ironrdp-web ]] || { echo "run.sh: --src must be the IronRDP tree" >&2; exit 2; }
[[ -f $HOME/.cargo/env ]] && . "$HOME/.cargo/env"
cd "$src"
fail=0
step() { printf '\n== %s\n' "$*"; }
run() { if ! nice -n "$NICE" "$@"; then echo "FAILED: $*"; fail=1; fi; }

crates=(-p ironrdp-web -p ironrdp-egfx -p ironrdp-testsuite-core)
step "fmt"
run cargo fmt --check "${crates[@]}"
step "clippy (wasm32: ironrdp-web; native: ironrdp-egfx)"
run cargo clippy --locked -p ironrdp-web --target wasm32-unknown-unknown -- -D warnings
run cargo clippy --locked -p ironrdp-egfx --all-targets -- -D warnings
step "cargo test"
# as cargo xtask web check: the crate's tests need a JS host (wasm-bindgen-test under Node)
(cd crates/ironrdp-web && nice -n "$NICE" wasm-pack test --node --lib --locked) || { echo "FAILED: wasm-pack test --node -p ironrdp-web"; fail=1; }
((quick)) || run cargo test --locked -p ironrdp-egfx
run cargo test --locked -p ironrdp-testsuite-core --test integration_tests_core egfx::
step "iron-remote-desktop-rdp: check, lint, test"
(cd web-client/iron-remote-desktop-rdp && { [[ -d node_modules ]] || npm ci --no-audit --no-fund --loglevel=error; } \
    && npm run check && npm run lint && npm run test) || { echo "FAILED: iron-remote-desktop-rdp checks"; fail=1; }

if [[ -n $bundle && -d $HERE/page ]]; then
    step "page tests against $bundle"
    if [[ -z $chrome ]]; then chrome=$(command -v google-chrome-stable || command -v google-chrome || true); fi
    [[ -n $chrome ]] || { echo "FAILED: no Chrome for the page tests (--chrome)"; fail=1; }
    if [[ -n $chrome ]]; then
        (cd "$HERE/page" && { [[ -d node_modules ]] || npm ci --no-audit --no-fund --loglevel=error; }) || fail=1
        for t in "$HERE"/page/*.test.mjs; do
            [[ -e $t ]] || continue
            run node "$t" --chrome "$chrome" --bundle "$bundle"
        done
    fi
fi
echo
if ((fail)); then echo "TESTS FAILED"; exit 1; fi
echo "TESTS PASSED"
