#!/bin/bash
# T8 (spec §4.6) on the Linux bed: a page on another origin of the same site (the bed's own name, serve port
# 10481) tries a JSON fetch, a text/plain no-cors POST, a whoami read, WebSockets to /term and /rdp, a
# text/plain form POST, and an <iframe> of the console (the front on 10480). Chrome through the untagged
# test node (the operator's login, with the console grant). Pass: no ticket issued (front log), no WebSocket
# opened, the frame does not render. Needs $RA_DIR/t8/attack.html and $RA_DIR/driver/t8.mjs.
#   deploy/build/bed-linux.sh run --lock -- bash -s < tests/bed/t8.sh
set -uo pipefail
RA_DIR=${RA_DIR:-$HOME/ra-bench}   # the bench files on the bed (driver/, t8/, v1b-echo.py)
BIN=${POD_DESK_BIN:-$HOME/pod-desk-build/target/debug/pod-desk}
WEB=${POD_DESK_WEB:-$HOME/pod-desk-build/dev/web/page}
D=/run/ra-b1f-t8
FQDN=$(tailscale status --json | jq -r '.Self.DNSName | rtrimstr(".")')
NODE=${NODE_BIN:-$(command -v node)}   # node with puppeteer-core in $RA_DIR/driver
say() { printf '%s %s\n' "$(date -u +%T)" "$*"; }
cleanup() {
  sudo tailscale serve --https=10480 off >/dev/null 2>&1; sudo tailscale serve --https=10481 off >/dev/null 2>&1
  sudo systemctl stop ra-b1f-front8 >/dev/null 2>&1; sudo systemctl reset-failed ra-b1f-front8 >/dev/null 2>&1
  sudo rm -rf $D
  sudo systemctl stop ra-rollback-b1f-t8.timer >/dev/null 2>&1; sudo systemctl reset-failed ra-rollback-b1f-t8.service >/dev/null 2>&1
}
trap cleanup EXIT
sudo systemd-run --quiet --on-active=15min --unit ra-rollback-b1f-t8 sh -c "tailscale serve --https=10480 off; tailscale serve --https=10481 off; systemctl stop ra-b1f-front8; rm -rf $D"
sudo install -d -m 0700 $D $D/sock $D/state
sudo install -d -m 0755 $D/www && sudo cp "$RA_DIR/t8/attack.html" $D/www/
printf 'machine = "%s"\norigin = "https://%s:10480"\nserve_https_port = 10480\nsocket = "%s/sock/front.sock"\nstate_dir = "%s/state"\nweb_dir = "%s"\n' \
  "${FQDN%%.*}" "$FQDN" $D $D "$WEB" | sudo tee $D/front.toml >/dev/null
sudo systemd-run --quiet --unit ra-b1f-front8 -p UMask=0077 -E POD_DESK_LOG=info "$BIN" front --config $D/front.toml
for _ in $(seq 50); do sudo test -S $D/sock/front.sock && break; sleep 0.1; done
sudo tailscale serve --bg --https=10480 --accept-app-caps ajam.dev/cap/console unix:$D/sock/front.sock >/dev/null
sudo tailscale serve --bg --https=10481 $D/www >/dev/null
say "front https://$FQDN:10480, attacker page https://$FQDN:10481 (same site, another origin), node $RA_NODE"
out=$(sudo ip netns exec "$RA_NETNS" sudo -u "$USER" env HOME="$HOME" "$NODE" $RA_DIR/driver/t8.mjs \
  --proxy "$RA_SOCKS" --front "https://$FQDN:10480" --attacker "https://$FQDN:10481" 2>&1 | tail -1)
say "browser: $out"
log=$(sudo journalctl -u ra-b1f-front8 --no-pager -o cat)
issued=$(grep -c 'ticket issued' <<<"$log")
say "front log: tickets issued $issued; refusals:"
grep -E 'refused' <<<"$log" | sed 's/^/    /' | head -12
opened=$(jq -r '[.results["ws/term"], .results["ws/rdp"]] | map(select(. == "OPEN")) | length' <<<"$out" 2>/dev/null)
framed=$(jq -r '.framedText // "none"' <<<"$out" 2>/dev/null)
ok=PASS
[ "$issued" = 0 ] || ok=FAIL
[ "$opened" = 0 ] || ok=FAIL
[[ $framed == *pod-desk* ]] && ok=FAIL
say "RESULT T8: $ok (tickets $issued, WebSockets opened ${opened:-?}, framed console: $framed)"
