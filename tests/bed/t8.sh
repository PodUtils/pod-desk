#!/bin/bash
# T8 cross-origin and framing checks. Run via bed-linux.sh run --lock --profile direct.
set -euo pipefail
RA_DIR=${RA_DIR:-$HOME/ra-bench}   # the bench files on the bed (driver/, t8/, v1b-echo.py)
BIN=${POD_DESK_BIN:-$HOME/pod-desk-build/target/debug/pod-desk}
SRC=${POD_DESK_SRC:-$HOME/pod-desk-build/dev}
PORT=10480
D=/run/ra-b1f-t8
FQDN=$(tailscale status --json | jq -r '.Self.DNSName | rtrimstr(".")')
MACHINE=${FQDN%%.*}
NODE=${NODE_BIN:-$(command -v node)}   # node with puppeteer-core in $RA_DIR/driver
say() { printf '%s %s\n' "$(date -u +%T)" "$*"; }
cleanup() {
  set +e
  sudo tailscale serve --https=$PORT off >/dev/null 2>&1
  sudo systemctl stop ra-b1f-front >/dev/null 2>&1
  sudo rm -rf "$D"
  sudo systemctl stop ra-rollback-b1f-t8.timer >/dev/null 2>&1
}
[[ ${RA_LOCK_HELD:-0} = 1 ]] || exit 2
sudo tailscale serve status --json | jq -e --arg p "$PORT" '(.TCP[$p] == null)' >/dev/null
sudo test ! -e "$D" || exit 2
trap cleanup EXIT
sudo systemd-run --quiet --on-active=10min --unit ra-rollback-b1f-t8 sh -c "tailscale serve --https=$PORT off; systemctl stop ra-b1f-front; rm -rf $D"
sudo install -d -m 0700 $D $D/sock $D/state
sudo tee $D/front.toml >/dev/null <<EOF
machine = "$MACHINE"
origin = "https://$FQDN:$PORT"
serve_https_port = $PORT
socket = "$D/sock/front.sock"
state_dir = "$D/state"
web_dir = "$SRC/web/page"
EOF
start_front() {
  # The unit's hardening (deploy/linux/pod-desk-front.service), with this run's writable directory.
  local hard=(-p NoNewPrivileges=yes -p ProtectSystem=strict -p "ReadWritePaths=$D" -p ProtectHome=read-only
    -p PrivateTmp=yes -p ProtectKernelTunables=yes -p ProtectKernelModules=yes -p ProtectKernelLogs=yes
    -p ProtectControlGroups=yes -p ProtectClock=yes -p ProtectHostname=yes
    -p "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK" -p RestrictNamespaces=yes -p RestrictRealtime=yes
    -p RestrictSUIDSGID=yes -p LockPersonality=yes -p SystemCallArchitectures=native -p MemoryDenyWriteExecute=yes)
  sudo systemd-run --quiet --unit ra-b1f-front -p UMask=0077 -p KillMode=mixed "${hard[@]}" -E POD_DESK_LOG=info "$BIN" front --config $D/front.toml
  for _ in $(seq 50); do sudo test -S $D/sock/front.sock && break; sleep 0.1; done
}
start_front
sudo tailscale serve --bg --https=$PORT --accept-app-caps ajam.dev/cap/console unix:$D/sock/front.sock >/dev/null

# The other machine is the actual untagged node. Chrome intercepts the source
# document locally, without needing a new certificate or a public deployment.
other=$(sudo tailscale --socket="$RA_TS_SOCKET" status --json | jq -er '.Self.DNSName | rtrimstr(".")')
[[ $other != "$FQDN" && $other == "$RA_NODE".* ]]
sudo install -d -m 0700 -o "$USER" "$D/driver"
sudo chmod 0711 "$D"
ln -s "$RA_DIR/driver/node_modules" "$D/driver/"
cp "$SRC/tests/bed/t8.mjs" "$SRC/tests/bed/t8/attack.html" "$D/driver/"
sudo ip netns exec "$RA_NETNS" sudo -u "$USER" env HOME="$HOME" \
  "$NODE" "$D/driver/t8.mjs" "https://$FQDN:$PORT" "$RA_SOCKS" "https://$other"
invocation=$(sudo systemctl show ra-b1f-front --value -p InvocationID)
[[ -n $invocation ]]
events=$(sudo journalctl --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$invocation")
issued=$(grep -c 'ticket issued' <<<"$events" || true)
refused=$(grep -c 'refused' <<<"$events" || true)
say "T8 current front invocation, tickets issued $issued refusals $refused"
[[ $issued == 0 && $refused == 12 ]]
for p in /api/ticket /api/whoami /term /rdp; do
  n=2
  [[ $p == /api/ticket ]] && n=6
  [[ $(grep -c "refused path=$p " <<<"$events") == "$n" ]]
done
say 'T8 PASS'
