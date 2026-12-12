#!/bin/bash
# T2/T3/T6/T10, with the actual Terminal page, run like t-term.sh via bed-linux.sh run --lock --profile direct.
set -euo pipefail
RA_DIR=${RA_DIR:-$HOME/ra-bench}   # the bench files on the bed (driver/, t8/, v1b-echo.py)
BIN=${POD_DESK_BIN:-$HOME/pod-desk-build/target/debug/pod-desk}
SRC=${POD_DESK_SRC:-$HOME/pod-desk-build/dev}
PORT=10480
TSOCK=/run/user/$(id -u agent)/pod-desk-tmux
D=/run/ra-b1f-t
FQDN=$(tailscale status --json | jq -r '.Self.DNSName | rtrimstr(".")')
MACHINE=${FQDN%%.*}
NODE=${NODE_BIN:-$(command -v node)}   # node with puppeteer-core in $RA_DIR/driver
say() { printf '%s %s\n' "$(date -u +%T)" "$*"; }
cleanup() {
  set +e
  sudo tailscale serve --https=$PORT off >/dev/null 2>&1
  sudo systemctl stop ra-b1f-front >/dev/null 2>&1; sudo systemctl reset-failed ra-b1f-front >/dev/null 2>&1
  sudo systemctl --user -M agent@ stop pod-desk-tmux-fallback.service >/dev/null 2>&1
  sudo rm -rf $D
  sudo systemctl stop ra-rollback-b1f-t.timer >/dev/null 2>&1; sudo systemctl reset-failed ra-rollback-b1f-t.service >/dev/null 2>&1
}
[[ ${RA_LOCK_HELD:-0} = 1 ]] || exit 2
sudo tailscale serve status --json | jq -e --arg p "$PORT" '(.TCP[$p] == null)' >/dev/null
sudo test ! -e "$D" || exit 2
# A stopped tmux can leave its socket on disk. Refuse a live server, never disturb its sessions.
sudo -u agent tmux -N -S "$TSOCK" ls >/dev/null 2>&1 && exit 2
sudo systemctl --user -M agent@ is-active --quiet pod-desk-tmux.service && exit 2
sudo systemctl --user -M agent@ is-active --quiet pod-desk-tmux-fallback.service && exit 2
trap cleanup EXIT
sudo systemd-run --quiet --on-active=10min --unit ra-rollback-b1f-t sh -c "tailscale serve --https=$PORT off; systemctl stop ra-b1f-front; systemctl --user -M agent@ stop pod-desk-tmux-fallback.service; rm -rf $D"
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
  sudo systemd-run --quiet --unit ra-b1f-front -p UMask=0077 -p KillMode=control-group "${hard[@]}" -E POD_DESK_LOG=info "$BIN" front --config $D/front.toml
  for _ in $(seq 50); do sudo test -S $D/sock/front.sock && break; sleep 0.1; done
}
start_front
sudo tailscale serve --bg --https=$PORT --accept-app-caps ajam.dev/cap/console unix:$D/sock/front.sock >/dev/null

SOCK=$D/sock/front.sock
[[ $(sudo stat -c '%a:%U' "$SOCK") = 600:root ]]
sudo -u nobody python3 - "$SOCK" <<'PY'
import socket, sys
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
    try:
        client.connect(sys.argv[1])
    except PermissionError:
        print("T6 local: socket 0600 root, non-root connection refused (EACCES)")
    else:
        raise RuntimeError("unprivileged local access")
PY
origin="https://$FQDN:$PORT"
ns=(sudo ip netns exec "$RA_NETNS" sudo -u "$USER" env HOME="$HOME")
# Compare identities in memory only. A spoofed login and source must never reach the application.
actual=$(sudo tailscale whois --json "$RA_NODE_IP" | jq -er '.UserProfile.LoginName')
got=$("${ns[@]}" curl -fsS --max-time 20 --proxy "${RA_SOCKS/socks5:/socks5h:}" -H 'Tailscale-User-Login: forged@example.invalid' \
  -H 'X-Forwarded-For: 192.0.2.99' "$origin/api/whoami" | jq -er .login)
[[ $actual = "$got" && $got != forged@example.invalid ]]
say "T6 through serve: whoami matches LocalAPI, forged headers stripped PASS"
sudo install -d -m 0700 -o "$USER" "$D/driver"
sudo chmod 0711 "$D"
ln -s "$RA_DIR/driver/node_modules" "$D/driver/"
cp "$SRC/tests/bed/t-resume.mjs" "$D/driver/"
"${ns[@]}" "$NODE" "$D/driver/t-resume.mjs" "$origin" "$RA_SOCKS"
