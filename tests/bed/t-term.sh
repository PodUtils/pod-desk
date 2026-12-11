#!/bin/bash
# T1 (key echo through serve) and T3 (tmux survives a front restart; the tab re-attaches) on the Linux bed,
# with the real front (a test build) behind `tailscale serve --https=10480`, Chrome through the untagged test
# node (env from `bed-linux.sh run --lock --profile P`). Needs $RA_DIR/driver/t-term.mjs and
#   POD_DESK_BIN (default ~/pod-desk-build/target/debug/pod-desk), POD_DESK_WEB (default ~/pod-desk-build/dev/web/page).
#   deploy/build/bed-linux.sh run --lock --profile direct -- bash -s < tests/bed/t-term.sh
set -uo pipefail
RA_DIR=${RA_DIR:-$HOME/ra-bench}   # the bench files on the bed (driver/, t8/, v1b-echo.py)
BIN=${POD_DESK_BIN:-$HOME/pod-desk-build/target/debug/pod-desk}
WEB=${POD_DESK_WEB:-$HOME/pod-desk-build/dev/web/page}
PORT=10480
TSOCK=/run/user/$(id -u agent)/pod-desk-tmux
D=/run/ra-b1f-t
FQDN=$(tailscale status --json | jq -r '.Self.DNSName | rtrimstr(".")')
MACHINE=${FQDN%%.*}
NODE=${NODE_BIN:-$(command -v node)}   # node with puppeteer-core in $RA_DIR/driver
say() { printf '%s %s\n' "$(date -u +%T)" "$*"; }
cleanup() {
  sudo tailscale serve --https=$PORT off >/dev/null 2>&1
  sudo systemctl stop ra-b1f-front >/dev/null 2>&1; sudo systemctl reset-failed ra-b1f-front >/dev/null 2>&1
  sudo runuser -u agent -- tmux -N -S "$TSOCK" kill-session -t "${TAB_SESSION:-none}" >/dev/null 2>&1
  sudo rm -rf $D
  sudo systemctl stop ra-rollback-b1f-t.timer >/dev/null 2>&1; sudo systemctl reset-failed ra-rollback-b1f-t.service >/dev/null 2>&1
}
trap cleanup EXIT
sudo systemd-run --quiet --on-active=20min --unit ra-rollback-b1f-t sh -c "tailscale serve --https=$PORT off; systemctl stop ra-b1f-front; rm -rf $D"
sudo install -d -m 0700 $D $D/sock $D/state
sudo tee $D/front.toml >/dev/null <<EOF
machine = "$MACHINE"
origin = "https://$FQDN:$PORT"
serve_https_port = $PORT
socket = "$D/sock/front.sock"
state_dir = "$D/state"
web_dir = "$WEB"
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
say "front up: $("$BIN" version --json | jq -c '{version, commit}') at https://$FQDN:$PORT, test node $RA_NODE"
sudo stat -c '%a %U %n' $D/sock $D/sock/front.sock
drive() { sudo ip netns exec "$RA_NETNS" sudo -u "$USER" env HOME="$HOME" "$NODE" $RA_DIR/driver/t-term.mjs \
  --url "https://$FQDN:$PORT/" --proxy "$RA_SOCKS" "$@" 2>&1 | tail -1; }
rtt=$(sudo tailscale ping -c 3 "$RA_NODE_IP" 2>/dev/null | grep -o 'in [0-9]*ms' | tail -1 | tr -dc 0-9)
say "tailscale ping RTT to the test node: ${rtt:-?} ms"
r1=$(drive --phase first --probes 30)
say "T1 first attach: $r1"
TAB=$(jq -r '.tab // empty' <<<"$r1"); TAB_SESSION=$(jq -r '.tmux // empty' <<<"$r1")
before=$(sudo runuser -u agent -- tmux -N -S "$TSOCK" ls -F '#{session_name}:#{session_created}' 2>&1 | sort)
say "tmux sessions before the front restart: $(echo $before)"
sudo systemctl restart ra-b1f-front 2>/dev/null || { sudo systemctl stop ra-b1f-front; start_front; }
sleep 1
after=$(sudo runuser -u agent -- tmux -N -S "$TSOCK" ls -F '#{session_name}:#{session_created}' 2>&1 | sort)
say "tmux sessions after the front restart:  $(echo $after)"
say "tmux server cgroup: $(sudo cat /proc/"$(sudo runuser -u agent -- tmux -N -S "$TSOCK" display -p '#{pid}')"/cgroup)"
r2=$(drive --phase reattach --probes 10 --tab "$TAB")
say "T3 re-attach after the restart: $r2"
say "front log (tickets, attaches, refusals):"
sudo journalctl -u ra-b1f-front --no-pager -o cat | grep -E 'ticket issued|terminal|refused|listening' | sed 's/login=[^ ]*/login=<operator>/; s/^/    /' | tail -12
med=$(jq -r '.echo.median // empty' <<<"$r1"); p95=$(jq -r '.echo.p95 // empty' <<<"$r1")
t1=FAIL; [ -n "$med" ] && [ -n "$rtt" ] && [ "$med" -le $((rtt + 5)) ] && [ "$p95" -le $((rtt + 15)) ] && t1=PASS
t3=FAIL; [ "$before" = "$after" ] && [ -n "$TAB" ] && [ "$(jq -r '.tab' <<<"$r2")" = "$TAB" ] && [ "$(jq -r '.markerSeen' <<<"$r2")" = true ] && t3=PASS
say "RESULT T1 (echo median <= RTT+5, p95 <= RTT+15; RTT $rtt): $t1 (median $med p95 $p95)"
say "RESULT T3 (tmux unchanged over a front restart; same tab re-attached with its screen): $t3 (page auto-reconnect <= 3 s: not built yet, the page is M2's next step)"
