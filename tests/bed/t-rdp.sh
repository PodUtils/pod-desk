#!/bin/bash
# /rdp end to end on the Linux bed (M2): browser -> serve -> the front (hardened, as its unit) -> fd hand-off over
# /run/pod-desk-agent/session.sock -> `pod-desk session --user agent` on its own headless desktop -> H.264 frames
# in Chrome through the untagged test node. Checks two open viewers, explicit takeover, restart recovery,
# transport loss, clipboard and CSP. Run inside `bed-linux.sh run --lock --profile direct` (env RA_NETNS, RA_SOCKS, RA_NODE):
#   deploy/build/bed-linux.sh run --lock --profile direct -- bash -s < tests/bed/t-rdp.sh
# env: POD_DESK_BIN (a build of main), POD_DESK_SRC (its source: web/page, deploy/linux), PD_BUNDLE (the client
# bundle directory: iron-remote-desktop.js, iron-remote-desktop-rdp.js), RA_DIR (driver/ with puppeteer-core).
set -euo pipefail
RA_DIR=${RA_DIR:-$HOME/ra-bench}
BIN=${POD_DESK_BIN:-$HOME/pod-desk-build/target/debug/pod-desk}
SRC=${POD_DESK_SRC:-$HOME/pod-desk-build/dev}
BUNDLE=${PD_BUNDLE:?set PD_BUNDLE to the client bundle directory}
NODE=${NODE_BIN:-$(command -v node)}
D=/run/ra-b1f-rdp
DISP=:71
PORT=10480
FQDN=$(tailscale status --json | jq -r '.Self.DNSName | rtrimstr(".")')
AUID=$(id -u agent)
say() { printf '%s %s\n' "$(date -u +%T)" "$*"; }
cleanup() {
  set +e
  sudo tailscale serve --https=$PORT off >/dev/null 2>&1
  for u in ra-b1f-front ra-b1f-session ra-b1f-desk; do sudo systemctl stop $u >/dev/null 2>&1; sudo systemctl reset-failed $u >/dev/null 2>&1; done
  sudo rm -rf $D $D-out
  sudo systemctl stop ra-rollback-b1f-rdp.timer >/dev/null 2>&1; sudo systemctl reset-failed ra-rollback-b1f-rdp.service >/dev/null 2>&1
}
[[ ${RA_LOCK_HELD:-0} = 1 ]] || exit 2
sudo tailscale serve status --json | jq -e --arg p "$PORT" '(.TCP[$p] == null)' >/dev/null
sudo test ! -e "$D" && sudo test ! -e "$D-out" && sudo test ! -e /run/pod-desk-agent || exit 2
trap cleanup EXIT
sudo systemd-run --quiet --on-active=10min --unit ra-rollback-b1f-rdp sh -c \
  "tailscale serve --https=$PORT off; systemctl stop ra-b1f-front ra-b1f-session ra-b1f-desk; rm -rf $D $D-out"
sudo install -d -m 0700 $D $D/sock $D/state
sudo install -d -m 0755 $D/web
sudo cp -r "$SRC/web/page/." $D/web/
sudo install -d -m 0755 $D/web/assets/upstream && sudo cp "$BUNDLE"/iron-remote-desktop*.js $D/web/assets/upstream/
printf 'machine = "%s"\norigin = "https://%s:%s"\nserve_https_port = %s\naudience = "private"\nsocket = "%s/sock/front.sock"\nstate_dir = "%s/state"\nweb_dir = "%s/web"\n' \
  "${FQDN%%.*}" "$FQDN" $PORT $PORT $D $D $D | sudo tee $D/front.toml >/dev/null
sudo chmod 0644 $D/front.toml && sudo chmod 0711 $D
# agent cannot read the builder's home: the binary and the desktop script go where agent can run them.
sudo install -m 0755 "$BIN" $D/pod-desk && sudo install -m 0755 "$SRC/deploy/linux/desktop.sh" $D/desktop.sh
BIN=$D/pod-desk

# The desktop and the session of agent (as the units would run them).
sudo systemd-run --quiet --unit ra-b1f-desk -p User=agent -p KillMode=control-group -E POD_DESK_DISPLAY=$DISP \
  -E POD_DESK_GEOMETRY=1920x1080 -E HOME=/home/agent $D/desktop.sh
for _ in $(seq 60); do sudo -u agent env DISPLAY=$DISP xdpyinfo >/dev/null 2>&1 && break; sleep 0.25; done
sudo systemd-run --quiet --unit ra-b1f-session -p User=agent -p RuntimeDirectory=pod-desk-agent -p RuntimeDirectoryMode=0700 \
  -p UMask=0077 -E DISPLAY=$DISP -E POD_DESK_DISPLAY=$DISP -E XDG_RUNTIME_DIR=/run/user/$AUID -E POD_DESK_LOG=info \
  "$BIN" session --config $D/front.toml --user agent
for _ in $(seq 50); do sudo test -S /run/pod-desk-agent/session.sock && break; sleep 0.2; done
sudo stat -c '%a %U %n' /run/pod-desk-agent /run/pod-desk-agent/session.sock

hard=(-p NoNewPrivileges=yes -p ProtectSystem=strict -p "ReadWritePaths=$D" -p ProtectHome=read-only
  -p PrivateTmp=yes -p ProtectKernelTunables=yes -p ProtectKernelModules=yes -p ProtectKernelLogs=yes
  -p ProtectControlGroups=yes -p ProtectClock=yes -p ProtectHostname=yes
  -p "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK" -p RestrictNamespaces=yes -p RestrictRealtime=yes
  -p RestrictSUIDSGID=yes -p LockPersonality=yes -p SystemCallArchitectures=native -p MemoryDenyWriteExecute=yes)
sudo systemd-run --quiet --unit ra-b1f-front -p UMask=0077 -p KillMode=mixed "${hard[@]}" -E POD_DESK_LOG=info "$BIN" front --config $D/front.toml
for _ in $(seq 50); do sudo test -S $D/sock/front.sock && break; sleep 0.1; done
sudo tailscale serve --bg --https=$PORT --accept-app-caps ajam.dev/cap/console unix:$D/sock/front.sock >/dev/null
say "front, session (agent, $DISP) and desktop up"
drive() {
  sudo ip netns exec "$RA_NETNS" sudo -u "$USER" env HOME="$HOME" \
    "$NODE" "$D-out/t-rdp.mjs" "https://$FQDN:$PORT" "$RA_SOCKS" "$DISP" "$1"
}
sudo install -d -m 0700 -o "$USER" "$D-out"
cp "$SRC/tests/bed/t-rdp.mjs" "$D-out/"
ln -s "$RA_DIR/driver/node_modules" "$D-out/"
drive private
sudo sed -i 's/audience = "private"/audience = "shared"/' "$D/front.toml"
sudo systemctl restart ra-b1f-front
drive shared
say "RESULT /rdp, preemption, CSP and clipboard policies: PASS"
