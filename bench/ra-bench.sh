#!/bin/bash
# ra-bench.sh: the session's acceptance rows (spec §3.6 A1, A2, A4, A7, A8, A9) on the Linux test bed, through
# the untagged test node and `tailscale serve`, on a desktop of its own (user agent, display :61), with the
# session and its X server in a 2-vCPU cgroup (size m).
#
# Run from the PC inside B1f's bed-linux.sh (the test node in netns rabench; env RA_NETNS, RA_SOCKS):
#   deploy/build/bed-linux.sh run --lock -- env BIN=~/b1s/pod-desk TAG=baseline bash -s < bench/ra-bench.sh
#
# Env: BIN (the pod-desk binary, default ~/b1s/target/release/pod-desk), TAG (result name), ROWS (default
# "idle drag probe video"), PROFILES (netem profiles, default "direct"), SECS (20), QUOTA (CPUQuota of the
# cgroup, default 200%: 2 vCPU), SESSION_ARGS (extra `pod-desk session` arguments), PORT (serve port, 10560).
#
# Leaves nothing behind: an EXIT trap and a 40 min rollback timer stop the units, the serve entry and the
# netem qdiscs. Holds the bed's bench lock (exclusive) for the whole run. Never touches :51, pdesk or :8460.
# BIN must be built with the bench feature: cargo build --release -p pod-desk --features desk-session/proto-front
# (the prototype's HTTP front; release binaries take connections only from the front over the session socket).
set -uo pipefail
BIN=${BIN:-$HOME/b1s/target/release/pod-desk}
TAG=${TAG:-run}
ROWS=${ROWS:-idle drag probe video}
PROFILES=${PROFILES:-direct}
SECS=${SECS:-20}
QUOTA=${QUOTA:-200%}
PORT=${PORT:-10560}
SESSION_ARGS=${SESSION_ARGS:-}
U=agent
DISP=:61
UIDA=$(id -u $U)
RUN=/run/ra-b1s
OUT=$HOME/b1s/results/$TAG-$(date -u +%Y%m%dT%H%M%SZ)
NODE=$(ls -d "$HOME"/.nvm/versions/node/*/bin/node | tail -1)
FQDN=$(tailscale status --json | jq -r '.Self.DNSName | rtrimstr(".")')
X="sudo -u $U env DISPLAY=$DISP XDG_RUNTIME_DIR=/run/user/$UIDA HOME=/home/$U"
say() { printf '%s %s\n' "$(date -u +%T)" "$*"; }
mkdir -p "$OUT"

# The bench lock: `bed-linux.sh run --lock` holds it from the PC (RA_LOCK_HELD=1); otherwise this script
# re-runs itself under `ra-lock x` (writer preference over builds) and holds it only for its own run.
if [ "${RA_LOCK_HELD:-0}" != 1 ]; then
  [ -f "$0" ] || { echo "run as a file (ra-lock re-exec), or under bed-linux.sh run --lock" >&2; exit 2; }
  # A hard limit: a hung browser must never hold the bed (each x run under 30 min).
  exec env RA_LOCK_HELD=1 ra-lock x timeout -k 10 1500 bash "$0" "$@"
fi
say "start: $TAG, bin $BIN, rows [$ROWS], profiles [$PROFILES], quota $QUOTA, out $OUT"

netem() {
  local a=''
  case $1 in
    off) ;;
    direct) a='delay 132500us' ;;
    derp) a='delay 132500us rate 6mbit loss 0.25% limit 4000' ;;
    lossy1) a='delay 132500us loss 0.5%' ;;
    lossy2) a='delay 132500us loss 1%' ;;
    *) echo "bad profile $1" >&2; return 1 ;;
  esac
  sudo tc qdisc del dev rb-h root 2>/dev/null; sudo ip netns exec "$RA_NETNS" tc qdisc del dev rb-n root 2>/dev/null
  if [ -n "$a" ]; then
    # shellcheck disable=SC2086
    sudo tc qdisc add dev rb-h root netem $a && sudo ip netns exec "$RA_NETNS" tc qdisc add dev rb-n root netem $a
  fi
}
STOP="tailscale serve --https=$PORT off; systemctl stop ra-b1s-session ra-b1s-desktop; rm -rf $RUN"
cleanup() {
  # Every driver and its Chrome: none may outlive the run (they would keep the bed busy).
  sudo pkill -9 -u "$USER" -f "$HOME/b1s/driver/drive-pd.mjs" 2>/dev/null
  sudo pkill -9 -u "$USER" -f "/tmp/pd-b1s-chrome-" 2>/dev/null
  sudo pkill -u $U -x xdotool 2>/dev/null; sudo pkill -u $U -x ffplay 2>/dev/null
  sudo sh -c "$STOP" >/dev/null 2>&1
  netem off
  sudo systemctl stop ra-rollback-b1s-bench.timer >/dev/null 2>&1
  sudo systemctl reset-failed ra-rollback-b1s-bench.service ra-b1s-session.service ra-b1s-desktop.service >/dev/null 2>&1
}
trap cleanup EXIT
sudo systemctl reset-failed ra-rollback-b1s-bench.service ra-rollback-b1s-bench.timer >/dev/null 2>&1
sudo systemd-run --quiet --on-active=40min --unit ra-rollback-b1s-bench sh -c "$STOP"

# --- stage: binary, page, certificate, video, desktop script (all readable by agent) -------------------
sudo rm -rf $RUN
sudo install -d -m 0755 $RUN
sudo install -d -o $U -g $U -m 0700 $RUN/pd
sudo install -m 0755 "$BIN" $RUN/pod-desk
sudo cp -r /opt/pod-desk/web $RUN/web
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=ra-b1s" -keyout $RUN/key.pem -out $RUN/cert.pem 2>/dev/null
sudo chown $U $RUN/key.pem && sudo chmod 0600 $RUN/key.pem
sudo cp /home/pdesk/video.mp4 $RUN/video.mp4 && sudo chmod 0644 $RUN/video.mp4
sudo tee $RUN/desktop.sh >/dev/null <<EOF
#!/bin/bash
export DISPLAY=$DISP XDG_RUNTIME_DIR=/run/user/$UIDA HOME=/home/$U
Xtigervnc $DISP -rfbport -1 -SecurityTypes None -localhost=1 -nolisten tcp -geometry 1920x1080 -depth 24 -AlwaysShared=0 &
XP=\$!
for i in \$(seq 50); do xdpyinfo >/dev/null 2>&1 && break; sleep 0.1; done
pulseaudio --start --exit-idle-time=-1 >/dev/null 2>&1 || true
dbus-launch --exit-with-session startxfce4 >/dev/null 2>&1 &
sleep 3
xfconf-query -c xfwm4 -p /general/use_compositing -n -t bool -s false 2>/dev/null || true
xfconf-query -c xfce4-screensaver -p /saver/enabled -n -t bool -s false 2>/dev/null || true
xfconf-query -c xfce4-power-manager -p /xfce4-power-manager/dpms-enabled -n -t bool -s false 2>/dev/null || true
xfconf-query -c xsettings -p /Net/CursorBlink -n -t bool -s false 2>/dev/null || true
xset -r 2>/dev/null || true
wait \$XP
EOF
sudo chmod 0755 $RUN/desktop.sh
mkdir -p "$HOME/b1s/driver"
ln -sfn "$HOME/ra-b1f/driver/node_modules" "$HOME/b1s/driver/node_modules"

# --- the size-m cgroup: desktop (X, XFCE, Pulse) and session share 2 vCPU ------------------------------
sudo systemd-run --quiet --unit ra-b1s-desktop --slice ra-b1s.slice --uid $U -p KillMode=control-group $RUN/desktop.sh
sudo systemctl set-property --runtime ra-b1s.slice CPUQuota="$QUOTA"
systemctl show -p CPUQuotaPerSecUSec ra-b1s.slice
sleep 6
sudo systemd-run --quiet --unit ra-b1s-session --slice ra-b1s.slice --uid $U \
  -E DISPLAY=$DISP -E XDG_RUNTIME_DIR=/run/user/$UIDA -E POD_DESK_LOG=info \
  $RUN/pod-desk session --display $DISP --socket $RUN/pd/pd.sock --web $RUN/web --cert $RUN/cert.pem \
  --key $RUN/key.pem $SESSION_ARGS
sleep 2
sudo tailscale serve --bg --https="$PORT" unix:$RUN/pd/pd.sock >/dev/null
$X setsid -f xfce4-terminal --title=pdterm --dynamic-title-mode=none --geometry=100x30 >/dev/null 2>&1
sleep 2
$X xdotool search --name pdterm windowmove 200 150 windowactivate >/dev/null 2>&1

spid() { systemctl show -p MainPID --value ra-b1s-session; }
xpid() { pgrep -u $U -f "Xtigervnc $DISP" | head -1; }

start_wl() {
  case $1 in
    drag)
      local args
      args=$(awk -v n=120 -v w=1920 -v h=1080 'BEGIN{for(i=0;i<n;i++){a=(i*3%360)*3.14159/180; printf " windowmove --sync %d %d sleep 0.008", w/2-500+300*cos(a), h/2-300+200*sin(a)}}')
      $X bash -c "end=\$((SECONDS+$SECS+14)); while [ \$SECONDS -lt \$end ]; do timeout 5 xdotool search --name pdterm $args; done" >/dev/null 2>&1 &
      ;;
    video) $X setsid ffplay -loglevel quiet -loop 0 -fs $RUN/video.mp4 >/dev/null 2>&1 & ;;
  esac
}
stop_wl() {
  sudo pkill -u $U -x ffplay 2>/dev/null; sudo pkill -u $U -x xdotool 2>/dev/null; sleep 1
  $X xdotool search --name pdterm windowmove 200 150 windowactivate >/dev/null 2>&1
}

one() { # profile row
  local p=$1 row=$2 tag wl extra='' secs=$SECS
  tag=$p-$row
  wl=$row
  if [ "$row" = probe ]; then wl=idle; extra="--probes 20"; secs=5; fi
  # shellcheck disable=SC2024,SC2086
  sudo ip netns exec "$RA_NETNS" sudo -u "$USER" env HOME="$HOME" timeout -k 5 $((secs + 90)) \
    "$NODE" "$HOME/b1s/driver/drive-pd.mjs" --url "https://$FQDN:$PORT/?engine=upstream&size=1920x1080" \
    --proxy "$RA_SOCKS" --seconds "$secs" --settle 8 --tag "$tag" --out "$OUT" $extra > "$OUT/d-$tag.txt" 2>&1 8>&- 9>&- &
  local drv=$!
  sleep 4; start_wl "$wl"
  sleep 6
  pidstat -u -r -h -p "$(spid),$(xpid)" 1 $((secs > 4 ? secs - 2 : 2)) > "$OUT/p-$tag.txt" 2>&1 &
  local pst=$!
  wait $drv; wait $pst
  stop_wl
  local s cpu
  s=$(grep -a SUMMARY "$OUT/d-$tag.txt" | sed 's/.*SUMMARY //')
  # pidstat -u -r -h columns: ... %CPU CPU minflt/s majflt/s VSZ RSS %MEM Command
  cpu=$(awk '!/^#/ && NF>10 {c[$NF]+=$8; r[$NF]=$(NF-2); n[$NF]++} END {for (k in c) printf "%s %.1f%% rss %d MB; ", k, c[k]/n[k], r[k]/1024}' "$OUT/p-$tag.txt")
  if [ -n "$s" ]; then
    jq -r --arg t "$tag" --arg c "$cpu" '"ROW \($t) fps \(.decodedFps) sent \(.sentFps) kbit \(.wsKbit) video_kbit \(.videoKbit) audio_kbit \(.audioKbit) enc_ms \(.encodeMs) window \(.window) srtt \(.srttMs) minrtt \(.minRttMs) maxgap \(.maxGapMs) decerr \(.decoderErrors) first_ms \(.firstFrameMs) probes \(.probesMs // {} | tojson) | cpu \($c)"' <<<"$s"
  else
    echo "ROW $tag FAILED: $(tail -3 "$OUT/d-$tag.txt" | tr '\n' ' ')"
  fi
}

for p in $PROFILES; do
  netem "$p"
  for row in $ROWS; do one "$p" "$row"; done
done
netem off
# shellcheck disable=SC2024  # the log is the bed user's, on purpose
sudo journalctl -u ra-b1s-session --no-pager -o cat > "$OUT/session.log" 2>/dev/null
say "done: $OUT"
