#!/bin/bash
# func-m1.sh: the session's M1 functional checks on the Linux test bed, on a desktop of its own (agent, :61),
# through a local test listener (no tailnet, no netem: these are behaviour checks, not numbers).
#   ssh BED "env BIN=... TAG=... bash ~/b1s/func-m1.sh"   (a copy of this file on the bed)
# Checks: (1) a key held when the browser dies is released at the disconnect, not at the next connect;
# (2) five viewport changes 450 ms apart: the X screen ends at the last size, frames keep coming, no
# pipeline failure; (3) an odd X size set from inside the desktop (xrandr) keeps the picture going;
# (4) the xrandr mode list does not grow. Holds the bench lock; leaves nothing behind.
# BIN must be built with the bench feature: cargo build --release -p pod-desk --features desk-session/proto-front
# (the prototype's HTTP front; release binaries take connections only from the front over the session socket).
set -uo pipefail
BIN=${BIN:-$HOME/b1s/target/release/pod-desk}
TAG=${TAG:-func}
U=agent DISP=:61 RUN=/run/ra-b1s PORT=10562
UIDA=$(id -u $U)
OUT=$HOME/b1s/results/$TAG-$(date -u +%Y%m%dT%H%M%SZ)
NODE=$(ls -d "$HOME"/.nvm/versions/node/*/bin/node | tail -1)
X="sudo -u $U env DISPLAY=$DISP XDG_RUNTIME_DIR=/run/user/$UIDA HOME=/home/$U"
URL="http://127.0.0.1:$PORT/?engine=upstream"
say() { printf '%s %s\n' "$(date -u +%T)" "$*"; }
mkdir -p "$OUT"
mkdir -p "$HOME/b1s/driver"
ln -sfn "$HOME/ra-b1f/driver/node_modules" "$HOME/b1s/driver/node_modules"
# The bench lock: `bed-linux.sh run --lock` holds it from the PC (RA_LOCK_HELD=1); otherwise this script
# re-runs itself under `ra-lock x` (writer preference over builds) and holds it only for its own run.
if [ "${RA_LOCK_HELD:-0}" != 1 ]; then
  [ -f "$0" ] || { echo "run as a file (ra-lock re-exec), or under bed-linux.sh run --lock" >&2; exit 2; }
  # A hard limit: a hung browser must never hold the bed (the drivers also run under their own timeout).
  exec env RA_LOCK_HELD=1 ra-lock x timeout -k 10 900 bash "$0" "$@"
fi
STOP="systemctl stop ra-b1s-session ra-b1s-desktop; rm -rf $RUN"
cleanup() {
  # Every driver and its Chrome (they inherit the lock descriptors: none may outlive this script).
  pkill -9 -u "$USER" -f "$HOME/b1s/driver/func.mjs" 2>/dev/null
  pkill -9 -u "$USER" -f "/tmp/pd-b1s-func-" 2>/dev/null
  sudo sh -c "$STOP" >/dev/null 2>&1
  sudo systemctl reset-failed ra-b1s-session.service ra-b1s-desktop.service >/dev/null 2>&1
  sudo systemctl stop ra-rollback-b1s-func.timer >/dev/null 2>&1
  sudo systemctl reset-failed ra-rollback-b1s-func.service >/dev/null 2>&1
}
trap cleanup EXIT
sudo systemd-run --quiet --on-active=20min --unit ra-rollback-b1s-func sh -c "$STOP"
sudo rm -rf $RUN; sudo install -d -m 0755 $RUN
sudo install -m 0755 "$BIN" $RUN/pod-desk
sudo cp -r /opt/pod-desk/web $RUN/web
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=ra-b1s" -keyout $RUN/key.pem -out $RUN/cert.pem 2>/dev/null
sudo chown $U $RUN/key.pem && sudo chmod 0600 $RUN/key.pem
sudo tee $RUN/desktop.sh >/dev/null <<EOS
#!/bin/bash
export DISPLAY=$DISP XDG_RUNTIME_DIR=/run/user/$UIDA HOME=/home/$U
Xtigervnc $DISP -rfbport -1 -SecurityTypes None -localhost=1 -nolisten tcp -geometry 1920x1080 -depth 24 &
XP=\$!
for i in \$(seq 50); do xdpyinfo >/dev/null 2>&1 && break; sleep 0.1; done
dbus-launch --exit-with-session startxfce4 >/dev/null 2>&1 &
sleep 3
xfconf-query -c xfwm4 -p /general/use_compositing -n -t bool -s false 2>/dev/null || true
xset -r 2>/dev/null || true
wait \$XP
EOS
sudo chmod 0755 $RUN/desktop.sh
sudo systemd-run --quiet --unit ra-b1s-desktop --uid $U -p KillMode=control-group $RUN/desktop.sh
sleep 6
sudo systemd-run --quiet --unit ra-b1s-session --uid $U -E DISPLAY=$DISP -E XDG_RUNTIME_DIR=/run/user/$UIDA \
  -E POD_DESK_LOG=info $RUN/pod-desk session --display $DISP --tcp 127.0.0.1:$PORT --web $RUN/web \
  --cert $RUN/cert.pem --key $RUN/key.pem --no-audio
sleep 2
$X setsid -f xfce4-terminal --title=pdterm --dynamic-title-mode=none --geometry=100x30 >/dev/null 2>&1
sleep 2
$X xdotool search --name pdterm windowmove 100 100 windowactivate >/dev/null 2>&1
T0=$(date +%s)
# This run's journal only (the transient unit's name repeats across runs).
slog() { sudo journalctl -u ra-b1s-session --no-pager -o short-precise --since "@$T0"; }
# Each driver runs as a direct child (so $! is node's pid, which names its Chrome profile pd-b1s-func-PID),
# closes the lock descriptors, and has its own time limit.
func() { timeout -k 5 120 "$NODE" "$HOME/b1s/driver/func.mjs" --url "$URL" "$@" 8>&- 9>&-; }

# (1) stuck key
say "check 1: stuck key"
timeout -k 5 120 "$NODE" "$HOME/b1s/driver/func.mjs" --url "$URL" --mode stuckkey > "$OUT/f-stuck.txt" 2>&1 8>&- 9>&- &
drv=$!
for _ in $(seq 300); do grep -q HOLDING "$OUT/f-stuck.txt" && break; sleep 0.1; done
t_kill=$(date +%T.%N)
npid=$(pgrep -P "$drv" -f func.mjs | head -1)
# Chrome dies first (as a crashed browser would), then its driver.
pkill -9 -f "pd-b1s-func-${npid:-none}"; kill -9 "${npid:-$drv}" "$drv" 2>/dev/null; wait "$drv" 2>/dev/null
sleep 3
stop=$(slog | grep -m1 'pipeline stop g_id')
ended=$(slog | grep -m1 'connection ended')
say "killed at ${t_kill:0:12}; after: ${ended:-NO 'connection ended'} | ${stop:-NO pipeline stop}"
if [[ $stop =~ released=([0-9]+) ]] && [ "${BASH_REMATCH[1]}" -ge 1 ]; then say "CHECK1 PASS released ${BASH_REMATCH[1]} at disconnect"; else say "CHECK1 FAIL"; fi

# (2) resize sequence
say "check 2: resize sequence"
modes0=$($X xrandr --current | grep -c '^ ')
func --mode resize --steps 1600x900,1280x720,1366x768,1920x1080,1280x720 > "$OUT/f-resize.txt" 2>&1
r=$(grep -a RESULT "$OUT/f-resize.txt" | sed 's/.*RESULT //')
say "resize: $r"
xs=$($X xrandr --current | sed -n 's/.*current \([0-9]*\) x \([0-9]*\),.*/\1x\2/p')
fa=$(jq -r .framesAfter <<<"$r" 2>/dev/null)
if [ "$(jq -r .final <<<"$r" 2>/dev/null)" = 1280x720 ] && [ "$xs" = 1280x720 ] && [ "${fa:-0}" -ge 3 ] && ! slog | grep -q 'pipeline failed'; then
  say "CHECK2 PASS (X $xs, frames after $fa)"; else say "CHECK2 FAIL (X $xs, frames after $fa)"; fi

# (3) odd size from inside the desktop, while connected
say "check 3: odd size"
timeout -k 5 120 "$NODE" "$HOME/b1s/driver/func.mjs" --url "$URL" --mode resize --steps 1280x720 > "$OUT/f-odd-pre.txt" 2>&1 8>&- 9>&- &
drv=$!
sleep 6
$X xrandr --newmode odd1365 0 1365 1365 1365 1365 767 767 767 767 2>/dev/null
out=$($X xrandr --current | awk '/ connected/{print $1; exit}')
$X xrandr --addmode "$out" odd1365 2>/dev/null; $X xrandr --output "$out" --mode odd1365
sleep 1
$X xdotool search --name pdterm windowactivate type --delay 50 "odd size ok " >/dev/null 2>&1
wait $drv
f0=$(slog | grep -c 'pipeline failed')
xs=$($X xrandr --current | sed -n 's/.*current \([0-9]*\) x \([0-9]*\),.*/\1x\2/p')
surf=$(slog | grep 'EGFX surface' | tail -1)
say "odd: X $xs, last surface: $surf, pipeline failures $f0"
if [[ $surf == *"w=1364 h=766"* ]] && [ "$f0" = 0 ]; then say "CHECK3 PASS"; else say "CHECK3 FAIL"; fi

# (4) modes
modes1=$($X xrandr --current | grep -c '^ ')
say "mode lines before $modes0, after $modes1: $($X xrandr --current | awk '/^ /{printf "%s ", $1}')"
slog > "$OUT/session.log"
say "done: $OUT"
