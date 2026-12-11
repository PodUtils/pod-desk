#!/bin/bash
# V2 (spec §13.1): does serve's netstack TCP limit a desktop at netem 265 and 1-2 % loss, against a direct
# kernel listener? Pass: serve within 15 % of the kernel listener's fps and Mbit/s.
#
# Run on the bed inside `bed-linux.sh run` (the untagged test node in netns rabench; env RA_NETNS, RA_SOCKS):
#   deploy/build/bed-linux.sh run --lock -- bash -s -- [REPS] < tests/bed/v2-serve-vs-kernel.sh
# Needs $RA_DIR/driver/{v2-drive.mjs,node_modules/puppeteer-core} (tests/bed/v2-drive.mjs).
#
# Both sides use the kept prototype's binary (/opt/pod-desk/pod-desk), started again as a second process on
# the prototype's desktop :51 (the kept :8460 process and its serve entry are untouched):
#   serve : https://BED:10460  tailscale serve --https=10460 unix:/run/ra-v2/pd/pd.sock (tailscaled's netstack TCP)
#   kernel: https://BED:10461  socat OPENSSL-LISTEN on the bed's tailnet address with the `tailscale cert`
#           certificate -> the second process's test listener 127.0.0.1:10462 (the bed's kernel TCP)
# Chrome runs in rabench and reaches both through the test node's SOCKS5, so the WireGuard path crosses netem
# on both sides. Workloads: window drag and full-screen video, 20 s each, 1920x1080; profiles direct
# (265 ms), lossy1 (265 ms, 1 %), lossy2 (265 ms, 2 %); sides alternate, REPS rounds (default 2).
# Holds /var/lock/ra-bench.lock for the whole run. Leaves nothing behind (EXIT trap; a 40 min rollback
# timer removes the serve entry and the processes if the script dies without its trap).
set -uo pipefail
RA_DIR=${RA_DIR:-$HOME/ra-bench}   # the bench files on the bed (driver/, t8/, v1b-echo.py)
REPS=${1:-2}
OUT=$RA_DIR/v2/$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$OUT"
FQDN=$(tailscale status --json | jq -r '.Self.DNSName | rtrimstr(".")')
BED_IP=$(tailscale ip -4)
NODE=${NODE_BIN:-$(command -v node)}   # node with puppeteer-core in $RA_DIR/driver
X="sudo -u pdesk env DISPLAY=:51 XDG_RUNTIME_DIR=/run/user/$(id -u pdesk)"
say() { printf '%s %s\n' "$(date -u +%T)" "$*"; }

if [ "${RA_LOCK_HELD:-0}" != 1 ]; then   # `bed-linux.sh run --lock` holds it already
  exec 9>/var/lock/ra-bench.lock
  say "waiting for the bench lock"
  flock -x 9
fi
sudo tailscale --socket="$RA_TS_SOCKET" status >/dev/null 2>&1 || { say "the test node is not running"; exit 1; }
say "V2 start: bed $FQDN ($BED_IP), test node $RA_NODE, reps $REPS, out $OUT"

cleanup() {
  sudo tailscale serve --https=10460 off >/dev/null 2>&1
  sudo pkill -f 'socat OPENSSL-LISTEN:10461' 2>/dev/null
  sudo pkill -f -- '--socket /run/ra-v2/' 2>/dev/null
  $X pkill -f 'xfce4-terminal --title=pdterm' 2>/dev/null
  sudo pkill -u pdesk -x ffplay 2>/dev/null; sudo pkill -u pdesk -x xdotool 2>/dev/null
  netem off
  sudo rm -rf /run/ra-v2
  sudo systemctl stop ra-rollback-b1f-v2.timer >/dev/null 2>&1
  sudo systemctl reset-failed ra-rollback-b1f-v2.service >/dev/null 2>&1
}
netem() {
  local a=''
  case $1 in
    direct) a='delay 132500us' ;;
    lossy1) a='delay 132500us loss 0.5%' ;;
    lossy2) a='delay 132500us loss 1%' ;;
  esac
  sudo tc qdisc del dev rb-h root 2>/dev/null; sudo ip netns exec "$RA_NETNS" tc qdisc del dev rb-n root 2>/dev/null
  if [ -n "$a" ]; then
    # shellcheck disable=SC2086
    sudo tc qdisc add dev rb-h root netem $a && sudo ip netns exec "$RA_NETNS" tc qdisc add dev rb-n root netem $a
  fi
}
trap cleanup EXIT

# Rollback (spec §13.6 style): if this script dies without its trap, the serve entry and processes go.
sudo systemd-run --quiet --on-active=40min --unit ra-rollback-b1f-v2 sh -c \
  "tailscale serve --https=10460 off; pkill -f 'socat OPENSSL-LISTEN:10461'; pkill -f -- '--socket /run/ra-v2/'; rm -rf /run/ra-v2"

sudo install -d -m 0711 /run/ra-v2
sudo install -d -o pdesk -g pdesk -m 0700 /run/ra-v2/pd
# The second prototype process: socket for serve, test listener for the kernel side.
# shellcheck disable=SC2024  # the log is ubuntu's, on purpose
sudo -u pdesk env DISPLAY=:51 XDG_RUNTIME_DIR="/run/user/$(id -u pdesk)" POD_DESK_LOG=info setsid -f \
  /opt/pod-desk/pod-desk --display :51 --socket /run/ra-v2/pd/pd.sock --tcp 127.0.0.1:10462 \
  --web /opt/pod-desk/web --cert /opt/pod-desk/cert.pem --key /opt/pod-desk/key.pem >"$OUT/pod-desk.log" 2>&1
sleep 2
sudo tailscale serve --bg --https=10460 unix:/run/ra-v2/pd/pd.sock >/dev/null
sudo tailscale cert --cert-file /run/ra-v2/ts.crt --key-file /run/ra-v2/ts.key "$FQDN" >/dev/null 2>&1
sudo setsid -f socat "OPENSSL-LISTEN:10461,bind=$BED_IP,reuseaddr,fork,cert=/run/ra-v2/ts.crt,key=/run/ra-v2/ts.key,verify=0" \
  TCP:127.0.0.1:10462 >/dev/null 2>&1
sleep 1
sudo tailscale serve status --json | jq -c '.TCP | keys'
ss -ltn | grep -E ':1046[12] ' | awk '{print "listen", $4}'

# The workload window and video.
$X setsid -f xfce4-terminal --title=pdterm --dynamic-title-mode=none --geometry=100x30 >/dev/null 2>&1
sleep 2
start_wl() {
  case $1 in
    drag)
      local args
      args=$(awk -v n=120 -v w=1920 -v h=1080 'BEGIN{for(i=0;i<n;i++){a=(i*3%360)*3.14159/180; printf " windowmove --sync %d %d sleep 0.008", w/2-500+300*cos(a), h/2-300+200*sin(a)}}')
      $X bash -c "end=\$((SECONDS+34)); while [ \$SECONDS -lt \$end ]; do timeout 5 xdotool search --name pdterm $args; done" >/dev/null 2>&1 &
      ;;
    video) $X setsid ffplay -loglevel quiet -loop 0 -fs /home/pdesk/video.mp4 >/dev/null 2>&1 & ;;
  esac
}
stop_wl() { sudo pkill -u pdesk -x ffplay 2>/dev/null; sudo pkill -u pdesk -x xdotool 2>/dev/null; sleep 1; }

one() { # profile side workload rep
  local p=$1 side=$2 wl=$3 rep=$4 port tag
  port=10460; [ "$side" = kernel ] && port=10461
  tag=$p-$side-$wl-$rep
  # shellcheck disable=SC2024  # the driver's output is ubuntu's, on purpose
  sudo ip netns exec "$RA_NETNS" sudo -u "$USER" env HOME="$HOME" \
    "$NODE" $RA_DIR/driver/v2-drive.mjs --url "https://$FQDN:$port/?engine=upstream&size=1920x1080" \
    --proxy "$RA_SOCKS" --seconds 20 --settle 8 --tag "$tag" --out "$OUT" > "$OUT/d-$tag.txt" 2>&1 &
  local drv=$!
  sleep 4; start_wl "$wl"
  wait $drv
  stop_wl
  local s
  s=$(grep -a SUMMARY "$OUT/d-$tag.txt" | sed 's/.*SUMMARY //')
  if [ -n "$s" ]; then
    jq -r --arg t "$tag" '"RUN \($t) fps \(.decodedFps) kbit \(.wsKbit) video_kbit \(.videoKbit) srtt \(.srttMs) maxgap \(.maxGapMs) decerr \(.decoderErrors) path \(.path)"' <<<"$s"
  else
    echo "RUN $tag FAILED: $(tail -3 "$OUT/d-$tag.txt" | tr '\n' ' ')"
  fi
}

for rep in $(seq "$REPS"); do
  for p in direct lossy1 lossy2; do
    netem "$p"
    for wl in drag video; do
      if [ $((rep % 2)) = 1 ]; then sides="serve kernel"; else sides="kernel serve"; fi
      for side in $sides; do one "$p" "$side" "$wl" "$rep"; done
    done
  done
done
netem off

# Summary: means per profile/workload/side and the serve/kernel ratio.
say "SUMMARY (mean over reps; pass: serve >= 0.85 x kernel on fps and on Mbit/s, every row)"
for f in "$OUT"/drive-*.json; do jq -c '.summary | {tag, decodedFps, wsKbit}' "$f"; done > "$OUT/all.jsonl"
jq -rs '
  map(. + {p: (.tag|split("-")[0]), side: (.tag|split("-")[1]), wl: (.tag|split("-")[2])})
  | group_by([.p, .wl])[]
  | (map(select(.side=="serve")) ) as $s | (map(select(.side=="kernel"))) as $k
  | def m(a; f): (if (a | length) > 0 then (a | map(f) | add / length) else 0 end);
    (m($s; .decodedFps)) as $sf | (m($k; .decodedFps)) as $kf | (m($s; .wsKbit)) as $sb | (m($k; .wsKbit)) as $kb
  | "ROW \(.[0].p) \(.[0].wl): serve \($sf|.*10|round/10) fps \($sb/1000|.*100|round/100) Mbit/s | kernel \($kf|.*10|round/10) fps \($kb/1000|.*100|round/100) Mbit/s | ratio fps \(if $kf>0 then ($sf/$kf|.*100|round/100) else "n/a" end) Mbit \(if $kb>0 then ($sb/$kb|.*100|round/100) else "n/a" end) \(if ($kf>0 and $kb>0 and $sf >= 0.85*$kf and $sb >= 0.85*$kb) then "ok" else "BELOW" end)"
' "$OUT/all.jsonl" | tee "$OUT/rows.txt"
if grep -q BELOW "$OUT/rows.txt" || [ ! -s "$OUT/rows.txt" ]; then say "RESULT V2: FAIL (see rows)"; else say "RESULT V2: PASS"; fi
say "raw: $OUT"
