#!/bin/bash
# (The prototype's bench, 2026-12-10, kept for its results; the session's bench is ra-bench.sh.)
# run.sh TAG SIZE RTT_MS WORKLOAD [SECONDS] [RATE]  -- one measurement: headless Chrome in netns pdtest
# (path pd-n [netns pdtest] <-> pd-h [netns pdsrv: socat, BBR, no slow start after idle, as host.sh sets] with netem delay RTT/2 each way, optional rate limit), workload on :51 as pdesk,
# pidstat of the server, Xvnc and the workload.
TAG=$1 SIZE=$2 RTT=$3 WL=$4 SECS=${5:-30} RATE=${6:-}
OUT=~/pod-desk/results
mkdir -p $OUT
half=$(( RTT / 2 ))
for side in "sudo ip netns exec pdsrv" "sudo ip netns exec pdtest"; do
  dev=pd-h; [ "$side" != "${side%pdtest}" ] && dev=pd-n
  $side sudo tc qdisc del dev $dev root 2>/dev/null
  if [ "$RTT" -gt 0 ] || [ -n "$RATE" ]; then
    $side sudo tc qdisc add dev $dev root netem delay ${half}ms ${RATE:+rate $RATE limit 2000}
  fi
done
X="sudo -u pdesk env DISPLAY=:51 XDG_RUNTIME_DIR=/run/user/1002"
W=${SIZE%x*} H=${SIZE#*x}
# reset the stage: the terminal at a known place, nothing else playing
sudo pkill -u pdesk -f ffplay 2>/dev/null; sudo pkill -u pdesk -f "xdotool" 2>/dev/null
$X xdotool search --name pdterm windowmove 200 150 windowactivate 2>/dev/null
sleep 1
start_wl() {
  case $WL in
    drag)
      args=$(awk -v n=120 -v w=$W -v h=$H 'BEGIN{for(i=0;i<n;i++){a=(i*3%360)*3.14159/180; printf " windowmove --sync %d %d sleep 0.008", w/2-500+300*cos(a), h/2-300+200*sin(a)}}')
      $X bash -c "end=\$((SECONDS+$SECS+12)); while [ \$SECONDS -lt \$end ]; do timeout 5 xdotool search --name pdterm $args; done" >/dev/null 2>&1 & ;;
    typing)
      txt=$(printf 'the quick brown fox jumps over the lazy dog %.0s' $(seq 40))
      $X xdotool search --name pdterm windowactivate --sync type --delay 80 "$txt" >/dev/null 2>&1 & ;;
    video)
      $X setsid ffplay -loglevel quiet -loop 0 -fs /home/pdesk/video.mp4 >/dev/null 2>&1 & ;;
    idle) ;;
  esac
}
# the driver connects first (the X screen takes the client's size), then the workload starts
cd ~/h264/driver || exit 1
# shellcheck disable=SC2024  # the driver log is the bed user's
sudo ip netns exec pdtest sudo -u ubuntu env HOME=/home/ubuntu PATH=/home/ubuntu/h264/node/bin:/usr/bin:/bin \
  node drive-pd.mjs --url "http://10.213.0.1:8461/?engine=${ENGINE:-upstream}&size=$SIZE" --seconds $SECS --settle 8 \
  --tag $TAG --out $OUT --shot 1 ${PROBES:+--probes $PROBES} > $OUT/d-$TAG.txt 2>&1 &
DRV=$!
sleep 4; start_wl
sleep 6
PIDS=$(pgrep -x pod-desk),$(pgrep -f "Xtigervnc :51" | head -1)$( [ $WL = video ] && echo ",$(pgrep -u pdesk -x ffplay | head -1)")
pidstat -u -h -p $PIDS 1 $(( SECS - 2 )) > $OUT/p-$TAG.txt 2>&1 &
wait $DRV
sudo pkill -u pdesk -f ffplay 2>/dev/null; sudo pkill -u pdesk -x xdotool 2>/dev/null
[ $WL = typing ] && $X xdotool search --name pdterm windowactivate key ctrl+u 2>/dev/null
wait
grep SUMMARY $OUT/d-$TAG.txt | sed 's/.*SUMMARY //'
awk '!/^#/ && NF>8 {c[$NF]+=$(NF-2); n[$NF]++} END {for (k in c) printf "cpu %s %.1f%%\n", k, c[k]/n[k]}' $OUT/p-$TAG.txt
