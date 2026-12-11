#!/bin/bash
# The measurement matrix; results in ~/pod-desk/results/matrix.txt
cd ~/pod-desk/bench || exit 1
M=~/pod-desk/results/matrix.txt
: > $M
setargs() { echo "POD_DESK_ARGS=$1" | sudo tee /opt/pod-desk/args.env >/dev/null; sudo systemctl restart pod-desk; sleep 2; }
one() { echo "== $*" >> $M; ./run.sh "$@" >> $M 2>&1; }
setargs ""
for SIZE in 1920x1080 2560x1440; do
  for RTT in 0 265; do
    for WL in idle typing drag video; do one m-$WL-${SIZE#*x}-$RTT $SIZE $RTT $WL 20; done
    PROBES=15 one m-probe-${SIZE#*x}-$RTT $SIZE $RTT idle 5
  done
done
# flow control: upstream's fixed 3-frame window at 265 ms
setargs "--window 3 --fixed-bitrate"
for WL in drag video; do one m-$WL-1080-265-w3 1920x1080 265 $WL 20; done
setargs ""
# a slow path: 265 ms and 8 Mbit/s
one m-video-1080-265-8mbit 1920x1080 265 video 20 8mbit
one m-drag-1080-265-8mbit 1920x1080 265 drag 20 8mbit
# pageway+AVC_THIN_CLIENT client against the same server
ENGINE=pwthin one m-video-1080-265-pwthin 1920x1080 265 video 20
ENGINE=pwthin one m-drag-1080-265-pwthin 1920x1080 265 drag 20
# encoder variants: no GOP IDR; OpenH264 quality rate control; an 8 Mbit/s ceiling
setargs "--gop-ms 0"
one m-typing-1080-0-gop0 1920x1080 0 typing 20
one m-drag-1080-265-gop0 1920x1080 265 drag 20
setargs "--rc quality"
one m-typing-1080-0-rcq 1920x1080 0 typing 20
one m-drag-1080-0-rcq 1920x1080 0 drag 20
one m-video-1080-0-rcq 1920x1080 0 video 20
setargs "--max-kbps 8000"
one m-drag-1080-0-8m 1920x1080 0 drag 20
one m-video-1080-0-8m 1920x1080 0 video 20
setargs ""
for side in "sudo ip netns exec pdsrv" "sudo ip netns exec pdtest"; do dev=pd-h; [ "$side" != "${side%pdtest}" ] && dev=pd-n; $side sudo tc qdisc del dev $dev root 2>/dev/null; done
echo DONE >> $M
