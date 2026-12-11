#!/bin/bash
# run.sh TAG ENGINE THIN(0|1) [SECONDS] [SIZE] [ACK]: one harness run on the Windows bed under the bed's bench lock, then
# event 162. ACK = gfxAckOnArrival frames (C-4; 0 = off). env: AUDIO=1 (audio on), CODECS=opus,mp4a.40.2 (C-5).
# env (required): PD_WIN_DIR (the harness directory, Windows form C:/...), PD_WIN_LOCK (the bench lock file),
# PD_CHROME (chrome.exe for the driver).
set -u
W=${PD_WIN_DIR:?set PD_WIN_DIR} WLOCK=${PD_WIN_LOCK:?set PD_WIN_LOCK} CHROME=${PD_CHROME:?set PD_CHROME}
TAG=$1 ENGINE=$2 THIN=$3 SECS=${4:-30} SIZE=${5:-1920x1080} ACK=${6:-0}
cd "$(cygpath -u "$W" 2>/dev/null || echo "$W")/harness" || exit 1
mkdir -p ../results
T0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
powershell -NoProfile -ExecutionPolicy Bypass -File sample.ps1 -Seconds $((SECS - 15)) > "../results/server-$TAG.txt" 2>&1 &
powershell -NoProfile -Command "\$f=[IO.File]::Open('$WLOCK','OpenOrCreate','ReadWrite','None'); try { & node drive.mjs --chrome $CHROME --url http://localhost:7171/jet/webapp/client/b1c/ --engine $ENGINE --h264 1 --thin $THIN --ack $ACK --audio ${AUDIO:-0} --codecs ${CODECS:-none} --seconds $SECS --size $SIZE --tag $TAG --out $W/results --key C:/ProgramData/Devolutions/Gateway/provisioner.key --pass-file $W/b1cv5.pw } finally { \$f.Close() }" > "../results/drive-$TAG.log" 2>&1
grep -v '^\s*$' "../results/drive-$TAG.log" | tail -12
wait
echo "SERVER:"; cat "../results/server-$TAG.txt"
echo "EVENT162 (since $T0):"
powershell -NoProfile -ExecutionPolicy Bypass -File ev162.ps1 -Since "$T0" | tee "../results/ev162-$TAG.txt"
powershell -NoProfile -Command "quser 2>\$null | Select-String b1cv5 | ForEach-Object { \$id = (\$_.Line -split '\\s+') | Where-Object { \$_ -match '^\\d+\$' } | Select-Object -First 1; if (\$id) { logoff \$id } }"
