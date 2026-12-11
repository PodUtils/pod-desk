# Runs in every b1cv5 logon (task b1c-motion): the workload named in workload.txt beside this script.
#   motion (default): motion.ps1, a 1280x720 window of moving gradients and ellipses
#   video: Edge full screen (kiosk) looping video.mp4 beside this script (the prototype's 1280x720 60 fps test clip), with its 440 Hz beep (RDPSND)
$root = Split-Path -Parent $PSCommandPath
$w = (Get-Content (Join-Path $root 'workload.txt') -ErrorAction SilentlyContinue | Select-Object -First 1)
if ($w -eq 'video') {
    $edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
    $prof = Join-Path $env:TEMP 'b1c-edge'
    Start-Process $edge -ArgumentList "--user-data-dir=`"$prof`" --no-first-run --no-default-browser-check --kiosk --edge-kiosk-type=fullscreen --autoplay-policy=no-user-gesture-required `"file:///$($root -replace '\\','/')/video.html?src=video.mp4`""
} else {
    & (Join-Path $root 'motion.ps1')
}
