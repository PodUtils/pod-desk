# Runs in every b1cv5 logon (task b1c-motion): the workload named in C:\ra\b1c\workload.txt.
#   motion (default): motion.ps1, a 1280x720 window of moving gradients and ellipses
#   video: Edge full screen (kiosk) looping C:\ra\b1c\video.mp4 (the prototype's 1280x720 60 fps test clip), with its 440 Hz beep (RDPSND)
$w = (Get-Content C:\ra\b1c\workload.txt -ErrorAction SilentlyContinue | Select-Object -First 1)
if ($w -eq 'video') {
    $edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
    $prof = Join-Path $env:TEMP 'b1c-edge'
    Start-Process $edge -ArgumentList "--user-data-dir=`"$prof`" --no-first-run --no-default-browser-check --kiosk --edge-kiosk-type=fullscreen --autoplay-policy=no-user-gesture-required `"file:///C:/ra/b1c/video.html?src=video.mp4`""
} else {
    & C:\ra\b1c\motion.ps1
}
