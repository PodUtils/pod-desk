#!/bin/bash
# The desktop session of the unit's user (pod-desk-desktop@USER): a headless X server (Xtigervnc, no VNC
# port; Xvfb cannot resize), PulseAudio, XFCE with compositing, cursor blink, screensaver and DPMS off.
# From the 2026-12-10 prototype's desktop.sh.
set -u
D=${POD_DESK_DISPLAY:-:51}
GEOM=${POD_DESK_GEOMETRY:-1920x1080}
uid=$(id -u)
home=${HOME:-$(getent passwd "$(id -un)" | cut -d: -f6)}
export DISPLAY=$D XDG_RUNTIME_DIR=/run/user/$uid HOME=$home
Xtigervnc "$D" -rfbport -1 -SecurityTypes None -localhost=1 -nolisten tcp -geometry "$GEOM" -depth 24 -AlwaysShared=0 &
XP=$!
for _ in $(seq 50); do xdpyinfo >/dev/null 2>&1 && break; sleep 0.1; done
rm -f "$XDG_RUNTIME_DIR/pulse/native"
pulseaudio --start --exit-idle-time=-1 || true
xfconf-query -c xfwm4 -p /general/use_compositing -s false 2>/dev/null || true
dbus-launch --exit-with-session startxfce4 &
sleep 3
xfconf-query -c xfwm4 -p /general/use_compositing -n -t bool -s false 2>/dev/null || true
xfconf-query -c xfce4-screensaver -p /saver/enabled -n -t bool -s false 2>/dev/null || true
xfconf-query -c xfce4-power-manager -p /xfce4-power-manager/dpms-enabled -n -t bool -s false 2>/dev/null || true
xfconf-query -c xsettings -p /Net/CursorBlink -n -t bool -s false 2>/dev/null || true
xset r off 2>/dev/null || true
wait $XP
