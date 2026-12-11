#!/bin/bash
# Installs the pod-desk prototype for user pdesk on display :51 (run as ubuntu with sudo).
set -euo pipefail
U=pdesk
D=:51
P=/opt/pod-desk
SRC=$HOME/pod-desk
sudo install -d -o $U -g $U $P $P/web
sudo install -m 0755 $SRC/pod-desk/target/release/pod-desk $P/pod-desk
sudo cp -r $SRC/web/. $P/web/
for e in upstream pwthin; do sudo cp -r $HOME/h264/web/$e $P/web/; done
sudo chown -R $U:$U $P/web
if [ ! -f $P/key.pem ]; then
  sudo -u $U openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=pod-desk" \
    -keyout $P/key.pem -out $P/cert.pem 2>/dev/null
fi
sudo loginctl enable-linger $U
# PulseAudio is started by desktop.sh; the per-user socket-activated one would hold its socket.
sudo -u $U XDG_RUNTIME_DIR="/run/user/$(id -u $U)" systemctl --user mask pulseaudio.socket pulseaudio.service || true
sudo -u $U mkdir -p /home/$U/.config/xfce4/terminal
printf '[Configuration]\nMiscCursorBlinks=FALSE\n' | sudo -u $U tee /home/$U/.config/xfce4/terminal/terminalrc >/dev/null
UID_=$(id -u $U)

sudo tee $P/desktop.sh >/dev/null <<EOF
#!/bin/bash
# The desktop session: a headless X server (Xvnc with no VNC port), PulseAudio, XFCE. It outlives
# every RDP connection and every restart of the pod-desk server.
export DISPLAY=$D XDG_RUNTIME_DIR=/run/user/$UID_ HOME=/home/$U
Xtigervnc $D -rfbport -1 -SecurityTypes None -localhost=1 -nolisten tcp -geometry 1920x1080 -depth 24 -AlwaysShared=0 &
XP=\$!
for i in \$(seq 50); do xdpyinfo >/dev/null 2>&1 && break; sleep 0.1; done
rm -f \$XDG_RUNTIME_DIR/pulse/native; pulseaudio --start --exit-idle-time=-1 || true
xfconf-query -c xfwm4 -p /general/use_compositing -s false 2>/dev/null || true
dbus-launch --exit-with-session startxfce4 &
sleep 3
xfconf-query -c xfwm4 -p /general/use_compositing -n -t bool -s false 2>/dev/null || true
xfconf-query -c xfce4-screensaver -p /saver/enabled -n -t bool -s false 2>/dev/null || true
xfconf-query -c xfce4-power-manager -p /xfce4-power-manager/dpms-enabled -n -t bool -s false 2>/dev/null || true
xfconf-query -c xsettings -p /Net/CursorBlink -n -t bool -s false 2>/dev/null || true
wait \$XP
EOF
sudo chmod 0755 $P/desktop.sh

sudo tee /etc/systemd/system/pod-desk-desktop.service >/dev/null <<EOF
[Unit]
Description=pod-desk prototype: headless desktop session of $U on $D
After=network.target

[Service]
User=$U
ExecStart=$P/desktop.sh
KillMode=control-group
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

sudo tee /etc/systemd/system/pod-desk.service >/dev/null <<EOF
[Unit]
Description=pod-desk prototype: ironrdp-server + RDCleanPath/WebSocket for $U on $D
After=pod-desk-desktop.service
Requires=pod-desk-desktop.service

[Service]
User=$U
Environment=XDG_RUNTIME_DIR=/run/user/$UID_ DISPLAY=$D POD_DESK_LOG=info
RuntimeDirectory=pod-desk
RuntimeDirectoryMode=0711
ExecStart=$P/pod-desk --display $D --socket /run/pod-desk/pod-desk.sock --tcp 10.214.0.1:8461 --web $P/web --cert $P/cert.pem --key $P/key.pem \$POD_DESK_ARGS
EnvironmentFile=-$P/args.env
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
