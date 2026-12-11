#!/bin/bash
# V7 (spec §13.1): the tmux server in agent's user manager survives the death of the process that
# attached it, and the fallback start works when the user unit failed.
# Stand-in for the front: a root `systemd-run` unit holding a tmux client on a PTY (`script`).
# Run on the Linux bed as root:  ssh BED sudo bash -s -- [VARIANT] < tests/bed/v7-tmux.sh
#   VARIANT spec  : the unit runs `tmux -L pod-desk start-server \; set -g exit-empty off` (Type=forking),
#                   the fallback `systemd-run --user -M agent@ --unit pod-desk-tmux-fallback tmux -L pod-desk start-server`
#   VARIANT fg    : the unit runs `tmux -D -L pod-desk` (foreground server, Type=simple), the fallback
#                   `systemd-run --user -M agent@ --unit pod-desk-tmux-fallback tmux -D -L pod-desk`, and the
#                   front attaches with `tmux -N` (never starts a server itself)
# The stand-in's PTY (`script`) gets a stdin that never closes: with /dev/null, script sends EOF (^D) into
# the pane and the shell in it exits.
# Leaves nothing behind: the test unit file, the tmux server and the transient units are removed at the end.
set -uo pipefail
V=${1:-spec}
U=agent
UID_=$(id -u $U)
UNITDIR=/home/$U/.config/systemd/user
T="runuser -u $U -- tmux -L pod-desk"
UCTL="systemctl --user -M $U@"
pass=1
say() { printf '%s\n' "$*"; }
fail() { say "FAIL: $*"; pass=0; }

cleanup() {
  systemctl stop ra-v7-front 2>/dev/null
  $UCTL stop pod-desk-tmux-fallback.service 2>/dev/null
  $UCTL stop pod-desk-tmux.service 2>/dev/null
  $UCTL unmask pod-desk-tmux.service >/dev/null 2>&1
  $T kill-server 2>/dev/null
  rm -f $UNITDIR/pod-desk-tmux.service
  $UCTL daemon-reload 2>/dev/null
  systemctl reset-failed ra-v7-front 2>/dev/null
  $UCTL reset-failed 2>/dev/null
}
trap cleanup EXIT

say "V7 variant=$V date=$(date -u +%FT%TZ) host=$(hostname) tmux=$(tmux -V) systemd=$(systemctl --version | head -1)"
loginctl show-user $U -p Linger -p State
cleanup
install -d -o $U -g $U /home/$U/.config /home/$U/.config/systemd $UNITDIR
if [ "$V" = fg ]; then
  exec_start='/usr/bin/tmux -D -L pod-desk'; type=simple
  fallback=(tmux -D -L pod-desk); attach='tmux -N -L pod-desk'
else
  exec_start='/usr/bin/tmux -L pod-desk start-server \; set -g exit-empty off'; type=forking
  fallback=(tmux -L pod-desk start-server); attach='tmux -L pod-desk'
fi
cat > $UNITDIR/pod-desk-tmux.service <<EOF
[Unit]
Description=pod-desk: the tmux server of the console's terminals (V7 test copy)

[Service]
Type=$type
ExecStart=$exec_start
ExecStop=/usr/bin/tmux -L pod-desk kill-server
Restart=on-failure

[Install]
WantedBy=default.target
EOF
chown $U:$U $UNITDIR/pod-desk-tmux.service
$UCTL daemon-reload

# The front stand-in: start the unit (or the fallback), wait for the socket, attach a client on a PTY.
front_script() { # $1 = unit|fallback
  cat <<EOF
set -x
if [ "$1" = unit ]; then
  $UCTL start pod-desk-tmux.service || exit 3
else
  $UCTL start pod-desk-tmux.service && exit 4   # must fail here (masked)
  systemd-run --user -M $U@ --unit pod-desk-tmux-fallback ${fallback[*]@Q}
fi
for i in \$(seq 50); do [ -S /tmp/tmux-$UID_/pod-desk ] && break; sleep 0.1; done
sleep infinity | script -qfc "runuser -u $U -- env TERM=xterm-256color $attach new-session -A -s v7tab" /dev/null
EOF
}

run_case() { # $1 = unit|fallback
  local mode=$1
  say "--- case $mode"
  front_script "$mode" > /run/ra-v7-front.sh
  systemd-run --quiet --unit ra-v7-front -p KillMode=control-group bash /run/ra-v7-front.sh
  for _ in $(seq 50); do $T has-session -t v7tab 2>/dev/null && break; sleep 0.2; done
  $T has-session -t v7tab 2>/dev/null || { fail "$mode: no tmux session v7tab"; journalctl -u ra-v7-front --no-pager | tail -20; return; }
  $T send-keys -t v7tab "echo V7-MARKER-$mode" Enter
  $T new-session -d -s v7second
  sleep 0.5
  say "server cgroup: $(cat "/proc/$($T display -p '#{pid}')/cgroup")"
  say "clients before: $($T list-clients -F '#{client_pid}' | tr '\n' ' ')"
  local before after
  before=$($T ls -F '#{session_name}:#{session_created}' | sort)
  say "sessions before: $(echo $before)"
  systemctl stop ra-v7-front
  sleep 1
  say "front unit: $(systemctl is-active ra-v7-front)"
  after=$($T ls -F '#{session_name}:#{session_created}' 2>&1 | sort)
  say "sessions after:  $(echo $after)"
  say "clients after: $($T list-clients -F '#{client_pid}' 2>/dev/null | tr '\n' ' ')"
  [ "$before" = "$after" ] || fail "$mode: sessions changed when the front died"
  $T capture-pane -p -t v7tab | grep -q "V7-MARKER-$mode" && say "marker still on screen" || fail "$mode: marker gone"
  # re-attach as a new front would
  front_script "$mode" > /run/ra-v7-front.sh
  [ "$mode" = fallback ] && sed -i 's/^  systemd-run --user.*/  true  # the fallback server is still up/' /run/ra-v7-front.sh
  systemctl reset-failed ra-v7-front 2>/dev/null
  systemd-run --quiet --unit ra-v7-front -p KillMode=control-group bash /run/ra-v7-front.sh
  sleep 1.5
  say "re-attached clients: $($T list-clients -F '#{client_session}' 2>/dev/null | tr '\n' ' ')"
  $T list-clients -F '#{client_session}' 2>/dev/null | grep -q v7tab || fail "$mode: re-attach failed"
  systemctl stop ra-v7-front; systemctl reset-failed ra-v7-front 2>/dev/null
  rm -f /run/ra-v7-front.sh
}

run_case unit
$UCTL stop pod-desk-tmux.service
$T has-session 2>/dev/null && { say "(server still up after unit stop; killing)"; $T kill-server; }
# The failed-unit case: the unit cannot start (masked), so the front uses the fallback.
$UCTL mask pod-desk-tmux.service >/dev/null 2>&1 || { rm -f $UNITDIR/pod-desk-tmux.service; $UCTL daemon-reload; $UCTL mask pod-desk-tmux.service; }
run_case fallback
say "fallback unit: $($UCTL is-active pod-desk-tmux-fallback.service)"

if [ $pass = 1 ]; then say "RESULT V7 ($V): PASS"; else say "RESULT V7 ($V): FAIL"; fi
