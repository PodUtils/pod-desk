#!/bin/bash
# bed-linux.sh: the pod-desk build and bench setup of the Linux test bed (spec §13.1 step 0, §3.7 step 0).
# Runs on the PC (Git Bash) and drives the bed over SSH, so a fresh bed reaches the same state.
#
#   bed-linux.sh setup            Docker check, the session user `agent` (uid 1001, lingering), the netem
#                                 namespace `rabench` (veth rb-h/rb-n, NAT out of the bed), tools. The network
#                                 and firewall part runs under a 10 min automatic rollback, confirmed only
#                                 when the PC reaches the bed again over the tailnet (spec §13.6).
#   bed-linux.sh teardown         removes the namespace, its veth and firewall rules (not `agent`)
#   bed-linux.sh netem PROFILE    off | direct (265 ms RTT) | derp (265 ms, 6 Mbit/s, 0.5 % loss)
#                                 | lossy1 | lossy2 (265 ms, 1 % / 2 % loss); both directions, half the delay each
#   bed-linux.sh node-up [--tailnet 1|2] [--tag TAG] [--host] [NAME]
#                                 the bench's untagged test node: a userspace tailscaled (--state=mem:) inside
#                                 `rabench`, joined with a non-tagged, ephemeral, single-use, pre-authorised key
#                                 minted through the API (tailnet 1: .env/tailscale-api.txt; tailnet 2:
#                                 .env/tailscale-2-api.txt), read in place, passed on stdin. SOCKS5 on
#                                 127.0.0.1:1055 and HTTP proxy on 127.0.0.1:1056 inside the namespace.
#                                 --tag: a tagged node instead; --host (tagged only): on the bed itself, with no
#                                 proxies at all (V1b(b)'s shared machine). Untagged nodes and every proxy live only
#                                 in the netns, whose loopback only root can enter.
#   bed-linux.sh node-down NAME   logout (an ephemeral node is deleted at once), stop it, delete through the API
#   bed-linux.sh sweep [--tailnet N]  deletes leftover nodes named ra-bench-* (also done by node-up)
#   bed-linux.sh run [--lock] [--tailnet N] [--profile P] -- CMD...
#                                 --lock: hold the bed's bench lock (exclusive) for the whole run (RA_LOCK_HELD=1);
#                                 the holder dies after 30 min and CMD after RA_RUN_TIMEOUT s (1500) whatever happens
#                                 node-up, netem P, CMD on the bed (env RA_NODE, RA_SOCKS, RA_HTTP_PROXY,
#                                 RA_NETNS=rabench), then netem off and node-down (EXIT trap)
#   bed-linux.sh status
#
# Env (required): BED (user@host of the bed, over the tailnet), ENV_DIR (the directory holding the Tailscale API keys, read in
# place; never copied), SSH_OPTS. Secrets never appear on a command line or in output.
set -euo pipefail

BED=${BED:?set BED=user@bed-host}
ENV_DIR=${ENV_DIR:?set ENV_DIR to the directory of tailscale-api.txt (and tailscale-2-*.txt)}
API=https://api.tailscale.com/api/v2
NS=rabench
# shellcheck disable=SC2206
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 ${SSH_OPTS:-})

die() { printf 'bed-linux.sh: %s\n' "$*" >&2; exit 1; }
# on: no stdin (an ssh would otherwise swallow the caller's stdin); on_in: passes stdin through.
on() { "${SSH[@]}" -n "$BED" "$@"; }
on_in() { "${SSH[@]}" "$BED" "$@"; }
# on_retry: a brief drop on the shared bed is retried once.
on_retry() { on "$@" || { sleep 5; on "$@"; }; }

api_key_file() {
  case ${1:-1} in
    1) printf '%s/tailscale-api.txt' "$ENV_DIR" ;;
    2) printf '%s/tailscale-2-api.txt' "$ENV_DIR" ;;
    *) die "tailnet must be 1 or 2" ;;
  esac
}
# api TAILNET curl-args...: the key goes to curl as a config on stdin, never on its command line.
api() {
  local f; f=$(api_key_file "$1"); shift
  [ -r "$f" ] || die "no API key at $f"
  local k; IFS= read -r k < "$f" || true; k=${k%$'\r'}
  printf 'user = "%s:"\n' "$k" | curl -fsS -K - "$@"
  k=''
}

# --- setup / teardown ------------------------------------------------------------------------------

# The network part, as a script kept on the bed: it is also the rollback and the teardown.
NET_UP='set -e
ip netns add rabench 2>/dev/null || true
if ! ip link show rb-h >/dev/null 2>&1; then
  ip link add rb-h type veth peer name rb-n
  ip link set rb-n netns rabench
fi
ip addr replace 10.213.9.1/30 dev rb-h; ip link set rb-h up
ip -n rabench addr replace 10.213.9.2/30 dev rb-n
ip -n rabench link set lo up; ip -n rabench link set rb-n up
ip -n rabench route replace default via 10.213.9.1
mkdir -p /etc/netns/rabench
printf "nameserver 1.1.1.1\nnameserver 8.8.8.8\n" > /etc/netns/rabench/resolv.conf
dev=$(ip -4 route show default | sed -n "s/.* dev \([^ ]*\).*/\1/p" | head -1)
iptables -t nat -C POSTROUTING -s 10.213.9.0/30 -o "$dev" -j MASQUERADE 2>/dev/null || iptables -t nat -I POSTROUTING 1 -s 10.213.9.0/30 -o "$dev" -j MASQUERADE
iptables -C FORWARD -i rb-h -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i rb-h -j ACCEPT
iptables -C FORWARD -o rb-h -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -o rb-h -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
'
NET_DOWN='set +e
dev=$(ip -4 route show default | sed -n "s/.* dev \([^ ]*\).*/\1/p" | head -1)
pkill -f "tailscaled .*--socket=/run/ra-bench/" 2>/dev/null; rm -rf /run/ra-bench
while iptables -t nat -D POSTROUTING -s 10.213.9.0/30 -o "$dev" -j MASQUERADE 2>/dev/null; do :; done
while iptables -D FORWARD -i rb-h -j ACCEPT 2>/dev/null; do :; done
while iptables -D FORWARD -o rb-h -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; do :; done
ip link del rb-h 2>/dev/null
ip netns del rabench 2>/dev/null
rm -rf /etc/netns/rabench
exit 0
'

# The bed side of the test node, kept on the bed as /usr/local/sbin/ra-b1f-node.sh (run as root):
#   up NAME   (the auth key on stdin)   down NAME
NODE_SH='#!/bin/bash
set -euo pipefail
cmd=$1 name=$2 ns=${3:-rabench} sport=${4:-1055} hport=${5:-1056}
[[ $name =~ ^ra-bench-[a-z0-9-]+$ ]] || { echo "bad name" >&2; exit 2; }
d=/run/ra-bench/$name
case $cmd in
  up)
    mkdir -p "$d"; chmod 0700 "$d"
    (umask 077; cat > "$d/key")
    # Proxies only inside a network namespace: its loopback is reachable only by root (who enters the
    # namespace), never by other users, containers or the bed'"'"'s own network. A node on the host gets none.
    if [ "$ns" = - ]; then pre=(); px=()
    else pre=(ip netns exec "$ns"); px=(--socks5-server="127.0.0.1:$sport" --outbound-http-proxy-listen="127.0.0.1:$hport"); fi
    "${pre[@]}" setsid -f tailscaled --tun=userspace-networking --state=mem: --statedir="$d" \
      --socket="$d/tailscaled.sock" --port=0 "${px[@]}" >"$d/tailscaled.log" 2>&1 </dev/null
    for _ in $(seq 50); do [ -S "$d/tailscaled.sock" ] && break; sleep 0.2; done
    rc=0
    tailscale --socket="$d/tailscaled.sock" up --auth-key="file:$d/key" --hostname="$name" \
      --accept-dns=false --timeout=90s >/dev/null || rc=$?
    rm -f "$d/key"
    [ $rc = 0 ] && tailscale --socket="$d/tailscaled.sock" ip -4
    exit $rc ;;
  down)
    if [ -S "$d/tailscaled.sock" ]; then timeout 20 tailscale --socket="$d/tailscaled.sock" logout >/dev/null 2>&1 || true; fi
    pkill -f -- "--socket=$d/tailscaled.sock" 2>/dev/null || true
    rm -rf "$d" ;;
esac
'

# The bed-side scripts (also the rollback and the teardown); safe to re-run while a node is up.
cmd_helpers() {
  printf '%s' "$NET_DOWN" | on_in 'sudo tee /usr/local/sbin/ra-b1f-net-down.sh >/dev/null && sudo chmod 0755 /usr/local/sbin/ra-b1f-net-down.sh'
  printf '%s' "$NODE_SH" | on_in 'sudo tee /usr/local/sbin/ra-b1f-node.sh >/dev/null && sudo chmod 0755 /usr/local/sbin/ra-b1f-node.sh'
  printf '%s' "$NET_UP" | on_in 'sudo tee /usr/local/sbin/ra-b1f-net-up.sh >/dev/null && sudo chmod 0755 /usr/local/sbin/ra-b1f-net-up.sh'
}

cmd_setup() {
  on 'command -v docker >/dev/null && docker info >/dev/null' || die "Docker is missing or not usable by the bed user"
  # Tools the bench and the T-tests use (no restart of anything).
  on 'sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq tmux jq iproute2 iptables socat >/dev/null'
  # The session user `agent` (spec §3.3: uid 1001, passwordless sudo, lingering).
  on 'set -e
    if ! getent passwd agent >/dev/null; then
      if getent passwd 1001 >/dev/null; then sudo useradd -m -s /bin/bash agent; else sudo useradd -m -u 1001 -s /bin/bash agent; fi
    fi
    echo "agent ALL=(ALL) NOPASSWD:ALL" | sudo tee /etc/sudoers.d/90-pod-desk-agent >/dev/null
    sudo chmod 0440 /etc/sudoers.d/90-pod-desk-agent
    sudo loginctl enable-linger agent
    id agent'
  # The network part: arm the rollback first, apply, confirm over the tailnet, cancel.
  cmd_helpers
  on 'sudo systemctl stop ra-rollback-b1f-net.timer 2>/dev/null; sudo systemctl reset-failed ra-rollback-b1f-net.service ra-rollback-b1f-net.timer 2>/dev/null
      sudo systemd-run --quiet --on-active=10min --unit ra-rollback-b1f-net /usr/local/sbin/ra-b1f-net-down.sh'
  on 'sudo /usr/local/sbin/ra-b1f-net-up.sh' || die "network setup failed; the rollback fires in 10 min"
  # Confirm: a fresh SSH session from the PC over the tailnet, then cancel the rollback.
  sleep 2
  if on 'true'; then
    on 'sudo systemctl stop ra-rollback-b1f-net.timer; sudo ip netns exec rabench ping -c1 -W3 1.1.1.1 >/dev/null && echo "rabench: internet ok"'
  else
    die "the PC no longer reaches the bed; the rollback undoes the network part within 10 min"
  fi
  # Note the long job for the other builders.
  on 'grep -q "^B1f (pod-desk) bench" /var/lock/ra-jobs.txt 2>/dev/null || echo "B1f (pod-desk) bench: netns rabench (10.213.9.0/30), test nodes ra-bench-*, user agent; until 2026-12-31" | sudo tee -a /var/lock/ra-jobs.txt >/dev/null'
  echo "setup done"
}

cmd_teardown() { on 'sudo /usr/local/sbin/ra-b1f-net-down.sh; echo teardown done'; }

# --- netem ---------------------------------------------------------------------------------------

cmd_netem() {
  local p=${1:?profile} args
  case $p in
    off) args='' ;;
    direct) args='delay 132500us' ;;
    derp) args='delay 132500us rate 6mbit loss 0.25% limit 4000' ;;   # 0.5 % round trip
    lossy1) args='delay 132500us loss 0.5%' ;;                         # 1 % round trip
    lossy2) args='delay 132500us loss 1%' ;;                           # 2 % round trip
    *) die "profile: off|direct|derp|lossy1|lossy2" ;;
  esac
  on "sudo tc qdisc del dev rb-h root 2>/dev/null; sudo ip netns exec $NS tc qdisc del dev rb-n root 2>/dev/null
      if [ -n '$args' ]; then sudo tc qdisc add dev rb-h root netem $args && sudo ip netns exec $NS tc qdisc add dev rb-n root netem $args; fi
      echo 'netem $p'"
}

# --- the untagged test node ----------------------------------------------------------------------

# devices TAILNET: id<TAB>hostname<TAB>name of every device.
devices() { api "$1" "$API/tailnet/-/devices" | jq -r '.devices[] | [.nodeId, .hostname, .name] | @tsv'; }

cmd_sweep() {
  local tn=1
  [ "${1:-}" = --tailnet ] && tn=$2
  local id host _ live
  live=$(on 'ls /run/ra-bench 2>/dev/null' || true)   # nodes of a run in progress are not leftovers
  while IFS=$'\t' read -r id host _; do
    [[ $host == ra-bench-* ]] || continue
    grep -qx -- "$host" <<<"$live" && continue
    api "$tn" -X DELETE "$API/device/$id" >/dev/null && echo "swept $host ($id)"
  done < <(devices "$tn")
}

cmd_node_up() {
  local tn=1 name='' tags='[]' where=rabench ports='1055 1056'
  while [ $# -gt 0 ]; do
    case $1 in
      --tailnet) tn=$2; shift 2 ;;
      --tag) tags=$(jq -cn --arg t "$2" '[$t]'); shift 2 ;;
      --host) where=-; shift ;;                      # on the host: no proxies (tagged nodes only)
      --ports) shift 2 ;;                            # (ignored: kept for old callers)
      *) name=$1; shift ;;
    esac
  done
  [ -n "$name" ] || name=ra-bench-$(date -u +%m%d%H%M%S)-t$tn
  [[ $name =~ ^ra-bench-[a-z0-9-]+$ ]] || die "node names are ra-bench-[a-z0-9-]+"
  # An untagged node is an admin's device that carries the console grant: it lives only in the netns.
  [ "$where" = - ] && [ "$tags" = '[]' ] && die "--host is for tagged nodes only (an untagged node holds the console grant)"
  cmd_sweep --tailnet "$tn" >&2
  local body key
  body=$(jq -n --arg d "$name" --argjson t "$tags" '{capabilities: {devices: {create: {reusable: false, ephemeral: true, preauthorized: true, tags: $t}}}, expirySeconds: (env.RA_KEY_TTL // "10800" | tonumber), description: ("pod-desk bench " + $d)}')
  key=$(api "$tn" -X POST -H 'Content-Type: application/json' --data-binary "$body" "$API/tailnet/-/keys" | jq -r '.key // empty') || true
  [ -n "$key" ] || die "the API minted no key (tailnet $tn)"
  # The key goes on stdin into a 0600 file on /run (RAM), removed as soon as `up` returns.
  local ip
  ip=$(printf '%s' "$key" | on_in "sudo /usr/local/sbin/ra-b1f-node.sh up $name $where $ports") \
    || { key=''; die "tailscale up failed for $name (see /run/ra-bench/$name/tailscaled.log on the bed)"; }
  key=''
  printf '%s\t%s\t%s\n' "$name" "$ip" "$tn"
}

cmd_node_down() {
  local name=${1:?name} tn=${2:-}
  [[ $name =~ ^ra-bench-[a-z0-9-]+$ ]] || die "not a bench node name: $name"
  [ -n "$tn" ] || tn=${name##*-t}
  [[ $tn =~ ^[12]$ ]] || tn=1
  on_retry "sudo /usr/local/sbin/ra-b1f-node.sh down $name" || true
  local id host _
  while IFS=$'\t' read -r id host _; do
    [ "$host" = "$name" ] && api "$tn" -X DELETE "$API/device/$id" >/dev/null && echo "deleted $name ($id)"
  done < <(devices "$tn")
  return 0
}

# lock_bench: hold the bed's bench lock exclusively (`ra-lock x`: the gate, writer preference) until release_bench (a measurement holds it
# for its whole run, node-up included, so no build or other bench runs under it; spec §13.6).
lock_bench() {
  coproc LOCKER { "${SSH[@]}" "$BED" "if command -v ra-lock >/dev/null; then exec ra-lock x timeout 1800 sh -c 'echo LOCKED; cat >/dev/null'; else exec flock -x /var/lock/ra-bench.lock timeout 1800 sh -c 'echo LOCKED; cat >/dev/null'; fi"; }
  echo "waiting for the bed's bench lock (exclusive)" >&2
  local line; IFS= read -r line <&"${LOCKER[0]}" || true
  [ "$line" = LOCKED ] || die "could not take the bench lock"
  echo "bench lock held" >&2
}
release_bench() {
  [ -n "${LOCKER_PID:-}" ] || return 0
  local fd=${LOCKER[1]:-} pid=$LOCKER_PID
  [ -n "$fd" ] && exec {fd}>&-
  wait "$pid" 2>/dev/null
  LOCKER_PID=''
  echo "bench lock released" >&2
}

cmd_run() {
  local tn=1 profile=off lock=0
  while [ $# -gt 0 ]; do
    case $1 in
      --lock) lock=1; shift ;;
      --tailnet) tn=$2; shift 2 ;;
      --profile) profile=$2; shift 2 ;;
      --) shift; break ;;
      *) die "run: unknown $1" ;;
    esac
  done
  [ $# -gt 0 ] || die "run: no command"
  local line name ip
  if [ $lock = 1 ]; then lock_bench; trap 'release_bench' EXIT; fi
  line=$(cmd_node_up --tailnet "$tn")
  IFS=$'\t' read -r name ip _ <<<"$line"
  # shellcheck disable=SC2064
  trap "cmd_netem off >/dev/null 2>&1 || true; cmd_node_down '$name' '$tn'; release_bench" EXIT
  cmd_netem "$profile" >&2
  echo "test node $name $ip (tailnet $tn), profile $profile" >&2
  local q; printf -v q '%q ' "$@"
  on_in "export RA_LOCK_HELD=$lock RA_NODE=$name RA_NODE_IP=$ip RA_NETNS=$NS RA_SOCKS=socks5://127.0.0.1:1055 RA_HTTP_PROXY=http://127.0.0.1:1056 RA_TS_SOCKET=/run/ra-bench/$name/tailscaled.sock; timeout ${RA_RUN_TIMEOUT:-1500} $q"
}

# lock-run -- CMD: run a PC-side command while holding the bed's bench lock (it uses the netns slot).
cmd_lock_run() {
  [ "${1:-}" = -- ] && shift
  [ $# -gt 0 ] || die "lock-run: no command"
  lock_bench; trap 'release_bench' EXIT
  "$@"
}

cmd_status() {
  on 'ip netns list | grep -w rabench || echo "no rabench"; ls /run/ra-bench 2>/dev/null; tc qdisc show dev rb-h 2>/dev/null; systemctl list-timers --all --no-pager | grep ra-rollback || true; id agent 2>/dev/null'
}

cmd=${1:-}; shift || true
case $cmd in
  setup) cmd_setup ;;
  helpers) cmd_helpers ;;
  teardown) cmd_teardown ;;
  netem) cmd_netem "$@" ;;
  node-up) cmd_node_up "$@" ;;
  node-down) cmd_node_down "$@" ;;
  sweep) cmd_sweep "$@" ;;
  run) cmd_run "$@" ;;
  lock-run) cmd_lock_run "$@" ;;
  status) cmd_status ;;
  *) sed -n '2,30p' "$0"; exit 2 ;;
esac
