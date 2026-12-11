#!/bin/bash
# V3 (spec §13.1): does `tailscale serve` fetch the HTTPS certificate at config time or at the first TLS
# handshake? Run on the bed inside `bed-linux.sh run` (a fresh test node whose name never had a
# certificate: env RA_NODE, RA_TS_SOCKET):
#   deploy/build/bed-linux.sh run -- bash -s < tests/bed/v3-cert.sh
# Records, before the config, after the config (+60 s) and after the first request: the certificate files
# in the node's state dir, tailscaled's cert/ACME log lines, and crt.sh's entries for the name.
set -uo pipefail
TS="sudo tailscale --socket=$RA_TS_SOCKET"
d=$(dirname "$RA_TS_SOCKET")
fqdn=$($TS status --json | jq -r '.Self.DNSName | rtrimstr(".")')
say() { printf '%s %s\n' "$(date -u +%T)" "$*"; }
state() {
  say "[$1] cert files: $(sudo find "$d" -path '*cert*' -type f -printf '%f %s %TT\n' 2>/dev/null | tr '\n' ';')"
  say "[$1] tailscaled cert/acme log lines: $(sudo grep -aciE 'acme|cert' "$d/tailscaled.log")"
  sudo grep -aiE 'acme|cert' "$d/tailscaled.log" | sed 's/^/    /' | tail -8
  local ct
  ct=$(curl -s --max-time 40 "https://crt.sh/?q=$fqdn&output=json" | jq -r 'length' 2>/dev/null)
  say "[$1] crt.sh entries for the name: ${ct:-query failed}"
}
say "V3 node $RA_NODE fqdn $fqdn tailscale $(tailscale version | head -1)"
state before-config
$TS serve --bg --https=443 text:v3-ok >/dev/null && say "serve config written: --https=443 text:v3-ok"
$TS serve status --json | jq -c '.TCP'
sleep 60
state config+60s
# The first request goes through the test node's own proxy (the tagged bed may not reach an untagged node).
say "first request (through the test node's HTTP proxy, inside the netns):"
px=(sudo ip netns exec "$RA_NETNS" curl -s -x "$RA_HTTP_PROXY")
"${px[@]}" -o /dev/null -w '    http %{http_code} tls_handshake_done %{time_appconnect}s total %{time_total}s\n' --max-time 120 "https://$fqdn/"
"${px[@]}" -o /dev/null -w '    second request: http %{http_code} tls %{time_appconnect}s total %{time_total}s\n' --max-time 60 "https://$fqdn/"
"${px[@]}" -v -o /dev/null --max-time 30 "https://$fqdn/" 2>&1 | grep -aE 'subject:|issuer:|expire date:|start date:' | sed 's/^/    /'
sleep 5
state after-first-request
$TS serve reset
