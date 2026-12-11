#!/bin/bash
# V1b(a) (spec §13.1): the app-capability header and CapMap with the phase 0 grant. A header-echo stand-in
# (tests/bed/v1b-echo.py) behind `tailscale serve --https=10470 --accept-app-caps ajam.dev/cap/console`,
# called from the untagged test node (env RA_NETNS, RA_HTTP_PROXY, RA_NODE_IP from `bed-linux.sh run`), and
# from the bed's own (tagged) tailscaled as the negative case. Pass: CapMap holds the grant's JSON.
#   deploy/build/bed-linux.sh run -- bash -s < tests/bed/v1b-a.sh      (v1b-echo.py copied to $RA_DIR/ first)
set -uo pipefail
RA_DIR=${RA_DIR:-$HOME/ra-bench}   # the bench files on the bed (driver/, t8/, v1b-echo.py)
FQDN=$(tailscale status --json | jq -r '.Self.DNSName | rtrimstr(".")')
PORT=10470
W=$(mktemp -d)
say() { printf '%s %s\n' "$(date -u +%T)" "$*"; }
cleanup() {
  sudo tailscale serve --https=$PORT off >/dev/null 2>&1
  sudo pkill -f 'v1b-echo.py /run/ra-v1b/' 2>/dev/null
  sudo rm -rf /run/ra-v1b; rm -rf "$W"
  sudo systemctl stop ra-rollback-b1f-v1b.timer >/dev/null 2>&1
  sudo systemctl reset-failed ra-rollback-b1f-v1b.service >/dev/null 2>&1
}
trap cleanup EXIT
sudo systemd-run --quiet --on-active=10min --unit ra-rollback-b1f-v1b sh -c \
  "tailscale serve --https=$PORT off; pkill -f 'v1b-echo.py /run/ra-v1b/'; rm -rf /run/ra-v1b"
sudo install -d -m 0700 /run/ra-v1b
sudo setsid -f python3 "$RA_DIR/v1b-echo.py" /run/ra-v1b/echo.sock
sleep 1
sudo tailscale serve --bg --https=$PORT --accept-app-caps ajam.dev/cap/console unix:/run/ra-v1b/echo.sock >/dev/null
say "V1b(a) bed $FQDN, serve :$PORT -> unix:/run/ra-v1b/echo.sock, AcceptAppCaps:"
sudo tailscale serve status --json | jq -c --arg p "$FQDN:$PORT" '.Web[$p].Handlers'
say "policy: the test node ($RA_NODE_IP) is an admin's device; whois on the bed:"
sudo tailscale whois --json "$RA_NODE_IP" | jq -c '{login: (.UserProfile.LoginName | sub("^[^@]+"; "<login>")), tags: .Node.Tags, CapMap}'
say "request from the test node, with forged identity and capability headers:"
sudo ip netns exec "$RA_NETNS" curl -s --max-time 30 -x "$RA_HTTP_PROXY" "https://$FQDN:$PORT/v1b" \
  -H 'Tailscale-User-Login: forged@example.com' -H 'Tailscale-App-Capabilities: {"ajam.dev/cap/console":[{"machines":["forged"]}]}' \
  | jq -c '[.headers[] | select(.[0] | test("^(Tailscale-|X-Forwarded-For)"; "i")) | if (.[0] | test("login|name|pic"; "i")) then [.[0], "<redacted>"] else . end]' \
  | tee "$W/user.json"
say "request from the bed's own tailscaled (tagged):"
curl -s --max-time 30 "https://$FQDN:$PORT/v1b" -H 'Tailscale-App-Capabilities: {"ajam.dev/cap/console":[{"machines":["forged"]}]}' \
  | jq -c '[.headers[] | select(.[0] | test("^(Tailscale-|X-Forwarded-For)"; "i"))]' | tee "$W/tagged.json"
want='{"ajam.dev/cap/console":[{"desktop":true,"machines":["*"],"terminal":true}]}'
got=$(jq -r '.[] | select(.[0] | ascii_downcase == "tailscale-app-capabilities") | .[1]' "$W/user.json" | jq -cS .)
wcap=$(sudo tailscale whois --json "$RA_NODE_IP" | jq -cS .CapMap)
tagged_cap=$(jq -r '[.[] | select(.[0] | ascii_downcase == "tailscale-app-capabilities")] | length' "$W/tagged.json")
say "header: $got"
say "whois CapMap: $wcap"
if [ "$got" = "$(jq -cS . <<<"$want")" ] && [ "$wcap" = "$(jq -cS . <<<"$want")" ] && [ "$tagged_cap" = 0 ]; then
  say "RESULT V1b(a): PASS (CapMap and header hold the grant's JSON; forged values replaced; tagged caller gets no capability header)"
else
  say "RESULT V1b(a): FAIL (header=$got whois=$wcap tagged_cap_headers=$tagged_cap)"
fi
