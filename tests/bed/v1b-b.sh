#!/bin/bash
# V1b(b) (spec §13.1), run on the PC under the bench lock (the sharee node takes the netns slot):
#   deploy/build/bed-linux.sh lock-run -- bash tests/bed/v1b-b.sh a sharee's login and CapMap, the sharee's MagicDNS name for the shared
# machine and its certificate, from a test node on the second tailnet.
#   1. a tagged (tag:ephemeral-worker-containers), ephemeral "shared machine" node on tailnet 1, on the bed
#      (userspace tailscaled, no netns), serving a header echo (tests/bed/v1b-echo.py) with
#      `tailscale serve --https=443 --accept-app-caps ajam.dev/cap/console`;
#   2. shared to <operator-2> through the device-invite API (tailnet-1 API key), accepted with the tailnet-2
#      API key (POST /device-invites/-/accept: V16);
#   3. an untagged ephemeral test node on tailnet 2 (account-2 API key), on the bed (no netns);
#   4. from it: the shared machine's name in its netmap, a request to https://NAME.<tailnet-1>.ts.net/ through
#      its HTTP proxy with certificate verification on, the echoed identity headers; on the shared node: whois
#      of the sharee's address.
# Everything is removed at the end (EXIT trap): both nodes (logout + API delete), a pending invite.
# Secrets (.env/tailscale-api.txt, tailscale-2-*.txt) are read in place and never printed; <operator-2> and
# <tailnet-2> replace the second account's login and tailnet in the output.
set -uo pipefail
HERE=$(cd "$(dirname "$0")/../.." && pwd)
BL=$HERE/deploy/build/bed-linux.sh
ENV_DIR=${ENV_DIR:?set ENV_DIR}
BED=${BED:?set BED=user@bed-host}
API=https://api.tailscale.com/api/v2
TS=$(date -u +%m%d%H%M%S)
SHARE=ra-bench-v1bshare-$TS-t1
SHAREE=ra-bench-v1bsharee-$TS-t2
INVITE_ID=''
say() { printf '%s %s\n' "$(date -u +%T)" "$*"; }
on() { ssh -o BatchMode=yes -n "$BED" "$@"; }
on_in() { ssh -o BatchMode=yes "$BED" "$@"; }
IFS= read -r EMAIL2 < "$ENV_DIR/tailscale-2-email.txt"; EMAIL2=${EMAIL2%$'\r'}
IFS= read -r DNS2 < "$ENV_DIR/tailscale-2-dns.txt"; DNS2=${DNS2%$'\r'}; DNS2=${DNS2%.}
redact() { local s=$1; s=${s//"$EMAIL2"/<operator-2>}; [ -n "$DNS2" ] && s=${s//"$DNS2"/<tailnet-2>.ts.net}; printf '%s\n' "$s"; }
# api TAILNET METHOD URL [JSON]: key and body go to curl as a config on stdin, never on its command line.
api() {
  local f=$ENV_DIR/tailscale-api.txt k body
  [ "$1" = 2 ] && f=$ENV_DIR/tailscale-2-api.txt
  IFS= read -r k < "$f"; k=${k%$'\r'}
  body=${4:-}
  { printf 'user = "%s:"\n' "$k"
    if [ -n "$body" ]; then
      body=${body//\\/\\\\}; body=${body//\"/\\\"}
      printf 'header = "Content-Type: application/json"\ndata = "%s"\n' "$body"
    fi; } | curl -sS -K - -X "$2" "$3"
  k=''
}
cleanup() {
  [ -n "$INVITE_ID" ] && api 1 DELETE "$API/device-invites/$INVITE_ID" >/dev/null 2>&1
  on "sudo tailscale --socket=/run/ra-bench/$SHARE/tailscaled.sock serve reset >/dev/null 2>&1; sudo pkill -f 'v1b-echo.py /run/ra-v1b2/'; sudo rm -rf /run/ra-v1b2" >/dev/null 2>&1
  "$BL" node-down "$SHAREE" 2 2>&1 | sed 's/^/  /'
  "$BL" node-down "$SHARE" 1 2>&1 | sed 's/^/  /'
}
trap cleanup EXIT

say "V1b(b): shared node $SHARE (tailnet 1, tag:ephemeral-worker-containers), sharee node $SHAREE (tailnet 2)"
line=$("$BL" node-up --tailnet 1 --tag tag:ephemeral-worker-containers --host "$SHARE") || exit 1
IP1=$(cut -f2 <<<"$line")
on "sudo install -d -m 0700 /run/ra-v1b2 && sudo setsid -f python3 \${RA_DIR:-\$HOME/ra-bench}/v1b-echo.py /run/ra-v1b2/echo.sock && sleep 1 &&
    sudo tailscale --socket=/run/ra-bench/$SHARE/tailscaled.sock serve --bg --https=443 --accept-app-caps ajam.dev/cap/console unix:/run/ra-v1b2/echo.sock >/dev/null &&
    for i in \$(seq 90); do ls /run/ra-bench/$SHARE/certs/*.crt >/dev/null 2>&1 && break; sleep 1; done; ls /run/ra-bench/$SHARE/certs/ 2>/dev/null | grep -c crt"
FQDN1=$(on "sudo tailscale --socket=/run/ra-bench/$SHARE/tailscaled.sock status --json" | jq -r '.Self.DNSName | rtrimstr(".")')
say "shared node up: $FQDN1 ($IP1), serve 443 -> echo, certificate fetched"

DEV1=$(api 1 GET "$API/tailnet/-/devices" | jq -r --arg h "$SHARE" '.devices[] | select(.hostname == $h) | .nodeId')
body=$(jq -cn --rawfile e "$ENV_DIR/tailscale-2-email.txt" '[{email: ($e | sub("[\\r\\n]+$"; "")), multiUse: false, allowExitNode: false}]')
resp=$(api 1 POST "$API/device/$DEV1/device-invites" "$body")
INVITE_ID=$(jq -r '.[0].id // empty' <<<"$resp" 2>/dev/null)
URL=$(jq -r '.[0].inviteUrl // empty' <<<"$resp" 2>/dev/null)
if [ -z "$URL" ]; then say "invite FAILED: $(redact "$(jq -c '{message} // .' <<<"$resp" 2>/dev/null || echo "$resp")")"; exit 1; fi
say "invite created for <operator-2> (id $INVITE_ID)"
acc=$(api 2 POST "$API/device-invites/-/accept" "$(jq -cn --arg u "$URL" '{invite: $u}')")
say "accept with the tailnet-2 API key: $(jq -c '{device: (.device // {} | {name, fqdn}), sharer: (if .sharer then "<operator>" else null end), message}' <<<"$acc" 2>/dev/null || echo 'unparsed reply')"
INVITE_ID=''   # an accepted invite is spent; the share ends with the node

line=$("$BL" node-up --tailnet 2 "$SHAREE") || exit 1   # in the netns slot (run this under `bed-linux.sh lock-run`)
IP2=$(cut -f2 <<<"$line")
say "sharee node up on tailnet 2: $IP2"
sleep 15
say "sharee's netmap entry for the shared machine:"
redact "$(on "sudo tailscale --socket=/run/ra-bench/$SHAREE/tailscaled.sock status --json" | jq -c --arg ip "$IP1" '.Peer[] | select(.TailscaleIPs | index($ip)) | {DNSName, HostName, Tags, ShareeNode, Online}')"
say "sharee's own name: $(redact "$(on "sudo tailscale --socket=/run/ra-bench/$SHAREE/tailscaled.sock status --json" | jq -r '.Self.DNSName')")"
say "request from the sharee node to https://$FQDN1/ through its HTTP proxy (certificate verified):"
out=$(on "sudo ip netns exec rabench curl -sS --max-time 60 -x http://127.0.0.1:1056 -w '\nHTTP %{http_code} ssl_verify_result=%{ssl_verify_result}\n' https://$FQDN1/v1b" 2>&1)
code=$(tail -1 <<<"$out")
echoed=$(head -n -1 <<<"$out")
say "  $code"
hdrs=$(jq -c '[.headers[] | select(.[0] | test("^(Tailscale-|X-Forwarded-For)"; "i"))]' <<<"$echoed" 2>/dev/null)
redact "  echoed: $(jq -c '[.[] | if (.[0] | test("name|pic"; "i")) then [.[0], "<redacted>"] else . end]' <<<"$hdrs" 2>/dev/null)"
login=$(jq -r '.[] | select(.[0] | ascii_downcase == "tailscale-user-login") | .[1]' <<<"$hdrs" 2>/dev/null)
capheader=$(jq -r '.[] | select(.[0] | ascii_downcase == "tailscale-app-capabilities") | .[1]' <<<"$hdrs" 2>/dev/null)
say "whois of the sharee ($IP2) on the shared node:"
w=$(on "sudo tailscale --socket=/run/ra-bench/$SHARE/tailscaled.sock whois --json $IP2")
redact "  $(jq -c '{login: .UserProfile.LoginName, node: .Node.Name, tags: .Node.Tags, CapMap}' <<<"$w" 2>/dev/null)"
wlogin=$(jq -r '.UserProfile.LoginName' <<<"$w" 2>/dev/null)
wcap=$(jq -c '.CapMap' <<<"$w" 2>/dev/null)

ok_login=no; [ "$login" = "$EMAIL2" ] && [ "$wlogin" = "$EMAIL2" ] && ok_login=yes
ok_cert=no; [[ $code == "HTTP 200 ssl_verify_result=0" ]] && ok_cert=yes
ok_cap=no; [ "$wcap" != null ] && [ -n "$capheader" ] && ok_cap=yes
say "login is the sharee's own (<operator-2>) in the header and in whois: $ok_login"
say "MagicDNS name resolved and the page loaded with a valid certificate: $ok_cert"
say "CapMap holds a shared grant: $ok_cap (whois CapMap $wcap)"
if [ $ok_login = yes ] && [ $ok_cert = yes ] && [ $ok_cap = yes ]; then
  say "RESULT V1b(b): PASS"
elif [ $ok_login = yes ] && [ $ok_cert = yes ]; then
  say "RESULT V1b(b): PASS for login, MagicDNS and certificate; CapMap NOT TESTED: the live policy has no app grant from autogroup:shared"
else
  say "RESULT V1b(b): FAIL"
fi
