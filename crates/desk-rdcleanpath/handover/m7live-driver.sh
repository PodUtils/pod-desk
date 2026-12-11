#!/usr/bin/env bash
# V12 through the real front code on a Hyper-V VM of the Windows bed (M7):
# each step of desk-front's m7live tests runs as SYSTEM in the VM (m7step.ps1);
# between the steps FreeRDP (B5's podman image ra-b5-freerdp, +auth-only:
# NLA/CredSSP, no desktop, so no interactive logon before V20) logs agent on
# with the password that the front holds. The password goes from the VM's
# stdout through a pipe into FreeRDP's stdin: never a file, a log or an argv.
# Usage: m7live-driver.sh VM_IP KNOWN_HOSTS EXE_NAME   (env VM_DIR: the VM's directory of the binary and
# m7step.ps1, Windows form with backslashes; VM_KEY: the SSH key for the VM)
set -euo pipefail
ip=$1 kh=$2 dir=${VM_DIR:?set VM_DIR} exe="${VM_DIR:?}\\$3"
ssh_vm() { ssh -i "${VM_KEY:?set VM_KEY}" -p 8022 -o UserKnownHostsFile="$kh" -o BatchMode=yes "administrator@$ip" "$@"; }
step() { echo "== step $1"; ssh_vm "powershell -NoProfile -ExecutionPolicy Bypass -File $dir\\m7step.ps1 -Exe '$exe' -Step $1" | tr -d '\r'; }
rdp() {
  local out
  # head -n1 inside the container: xfreerdp's /from-stdin hangs on podman's
  # forwarded stdin from Git Bash; MSYS_NO_PATHCONV keeps "/v:" as it is.
  out=$(ssh_vm "& '$exe' --ignored --exact --nocapture m7live_windows::tests::m7live_pw_to_stdout_pipe_only" \
    | sed -n 's/^PW://p' | tr -d '\r' \
    | MSYS_NO_PATHCONV=1 timeout 90 podman run --rm -i ra-b5-freerdp bash -c \
      "head -n1 | xvfb-run -a xfreerdp /v:$ip /u:agent /d: /from-stdin:force /cert:ignore +auth-only /log-level:WARN 2>&1" || true)
  if printf '%s' "$out" | grep -q 'Authentication only, exit status 0'; then echo "rdp after $1: ok (FreeRDP +auth-only, exit status 0)"
  else echo "rdp after $1: FAIL $(printf '%s' "$out" | grep -o 'ERRCONNECT[A-Z_]*\|STATUS_[A-Z_]*\|exit status [0-9]*' | sort -u | tr '\n' ' ')"; fi
}
date -u +'start %Y-%m-%dT%H:%M:%SZ'
step install; rdp install
for i in 1 2 3; do step rotate; rdp "rotation $i"; done
step restart; rdp "front restart"
step crash
step restart; rdp "crash between pending and current, then restart"
step rotate; rdp "rotation after recovery"
step cleanup
# The control: an administrator reset must lose the entry and the blob, so the
# checks above can fail (KB 309408).
step install; step control_reset; rdp "administrator reset (control)"
step cleanup
date -u +'end %Y-%m-%dT%H:%M:%SZ'
