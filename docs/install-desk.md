# Installing pod-desk on a Linux machine (the `desk` install spec)

For B6 (ToolKit host.sh unit `desk`, fleet hosts), B2 (the `eph-desk` image, `prepare --console`,
`keep update`) and B7 (`check.sh`'s `pod-desk.pin` rule). Spec v1.0 §3.3-§3.5, §4.1. Owner: B1f.
Windows (`install-front.ps1`, host.ps1 `desk`) is B1w's/B5's text, not here.

## 1. What arrives

`pod-desk-VER-linux-amd64.tar.gz` (glibc 2.35 baseline; built in `deploy/build/Dockerfile.ubuntu2204`):

```text
pod-desk-VER-linux-amd64/
  bin/pod-desk
  share/pod-desk/web/                       the page (index.html, assets/)
  share/pod-desk/deploy/linux/              pod-desk-front.service, pod-desk-desktop@.service,
                                            pod-desk-session@.service, pod-desk-tmux.service (user unit),
                                            desktop.sh, front.toml.example
```

The installer gets the tarball from the pin (§4 below), never from an unpinned place, and checks its SHA-256
against the pin **on the machine** before it unpacks anything.

## 2. Packages (Debian 13 / Ubuntu 22.04 names)

```text
tigervnc-standalone-server xfce4 xfce4-terminal dbus-x11 pulseaudio pulseaudio-utils fonts-dejavu
x11-xserver-utils x11-utils xclip xdotool tmux (>= 3.2: -D and -N) libx264-163|libx264-164 (optional: x264 by dlopen)
```

`tmux` 3.2a on Ubuntu 22.04, 3.5a on Debian 13 (both have `-D`/`-N`, V7). No compiler, no Rust.

## 3. Steps (idempotent; root)

1. **User `agent`**: uid 1001 where free (`useradd -m -u 1001 -s /bin/bash agent`; another uid when 1001 is
   taken), passwordless sudo (`/etc/sudoers.d/90-pod-desk-agent`, mode 0440:
   `agent ALL=(ALL) NOPASSWD:ALL`), `loginctl enable-linger agent`. On fleet hosts `agent` exists (host.sh):
   only the sudoers line and linger are added. No password.
2. **Files**: unpack to `/opt/pod-desk/VER/` (root:root, 0755 dirs, the binary 0755), then
   `ln -sfn VER /opt/pod-desk/current` (atomic: `ln -sfn VER /opt/pod-desk/.current.new && mv -T
   /opt/pod-desk/.current.new /opt/pod-desk/current`). Keep the previous `VER` directory (rollback = the
   symlink back + restart); delete older ones.
3. **Units**: copy `share/pod-desk/deploy/linux/pod-desk-front.service`, `pod-desk-desktop@.service`,
   `pod-desk-session@.service` to `/etc/systemd/system/`, and `pod-desk-tmux.service` to
   `/etc/systemd/user/`. `systemctl daemon-reload`. Enable: `pod-desk-front.service`,
   `pod-desk-desktop@agent.service`, `pod-desk-session@agent.service`; for the user unit
   `systemctl --user -M agent@ daemon-reload && systemctl --user -M agent@ enable --now pod-desk-tmux.service`
   (the front also starts it on demand).
4. **Config**: `/etc/pod-desk/` 0755 root. `/etc/pod-desk/front.toml` 0644 from `front.toml.example` with
   `machine` = the node's short MagicDNS name, `audience = "private"` (`"shared"` on shared-* machines: no
   clipboard auto-sync; the default when absent) and `origin = "https://NAME.TAILNET.ts.net"` (exact, lower case;
   add `:PORT` only when serve's HTTPS port is not 443). `/etc/pod-desk/desktop-agent.env` (optional):
   `POD_DESK_DISPLAY=:51`, `POD_DESK_GEOMETRY=1920x1080`. `/etc/pod-desk/ticket-keys.json` (0644, B3's public
   key list) once the Access road exists (phase 2); `/etc/pod-desk/expected.pin` (§4) at create and update.
5. **serve** (root; after tailscaled is up and the node is joined):

   ```sh
   tailscale serve --bg --https=443 --accept-app-caps ajam.dev/cap/console unix:/run/pod-desk/front.sock
   ```

   Nothing else on 443. `OperatorUser` stays unset (never `tailscale set --operator`). V3 measured that serve
   fetches the certificate (and makes its CT log entry) **when this command runs**, not at the first request:
   a "lazy serve" (§5.9) must delay this command.
6. **Start**: `systemctl restart pod-desk-front pod-desk-desktop@agent pod-desk-session@agent`. An update
   (`keep update`, a re-run of the unit) restarts **only** `pod-desk-front` (and `pod-desk-session@agent` when the
   session binary changed, which ends an open desktop connection but not the desktop itself): the tmux server
   and X survive (T3).

What must **not** be done: no TCP listener for the front (serve reaches the 0600 socket as root); no
`tailscale serve` on a TCP backend; no cookie, no login list, no password for `agent`.

## 4. `pod-desk.pin` (vps-setup; B6 writes it, B7 checks it, B1f supplies the values)

B7's pin format (status/B7.md "Expected formats" 1) is agreed. For pod-desk:

```text
# pod-desk: the Linux release tarball (and, from M7, the Windows zip), built in deploy/build/Dockerfile.ubuntu2204
version=0.1.0
prev=-
repo=local                       # PodUtils/pod-desk from M2
bundle=pod-desk-COMMIT.bundle    # repo=local only: the git bundle beside the artefact (state/artifacts/pod-desk/VER/)
branch=main
commit=<40 hex>                  # the pod-desk commit built
recipe=<40 hex>                  # the commit holding deploy/build/ used (= commit today: the recipe is in-tree)
asset=pod-desk-0.1.0-linux-amd64.tar.gz <sha256> <size>
ironrdp=<40 hex>                 # IRONRDP-COMMIT of the build (extra key)
```

`prev=` names the previous version (`-` for the first pin), so `keep update --to prev` needs no lookup.
`/etc/pod-desk/expected.pin` on a machine is a copy of the pin's `version=` and `asset=` lines for its
platform; `pod-desk check` reports `pin behind` when the installed version is older.

## 5. `pod-desk check` (M8; until then the installer checks these itself)

Drift = any of: `/opt/pod-desk/current/bin/pod-desk` SHA-256 not the pinned tarball's member; a unit file
differing from the tarball's; `pod-desk-front` not active; `/run/pod-desk` not 0700 root or `front.sock` not
0600; `tailscale serve status --json` not exactly the line in §3 step 5; `OperatorUser` set; the tmux server
not in `user@UID.service` (the fallback unit `pod-desk-tmux-fallback` is drift too); `ticket-keys.json` not the
expected list; the clock not NTP-synced.
