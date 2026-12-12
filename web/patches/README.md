# The IronRDP web client patch queue (B1c)

pod-desk's page loads two ES modules built from upstream IronRDP (`Devolutions/IronRDP`) at
`web/IRONRDP-CLIENT-COMMIT`, plus the patches in `ironrdp/`, applied in order by `web/build-web.sh`.
Spec v1.0 §3.2. Each patch is a `git format-patch` of one commit on the `pod-desk` branch of the local clone
`$IRONRDP_DIR` (a clone of IronRDP), and carries a `Drop-when:` line (build-web.sh refuses a patch without one).

| patch | id | what | the page's switch | tests | drop when |
| --- | --- | --- | --- | --- | --- |
| 0001 | - | the RemoteApp test's `ConnectionResult` gets `drawing_orders_color_depth` (#2697 broke the wasm tests on master) | - | makes `wasm-pack test --node` compile | upstream fixes it |
| 0002 | C-1 | `AVC_THIN_CLIENT` in the RDPGFX 10.3-10.7 sets: full-screen H.264 (profile 2048) from GPU-less Windows | `gfxThinClient(true)` | `session::tests::thin_client_sets_avc_thin_client_from_version_10_3`; live: `tests/win/run.sh` (event 162 profile 2048) | IronRDP#2703, or a V5 run shows 2048 without it |
| 0003 | C-2 | after H.264 pictures fail or are given up (`enforce_held_budget`, decode deadline), ask the server to redraw (Suppress Output toggle, else Refresh Rect): an IDR picture instead of a frozen region | always on | egfx `async_decode::{pictures_given_up_at_the_deadline_ask_for_a_redraw_once, pictures_given_up_past_the_budget_ask_for_a_redraw, a_failed_picture_asks_for_a_redraw, decoded_pictures_ask_for_no_redraw}`, `session::tests::given_up_redraw_is_asked_at_once_then_rate_limited` | IronRDP#2704 |
| 0004 | C-3 | a flush replays at most 60 access units (1 s at 60 fps); past that the decoder is closed and C-2 brings an IDR | always on | `h264::stream::tests::{a_stream_up_to_the_replay_bound_is_replayed, a_stream_past_the_replay_bound_closes_the_decoder, a_stream_past_the_history_bound_closes_the_decoder_on_flush}` | upstream bounds or skips the replay |
| 0005 | C-4 | acknowledge frames on arrival, at most N ahead of the decoder, and report the queued bytes as `queueDepth` | `gfxAckOnArrival(N)` (0 = off, the default) | egfx `async_decode::{frames_are_acknowledged_on_arrival_up_to_the_bound, without_ack_on_arrival_frames_wait_for_their_pictures, a_given_up_frame_acknowledged_on_arrival_is_not_acknowledged_again, acknowledgements_on_arrival_stay_in_frame_order}` | upstream reports a real queue depth and acks on arrival |
| 0006 | C-5 | compressed audio: the server's Opus / AAC entries ahead of PCM, packets to the page as `encoded` messages; `AudioPlayer` decodes them with WebCodecs `AudioDecoder` (AAC as ADTS or raw + AAC-LC config) and plays them | `audioCodecs(await supportedAudioCodecs())` + `audioPlayback(new AudioPlayer(ctx).callback)` | `audio::tests::{compressed_formats_the_page_decodes_go_first_as_the_server_offered_them, compressed_waves_reach_the_page_as_encoded_packets}`, vitest `compressed audio (pod-desk C-5)`, page test `tests/page/audio-player.test.mjs` (Opus encoded in Chrome, decoded, the 440 Hz tone comes out); live: Windows takes AAC (`AUDIO=1 CODECS=opus,mp4a.40.2 tests/win/run.sh`) | upstream decodes a compressed RDPSND format |
| 0007 | clipboard | plain text only, automatic polling disabled at mount by default | set `clipboardauto="true"` before mounting on private machines only | tests/bed/t-rdp.sh | upstream supports manual initial clipboard mode and plain text filtering |

Not in the queue yet: C-6 (decode and paint in a Worker with `OffscreenCanvas`, no YUV copy back into WASM;
A11, phases 2-3). Plan: for a surface that only H.264 paints (full-screen AVC, profile 2048, and pod-desk's own
server), hand the `VideoFrame` to a Worker owning the canvas through `transferControlToOffscreen()` and draw
it there (`drawImage(VideoFrame)`), and keep the WASM compositor for the other codecs and for mixed surfaces.

## Working on the queue

```sh
git -C "$IRONRDP_DIR" switch pod-desk      # the queue as commits on IRONRDP-CLIENT-COMMIT
# edit, commit (one commit per patch; fixups: git commit --fixup, then rebase --autosquash)
git -C "$IRONRDP_DIR" format-patch --zero-commit --no-signature --no-numbered \
    -o web/patches/ironrdp "$(cat web/IRONRDP-CLIENT-COMMIT)..pod-desk"   # after removing the old files
```

Rebase (at each pod-desk release only): move `IRONRDP-CLIENT-COMMIT`, rebase the `pod-desk` branch on it, drop
the patches whose "drop when" is met, export, `web/build-web.sh --test`, and the live check below.

## Tests

- `web/build-web.sh --test` (or `web/patches/tests/run.sh --src TREE`): `cargo fmt --check`, clippy `-D
  warnings` (ironrdp-web for wasm32; ironrdp-egfx), `wasm-pack test --node` of ironrdp-web, the egfx tests of
  ironrdp-testsuite-core, ironrdp-egfx's own tests, and iron-remote-desktop-rdp's tsc/lint/vitest.
- `tests/win/`: the live harness against a Windows RDP target that runs Devolutions Gateway (the Windows test
  bed): `win-setup.ps1` (test user b1cv5, its logon workload, the page beside the kept `h264\` client),
  `run.sh TAG ENGINE THIN [SECONDS]` (headless Chrome through the page, server counters, event 162),
  `workload.txt` = motion or video. Results of V5: vps-setup `experiments/results/ra-V5-*.txt`.

## Live checks so far (Windows bed, Server 2022 without GPU, local path, 2026-12-11)

- C-1: profile 2048 with `gfxThinClient(true)`, 2 without (V5: vps-setup `experiments/results/ra-V5-*.txt`).
- C-4: `gfxAckOnArrival` 0 / 4 / 8 with C-1 and a full-screen video: 46.6 / 46.5 / 46.4 fps out, 0 skipped, no
  error. (A first build acknowledged a later frame ahead of an earlier held one and Windows ended the session,
  "graphics subsystem is in an error state"; acknowledgements now stay in frame order.) Its gain is at a long
  round trip: A10 with pod-desk, phase 2.
- C-5: Windows offers AAC (0xA106, 44.1 kHz stereo) first and takes it when offered: 1559/1559 packets decoded,
  0 errors, ~88 kbit/s instead of ~1.4 Mbit/s PCM; the wave data is raw AAC (no ADTS). It offers no Opus; Opus is
  for pod-desk's own server.
