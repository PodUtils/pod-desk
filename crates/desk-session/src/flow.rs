//! Flow control 2.0 for EGFX over long-RTT paths (spec v1.0 §3.1, M3). Pure logic: every method takes `now`,
//! so the controller is unit-tested without a client.
//!
//! 1. Frame window: ceil(acked fps x (min RTT + 40 ms) x 1.25) + 2, floor 8, cap ceil(min RTT x fps cap) + 2
//!    (at most 64). RTT = send -> FrameAcknowledge, so it includes the browser's decode.
//! 2. Byte window: 2 x delivery rate x (min RTT + 30 ms), at least 512 KiB.
//! 3. Back-pressure never drops an encoded frame: the caller waits, then grabs the newest picture.
//! 4. Path-aware bounds from the front (road -> start / cap / fps cap / max size); a road change moves
//!    them at once and forgets the old path's RTT history. Delay-based AIMD every 250 ms inside them.
//! 5. Pacing: a frame is never released sooner than the frame interval, nor sooner than the previous
//!    frame takes at the cap rate, nor (when window-limited) sooner than RTT / window: no bursts after a wait.
//! 6. Per-frame byte budget = target / (8 x current fps); an IDR may use 4x.
//! 7. Down-scaling: at min_kbps with < 10 acked fps for 5 s -> one step down (1 -> 5/6 -> 2/3 of the
//!    client's size); back up one step after 30 s of headroom.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// The road of the connection, as the front classifies it (LocalAPI status of the peer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Road {
    Direct,
    PrivateDerp,
    PublicDerp,
    PeerRelay,
    Access,
    /// Bench / loopback: no road known; treated like direct.
    Unknown,
}

impl Road {
    pub fn as_str(self) -> &'static str {
        match self {
            Road::Direct => "direct",
            Road::PrivateDerp => "private-derp",
            Road::PublicDerp => "public-derp",
            Road::PeerRelay => "peer-relay",
            Road::Access => "access",
            Road::Unknown => "unknown",
        }
    }
}

impl std::str::FromStr for Road {
    type Err = anyhow::Error;

    /// The session socket API's road names (and `unknown` for benches).
    fn from_str(s: &str) -> anyhow::Result<Self> {
        Ok(match s {
            "direct" => Road::Direct,
            "private-derp" => Road::PrivateDerp,
            "public-derp" => Road::PublicDerp,
            "peer-relay" => Road::PeerRelay,
            "access" => Road::Access,
            "unknown" => Road::Unknown,
            _ => anyhow::bail!("unknown road {s}"),
        })
    }
}

/// Bounds the front sends with the road (front.toml `bounds`); the session never invents them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    pub start_kbps: u32,
    pub cap_kbps: u32,
    pub min_kbps: u32,
    pub fps_cap: u32,
    /// Largest picture before down-scaling; 0 = the client's size.
    pub max_w: u16,
    pub max_h: u16,
}

impl Bounds {
    /// The spec's table with front.toml's defaults (the front sends the real values).
    pub fn default_for(road: Road) -> Self {
        let (start_kbps, cap_kbps, fps_cap, max_w, max_h) = match road {
            Road::Direct | Road::Unknown => (8_000, 30_000, 60, 0, 0),
            Road::PrivateDerp => (6_000, 20_000, 60, 0, 0),
            Road::PublicDerp | Road::PeerRelay => (3_000, 6_000, 30, 1920, 1080),
            Road::Access => (4_000, 10_000, 30, 1920, 1080),
        };
        Self {
            start_kbps,
            cap_kbps,
            min_kbps: 500,
            fps_cap,
            max_w,
            max_h,
        }
    }
}

/// Why the sender may not release a frame now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    Go,
    /// Frame window full: wait for an acknowledgement.
    Frames,
    /// Byte window full: wait for an acknowledgement.
    Bytes,
    /// Pacing: try again after this long.
    Pace(Duration),
}

/// Scale steps as (numerator, denominator) of the client's size: 1080p -> 900p -> 720p.
pub const SCALE_STEPS: [(u32, u32); 3] = [(1, 1), (5, 6), (2, 3)];

const ADJUST_EVERY: Duration = Duration::from_millis(250);
/// The min RTT is the least over this long: a standing queue of a slow path must not become the new
/// "base" RTT (it would hide the queue from AIMD and the target would climb back).
const RTT_HISTORY: Duration = Duration::from_secs(30);
const ACK_HISTORY: Duration = Duration::from_secs(2);
const INFLIGHT_EXPIRY: Duration = Duration::from_secs(10);
const DOWN_AFTER: Duration = Duration::from_secs(5);
const UP_AFTER: Duration = Duration::from_secs(30);
const DOWN_FPS: f64 = 10.0;
const UP_FPS: f64 = 20.0;
const IDR_BUDGET_FACTOR: usize = 4;
/// The byte window's floor. The spec's 512 KiB is ~14 s of a 0.3 Mbit/s path and never binds below
/// ~7 Mbit/s at 265 ms. A frame larger than the window still goes when nothing is in flight (the gate
/// checks before sending), so an IDR is never stuck behind the floor.
const BYTE_WINDOW_FLOOR: usize = 32 * 1024;
/// Bits per pixel per frame above which more bitrate buys nothing visible for desktop content (OpenH264
/// camera mode at 1080p: ~6.6 Mbit/s at 40 fps). Without it an uncongested path drives the target to the
/// road's cap and the bitrate rate control spends all of it (measured: video at 13 Mbit/s, 28 fps).
pub const DEFAULT_MAX_BPP: f64 = 0.08;

pub struct Flow {
    bounds: Bounds,
    road: Road,
    fixed_window: Option<u32>,
    fixed_bitrate: bool,
    inflight: HashMap<u32, (Instant, usize)>,
    inflight_bytes: usize,
    srtt_ms: f64,
    rtt_samples: VecDeque<(Instant, f64)>,
    min_rtt_ms: f64,
    acked: VecDeque<(Instant, usize)>,
    bitrate_kbps: u32,
    last_adjust: Instant,
    bytes_limited_since_adjust: bool,
    last_sent: Option<(Instant, usize)>,
    picture: (u16, u16),
    max_bpp: f64,
    scale_idx: usize,
    starved_since: Option<Instant>,
    headroom_since: Option<Instant>,
}

impl Flow {
    pub fn new(road: Road, bounds: Bounds, now: Instant) -> Self {
        Self {
            bounds,
            road,
            fixed_window: None,
            fixed_bitrate: false,
            inflight: HashMap::new(),
            inflight_bytes: 0,
            srtt_ms: 0.0,
            rtt_samples: VecDeque::new(),
            min_rtt_ms: f64::INFINITY,
            acked: VecDeque::new(),
            bitrate_kbps: bounds.start_kbps.clamp(bounds.min_kbps, bounds.cap_kbps),
            last_adjust: now,
            bytes_limited_since_adjust: false,
            last_sent: None,
            picture: (1920, 1080),
            max_bpp: DEFAULT_MAX_BPP,
            scale_idx: 0,
            starved_since: None,
            headroom_since: None,
        }
    }

    /// Bench knobs of the prototype (`--window N`, `--fixed-bitrate`).
    pub fn with_fixed(mut self, window: Option<u32>, fixed_bitrate: bool) -> Self {
        self.fixed_window = window;
        self.fixed_bitrate = fixed_bitrate;
        self
    }

    /// The quality ceiling in bits per pixel per frame (0 = none: only the road's cap).
    pub fn with_max_bpp(mut self, bpp: f64) -> Self {
        self.max_bpp = bpp;
        self
    }

    /// The coded picture size (for the bits-per-pixel ceiling).
    pub fn set_picture(&mut self, w: u16, h: u16) {
        self.picture = (w, h);
    }

    /// The target's ceiling: the road's cap, and the bits-per-pixel ceiling at the frame rate the client
    /// takes (at least 24 fps, so a slow start does not starve the first motion).
    pub fn ceiling_kbps(&self, now: Instant) -> u32 {
        if self.max_bpp <= 0.0 {
            return self.bounds.cap_kbps;
        }
        let fps = self.acked_fps(now).clamp(24.0, f64::from(self.bounds.fps_cap.max(24)));
        let (w, h) = self.picture;
        let bpp_kbps = (self.max_bpp * f64::from(w) * f64::from(h) * fps / 1000.0) as u32;
        bpp_kbps.clamp(self.bounds.min_kbps, self.bounds.cap_kbps)
    }

    /// A road update from the front. Bounds move at once. A new road is a new path: its RTT history
    /// starts again, and the target never stays above the new road's start when the road got slower.
    pub fn set_road(&mut self, road: Road, bounds: Bounds, now: Instant) {
        let changed = road != self.road;
        let slower = bounds.cap_kbps < self.bounds.cap_kbps;
        self.road = road;
        self.bounds = bounds;
        if changed {
            self.rtt_samples.clear();
            self.min_rtt_ms = f64::INFINITY;
            self.srtt_ms = 0.0;
            self.acked.clear();
            self.starved_since = None;
            self.headroom_since = None;
            if slower {
                self.bitrate_kbps = self.bitrate_kbps.min(bounds.start_kbps);
            }
        }
        self.bitrate_kbps = self.bitrate_kbps.clamp(bounds.min_kbps, bounds.cap_kbps);
        self.last_adjust = now;
    }

    pub fn road(&self) -> Road {
        self.road
    }

    pub fn bounds(&self) -> Bounds {
        self.bounds
    }

    pub fn bitrate_kbps(&self) -> u32 {
        self.bitrate_kbps
    }

    /// New surface (resize, reconnect): nothing in flight counts any more.
    pub fn reset_inflight(&mut self) {
        self.inflight.clear();
        self.inflight_bytes = 0;
        self.last_sent = None;
    }

    fn min_rtt(&self) -> Option<f64> {
        (self.min_rtt_ms.is_finite() && self.min_rtt_ms > 0.0).then_some(self.min_rtt_ms)
    }

    /// Frames acknowledged in the last second.
    pub fn acked_fps(&self, now: Instant) -> f64 {
        self.acked
            .iter()
            .filter(|(t, _)| now.duration_since(*t) <= Duration::from_secs(1))
            .count() as f64
    }

    pub fn window_frames(&self, now: Instant) -> u32 {
        if let Some(w) = self.fixed_window {
            return w.max(1);
        }
        let Some(rtt) = self.min_rtt() else { return 8 };
        let fps_cap = f64::from(self.bounds.fps_cap.max(1));
        let ceiling = ((rtt * fps_cap / 1000.0).ceil() as u32 + 2).clamp(8, 64);
        let by_rate = (self.acked_fps(now) * (rtt + 40.0) / 1000.0 * 1.25).ceil() as u32 + 2;
        by_rate.clamp(8, ceiling)
    }

    fn delivery_rate_bps(&self, now: Instant) -> f64 {
        let total: usize = self
            .acked
            .iter()
            .filter(|(t, _)| now.duration_since(*t) <= Duration::from_secs(1))
            .map(|(_, b)| *b)
            .sum();
        total as f64 * 8.0
    }

    pub fn byte_window(&self, now: Instant) -> usize {
        if self.fixed_window.is_some() {
            return usize::MAX;
        }
        let rtt_s = (self.min_rtt().unwrap_or(20.0).max(20.0) + 30.0) / 1000.0;
        // What the path delivered (with 25 % headroom to probe upwards), not the target: a target above
        // what a slow or lossy path drains would keep the byte window open, the frame window would hold
        // the sender instead, and AIMD (which lowers the target only when bytes hold it back) would never
        // come down (measured: netem DERP, 12 fps at the 6 Mbit/s cap while TCP delivered 0.7). Before
        // the first acknowledgements the target stands in for the delivery rate.
        let delivered = self.delivery_rate_bps(now);
        let rate = if delivered > 0.0 {
            delivered * 1.25
        } else {
            f64::from(self.bitrate_kbps) * 1000.0
        };
        ((2.0 * rate / 8.0 * rtt_s) as usize).max(BYTE_WINDOW_FLOOR)
    }

    /// May a frame be released now? The caller grabs and encodes only on `Go` (so it always codes the
    /// newest picture), and every encoded frame is sent: nothing is dropped after encoding.
    pub fn gate(&mut self, now: Instant) -> Gate {
        if self.inflight.len() as u32 >= self.window_frames(now) {
            return Gate::Frames;
        }
        if self.inflight_bytes >= self.byte_window(now) {
            self.bytes_limited_since_adjust = true;
            return Gate::Bytes;
        }
        if let Some(wait) = self.pace_wait(now) {
            return Gate::Pace(wait);
        }
        Gate::Go
    }

    fn pace_wait(&self, now: Instant) -> Option<Duration> {
        let (at, bytes) = self.last_sent?;
        // Never sooner than the frame interval, nor sooner than the previous frame takes on the wire at
        // the road's cap: after a window wait the next frame follows at that spacing, not in a burst.
        let fps = f64::from(self.bounds.fps_cap.max(1));
        let gap_s = (1.0 / fps).max(bytes as f64 * 8.0 / (f64::from(self.bounds.cap_kbps.max(1)) * 1000.0));
        let due = at + Duration::from_secs_f64(gap_s);
        (due > now).then(|| due - now)
    }

    pub fn inflight(&self) -> usize {
        self.inflight.len()
    }

    #[cfg(test)]
    pub fn inflight_bytes(&self) -> usize {
        self.inflight_bytes
    }

    pub fn on_sent(&mut self, frame_id: u32, bytes: usize, now: Instant) {
        if let Some((_, old)) = self.inflight.insert(frame_id, (now, bytes)) {
            self.inflight_bytes = self.inflight_bytes.saturating_sub(old);
        }
        self.inflight_bytes += bytes;
        self.last_sent = Some((now, bytes));
    }

    /// Returns the RTT sample (ms) of this acknowledgement; None for a frame not in flight.
    pub fn on_ack(&mut self, frame_id: u32, now: Instant) -> Option<f64> {
        let (sent, bytes) = self.inflight.remove(&frame_id)?;
        self.inflight_bytes = self.inflight_bytes.saturating_sub(bytes);
        let rtt = now.duration_since(sent).as_secs_f64() * 1000.0;
        self.srtt_ms = if self.srtt_ms == 0.0 {
            rtt
        } else {
            0.875 * self.srtt_ms + 0.125 * rtt
        };
        self.rtt_samples.push_back((now, rtt));
        while self
            .rtt_samples
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) > RTT_HISTORY)
        {
            self.rtt_samples.pop_front();
        }
        self.min_rtt_ms = self.rtt_samples.iter().map(|(_, r)| *r).fold(f64::INFINITY, f64::min);
        self.acked.push_back((now, bytes));
        while self
            .acked
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) > ACK_HISTORY)
        {
            self.acked.pop_front();
        }
        Some(rtt)
    }

    /// Frames never acknowledged (client gone or stuck) are forgotten after 10 s.
    pub fn expire(&mut self, now: Instant) {
        let before = self.inflight.len();
        self.inflight
            .retain(|_, (t, _)| now.duration_since(*t) < INFLIGHT_EXPIRY);
        if self.inflight.len() != before {
            self.inflight_bytes = self.inflight.values().map(|(_, b)| *b).sum();
        }
    }

    /// Delay-based AIMD every 250 ms inside the road's bounds. Returns the new target when it changed.
    pub fn adjust(&mut self, now: Instant) -> Option<u32> {
        if self.fixed_bitrate || now.duration_since(self.last_adjust) < ADJUST_EVERY || self.srtt_ms == 0.0 {
            return None;
        }
        self.last_adjust = now;
        let min_rtt = self.min_rtt().unwrap_or(0.0);
        let queue_ms = self.srtt_ms - min_rtt;
        let threshold = (0.25 * min_rtt).max(40.0);
        let old = self.bitrate_kbps;
        // A queue while the byte window holds the sender back is the network's: fewer bits per frame.
        // A queue behind the frame window is the client's decoder: the frame rate already follows it,
        // and the window (1.25 x the acked rate) keeps that queue near a quarter of the RTT. A queue
        // longer than the path's own RTT is therefore the network's whatever window holds the sender
        // (a slow path at the 8-frame floor).
        let network_queue = queue_ms > min_rtt.max(100.0);
        if (queue_ms > threshold && self.bytes_limited_since_adjust) || network_queue {
            self.bitrate_kbps = (f64::from(self.bitrate_kbps) * 0.85) as u32;
        } else if queue_ms < threshold / 2.0 {
            self.bitrate_kbps = (f64::from(self.bitrate_kbps) * 1.05) as u32 + 100;
        }
        let ceiling = self.ceiling_kbps(now);
        self.bitrate_kbps = self.bitrate_kbps.clamp(self.bounds.min_kbps, ceiling);
        self.bytes_limited_since_adjust = false;
        (self.bitrate_kbps != old).then_some(self.bitrate_kbps)
    }

    /// Per-frame byte budget at the current target and frame rate (fps clamped to 5..=fps cap, so an
    /// idle second does not make the first motion frame's budget unbounded).
    pub fn frame_budget(&self, now: Instant) -> usize {
        let fps = self.acked_fps(now).clamp(5.0, f64::from(self.bounds.fps_cap.max(5)));
        (f64::from(self.bitrate_kbps) * 1000.0 / (8.0 * fps)) as usize
    }

    pub fn idr_budget(&self, now: Instant) -> usize {
        self.frame_budget(now) * IDR_BUDGET_FACTOR
    }

    /// Down-/up-scaling decision, called once per loop pass while there is motion. Returns the new
    /// step index into SCALE_STEPS when it changes. `motion` = the source wants frames (damage), so an
    /// idle desktop's low frame rate never counts as starvation.
    pub fn scale(&mut self, motion: bool, now: Instant) -> Option<usize> {
        if !motion {
            self.starved_since = None;
            return None;
        }
        let fps = self.acked_fps(now);
        let at_floor = self.bitrate_kbps <= self.bounds.min_kbps;
        if at_floor && fps < DOWN_FPS {
            self.headroom_since = None;
            let since = *self.starved_since.get_or_insert(now);
            if now.duration_since(since) >= DOWN_AFTER && self.scale_idx + 1 < SCALE_STEPS.len() {
                self.scale_idx += 1;
                self.starved_since = None;
                return Some(self.scale_idx);
            }
            return None;
        }
        self.starved_since = None;
        let headroom = self.bitrate_kbps >= self.bounds.min_kbps.saturating_mul(3) && fps >= UP_FPS;
        if headroom && self.scale_idx > 0 {
            let since = *self.headroom_since.get_or_insert(now);
            if now.duration_since(since) >= UP_AFTER {
                self.scale_idx -= 1;
                self.headroom_since = None;
                return Some(self.scale_idx);
            }
        } else {
            self.headroom_since = None;
        }
        None
    }

    pub fn scale_idx(&self) -> usize {
        self.scale_idx
    }

    pub fn srtt_ms(&self) -> f64 {
        self.srtt_ms
    }

    pub fn min_rtt_ms(&self) -> f64 {
        self.min_rtt().unwrap_or(0.0)
    }
}

/// The picture size for a client size, the road's max size and a scale step (even dimensions).
pub fn target_size(client: (u16, u16), bounds: &Bounds, step: usize) -> (u16, u16) {
    let (mut w, mut h) = (u32::from(client.0), u32::from(client.1));
    if bounds.max_w > 0 && bounds.max_h > 0 && (w > u32::from(bounds.max_w) || h > u32::from(bounds.max_h)) {
        // Fit inside the road's maximum, keeping the aspect ratio.
        let k = (f64::from(bounds.max_w) / f64::from(w)).min(f64::from(bounds.max_h) / f64::from(h));
        w = (f64::from(w) * k) as u32;
        h = (f64::from(h) * k) as u32;
    }
    let (n, d) = SCALE_STEPS[step.min(SCALE_STEPS.len() - 1)];
    let w = (w * n / d).max(640) & !1;
    let h = (h * n / d).max(480) & !1;
    (w as u16, h as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// Simulates a client at `rtt` that acknowledges every frame: send as fast as the gate allows for
    /// `secs`, `bytes` per frame. Returns frames acknowledged per second.
    fn simulate(flow: &mut Flow, t0: Instant, rtt: u64, bytes: usize, secs: u64) -> f64 {
        let mut now = t0;
        let end = t0 + Duration::from_secs(secs);
        let mut pending: VecDeque<(Instant, u32)> = VecDeque::new();
        let mut id = 0u32;
        let mut acked = 0u64;
        while now < end {
            while pending.front().is_some_and(|(t, _)| *t <= now) {
                let (t, fid) = pending.pop_front().unwrap();
                flow.on_ack(fid, t);
                acked += 1;
            }
            if flow.gate(now) == Gate::Go {
                flow.on_sent(id, bytes, now);
                pending.push_back((now + ms(rtt), id));
                id += 1;
            }
            flow.adjust(now);
            now += ms(1);
        }
        acked as f64 / secs as f64
    }

    #[test]
    fn long_rtt_is_not_ack_bound() {
        let t0 = Instant::now();
        let mut f = Flow::new(Road::Direct, Bounds::default_for(Road::Direct), t0);
        let fps = simulate(&mut f, t0, 265, 15_000, 10);
        // Upstream's 3-frame window would give 3 / 0.265 = 11 fps.
        assert!(fps > 30.0, "fps {fps}");
        assert!(f.window_frames(t0 + Duration::from_secs(10)) > 8);
    }

    #[test]
    fn fixed_window_three_is_ack_bound() {
        let t0 = Instant::now();
        let mut f = Flow::new(Road::Direct, Bounds::default_for(Road::Direct), t0).with_fixed(Some(3), true);
        let fps = simulate(&mut f, t0, 265, 15_000, 10);
        assert!(fps < 12.0, "fps {fps}");
    }

    #[test]
    fn window_floor_and_cap() {
        let t0 = Instant::now();
        let mut f = Flow::new(Road::Direct, Bounds::default_for(Road::Direct), t0);
        assert_eq!(f.window_frames(t0), 8);
        f.on_sent(1, 1000, t0);
        f.on_ack(1, t0 + ms(2000));
        // min RTT 2 s x 60 fps would be 122: capped at 64; acked fps 1 -> by_rate small -> floor 8.
        assert_eq!(f.window_frames(t0 + ms(2000)), 8);
    }

    #[test]
    fn byte_window_minimum() {
        let t0 = Instant::now();
        let f = Flow::new(Road::PublicDerp, Bounds::default_for(Road::PublicDerp), t0);
        // Before any acknowledgement the target stands in: 2 x 3 Mbit/s x 50 ms.
        assert_eq!(f.byte_window(t0), 37_500);
        let f = Flow::new(
            Road::PublicDerp,
            Bounds {
                start_kbps: 500,
                ..Bounds::default_for(Road::PublicDerp)
            },
            t0,
        );
        assert_eq!(f.byte_window(t0), BYTE_WINDOW_FLOOR);
    }

    #[test]
    fn road_change_moves_bounds_at_once_and_forgets_rtt() {
        let t0 = Instant::now();
        let mut f = Flow::new(Road::Direct, Bounds::default_for(Road::Direct), t0);
        simulate(&mut f, t0, 20, 20_000, 5);
        assert!(f.bitrate_kbps() > 8_000);
        let t1 = t0 + Duration::from_secs(5);
        f.set_road(Road::PublicDerp, Bounds::default_for(Road::PublicDerp), t1);
        assert_eq!(f.bitrate_kbps(), 3_000);
        assert_eq!(f.min_rtt_ms(), 0.0);
        assert_eq!(f.bounds().fps_cap, 30);
        // Never above the cap afterwards.
        simulate(&mut f, t1, 265, 10_000, 10);
        assert!(f.bitrate_kbps() <= 6_000);
    }

    /// A path with a bottleneck of `link_kbps` and `rtt` ms; frames are sized by the target (bitrate / 30).
    /// Returns (acked fps over the last 5 s, final target).
    fn simulate_link(flow: &mut Flow, t0: Instant, rtt: u64, link_kbps: f64, secs: u64) -> (f64, u32) {
        let mut now = t0;
        let end = t0 + Duration::from_secs(secs);
        let mut pending: VecDeque<(Instant, u32)> = VecDeque::new();
        let mut link_free = t0;
        let mut id = 0u32;
        let mut late_acks = 0u64;
        while now < end {
            while pending.front().is_some_and(|(t, _)| *t <= now) {
                let (t, fid) = pending.pop_front().unwrap();
                flow.on_ack(fid, t);
                if t + Duration::from_secs(5) >= end {
                    late_acks += 1;
                }
            }
            if flow.gate(now) == Gate::Go {
                let bytes = (f64::from(flow.bitrate_kbps()) * 1000.0 / 8.0 / 30.0) as usize;
                flow.on_sent(id, bytes, now);
                let start = link_free.max(now);
                link_free = start + Duration::from_secs_f64(bytes as f64 * 8.0 / (link_kbps * 1000.0));
                pending.push_back((link_free + ms(rtt), id));
                id += 1;
            }
            flow.adjust(now);
            now += ms(1);
        }
        (late_acks as f64 / 5.0, flow.bitrate_kbps())
    }

    #[test]
    fn slow_path_brings_the_target_down() {
        // netem DERP measured: TCP delivered ~0.7 Mbit/s under the 6 Mbit/s cap at 265 ms.
        let t0 = Instant::now();
        let mut f = Flow::new(Road::PublicDerp, Bounds::default_for(Road::PublicDerp), t0);
        let (fps, kbps) = simulate_link(&mut f, t0, 265, 700.0, 60);
        assert!(kbps <= 1_200, "target {kbps} fps {fps}");
        assert!(fps >= 15.0, "target {kbps} fps {fps}");
    }

    #[test]
    fn bpp_ceiling() {
        let t0 = Instant::now();
        let mut f = Flow::new(Road::Direct, Bounds::default_for(Road::Direct), t0);
        f.set_picture(1920, 1080);
        // 24 fps floor: 0.08 x 1920 x 1080 x 24 = 3981 kbit/s.
        assert_eq!(f.ceiling_kbps(t0), 3_981);
        let (_, kbps) = simulate_link(&mut f, t0, 265, 100_000.0, 20);
        assert!(kbps <= 10_000, "target {kbps}");
        let f = Flow::new(Road::Direct, Bounds::default_for(Road::Direct), t0).with_max_bpp(0.0);
        assert_eq!(f.ceiling_kbps(t0), 30_000);
    }

    #[test]
    fn never_above_cap() {
        let t0 = Instant::now();
        let mut f = Flow::new(Road::PublicDerp, Bounds::default_for(Road::PublicDerp), t0).with_max_bpp(0.0);
        simulate(&mut f, t0, 20, 5_000, 20);
        assert_eq!(f.bitrate_kbps(), 6_000);
    }

    #[test]
    fn pacing_spreads_large_frames_at_cap_rate() {
        let t0 = Instant::now();
        let mut f = Flow::new(Road::PublicDerp, Bounds::default_for(Road::PublicDerp), t0);
        // 30 KB at 6 Mbit/s = 40 ms on the wire (the 30 fps interval is 33 ms).
        f.on_sent(0, 30_000, t0);
        match f.gate(t0 + ms(10)) {
            Gate::Pace(d) => assert!(d >= ms(29) && d <= ms(30), "{d:?}"),
            g => panic!("{g:?}"),
        }
        assert_eq!(f.gate(t0 + ms(41)), Gate::Go);
    }

    #[test]
    fn pacing_frame_interval() {
        let t0 = Instant::now();
        let mut f = Flow::new(Road::Direct, Bounds::default_for(Road::Direct), t0);
        f.on_sent(0, 1_000, t0);
        assert!(matches!(f.gate(t0 + ms(5)), Gate::Pace(_)));
        assert_eq!(f.gate(t0 + ms(17)), Gate::Go);
    }

    #[test]
    fn frame_budget() {
        let t0 = Instant::now();
        let f = Flow::new(Road::PublicDerp, Bounds::default_for(Road::PublicDerp), t0);
        // 3 Mbit/s at the 5 fps floor = 75 000 bytes; IDR 4x.
        assert_eq!(f.frame_budget(t0), 75_000);
        assert_eq!(f.idr_budget(t0), 300_000);
    }

    #[test]
    fn downscale_after_5s_starved_and_back_after_30s() {
        let t0 = Instant::now();
        let mut b = Bounds::default_for(Road::PublicDerp);
        b.start_kbps = 500;
        let mut f = Flow::new(Road::PublicDerp, b, t0).with_fixed(None, true);
        assert_eq!(f.scale(true, t0), None);
        assert_eq!(f.scale(true, t0 + ms(4_900)), None);
        assert_eq!(f.scale(true, t0 + ms(5_000)), Some(1));
        // Idle never counts.
        assert_eq!(f.scale(false, t0 + ms(20_000)), None);
        // Headroom: bitrate well above the floor and >= 20 fps for 30 s.
        f.fixed_bitrate = false;
        f.bitrate_kbps = 3_000;
        let t1 = t0 + ms(30_000);
        for i in 0..25u32 {
            f.on_sent(i, 1000, t1);
            f.on_ack(i, t1 + ms(10 + u64::from(i)));
        }
        let mut now = t1 + ms(40);
        assert_eq!(f.scale(true, now), None);
        // Keep 25 fps of acks flowing for 30 s.
        let mut id = 100;
        let mut res = None;
        while now < t1 + ms(31_000) {
            f.on_sent(id, 1000, now);
            f.on_ack(id, now + ms(1));
            id += 1;
            now += ms(40);
            if let Some(s) = f.scale(true, now) {
                res = Some(s);
                break;
            }
        }
        assert_eq!(res, Some(0));
    }

    #[test]
    fn target_sizes() {
        let direct = Bounds::default_for(Road::Direct);
        assert_eq!(target_size((1920, 1080), &direct, 0), (1920, 1080));
        assert_eq!(target_size((1920, 1080), &direct, 1), (1600, 900));
        assert_eq!(target_size((1920, 1080), &direct, 2), (1280, 720));
        let derp = Bounds::default_for(Road::PublicDerp);
        assert_eq!(target_size((2560, 1440), &derp, 0), (1920, 1080));
        assert_eq!(target_size((2560, 1440), &direct, 0), (2560, 1440));
    }

    #[test]
    fn stale_ack_is_ignored() {
        let t0 = Instant::now();
        let mut f = Flow::new(Road::Direct, Bounds::default_for(Road::Direct), t0);
        f.on_sent(7, 1000, t0);
        f.reset_inflight();
        assert_eq!(f.on_ack(7, t0 + ms(30)), None);
        assert_eq!(f.inflight_bytes(), 0);
    }
}
