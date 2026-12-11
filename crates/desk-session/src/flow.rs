//! Flow control for EGFX over a long-RTT path.
//!
//! Upstream ironrdp-egfx allows 3 unacknowledged frames (DEFAULT_MAX_FRAMES_IN_FLIGHT), so at 265 ms
//! RTT a server can send at most ~11 frames/s whatever the bandwidth. Here:
//! - the frame window follows the path: ceil(min_rtt x max_fps) + 2 frames (bounded), so a far client
//!   is not ack-bound;
//! - a byte window (2 x delivery rate x min_rtt, at least 512 KiB) keeps the server from queueing more
//!   than the path drains, so congestion shows up as fewer frames (the capture loop waits and then
//!   takes the newest picture), never as dropped encoded frames: every frame that is encoded is sent,
//!   so the H.264 reference chain is never broken and no keyframe is needed to recover;
//! - a delay-based bitrate controller (queueing delay = smoothed RTT - min RTT) lowers the encoder's
//!   target when a queue builds and raises it slowly when it does not (AIMD), which gives per-path
//!   targets without configuring them: a LAN or direct path ends near max_kbps, a congested DERP path lower.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

pub struct Flow {
    inflight: HashMap<u32, (Instant, usize)>,
    inflight_bytes: usize,
    srtt_ms: f64,
    rtt_samples: VecDeque<(Instant, f64)>,
    min_rtt_ms: f64,
    acked: VecDeque<(Instant, usize)>,
    pub bitrate_kbps: u32,
    max_kbps: u32,
    min_kbps: u32,
    max_fps: u32,
    fixed_window: Option<u32>,
    fixed_bitrate: bool,
    last_adjust: Instant,
    window_limited_since_adjust: bool,
    bytes_limited_since_adjust: bool,
}

impl Flow {
    pub fn new(cfg: &crate::Config) -> Self {
        Self {
            inflight: HashMap::new(),
            inflight_bytes: 0,
            srtt_ms: 0.0,
            rtt_samples: VecDeque::new(),
            min_rtt_ms: 0.0,
            acked: VecDeque::new(),
            bitrate_kbps: cfg.start_kbps.clamp(cfg.min_kbps, cfg.max_kbps),
            max_kbps: cfg.max_kbps,
            min_kbps: cfg.min_kbps,
            max_fps: cfg.max_fps,
            fixed_window: cfg.fixed_window,
            fixed_bitrate: cfg.fixed_bitrate,
            last_adjust: Instant::now(),
            window_limited_since_adjust: false,
            bytes_limited_since_adjust: false,
        }
    }

    pub fn reset(&mut self) {
        self.inflight.clear();
        self.inflight_bytes = 0;
    }

    /// Frames in flight: what the slower of path and client drains in one min RTT (plus 40 ms), with
    /// 25 % headroom to probe upwards, never more than max_fps x min RTT. A client that decodes slower
    /// than frames arrive acknowledges slower, so the window shrinks and frames wait at the server
    /// (where the newest picture replaces them) instead of queueing in the browser.
    pub fn window_frames(&self) -> u32 {
        if let Some(w) = self.fixed_window {
            return w.max(1);
        }
        if self.min_rtt_ms <= 0.0 || !self.min_rtt_ms.is_finite() {
            return 8;
        }
        let ceiling = (self.min_rtt_ms * f64::from(self.max_fps) / 1000.0).ceil() as u32 + 2;
        let now = Instant::now();
        let acked_fps = self
            .acked
            .iter()
            .filter(|(t, _)| now.duration_since(*t) <= Duration::from_secs(1))
            .count() as f64;
        let by_rate = (acked_fps * (self.min_rtt_ms + 40.0) / 1000.0 * 1.25).ceil() as u32 + 2;
        // Never below 8: a sender that is idle or typing acknowledges few frames per second, which says
        // nothing about what the client could take, and a key echo must not wait behind two refinements.
        by_rate.max(8).min(ceiling.max(8)).clamp(2, 64)
    }

    fn delivery_rate_bps(&self, now: Instant) -> f64 {
        let span = Duration::from_millis(1000);
        let total: usize = self
            .acked
            .iter()
            .filter(|(t, _)| now.duration_since(*t) <= span)
            .map(|(_, b)| *b)
            .sum();
        total as f64 * 8.0 / span.as_secs_f64()
    }

    pub fn byte_window(&self, now: Instant) -> usize {
        if self.fixed_window.is_some() {
            return usize::MAX;
        }
        let rtt_s = (self.min_rtt_ms.max(20.0) + 30.0) / 1000.0;
        let rate = self.delivery_rate_bps(now).max(f64::from(self.bitrate_kbps) * 1000.0);
        let w = (2.0 * rate / 8.0 * rtt_s) as usize;
        w.max(512 * 1024)
    }

    pub fn can_send(&mut self, now: Instant) -> bool {
        let frames_ok = (self.inflight.len() as u32) < self.window_frames();
        let bytes_ok = self.inflight_bytes < self.byte_window(now);
        if !frames_ok {
            self.window_limited_since_adjust = true;
        }
        if frames_ok && !bytes_ok {
            self.bytes_limited_since_adjust = true;
        }
        frames_ok && bytes_ok
    }

    pub fn inflight(&self) -> usize {
        self.inflight.len()
    }

    pub fn on_sent(&mut self, frame_id: u32, bytes: usize, now: Instant) {
        self.inflight.insert(frame_id, (now, bytes));
        self.inflight_bytes += bytes;
    }

    /// Returns the RTT sample of this acknowledgement.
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
            .is_some_and(|(t, _)| now.duration_since(*t) > Duration::from_secs(10))
        {
            self.rtt_samples.pop_front();
        }
        self.min_rtt_ms = self.rtt_samples.iter().map(|(_, r)| *r).fold(f64::INFINITY, f64::min);
        self.acked.push_back((now, bytes));
        while self
            .acked
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) > Duration::from_secs(2))
        {
            self.acked.pop_front();
        }
        Some(rtt)
    }

    /// Frames that were never acknowledged (client gone or stuck) are forgotten after 10 s.
    pub fn expire(&mut self, now: Instant) {
        let before = self.inflight.len();
        self.inflight
            .retain(|_, (t, _)| now.duration_since(*t) < Duration::from_secs(10));
        if self.inflight.len() != before {
            self.inflight_bytes = self.inflight.values().map(|(_, b)| *b).sum();
        }
    }

    /// Adjusts the target bitrate every 250 ms. Returns the new target when it changed.
    pub fn adjust(&mut self, now: Instant) -> Option<u32> {
        if self.fixed_bitrate
            || now.duration_since(self.last_adjust) < Duration::from_millis(250)
            || self.srtt_ms == 0.0
        {
            return None;
        }
        self.last_adjust = now;
        let queue_ms = self.srtt_ms - self.min_rtt_ms;
        let threshold = (0.25 * self.min_rtt_ms).max(40.0);
        let old = self.bitrate_kbps;
        // A queue that builds while the byte window (not the frame window) holds the sender back is the
        // network's: fewer bits per frame. A queue behind the frame window is the client's decoder: the
        // frame rate already follows it, and a lower bitrate would only cost quality.
        if queue_ms > threshold && self.bytes_limited_since_adjust {
            self.bitrate_kbps = ((f64::from(self.bitrate_kbps) * 0.85) as u32).max(self.min_kbps);
        } else if queue_ms < threshold / 2.0 {
            self.bitrate_kbps = ((f64::from(self.bitrate_kbps) * 1.05) as u32 + 100).min(self.max_kbps);
        }
        self.window_limited_since_adjust = false;
        self.bytes_limited_since_adjust = false;
        (self.bitrate_kbps != old).then_some(self.bitrate_kbps)
    }

    pub fn srtt_ms(&self) -> f64 {
        self.srtt_ms
    }

    pub fn min_rtt_ms(&self) -> f64 {
        if self.min_rtt_ms.is_finite() {
            self.min_rtt_ms
        } else {
            0.0
        }
    }
}
