//! Counters for measurements, served as JSON at /api/stats.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[derive(Default)]
pub struct Stats {
    pub frames_sent: AtomicU64,
    pub frames_acked: AtomicU64,
    pub bytes_sent: AtomicU64,
    pub idr_frames: AtomicU64,
    pub refine_frames: AtomicU64,
    pub waits_window: AtomicU64,
    pub capture_us_total: AtomicU64,
    pub convert_us_total: AtomicU64,
    pub encode_us_total: AtomicU64,
    pub inflight: AtomicU64,
    pub window: AtomicU64,
    pub srtt_us: AtomicU64,
    pub min_rtt_us: AtomicU64,
    pub bitrate_kbps: AtomicU64,
    pub width: AtomicU64,
    pub height: AtomicU64,
    pub connections: AtomicU64,
    pub audio_bytes: AtomicU64,
    pub audio_waves: AtomicU64,
    pub client_decode_us: AtomicU64,
    /// Flow control 2.0: road switches seen, the scale step (0 = the client's size), the road's cap, and the
    /// frames over their byte budget (IDR over 4x, P-frames over 2x).
    pub road_changes: AtomicU64,
    pub scale_step: AtomicU64,
    pub cap_kbps: AtomicU64,
    pub idr_over_budget: AtomicU64,
    pub frames_over_budget: AtomicU64,
    pub waits_pace: AtomicU64,
    pub road: Mutex<String>,
    pub path: Mutex<String>,
    pub user: Mutex<String>,
}

impl Stats {
    pub fn json(&self) -> serde_json::Value {
        let g = |a: &AtomicU64| a.load(Relaxed);
        serde_json::json!({
            "frames_sent": g(&self.frames_sent),
            "frames_acked": g(&self.frames_acked),
            "bytes_sent": g(&self.bytes_sent),
            "idr_frames": g(&self.idr_frames),
            "refine_frames": g(&self.refine_frames),
            "waits_window": g(&self.waits_window),
            "capture_us_total": g(&self.capture_us_total),
            "convert_us_total": g(&self.convert_us_total),
            "encode_us_total": g(&self.encode_us_total),
            "inflight": g(&self.inflight),
            "window": g(&self.window),
            "srtt_ms": g(&self.srtt_us) as f64 / 1000.0,
            "min_rtt_ms": g(&self.min_rtt_us) as f64 / 1000.0,
            "bitrate_kbps": g(&self.bitrate_kbps),
            "width": g(&self.width),
            "height": g(&self.height),
            "connections": g(&self.connections),
            "audio_bytes": g(&self.audio_bytes),
            "audio_waves": g(&self.audio_waves),
            "client_decode_us": g(&self.client_decode_us),
            "road_changes": g(&self.road_changes),
            "scale_step": g(&self.scale_step),
            "cap_kbps": g(&self.cap_kbps),
            "idr_over_budget": g(&self.idr_over_budget),
            "frames_over_budget": g(&self.frames_over_budget),
            "waits_pace": g(&self.waits_pace),
            "road": self.road.lock().unwrap().clone(),
            "path": self.path.lock().unwrap().clone(),
            "user": self.user.lock().unwrap().clone(),
        })
    }
}
