//! The display: one capture/encode thread per connection, feeding the connection's EGFX server
//! (AVC420, one surface = the whole X screen) and, for the cursor, ordinary pointer updates.

use std::io::{Read as _, Write as _};
use std::num::{NonZeroU16, NonZeroUsize};
use std::os::fd::AsRawFd as _;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ironrdp_displaycontrol::pdu::DisplayControlMonitorLayout;
use ironrdp_egfx::pdu::{Avc420Region, CapabilitiesAdvertisePdu, CapabilitySet};
use ironrdp_egfx::server::GraphicsPipelineHandler;
use ironrdp_server::{
    BitmapUpdate, DesktopSize, DisplayContext, DisplayUpdate, EgfxServerMessage, GfxContext, GfxServerFactory,
    PixelFormat, RGBAPointer, RdpServerDisplay, RdpServerDisplayUpdates, ServerEvent, ServerEventSender, ServerResult,
};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tracing::{debug, info, warn};

use x11rb::connection::Connection as _;

use crate::Config;
use crate::encoder::H264;
use crate::flow::{Bounds, Flow, Gate, Road, target_size};
use crate::input::HeldRef;
use crate::stats::Stats;
use crate::xconn::{XCapture, wait_fds, xrandr_resize};

pub struct Shared {
    cfg: Config,
    stats: Arc<Stats>,
    generation: AtomicU64,
    pending_layout: Mutex<Option<(u16, u16)>>,
    force_idr: AtomicBool,
    ev: Mutex<Option<UnboundedSender<ServerEvent>>>,
    acks: Mutex<Vec<(u32, Instant)>>,
    wake_tx: UnixStream,
    wake_rx: UnixStream,
    /// What the input handler holds down; released when a connection starts and ends.
    pub(crate) held: HeldRef,
    /// The road and its bounds (from the front; the config's until then), with a change counter the
    /// pipeline compares against so a road update reaches the flow controller on the next pass.
    road: Mutex<(Road, Bounds)>,
    road_gen: AtomicU64,
    /// The size the client asked for (initial or layout), before the road's maximum and down-scaling.
    client_size: Mutex<Option<(u16, u16)>>,
    idr_on_request: AtomicBool,
}

impl Shared {
    pub fn new(cfg: Config, stats: Arc<Stats>) -> anyhow::Result<Arc<Self>> {
        let (cfg_road, cfg_bounds) = (cfg.road, cfg.bounds());
        let (wake_tx, wake_rx) = UnixStream::pair()?;
        wake_tx.set_nonblocking(true)?;
        wake_rx.set_nonblocking(true)?;
        Ok(Arc::new(Self {
            cfg,
            stats,
            generation: AtomicU64::new(0),
            pending_layout: Mutex::new(None),
            force_idr: AtomicBool::new(true),
            ev: Mutex::new(None),
            acks: Mutex::new(Vec::new()),
            wake_tx,
            wake_rx,
            held: HeldRef::default(),
            road: Mutex::new((cfg_road, cfg_bounds)),
            road_gen: AtomicU64::new(0),
            client_size: Mutex::new(None),
            idr_on_request: AtomicBool::new(false),
        }))
    }

    /// A road update (the session socket API's `road`): bounds move on the pipeline's next pass.
    pub fn set_road(&self, road: Road, bounds: Bounds) {
        *self.road.lock().unwrap() = (road, bounds);
        self.road_gen.fetch_add(1, Relaxed);
        self.wake();
    }

    /// The client asks for an IDR itself (client patch C-2, `client_caps` "idr-request"): the periodic
    /// IDR during motion (the workaround for clients without it) is off.
    pub fn set_idr_on_request(&self, on: bool) {
        self.idr_on_request.store(on, Relaxed);
    }

    fn road(&self) -> (Road, Bounds) {
        *self.road.lock().unwrap()
    }

    fn wake(&self) {
        let _ = (&self.wake_tx).write(&[1]);
    }

    fn clamp_size(&self, w: u32, h: u32) -> (u16, u16) {
        let w = w.clamp(640, u32::from(self.cfg.max_width)) & !1;
        let h = h.clamp(480, u32::from(self.cfg.max_height)) & !1;
        (w as u16, h as u16)
    }

    pub(crate) fn x_size(&self) -> (u16, u16) {
        match x11rb::connect(Some(&self.cfg.display)) {
            Ok((conn, screen)) => {
                let s = &conn.setup().roots[screen];
                (s.width_in_pixels, s.height_in_pixels)
            }
            Err(e) => {
                warn!(%e, "X display not reachable");
                (1280, 720)
            }
        }
    }
}

pub struct Desk {
    sh: Arc<Shared>,
}

impl Desk {
    pub fn new(sh: Arc<Shared>) -> Self {
        Self { sh }
    }
}

struct Updates {
    rx: UnboundedReceiver<DisplayUpdate>,
    sh: Arc<Shared>,
    g_id: u64,
}

/// ironrdp-server drops the updates receiver when the connection's client loop ends (disconnect,
/// preemption, deactivation-reactivation). That ends this connection's pipeline at once, which releases
/// every key and button the connection held. A newer connection has already moved the generation on, so
/// the exchange fails and its pipeline is left alone.
impl Drop for Updates {
    fn drop(&mut self) {
        if self
            .sh
            .generation
            .compare_exchange(self.g_id, self.g_id + 1, Relaxed, Relaxed)
            .is_ok()
        {
            info!(g_id = self.g_id, "connection ended: pipeline stops");
            self.sh.wake();
        }
    }
}

#[async_trait::async_trait]
impl RdpServerDisplayUpdates for Updates {
    async fn next_update(&mut self) -> ServerResult<Option<DisplayUpdate>> {
        Ok(self.rx.recv().await)
    }
}

#[async_trait::async_trait]
impl RdpServerDisplay for Desk {
    async fn size(&mut self) -> DesktopSize {
        let (width, height) = self.sh.x_size();
        DesktopSize { width, height }
    }

    async fn request_initial_size(&mut self, client: DesktopSize) -> DesktopSize {
        let asked = self.sh.clamp_size(u32::from(client.width), u32::from(client.height));
        *self.sh.client_size.lock().unwrap() = Some(asked);
        // A new connection starts at scale step 0, inside the road's maximum size.
        let (w, h) = target_size(asked, &self.sh.road().1, 0);
        let cur = self.sh.x_size();
        if cur != (w, h) {
            let display = self.sh.cfg.display.clone();
            let r = tokio::task::spawn_blocking(move || xrandr_resize(&display, w, h)).await;
            info!(
                ?client,
                w,
                h,
                ok = matches!(r, Ok(Ok(()))),
                "initial size: X screen resized to the client's"
            );
        }
        self.size().await
    }

    async fn updates(&mut self, ctx: DisplayContext) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
        let g_id = self.sh.generation.fetch_add(1, Relaxed) + 1;
        let (tx, rx) = unbounded_channel();
        let sh = Arc::clone(&self.sh);
        sh.force_idr.store(true, Relaxed);
        std::thread::Builder::new()
            .name(format!("pipeline-{g_id}"))
            .spawn(move || {
                // A failed pipeline (an X error) restarts while its connection lives, with a fresh IDR,
                // instead of leaving the picture frozen for the rest of the connection.
                while sh.generation.load(Relaxed) == g_id {
                    match pipeline(&sh, g_id, &ctx, &tx) {
                        Ok(()) => break,
                        Err(e) => {
                            warn!(%e, "pipeline failed; restarting in 500 ms");
                            sh.force_idr.store(true, Relaxed);
                            std::thread::sleep(Duration::from_millis(500));
                        }
                    }
                }
            })
            .expect("spawn pipeline");
        Ok(Box::new(Updates {
            rx,
            sh: Arc::clone(&self.sh),
            g_id,
        }))
    }

    fn request_layout(&mut self, layout: DisplayControlMonitorLayout) {
        let Some(m) = layout
            .monitors()
            .iter()
            .find(|m| m.is_primary())
            .or(layout.monitors().first())
        else {
            return;
        };
        let (w, h) = m.dimensions();
        let size = self.sh.clamp_size(w, h);
        info!(w, h, ?size, "layout request");
        *self.sh.client_size.lock().unwrap() = Some(size);
        *self.sh.pending_layout.lock().unwrap() = Some(size);
        self.sh.wake();
    }

    fn request_redraw(&mut self, _area: ironrdp_pdu::geometry::InclusiveRectangle) {
        self.sh.force_idr.store(true, Relaxed);
        self.sh.wake();
    }
}

impl Drop for Desk {
    fn drop(&mut self) {
        self.sh.generation.fetch_add(1, Relaxed);
    }
}

// ---------------------------------------------------------------------------------------------
// EGFX factory and handler
// ---------------------------------------------------------------------------------------------

pub struct GfxFactory {
    sh: Arc<Shared>,
}

impl GfxFactory {
    pub fn new(sh: Arc<Shared>) -> Self {
        Self { sh }
    }
}

impl ServerEventSender for GfxFactory {
    fn set_sender(&mut self, sender: UnboundedSender<ServerEvent>) {
        *self.sh.ev.lock().unwrap() = Some(sender);
    }
}

impl GfxServerFactory for GfxFactory {
    fn build_gfx_handler(&self, _ctx: GfxContext) -> Box<dyn GraphicsPipelineHandler> {
        Box::new(GfxHandler {
            sh: Arc::clone(&self.sh),
        })
    }
}

struct GfxHandler {
    sh: Arc<Shared>,
}

impl GraphicsPipelineHandler for GfxHandler {
    fn capabilities_advertise(&mut self, pdu: &CapabilitiesAdvertisePdu) {
        debug!(?pdu, "EGFX caps advertised");
    }

    fn on_ready(&mut self, negotiated: &CapabilitySet) {
        info!(?negotiated, "EGFX ready");
        self.sh.force_idr.store(true, Relaxed);
        self.sh.wake();
    }

    fn on_frame_ack(&mut self, frame_id: u32, _queue_depth: u32, _total_frames_decoded: u32) {
        self.sh.acks.lock().unwrap().push((frame_id, Instant::now()));
        self.sh.stats.frames_acked.fetch_add(1, Relaxed);
        self.sh.wake();
    }
}

// ---------------------------------------------------------------------------------------------
// The capture -> encode -> send loop
// ---------------------------------------------------------------------------------------------

const REFINE_DELAYS_MS: [u64; 2] = [150, 600];

fn send_egfx(sh: &Shared, server: &mut ironrdp_egfx::server::GraphicsPipelineServer) {
    let Some(channel_id) = server.channel_id() else {
        return;
    };
    let out = server.drain_output();
    if out.is_empty() {
        return;
    }
    match ironrdp_dvc::encode_dvc_messages(channel_id, out, ironrdp_svc::ChannelFlags::empty()) {
        Ok(messages) => {
            if let Some(ev) = sh.ev.lock().unwrap().as_ref() {
                let _ = ev.send(ServerEvent::Egfx(EgfxServerMessage::SendMessages { messages }));
            }
        }
        Err(e) => warn!(%e, "encode EGFX messages"),
    }
}

fn pipeline(
    sh: &Arc<Shared>,
    g_id: u64,
    ctx: &DisplayContext,
    tx: &UnboundedSender<DisplayUpdate>,
) -> anyhow::Result<()> {
    let cfg = &sh.cfg;
    let mut x = XCapture::new(&cfg.display)?;
    let gfx = ctx.gfx_handle.clone();
    let (road, bounds) = sh.road();
    let mut road_gen = sh.road_gen.load(Relaxed);
    let mut flow = Flow::new(road, bounds, Instant::now())
        .with_fixed(cfg.fixed_window, cfg.fixed_bitrate)
        .with_max_bpp(cfg.max_bpp);
    publish_road(sh, &flow);
    let mut enc: Option<H264> = None;
    let mut surface: Option<(u16, u16, u16)> = None;
    let mut damaged = true;
    let mut refine_idx = REFINE_DELAYS_MS.len();
    let mut last_change = Instant::now();
    let mut last_frame = Instant::now() - Duration::from_secs(1);
    let mut cursor_dirty = true;
    let mut last_idr = Instant::now();
    let mut recent: std::collections::VecDeque<Instant> = std::collections::VecDeque::new();
    let mut drain = [0u8; 64];
    sh.acks.lock().unwrap().clear();
    if let Ok(n) = x.release_all_input(&sh.held)
        && n > 0
    {
        info!(n, "released keys/buttons left down by the previous connection");
    }
    info!(g_id, egfx = gfx.is_some(), w = x.width, h = x.height, "pipeline start");

    while sh.generation.load(Relaxed) == g_id {
        let now = Instant::now();
        while (&sh.wake_rx).read(&mut drain).is_ok_and(|n| n > 0) {}
        for (fid, at) in sh.acks.lock().unwrap().drain(..) {
            flow.on_ack(fid, at);
        }
        flow.expire(now);

        // A road update moves the bounds at once; a smaller maximum size resizes the screen.
        let g = sh.road_gen.load(Relaxed);
        if g != road_gen {
            road_gen = g;
            let (road, bounds) = sh.road();
            flow.set_road(road, bounds, now);
            if let Some(e) = enc.as_mut() {
                e.set_bitrate(flow.bitrate_kbps());
            }
            sh.stats.road_changes.fetch_add(1, Relaxed);
            publish_road(sh, &flow);
            info!(road = road.as_str(), ?bounds, "road update");
            let client = *sh.client_size.lock().unwrap();
            if let Some(c) = client {
                *sh.pending_layout.lock().unwrap() = Some(c);
            }
        }
        // Down-scaling (spec §3.1 item 7): at min_kbps with < 10 fps for 5 s one step down, back up after 30 s.
        if let Some(step) = flow.scale(damaged, now) {
            info!(step, kbps = flow.bitrate_kbps(), "scale step");
            sh.stats.scale_step.store(step as u64, Relaxed);
            let client = *sh.client_size.lock().unwrap();
            let client = client.unwrap_or((x.width, x.height));
            *sh.pending_layout.lock().unwrap() = Some(client);
        }
        let layout = sh.pending_layout.lock().unwrap().take();
        let layout = layout.map(|c| target_size(c, &flow.bounds(), flow.scale_idx()));
        if let Some((w, h)) = layout
            && (w, h) != (x.width, x.height)
        {
            match xrandr_resize(&cfg.display, w, h) {
                // Re-read the size now, not at the ConfigureNotify: a grab of the old size on a smaller
                // screen fails.
                Ok(()) => {
                    if x.refresh_geometry()? {
                        info!(w = x.width, h = x.height, "X screen resized (layout request)");
                        damaged = true;
                    }
                }
                Err(e) => warn!(%e, "resize"),
            }
        }

        let ev = x.drain()?;
        if ev.resized && x.refresh_geometry()? {
            info!(w = x.width, h = x.height, "X screen resized");
            damaged = true;
        }
        if ev.damage {
            damaged = true;
            last_change = now;
            refine_idx = 0;
        }
        if ev.cursor || cursor_dirty {
            cursor_dirty = false;
            if let Ok(c) = x.cursor()
                && c.width > 0
                && c.height > 0
                && c.width <= 96
                && c.height <= 96
            {
                let _ = tx.send(DisplayUpdate::RGBAPointer(RGBAPointer {
                    cache_index: 0,
                    width: c.width,
                    height: c.height,
                    hot_x: c.hot_x,
                    hot_y: c.hot_y,
                    data: c.bgra_bottom_up,
                }));
            }
        }

        // No graphics pipeline: plain bitmap updates (the server encodes them), at most 10 per second.
        let Some(gfx) = gfx.as_ref() else {
            if damaged && now.duration_since(last_frame) >= Duration::from_millis(100) {
                x.damage_subtract()?;
                let (w, h) = (x.width, x.height);
                let Some(img) = x.capture()? else {
                    continue;
                };
                let data = img.to_vec();
                let _ = tx.send(DisplayUpdate::Bitmap(BitmapUpdate {
                    x: 0,
                    y: 0,
                    width: NonZeroU16::new(w).unwrap(),
                    height: NonZeroU16::new(h).unwrap(),
                    format: PixelFormat::BgrX32,
                    data: data.into(),
                    stride: NonZeroUsize::new(usize::from(w) * 4).unwrap(),
                }));
                damaged = false;
                last_frame = now;
            }
            x.flush()?;
            wait_fds(&[x.fd(), sh.wake_rx.as_raw_fd()], 100);
            continue;
        };

        // Surface management (creation, and resize through ResetGraphics).
        {
            let mut server = gfx.lock().unwrap();
            if !server.is_ready() {
                drop(server);
                x.flush()?;
                wait_fds(&[x.fd(), sh.wake_rx.as_raw_fd()], 50);
                continue;
            }
            // H.264 4:2:0 needs even sizes; an odd X screen (resized from inside the desktop) is coded
            // without its last column/row.
            let (w, h) = even_size(x.width, x.height);
            let need_new = !matches!(surface, Some((_, sw, sh_)) if (sw, sh_) == (w, h))
                || surface.is_none_or(|(id, _, _)| server.get_surface(id).is_none());
            if need_new {
                if surface.is_some() || server.surface_ids().next().is_some() {
                    server.resize(w, h);
                } else {
                    server.set_output_dimensions(w, h);
                }
                let id = server
                    .create_surface(w, h)
                    .ok_or_else(|| anyhow::anyhow!("create_surface"))?;
                server.map_surface_to_output(id, 0, 0);
                surface = Some((id, w, h));
                flow.reset_inflight();
                flow.set_picture(w, h);
                sh.force_idr.store(true, Relaxed);
                damaged = true;
                send_egfx(sh, &mut server);
                sh.stats.width.store(u64::from(w), Relaxed);
                sh.stats.height.store(u64::from(h), Relaxed);
                info!(id, w, h, "EGFX surface");
            }
            // pod-desk's own Flow is the gate; upstream's fixed 3-frame limit would reject frames we already encoded.
            server.set_max_frames_in_flight(256);
            if let Some(q) = server.qoe_snapshot() {
                sh.stats.client_decode_us.store(q.avg_decode_render_us as u64, Relaxed);
            }
        }

        let force_idr = sh.force_idr.load(Relaxed);
        let refine_due = refine_idx < REFINE_DELAYS_MS.len()
            && now.duration_since(last_change) >= Duration::from_millis(REFINE_DELAYS_MS[refine_idx]);
        let want = damaged || force_idr || refine_due;
        if !want {
            let timeout = if refine_idx < REFINE_DELAYS_MS.len() {
                let due = last_change + Duration::from_millis(REFINE_DELAYS_MS[refine_idx]);
                due.saturating_duration_since(now).as_millis() as i32 + 1
            } else {
                1000
            };
            x.flush()?;
            wait_fds(&[x.fd(), sh.wake_rx.as_raw_fd()], timeout);
            continue;
        }
        if ctx.display_suppressed.load(Relaxed) && surface.is_some() && !force_idr {
            x.flush()?;
            wait_fds(&[x.fd(), sh.wake_rx.as_raw_fd()], 200);
            continue;
        }
        // Frame and byte windows, then pacing (frame interval, the last frame's time at the cap rate, the
        // window spread over the RTT). Nothing is grabbed or encoded before the gate opens, so every
        // encoded frame is sent and the newest picture is the one coded.
        match flow.gate(now) {
            Gate::Go => {}
            Gate::Frames | Gate::Bytes => {
                sh.stats.waits_window.fetch_add(1, Relaxed);
                x.flush()?;
                wait_fds(&[sh.wake_rx.as_raw_fd()], 20);
                continue;
            }
            Gate::Pace(d) => {
                sh.stats.waits_pace.fetch_add(1, Relaxed);
                x.flush()?;
                wait_fds(&[sh.wake_rx.as_raw_fd()], d.as_millis() as i32 + 1);
                continue;
            }
        }

        // Capture the newest picture (damage re-armed first, so a change during the grab triggers again).
        if damaged {
            x.damage_subtract()?;
        }
        let t = Instant::now();
        // A capture of a changed screen returns None (geometry re-read): the next pass makes the new
        // surface first.
        let stride = u32::from(x.width) * 4;
        let (w, h) = even_size(x.width, x.height);
        let Some(img) = x.capture()? else {
            damaged = true;
            continue;
        };
        let capture_us = t.elapsed().as_micros() as u64;

        if enc.as_ref().is_none_or(|e| e.size() != (u32::from(w), u32::from(h))) {
            enc = Some(H264::new(
                u32::from(w),
                u32::from(h),
                flow.bitrate_kbps(),
                flow.bounds().fps_cap,
                cfg.threads,
                cfg.screen_content,
                cfg.rc_quality,
            )?);
        }
        let enc_ref = enc.as_mut().unwrap();
        if let Some(kbps) = flow.adjust(now) {
            enc_ref.set_bitrate(kbps);
        }
        // A periodic IDR only during sustained motion (>= 5 frames in the last second): the first change
        // after a pause (a key echo) stays a small P-frame.
        while recent
            .front()
            .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(1))
        {
            recent.pop_front();
        }
        let gop_due = cfg.gop_ms > 0
            && !sh.idr_on_request.load(Relaxed)
            && damaged
            && recent.len() >= 5
            && last_idr.elapsed() >= Duration::from_millis(cfg.gop_ms);
        let idr = sh.force_idr.swap(false, Relaxed) || gop_due;
        if idr {
            last_idr = now;
        }
        let (bits, convert_us, encode_us) = enc_ref.encode(img, stride, idr)?;
        let is_refine = !damaged && refine_due;
        damaged = false;
        if is_refine {
            refine_idx += 1;
        }
        last_frame = now;
        recent.push_back(now);
        if bits.is_empty() {
            continue;
        }
        let (sid, _, _) = surface.unwrap();
        let region = Avc420Region {
            left: 0,
            top: 0,
            right: w,
            bottom: h,
            quantization_parameter: 22,
            quality: 100,
        };
        let ts = (now.elapsed().as_millis() as u32).wrapping_add(g_id as u32);
        let mut server = gfx.lock().unwrap();
        match server.try_send_avc420_frame(sid, &bits, &[region], ts) {
            Ok(fid) => {
                flow.on_sent(fid, bits.len(), Instant::now());
                // The per-frame byte budget (spec §3.1): measured here; enforcing it in the encoder
                // (IDR slices, max frame size) is the M3 phase 2 part.
                if idr && bits.len() > flow.idr_budget(now) {
                    sh.stats.idr_over_budget.fetch_add(1, Relaxed);
                } else if !idr && bits.len() > 2 * flow.frame_budget(now) {
                    sh.stats.frames_over_budget.fetch_add(1, Relaxed);
                }
                send_egfx(sh, &mut server);
                drop(server);
                let s = &sh.stats;
                s.frames_sent.fetch_add(1, Relaxed);
                s.bytes_sent.fetch_add(bits.len() as u64, Relaxed);
                s.capture_us_total.fetch_add(capture_us, Relaxed);
                s.convert_us_total.fetch_add(convert_us, Relaxed);
                s.encode_us_total.fetch_add(encode_us, Relaxed);
                if idr {
                    s.idr_frames.fetch_add(1, Relaxed);
                }
                if is_refine {
                    s.refine_frames.fetch_add(1, Relaxed);
                }
                s.inflight.store(flow.inflight() as u64, Relaxed);
                s.window.store(u64::from(flow.window_frames(Instant::now())), Relaxed);
                s.srtt_us.store((flow.srtt_ms() * 1000.0) as u64, Relaxed);
                s.min_rtt_us.store((flow.min_rtt_ms() * 1000.0) as u64, Relaxed);
                s.bitrate_kbps.store(u64::from(flow.bitrate_kbps()), Relaxed);
            }
            Err(e) => {
                // The encoded picture was not sent: the next one must not reference it.
                warn!(?e, "frame not accepted, next frame is an IDR");
                sh.force_idr.store(true, Relaxed);
            }
        }
    }
    let released = x.release_all_input(&sh.held).unwrap_or(0);
    info!(g_id, released, "pipeline stop");
    Ok(())
}

fn publish_road(sh: &Shared, flow: &Flow) {
    *sh.stats.road.lock().unwrap() = flow.road().as_str().to_string();
    sh.stats.cap_kbps.store(u64::from(flow.bounds().cap_kbps), Relaxed);
    sh.stats.scale_step.store(flow.scale_idx() as u64, Relaxed);
}

/// The largest even size inside (w, h): H.264 4:2:0 needs even dimensions.
fn even_size(w: u16, h: u16) -> (u16, u16) {
    (w & !1, h & !1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn even_sizes() {
        assert_eq!(even_size(1920, 1080), (1920, 1080));
        assert_eq!(even_size(1365, 767), (1364, 766));
    }
}
