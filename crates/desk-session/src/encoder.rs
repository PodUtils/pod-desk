//! BGRX -> I420 (BT.709 full range, as MS-RDPEGFX AVC420 specifies) -> OpenH264, low-latency settings.

use std::time::Instant;

use anyhow::Context as _;
use openh264::OpenH264API;
use openh264::encoder::{
    BitRate, Complexity, Encoder, EncoderConfig, FrameRate, IntraFramePeriod, RateControlMode, UsageType, VuiConfig,
};
use openh264::formats::YUVSlices;
use yuv::{YuvChromaSubsampling, YuvConversionMode, YuvPlanarImageMut, YuvRange, YuvStandardMatrix};

pub struct H264 {
    enc: Encoder,
    yuv: YuvPlanarImageMut<'static, u8>,
    width: u32,
    height: u32,
    t0: Instant,
    pub bitrate_kbps: u32,
}

impl H264 {
    pub fn new(
        width: u32,
        height: u32,
        bitrate_kbps: u32,
        fps: u32,
        threads: u16,
        screen: bool,
        quality: bool,
    ) -> anyhow::Result<Self> {
        let config = EncoderConfig::new()
            .bitrate(BitRate::from_bps(bitrate_kbps * 1000))
            .max_frame_rate(FrameRate::from_hz(fps as f32))
            .usage_type(if screen {
                UsageType::ScreenContentRealTime
            } else {
                UsageType::CameraVideoRealTime
            })
            .rate_control_mode(if quality {
                RateControlMode::Quality
            } else {
                RateControlMode::Bitrate
            })
            .skip_frames(false)
            .complexity(Complexity::Low)
            .num_threads(threads)
            .intra_frame_period(IntraFramePeriod::from_num_frames(0))
            .scene_change_detect(false)
            .vui(VuiConfig::bt709().full_range(true));
        let enc = Encoder::with_api_config(OpenH264API::from_source(), config).context("OpenH264 encoder")?;
        Ok(Self {
            enc,
            yuv: YuvPlanarImageMut::alloc(width, height, YuvChromaSubsampling::Yuv420),
            width,
            height,
            t0: Instant::now(),
            bitrate_kbps,
        })
    }

    pub fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    pub fn set_bitrate(&mut self, kbps: u32) {
        if kbps == self.bitrate_kbps {
            return;
        }
        self.bitrate_kbps = kbps;
        let mut info = openh264_sys2::SBitrateInfo {
            iLayer: openh264_sys2::SPATIAL_LAYER_ALL,
            iBitrate: (kbps * 1000) as i32,
        };
        // SAFETY: SetOption(ENCODER_OPTION_BITRATE) reads one SBitrateInfo during the call.
        unsafe {
            let api = self.enc.raw_api();
            api.set_option(openh264_sys2::ENCODER_OPTION_BITRATE, (&raw mut info).cast());
        }
    }

    /// Returns (Annex B bitstream, convert µs, encode µs).
    pub fn encode(&mut self, bgrx: &[u8], stride: u32, force_idr: bool) -> anyhow::Result<(Vec<u8>, u64, u64)> {
        let t = Instant::now();
        yuv::bgra_to_yuv420(
            &mut self.yuv,
            bgrx,
            stride,
            YuvRange::Full,
            YuvStandardMatrix::Bt709,
            YuvConversionMode::Balanced,
        )
        .map_err(|e| anyhow::anyhow!("yuv: {e:?}"))?;
        let convert_us = t.elapsed().as_micros() as u64;
        let t = Instant::now();
        if force_idr {
            self.enc.force_intra_frame();
        }
        let src = YUVSlices::new(
            (
                self.yuv.y_plane.borrow(),
                self.yuv.u_plane.borrow(),
                self.yuv.v_plane.borrow(),
            ),
            (self.width as usize, self.height as usize),
            (
                self.yuv.y_stride as usize,
                self.yuv.u_stride as usize,
                self.yuv.v_stride as usize,
            ),
        );
        let ts = openh264::Timestamp::from_millis(self.t0.elapsed().as_millis() as u64);
        let out = self.enc.encode_at(&src, ts).context("encode")?.to_vec();
        Ok((out, convert_us, t.elapsed().as_micros() as u64))
    }
}
