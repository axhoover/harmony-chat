//! The ALL-INTRA H.264 encoder: a [`RawFrame`] in, Annex-B NAL bytes out, with EVERY
//! frame forced to be an independently-decodable IDR keyframe.
//!
//! All-intra is the M1 contract (milestone screen-share): it keeps media-core's
//! "latest complete frame" screen policy correct (a dropped frame just skips — no
//! reference chain to break) and lets every wire frame self-initialize the receiver's
//! decoder. Inter-frame deltas + the keyframe-on-loss handshake are M2 (`screen-deltas`).
//!
//! No `openh264` type appears on this module's public surface — errors flatten to
//! [`ScreenError::Encode`], output is plain bytes.

use openh264::encoder::{
    BitRate, Encoder, EncoderConfig, FrameRate, FrameType, IntraFramePeriod, Level, Profile,
    RateControlMode, SpsPpsStrategy, UsageType,
};
use openh264::formats::{BgraSliceU8, RgbaSliceU8, YUVBuffer};
use openh264::OpenH264API;

use crate::error::ScreenError;
use crate::frame::{PixelFormat, RawFrame};

/// Tunables for the screen encoder, fixed for an encoder's lifetime.
#[derive(Clone, Copy, Debug)]
pub struct EncodeConfig {
    /// Target frame rate hint fed to the encoder's rate control (frames/sec). The
    /// actual cadence is driven by the runner's capture ticker; this just sizes the
    /// bitrate budget per frame.
    pub fps: u32,
    /// Target average bitrate (bits/sec). Rate control keeps each all-intra frame
    /// bounded well under the carrier's ~1 MB/frame cap regardless of resolution.
    pub bitrate_bps: u32,
}

impl Default for EncodeConfig {
    fn default() -> Self {
        // 12 fps, 2.5 Mbps: comfortably under the ~1 MB single-frame carrier cap at
        // 1080p all-intra (a full-detail intra frame lands well below that budget), and
        // smooth enough for a shared screen.
        Self {
            fps: 12,
            bitrate_bps: 2_500_000,
        }
    }
}

/// One encoded frame: raw Annex-B bytes (start-code-delimited NAL units, including the
/// SPS/PPS that precede each IDR) plus whether the encoder marked it a keyframe.
pub struct EncodedFrame {
    /// Annex-B bitstream for this single frame.
    pub annexb: Vec<u8>,
    /// True when the encoder emitted an IDR/I frame. Always true in all-intra mode.
    pub keyframe: bool,
}

/// An all-intra H.264 encoder over OpenH264. One per share session (Opus-style: the
/// encoder is stateful, though all-intra means no inter-frame state actually carries).
pub struct H264Encoder {
    inner: Encoder,
    cfg: EncodeConfig,
}

impl H264Encoder {
    /// Build the encoder. `cfg` sizes rate control; the frame dimensions are taken from
    /// each [`RawFrame`] at [`Self::encode`] time (OpenH264 re-inits on a size change).
    pub fn new(cfg: EncodeConfig) -> Result<Self, ScreenError> {
        let config = EncoderConfig::new()
            // Screen content (sharp text/UI) rather than camera video.
            .usage_type(UsageType::ScreenContentRealTime)
            // Cap the average bitrate so an intra frame stays under the carrier cap.
            .rate_control_mode(RateControlMode::Bitrate)
            .bitrate(BitRate::from_bps(cfg.bitrate_bps))
            .max_frame_rate(FrameRate::from_hz(cfg.fps.max(1) as f32))
            // Constrained Baseline keeps the decoder requirements minimal; the gate-zero
            // spike confirmed WKWebView decodes `avc1.42*` (and higher) via MSE.
            .profile(Profile::Baseline)
            .level(Level::Level_4_0)
            // Repeat SPS/PPS with each IDR (constant ids) so the init segment can always
            // be (re)built from any frame's parameter sets.
            .sps_pps_strategy(SpsPpsStrategy::ConstantId)
            // GOP of 1 => every frame is an IDR. Belt-and-suspenders with the per-frame
            // `force_intra_frame` below.
            .intra_frame_period(IntraFramePeriod::from_num_frames(1));
        let inner = Encoder::with_api_config(OpenH264API::from_source(), config)
            .map_err(|e| ScreenError::Encode(e.to_string()))?;
        Ok(Self { inner, cfg })
    }

    /// The configured tunables.
    pub fn config(&self) -> EncodeConfig {
        self.cfg
    }

    /// Encode one frame, forcing it to be an IDR keyframe (all-intra). Returns the
    /// frame's Annex-B bytes. A `Skip` frame (rate control dropped it) yields empty
    /// `annexb`; the caller skips sending it.
    pub fn encode(&mut self, frame: &RawFrame) -> Result<EncodedFrame, ScreenError> {
        // Force the next frame to IDR so the stream is genuinely all-intra (no deltas).
        self.inner.force_intra_frame();
        let (w, h) = (frame.width as usize, frame.height as usize);
        // RGBA/BGRA -> YUV420 (the encoder's input format). openh264 has a source
        // adapter for each byte order, so no swizzle copy is needed.
        let yuv = match frame.format {
            PixelFormat::Rgba => YUVBuffer::from_rgb_source(RgbaSliceU8::new(&frame.data, (w, h))),
            PixelFormat::Bgra => YUVBuffer::from_rgb_source(BgraSliceU8::new(&frame.data, (w, h))),
        };
        let bitstream = self
            .inner
            .encode(&yuv)
            .map_err(|e| ScreenError::Encode(e.to_string()))?;
        let keyframe = matches!(bitstream.frame_type(), FrameType::IDR | FrameType::I);
        Ok(EncodedFrame {
            annexb: bitstream.to_vec(),
            keyframe,
        })
    }
}
