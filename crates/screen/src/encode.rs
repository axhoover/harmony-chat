//! The INTER-FRAME H.264 encoder: a [`RawFrame`] in, Annex-B NAL bytes out, encoded as a
//! GOP — a periodic IDR keyframe every [`Self::idr_interval`] frames with P-frame deltas
//! between (milestone screen-deltas, M2).
//!
//! Inter-frame coding replaces M1's all-intra forcing: deltas are far cheaper on the wire
//! (the per-frame residual of a mostly-static screen is small), at the cost of a reference
//! chain — a P-frame is undecodable without its predecessors back to the last IDR. Two
//! mechanisms keep that safe: (a) a PERIODIC IDR (every `2 * fps` frames ≈ 2 s) so a
//! receiver that lost a reference or joined mid-GOP re-syncs within ~2 s; (b) media-core's
//! IN-ORDER, drop-to-keyframe screen delivery (it no longer keeps only the latest frame).
//! [`EncodedFrame::keyframe`] now reports the encoder's REAL per-frame IDR flag (true on
//! IDR, false on P) instead of a constant — the muxer and the wire `keyframe` bit ride it.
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
    /// actual cadence is driven by the runner's capture ticker; this sizes the
    /// bitrate budget per frame AND the IDR period (`2 * fps` frames ≈ 2 s).
    pub fps: u32,
    /// Target average bitrate (bits/sec). Rate control keeps the GOP's average within
    /// budget; each fragment stays well under the carrier's ~1 MB/frame cap.
    pub bitrate_bps: u32,
}

impl EncodeConfig {
    /// Frames between IDR keyframes (the GOP length): `2 * fps`, i.e. a periodic keyframe
    /// roughly every 2 seconds. This is the loss-/join-recovery window — a receiver that
    /// lost a reference or joined mid-GOP re-syncs at the next IDR, ≤ ~2 s. Clamped to
    /// `>= 1` so a 0-fps config still produces an all-intra stream rather than dividing by
    /// zero in the encoder.
    pub fn idr_interval(&self) -> u32 {
        self.fps.saturating_mul(2).max(1)
    }
}

impl Default for EncodeConfig {
    fn default() -> Self {
        // 30 fps, 4.5 Mbps (milestone screen-hwencode): the 1080p30 default. With
        // inter-frame coding a mostly-static screen's per-frame residual is tiny, so each
        // P-frame fragment lands far under the ~1 MB single-frame carrier cap; the average
        // bitrate keeps even a 1080p IDR comfortably under it (rate-control budget). The
        // smooth-but-bandwidth-heavy 1080p60 step + adaptive bitrate are next (DEFERRED.md
        // #84/#85).
        Self {
            fps: 30,
            bitrate_bps: 4_500_000,
        }
    }
}

/// One encoded frame: raw Annex-B bytes (start-code-delimited NAL units, including the
/// SPS/PPS that precede each IDR) plus whether the encoder marked it a keyframe.
pub struct EncodedFrame {
    /// Annex-B bitstream for this single frame.
    pub annexb: Vec<u8>,
    /// The encoder's REAL per-frame flag: true on an IDR/I keyframe, false on a P-frame.
    /// Drives the muxer (init-at-keyframe) and the wire `keyframe` bit end-to-end.
    pub keyframe: bool,
}

/// The encoder backend seam (milestone screen-hwencode): a [`RawFrame`] in, an
/// [`EncodedFrame`] (Annex-B + the real per-frame keyframe flag) out. ALL backends emit
/// Annex-B with SPS+PPS inline immediately before each IDR, so the [`crate::Fmp4Muxer`]
/// consumes any backend's output unchanged. Two backends implement it: the software
/// [`H264Encoder`] (OpenH264, cross-platform) and the macOS [`crate::VideoToolboxEncoder`]
/// (VideoToolbox hardware). `Send` so the runner can move the chosen backend onto its
/// per-share encode worker thread; a backend is stateful (the P-frame reference chain) and
/// is therefore used from exactly ONE thread at a time.
pub trait H264Encode: Send {
    /// Encode one frame as part of the GOP. The backend decides IDR vs P from the configured
    /// [`EncodeConfig::idr_interval`] (the first frame and every period boundary are IDR).
    /// Returns the frame's Annex-B bytes and the REAL per-frame keyframe flag; an empty
    /// `annexb` means the frame produced no output (rate control / encoder skip) and the
    /// caller sends nothing.
    fn encode(&mut self, frame: &RawFrame) -> Result<EncodedFrame, ScreenError>;

    /// The current tunables ([`Self::set_bitrate`] changes the bitrate).
    fn config(&self) -> EncodeConfig;

    /// Make the NEXT encoded frame an IDR keyframe, out of the periodic cadence: a new
    /// viewer then starts decoding at once instead of waiting up to a GOP (~2 s).
    fn force_keyframe(&mut self) -> Result<(), ScreenError>;

    /// Change the target average bitrate (bits/s) from the next frame on, keeping the
    /// share going (the adaptive-quality loop lowers it when upload is tight and raises
    /// it again once the links are clear). A backend that cannot retune a live session
    /// may restart its stream with an IDR.
    fn set_bitrate(&mut self, bitrate_bps: u32) -> Result<(), ScreenError>;
}

/// An inter-frame H.264 encoder over OpenH264 — the SOFTWARE backend (cross-platform, and
/// the macOS fallback when VideoToolbox is unavailable). One per share session (Opus-style:
/// the encoder is stateful — the P-frame reference chain carries between calls to
/// [`Self::encode`], reset only at each periodic IDR).
pub struct H264Encoder {
    inner: Encoder,
    cfg: EncodeConfig,
}

impl H264Encoder {
    /// Build the encoder. `cfg` sizes rate control; the frame dimensions are taken from
    /// each [`RawFrame`] at [`Self::encode`] time (OpenH264 re-inits on a size change).
    pub fn new(cfg: EncodeConfig) -> Result<Self, ScreenError> {
        Ok(Self {
            inner: Self::build(cfg)?,
            cfg,
        })
    }

    /// One OpenH264 encoder for `cfg`.
    fn build(cfg: EncodeConfig) -> Result<Encoder, ScreenError> {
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
            // Level 5.1 covers every frame the capture sends (up to 3840x2160, see
            // `scale::MAX_LONG_SIDE`); 4.0 stopped at about 2048x1024.
            .level(Level::Level_5_1)
            // Never DROP a frame to hold the bitrate: with frame skipping on, fast motion
            // (a game, a video) made rate control throw most frames away (in a test, 33 of
            // 40), so the share fell to a few frames per second. Without it a busy frame is
            // coded coarser instead, and the adaptive bitrate loop answers a link that
            // cannot keep up.
            .skip_frames(false)
            // Repeat SPS/PPS with each IDR (constant ids) so the init segment can always
            // be (re)built from ANY keyframe's parameter sets — the loss-/join-recovery
            // path: every periodic IDR re-emits the SPS/PPS the muxer needs to re-init.
            .sps_pps_strategy(SpsPpsStrategy::ConstantId)
            // GOP = `2 * fps` frames: a periodic IDR ≈ every 2 s, P-frames between. This
            // is the inter-frame cadence (M2); the per-frame `force_intra_frame` is gone.
            .intra_frame_period(IntraFramePeriod::from_num_frames(cfg.idr_interval()));
        Encoder::with_api_config(OpenH264API::from_source(), config)
            .map_err(|e| ScreenError::Encode(e.to_string()))
    }
}

impl H264Encode for H264Encoder {
    fn config(&self) -> EncodeConfig {
        self.cfg
    }

    fn force_keyframe(&mut self) -> Result<(), ScreenError> {
        self.inner.force_intra_frame();
        Ok(())
    }

    /// The safe OpenH264 binding has no live rate change, so this builds a fresh encoder
    /// at the new rate; its first frame is an IDR carrying the same SPS/PPS (same size,
    /// profile and level), so viewers decode straight through the switch.
    fn set_bitrate(&mut self, bitrate_bps: u32) -> Result<(), ScreenError> {
        if bitrate_bps == self.cfg.bitrate_bps {
            return Ok(());
        }
        let cfg = EncodeConfig {
            bitrate_bps,
            ..self.cfg
        };
        self.inner = Self::build(cfg)?;
        self.cfg = cfg;
        Ok(())
    }

    /// Encode one frame as part of the GOP — the encoder itself decides IDR vs P from the
    /// configured [`EncodeConfig::idr_interval`] (the first frame and every period boundary
    /// are IDR; the rest are P-frames). Returns the frame's Annex-B bytes and the REAL
    /// per-frame keyframe flag. A `Skip` frame (rate control dropped it) yields empty
    /// `annexb`; the caller skips sending it.
    fn encode(&mut self, frame: &RawFrame) -> Result<EncodedFrame, ScreenError> {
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::frame::{PixelFormat, RawFrame};

    /// A mostly-static frame (dark background + a small bright square that nudges along)
    /// so the inter-frame residual is small — the encoder reliably prefers P-frames and
    /// the GOP cadence is clean (no scene-change IDRs to perturb the test).
    fn moving_frame(w: u32, h: u32, t: u32) -> RawFrame {
        let mut data = vec![16u8; (w * h * 4) as usize];
        for px in data.chunks_mut(4) {
            px[3] = 255; // opaque
        }
        let sq = 8u32;
        let bx = (t * 2) % w.saturating_sub(sq).max(1);
        for y in 4..4 + sq {
            for x in bx..bx + sq {
                let i = ((y * w + x) * 4) as usize;
                if i + 3 < data.len() {
                    data[i] = 240;
                    data[i + 1] = 240;
                    data[i + 2] = 240;
                    data[i + 3] = 255;
                }
            }
        }
        RawFrame::new(w, h, PixelFormat::Rgba, data).expect("frame")
    }

    /// The headline cadence guarantee (milestone screen-deltas): the encoder emits a
    /// PERIODIC IDR every `2 * fps` frames with P-frame deltas between — NOT all-intra, and
    /// NOT every-frame IDR. Asserted on a synthetic moving pattern so real deltas exist.
    #[test]
    fn periodic_idr_cadence_with_p_frames_between() {
        let fps = 12u32;
        let cfg = EncodeConfig {
            fps,
            bitrate_bps: 2_500_000,
        };
        let period = cfg.idr_interval() as usize; // 24
        assert_eq!(period, 24);

        let (w, h) = (160u32, 120u32);
        let mut enc = H264Encoder::new(cfg).expect("encoder");
        let mut flags = Vec::new();
        for t in 0..(period * 2 + 1) {
            let frame = moving_frame(w, h, t as u32);
            let e = enc.encode(&frame).expect("encode");
            if e.annexb.is_empty() {
                continue; // rate control skipped (not expected at this size)
            }
            flags.push(e.keyframe);
        }
        assert!(
            flags.len() > period,
            "produced a full GOP-plus: {}",
            flags.len()
        );

        let kf_idx: Vec<usize> = flags
            .iter()
            .enumerate()
            .filter(|(_, k)| **k)
            .map(|(i, _)| i)
            .collect();
        // A fresh stream always opens with an IDR (it must self-initialize the decoder).
        assert_eq!(
            kf_idx.first(),
            Some(&0),
            "stream starts with an IDR: {kf_idx:?}"
        );
        // There ARE P-frames between IDRs (the whole point of inter-frame coding).
        assert!(
            flags[1..period].iter().any(|k| !k),
            "P-frames appear between IDRs: {flags:?}"
        );
        // The IDR is PERIODIC at ≈ 2*fps (not every frame): the next keyframe lands one
        // GOP later (±1 to tolerate the encoder's internal IDR counting).
        assert!(kf_idx.len() >= 2, "an IDR recurs periodically: {kf_idx:?}");
        let second = kf_idx[1];
        assert!(
            (period - 1..=period + 1).contains(&second),
            "IDR period ≈ 2*fps: {kf_idx:?}"
        );
    }

    /// A frame of fast, detailed motion: every pixel changes from one frame to the next.
    fn busy_frame(w: u32, h: u32, t: u32) -> RawFrame {
        let mut data = vec![0u8; (w * h * 4) as usize];
        let mut seed = t.wrapping_mul(2_654_435_761).wrapping_add(1);
        for px in data.chunks_mut(4) {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            px[0] = (seed >> 24) as u8;
            px[1] = (seed >> 16) as u8;
            px[2] = (seed >> 8) as u8;
            px[3] = 255;
        }
        RawFrame::new(w, h, PixelFormat::Bgra, data).expect("frame")
    }

    /// Alex's game share (2026-12-29) fell to a few frames per second: under fast motion
    /// rate control SKIPPED most frames. Every frame must come out, however busy.
    #[test]
    fn a_busy_share_keeps_every_frame() {
        let cfg = EncodeConfig {
            fps: 30,
            bitrate_bps: 1_500_000,
        };
        let mut enc = H264Encoder::new(cfg).expect("encoder");
        for t in 0..30 {
            let e = enc.encode(&busy_frame(320, 240, t)).expect("encode");
            assert!(!e.annexb.is_empty(), "frame {t} was skipped");
        }
    }

    /// A forced keyframe lands on the very next frame, mid-GOP; a bitrate change keeps
    /// the stream going (the rebuilt encoder opens on an IDR) and reports the new rate.
    #[test]
    fn force_keyframe_and_set_bitrate_mid_stream() {
        let cfg = EncodeConfig {
            fps: 12,
            bitrate_bps: 2_500_000,
        };
        let (w, h) = (160u32, 120u32);
        let mut enc = H264Encoder::new(cfg).expect("encoder");
        let mut t = 0u32;
        let mut next = |enc: &mut H264Encoder| loop {
            let e = enc.encode(&moving_frame(w, h, t)).expect("encode");
            t += 1;
            if !e.annexb.is_empty() {
                return e.keyframe;
            }
        };
        assert!(next(&mut enc), "opens on an IDR");
        for _ in 0..4 {
            assert!(!next(&mut enc), "P-frames inside the GOP");
        }
        enc.force_keyframe().expect("force");
        assert!(next(&mut enc), "the forced frame is an IDR");
        assert!(!next(&mut enc), "then deltas again");

        enc.set_bitrate(800_000).expect("retune");
        assert_eq!(enc.config().bitrate_bps, 800_000);
        assert_eq!(enc.config().fps, 12);
        assert!(next(&mut enc), "the retuned stream restarts on an IDR");
        assert!(!next(&mut enc));
    }
}
