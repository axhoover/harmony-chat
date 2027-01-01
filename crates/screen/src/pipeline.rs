//! The sender-side pipeline: one captured [`RawFrame`] → one MSE-appendable fMP4 segment.
//! Ties the inter-frame [`H264Encoder`] to the [`Fmp4Muxer`]. This is what the runner's
//! screen-share loop drives: pull a frame, `encode`, `send_media` the bytes WITH the real
//! per-frame keyframe flag (a keyframe segment carries the init; a P-frame is a fragment).

use crate::encode::{EncodeConfig, H264Encode, H264Encoder};
use crate::error::ScreenError;
use crate::frame::RawFrame;
use crate::mux::Fmp4Muxer;

/// One encoded screen segment: the fMP4 bytes plus whether this frame is a keyframe (IDR).
/// The keyframe flag rides the wire `send_media(.., keyframe)` bit end-to-end and tells a
/// viewer this segment self-initializes — so the runner passes the encoder's REAL flag,
/// no longer a constant.
pub struct EncodedSegment {
    /// True on an IDR keyframe (the segment carries the init: `ftyp+moov+moof+mdat`);
    /// false on a P-frame (a `moof+mdat` media fragment).
    pub keyframe: bool,
    /// The MSE-appendable fMP4 segment bytes.
    pub bytes: Vec<u8>,
}

/// Owns the H.264 encoder backend + fMP4 muxer for one screen-share session at a fixed
/// resolution. The encoder is a [`H264Encode`] trait object so the muxer + the rest of the
/// pipeline are backend-agnostic: the HARDWARE encoder is selected when available
/// ([`crate::VideoToolboxEncoder`] on macOS, Media Foundation on Windows), software OpenH264
/// otherwise. A hardware encoder that fails mid-share is replaced by the software one for
/// the rest of the share (a driver reset, a GPU taken by a game), never ending the share.
pub struct ScreenEncoder {
    encoder: Box<dyn H264Encode>,
    muxer: Fmp4Muxer,
    /// The frame size the encoder and muxer are built for.
    width: u32,
    height: u32,
    /// The current backend is a hardware one (so a failure falls back to software).
    hardware: bool,
    /// A hardware encoder failed in this share: use software from now on, also after a
    /// size change.
    software_only: bool,
}

impl ScreenEncoder {
    /// Build the pipeline for `width`x`height` frames (the capture's dimensions) with the
    /// given encode tunables. Dimensions must be even. Selects the encoder backend:
    /// hardware [`crate::VideoToolboxEncoder`] on macOS when it initializes, falling back to
    /// the software [`H264Encoder`] (OpenH264); always OpenH264 on other platforms. Both
    /// emit the SAME Annex-B contract, so the muxer is built identically regardless.
    pub fn new(width: u32, height: u32, cfg: EncodeConfig) -> Result<Self, ScreenError> {
        let (encoder, hardware) = select_encoder(width, height, cfg)?;
        Ok(Self::with_encoder(encoder, hardware, width, height, cfg))
    }

    fn with_encoder(
        encoder: Box<dyn H264Encode>,
        hardware: bool,
        width: u32,
        height: u32,
        cfg: EncodeConfig,
    ) -> Self {
        Self {
            encoder,
            muxer: Fmp4Muxer::new(width, height, cfg.fps),
            width,
            height,
            hardware,
            software_only: false,
        }
    }

    /// Replace the encoder with software OpenH264 at the same size and settings, with a
    /// new muxer: the software stream opens on an IDR whose init the viewer takes as a new
    /// stream.
    fn fall_back_to_software(&mut self) -> Result<(), ScreenError> {
        let cfg = self.encoder.config();
        self.encoder = Box::new(H264Encoder::new(cfg)?);
        self.muxer = Fmp4Muxer::new(self.width, self.height, cfg.fps);
        self.hardware = false;
        self.software_only = true;
        Ok(())
    }

    /// The frame size the stream is currently encoded at.
    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// Make the next encoded frame a keyframe (a new viewer starts at once).
    pub fn force_keyframe(&mut self) -> Result<(), ScreenError> {
        self.encoder.force_keyframe()
    }

    /// Retune the target bitrate (bits/s) from the next frame on (adaptive quality).
    pub fn set_bitrate(&mut self, bitrate_bps: u32) -> Result<(), ScreenError> {
        self.encoder.set_bitrate(bitrate_bps)
    }

    /// The encoder's current target bitrate (bits/s).
    pub fn bitrate(&self) -> u32 {
        self.encoder.config().bitrate_bps
    }

    /// Encode one frame to an fMP4 segment ready to `send_media` and feed straight to a
    /// `SourceBuffer`: a keyframe yields a self-contained `ftyp+moov+moof+mdat`, a P-frame a
    /// `moof+mdat` fragment ([`EncodedSegment::keyframe`] says which). Returns `Ok(None)`
    /// when the encoder skipped the frame (rate control produced no bytes) — send nothing.
    pub fn encode_frame(
        &mut self,
        frame: &RawFrame,
    ) -> Result<Option<EncodedSegment>, ScreenError> {
        // The source changed size (a shared window was resized): restart the stream at the
        // new size instead of stretching the picture into the old one. The new encoder
        // opens on an IDR and the new muxer puts the new size in that keyframe's init,
        // which the viewer appends as a new init (`SCREEN_MANAGER_JS`).
        if (frame.width, frame.height) != (self.width, self.height) {
            let cfg = self.encoder.config();
            if self.software_only {
                *self = Self::with_encoder(
                    Box::new(H264Encoder::new(cfg)?),
                    false,
                    frame.width,
                    frame.height,
                    cfg,
                );
                self.software_only = true;
            } else {
                *self = Self::new(frame.width, frame.height, cfg)?;
            }
        }
        let encoded = match self.encoder.encode(frame) {
            Ok(encoded) => encoded,
            Err(e) if self.hardware => {
                tracing::warn!(error = %e, "screen encode: hardware encoder failed, using software openh264");
                self.fall_back_to_software()?;
                self.encoder.encode(frame)?
            }
            Err(e) => return Err(e),
        };
        if encoded.annexb.is_empty() {
            return Ok(None);
        }
        let bytes = self.muxer.segment(&encoded.annexb, encoded.keyframe)?;
        Ok(Some(EncodedSegment {
            keyframe: encoded.keyframe,
            bytes,
        }))
    }
}

/// An encoder backend and whether it is a hardware one.
type Backend = (Box<dyn H264Encode>, bool);

/// Pick the encoder backend for a share. On macOS prefer the VideoToolbox HARDWARE encoder;
/// if it cannot be created (older OS / no encoder available / a dimension VT rejects) fall
/// back to the software OpenH264 [`H264Encoder`]. Off macOS always OpenH264. The chosen
/// backend is logged so the live-check can confirm which path is active.
#[cfg(target_os = "macos")]
fn select_encoder(width: u32, height: u32, cfg: EncodeConfig) -> Result<Backend, ScreenError> {
    match crate::encode_vt::VideoToolboxEncoder::new(width, height, cfg) {
        Ok(enc) => {
            tracing::info!(
                width,
                height,
                fps = cfg.fps,
                "screen encode: VideoToolbox HW"
            );
            Ok((Box::new(enc), true))
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "screen encode: software openh264 (VideoToolbox unavailable)"
            );
            Ok((Box::new(H264Encoder::new(cfg)?), false))
        }
    }
}

/// On Windows prefer a Media Foundation HARDWARE encoder (NVENC / AMF / Quick Sync through
/// the driver's MFT), falling back to software OpenH264 when none opens.
#[cfg(target_os = "windows")]
fn select_encoder(width: u32, height: u32, cfg: EncodeConfig) -> Result<Backend, ScreenError> {
    match crate::encode_mf::MfEncoder::new(width, height, cfg) {
        Ok(enc) => Ok((Box::new(enc), true)),
        Err(e) => {
            tracing::warn!(
                error = %e,
                "screen encode: software openh264 (no Media Foundation hardware encoder)"
            );
            Ok((Box::new(H264Encoder::new(cfg)?), false))
        }
    }
}

/// On Linux the only backend is software OpenH264 (VAAPI is deferred; DEFERRED.md).
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn select_encoder(_width: u32, _height: u32, cfg: EncodeConfig) -> Result<Backend, ScreenError> {
    Ok((Box::new(H264Encoder::new(cfg)?), false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::{ScreenCapture, SyntheticScreenCapture};

    /// Walk top-level boxes of an fMP4 segment as `(fourcc, size)`.
    fn boxes(data: &[u8]) -> Vec<[u8; 4]> {
        let mut out = Vec::new();
        let mut off = 0;
        while off + 8 <= data.len() {
            let size = u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
                as usize;
            let mut fourcc = [0u8; 4];
            fourcc.copy_from_slice(&data[off + 4..off + 8]);
            out.push(fourcc);
            if size < 8 || off + size > data.len() {
                break;
            }
            off += size;
        }
        out
    }

    /// Acceptance (inter-frame, M2): the synthetic source -> encode -> mux pipeline yields a
    /// first KEYFRAME segment carrying the init (`ftyp+moov+moof+mdat`) and later P-frame
    /// FRAGMENTS (`moof+mdat`), and the whole GOP chain decodes on ONE fed decoder.
    #[test]
    fn synthetic_pipeline_produces_keyframe_then_fragments() {
        let (w, h) = (160, 120);
        let mut cap = SyntheticScreenCapture::new(w, h).expect("source");
        let mut enc = ScreenEncoder::new(w, h, EncodeConfig::default()).expect("encoder");

        let mut segments: Vec<EncodedSegment> = Vec::new();
        // Enough frames to be well inside the first GOP (24 frames at 12 fps) so we get
        // the opening keyframe plus several P-frames, with no second IDR yet.
        for _ in 0..8 {
            let frame = cap.next_frame().expect("frame");
            if let Some(seg) = enc.encode_frame(&frame).expect("encode") {
                segments.push(seg);
            }
        }
        assert!(segments.len() >= 2, "the pipeline produced a GOP");

        // The first emitted frame is a keyframe carrying the init.
        assert!(segments[0].keyframe, "stream opens on a keyframe");
        assert_eq!(
            boxes(&segments[0].bytes),
            vec![*b"ftyp", *b"moov", *b"moof", *b"mdat"],
            "the keyframe segment carries the init"
        );
        // The following frames are P-frame fragments (media-only) within the GOP.
        for seg in &segments[1..] {
            assert!(!seg.keyframe, "frames after the opening IDR are P-frames");
            assert_eq!(
                boxes(&seg.bytes),
                vec![*b"moof", *b"mdat"],
                "a P-frame segment is a media fragment only"
            );
        }

        // The inter-frame CHAIN decodes: feed SPS/PPS + the keyframe slice, then each
        // P-frame's slices, to a SINGLE decoder in order. A P-frame is undecodable alone
        // but decodes against the reference the keyframe established.
        assert!(
            decodes_gop_chain(&segments),
            "the keyframe + P-frame chain decodes on one fed decoder"
        );
    }

    /// A hardware encoder that fails mid-share (driver reset, GPU lost to a game).
    struct FailingHardware(EncodeConfig);

    impl H264Encode for FailingHardware {
        fn config(&self) -> EncodeConfig {
            self.0
        }
        fn force_keyframe(&mut self) -> Result<(), ScreenError> {
            Ok(())
        }
        fn set_bitrate(&mut self, _bitrate_bps: u32) -> Result<(), ScreenError> {
            Ok(())
        }
        fn encode(&mut self, _frame: &RawFrame) -> Result<crate::EncodedFrame, ScreenError> {
            Err(ScreenError::Encode("device lost".into()))
        }
    }

    /// When the hardware encoder fails, the share goes on with software: the same frame
    /// comes out as a keyframe (a fresh stream), and so do later frames, also after a
    /// resize (the failed hardware encoder is not tried again in this share).
    #[test]
    fn a_share_keeps_going_when_the_hardware_encoder_fails() {
        let cfg = EncodeConfig::default();
        let mut enc =
            ScreenEncoder::with_encoder(Box::new(FailingHardware(cfg)), true, 320, 240, cfg);
        let mut cap = SyntheticScreenCapture::new(320, 240).expect("source");
        let first = enc
            .encode_frame(&cap.next_frame().expect("frame"))
            .expect("software takes over")
            .expect("a segment");
        assert!(first.keyframe, "the software stream opens on a keyframe");
        assert!(enc
            .encode_frame(&cap.next_frame().expect("frame"))
            .expect("encode")
            .is_some());
        let mut bigger = SyntheticScreenCapture::new(480, 320).expect("source");
        enc.encode_frame(&bigger.next_frame().expect("frame"))
            .expect("encode after resize");
        assert!(enc.software_only && !enc.hardware);
    }

    /// A source that changes size mid-share (a resized window) restarts the stream at the
    /// new size: the next segment is a keyframe whose init names the new size, then deltas.
    #[test]
    fn a_resized_source_restarts_the_stream_at_its_new_size() {
        let mut enc = ScreenEncoder::new(160, 120, EncodeConfig::default()).expect("encoder");
        let mut small = SyntheticScreenCapture::new(160, 120).expect("source");
        let mut wide = SyntheticScreenCapture::new(320, 120).expect("source");
        let mut segments = Vec::new();
        for _ in 0..3 {
            segments.extend(
                enc.encode_frame(&small.next_frame().expect("frame"))
                    .expect("encode"),
            );
        }
        for _ in 0..3 {
            segments.extend(
                enc.encode_frame(&wide.next_frame().expect("frame"))
                    .expect("encode"),
            );
        }
        assert_eq!(enc.dimensions(), (320, 120));
        let flags: Vec<bool> = segments.iter().map(|s| s.keyframe).collect();
        assert_eq!(flags, vec![true, false, false, true, false, false]);
        let tkhd_size = |seg: &EncodedSegment| {
            let tkhd = find_box(&seg.bytes, b"tkhd").expect("tkhd in a keyframe");
            // tkhd v0 ends with width and height as 16.16 fixed point.
            let n = tkhd.len();
            let w = u32::from_be_bytes([tkhd[n - 8], tkhd[n - 7], tkhd[n - 6], tkhd[n - 5]]) >> 16;
            let h = u32::from_be_bytes([tkhd[n - 4], tkhd[n - 3], tkhd[n - 2], tkhd[n - 1]]) >> 16;
            (w, h)
        };
        assert_eq!(tkhd_size(&segments[0]), (160, 120));
        assert_eq!(tkhd_size(&segments[3]), (320, 120));
    }

    /// Decode a full GOP on ONE decoder: SPS/PPS (from the keyframe's `avcC`) + the keyframe
    /// slice, then each subsequent fragment's slices, fed in order. Returns true only if at
    /// least the keyframe yields a picture and no fragment errors.
    fn decodes_gop_chain(segments: &[EncodedSegment]) -> bool {
        use openh264::decoder::Decoder;

        let Some(first) = segments.first() else {
            return false;
        };
        let avcc = find_box(&first.bytes, b"avcC").expect("avcC present in keyframe");
        let (sps, pps) = parse_sps_pps(avcc);

        let mut dec = match Decoder::new() {
            Ok(d) => d,
            Err(_) => return false,
        };
        let mut got_picture = false;
        for (i, seg) in segments.iter().enumerate() {
            let mdat = find_box(&seg.bytes, b"mdat").expect("mdat present");
            let mut annexb = Vec::new();
            // The keyframe leads with its parameter sets.
            if i == 0 {
                for nal in [&sps, &pps] {
                    annexb.extend_from_slice(&[0, 0, 0, 1]);
                    annexb.extend_from_slice(nal);
                }
            }
            let mut j = 0;
            while j + 4 <= mdat.len() {
                let len =
                    u32::from_be_bytes([mdat[j], mdat[j + 1], mdat[j + 2], mdat[j + 3]]) as usize;
                j += 4;
                if j + len > mdat.len() {
                    break;
                }
                annexb.extend_from_slice(&[0, 0, 0, 1]);
                annexb.extend_from_slice(&mdat[j..j + len]);
                j += len;
            }
            match dec.decode(&annexb) {
                Ok(Some(_)) => got_picture = true,
                Ok(None) => {} // a P-frame may not flush a picture immediately
                Err(_) => return false,
            }
        }
        got_picture
    }

    /// Find the first box with `fourcc` (searching nested boxes by scanning bytes) and
    /// return its payload (after the 8-byte header).
    fn find_box<'a>(data: &'a [u8], fourcc: &[u8; 4]) -> Option<&'a [u8]> {
        // Boxes we need (avcC, mdat) appear once; a linear fourcc scan + size read suffices
        // for the test (not a general parser).
        let mut i = 0;
        while i + 8 <= data.len() {
            if &data[i + 4..i + 8] == fourcc {
                let size =
                    u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) as usize;
                if size >= 8 && i + size <= data.len() {
                    return Some(&data[i + 8..i + size]);
                }
            }
            i += 1;
        }
        None
    }

    /// Parse the single SPS and PPS NAL units out of an `avcC` payload.
    fn parse_sps_pps(avcc: &[u8]) -> (Vec<u8>, Vec<u8>) {
        // Layout: [version,profile,compat,level,0xFF,0xE0|nSPS], then nSPS x (len:u16 + sps),
        // then nPPS(1), then nPPS x (len:u16 + pps).
        let mut i = 6;
        let n_sps = avcc[5] & 0x1F;
        let mut sps = Vec::new();
        for _ in 0..n_sps {
            let len = u16::from_be_bytes([avcc[i], avcc[i + 1]]) as usize;
            i += 2;
            sps = avcc[i..i + len].to_vec();
            i += len;
        }
        let n_pps = avcc[i];
        i += 1;
        let mut pps = Vec::new();
        for _ in 0..n_pps {
            let len = u16::from_be_bytes([avcc[i], avcc[i + 1]]) as usize;
            i += 2;
            pps = avcc[i..i + len].to_vec();
            i += len;
        }
        (sps, pps)
    }
}
