//! The sender-side pipeline: one captured [`RawFrame`] → one MSE-appendable fMP4 segment.
//! Ties the all-intra [`H264Encoder`] to the [`Fmp4Muxer`]. This is what the runner's
//! screen-share loop drives: pull a frame, `encode`, `send_media` the bytes.

use crate::encode::{EncodeConfig, H264Encoder};
use crate::error::ScreenError;
use crate::frame::RawFrame;
use crate::mux::Fmp4Muxer;

/// Owns the H.264 encoder + fMP4 muxer for one screen-share session at a fixed resolution.
pub struct ScreenEncoder {
    encoder: H264Encoder,
    muxer: Fmp4Muxer,
}

impl ScreenEncoder {
    /// Build the pipeline for `width`x`height` frames (the capture's dimensions) with the
    /// given encode tunables. Dimensions must be even.
    pub fn new(width: u32, height: u32, cfg: EncodeConfig) -> Result<Self, ScreenError> {
        Ok(Self {
            encoder: H264Encoder::new(cfg)?,
            muxer: Fmp4Muxer::new(width, height, cfg.fps),
        })
    }

    /// Encode one frame to a self-contained fMP4 segment (`ftyp+moov+moof+mdat`), ready to
    /// `send_media` and feed straight to a `SourceBuffer`. Returns `Ok(None)` when the
    /// encoder skipped the frame (rate control produced no bytes) — the caller sends nothing.
    pub fn encode_frame(&mut self, frame: &RawFrame) -> Result<Option<Vec<u8>>, ScreenError> {
        let encoded = self.encoder.encode(frame)?;
        if encoded.annexb.is_empty() {
            return Ok(None);
        }
        Ok(Some(self.muxer.segment(&encoded.annexb)?))
    }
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

    /// Acceptance: synthetic source -> encode -> mux yields a valid fMP4 init+media
    /// structure, every segment self-contained (all-intra), and re-decodable.
    #[test]
    fn synthetic_pipeline_produces_self_contained_segments() {
        let (w, h) = (160, 120);
        let mut cap = SyntheticScreenCapture::new(w, h).expect("source");
        let mut enc = ScreenEncoder::new(w, h, EncodeConfig::default()).expect("encoder");

        let mut segments = Vec::new();
        for _ in 0..5 {
            let frame = cap.next_frame().expect("frame");
            if let Some(seg) = enc.encode_frame(&frame).expect("encode") {
                // Every emitted segment is a full self-contained init+media unit.
                assert_eq!(
                    boxes(&seg),
                    vec![*b"ftyp", *b"moov", *b"moof", *b"mdat"],
                    "each frame is a self-contained fMP4 segment"
                );
                segments.push(seg);
            }
        }
        assert!(!segments.is_empty(), "the pipeline produced segments");

        // All-intra: decode EACH segment on its OWN fresh decoder (no prior frames) and
        // get a picture back — proving independent decodability.
        for seg in &segments {
            assert!(
                decodes_standalone(seg),
                "every all-intra segment decodes on a fresh decoder"
            );
        }
    }

    /// Extract the AVCC-framed sample from a segment's `mdat`, convert to Annex-B, and
    /// decode it with a fresh OpenH264 decoder — succeeds only if the frame is genuinely
    /// independently decodable. Also pulls SPS/PPS out of the segment's `avcC`.
    fn decodes_standalone(seg: &[u8]) -> bool {
        use openh264::decoder::Decoder;

        let avcc = find_box(seg, b"avcC").expect("avcC present");
        let (sps, pps) = parse_sps_pps(avcc);
        let mdat = find_box(seg, b"mdat").expect("mdat present");

        // Rebuild Annex-B: SPS, PPS, then each AVCC-length-prefixed slice.
        let mut annexb = Vec::new();
        for nal in [&sps, &pps] {
            annexb.extend_from_slice(&[0, 0, 0, 1]);
            annexb.extend_from_slice(nal);
        }
        let mut i = 0;
        while i + 4 <= mdat.len() {
            let len = u32::from_be_bytes([mdat[i], mdat[i + 1], mdat[i + 2], mdat[i + 3]]) as usize;
            i += 4;
            if i + len > mdat.len() {
                break;
            }
            annexb.extend_from_slice(&[0, 0, 0, 1]);
            annexb.extend_from_slice(&mdat[i..i + len]);
            i += len;
        }

        let mut dec = match Decoder::new() {
            Ok(d) => d,
            Err(_) => return false,
        };
        matches!(dec.decode(&annexb), Ok(Some(_)))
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
