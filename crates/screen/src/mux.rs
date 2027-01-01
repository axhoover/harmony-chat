//! A focused, hand-rolled fragmented-MP4 (fMP4) writer: H.264 Annex-B NAL units in,
//! one self-contained MSE-appendable segment out.
//!
//! # Why hand-rolled
//! The off-the-shelf fMP4 crates either expose only a TS→fMP4 path (`mse_fmp4`) or drag
//! stale duplicate deps; assembling the handful of boxes we need directly is ~one file of
//! deterministic, offline-testable code with no extra dependency, and gives full control
//! over the exact bytes WKWebView's Media Source Extensions parser sees (validated against
//! the real webview by the gate-zero spike).
//!
//! # Segment shape (the M2 inter-frame design)
//! A KEYFRAME (IDR) frame is emitted as a **self-contained** segment carrying the init:
//! `ftyp + moov + moof + mdat`. A P-frame is emitted as a media FRAGMENT only:
//! `moof + mdat`. Because every periodic IDR re-carries its own `moov` (the init segment),
//! a viewer who catches ANY keyframe can (re)initialize its `SourceBuffer` and resume —
//! that is the join/loss-recovery mechanism (paired with media-core's in-order,
//! drop-to-keyframe screen delivery, since a P-frame is undecodable without its
//! predecessors). The fragment `seq` / `baseMediaDecodeTime` increase MONOTONICALLY across
//! both kinds so MSE plays the GOP continuously in `mode = "sequence"`.
//!
//! # Annex-B → AVCC
//! OpenH264 emits Annex-B (start-code-delimited) NAL units. fMP4 wants the parameter sets
//! (SPS/PPS) in the `avcC` of the init segment and the coded-slice NALs in `mdat` in AVCC
//! framing (4-byte big-endian length prefix). This module does that split.

use crate::error::ScreenError;

/// Movie timescale (ticks/sec). 90 kHz is the conventional video timescale.
const TIMESCALE: u32 = 90_000;

/// fMP4 muxer for a single screen-share session: holds the parameter sets + the cached
/// init segment + the running fragment sequence number, and turns each encoded frame's
/// Annex-B bytes into one self-contained fMP4 segment.
pub struct Fmp4Muxer {
    width: u32,
    height: u32,
    /// Per-sample decode duration in [`TIMESCALE`] ticks (timescale / fps).
    frame_duration: u32,
    /// Latest SPS NAL (incl. its 1-byte header), learned from the bitstream.
    sps: Option<Vec<u8>>,
    /// Latest PPS NAL (incl. its 1-byte header).
    pps: Option<Vec<u8>>,
    /// Cached `ftyp + moov` init bytes, built once both parameter sets are known.
    init: Option<Vec<u8>>,
    /// `moof` fragment sequence number (1-based, increments per media segment).
    seq: u32,
    /// Running `baseMediaDecodeTime` for `tfdt`, in [`TIMESCALE`] ticks.
    base_media_time: u64,
}

impl Fmp4Muxer {
    /// New muxer for `width`x`height` frames at `fps`. Dimensions must be even (checked
    /// upstream by [`crate::RawFrame`]); `fps` is clamped to >= 1.
    pub fn new(width: u32, height: u32, fps: u32) -> Self {
        Self {
            width,
            height,
            frame_duration: TIMESCALE / fps.max(1),
            sps: None,
            pps: None,
            init: None,
            seq: 0,
            base_media_time: 0,
        }
    }

    /// Turn one encoded frame's Annex-B bytes into an fMP4 segment. A `keyframe` frame
    /// yields a SELF-CONTAINED segment carrying the init (`ftyp+moov+moof+mdat`); a P-frame
    /// yields a media FRAGMENT only (`moof+mdat`). Updates the cached parameter sets from
    /// any SPS/PPS in the bitstream (present on every IDR under `SpsPpsStrategy::ConstantId`).
    /// Returns [`ScreenError::Mux`] if the frame carried no coded-slice NAL, or — for a
    /// keyframe — if no SPS/PPS has been seen yet (so the init segment cannot be built).
    pub fn segment(&mut self, annexb: &[u8], keyframe: bool) -> Result<Vec<u8>, ScreenError> {
        let nals = split_nals(annexb);
        let mut sample = Vec::new();
        let mut have_slice = false;
        for nal in nals {
            match nal_type(nal) {
                7 => {
                    // SPS changed -> invalidate the cached init so it is rebuilt.
                    if self.sps.as_deref() != Some(nal) {
                        self.sps = Some(nal.to_vec());
                        self.init = None;
                    }
                }
                8 => {
                    if self.pps.as_deref() != Some(nal) {
                        self.pps = Some(nal.to_vec());
                        self.init = None;
                    }
                }
                // Coded slice (1 = non-IDR/P, 5 = IDR). In AVCC: 4-byte length + NAL.
                1..=5 => {
                    sample.extend_from_slice(&(nal.len() as u32).to_be_bytes());
                    sample.extend_from_slice(nal);
                    have_slice = true;
                }
                // SEI (6), AUD (9), etc.: not carried in mdat (avcC has the parameter sets).
                _ => {}
            }
        }
        if !have_slice {
            return Err(ScreenError::Mux("frame had no coded-slice NAL".into()));
        }
        // A keyframe carries the init (so any IDR re-initializes a viewer); a P-frame is a
        // media fragment only. Build the init FIRST (it borrows `self`) before the
        // `media_segment` call advances `seq` / `base_media_time`.
        if keyframe {
            let init = self.init_segment()?.to_vec();
            let media = self.media_segment(&sample, true);
            let mut out = Vec::with_capacity(init.len() + media.len());
            out.extend_from_slice(&init);
            out.extend_from_slice(&media);
            Ok(out)
        } else {
            Ok(self.media_segment(&sample, false))
        }
    }

    /// The cached `ftyp + moov` init segment, building it the first time both SPS and PPS
    /// are known. Public so a test (or a future separate-init delivery mode) can inspect it.
    pub fn init_segment(&mut self) -> Result<&[u8], ScreenError> {
        if self.init.is_none() {
            let (sps, pps) = match (&self.sps, &self.pps) {
                (Some(s), Some(p)) => (s, p),
                _ => return Err(ScreenError::Mux("no SPS/PPS seen yet".into())),
            };
            let mut bytes = ftyp();
            bytes.extend_from_slice(&moov(self.width, self.height, sps, pps));
            self.init = Some(bytes);
        }
        // Safe: just populated above if it was None.
        self.init
            .as_deref()
            .ok_or_else(|| ScreenError::Mux("init segment unavailable".into()))
    }

    /// Build one `moof + mdat` media segment for an AVCC-framed `sample`, advancing the
    /// sequence number and decode time. `keyframe` selects the sample's sync-sample flag.
    fn media_segment(&mut self, sample: &[u8], keyframe: bool) -> Vec<u8> {
        self.seq += 1;
        let moof = moof(
            self.seq,
            self.base_media_time,
            self.frame_duration,
            sample.len(),
            keyframe,
        );
        self.base_media_time += u64::from(self.frame_duration);
        let mdat = mp4box(b"mdat", sample);
        let mut seg = Vec::with_capacity(moof.len() + mdat.len());
        seg.extend_from_slice(&moof);
        seg.extend_from_slice(&mdat);
        seg
    }
}

// ===== Annex-B NAL parsing =====

/// Split an Annex-B bitstream into its NAL units (start codes stripped). Handles both
/// 3-byte (`00 00 01`) and 4-byte (`00 00 00 01`) start codes, and trims trailing zero
/// stuffing from each unit.
pub(crate) fn split_nals(data: &[u8]) -> Vec<&[u8]> {
    let mut payload_starts = Vec::new();
    let mut i = 0usize;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            payload_starts.push(i + 3);
            i += 3;
        } else {
            i += 1;
        }
    }
    let mut nals = Vec::new();
    for k in 0..payload_starts.len() {
        let start = payload_starts[k];
        // The next NAL's payload begins 3 bytes after its start code, so this NAL ends at
        // (next_payload_start - 3); a 4-byte start code leaves a leading 0 we trim below.
        let end = payload_starts
            .get(k + 1)
            .map_or(data.len(), |&next| next - 3);
        let mut nal = &data[start..end];
        while let Some(&0) = nal.last() {
            nal = &nal[..nal.len() - 1];
        }
        if !nal.is_empty() {
            nals.push(nal);
        }
    }
    nals
}

/// `nal_unit_type` (low 5 bits of the first byte), or 0 for an empty slice.
pub(crate) fn nal_type(nal: &[u8]) -> u8 {
    nal.first().map_or(0, |b| b & 0x1F)
}

// ===== Box writers =====

/// Wrap `payload` in a box: `[u32 size][fourcc][payload]`.
fn mp4box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let size = 8 + payload.len();
    let mut b = Vec::with_capacity(size);
    b.extend_from_slice(&(size as u32).to_be_bytes());
    b.extend_from_slice(fourcc);
    b.extend_from_slice(payload);
    b
}

/// A FullBox: a box whose payload begins with `[version:u8][flags:u24]`.
fn full_box(fourcc: &[u8; 4], version: u8, flags: u32, body: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(4 + body.len());
    p.push(version);
    p.extend_from_slice(&flags.to_be_bytes()[1..4]); // low 24 bits
    p.extend_from_slice(body);
    mp4box(fourcc, &p)
}

/// The unity 3x3 transform matrix every track/movie header carries (16.16 / 2.30 fixed).
const UNITY_MATRIX: [u32; 9] = [0x0001_0000, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000];

fn push_matrix(p: &mut Vec<u8>) {
    for v in UNITY_MATRIX {
        p.extend_from_slice(&v.to_be_bytes());
    }
}

fn ftyp() -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(b"isom"); // major brand
    p.extend_from_slice(&0u32.to_be_bytes()); // minor version
    for brand in [b"isom", b"iso6", b"mp41", b"avc1"] {
        p.extend_from_slice(brand);
    }
    mp4box(b"ftyp", &p)
}

fn moov(width: u32, height: u32, sps: &[u8], pps: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&mvhd());
    p.extend_from_slice(&trak(width, height, sps, pps));
    p.extend_from_slice(&mvex());
    mp4box(b"moov", &p)
}

fn mvhd() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0u32.to_be_bytes()); // creation
    b.extend_from_slice(&0u32.to_be_bytes()); // modification
    b.extend_from_slice(&TIMESCALE.to_be_bytes()); // timescale
    b.extend_from_slice(&0u32.to_be_bytes()); // duration (fragmented => 0)
    b.extend_from_slice(&0x0001_0000u32.to_be_bytes()); // rate 1.0
    b.extend_from_slice(&0x0100u16.to_be_bytes()); // volume 1.0
    b.extend_from_slice(&0u16.to_be_bytes()); // reserved
    b.extend_from_slice(&[0u8; 8]); // reserved
    push_matrix(&mut b);
    b.extend_from_slice(&[0u8; 24]); // predefined
    b.extend_from_slice(&2u32.to_be_bytes()); // next_track_id
    full_box(b"mvhd", 0, 0, &b)
}

fn trak(width: u32, height: u32, sps: &[u8], pps: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&tkhd(width, height));
    p.extend_from_slice(&mdia(width, height, sps, pps));
    mp4box(b"trak", &p)
}

fn tkhd(width: u32, height: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0u32.to_be_bytes()); // creation
    b.extend_from_slice(&0u32.to_be_bytes()); // modification
    b.extend_from_slice(&1u32.to_be_bytes()); // track_id
    b.extend_from_slice(&0u32.to_be_bytes()); // reserved
    b.extend_from_slice(&0u32.to_be_bytes()); // duration
    b.extend_from_slice(&[0u8; 8]); // reserved
    b.extend_from_slice(&0u16.to_be_bytes()); // layer
    b.extend_from_slice(&0u16.to_be_bytes()); // alternate_group
    b.extend_from_slice(&0u16.to_be_bytes()); // volume (0 for video)
    b.extend_from_slice(&0u16.to_be_bytes()); // reserved
    push_matrix(&mut b);
    b.extend_from_slice(&(width << 16).to_be_bytes()); // width 16.16
    b.extend_from_slice(&(height << 16).to_be_bytes()); // height 16.16
                                                        // flags 0x7 = track_enabled | in_movie | in_preview
    full_box(b"tkhd", 0, 0x0000_0007, &b)
}

fn mdia(width: u32, height: u32, sps: &[u8], pps: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&mdhd());
    p.extend_from_slice(&hdlr());
    p.extend_from_slice(&minf(width, height, sps, pps));
    mp4box(b"mdia", &p)
}

fn mdhd() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0u32.to_be_bytes()); // creation
    b.extend_from_slice(&0u32.to_be_bytes()); // modification
    b.extend_from_slice(&TIMESCALE.to_be_bytes()); // timescale
    b.extend_from_slice(&0u32.to_be_bytes()); // duration
    b.extend_from_slice(&0x55C4u16.to_be_bytes()); // language 'und'
    b.extend_from_slice(&0u16.to_be_bytes()); // predefined
    full_box(b"mdhd", 0, 0, &b)
}

fn hdlr() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0u32.to_be_bytes()); // predefined
    b.extend_from_slice(b"vide"); // handler_type
    b.extend_from_slice(&[0u8; 12]); // reserved
    b.extend_from_slice(b"harmony screen\0"); // name (null-terminated)
    full_box(b"hdlr", 0, 0, &b)
}

fn minf(width: u32, height: u32, sps: &[u8], pps: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&full_box(b"vmhd", 0, 1, &[0u8; 8])); // graphicsmode + opcolor
    p.extend_from_slice(&dinf());
    p.extend_from_slice(&stbl(width, height, sps, pps));
    mp4box(b"minf", &p)
}

fn dinf() -> Vec<u8> {
    // dref with a single self-contained 'url ' entry (flags=1 => media in this file).
    let url = full_box(b"url ", 0, 1, &[]);
    let mut dref_body = Vec::new();
    dref_body.extend_from_slice(&1u32.to_be_bytes()); // entry_count
    dref_body.extend_from_slice(&url);
    let dref = full_box(b"dref", 0, 0, &dref_body);
    mp4box(b"dinf", &dref)
}

fn stbl(width: u32, height: u32, sps: &[u8], pps: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    // stsd with one avc1 entry.
    let mut stsd_body = Vec::new();
    stsd_body.extend_from_slice(&1u32.to_be_bytes()); // entry_count
    stsd_body.extend_from_slice(&avc1(width, height, sps, pps));
    p.extend_from_slice(&full_box(b"stsd", 0, 0, &stsd_body));
    // Empty sample tables (fragmented: all samples live in moof/trun).
    p.extend_from_slice(&full_box(b"stts", 0, 0, &0u32.to_be_bytes()));
    p.extend_from_slice(&full_box(b"stsc", 0, 0, &0u32.to_be_bytes()));
    let mut stsz_body = Vec::new();
    stsz_body.extend_from_slice(&0u32.to_be_bytes()); // sample_size
    stsz_body.extend_from_slice(&0u32.to_be_bytes()); // sample_count
    p.extend_from_slice(&full_box(b"stsz", 0, 0, &stsz_body));
    p.extend_from_slice(&full_box(b"stco", 0, 0, &0u32.to_be_bytes()));
    mp4box(b"stbl", &p)
}

fn avc1(width: u32, height: u32, sps: &[u8], pps: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&[0u8; 6]); // SampleEntry reserved
    b.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index
    b.extend_from_slice(&0u16.to_be_bytes()); // pre_defined
    b.extend_from_slice(&0u16.to_be_bytes()); // reserved
    b.extend_from_slice(&[0u8; 12]); // pre_defined[3]
    b.extend_from_slice(&(width as u16).to_be_bytes());
    b.extend_from_slice(&(height as u16).to_be_bytes());
    b.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // horizresolution 72dpi
    b.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // vertresolution 72dpi
    b.extend_from_slice(&0u32.to_be_bytes()); // reserved
    b.extend_from_slice(&1u16.to_be_bytes()); // frame_count
    b.extend_from_slice(&[0u8; 32]); // compressorname (length-prefixed; 0 => empty)
    b.extend_from_slice(&0x0018u16.to_be_bytes()); // depth
    b.extend_from_slice(&0xFFFFu16.to_be_bytes()); // pre_defined = -1
    b.extend_from_slice(&avcc(sps, pps));
    mp4box(b"avc1", &b)
}

fn avcc(sps: &[u8], pps: &[u8]) -> Vec<u8> {
    // profile_idc / constraint flags / level_idc live in SPS bytes [1..4] (after the
    // 1-byte NAL header). A malformed (too-short) SPS falls back to Baseline/3.0 so we
    // still emit a structurally valid record rather than panic.
    let (profile, compat, level) = match (sps.get(1), sps.get(2), sps.get(3)) {
        (Some(&p), Some(&c), Some(&l)) => (p, c, l),
        _ => (66, 0, 30),
    };
    let mut b = vec![
        1,       // configurationVersion
        profile, // AVCProfileIndication
        compat,  // profile_compatibility
        level,   // AVCLevelIndication
        0xFF,    // 6 bits reserved + lengthSizeMinusOne = 3 (4-byte NAL lengths)
        0xE1,    // 3 bits reserved + numOfSequenceParameterSets = 1
    ];
    b.extend_from_slice(&(sps.len() as u16).to_be_bytes());
    b.extend_from_slice(sps);
    b.push(1); // numOfPictureParameterSets
    b.extend_from_slice(&(pps.len() as u16).to_be_bytes());
    b.extend_from_slice(pps);
    mp4box(b"avcC", &b)
}

fn mvex() -> Vec<u8> {
    let mut trex_body = Vec::new();
    trex_body.extend_from_slice(&1u32.to_be_bytes()); // track_id
    trex_body.extend_from_slice(&1u32.to_be_bytes()); // default_sample_description_index
    trex_body.extend_from_slice(&0u32.to_be_bytes()); // default_sample_duration
    trex_body.extend_from_slice(&0u32.to_be_bytes()); // default_sample_size
    trex_body.extend_from_slice(&0u32.to_be_bytes()); // default_sample_flags
    let trex = full_box(b"trex", 0, 0, &trex_body);
    mp4box(b"mvex", &trex)
}

/// A keyframe sample's `sample_flags`: `sample_depends_on = 2` (I-frame, depends on
/// nothing) and `sample_is_non_sync_sample = 0` (it IS a sync sample).
const KEYFRAME_SAMPLE_FLAGS: u32 = 0x0200_0000;

/// A P-frame sample's `sample_flags`: `sample_depends_on = 1` (depends on earlier frames)
/// and `sample_is_non_sync_sample = 1` (NOT a sync sample — a seek/decode cannot start
/// here). Lets MSE pick the right random-access points within the GOP.
const PFRAME_SAMPLE_FLAGS: u32 = 0x0101_0000;

fn moof(
    seq: u32,
    base_media_time: u64,
    duration: u32,
    sample_size: usize,
    keyframe: bool,
) -> Vec<u8> {
    let mfhd = full_box(b"mfhd", 0, 0, &seq.to_be_bytes());

    let tfhd = full_box(
        b"tfhd",
        0,
        0x02_0000,           // default-base-is-moof
        &1u32.to_be_bytes(), // track_id
    );

    let tfdt = full_box(b"tfdt", 1, 0, &base_media_time.to_be_bytes());

    // trun: data-offset + sample-duration + sample-size + sample-flags present.
    let trun_flags = 0x0001 | 0x0100 | 0x0200 | 0x0400;
    let mut trun_body = Vec::new();
    trun_body.extend_from_slice(&1u32.to_be_bytes()); // sample_count
    trun_body.extend_from_slice(&0i32.to_be_bytes()); // data_offset placeholder (patched)
    trun_body.extend_from_slice(&duration.to_be_bytes()); // sample_duration
    trun_body.extend_from_slice(&(sample_size as u32).to_be_bytes()); // sample_size
    let sample_flags = if keyframe {
        KEYFRAME_SAMPLE_FLAGS
    } else {
        PFRAME_SAMPLE_FLAGS
    };
    trun_body.extend_from_slice(&sample_flags.to_be_bytes()); // sample_flags
    let trun = full_box(b"trun", 0, trun_flags, &trun_body);

    let mut traf_payload = Vec::new();
    traf_payload.extend_from_slice(&tfhd);
    traf_payload.extend_from_slice(&tfdt);
    traf_payload.extend_from_slice(&trun);
    let traf = mp4box(b"traf", &traf_payload);

    let mut moof_payload = Vec::new();
    moof_payload.extend_from_slice(&mfhd);
    moof_payload.extend_from_slice(&traf);
    let mut moof = mp4box(b"moof", &moof_payload);

    // Patch trun's data_offset to point at the first byte of the mdat payload, i.e. the
    // byte right after the upcoming mdat box header. data_offset is measured from the
    // start of THIS moof box (default-base-is-moof). Its absolute index in `moof`:
    //   moof hdr(8) + mfhd + traf hdr(8) + tfhd + tfdt + trun hdr(8) + ver/flags(4)
    //   + sample_count(4)  => then the 4 data_offset bytes.
    let data_offset_pos = 8 + mfhd.len() + 8 + tfhd.len() + tfdt.len() + 8 + 4 + 4;
    let data_offset = (moof.len() + 8) as i32; // + mdat header
    if let Some(slot) = moof.get_mut(data_offset_pos..data_offset_pos + 4) {
        slot.copy_from_slice(&data_offset.to_be_bytes());
    }
    moof
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Walk top-level boxes, returning `(fourcc, size)` pairs. Used by tests to assert
    /// the segment structure without a full parser.
    pub(crate) fn top_level_boxes(data: &[u8]) -> Vec<([u8; 4], usize)> {
        let mut out = Vec::new();
        let mut off = 0;
        while off + 8 <= data.len() {
            let size = u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
                as usize;
            let mut fourcc = [0u8; 4];
            fourcc.copy_from_slice(&data[off + 4..off + 8]);
            out.push((fourcc, size));
            if size < 8 || off + size > data.len() {
                break;
            }
            off += size;
        }
        out
    }

    #[test]
    fn splits_annexb_3_and_4_byte_start_codes() {
        // 4-byte start, SPS(7); 3-byte start, PPS(8); 4-byte start, IDR(5) with trailing 0.
        let data = [
            0, 0, 0, 1, 0x67, 0x11, 0x22, // SPS
            0, 0, 1, 0x68, 0xAA, // PPS
            0, 0, 0, 1, 0x65, 0xDE, 0xAD, 0, // IDR + trailing zero stuffing
        ];
        let nals = split_nals(&data);
        assert_eq!(nals.len(), 3);
        assert_eq!(nal_type(nals[0]), 7);
        assert_eq!(nal_type(nals[1]), 8);
        assert_eq!(nal_type(nals[2]), 5);
        // The trailing zero after the IDR slice is trimmed.
        assert_eq!(nals[2], &[0x65, 0xDE, 0xAD]);
    }

    #[test]
    fn keyframe_segment_has_init_then_media_box_order() {
        let mut mux = Fmp4Muxer::new(640, 480, 12);
        // A synthetic Annex-B keyframe: SPS, PPS, IDR slice.
        let frame = [
            0, 0, 0, 1, 0x67, 66, 0, 30, // SPS: profile 66, compat 0, level 30
            0, 0, 0, 1, 0x68, 0xAA, 0xBB, // PPS
            0, 0, 0, 1, 0x65, 1, 2, 3, 4, // IDR slice
        ];
        let seg = mux.segment(&frame, true).expect("segment");
        let boxes: Vec<[u8; 4]> = top_level_boxes(&seg).into_iter().map(|(f, _)| f).collect();
        assert_eq!(
            boxes,
            vec![*b"ftyp", *b"moov", *b"moof", *b"mdat"],
            "a keyframe segment carries the init: ftyp+moov+moof+mdat"
        );
    }

    #[test]
    fn pframe_segment_is_media_only_and_seq_increases() {
        let mut mux = Fmp4Muxer::new(320, 240, 10);
        // A keyframe first (so the muxer has SPS/PPS), then a P-frame fragment.
        let key = [
            0, 0, 0, 1, 0x67, 66, 0, 30, 0, 0, 0, 1, 0x68, 0xAA, 0, 0, 0, 1, 0x65, 9,
        ];
        let kseg = mux.segment(&key, true).expect("keyframe seg");
        let kboxes: Vec<[u8; 4]> = top_level_boxes(&kseg).into_iter().map(|(f, _)| f).collect();
        assert_eq!(kboxes, vec![*b"ftyp", *b"moov", *b"moof", *b"mdat"]);
        assert_eq!(mux.seq, 1);

        // A P-frame: a single non-IDR coded slice (nal_type 1), no SPS/PPS.
        let pframe = [0, 0, 0, 1, 0x41, 7, 7, 7];
        let pseg = mux.segment(&pframe, false).expect("p-frame seg");
        let pboxes: Vec<[u8; 4]> = top_level_boxes(&pseg).into_iter().map(|(f, _)| f).collect();
        assert_eq!(
            pboxes,
            vec![*b"moof", *b"mdat"],
            "a P-frame segment is a media fragment only: moof+mdat"
        );
        // Sequence number + decode time advance MONOTONICALLY across both kinds.
        assert_eq!(mux.seq, 2);
        assert_eq!(mux.base_media_time, u64::from(mux.frame_duration) * 2);
    }

    #[test]
    fn keyframe_without_parameter_sets_errors() {
        let mut mux = Fmp4Muxer::new(320, 240, 10);
        // A keyframe slice with no SPS/PPS yet => no init segment can be built.
        let frame = [0, 0, 0, 1, 0x65, 1, 2, 3];
        assert!(matches!(
            mux.segment(&frame, true),
            Err(ScreenError::Mux(_))
        ));
    }

    #[test]
    fn avcc_reads_profile_level_from_sps() {
        let sps = [0x67, 100, 0, 40]; // profile 100 (High), level 40
        let pps = [0x68, 0xAA];
        let record = avcc(&sps, &pps);
        // avcC box: [size:4][b"avcC"][version=1][profile][compat][level]...
        assert_eq!(&record[4..8], b"avcC");
        assert_eq!(record[8], 1); // configurationVersion
        assert_eq!(record[9], 100); // profile
        assert_eq!(record[11], 40); // level
    }
}
