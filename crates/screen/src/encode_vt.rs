//! The macOS VideoToolbox HARDWARE H.264 encoder backend (milestone screen-hwencode).
//!
//! A [`crate::H264Encode`] backend that drives a `VTCompressionSession` — on Apple Silicon
//! (and most Intel Macs) this runs on the dedicated media engine, so the encode no longer
//! burns CPU. It emits the SAME contract as the software OpenH264 backend: Annex-B
//! start-code-delimited NAL units with SPS+PPS inline immediately before each IDR, so the
//! [`crate::Fmp4Muxer`] consumes it unchanged.
//!
//! # Why this is the one `unsafe` island
//! VideoToolbox / CoreMedia / CoreVideo are C frameworks; the `objc2-*` crates give typed
//! bindings but the calls are still `unsafe`. The crate denies `unsafe` everywhere else; this
//! module carries a scoped `#[allow(unsafe_code)]` (in `lib.rs`) and every block is audited.
//! No VideoToolbox/objc2 type appears on the PUBLIC surface — errors flatten to
//! [`ScreenError::Encode`], output is plain bytes.
//!
//! # Normalization (AVCC → Annex-B) happens INSIDE the output callback
//! VideoToolbox emits each frame asynchronously through a C callback as a `CMSampleBuffer`
//! whose `CMBlockBuffer` holds AVCC (length-prefixed) NALs and whose parameter sets live in
//! the `CMFormatDescription`. We convert to Annex-B + detect the keyframe (an IDR slice,
//! NAL type 5) right there, so only plain `Vec<u8>` bytes (which ARE `Send`) cross from the
//! VideoToolbox callback thread back to the encode thread — no `!Send` CoreMedia handle does.
//! `complete_frames` is called after each `encode_frame`, so the callback has fired and the
//! output is collected before [`encode`](VideoToolboxEncoder::encode) returns (synchronous).
//!
//! # Threading
//! `VTCompressionSession` is `!Send` in the bindings (conservative), but VideoToolbox
//! compression sessions are documented thread-safe and we touch ours from exactly ONE thread
//! at a time (the runner's per-share encode worker — it is created on the runner thread, then
//! MOVED to the worker). So [`VideoToolboxEncoder`] carries an audited `unsafe impl Send`
//! (move-only; never shared by reference across threads).

use core::ffi::{c_int, c_void};
use core::ptr::{self, NonNull};
use std::slice;
use std::sync::Mutex;

use objc2_core_foundation::{CFBoolean, CFDictionary, CFNumber, CFRetained, CFString, CFType};
use objc2_core_media::{
    kCMVideoCodecType_H264, CMSampleBuffer, CMTime, CMTimeFlags,
    CMVideoFormatDescriptionGetH264ParameterSetAtIndex,
};
use objc2_core_video::{kCVPixelFormatType_32BGRA, CVPixelBuffer};
use objc2_video_toolbox::{
    kVTCompressionPropertyKey_AllowFrameReordering, kVTCompressionPropertyKey_AverageBitRate,
    kVTCompressionPropertyKey_ExpectedFrameRate, kVTCompressionPropertyKey_MaxKeyFrameInterval,
    kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration, kVTCompressionPropertyKey_ProfileLevel,
    kVTCompressionPropertyKey_RealTime, kVTEncodeFrameOptionKey_ForceKeyFrame,
    kVTProfileLevel_H264_Baseline_AutoLevel, VTCompressionSession, VTEncodeInfoFlags,
    VTSessionSetProperty,
};

use crate::encode::{EncodeConfig, EncodedFrame, H264Encode};
use crate::error::ScreenError;
use crate::frame::{PixelFormat, RawFrame};

/// H.264 NAL unit type for a coded slice of an IDR (instantaneous decoder refresh) picture —
/// i.e. a keyframe slice. A frame whose coded NALs include this is an IDR; everything else in
/// the realtime P-only chain is a non-IDR slice (type 1).
const NAL_TYPE_IDR: u8 = 5;

/// Target keyframe interval in seconds — the periodic IDR window VideoToolbox honors via
/// `MaxKeyFrameIntervalDuration`, belt-and-suspenders with the frame-count interval. ~2 s is
/// the loss-/join-recovery window (matches the software backend's `2 * fps`).
const KEYFRAME_INTERVAL_SECONDS: f64 = 2.0;

/// Where the VideoToolbox output callback deposits encoded frames. Interior-mutable so the C
/// callback (which only gets a `*const` refcon) can push without a `&mut`. Both fields are
/// plain `Send` data, so this whole struct is `Send + Sync` — that is the point: only bytes,
/// never a `!Send` CoreMedia handle, cross back from the callback thread.
struct OutputSink {
    /// Encoded frames pushed by the callback, drained by `encode()` after `complete_frames`.
    frames: Mutex<Vec<EncodedFrame>>,
    /// The first non-zero `OSStatus` the callback saw (sticky), surfaced by `encode()`.
    error: Mutex<Option<i32>>,
}

impl OutputSink {
    fn new() -> Self {
        Self {
            frames: Mutex::new(Vec::new()),
            error: Mutex::new(None),
        }
    }

    fn push(&self, frame: EncodedFrame) {
        if let Ok(mut guard) = self.frames.lock() {
            guard.push(frame);
        }
    }

    fn record_error(&self, status: i32) {
        if let Ok(mut guard) = self.error.lock() {
            if guard.is_none() {
                *guard = Some(status);
            }
        }
    }

    /// Take everything pushed since the last drain (leaving the buffer empty).
    fn drain(&self) -> Vec<EncodedFrame> {
        self.frames
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }

    /// Take + clear the sticky error.
    fn take_error(&self) -> Option<i32> {
        self.error.lock().ok().and_then(|mut g| g.take())
    }
}

/// The VideoToolbox H.264 hardware encoder for one screen-share session at a fixed size.
pub struct VideoToolboxEncoder {
    /// The compression session. Declared FIRST so it is released before `sink` (its callback
    /// refcon) — though [`Drop`] also invalidates it explicitly before any field drops.
    session: CFRetained<VTCompressionSession>,
    /// Heap-pinned output collector. The session holds a raw `*const` to this (the callback
    /// refcon); `Box` keeps its address stable across the move into `Self`.
    sink: Box<OutputSink>,
    cfg: EncodeConfig,
    width: i32,
    height: i32,
    /// Monotonic frame index → the presentation timestamp (`index / fps` seconds).
    frame_index: i64,
    /// Reusable scratch for the RGBA→BGRA swizzle (VideoToolbox takes BGRA). Empty/unused on
    /// the BGRA capture path (no copy); only the synthetic-RGBA test path fills it.
    bgra: Vec<u8>,
    /// Set by [`H264Encode::force_keyframe`]: the next frame is encoded with
    /// `kVTEncodeFrameOptionKey_ForceKeyFrame`, then this clears.
    force_keyframe: bool,
}

// SAFETY: the only `!Send` field is `session` (a `VTCompressionSession`, marked `!Send` by the
// bindings out of conservatism). VideoToolbox compression sessions are documented thread-safe,
// and this encoder is used from exactly one thread at a time: the runner creates it, then MOVES
// it onto a dedicated per-share encode worker and never aliases it. We only require `Send`
// (move ownership across threads), never `Sync` (shared `&` access), so the move is sound. The
// `sink` Box holds only `Send + Sync` data.
unsafe impl Send for VideoToolboxEncoder {}

impl VideoToolboxEncoder {
    /// Create a VideoToolbox H.264 compression session for `width`x`height` frames with the
    /// given tunables. Returns [`ScreenError::Encode`] if VideoToolbox refuses (e.g. no
    /// encoder available) — the caller then falls back to software OpenH264.
    pub fn new(width: u32, height: u32, cfg: EncodeConfig) -> Result<Self, ScreenError> {
        if width == 0 || height == 0 {
            return Err(ScreenError::Encode(format!(
                "VideoToolbox needs non-zero dimensions, got {width}x{height}"
            )));
        }
        let w = width as i32;
        let h = height as i32;

        let sink = Box::new(OutputSink::new());
        // Stable heap address of the sink for the callback refcon. `Box` guarantees it stays
        // valid across the move into `Self` (the heap allocation does not move).
        let refcon = (&*sink as *const OutputSink) as *mut c_void;

        let mut session_ptr: *mut VTCompressionSession = ptr::null_mut();
        // SAFETY: standard VTCompressionSessionCreate call. All optional refs are `None`; the
        // output callback is our `extern "C-unwind"` fn with `refcon` pointing at the
        // heap-pinned `sink` (alive for the session's lifetime); the out-param is a valid
        // stack slot. Returns an OSStatus; we validate before taking ownership of the pointer.
        let status = unsafe {
            VTCompressionSession::create(
                None,
                w,
                h,
                kCMVideoCodecType_H264,
                None,
                None,
                None,
                Some(compression_output_callback),
                refcon,
                NonNull::from(&mut session_ptr),
            )
        };
        if status != 0 {
            return Err(ScreenError::Encode(format!(
                "VTCompressionSessionCreate failed: OSStatus {status}"
            )));
        }
        let session_ptr = NonNull::new(session_ptr).ok_or_else(|| {
            ScreenError::Encode("VTCompressionSessionCreate returned a null session".into())
        })?;
        // SAFETY: `create` returned success and a non-null +1-retained session; `from_raw`
        // takes ownership of that retain (released on drop).
        let session = unsafe { CFRetained::from_raw(session_ptr) };

        configure_session(&session, &cfg)?;

        Ok(Self {
            session,
            sink,
            cfg,
            width: w,
            height: h,
            frame_index: 0,
            bgra: Vec::new(),
            force_keyframe: false,
        })
    }
}

impl H264Encode for VideoToolboxEncoder {
    fn config(&self) -> EncodeConfig {
        self.cfg
    }

    fn force_keyframe(&mut self) -> Result<(), ScreenError> {
        self.force_keyframe = true;
        Ok(())
    }

    /// VideoToolbox retunes a live session: `AverageBitRate` takes effect on the next
    /// frames, with no new IDR (DEFERRED.md #84).
    fn set_bitrate(&mut self, bitrate_bps: u32) -> Result<(), ScreenError> {
        if bitrate_bps == self.cfg.bitrate_bps {
            return Ok(());
        }
        set_i32(
            &self.session,
            unsafe { kVTCompressionPropertyKey_AverageBitRate },
            i32::try_from(bitrate_bps).unwrap_or(i32::MAX),
        )?;
        self.cfg.bitrate_bps = bitrate_bps;
        Ok(())
    }

    fn encode(&mut self, frame: &RawFrame) -> Result<EncodedFrame, ScreenError> {
        if frame.width as i32 != self.width || frame.height as i32 != self.height {
            return Err(ScreenError::Encode(format!(
                "frame {}x{} does not match the session {}x{}",
                frame.width, frame.height, self.width, self.height
            )));
        }
        let bytes_per_row = frame.width as usize * 4;

        // VideoToolbox consumes BGRA. The macOS capture path already delivers BGRA (no copy);
        // an RGBA frame (the synthetic test source) is swizzled into the reusable scratch.
        let base: *const u8 = match frame.format {
            PixelFormat::Bgra => frame.data.as_ptr(),
            PixelFormat::Rgba => {
                swizzle_rgba_to_bgra(&frame.data, &mut self.bgra);
                self.bgra.as_ptr()
            }
        };
        let base = NonNull::new(base as *mut c_void)
            .ok_or_else(|| ScreenError::Encode("frame data pointer was null".into()))?;

        let mut pixel_buffer_ptr: *mut CVPixelBuffer = ptr::null_mut();
        // SAFETY: a no-copy CVPixelBuffer wrapping the frame bytes. The bytes (`frame.data`
        // or `self.bgra`) outlive `pixel_buffer` — both live to the end of this call, and we
        // `complete_frames` (so VideoToolbox is done with the input) and drop `pixel_buffer`
        // before returning. No release callback: we own the memory. Out-param is a valid slot.
        let cv_status = unsafe {
            objc2_core_video::CVPixelBufferCreateWithBytes(
                None,
                frame.width as usize,
                frame.height as usize,
                kCVPixelFormatType_32BGRA,
                base,
                bytes_per_row,
                None,
                ptr::null_mut(),
                None,
                NonNull::from(&mut pixel_buffer_ptr),
            )
        };
        if cv_status != 0 {
            return Err(ScreenError::Encode(format!(
                "CVPixelBufferCreateWithBytes failed: CVReturn {cv_status}"
            )));
        }
        let pixel_buffer_ptr = NonNull::new(pixel_buffer_ptr).ok_or_else(|| {
            ScreenError::Encode("CVPixelBufferCreateWithBytes returned null".into())
        })?;
        // SAFETY: non-null +1-retained pixel buffer; take ownership (released when dropped).
        let pixel_buffer = unsafe { CFRetained::from_raw(pixel_buffer_ptr) };

        let timescale = self.cfg.fps.max(1) as i32;
        // SAFETY: `CMTime::new` just packs a valid numeric time (value/timescale); marked
        // `unsafe` by the bindings but has no preconditions beyond a non-zero timescale.
        let (pts, duration) = unsafe {
            (
                CMTime::new(self.frame_index, timescale),
                CMTime::new(1, timescale),
            )
        };
        self.frame_index = self.frame_index.saturating_add(1);

        // A requested keyframe rides this frame's properties (`ForceKeyFrame = true`).
        let frame_properties = if std::mem::take(&mut self.force_keyframe) {
            // SAFETY: reading an interned, immutable CFString constant exported by
            // VideoToolbox; it lives for the whole process.
            let key: &CFString = unsafe { kVTEncodeFrameOptionKey_ForceKeyFrame };
            Some(CFDictionary::<CFString, CFBoolean>::from_slices(
                &[key],
                &[CFBoolean::new(true)],
            ))
        } else {
            None
        };
        // SAFETY: encode the just-built pixel buffer (deref to &CVImageBuffer), with the
        // optional frame-properties dictionary (a live CFDictionary VideoToolbox retains
        // as needed). No source refcon / info-flags out. Returns an OSStatus.
        let enc_status = unsafe {
            self.session.encode_frame(
                &pixel_buffer,
                pts,
                duration,
                frame_properties.as_deref().map(|d| d.as_opaque()),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if enc_status != 0 {
            return Err(ScreenError::Encode(format!(
                "VTCompressionSessionEncodeFrame failed: OSStatus {enc_status}"
            )));
        }
        // Flush so the output callback for this frame has fired before we drain (synchronous
        // per-frame semantics). kCMTimeInvalid = "complete all pending frames".
        // SAFETY: valid session; the argument is a by-value CMTime.
        let done_status = unsafe { self.session.complete_frames(cm_time_invalid()) };
        if done_status != 0 {
            return Err(ScreenError::Encode(format!(
                "VTCompressionSessionCompleteFrames failed: OSStatus {done_status}"
            )));
        }
        // VideoToolbox is finished with the input; drop the pixel buffer before the backing
        // bytes could change.
        drop(pixel_buffer);

        if let Some(status) = self.sink.take_error() {
            return Err(ScreenError::Encode(format!(
                "VideoToolbox output callback reported OSStatus {status}"
            )));
        }
        // Normally exactly one sample per frame; concatenate defensively if more, OR-ing the
        // keyframe flag. Empty (no output this frame) yields an empty Annex-B → caller skips.
        let mut annexb = Vec::new();
        let mut keyframe = false;
        for f in self.sink.drain() {
            keyframe |= f.keyframe;
            annexb.extend_from_slice(&f.annexb);
        }
        Ok(EncodedFrame { annexb, keyframe })
    }
}

impl Drop for VideoToolboxEncoder {
    fn drop(&mut self) {
        // Stop the session BEFORE its fields drop, so no in-flight callback can touch the
        // `sink` after it is freed. We `complete_frames` after every encode, so there are no
        // pending frames here; invalidate is belt-and-suspenders.
        // SAFETY: valid session; `invalidate` is idempotent and takes no arguments.
        unsafe { self.session.invalidate() };
    }
}

/// Apply the realtime, P-only, periodic-IDR configuration to a fresh session. A failed
/// property set flattens to [`ScreenError::Encode`] so the caller falls back to software.
fn configure_session(
    session: &VTCompressionSession,
    cfg: &EncodeConfig,
) -> Result<(), ScreenError> {
    // Realtime, low-latency: emit each frame's output promptly.
    set_bool(session, unsafe { kVTCompressionPropertyKey_RealTime }, true)?;
    // No B-frames / reordering → a pure I+P chain that matches the muxer's monotonic
    // baseMediaDecodeTime (decode order == presentation order).
    set_bool(
        session,
        unsafe { kVTCompressionPropertyKey_AllowFrameReordering },
        false,
    )?;
    // Constrained-Baseline-equivalent: minimal decoder requirements; WKWebView decodes it
    // over MSE (mirrors the software backend's Baseline choice).
    set_string(
        session,
        unsafe { kVTCompressionPropertyKey_ProfileLevel },
        unsafe { kVTProfileLevel_H264_Baseline_AutoLevel },
    )?;
    set_i32(
        session,
        unsafe { kVTCompressionPropertyKey_AverageBitRate },
        cfg.bitrate_bps as i32,
    )?;
    // Periodic IDR by both frame count and wall time (whichever comes first) — the
    // loss-/join-recovery window.
    set_i32(
        session,
        unsafe { kVTCompressionPropertyKey_MaxKeyFrameInterval },
        cfg.idr_interval() as i32,
    )?;
    set_f64(
        session,
        unsafe { kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration },
        KEYFRAME_INTERVAL_SECONDS,
    )?;
    set_i32(
        session,
        unsafe { kVTCompressionPropertyKey_ExpectedFrameRate },
        cfg.fps.max(1) as i32,
    )?;
    // Note: the FIRST encoded frame is always an IDR (VideoToolbox guarantees it to start the
    // stream), so an explicit per-frame ForceKeyFrame property is unnecessary here.
    Ok(())
}

fn set_prop(
    session: &VTCompressionSession,
    key: &CFString,
    value: &CFType,
) -> Result<(), ScreenError> {
    // SAFETY: valid session + interned key CFString + a live value; VTSessionSetProperty
    // copies/retains what it needs. `&VTCompressionSession` derefs to `&VTSession`.
    let status = unsafe { VTSessionSetProperty(session, key, Some(value)) };
    if status != 0 {
        return Err(ScreenError::Encode(format!(
            "VTSessionSetProperty failed: OSStatus {status}"
        )));
    }
    Ok(())
}

fn set_bool(
    session: &VTCompressionSession,
    key: &CFString,
    value: bool,
) -> Result<(), ScreenError> {
    set_prop(session, key, CFBoolean::new(value))
}

fn set_i32(session: &VTCompressionSession, key: &CFString, value: i32) -> Result<(), ScreenError> {
    set_prop(session, key, &CFNumber::new_i32(value))
}

fn set_f64(session: &VTCompressionSession, key: &CFString, value: f64) -> Result<(), ScreenError> {
    set_prop(session, key, &CFNumber::new_f64(value))
}

fn set_string(
    session: &VTCompressionSession,
    key: &CFString,
    value: &CFString,
) -> Result<(), ScreenError> {
    set_prop(session, key, value)
}

/// kCMTimeInvalid — the value `VTCompressionSessionCompleteFrames` interprets as "complete
/// ALL pending frames". Constructed directly (the Valid flag cleared) so no extern static
/// linkage is needed.
fn cm_time_invalid() -> CMTime {
    CMTime {
        value: 0,
        timescale: 0,
        flags: CMTimeFlags::empty(),
        epoch: 0,
    }
}

/// Swizzle tightly-packed RGBA → BGRA into `dst` (R/B swapped, alpha kept). Only the
/// synthetic-RGBA test path uses this; the macOS capture path is already BGRA.
fn swizzle_rgba_to_bgra(src: &[u8], dst: &mut Vec<u8>) {
    dst.clear();
    dst.reserve(src.len());
    // A trailing partial pixel (len not a multiple of 4) is ignored, as before.
    let (pixels, _partial) = src.as_chunks::<4>();
    for &[r, g, b, a] in pixels {
        dst.extend_from_slice(&[b, g, r, a]);
    }
}

/// The VideoToolbox compression output callback. Runs on a VideoToolbox-owned thread; reads
/// the refcon back as the [`OutputSink`], normalizes the sample to Annex-B, and pushes the
/// bytes. Never panics (it is C FFI): all failures fold to a recorded OSStatus.
unsafe extern "C-unwind" fn compression_output_callback(
    output_callback_ref_con: *mut c_void,
    _source_frame_ref_con: *mut c_void,
    status: i32,
    _info_flags: VTEncodeInfoFlags,
    sample_buffer: *mut CMSampleBuffer,
) {
    if output_callback_ref_con.is_null() {
        return;
    }
    // SAFETY: the refcon is the `*const OutputSink` we passed to `create`, pointing at the
    // heap-pinned sink that outlives the session (invalidated before the sink is freed).
    let sink = unsafe { &*(output_callback_ref_con as *const OutputSink) };
    if status != 0 {
        sink.record_error(status);
        return;
    }
    // SAFETY: a successful callback delivers a valid sample buffer; null only on error.
    let Some(sample) = (unsafe { sample_buffer.as_ref() }) else {
        return;
    };
    // SAFETY: `sample` is a valid CMSampleBuffer for the duration of the callback.
    match unsafe { sample_to_annexb(sample) } {
        Ok(frame) => sink.push(frame),
        Err(status) => sink.record_error(status),
    }
}

/// Convert one encoded `CMSampleBuffer` (AVCC NALs + parameter sets in the format
/// description) into an Annex-B [`EncodedFrame`], prepending SPS+PPS before an IDR so each
/// keyframe self-initializes the decoder (mirrors openh264's `ConstantId`). Errors return the
/// offending OSStatus (sentinel `-1` for a missing-data shape we never expect).
///
/// SAFETY: caller passes a valid `CMSampleBuffer`.
unsafe fn sample_to_annexb(sample: &CMSampleBuffer) -> Result<EncodedFrame, i32> {
    // SAFETY: valid sample; `format_description` returns the (retained) description or None.
    let format = unsafe { sample.format_description() }.ok_or(-1)?;

    // Parameter set 0 (SPS) — also yields the NAL length-prefix size used by the block buffer.
    let mut sps_ptr: *const u8 = ptr::null();
    let mut sps_size: usize = 0;
    let mut set_count: usize = 0;
    let mut nal_len_hdr: c_int = 0;
    // SAFETY: out-params are valid local slots; the function writes a pointer INTO the format
    // description's storage (valid while `format` is retained) plus the sizes/counts.
    let st = unsafe {
        CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
            &format,
            0,
            &mut sps_ptr,
            &mut sps_size,
            &mut set_count,
            &mut nal_len_hdr,
        )
    };
    if st != 0 {
        return Err(st);
    }
    let sps = nal_bytes(sps_ptr, sps_size)?;

    let mut pps: Vec<u8> = Vec::new();
    if set_count >= 2 {
        let mut pps_ptr: *const u8 = ptr::null();
        let mut pps_size: usize = 0;
        let mut count2: usize = 0;
        let mut nal_len2: c_int = 0;
        // SAFETY: as above, index 1 (PPS).
        let st = unsafe {
            CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                &format,
                1,
                &mut pps_ptr,
                &mut pps_size,
                &mut count2,
                &mut nal_len2,
            )
        };
        if st != 0 {
            return Err(st);
        }
        pps = nal_bytes(pps_ptr, pps_size)?;
    }
    let nal_len = (nal_len_hdr.max(1)) as usize;

    // Read the AVCC elementary stream out of the block buffer (one contiguous copy).
    // SAFETY: valid sample; `data_buffer` returns the (retained) block buffer or None.
    let block = unsafe { sample.data_buffer() }.ok_or(-1)?;
    // SAFETY: valid block buffer.
    let total = unsafe { block.data_length() };
    let mut avcc = vec![0u8; total];
    if total > 0 {
        let dest = NonNull::new(avcc.as_mut_ptr() as *mut c_void).ok_or(-1)?;
        // SAFETY: copying exactly `total` bytes into our `total`-sized buffer.
        let st = unsafe { block.copy_data_bytes(0, total, dest) };
        if st != 0 {
            return Err(st);
        }
    }

    // AVCC (length-prefixed) → Annex-B (start codes); detect the keyframe via an IDR slice.
    let mut coded = Vec::with_capacity(total + 8);
    let mut keyframe = false;
    let mut i = 0usize;
    while i + nal_len <= avcc.len() {
        let mut len = 0usize;
        for b in 0..nal_len {
            len = (len << 8) | avcc[i + b] as usize;
        }
        i += nal_len;
        if len == 0 || i + len > avcc.len() {
            break;
        }
        let nal = &avcc[i..i + len];
        if let Some(&first) = nal.first() {
            if first & 0x1F == NAL_TYPE_IDR {
                keyframe = true;
            }
        }
        coded.extend_from_slice(&[0, 0, 0, 1]);
        coded.extend_from_slice(nal);
        i += len;
    }

    let annexb = if keyframe {
        let mut out = Vec::with_capacity(sps.len() + pps.len() + coded.len() + 8);
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(&sps);
        if !pps.is_empty() {
            out.extend_from_slice(&[0, 0, 0, 1]);
            out.extend_from_slice(&pps);
        }
        out.extend_from_slice(&coded);
        out
    } else {
        coded
    };
    Ok(EncodedFrame { annexb, keyframe })
}

/// Copy a parameter-set NAL out of VideoToolbox-owned storage into an owned `Vec`.
///
/// SAFETY: `ptr`/`size` come from `CMVideoFormatDescriptionGetH264ParameterSetAtIndex` and
/// point at valid storage for `size` bytes.
fn nal_bytes(ptr: *const u8, size: usize) -> Result<Vec<u8>, i32> {
    if ptr.is_null() {
        return Err(-1);
    }
    // SAFETY: per the contract above; `size` may be 0 (empty slice is fine).
    Ok(unsafe { slice::from_raw_parts(ptr, size) }.to_vec())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::frame::PixelFormat;

    /// A mostly-static synthetic frame: dark background + a small bright square that nudges,
    /// so the inter-frame residual is small and VideoToolbox reliably prefers P-frames between
    /// the periodic IDRs (mirrors the openh264 cadence test). RGBA → exercises the swizzle.
    fn moving_frame(w: u32, h: u32, t: u32) -> RawFrame {
        let mut data = vec![16u8; (w * h * 4) as usize];
        for px in data.chunks_mut(4) {
            px[3] = 255;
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

    /// Find the first NAL of a given type in an Annex-B buffer (4-byte start codes only — what
    /// this encoder emits). Returns whether any was present.
    fn has_nal_type(annexb: &[u8], nal_type: u8) -> bool {
        let mut i = 0usize;
        while i + 4 < annexb.len() {
            if annexb[i] == 0 && annexb[i + 1] == 0 && annexb[i + 2] == 0 && annexb[i + 3] == 1 {
                if let Some(&hdr) = annexb.get(i + 4) {
                    if hdr & 0x1F == nal_type {
                        return true;
                    }
                }
                i += 4;
            } else {
                i += 1;
            }
        }
        false
    }

    /// Headline cadence guarantee for the HARDWARE backend (mirrors the openh264 test): the
    /// first emitted frame is an IDR carrying SPS+PPS, a periodic IDR recurs at ≈ `2 * fps`,
    /// and P-frames appear between. Runs on the macOS CI runner (VideoToolbox is
    /// software-backed when no HW encoder exists). If the encoder cannot even be created
    /// (headless CI with no VideoToolbox), the test degrades to a clear skip rather than a
    /// failure — but it ALWAYS proves the FFI path links and constructs.
    #[test]
    fn videotoolbox_periodic_idr_cadence_with_p_frames_between() {
        let fps = 12u32;
        let cfg = EncodeConfig {
            fps,
            bitrate_bps: 2_500_000,
        };
        let period = cfg.idr_interval() as usize; // 24
        let (w, h) = (160u32, 120u32);

        let mut enc = match VideoToolboxEncoder::new(w, h, cfg) {
            Ok(enc) => enc,
            Err(e) => {
                eprintln!("VideoToolbox unavailable in this environment, skipping: {e}");
                return;
            }
        };

        let mut flags: Vec<bool> = Vec::new();
        let mut first_keyframe_annexb: Option<Vec<u8>> = None;
        for t in 0..(period * 2 + 2) {
            let frame = moving_frame(w, h, t as u32);
            let e = enc.encode(&frame).expect("encode");
            if e.annexb.is_empty() {
                continue;
            }
            if first_keyframe_annexb.is_none() && e.keyframe {
                first_keyframe_annexb = Some(e.annexb.clone());
            }
            flags.push(e.keyframe);
        }

        // The encoder produced output; if it silently emitted nothing (some headless setups),
        // treat as a skip rather than a spurious failure.
        if flags.is_empty() {
            eprintln!("VideoToolbox produced no output in this environment, skipping");
            return;
        }

        // A fresh stream opens with an IDR that self-initializes the decoder (SPS + PPS + IDR).
        assert!(flags[0], "stream starts with an IDR: {flags:?}");
        let first = first_keyframe_annexb.expect("a keyframe segment was captured");
        assert!(
            has_nal_type(&first, 7),
            "the opening keyframe carries an SPS (NAL type 7)"
        );
        assert!(
            has_nal_type(&first, 8),
            "the opening keyframe carries a PPS (NAL type 8)"
        );
        assert!(
            has_nal_type(&first, NAL_TYPE_IDR),
            "the opening keyframe carries an IDR slice (NAL type 5)"
        );

        // There ARE P-frames between IDRs (the point of inter-frame coding).
        let upto = period.min(flags.len());
        assert!(
            flags[1..upto].iter().any(|k| !k),
            "P-frames appear between IDRs: {flags:?}"
        );

        // The IDR is PERIODIC at ≈ 2*fps (not every frame). Find the next keyframe after 0.
        let kf_idx: Vec<usize> = flags
            .iter()
            .enumerate()
            .filter(|(_, k)| **k)
            .map(|(i, _)| i)
            .collect();
        assert!(kf_idx.len() >= 2, "an IDR recurs periodically: {kf_idx:?}");
        let second = kf_idx[1];
        assert!(
            (period - 2..=period + 2).contains(&second),
            "IDR period ≈ 2*fps: {kf_idx:?}"
        );
    }

    /// A forced keyframe lands on the next frame mid-GOP, and a live bitrate change keeps
    /// the session (no new IDR needed) and reports the new rate. Skips like the cadence
    /// test where VideoToolbox cannot be created.
    #[test]
    fn videotoolbox_force_keyframe_and_live_bitrate() {
        let cfg = EncodeConfig {
            fps: 12,
            bitrate_bps: 2_500_000,
        };
        let (w, h) = (160u32, 120u32);
        let mut enc = match VideoToolboxEncoder::new(w, h, cfg) {
            Ok(enc) => enc,
            Err(e) => {
                eprintln!("VideoToolbox unavailable in this environment, skipping: {e}");
                return;
            }
        };
        let mut t = 0u32;
        let mut next = |enc: &mut VideoToolboxEncoder| loop {
            let e = enc.encode(&moving_frame(w, h, t)).expect("encode");
            t += 1;
            if !e.annexb.is_empty() {
                return e.keyframe;
            }
        };
        assert!(next(&mut enc), "opens on an IDR");
        for _ in 0..4 {
            next(&mut enc);
        }
        enc.force_keyframe().expect("force");
        assert!(next(&mut enc), "the forced frame is an IDR");
        enc.set_bitrate(800_000).expect("retune");
        assert_eq!(enc.config().bitrate_bps, 800_000);
        next(&mut enc);
    }
}
