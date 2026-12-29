//! The Windows HARDWARE H.264 encoder backend: a Media Foundation encoder transform (MFT)
//! from the graphics driver (NVIDIA NVENC, AMD AMF, Intel Quick Sync), the Windows twin of
//! [`crate::VideoToolboxEncoder`].
//!
//! Why: the software OpenH264 encoder held a Windows share to a few frames per second at
//! ultrawide sizes (measured 2026-12-29: about 13 fps at 2580x1080 and 7 fps at 3440x1440 on a
//! 4-core machine), and it competes with the game for the CPU. A hardware encoder runs on the
//! GPU's media engine.
//!
//! It emits the SAME contract as the other backends: Annex-B with SPS+PPS before each IDR
//! (prepended from the output type's sequence header if the driver left them out), so the
//! [`crate::Fmp4Muxer`] is unchanged. Input is NV12 in system memory, converted from BGRA
//! on the caller's thread ([`crate::nv12::bgra_to_nv12`]).
//!
//! # Threading
//! All Media Foundation and COM objects live on ONE dedicated thread that initializes COM
//! (multithreaded apartment) and Media Foundation itself; [`MfEncoder`] only holds channels
//! to it, so it is `Send` without any `unsafe impl`, and each call is a synchronous request.
//! Hardware MFTs are asynchronous: the thread follows their `METransformNeedInput` /
//! `METransformHaveOutput` events, with a deadline so a stuck driver turns into an error
//! (and the caller falls back to software) instead of a hang.
//!
//! The crate's `unsafe` is denied elsewhere; this module carries a scoped
//! `#[allow(unsafe_code)]` (in `lib.rs`) and every block is audited.

use std::collections::VecDeque;
use std::mem::ManuallyDrop;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows::core::{Interface, GUID};
use windows::Win32::Media::MediaFoundation::{
    eAVEncCommonRateControlMode_CBR, eAVEncH264VProfile_Base, CODECAPI_AVEncCommonMeanBitRate,
    CODECAPI_AVEncCommonRateControlMode, CODECAPI_AVEncMPVGOPSize,
    CODECAPI_AVEncVideoForceKeyFrame, ICodecAPI, IMFActivate, IMFMediaEventGenerator, IMFMediaType,
    IMFSample, IMFShutdown, IMFTransform, METransformHaveOutput, METransformNeedInput,
    MFCreateMediaType, MFCreateMemoryBuffer, MFCreateSample, MFMediaType_Video, MFShutdown,
    MFStartup, MFTEnumEx, MFVideoFormat_H264, MFVideoFormat_NV12, MFVideoInterlace_Progressive,
    MFSTARTUP_LITE, MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG_HARDWARE,
    MFT_ENUM_FLAG_SORTANDFILTER, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING,
    MFT_MESSAGE_NOTIFY_END_OF_STREAM, MFT_MESSAGE_NOTIFY_END_STREAMING,
    MFT_MESSAGE_NOTIFY_START_OF_STREAM, MFT_OUTPUT_DATA_BUFFER, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES,
    MFT_REGISTER_TYPE_INFO, MF_EVENT_FLAG_NO_WAIT, MF_E_NO_EVENTS_AVAILABLE,
    MF_E_TRANSFORM_NEED_MORE_INPUT, MF_E_TRANSFORM_STREAM_CHANGE, MF_LOW_LATENCY,
    MF_MT_AVG_BITRATE, MF_MT_DEFAULT_STRIDE, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE,
    MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE, MF_MT_MPEG2_PROFILE, MF_MT_MPEG_SEQUENCE_HEADER,
    MF_MT_PIXEL_ASPECT_RATIO, MF_MT_SUBTYPE, MF_TRANSFORM_ASYNC, MF_TRANSFORM_ASYNC_UNLOCK,
    MF_VERSION,
};
use windows::Win32::System::Com::{
    CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_MULTITHREADED,
};
use windows::Win32::System::Variant::{VARIANT, VARIANT_0_0, VT_UI4};

use crate::encode::{EncodeConfig, EncodedFrame, H264Encode};
use crate::error::ScreenError;
use crate::frame::{PixelFormat, RawFrame};
use crate::mux::{nal_type, split_nals};
use crate::nv12::bgra_to_nv12;

/// How long one step may wait on the encoder (its request for input, then the encoded
/// frame) before the call fails. Far above a hardware encoder's per-frame time (a few ms),
/// far below a share's patience.
const STEP_DEADLINE: Duration = Duration::from_millis(500);

/// How long to keep waiting for a frame's output once the encoder already asks for the
/// next frame (it then emits the frame with a later call, one frame late).
const OUTPUT_GRACE: Duration = Duration::from_millis(20);

/// H.264 NAL unit types the output is checked for.
const NAL_IDR: u8 = 5;
const NAL_SPS: u8 = 7;

/// A request to the encoder thread. Each gets exactly one reply.
enum Request {
    /// Encode one NV12 frame.
    Encode(Vec<u8>),
    ForceKeyframe,
    SetBitrate(u32),
}

/// The Windows hardware H.264 encoder (Media Foundation), for one share at a fixed size.
pub struct MfEncoder {
    cfg: EncodeConfig,
    width: u32,
    height: u32,
    /// Requests to the encoder thread; dropping it ends the thread.
    tx: Option<mpsc::Sender<Request>>,
    rx: mpsc::Receiver<Result<EncodedFrame, String>>,
    thread: Option<JoinHandle<()>>,
}

impl MfEncoder {
    /// Find a hardware H.264 encoder and set it up for `width`x`height` NV12 frames. An
    /// error (no hardware encoder, a driver that refuses the size) lets the caller fall back
    /// to the software encoder.
    pub fn new(width: u32, height: u32, cfg: EncodeConfig) -> Result<Self, ScreenError> {
        if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(ScreenError::Encode(format!(
                "hardware encoder needs even, non-zero dimensions, got {width}x{height}"
            )));
        }
        let (tx, requests) = mpsc::channel::<Request>();
        let (replies, rx) = mpsc::channel::<Result<EncodedFrame, String>>();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<String, String>>();
        let thread = std::thread::Builder::new()
            .name("harmony-screen-mf".into())
            .spawn(move || encoder_thread(width, height, cfg, ready_tx, requests, replies))
            .map_err(|e| ScreenError::Encode(format!("spawn encoder thread: {e}")))?;
        match ready_rx.recv() {
            Ok(Ok(name)) => {
                tracing::info!(width, height, fps = cfg.fps, encoder = %name, "screen encode: Media Foundation HW");
                Ok(Self {
                    cfg,
                    width,
                    height,
                    tx: Some(tx),
                    rx,
                    thread: Some(thread),
                })
            }
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(ScreenError::Encode(e))
            }
            Err(_) => {
                let _ = thread.join();
                Err(ScreenError::Encode(
                    "encoder thread exited during setup".into(),
                ))
            }
        }
    }

    fn request(&self, request: Request) -> Result<EncodedFrame, ScreenError> {
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| ScreenError::Encode("encoder stopped".into()))?;
        tx.send(request)
            .map_err(|_| ScreenError::Encode("encoder thread is gone".into()))?;
        self.rx
            .recv()
            .map_err(|_| ScreenError::Encode("encoder thread is gone".into()))?
            .map_err(ScreenError::Encode)
    }
}

impl Drop for MfEncoder {
    fn drop(&mut self) {
        // Closing the request channel ends the thread, which shuts the transform down.
        self.tx = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl H264Encode for MfEncoder {
    fn config(&self) -> EncodeConfig {
        self.cfg
    }

    fn force_keyframe(&mut self) -> Result<(), ScreenError> {
        self.request(Request::ForceKeyframe).map(|_| ())
    }

    fn set_bitrate(&mut self, bitrate_bps: u32) -> Result<(), ScreenError> {
        if bitrate_bps == self.cfg.bitrate_bps {
            return Ok(());
        }
        self.request(Request::SetBitrate(bitrate_bps))?;
        self.cfg.bitrate_bps = bitrate_bps;
        Ok(())
    }

    fn encode(&mut self, frame: &RawFrame) -> Result<EncodedFrame, ScreenError> {
        if (frame.width, frame.height) != (self.width, self.height) {
            return Err(ScreenError::Encode(format!(
                "frame {}x{} does not match the encoder {}x{}",
                frame.width, frame.height, self.width, self.height
            )));
        }
        let bgra;
        let data = match frame.format {
            PixelFormat::Bgra => &frame.data,
            PixelFormat::Rgba => {
                bgra = frame
                    .data
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .flat_map(|&[r, g, b, a]| [b, g, r, a])
                    .collect::<Vec<u8>>();
                &bgra
            }
        };
        self.request(Request::Encode(bgra_to_nv12(
            data,
            frame.width,
            frame.height,
        )))
    }
}

/// The encoder thread: COM + Media Foundation up, the transform built, then one reply per
/// request until the request channel closes.
fn encoder_thread(
    width: u32,
    height: u32,
    cfg: EncodeConfig,
    ready: mpsc::Sender<Result<String, String>>,
    requests: mpsc::Receiver<Request>,
    replies: mpsc::Sender<Result<EncodedFrame, String>>,
) {
    // SAFETY: initializes COM for this thread only (paired with CoUninitialize below).
    let com = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    if com.is_err() {
        let _ = ready.send(Err(format!("COM: {com:?}")));
        return;
    }
    // SAFETY: starts Media Foundation (paired with MFShutdown below).
    if let Err(e) = unsafe { MFStartup(MF_VERSION, MFSTARTUP_LITE) } {
        let _ = ready.send(Err(format!("Media Foundation: {e}")));
        // SAFETY: pairs with the successful CoInitializeEx.
        unsafe { CoUninitialize() };
        return;
    }
    match Mft::open(width, height, cfg) {
        Ok((mut mft, name)) => {
            let _ = ready.send(Ok(name));
            while let Ok(request) = requests.recv() {
                let reply = match request {
                    Request::Encode(nv12) => mft.encode(&nv12),
                    Request::ForceKeyframe => mft
                        .set_codec_u32(&CODECAPI_AVEncVideoForceKeyFrame, 1)
                        .map(|()| empty_frame()),
                    Request::SetBitrate(bps) => mft
                        .set_codec_u32(&CODECAPI_AVEncCommonMeanBitRate, bps)
                        .map(|()| empty_frame()),
                };
                if replies.send(reply).is_err() {
                    break;
                }
            }
            mft.close();
        }
        Err(e) => {
            let _ = ready.send(Err(e));
        }
    }
    // SAFETY: pair with the successful MFStartup / CoInitializeEx above, after every MF
    // object of this thread was released (`mft` dropped at the end of its arm).
    unsafe {
        let _ = MFShutdown();
        CoUninitialize();
    }
}

fn empty_frame() -> EncodedFrame {
    EncodedFrame {
        annexb: Vec::new(),
        keyframe: false,
    }
}

fn err(what: &str, e: windows::core::Error) -> String {
    format!("{what}: {e}")
}

/// One open encoder transform and its streaming state. Lives on the encoder thread only.
struct Mft {
    transform: IMFTransform,
    codec: Option<ICodecAPI>,
    /// Present for an asynchronous (hardware) transform: its event queue.
    events: Option<IMFMediaEventGenerator>,
    /// The transform allocates its output samples (else we must give it one).
    provides_samples: bool,
    output_size: u32,
    fps: u32,
    frame_index: i64,
    /// Input requests the async transform has made and we have not answered yet.
    need_input: u32,
    /// Encoded frames out of the transform, oldest first.
    ready: VecDeque<Vec<u8>>,
    /// SPS+PPS (Annex-B) from the output type, put before an IDR that comes without them.
    sequence_header: Vec<u8>,
}

impl Mft {
    /// Enumerate the hardware H.264 encoders (best first) and open the first that accepts
    /// our setup. Returns it with its name for the log.
    fn open(width: u32, height: u32, cfg: EncodeConfig) -> Result<(Self, String), String> {
        let input = MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: MFVideoFormat_NV12,
        };
        let output = MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: MFVideoFormat_H264,
        };
        let mut list: *mut Option<IMFActivate> = std::ptr::null_mut();
        let mut count = 0u32;
        // SAFETY: the type infos are valid locals; the call allocates `list` (CoTaskMem) with
        // `count` entries, which we take over below and free.
        unsafe {
            MFTEnumEx(
                MFT_CATEGORY_VIDEO_ENCODER,
                MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
                Some(&input),
                Some(&output),
                &mut list,
                &mut count,
            )
        }
        .map_err(|e| err("enumerate encoders", e))?;
        let mut activates: Vec<IMFActivate> = Vec::new();
        if !list.is_null() {
            for i in 0..count as usize {
                // SAFETY: `list` holds `count` initialized entries; each is moved out once
                // (ownership of its reference passes to us) before the array is freed.
                if let Some(a) = unsafe { std::ptr::read(list.add(i)) } {
                    activates.push(a);
                }
            }
            // SAFETY: frees the array MFTEnumEx allocated; its entries were moved out above.
            unsafe { CoTaskMemFree(Some(list as *const core::ffi::c_void)) };
        }
        if activates.is_empty() {
            return Err("no hardware H.264 encoder".into());
        }
        let mut last = String::new();
        for activate in activates {
            let name = friendly_name(&activate);
            match Self::open_one(&activate, width, height, cfg) {
                Ok(mft) => return Ok((mft, name)),
                Err(e) => {
                    tracing::debug!(encoder = %name, error = %e, "hardware encoder refused the setup");
                    // SAFETY: releases the object this activation created, if any.
                    let _ = unsafe { activate.ShutdownObject() };
                    last = format!("{name}: {e}");
                }
            }
        }
        Err(last)
    }

    fn open_one(
        activate: &IMFActivate,
        width: u32,
        height: u32,
        cfg: EncodeConfig,
    ) -> Result<Self, String> {
        // SAFETY: creates the transform this activation describes.
        let transform: IMFTransform =
            unsafe { activate.ActivateObject() }.map_err(|e| err("activate", e))?;
        // An async transform must be unlocked before anything else; it then reports its
        // needs through events.
        // SAFETY: attribute reads/writes on the transform's own attribute store.
        let events = unsafe {
            let attrs = transform
                .GetAttributes()
                .map_err(|e| err("attributes", e))?;
            let is_async = attrs.GetUINT32(&MF_TRANSFORM_ASYNC).unwrap_or(0) != 0;
            if is_async {
                attrs
                    .SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1)
                    .map_err(|e| err("unlock", e))?;
            }
            let _ = attrs.SetUINT32(&MF_LOW_LATENCY, 1);
            if is_async {
                Some(
                    transform
                        .cast::<IMFMediaEventGenerator>()
                        .map_err(|e| err("events", e))?,
                )
            } else {
                None
            }
        };
        let codec = transform.cast::<ICodecAPI>().ok();
        let mut mft = Self {
            transform,
            codec,
            events,
            provides_samples: false,
            output_size: 0,
            fps: cfg.fps.max(1),
            frame_index: 0,
            need_input: 0,
            ready: VecDeque::new(),
            sequence_header: Vec::new(),
        };
        // Codec settings first: some drivers read them when the types are set. Best-effort:
        // a driver that lacks one keeps its default.
        let _ = mft.set_codec_u32(
            &CODECAPI_AVEncCommonRateControlMode,
            eAVEncCommonRateControlMode_CBR.0 as u32,
        );
        let _ = mft.set_codec_u32(&CODECAPI_AVEncCommonMeanBitRate, cfg.bitrate_bps);
        let _ = mft.set_codec_u32(&CODECAPI_AVEncMPVGOPSize, cfg.idr_interval());

        let size = (u64::from(width) << 32) | u64::from(height);
        let rate = (u64::from(cfg.fps.max(1)) << 32) | 1;
        // SAFETY: media types are created and filled locally, then handed to the transform,
        // which copies what it needs. Output type before input type, as encoders require.
        unsafe {
            let out = MFCreateMediaType().map_err(|e| err("output type", e))?;
            out.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                .map_err(|e| err("out major", e))?;
            out.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)
                .map_err(|e| err("out subtype", e))?;
            out.SetUINT32(&MF_MT_AVG_BITRATE, cfg.bitrate_bps)
                .map_err(|e| err("out bitrate", e))?;
            out.SetUINT64(&MF_MT_FRAME_SIZE, size)
                .map_err(|e| err("out size", e))?;
            out.SetUINT64(&MF_MT_FRAME_RATE, rate)
                .map_err(|e| err("out rate", e))?;
            out.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, (1 << 32) | 1)
                .map_err(|e| err("out par", e))?;
            out.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
                .map_err(|e| err("out interlace", e))?;
            out.SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Base.0 as u32)
                .map_err(|e| err("out profile", e))?;
            mft.transform
                .SetOutputType(0, &out, 0)
                .map_err(|e| err("set output type", e))?;

            let inp = MFCreateMediaType().map_err(|e| err("input type", e))?;
            inp.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                .map_err(|e| err("in major", e))?;
            inp.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_NV12)
                .map_err(|e| err("in subtype", e))?;
            inp.SetUINT64(&MF_MT_FRAME_SIZE, size)
                .map_err(|e| err("in size", e))?;
            inp.SetUINT64(&MF_MT_FRAME_RATE, rate)
                .map_err(|e| err("in rate", e))?;
            inp.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, (1 << 32) | 1)
                .map_err(|e| err("in par", e))?;
            inp.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
                .map_err(|e| err("in interlace", e))?;
            inp.SetUINT32(&MF_MT_DEFAULT_STRIDE, width)
                .map_err(|e| err("in stride", e))?;
            mft.transform
                .SetInputType(0, &inp, 0)
                .map_err(|e| err("set input type", e))?;

            let info = mft
                .transform
                .GetOutputStreamInfo(0)
                .map_err(|e| err("output stream info", e))?;
            // Some drivers only take rate settings once the types are set: set them again.
            let _ = mft.set_codec_u32(
                &CODECAPI_AVEncCommonRateControlMode,
                eAVEncCommonRateControlMode_CBR.0 as u32,
            );
            let _ = mft.set_codec_u32(&CODECAPI_AVEncCommonMeanBitRate, cfg.bitrate_bps);
            mft.provides_samples = info.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 as u32 != 0;
            mft.output_size = info.cbSize.max(width * height);
        }
        mft.refresh_sequence_header();
        // SAFETY: plain streaming notifications.
        unsafe {
            mft.transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)
                .map_err(|e| err("begin streaming", e))?;
            mft.transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)
                .map_err(|e| err("start of stream", e))?;
        }
        Ok(mft)
    }

    /// Set a `VT_UI4` codec property.
    fn set_codec_u32(&self, api: &GUID, value: u32) -> Result<(), String> {
        let codec = self
            .codec
            .as_ref()
            .ok_or_else(|| "encoder has no codec settings".to_string())?;
        let mut v = VARIANT::default();
        v.Anonymous.Anonymous = ManuallyDrop::new(VARIANT_0_0 {
            vt: VT_UI4,
            ..Default::default()
        });
        // SAFETY: we just made `Anonymous.Anonymous` the active, VT_UI4-tagged member, so
        // writing its `ulVal` is the matching union field. A VT_UI4 VARIANT owns nothing, so
        // no VariantClear is needed.
        unsafe {
            (*v.Anonymous.Anonymous).Anonymous.ulVal = value;
            codec.SetValue(api, &v)
        }
        .map_err(|e| err("codec setting", e))
    }

    /// Read SPS+PPS from the current output type, if the driver publishes them.
    fn refresh_sequence_header(&mut self) {
        // SAFETY: reads a blob attribute of the transform's current output type into a
        // buffer of the size the attribute reports.
        unsafe {
            let Ok(t) = self.transform.GetOutputCurrentType(0) else {
                return;
            };
            let Ok(size) = t.GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER) else {
                return;
            };
            let mut blob = vec![0u8; size as usize];
            // Only an Annex-B header (start codes) can be put in front of an IDR as is.
            if t.GetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &mut blob, None)
                .is_ok()
                && (blob.starts_with(&[0, 0, 1]) || blob.starts_with(&[0, 0, 0, 1]))
            {
                self.sequence_header = blob;
            }
        }
    }

    /// Encode one NV12 frame and return its Annex-B bytes.
    fn encode(&mut self, nv12: &[u8]) -> Result<EncodedFrame, String> {
        let sample = self.input_sample(nv12)?;
        if self.events.is_some() {
            let deadline = Instant::now() + STEP_DEADLINE;
            while self.need_input == 0 {
                if !self.pump_events()? {
                    if Instant::now() >= deadline {
                        return Err("the hardware encoder stopped asking for frames".into());
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            self.need_input -= 1;
            // SAFETY: hands our sample to the transform, which takes its own reference.
            unsafe { self.transform.ProcessInput(0, &sample, 0) }
                .map_err(|e| err("process input", e))?;
            // Wait for this frame's output. An encoder that asks for the next frame first
            // is holding this one back (some pipeline a frame): give it a short grace, then
            // return nothing this time; the frame comes out with a later call.
            let deadline = Instant::now() + STEP_DEADLINE;
            let mut grace_until: Option<Instant> = None;
            while self.ready.is_empty() {
                if self.need_input > 0 && grace_until.is_none() {
                    grace_until = Some(Instant::now() + OUTPUT_GRACE);
                }
                if !self.pump_events()? {
                    let now = Instant::now();
                    if grace_until.is_some_and(|g| now >= g) {
                        break;
                    }
                    if now >= deadline {
                        return Err("the hardware encoder produced no frame".into());
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        } else {
            // SAFETY: as above (a synchronous transform).
            unsafe { self.transform.ProcessInput(0, &sample, 0) }
                .map_err(|e| err("process input", e))?;
            while let Some(bytes) = self.process_output()? {
                self.ready.push_back(bytes);
            }
        }
        let Some(bytes) = self.ready.pop_front() else {
            return Ok(empty_frame());
        };
        Ok(self.finish(bytes))
    }

    /// Handle every queued event of the async transform. `Ok(false)` when there was none.
    fn pump_events(&mut self) -> Result<bool, String> {
        let Some(events) = self.events.clone() else {
            return Ok(false);
        };
        let mut any = false;
        loop {
            // SAFETY: a non-blocking read of the transform's event queue.
            let event = match unsafe { events.GetEvent(MF_EVENT_FLAG_NO_WAIT) } {
                Ok(e) => e,
                Err(e) if e.code() == MF_E_NO_EVENTS_AVAILABLE => return Ok(any),
                Err(e) => return Err(err("encoder event", e)),
            };
            any = true;
            // SAFETY: reads the event's type.
            let kind = unsafe { event.GetType() }.map_err(|e| err("event type", e))?;
            if kind == METransformNeedInput.0 as u32 {
                self.need_input += 1;
            } else if kind == METransformHaveOutput.0 as u32 {
                if let Some(bytes) = self.process_output()? {
                    self.ready.push_back(bytes);
                }
            }
        }
    }

    /// Pull one encoded sample out of the transform, if it has one.
    fn process_output(&mut self) -> Result<Option<Vec<u8>>, String> {
        let sample = if self.provides_samples {
            None
        } else {
            Some(self.empty_sample(self.output_size)?)
        };
        let mut buffers = [MFT_OUTPUT_DATA_BUFFER {
            dwStreamID: 0,
            pSample: ManuallyDrop::new(sample),
            dwStatus: 0,
            pEvents: ManuallyDrop::new(None),
        }];
        let mut status = 0u32;
        // SAFETY: one valid output buffer for stream 0. Afterwards we take back ownership of
        // the sample and the (unused) event collection the call may have set, so both are
        // released exactly once.
        let result = unsafe { self.transform.ProcessOutput(0, &mut buffers, &mut status) };
        let [ref mut buffer] = buffers;
        // SAFETY: see above; each field is taken exactly once and never read again.
        let sample = unsafe { ManuallyDrop::take(&mut buffer.pSample) };
        // SAFETY: as above.
        drop(unsafe { ManuallyDrop::take(&mut buffer.pEvents) });
        match result {
            Ok(()) => {}
            Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => return Ok(None),
            Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                // The driver changed its output format (often to publish SPS/PPS): take the
                // type it offers and carry on.
                // SAFETY: re-negotiates stream 0's output type with the type the transform
                // itself proposes.
                unsafe {
                    let t: IMFMediaType = self
                        .transform
                        .GetOutputAvailableType(0, 0)
                        .map_err(|e| err("new output type", e))?;
                    self.transform
                        .SetOutputType(0, &t, 0)
                        .map_err(|e| err("set new output type", e))?;
                }
                self.refresh_sequence_header();
                return Ok(None);
            }
            Err(e) => return Err(err("process output", e)),
        }
        let Some(sample) = sample else {
            return Ok(None);
        };
        Ok(Some(sample_bytes(&sample)?))
    }

    /// Wrap an NV12 frame in a timed input sample.
    fn input_sample(&mut self, nv12: &[u8]) -> Result<IMFSample, String> {
        let sample = self.empty_sample(nv12.len() as u32)?;
        // SAFETY: the sample has one buffer of at least `nv12.len()` bytes (made above); we
        // lock it, copy exactly that many bytes, unlock, and set its length.
        unsafe {
            let buffer = sample
                .GetBufferByIndex(0)
                .map_err(|e| err("input buffer", e))?;
            let mut ptr: *mut u8 = std::ptr::null_mut();
            buffer
                .Lock(&mut ptr, None, None)
                .map_err(|e| err("lock input", e))?;
            if ptr.is_null() {
                let _ = buffer.Unlock();
                return Err("input buffer has no memory".into());
            }
            std::ptr::copy_nonoverlapping(nv12.as_ptr(), ptr, nv12.len());
            buffer.Unlock().map_err(|e| err("unlock input", e))?;
            buffer
                .SetCurrentLength(nv12.len() as u32)
                .map_err(|e| err("input length", e))?;
            let duration = 10_000_000 / i64::from(self.fps);
            sample
                .SetSampleTime(self.frame_index * duration)
                .map_err(|e| err("sample time", e))?;
            sample
                .SetSampleDuration(duration)
                .map_err(|e| err("sample duration", e))?;
        }
        self.frame_index += 1;
        Ok(sample)
    }

    /// A sample with one empty memory buffer of `size` bytes.
    fn empty_sample(&self, size: u32) -> Result<IMFSample, String> {
        // SAFETY: plain object creation; the buffer is handed to the sample, which keeps it.
        unsafe {
            let buffer = MFCreateMemoryBuffer(size).map_err(|e| err("memory buffer", e))?;
            let sample = MFCreateSample().map_err(|e| err("sample", e))?;
            sample
                .AddBuffer(&buffer)
                .map_err(|e| err("add buffer", e))?;
            Ok(sample)
        }
    }

    /// Mark the keyframe and make sure an IDR carries its SPS/PPS.
    fn finish(&self, bytes: Vec<u8>) -> EncodedFrame {
        let types: Vec<u8> = split_nals(&bytes).into_iter().map(nal_type).collect();
        let keyframe = types.contains(&NAL_IDR);
        if keyframe && !types.contains(&NAL_SPS) && !self.sequence_header.is_empty() {
            let mut annexb = self.sequence_header.clone();
            annexb.extend_from_slice(&bytes);
            return EncodedFrame { annexb, keyframe };
        }
        EncodedFrame {
            annexb: bytes,
            keyframe,
        }
    }

    /// Tell the transform the stream ends and shut it down.
    fn close(&mut self) {
        // SAFETY: streaming notifications and an optional shutdown of the transform; all
        // best-effort while tearing down.
        unsafe {
            let _ = self
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
            let _ = self
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
            if let Ok(shutdown) = self.transform.cast::<IMFShutdown>() {
                let _ = shutdown.Shutdown();
            }
        }
    }
}

/// The bytes of an output sample.
fn sample_bytes(sample: &IMFSample) -> Result<Vec<u8>, String> {
    // SAFETY: locks the sample's contiguous buffer, copies `len` bytes from it, unlocks.
    unsafe {
        let buffer = sample
            .ConvertToContiguousBuffer()
            .map_err(|e| err("output buffer", e))?;
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len = 0u32;
        buffer
            .Lock(&mut ptr, None, Some(&mut len))
            .map_err(|e| err("lock output", e))?;
        let bytes = if ptr.is_null() {
            Vec::new()
        } else {
            std::slice::from_raw_parts(ptr, len as usize).to_vec()
        };
        buffer.Unlock().map_err(|e| err("unlock output", e))?;
        Ok(bytes)
    }
}

/// The encoder's name, for the log.
fn friendly_name(activate: &IMFActivate) -> String {
    use windows::Win32::Media::MediaFoundation::MFT_FRIENDLY_NAME_Attribute;
    let mut buf = [0u16; 256];
    let mut len = 0u32;
    // SAFETY: writes at most `buf.len()` UTF-16 units and their count into our locals.
    match unsafe { activate.GetString(&MFT_FRIENDLY_NAME_Attribute, &mut buf, Some(&mut len)) } {
        Ok(()) => String::from_utf16_lossy(buf.get(..len as usize).unwrap_or(&[])),
        Err(_) => "hardware H.264 encoder".into(),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::capture::{ScreenCapture, SyntheticScreenCapture};

    /// On a Windows machine with a hardware encoder, frames come out as Annex-B H.264 that
    /// opens on an IDR with its SPS. CI runners have no GPU encoder: then the test only
    /// checks that opening fails cleanly (the caller's software fallback), and says so.
    #[test]
    fn hardware_encoder_emits_annexb_with_sps_before_the_idr() {
        let cfg = EncodeConfig {
            fps: 30,
            bitrate_bps: 2_000_000,
        };
        let mut enc = match MfEncoder::new(320, 240, cfg) {
            Ok(enc) => enc,
            Err(e) => {
                eprintln!("no hardware H.264 encoder here ({e}); the software one is used");
                return;
            }
        };
        let mut cap = SyntheticScreenCapture::new(320, 240).expect("source");
        let mut frames = Vec::new();
        for _ in 0..10 {
            let f = enc
                .encode(&cap.next_frame().expect("frame"))
                .expect("encode");
            if !f.annexb.is_empty() {
                frames.push(f);
            }
        }
        let first = frames.first().expect("some output");
        assert!(first.keyframe, "the stream opens on an IDR");
        let types: Vec<u8> = split_nals(&first.annexb)
            .into_iter()
            .map(nal_type)
            .collect();
        assert!(
            types.contains(&NAL_SPS),
            "the IDR carries its SPS: {types:?}"
        );
        enc.force_keyframe().expect("force");
        enc.set_bitrate(1_000_000).expect("bitrate");
    }
}
