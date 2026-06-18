//! [`CpalAudioSource`] — a real microphone [`AudioSource`] with device-change recovery
//! and native-rate→48 kHz resampling.
//!
//! # The `cpal::Stream` is `!Send` constraint (the central design point)
//! cpal deliberately makes `Stream` `!Send`, so it can NEVER be a field of the value
//! handed to the async runner ([`crate::CpalBackend::capture`] returns `Box<dyn
//! AudioSource + Send>`). A DEDICATED `std::thread` owns the stream for its whole life.
//! The `CpalAudioSource` value holds only Send things: the current ring consumer, a
//! channel of FRESH ring consumers (handed over on each device rebuild), the resampler,
//! a stop flag, and the `JoinHandle`.
//!
//! # Device-change recovery (the rebuild loop)
//! cpal's error callback (a device unplugged / a Bluetooth profile switch) raises a
//! `rebuild` flag instead of letting the stream die silently. The device thread parks
//! on that flag; when it trips it drops the dead stream, re-resolves the device, builds
//! a FRESH ring (rtrb is SPSC — the callback owns the producer, so a new stream needs a
//! new ring), hands the new consumer to this struct over an `mpsc` channel, and resumes.
//! `next_frame` swaps to the newest consumer (dropping any stale buffered audio — the
//! device changed) before reading.
//!
//! # Resampling
//! The realtime callback pushes NATIVE-rate mono `i16` into the ring. `next_frame`
//! resamples to a 960-sample 48 kHz frame on the runner thread (see [`crate::resample`]);
//! at a 48 kHz device it passes through untouched (exact).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use cpal::traits::{DeviceTrait, StreamTrait};
use cpal::{SampleFormat, StreamConfig, SupportedStreamConfig};
use harmony_media_io::{AudioSource, FRAME_SAMPLES};
use rtrb::{Consumer, Producer, RingBuffer};

use crate::convert::{f32_to_i16, u16_to_i16};
use crate::device::{
    interruptible_sleep, next_backoff, park_until_stop_or_rebuild, resolve_input_device,
    DeviceInfo, BACKOFF_BASE,
};
use crate::error::MediaCpalError;
use crate::pump::{capture_into, pop_frame};
use crate::resample::{needs_resampling, CaptureResampler};
use crate::ring_capacity;

/// A fresh capture ring handed from the device thread to the runner-facing source on
/// each (re)build, with the device's negotiated native sample rate.
struct SourceHandoff {
    ring: Consumer<i16>,
    sample_rate: u32,
}

/// A real microphone capture source. Yields the next 20 ms mono frame at 48 kHz, or
/// `None` when fewer than a frame are buffered / the device is (re)building / muted.
pub struct CpalAudioSource {
    /// New ring consumers from the device thread (one per (re)build).
    handoff_rx: std::sync::mpsc::Receiver<SourceHandoff>,
    /// The current ring consumer (the realtime callback fills its producer end).
    current: Option<Consumer<i16>>,
    /// `None` => 48 kHz passthrough (exact); `Some` => resample native→48 kHz.
    resampler: Option<CaptureResampler>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    muted: Option<Arc<AtomicBool>>,
}

impl CpalAudioSource {
    /// Open the input device (`device` by name, else the system default) and start
    /// capturing. `muted`, when supplied, gates the mic (drains the backlog + yields
    /// `None`). Blocks until the device thread reports the first stream came up (or
    /// failed). After that, a device change is recovered automatically by the thread.
    pub fn new(
        device: Option<String>,
        muted: Option<Arc<AtomicBool>>,
    ) -> Result<Self, MediaCpalError> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let (handoff_tx, handoff_rx) = std::sync::mpsc::channel();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();

        let thread = std::thread::Builder::new()
            .name("harmony-mic".to_string())
            .spawn(move || run_input_thread(device, &stop_thread, &handoff_tx, &ready_tx))
            .map_err(|e| MediaCpalError::Thread("input", e.to_string()))?;

        match ready_rx.recv() {
            Ok(Ok(info)) => {
                tracing::info!(
                    channels = info.channels,
                    sample_rate = info.sample_rate,
                    "cpal microphone capture started"
                );
                Ok(Self {
                    handoff_rx,
                    current: None,
                    resampler: None,
                    stop,
                    thread: Some(thread),
                    muted,
                })
            }
            // The thread already returned after sending the error; join is immediate.
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            Err(_) => Err(MediaCpalError::ThreadGone("input")),
        }
    }

    /// Swap to a freshly (re)built ring, (re)building the resampler for its rate. The
    /// previous ring's buffered audio is dropped — the device changed, so it is stale.
    fn apply_handoff(&mut self, handoff: SourceHandoff) {
        self.resampler = if needs_resampling(handoff.sample_rate) {
            match CaptureResampler::new(handoff.sample_rate) {
                Ok(rs) => Some(rs),
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        rate = handoff.sample_rate,
                        "could not build capture resampler; captured audio will be wrong-pitched"
                    );
                    None
                }
            }
        } else {
            None
        };
        self.current = Some(handoff.ring);
    }
}

impl AudioSource for CpalAudioSource {
    fn next_frame(&mut self) -> Option<Vec<i16>> {
        // Pick up the newest ring if the device (re)built since last call.
        while let Ok(handoff) = self.handoff_rx.try_recv() {
            self.apply_handoff(handoff);
        }
        let muted = self
            .muted
            .as_ref()
            .is_some_and(|m| m.load(Ordering::Relaxed));
        let ring = self.current.as_mut()?;
        if muted {
            // Drain the backlog so unmuting resumes from live audio, not a stale burst.
            while ring.pop().is_ok() {}
            return None;
        }
        match self.resampler.as_mut() {
            // 48 kHz passthrough: pop exactly one 960-sample frame, untouched.
            None => pop_frame(ring, FRAME_SAMPLES),
            // Resample native→48 kHz: pop exactly the native frames rubato needs next.
            Some(resampler) => {
                let need = resampler.input_frames_next();
                if ring.slots() < need {
                    return None;
                }
                let mut native = Vec::with_capacity(need);
                for _ in 0..need {
                    match ring.pop() {
                        Ok(s) => native.push(s),
                        Err(_) => return None, // unreachable given the slots() check
                    }
                }
                match resampler.process(&native) {
                    Ok(frame) => Some(frame),
                    Err(e) => {
                        tracing::warn!(error = %e, "capture resample failed; dropping frame");
                        None
                    }
                }
            }
        }
    }
}

impl Drop for CpalAudioSource {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}

/// The dedicated input thread: build the stream (which it OWNS), report the first
/// outcome, and loop rebuilding it across device changes until stopped. The
/// `cpal::Stream` never leaves this thread.
fn run_input_thread(
    device_name: Option<String>,
    stop: &AtomicBool,
    handoff_tx: &std::sync::mpsc::Sender<SourceHandoff>,
    ready: &std::sync::mpsc::Sender<Result<DeviceInfo, MediaCpalError>>,
) {
    let rebuild = Arc::new(AtomicBool::new(false));
    let mut first = true;
    let mut backoff = BACKOFF_BASE;
    loop {
        if stop.load(Ordering::Acquire) {
            return;
        }
        rebuild.store(false, Ordering::Release);
        match build_input_stream(device_name.as_deref(), Arc::clone(&rebuild)) {
            Ok((stream, info, consumer)) => match stream.play() {
                Ok(()) => {
                    if handoff_tx
                        .send(SourceHandoff {
                            ring: consumer,
                            sample_rate: info.sample_rate,
                        })
                        .is_err()
                    {
                        return; // the runner-facing source was dropped
                    }
                    if first {
                        let _ = ready.send(Ok(info));
                        first = false;
                    } else {
                        tracing::info!(
                            channels = info.channels,
                            sample_rate = info.sample_rate,
                            "cpal microphone capture rebuilt after a device change"
                        );
                    }
                    backoff = BACKOFF_BASE;
                    park_until_stop_or_rebuild(stop, &rebuild);
                    drop(stream); // stops the device
                    if stop.load(Ordering::Acquire) {
                        return;
                    }
                    tracing::warn!("cpal input device changed; rebuilding capture stream");
                    interruptible_sleep(stop, BACKOFF_BASE);
                }
                Err(e) => {
                    let err = MediaCpalError::PlayStream("input", e.to_string());
                    if first {
                        let _ = ready.send(Err(err));
                        return;
                    }
                    tracing::warn!(error = %err, "cpal input restart failed; retrying");
                    interruptible_sleep(stop, backoff);
                    backoff = next_backoff(backoff);
                }
            },
            Err(e) => {
                if first {
                    let _ = ready.send(Err(e));
                    return;
                }
                tracing::warn!(error = %e, "cpal input device unavailable; retrying");
                interruptible_sleep(stop, backoff);
                backoff = next_backoff(backoff);
            }
        }
    }
}

/// Build (but do not start) the input stream, returning it plus the negotiated layout
/// and the runner-facing ring consumer. `rebuild` is raised by the stream's error
/// callback so the device thread knows to rebuild.
fn build_input_stream(
    device_name: Option<&str>,
    rebuild: Arc<AtomicBool>,
) -> Result<(cpal::Stream, DeviceInfo, Consumer<i16>), MediaCpalError> {
    let device = resolve_input_device(device_name).ok_or(MediaCpalError::NoDevice("input"))?;
    let supported = choose_input_config(&device)?;
    let sample_format = supported.sample_format();
    let config: StreamConfig = supported.config();
    let channels = config.channels as usize;
    let info = DeviceInfo {
        channels: config.channels,
        sample_rate: config.sample_rate,
    };
    let (producer, consumer) = RingBuffer::<i16>::new(ring_capacity(info.sample_rate));
    let mut producer: Producer<i16> = producer;
    let on_err = move |e: cpal::Error| {
        tracing::warn!(error = %e, "cpal input stream error; scheduling a rebuild");
        rebuild.store(true, Ordering::Release);
    };

    // Only one match arm runs (they are alternative paths), so moving `producer` and
    // `on_err` into each arm's closures is sound.
    let stream = match sample_format {
        SampleFormat::F32 => device.build_input_stream::<f32, _, _>(
            config,
            move |data, _| capture_into(data, channels, &mut producer, f32_to_i16),
            on_err,
            None,
        ),
        SampleFormat::I16 => device.build_input_stream::<i16, _, _>(
            config,
            move |data, _| capture_into(data, channels, &mut producer, |s| s),
            on_err,
            None,
        ),
        SampleFormat::U16 => device.build_input_stream::<u16, _, _>(
            config,
            move |data, _| capture_into(data, channels, &mut producer, u16_to_i16),
            on_err,
            None,
        ),
        other => {
            return Err(MediaCpalError::UnsupportedFormat(
                "input",
                format!("{other:?}"),
            ))
        }
    }
    .map_err(|e| MediaCpalError::BuildStream("input", e.to_string()))?;
    Ok((stream, info, consumer))
}

/// Choose an input config we can convert. PREFER 48 kHz (the codec rate — a passthrough,
/// no resampling) at the fewest channels; otherwise take the device default and let the
/// runner-thread resampler convert its native rate to 48 kHz.
fn choose_input_config(device: &cpal::Device) -> Result<SupportedStreamConfig, MediaCpalError> {
    let mut best: Option<SupportedStreamConfig> = None;
    if let Ok(ranges) = device.supported_input_configs() {
        for range in ranges {
            if !handled(range.sample_format()) {
                continue;
            }
            if let Some(cfg) = range.try_with_sample_rate(cpal::SAMPLE_RATE_48K) {
                let take = match &best {
                    Some(current) => cfg.channels() < current.channels(),
                    None => true,
                };
                if take {
                    best = Some(cfg);
                }
            }
        }
    }
    if let Some(cfg) = best {
        return Ok(cfg);
    }
    let default = device
        .default_input_config()
        .map_err(|e| MediaCpalError::Config("input", e.to_string()))?;
    tracing::info!(
        sample_rate = default.sample_rate(),
        "input device does not offer 48 kHz; resampling its native rate to 48 kHz"
    );
    Ok(default)
}

/// Whether we have a conversion for this device sample format.
fn handled(format: SampleFormat) -> bool {
    matches!(
        format,
        SampleFormat::F32 | SampleFormat::I16 | SampleFormat::U16
    )
}
