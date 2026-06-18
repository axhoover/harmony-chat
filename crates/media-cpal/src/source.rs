//! [`CpalAudioSource`] — a real default-microphone [`AudioSource`].
//!
//! # The `cpal::Stream` is `!Send` constraint (the central design point)
//! cpal deliberately makes `Stream` `!Send`, so it can NEVER be a field of the
//! value handed to the async runner ([`crate::CpalBackend::capture`] returns
//! `Box<dyn AudioSource + Send>`). Instead a DEDICATED `std::thread` builds the
//! stream, `play()`s it, and PARKS to keep it alive — the `Stream` lives ONLY on
//! that thread. The `CpalAudioSource` value holds only the Send ring consumer + a
//! stop flag + the `JoinHandle`. On drop it signals stop, unparks, and joins the
//! thread (which drops the stream, stopping the device).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{SampleFormat, StreamConfig, SupportedStreamConfig};
use harmony_media_io::{AudioSource, FRAME_SAMPLES};
use rtrb::{Consumer, Producer, RingBuffer};

use crate::convert::{f32_to_i16, u16_to_i16};
use crate::error::MediaCpalError;
use crate::pump::{capture_into, pop_frame};
use crate::{park_until_stopped, RING_CAPACITY};

/// What [`build_input_stream`] reports back once the device is up.
struct DeviceInfo {
    channels: u16,
    sample_rate: u32,
}

/// A real microphone capture source. Yields the next 20 ms mono frame from a
/// lock-free ring the cpal callback fills, or `None` when fewer than a frame are
/// buffered (the runner's capture tick tolerates `None`). When `muted` is set and
/// raised, it drains the backlog and yields `None` (the mic is gated with no runner
/// round-trip — the app flips the flag from its Mute button).
pub struct CpalAudioSource {
    rx: Consumer<i16>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    muted: Option<Arc<AtomicBool>>,
}

impl CpalAudioSource {
    /// Open the default input device at 48 kHz and start capturing. `muted`, when
    /// supplied, gates the mic (see the struct docs). Blocks until the device
    /// thread reports the stream came up (or failed).
    pub fn new(muted: Option<Arc<AtomicBool>>) -> Result<Self, MediaCpalError> {
        let (ring_tx, ring_rx) = RingBuffer::<i16>::new(RING_CAPACITY);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();

        let thread = std::thread::Builder::new()
            .name("harmony-mic".to_string())
            .spawn(move || run_input_thread(ring_tx, &stop_thread, &ready_tx))
            .map_err(|e| MediaCpalError::Thread("input", e.to_string()))?;

        match ready_rx.recv() {
            Ok(Ok(info)) => {
                tracing::info!(
                    channels = info.channels,
                    sample_rate = info.sample_rate,
                    "cpal microphone capture started"
                );
                Ok(Self {
                    rx: ring_rx,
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
}

impl AudioSource for CpalAudioSource {
    fn next_frame(&mut self) -> Option<Vec<i16>> {
        if self
            .muted
            .as_ref()
            .is_some_and(|m| m.load(Ordering::Relaxed))
        {
            // Drain the backlog so unmuting resumes from live audio, not a stale burst.
            while self.rx.pop().is_ok() {}
            return None;
        }
        pop_frame(&mut self.rx, FRAME_SAMPLES)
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

/// The body of the dedicated input thread: build the stream (which it then OWNS),
/// start it, report the outcome, and park until stopped. The `cpal::Stream` never
/// leaves this thread.
fn run_input_thread(
    ring: Producer<i16>,
    stop: &AtomicBool,
    ready: &std::sync::mpsc::Sender<Result<DeviceInfo, MediaCpalError>>,
) {
    let stream = match build_input_stream(ring) {
        Ok((stream, info)) => match stream.play() {
            Ok(()) => {
                let _ = ready.send(Ok(info));
                stream
            }
            Err(e) => {
                let _ = ready.send(Err(MediaCpalError::PlayStream("input", e.to_string())));
                return;
            }
        },
        Err(e) => {
            let _ = ready.send(Err(e));
            return;
        }
    };
    park_until_stopped(stop);
    drop(stream); // stops the device
}

/// Build (but do not start) the input stream + report the negotiated layout.
fn build_input_stream(
    mut ring: Producer<i16>,
) -> Result<(cpal::Stream, DeviceInfo), MediaCpalError> {
    let host = cpal::default_host();
    let device = host
        .default_input_device()
        .ok_or(MediaCpalError::NoDevice("input"))?;
    let supported = choose_input_config(&device)?;
    let sample_format = supported.sample_format();
    let config: StreamConfig = supported.config();
    let channels = config.channels as usize;
    let info = DeviceInfo {
        channels: config.channels,
        sample_rate: config.sample_rate,
    };
    let on_err = |e: cpal::Error| tracing::warn!(error = %e, "cpal input stream error");

    // Only one match arm runs, so moving `ring` into each arm's closure is sound.
    let stream = match sample_format {
        SampleFormat::F32 => device.build_input_stream::<f32, _, _>(
            config,
            move |data, _| capture_into(data, channels, &mut ring, f32_to_i16),
            on_err,
            None,
        ),
        SampleFormat::I16 => device.build_input_stream::<i16, _, _>(
            config,
            move |data, _| capture_into(data, channels, &mut ring, |s| s),
            on_err,
            None,
        ),
        SampleFormat::U16 => device.build_input_stream::<u16, _, _>(
            config,
            move |data, _| capture_into(data, channels, &mut ring, u16_to_i16),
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
    Ok((stream, info))
}

/// Choose a 48 kHz input config we can convert, preferring the fewest channels
/// (closest to mono). If the device cannot do 48 kHz, DEGRADE to its default config
/// with a loud warning — resampling is deferred, so audio will be wrong-pitched
/// until then, but the call stays up rather than failing.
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
    tracing::error!(
        sample_rate = default.sample_rate(),
        "input device does not support 48 kHz; resampling is unimplemented — \
         captured audio will be wrong-pitched (degraded)"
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
