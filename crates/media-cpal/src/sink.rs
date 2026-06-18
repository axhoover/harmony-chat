//! [`CpalAudioSink`] — a real speaker [`AudioSink`] with device-change recovery and
//! 48 kHz→native resampling.
//!
//! Same `!Send` discipline and rebuild loop as [`crate::source`]: a dedicated thread
//! owns the `cpal::Stream` for its whole life and rebuilds it across device changes; the
//! runner-facing value holds only the current ring producer, a channel of fresh
//! producers (one per rebuild), the resampler, a stop flag, and the `JoinHandle`.
//!
//! `play_frame` takes a 960-sample 48 kHz mono frame and (at a non-48 kHz device)
//! resamples it to the device's native rate on the runner thread before pushing it into
//! the ring; the output callback pops native-rate mono and writes it across every
//! channel (underrun = silence). A 48 kHz device is an exact passthrough.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use cpal::traits::{DeviceTrait, StreamTrait};
use cpal::{SampleFormat, StreamConfig, SupportedStreamConfig};
use harmony_media_io::AudioSink;
use rtrb::{Consumer, Producer, RingBuffer};

use crate::convert::{i16_to_f32, i16_to_u16};
use crate::device::{
    interruptible_sleep, next_backoff, park_until_stop_or_rebuild, resolve_output_device,
    DeviceInfo, BACKOFF_BASE,
};
use crate::error::MediaCpalError;
use crate::pump::playback_into;
use crate::resample::{needs_resampling, PlaybackResampler};
use crate::ring_capacity;

/// A fresh playback ring handed from the device thread to the runner-facing sink on each
/// (re)build, with the device's negotiated native sample rate.
struct SinkHandoff {
    ring: Producer<i16>,
    sample_rate: u32,
}

/// A real speaker playback sink. `play_frame` pushes (resampled, if needed) decoded mono
/// PCM into the current ring; a full ring drops the frame (a late frame, never a stall).
pub struct CpalAudioSink {
    /// New ring producers from the device thread (one per (re)build).
    handoff_rx: std::sync::mpsc::Receiver<SinkHandoff>,
    /// The current ring producer (the realtime callback drains its consumer end).
    current: Option<Producer<i16>>,
    /// `None` => 48 kHz passthrough (exact); `Some` => resample 48 kHz→native.
    resampler: Option<PlaybackResampler>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl CpalAudioSink {
    /// Open the output device (`device` by name, else the system default) and start
    /// playback. Blocks until the device thread reports the first stream came up (or
    /// failed). After that, a device change is recovered automatically by the thread.
    pub fn new(device: Option<String>) -> Result<Self, MediaCpalError> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let (handoff_tx, handoff_rx) = std::sync::mpsc::channel();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();

        let thread = std::thread::Builder::new()
            .name("harmony-speaker".to_string())
            .spawn(move || run_output_thread(device, &stop_thread, &handoff_tx, &ready_tx))
            .map_err(|e| MediaCpalError::Thread("output", e.to_string()))?;

        match ready_rx.recv() {
            Ok(Ok(info)) => {
                tracing::info!(
                    channels = info.channels,
                    sample_rate = info.sample_rate,
                    "cpal speaker playback started"
                );
                Ok(Self {
                    handoff_rx,
                    current: None,
                    resampler: None,
                    stop,
                    thread: Some(thread),
                })
            }
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            Err(_) => Err(MediaCpalError::ThreadGone("output")),
        }
    }

    /// Swap to a freshly (re)built ring, (re)building the resampler for its rate.
    fn apply_handoff(&mut self, handoff: SinkHandoff) {
        self.resampler = if needs_resampling(handoff.sample_rate) {
            match PlaybackResampler::new(handoff.sample_rate) {
                Ok(rs) => Some(rs),
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        rate = handoff.sample_rate,
                        "could not build playback resampler; played audio will be wrong-pitched"
                    );
                    None
                }
            }
        } else {
            None
        };
        self.current = Some(handoff.ring);
    }

    /// Push every sample of `pcm` into the current ring, stopping early (dropping the
    /// rest) if the ring is full — a late frame, never a block.
    fn push_all(ring: &mut Producer<i16>, pcm: &[i16]) {
        for &sample in pcm {
            if ring.push(sample).is_err() {
                break;
            }
        }
    }
}

impl AudioSink for CpalAudioSink {
    fn play_frame(&mut self, pcm: &[i16]) {
        // Pick up the newest ring if the device (re)built since last call.
        while let Ok(handoff) = self.handoff_rx.try_recv() {
            self.apply_handoff(handoff);
        }
        let Some(ring) = self.current.as_mut() else {
            return;
        };
        match self.resampler.as_mut() {
            // 48 kHz passthrough: push the 960-sample frame untouched.
            None => Self::push_all(ring, pcm),
            // Resample 48 kHz→native, then push the native-rate result.
            Some(resampler) => match resampler.process(pcm) {
                Ok(native) => Self::push_all(ring, &native),
                Err(e) => tracing::warn!(error = %e, "playback resample failed; dropping frame"),
            },
        }
    }
}

impl Drop for CpalAudioSink {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}

/// The dedicated output thread: build the stream (which it OWNS), report the first
/// outcome, and loop rebuilding it across device changes until stopped.
fn run_output_thread(
    device_name: Option<String>,
    stop: &AtomicBool,
    handoff_tx: &std::sync::mpsc::Sender<SinkHandoff>,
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
        match build_output_stream(device_name.as_deref(), Arc::clone(&rebuild)) {
            Ok((stream, info, producer)) => match stream.play() {
                Ok(()) => {
                    if handoff_tx
                        .send(SinkHandoff {
                            ring: producer,
                            sample_rate: info.sample_rate,
                        })
                        .is_err()
                    {
                        return; // the runner-facing sink was dropped
                    }
                    if first {
                        let _ = ready.send(Ok(info));
                        first = false;
                    } else {
                        tracing::info!(
                            channels = info.channels,
                            sample_rate = info.sample_rate,
                            "cpal speaker playback rebuilt after a device change"
                        );
                    }
                    backoff = BACKOFF_BASE;
                    park_until_stop_or_rebuild(stop, &rebuild);
                    drop(stream); // stops the device
                    if stop.load(Ordering::Acquire) {
                        return;
                    }
                    tracing::warn!("cpal output device changed; rebuilding playback stream");
                    interruptible_sleep(stop, BACKOFF_BASE);
                }
                Err(e) => {
                    let err = MediaCpalError::PlayStream("output", e.to_string());
                    if first {
                        let _ = ready.send(Err(err));
                        return;
                    }
                    tracing::warn!(error = %err, "cpal output restart failed; retrying");
                    interruptible_sleep(stop, backoff);
                    backoff = next_backoff(backoff);
                }
            },
            Err(e) => {
                if first {
                    let _ = ready.send(Err(e));
                    return;
                }
                tracing::warn!(error = %e, "cpal output device unavailable; retrying");
                interruptible_sleep(stop, backoff);
                backoff = next_backoff(backoff);
            }
        }
    }
}

/// Build (but do not start) the output stream, returning it plus the negotiated layout
/// and the runner-facing ring producer. `rebuild` is raised by the stream's error
/// callback so the device thread knows to rebuild.
fn build_output_stream(
    device_name: Option<&str>,
    rebuild: Arc<AtomicBool>,
) -> Result<(cpal::Stream, DeviceInfo, Producer<i16>), MediaCpalError> {
    let device = resolve_output_device(device_name).ok_or(MediaCpalError::NoDevice("output"))?;
    let supported = choose_output_config(&device)?;
    let sample_format = supported.sample_format();
    let config: StreamConfig = supported.config();
    let channels = config.channels as usize;
    let info = DeviceInfo {
        channels: config.channels,
        sample_rate: config.sample_rate,
    };
    let (producer, consumer) = RingBuffer::<i16>::new(ring_capacity(info.sample_rate));
    let mut consumer: Consumer<i16> = consumer;
    let on_err = move |e: cpal::Error| {
        tracing::warn!(error = %e, "cpal output stream error; scheduling a rebuild");
        rebuild.store(true, Ordering::Release);
    };

    // Only one match arm runs (they are alternative paths), so moving `consumer` and
    // `on_err` into each arm's closures is sound.
    let stream = match sample_format {
        SampleFormat::F32 => device.build_output_stream::<f32, _, _>(
            config,
            move |data, _| playback_into(data, channels, &mut consumer, 0.0, i16_to_f32),
            on_err,
            None,
        ),
        SampleFormat::I16 => device.build_output_stream::<i16, _, _>(
            config,
            move |data, _| playback_into(data, channels, &mut consumer, 0, |s| s),
            on_err,
            None,
        ),
        SampleFormat::U16 => device.build_output_stream::<u16, _, _>(
            config,
            // Offset-binary silence is 32768, not 0.
            move |data, _| playback_into(data, channels, &mut consumer, 32768, i16_to_u16),
            on_err,
            None,
        ),
        other => {
            return Err(MediaCpalError::UnsupportedFormat(
                "output",
                format!("{other:?}"),
            ))
        }
    }
    .map_err(|e| MediaCpalError::BuildStream("output", e.to_string()))?;
    Ok((stream, info, producer))
}

/// Choose an output config we can convert. PREFER 48 kHz (a passthrough, no resampling)
/// at the fewest channels; otherwise take the device default and let the runner-thread
/// resampler convert 48 kHz to its native rate.
fn choose_output_config(device: &cpal::Device) -> Result<SupportedStreamConfig, MediaCpalError> {
    let mut best: Option<SupportedStreamConfig> = None;
    if let Ok(ranges) = device.supported_output_configs() {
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
        .default_output_config()
        .map_err(|e| MediaCpalError::Config("output", e.to_string()))?;
    tracing::info!(
        sample_rate = default.sample_rate(),
        "output device does not offer 48 kHz; resampling 48 kHz to its native rate"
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
