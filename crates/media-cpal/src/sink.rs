//! [`CpalAudioSink`] — a real default-speaker [`AudioSink`].
//!
//! Same `!Send` discipline as [`crate::source`]: a dedicated thread owns the
//! `cpal::Stream`; the runner-facing value holds only the Send ring producer + a
//! stop flag + the `JoinHandle`. `play_frame` pushes decoded mono PCM into the ring;
//! the output callback pops one mono sample per frame and writes it across every
//! channel (underrun = silence). A full ring drops the frame (a late frame).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{SampleFormat, StreamConfig, SupportedStreamConfig};
use harmony_media_io::AudioSink;
use rtrb::{Consumer, Producer, RingBuffer};

use crate::convert::{i16_to_f32, i16_to_u16};
use crate::error::MediaCpalError;
use crate::pump::playback_into;
use crate::{park_until_stopped, RING_CAPACITY};

/// What [`build_output_stream`] reports back once the device is up.
struct DeviceInfo {
    channels: u16,
    sample_rate: u32,
}

/// A real speaker playback sink. `play_frame` pushes decoded mono PCM into a
/// lock-free ring the cpal output callback drains; a full ring drops the frame
/// (overflow = a late frame, never a stall).
pub struct CpalAudioSink {
    tx: Producer<i16>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl CpalAudioSink {
    /// Open the default output device at 48 kHz and start playback. Blocks until the
    /// device thread reports the stream came up (or failed).
    pub fn new() -> Result<Self, MediaCpalError> {
        let (ring_tx, ring_rx) = RingBuffer::<i16>::new(RING_CAPACITY);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();

        let thread = std::thread::Builder::new()
            .name("harmony-speaker".to_string())
            .spawn(move || run_output_thread(ring_rx, &stop_thread, &ready_tx))
            .map_err(|e| MediaCpalError::Thread("output", e.to_string()))?;

        match ready_rx.recv() {
            Ok(Ok(info)) => {
                tracing::info!(
                    channels = info.channels,
                    sample_rate = info.sample_rate,
                    "cpal speaker playback started"
                );
                Ok(Self {
                    tx: ring_tx,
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
}

impl AudioSink for CpalAudioSink {
    fn play_frame(&mut self, pcm: &[i16]) {
        for &sample in pcm {
            // Overflow => drop the rest (the speaker drain fell behind); never block.
            if self.tx.push(sample).is_err() {
                break;
            }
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

/// The body of the dedicated output thread: build the stream (which it then OWNS),
/// start it, report the outcome, and park until stopped.
fn run_output_thread(
    ring: Consumer<i16>,
    stop: &AtomicBool,
    ready: &std::sync::mpsc::Sender<Result<DeviceInfo, MediaCpalError>>,
) {
    let stream = match build_output_stream(ring) {
        Ok((stream, info)) => match stream.play() {
            Ok(()) => {
                let _ = ready.send(Ok(info));
                stream
            }
            Err(e) => {
                let _ = ready.send(Err(MediaCpalError::PlayStream("output", e.to_string())));
                return;
            }
        },
        Err(e) => {
            let _ = ready.send(Err(e));
            return;
        }
    };
    park_until_stopped(stop);
    drop(stream);
}

/// Build (but do not start) the output stream + report the negotiated layout.
fn build_output_stream(
    mut ring: Consumer<i16>,
) -> Result<(cpal::Stream, DeviceInfo), MediaCpalError> {
    let host = cpal::default_host();
    let device = host
        .default_output_device()
        .ok_or(MediaCpalError::NoDevice("output"))?;
    let supported = choose_output_config(&device)?;
    let sample_format = supported.sample_format();
    let config: StreamConfig = supported.config();
    let channels = config.channels as usize;
    let info = DeviceInfo {
        channels: config.channels,
        sample_rate: config.sample_rate,
    };
    let on_err = |e: cpal::Error| tracing::warn!(error = %e, "cpal output stream error");

    // Only one match arm runs, so moving `ring` into each arm's closure is sound.
    let stream = match sample_format {
        SampleFormat::F32 => device.build_output_stream::<f32, _, _>(
            config,
            move |data, _| playback_into(data, channels, &mut ring, 0.0, i16_to_f32),
            on_err,
            None,
        ),
        SampleFormat::I16 => device.build_output_stream::<i16, _, _>(
            config,
            move |data, _| playback_into(data, channels, &mut ring, 0, |s| s),
            on_err,
            None,
        ),
        SampleFormat::U16 => device.build_output_stream::<u16, _, _>(
            config,
            // Offset-binary silence is 32768, not 0.
            move |data, _| playback_into(data, channels, &mut ring, 32768, i16_to_u16),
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
    Ok((stream, info))
}

/// Choose a 48 kHz output config we can convert, preferring the fewest channels.
/// Degrades to the device default (with a warning) if 48 kHz is unsupported.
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
    tracing::error!(
        sample_rate = default.sample_rate(),
        "output device does not support 48 kHz; resampling is unimplemented — \
         played audio will be wrong-pitched (degraded)"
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
