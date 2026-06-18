//! [`CpalBackend`] — the real-device [`MediaBackend`] the app injects into the
//! runner. `capture()`/`playback()` open fresh cpal source/sink per call; a shared
//! `muted` flag (owned by the app's Mute button) gates the mic with no runner
//! round-trip. A device-open failure DEGRADES to a silent null source/sink (logged)
//! so a call never fails outright over an unavailable device — it just has no audio.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use harmony_media_io::{AudioSink, AudioSource};
use harmony_runner::MediaBackend;

use crate::sink::CpalAudioSink;
use crate::source::CpalAudioSource;

/// The cpal-backed [`MediaBackend`]. Holds a shared mute flag the app flips; each
/// `capture()` hands the source a clone so muting takes effect immediately.
pub struct CpalBackend {
    muted: Arc<AtomicBool>,
}

impl CpalBackend {
    /// Build a backend sharing `muted` with the app (raised = mic gated).
    pub fn new(muted: Arc<AtomicBool>) -> Self {
        Self { muted }
    }
}

impl MediaBackend for CpalBackend {
    fn capture(&self) -> Box<dyn AudioSource + Send> {
        match CpalAudioSource::new(Some(Arc::clone(&self.muted))) {
            Ok(source) => Box::new(source),
            Err(e) => {
                tracing::error!(error = %e, "microphone unavailable; this call captures no audio");
                Box::new(NullSource)
            }
        }
    }

    fn playback(&self) -> Box<dyn AudioSink + Send> {
        match CpalAudioSink::new() {
            Ok(sink) => Box::new(sink),
            Err(e) => {
                tracing::error!(error = %e, "speaker unavailable; this call plays no audio");
                Box::new(NullSink)
            }
        }
    }
}

/// A no-audio capture fallback (device open failed): never yields a frame.
struct NullSource;
impl AudioSource for NullSource {
    fn next_frame(&mut self) -> Option<Vec<i16>> {
        None
    }
}

/// A no-audio playback fallback (device open failed): discards every frame.
struct NullSink;
impl AudioSink for NullSink {
    fn play_frame(&mut self, _pcm: &[i16]) {}
}
