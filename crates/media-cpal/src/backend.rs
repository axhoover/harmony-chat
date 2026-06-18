//! [`CpalBackend`] — the real-device [`MediaBackend`] the app injects into the runner.
//! `capture()`/`playback()` open fresh cpal source/sink per call. Two pieces of shared
//! state, both owned by the app and read at call start: a `muted` flag (the Mute button
//! gates the mic with no runner round-trip) and a [`DeviceSelection`] (the Settings
//! input/output device picker — a change takes effect on the NEXT call start). A
//! device-open failure DEGRADES to a silent null source/sink (logged), so a call never
//! fails outright over an unavailable device — it just has no audio.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use harmony_media_io::{AudioSink, AudioSource};
use harmony_runner::MediaBackend;

use crate::sink::CpalAudioSink;
use crate::source::CpalAudioSource;

/// The user's chosen capture/playback devices, by device name. `None` = the system
/// default device. Shared behind `Arc<Mutex<…>>` with the app's Settings UI; the backend
/// reads the CURRENT selection at each [`MediaBackend::capture`]/[`MediaBackend::playback`]
/// (i.e. at call start), so changing a device in Settings applies to the NEXT call.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceSelection {
    /// Microphone device name, or `None` for the system default input.
    pub input: Option<String>,
    /// Speaker device name, or `None` for the system default output.
    pub output: Option<String>,
}

/// The cpal-backed [`MediaBackend`]. Holds the shared mute flag and device selection the
/// app owns; each `capture()`/`playback()` reads them so changes apply on the next call.
pub struct CpalBackend {
    muted: Arc<AtomicBool>,
    devices: Arc<Mutex<DeviceSelection>>,
}

impl CpalBackend {
    /// Build a backend sharing `muted` (raised = mic gated) and `devices` (the current
    /// input/output selection) with the app.
    pub fn new(muted: Arc<AtomicBool>, devices: Arc<Mutex<DeviceSelection>>) -> Self {
        Self { muted, devices }
    }

    /// Snapshot the current device selection, recovering a poisoned lock rather than
    /// panicking (the panic family is denied).
    fn selection(&self) -> DeviceSelection {
        match self.devices.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}

impl MediaBackend for CpalBackend {
    fn capture(&self) -> Box<dyn AudioSource + Send> {
        let input = self.selection().input;
        match CpalAudioSource::new(input, Some(Arc::clone(&self.muted))) {
            Ok(source) => Box::new(source),
            Err(e) => {
                tracing::error!(error = %e, "microphone unavailable; this call captures no audio");
                Box::new(NullSource)
            }
        }
    }

    fn playback(&self) -> Box<dyn AudioSink + Send> {
        let output = self.selection().output;
        match CpalAudioSink::new(output) {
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
