//! `harmony-media-io` — the impure capture/codec/playback SHELL of the media plane,
//! deliberately tiny and fully OFFLINE. It is the FIRST such milestone.
//!
//! # Where this sits
//! The media plane is already end-to-end functional through OPAQUE BYTES: the
//! runner SFrame-encrypts a `Vec<u8>` frame, ships it over an attested QUIC stream,
//! and it arrives as an `EngineEvent::MediaFrame { …, payload: Vec<u8> }`. Everything
//! below the `Vec<u8>` is done. This crate is the missing piece ABOVE it: turning
//! microphone PCM into those opaque bytes and back, plus the device seam that real
//! audio capture/playback will sit behind.
//!
//! # Discipline (mirrors `media-core` / `media-sframe`)
//! - **Sans-io & synchronous.** No async, no network, no real clock. Time-like state
//!   (e.g. a tone generator's phase) is a pure function of an internal sample index.
//! - **No domain types.** It deals ONLY in raw PCM (`&[i16]`) and opaque packet bytes
//!   (`Vec<u8>`); it names NO harmony type, so it has no `harmony-core-types` dep.
//! - **No `opus` type crosses the public surface.** Channel/application/bitrate are
//!   internal constants; every `opus::Error` is flattened to [`MediaIoError::Codec`].
//! - `#![forbid(unsafe_code)]` + the panic-family denies; typed [`MediaIoError`].
//!
//! # What it provides
//! - [`VoiceCodec`] — the stateful PCM <-> opaque-bytes seam, with [`OpusVoiceCodec`]
//!   (real libopus, 48 kHz / mono / VoIP) as the production impl.
//! - [`AudioSource`] / [`AudioSink`] — the capture/playback seam (real cpal impls are
//!   a LATER milestone; only the traits + synthetic backends ship now).
//! - [`VoiceProcessor`] — echo cancellation, noise suppression and auto gain between the
//!   mic and the encoder (pure-Rust WebRTC audio processing; DEFERRED.md #69).
//! - Behind the `test-util` feature: [`ToneSource`] / [`RecordingSink`], deterministic
//!   synthetic backends (the same injection pattern `media-core` used for its
//!   `FakeProtector`). The M2 runner loop tests drive the codec with them.
//!
//! Real cpal audio devices and the runner encode/decode loop are the NEXT milestones
//! (DEFERRED.md / #43).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod codec;
mod device;
mod dsp;
mod error;
mod mix;

#[cfg(test)]
mod tests;

pub use codec::{OpusVoiceCodec, VoiceCodec};
pub use device::{AudioSink, AudioSource};
pub use dsp::{NoiseSuppression, VoiceProcessing, VoiceProcessor};
pub use error::MediaIoError;
pub use mix::{mix, mix_gained, mix_into};

#[cfg(any(test, feature = "test-util"))]
pub use device::{frames_rms, RecordingSink, ToneSource};

// ---------------------------------------------------------------------------
// Audio format — fixed constants for this milestone (each documented).
//
// Opus operates internally at 48 kHz; voice is mono (stereo deferred); the
// WebRTC/Discord-standard real-time frame is 20 ms. Encode/decode operate on
// EXACTLY one such frame.
// ---------------------------------------------------------------------------

/// The codec sample rate. Opus operates internally at 48 kHz regardless of the
/// capture rate, so the whole pipeline is fixed here.
pub const SAMPLE_RATE_HZ: u32 = 48_000;

/// Channel count: mono (1) for voice. Stereo is deferred (DEFERRED.md).
///
/// Exposed as a plain integer rather than `opus::Channels` so no `opus` type crosses
/// the public surface; [`OpusVoiceCodec`] maps it to `opus::Channels::Mono` internally.
pub const CHANNELS: usize = 1;

/// Frame duration in milliseconds — the WebRTC/Discord-standard 20 ms VoIP frame.
pub const FRAME_MS: u32 = 20;

/// Samples per channel in one [`FRAME_MS`] frame = `48_000 * 20 / 1000` = 960.
/// Encode/decode operate on EXACTLY this many samples (mono => total samples too).
pub const FRAME_SAMPLES: usize = (SAMPLE_RATE_HZ as usize * FRAME_MS as usize) / 1000;

/// Upper bound on an encoded Opus packet for one frame, and the size of the encode
/// scratch buffer. A 20 ms VoIP Opus packet is well under this; the cap only sizes
/// the output buffer handed to libopus.
pub const MAX_PACKET_BYTES: usize = 1500;

/// Target encoder bitrate (constant-ish VoIP voice). 24 kbps mono is a common
/// Discord/WebRTC voice operating point: clear speech well under the per-frame cap.
pub const VOICE_BITRATE_BPS: i32 = 24_000;
