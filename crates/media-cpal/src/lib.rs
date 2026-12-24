//! `harmony-media-cpal` — REAL microphone/speaker backends for the media plane,
//! the cpal half of the impure audio shell (milestones `media-live` +
//! `media-live-robustness`).
//!
//! # Where this sits
//! `harmony-media-io` defined the [`AudioSource`]/[`AudioSink`] device seam and the
//! Opus codec; `harmony-runner` defined the [`harmony_runner::MediaBackend`]
//! injection point and the capture/playback loops, driven so far by SYNTHETIC
//! backends. This crate is the real-device implementation: [`CpalBackend`] (a
//! `MediaBackend`) opens the selected (or default) input/output devices via cpal and
//! pumps PCM through lock-free `rtrb` rings, resampling each device's native rate
//! to/from the codec's 48 kHz. The app injects it via `Runner::spawn_with_media`, and
//! live two-person voice flows end to end.
//!
//! # This crate is IMPURE (and that is expected)
//! It does real device I/O on dedicated OS threads. Our OWN code still denies the
//! panic family and denies `unsafe_code` (cpal uses `unsafe` internally — that is
//! cpal's, not ours); the ONE exception is the iOS-only audio-session island in
//! [`ios_session`] (Objective-C calls through objc2, scoped `#[allow(unsafe_code)]`).
//! Every fallible device path returns [`MediaCpalError`].
//!
//! # The `cpal::Stream` is `!Send` (the load-bearing constraint)
//! cpal deliberately makes `Stream` `!Send`, so it can never be a field of a value
//! that crosses into the async runner. Each [`CpalAudioSource`]/[`CpalAudioSink`]
//! therefore spawns a DEDICATED `std::thread` that owns the stream for its whole life
//! (building, playing, and rebuilding it across device changes — see [`device`]). The
//! runner-facing value holds only Send things: the current ring end, a channel of fresh
//! ring ends (one per rebuild), the resampler, a stop flag, and the `JoinHandle`; on
//! drop it stops + joins the thread (which drops the stream, stopping the device).
//!
//! # Native-rate ring + runner-thread resampling
//! The realtime callback converts device format ↔ mono `i16` and pushes/pops the ring
//! at the device's NATIVE rate. Resampling native↔48 kHz happens on the RUNNER thread
//! in `next_frame`/`play_frame` (see [`resample`]); a 48 kHz device is an exact
//! passthrough. A device change (unplug / Bluetooth profile switch) rebuilds the stream
//! (a fresh SPSC ring handed over a channel) instead of freezing.
//!
//! # Constraints (see DEFERRED.md)
//! - macOS-first; **2-person voice only** (one remote sender per sink => NO mixer).
//! - Bring-up assumes HEADPHONES (no AEC/AGC/noise-suppression).
//! - FIXED-ratio resampling (no clock-drift correction); selection applies on the NEXT
//!   call start (no mid-call device hot-swap).
//!
//! MANUAL: the live device path (real mic/speaker) is NOT unit-tested — CI has no
//! audio hardware. Only the pure ring/format logic ([`convert`]/[`pump`]) is tested
//! here; the device path is validated by the manual bring-up checklist (the
//! `media-live` milestone notes in DEFERRED.md / the report).

#![deny(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod backend;
mod convert;
mod device;
mod error;
mod ios_session;
mod pump;
mod resample;
mod sink;
mod source;

pub use backend::{CpalBackend, DeviceSelection};
pub use device::{input_devices, output_devices};
pub use error::MediaCpalError;
pub use ios_session::{microphone_access, request_microphone_access, MicrophoneAccess};
pub use sink::CpalAudioSink;
pub use source::CpalAudioSource;

/// Re-export of the device seam so a host can name the trait types via this crate.
pub use harmony_media_io::{AudioSink, AudioSource};

/// Ring capacity in mono `i16` samples at the device's NATIVE rate: ~0.5 s, so
/// scheduling jitter on either side is absorbed without overflow/underrun churn. The
/// ring carries native-rate samples (resampling to/from the codec's 48 kHz happens on
/// the runner thread, not the realtime callback), so capacity is sized off the device
/// rate rather than a fixed 48 kHz count.
pub(crate) fn ring_capacity(sample_rate: u32) -> usize {
    sample_rate.max(1) as usize / 2
}
