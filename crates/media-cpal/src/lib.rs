//! `harmony-media-cpal` — REAL microphone/speaker backends for the media plane,
//! the cpal half of the impure audio shell (milestone `media-live`).
//!
//! # Where this sits
//! `harmony-media-io` defined the [`AudioSource`]/[`AudioSink`] device seam and the
//! Opus codec; `harmony-runner` defined the [`harmony_runner::MediaBackend`]
//! injection point and the capture/playback loops, driven so far by SYNTHETIC
//! backends. This crate is the real-device implementation: [`CpalBackend`] (a
//! `MediaBackend`) opens the default input/output devices via cpal and pumps PCM
//! through lock-free `rtrb` rings. The app injects it via
//! `Runner::spawn_with_media`, and live two-person voice flows end to end.
//!
//! # This crate is IMPURE (and that is expected)
//! It does real device I/O on dedicated OS threads. Our OWN code still denies the
//! panic family and `#![forbid(unsafe_code)]` (cpal uses `unsafe` internally — that
//! is cpal's, not ours); every fallible device path returns [`MediaCpalError`].
//!
//! # The `cpal::Stream` is `!Send` (the load-bearing constraint)
//! cpal deliberately makes `Stream` `!Send`, so it can never be a field of a value
//! that crosses into the async runner. Each [`CpalAudioSource`]/[`CpalAudioSink`]
//! therefore spawns a DEDICATED `std::thread` that builds the stream, `play()`s it,
//! and PARKS — the `Stream` lives ONLY on that thread. The runner-facing value holds
//! only the Send ring end + a stop flag + the `JoinHandle`; on drop it stops + joins
//! the thread (which drops the stream, stopping the device). See [`source`]/[`sink`].
//!
//! # Constraints (this milestone; see DEFERRED.md)
//! - macOS-first; **2-person voice only** (one remote sender per sink => NO mixer).
//! - DEFAULT input/output device only (no device picker).
//! - **48 kHz required** (no resampling): a non-48 kHz device warns + degrades.
//! - Bring-up assumes HEADPHONES (no AEC/AGC/noise-suppression).
//!
//! MANUAL: the live device path (real mic/speaker) is NOT unit-tested — CI has no
//! audio hardware. Only the pure ring/format logic ([`convert`]/[`pump`]) is tested
//! here; the device path is validated by the manual bring-up checklist (the
//! `media-live` milestone notes in DEFERRED.md / the report).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod backend;
mod convert;
mod error;
mod pump;
mod sink;
mod source;

pub use backend::CpalBackend;
pub use error::MediaCpalError;
pub use sink::CpalAudioSink;
pub use source::CpalAudioSource;

/// Re-export of the device seam so a host can name the trait types via this crate.
pub use harmony_media_io::{AudioSink, AudioSource};

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Ring capacity in mono `i16` samples: ~0.5 s at 48 kHz, so scheduling jitter on
/// either side is absorbed without overflow/underrun churn.
pub(crate) const RING_CAPACITY: usize = harmony_media_io::SAMPLE_RATE_HZ as usize / 2;

/// Park the calling (device) thread until `stop` is raised, waking periodically so a
/// missed unpark cannot strand it. Shared by the source and sink device threads.
pub(crate) fn park_until_stopped(stop: &AtomicBool) {
    while !stop.load(Ordering::Acquire) {
        std::thread::park_timeout(Duration::from_millis(100));
    }
}
