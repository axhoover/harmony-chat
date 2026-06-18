//! Typed errors for the cpal device backend. No `cpal` type crosses the public
//! surface — every `cpal::Error` is flattened to a string, mirroring how
//! `harmony-media-io` flattens `opus::Error`.

use thiserror::Error;

/// Errors from opening / building a real cpal capture or playback stream. The
/// `&'static str` direction tag is `"input"` (microphone) or `"output"` (speaker).
/// Never panics; every fallible device path returns one of these.
#[derive(Debug, Error)]
pub enum MediaCpalError {
    /// The host reports no default device for this direction.
    #[error("no default {0} audio device available")]
    NoDevice(&'static str),

    /// Querying the device's supported/default stream configuration failed.
    #[error("could not query {0} device config: {1}")]
    Config(&'static str, String),

    /// The device's sample format is not one we convert (we handle f32/i16/u16).
    #[error("{0} device sample format {1} is unsupported (need f32, i16, or u16)")]
    UnsupportedFormat(&'static str, String),

    /// `build_*_stream` failed (unsupported config, device busy, etc.).
    #[error("could not build {0} stream: {1}")]
    BuildStream(&'static str, String),

    /// `stream.play()` failed to start the device.
    #[error("could not start {0} stream: {1}")]
    PlayStream(&'static str, String),

    /// The dedicated device thread (which owns the `!Send` `cpal::Stream`) could
    /// not be spawned.
    #[error("could not spawn the {0} device thread: {1}")]
    Thread(&'static str, String),

    /// The device thread exited before reporting whether the stream came up.
    #[error("the {0} device thread exited before it was ready")]
    ThreadGone(&'static str),

    /// Building or running the rubato sample-rate resampler failed (an invalid
    /// ratio/chunk size, or a process error). Flattened to a string so no `rubato`
    /// type crosses the public surface.
    #[error("{0} resampler error: {1}")]
    Resampler(&'static str, String),
}
