//! Typed errors for the media-io shell. No `opus` type appears here — every
//! libopus failure is flattened into [`MediaIoError::Codec`] so the codec backend
//! stays swappable and no `opus` type crosses the public surface.

use thiserror::Error;

/// Errors from the PCM <-> opaque-bytes codec seam. Never panics; every fallible
/// path returns one of these and is bubbled with `?`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MediaIoError {
    /// A libopus encode/decode/construction call failed; the message is the
    /// flattened `opus::Error` text (function + description).
    #[error("opus codec error: {0}")]
    Codec(String),

    /// `encode` was handed a PCM buffer that is not exactly `FRAME_SAMPLES` long.
    /// Opus requires a whole, fixed-size frame; a partial buffer is rejected rather
    /// than silently padded or truncated.
    #[error("frame must be exactly {expected} samples, got {got}")]
    FrameSize {
        /// The required frame length (`FRAME_SAMPLES`).
        expected: usize,
        /// The length actually supplied.
        got: usize,
    },

    /// A decode/conceal output buffer is shorter than one frame, so the decoded
    /// samples would not fit. Caught before calling libopus (never an OOB write).
    #[error("output buffer too small: need {needed} samples, got {got}")]
    OutputTooSmall {
        /// The minimum output length required (`FRAME_SAMPLES`).
        needed: usize,
        /// The length actually supplied.
        got: usize,
    },

    /// The voice processor (echo cancellation / noise suppression / gain) refused a
    /// frame; the message is the flattened processor error.
    #[error("voice processing error: {0}")]
    Dsp(String),
}
