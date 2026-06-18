//! Typed errors for the screen plane. Every fallible path returns one of these;
//! the panic family is denied crate-wide. No `openh264` / `screencapturekit` type
//! appears on the public surface — their errors are flattened to strings here.

use thiserror::Error;

/// Anything that can go wrong capturing, encoding, or muxing a screen frame.
#[derive(Debug, Error)]
pub enum ScreenError {
    /// A raw frame's byte length did not match `width * height * 4`, or a dimension
    /// was zero / odd (H.264 4:2:0 requires even dimensions).
    #[error("invalid raw frame: {0}")]
    Frame(String),
    /// The H.264 encoder could not be built or a frame could not be encoded. The
    /// underlying `openh264` error is flattened to a string (it never escapes this crate).
    #[error("h264 encode error: {0}")]
    Encode(String),
    /// The fMP4 muxer could not assemble a segment — e.g. the first encoded frame
    /// carried no SPS/PPS, so no init segment could be formed.
    #[error("fmp4 mux error: {0}")]
    Mux(String),
    /// Real screen capture failed (permission denied, no display, ScreenCaptureKit
    /// error). Flattened to a string. Only produced by the macOS capture backend.
    #[error("screen capture error: {0}")]
    Capture(String),
}
