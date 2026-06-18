//! The capture seam's currency: one raw, uncompressed screen frame.

use crate::error::ScreenError;

/// Byte order of a [`RawFrame`]'s 4-bytes-per-pixel data.
///
/// macOS ScreenCaptureKit delivers `BGRA`; the synthetic test source produces `Rgba`.
/// The encoder consumes either without a copy (openh264 has both source adapters), so
/// the capture backend never has to swizzle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelFormat {
    /// Red, green, blue, alpha — one byte each, in that order.
    Rgba,
    /// Blue, green, red, alpha — the native macOS `kCVPixelFormatType_32BGRA` order.
    Bgra,
}

/// One captured frame: tightly-packed 4-bytes-per-pixel pixels (NO row-stride padding),
/// plus its dimensions and byte order. Produced by a [`crate::ScreenCapture`] and consumed
/// by the [`crate::H264Encoder`].
#[derive(Clone)]
pub struct RawFrame {
    /// Width in pixels. MUST be even (H.264 4:2:0 chroma subsampling).
    pub width: u32,
    /// Height in pixels. MUST be even.
    pub height: u32,
    /// Byte order of `data`.
    pub format: PixelFormat,
    /// `width * height * 4` bytes, row-major, top row first, no padding.
    pub data: Vec<u8>,
}

impl RawFrame {
    /// Build a frame, validating that `data` is exactly `width * height * 4` bytes and
    /// both dimensions are non-zero and even. Returns [`ScreenError::Frame`] otherwise —
    /// odd/zero dimensions would make the YUV420 conversion or the encoder misbehave.
    pub fn new(
        width: u32,
        height: u32,
        format: PixelFormat,
        data: Vec<u8>,
    ) -> Result<Self, ScreenError> {
        if width == 0 || height == 0 {
            return Err(ScreenError::Frame(format!(
                "zero dimension {width}x{height}"
            )));
        }
        if !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(ScreenError::Frame(format!(
                "odd dimension {width}x{height}; H.264 4:2:0 needs even width and height"
            )));
        }
        let expected = width as usize * height as usize * 4;
        if data.len() != expected {
            return Err(ScreenError::Frame(format!(
                "data is {} bytes, expected {expected} for {width}x{height} RGBA/BGRA",
                data.len()
            )));
        }
        Ok(Self {
            width,
            height,
            format,
            data,
        })
    }
}
