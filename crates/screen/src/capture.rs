//! The capture seam — the screen analogue of `harmony-media-io`'s `AudioSource`.
//!
//! A [`ScreenCapture`] yields raw frames on demand (latest-frame, pull-based: the runner
//! polls once per frame-rate tick). Two implementations live behind it: the real macOS
//! [`crate::MacScreenCapture`] (ScreenCaptureKit, impure, MANUAL-tested) and the
//! [`SyntheticScreenCapture`] test pattern here, which makes the whole encode+mux pipeline
//! exercisable offline with no display.

use crate::error::ScreenError;
use crate::frame::{PixelFormat, RawFrame};

/// A source of raw screen frames. `Send` so the runner can own it across `await`s; like
/// the audio seam, each `next_frame` is a non-blocking poll for the latest frame.
pub trait ScreenCapture: Send {
    /// The latest captured frame, or `None` if none is ready this poll (e.g. the screen
    /// has not changed / the first frame has not arrived). Frames are at [`Self::dimensions`].
    fn next_frame(&mut self) -> Option<RawFrame>;

    /// The fixed capture dimensions (even width/height). The encoder + muxer are built
    /// from these once at share start.
    fn dimensions(&self) -> (u32, u32);

    /// True once the source is gone for good (the shared window was closed, its display
    /// unplugged): no frame will ever come again, so the share should end. Defaults to
    /// `false` for sources that cannot end on their own.
    fn ended(&self) -> bool {
        false
    }
}

/// A deterministic moving test pattern: a time-varying gradient plus a block that sweeps
/// across the frame, so each frame differs (the encoder produces real, varying output) and
/// the result is visually identifiable when rendered. Produces `Rgba` frames. Lets the
/// encode→mux→(decode) pipeline be unit-tested with no real display.
pub struct SyntheticScreenCapture {
    width: u32,
    height: u32,
    frame: u64,
}

impl SyntheticScreenCapture {
    /// New synthetic source at `width`x`height` (both must be even and non-zero).
    pub fn new(width: u32, height: u32) -> Result<Self, ScreenError> {
        if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(ScreenError::Frame(format!(
                "synthetic source needs even, non-zero dimensions, got {width}x{height}"
            )));
        }
        Ok(Self {
            width,
            height,
            frame: 0,
        })
    }
}

impl ScreenCapture for SyntheticScreenCapture {
    fn next_frame(&mut self) -> Option<RawFrame> {
        let f = self.frame;
        self.frame = self.frame.wrapping_add(1);
        let (w, h) = (self.width, self.height);
        // A moving block so motion is obvious and frames genuinely differ.
        let block = w / 8;
        let bx = (f.wrapping_mul(7) % u64::from(w)) as u32;
        let by = (f.wrapping_mul(3) % u64::from(h)) as u32;
        let mut data = Vec::with_capacity(w as usize * h as usize * 4);
        for y in 0..h {
            for x in 0..w {
                let in_block = x >= bx
                    && x < bx.saturating_add(block)
                    && y >= by
                    && y < by.saturating_add(block);
                let (r, g, b) = if in_block {
                    (255, 255, 255)
                } else {
                    (
                        ((u64::from(x) + f.wrapping_mul(3)) % 256) as u8,
                        ((u64::from(y) + f.wrapping_mul(2)) % 256) as u8,
                        ((x ^ y) % 256) as u8,
                    )
                };
                data.push(r);
                data.push(g);
                data.push(b);
                data.push(255);
            }
        }
        RawFrame::new(w, h, PixelFormat::Rgba, data).ok()
    }

    fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_yields_correctly_sized_distinct_frames() {
        let mut src = SyntheticScreenCapture::new(64, 48).expect("source");
        assert_eq!(src.dimensions(), (64, 48));
        let a = src.next_frame().expect("frame a");
        let b = src.next_frame().expect("frame b");
        assert_eq!(a.data.len(), 64 * 48 * 4);
        assert_eq!((a.width, a.height), (64, 48));
        assert_eq!(a.format, PixelFormat::Rgba);
        // Consecutive frames differ (the pattern moves).
        assert_ne!(a.data, b.data);
    }

    #[test]
    fn synthetic_rejects_odd_dimensions() {
        assert!(SyntheticScreenCapture::new(65, 48).is_err());
        assert!(SyntheticScreenCapture::new(64, 0).is_err());
    }
}
