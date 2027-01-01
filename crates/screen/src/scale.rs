//! Cross-platform capture-dimension helpers, shared by every real capture backend
//! (macOS ScreenCaptureKit, Windows WGC). Pure arithmetic — no I/O, no platform types — so
//! it lives outside the per-OS modules and is unit-tested once.

/// The largest frame every encoder backend accepts: OpenH264 refuses anything wider than
/// 3840 or taller than 2160 (its level 5.2 limit; the long side may also be vertical).
/// VideoToolbox goes a little further, but one cap keeps the backends interchangeable.
pub(crate) const MAX_LONG_SIDE: u32 = 3840;
/// See [`MAX_LONG_SIDE`].
pub(crate) const MAX_SHORT_SIDE: u32 = 2160;

/// Round `v` down to the nearest even number, with a floor of 2 (H.264 4:2:0 needs even
/// width and height).
pub(crate) fn even(v: u32) -> u32 {
    let v = v.max(2);
    v - (v % 2)
}

/// Compute the capture output dimensions for a `source_w`x`source_h` source: its aspect
/// ratio kept, scaled down (never up) so its HEIGHT is at most `max_height` (0 = no height
/// cap: the source's own resolution) and it fits the encoder's limit
/// ([`MAX_LONG_SIDE`] x [`MAX_SHORT_SIDE`]), with both results forced even. Falls back to
/// 1280x720 for a degenerate (zero) source size.
pub(crate) fn target_dimensions(source_w: u32, source_h: u32, max_height: u32) -> (u32, u32) {
    if source_w == 0 || source_h == 0 {
        return (1280, 720);
    }
    let (w, h) = (u64::from(source_w), u64::from(source_h));
    let (long, short) = (w.max(h), w.min(h));
    // The scale is the smallest of the ratios num/den that apply, never above 1. Compare
    // fractions exactly by cross-multiplying (no floats).
    let mut num = 1u64;
    let mut den = 1u64;
    let mut limit = |n: u64, d: u64| {
        if n * den < num * d {
            num = n;
            den = d;
        }
    };
    if max_height > 0 {
        limit(u64::from(max_height.max(2)), h);
    }
    limit(u64::from(MAX_LONG_SIDE), long);
    limit(u64::from(MAX_SHORT_SIDE), short);
    let out_w = (w * num / den) as u32;
    let out_h = (h * num / den) as u32;
    (even(out_w), even(out_h))
}

#[cfg(test)]
mod tests {
    use super::target_dimensions;

    #[test]
    fn target_dimensions_preserve_aspect_cap_and_even() {
        // 16:9 displays scale to 1280x720 at a 720 cap.
        assert_eq!(target_dimensions(2560, 1440, 720), (1280, 720));
        assert_eq!(target_dimensions(1920, 1080, 720), (1280, 720));
        // 16:10 preserves aspect; width stays even.
        let (w, h) = target_dimensions(1920, 1200, 720);
        assert_eq!(h, 720);
        assert_eq!(w, 1152);
        assert_eq!(w % 2, 0);
        // A display shorter than the cap is not upscaled.
        assert_eq!(target_dimensions(1366, 768, 1080), (1366, 768));
        // Degenerate size falls back.
        assert_eq!(target_dimensions(0, 0, 720), (1280, 720));
    }

    /// "Original" (no height cap) sends the source's own pixels: an ultrawide screen or a
    /// window of any shape keeps its size, so nothing is stretched or shrunk.
    #[test]
    fn original_resolution_keeps_the_source_size() {
        assert_eq!(target_dimensions(3440, 1440, 0), (3440, 1440));
        assert_eq!(target_dimensions(1913, 1077, 0), (1912, 1076));
        // A tall window: the long side may be vertical.
        assert_eq!(target_dimensions(800, 3000, 0), (800, 3000));
    }

    /// Past the encoder's 3840x2160 limit the frame is scaled down to fit, aspect kept,
    /// whatever the height cap says.
    #[test]
    fn sources_past_the_encoder_limit_are_scaled_to_fit() {
        assert_eq!(target_dimensions(5120, 2880, 0), (3840, 2160));
        assert_eq!(target_dimensions(5120, 1440, 0), (3840, 1080));
        assert_eq!(target_dimensions(5120, 2880, 1080), (1920, 1080));
        assert_eq!(target_dimensions(2400, 4000, 0), (2160, 3600));
        // A capped ultrawide keeps its shape.
        assert_eq!(target_dimensions(3440, 1440, 1080), (2580, 1080));
    }
}
