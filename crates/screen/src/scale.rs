//! Cross-platform capture-dimension helpers, shared by every real capture backend
//! (macOS ScreenCaptureKit, Windows WGC). Pure arithmetic — no I/O, no platform types — so
//! it lives outside the per-OS modules and is unit-tested once.

/// Round `v` down to the nearest even number, with a floor of 2 (H.264 4:2:0 needs even
/// width and height).
pub(crate) fn even(v: u32) -> u32 {
    let v = v.max(2);
    v - (v % 2)
}

/// Compute the capture output dimensions: the display's aspect ratio scaled so its HEIGHT
/// is at most `max_height` (never upscaled), with both results forced even. Falls back to
/// 1280x720 for a degenerate (zero) display size.
pub(crate) fn target_dimensions(display_w: u32, display_h: u32, max_height: u32) -> (u32, u32) {
    if display_w == 0 || display_h == 0 {
        return (1280, 720);
    }
    let h = display_h.min(max_height.max(2));
    let w = (u64::from(display_w) * u64::from(h) / u64::from(display_h)) as u32;
    (even(w), even(h))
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
}
