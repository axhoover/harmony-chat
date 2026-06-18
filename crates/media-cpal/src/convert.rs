//! Pure, panic-free sample-format and channel-layout conversions.
//!
//! These are the deterministic core of the cpal backend (the device I/O around
//! them is impure and manual-tested). The codec works in 48 kHz **mono `i16`**;
//! real devices commonly hand us interleaved **f32** (CoreAudio) and may be
//! stereo-only, so we convert format and downmix/upmix at the cpal callback.

/// Convert one float sample (nominally `-1.0..=1.0`) to `i16`, clipping out-of-range
/// input so a hot signal saturates instead of wrapping. `32767` (not `32768`) keeps
/// the scale symmetric and `+1.0 -> i16::MAX`.
pub(crate) fn f32_to_i16(x: f32) -> i16 {
    (x.clamp(-1.0, 1.0) * 32767.0).round() as i16
}

/// Convert one `i16` sample back to float in `-1.0..1.0` for an f32 output device.
/// Divides by `32768.0` (the magnitude of `i16::MIN`) so the result never exceeds
/// `[-1.0, 1.0)`.
pub(crate) fn i16_to_f32(s: i16) -> f32 {
    f32::from(s) / 32768.0
}

/// Convert one offset-binary `u16` sample (silence at `32768`) to signed `i16`.
pub(crate) fn u16_to_i16(u: u16) -> i16 {
    (i32::from(u) - 32768) as i16
}

/// Convert one signed `i16` sample to offset-binary `u16` (silence at `32768`).
pub(crate) fn i16_to_u16(s: i16) -> u16 {
    (i32::from(s) + 32768) as u16
}

// NOTE: the multi-channel downmix (interleaved -> mono) and upmix (mono ->
// interleaved) are NOT standalone helpers — they live inline in the realtime cpal
// callbacks ([`crate::pump::capture_into`] / [`crate::pump::playback_into`]) to avoid
// a per-callback allocation, and are tested there against a real ring.

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;

    #[test]
    fn f32_i16_round_trip_is_close() {
        // A handful of points round-trip to within one quantization step.
        for &x in &[0.0_f32, 0.25, -0.25, 0.5, -0.5, 0.999] {
            let back = i16_to_f32(f32_to_i16(x));
            assert!((back - x).abs() < 1.0 / 32767.0 + 1e-4, "x={x} back={back}");
        }
    }

    #[test]
    fn f32_to_i16_clips_out_of_range() {
        assert_eq!(f32_to_i16(2.0), 32767);
        assert_eq!(f32_to_i16(-2.0), -32767);
        assert_eq!(f32_to_i16(1.0), 32767);
        assert_eq!(f32_to_i16(-1.0), -32767);
        assert_eq!(f32_to_i16(0.0), 0);
    }

    #[test]
    fn u16_i16_round_trip_exact() {
        for &u in &[0_u16, 1, 32767, 32768, 32769, 65535] {
            assert_eq!(i16_to_u16(u16_to_i16(u)), u);
        }
        // Offset-binary silence (32768) maps to signed zero.
        assert_eq!(u16_to_i16(32768), 0);
        assert_eq!(i16_to_u16(0), 32768);
    }
}
