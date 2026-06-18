//! Sample-rate conversion between a device's native rate and the codec's fixed
//! 48 kHz, mono (milestone `media-live-robustness`).
//!
//! # Where this runs (NOT the realtime callback)
//! The cpal data callbacks stay trivial — they only convert device format ↔ mono
//! `i16` and push/pop the ring at the device's NATIVE rate (see [`crate::pump`]).
//! Resampling happens HERE, on the runner thread, inside
//! [`crate::CpalAudioSource::next_frame`] / [`crate::CpalAudioSink::play_frame`],
//! where an allocation is acceptable (it is not the realtime audio thread).
//!
//! # Passthrough at 48 kHz (exact)
//! When the device's native rate IS 48 kHz, [`needs_resampling`] is `false` and the
//! source/sink SKIP this module entirely (pop/push the 960-sample frame directly),
//! so the common case is bit-for-bit exact with zero added cost or quality loss.
//!
//! # Cheap polynomial resampler, FIXED ratio
//! We use rubato's `Async` polynomial resampler (cubic) — far cheaper than sinc and
//! plenty for voice. The ratio is FIXED at construction (no drift correction; that
//! is the deferred adaptive-jitter item). Capture is FIXED-OUTPUT (emits exactly
//! [`FRAME_SAMPLES`] per call); playback is FIXED-INPUT (consumes exactly
//! [`FRAME_SAMPLES`] per call). rubato operates on `f32`; we convert `i16` ↔ `f32`
//! around it.

use harmony_media_io::{FRAME_SAMPLES, SAMPLE_RATE_HZ};
use rubato::audioadapter_buffers::direct::InterleavedSlice;
use rubato::{Async, FixedAsync, PolynomialDegree, Resampler};

use crate::convert::{f32_to_i16, i16_to_f32};
use crate::error::MediaCpalError;

/// Polynomial interpolation degree: cubic (4-point fit) is a good speed/quality
/// tradeoff for voice and much cheaper than sinc.
const DEGREE: PolynomialDegree = PolynomialDegree::Cubic;

/// Mono: a single channel. The resampler and the buffer adapters are all 1-channel,
/// so interleaved layout is just the flat sample slice.
const MONO: usize = 1;

/// Whether a device at `rate` needs resampling. `false` => 48 kHz passthrough, which
/// is bit-for-bit exact (the source/sink never touch the samples). `true` => build a
/// [`CaptureResampler`] / [`PlaybackResampler`].
pub(crate) fn needs_resampling(rate: u32) -> bool {
    rate != SAMPLE_RATE_HZ
}

/// Capture-side resampler: device NATIVE rate -> 48 kHz, FIXED OUTPUT of exactly
/// [`FRAME_SAMPLES`] (960) per [`Self::process`]. The number of native input frames
/// needed varies per call — read it from [`Self::input_frames_next`] each time.
pub(crate) struct CaptureResampler {
    inner: Async<f32>,
    /// Scratch for the native-rate `f32` input (reused; len varies per call).
    in_f32: Vec<f32>,
    /// Scratch for the 48 kHz `f32` output (always [`FRAME_SAMPLES`] long).
    out_f32: Vec<f32>,
}

impl CaptureResampler {
    /// Build a resampler from `native_rate` Hz to 48 kHz. `native_rate` must be > 0.
    pub(crate) fn new(native_rate: u32) -> Result<Self, MediaCpalError> {
        let ratio = f64::from(SAMPLE_RATE_HZ) / f64::from(native_rate.max(1));
        // max_resample_ratio_relative = 1.0: the ratio is fixed (no drift correction).
        let inner =
            Async::<f32>::new_poly(ratio, 1.0, DEGREE, FRAME_SAMPLES, MONO, FixedAsync::Output)
                .map_err(|e| MediaCpalError::Resampler("input", e.to_string()))?;
        let in_cap = inner.input_frames_max();
        Ok(Self {
            inner,
            in_f32: Vec::with_capacity(in_cap),
            out_f32: vec![0.0; FRAME_SAMPLES],
        })
    }

    /// How many native input samples the next [`Self::process`] consumes.
    pub(crate) fn input_frames_next(&self) -> usize {
        self.inner.input_frames_next()
    }

    /// Resample `input` (its length MUST equal the current [`Self::input_frames_next`])
    /// to a single [`FRAME_SAMPLES`]-long 48 kHz mono frame.
    pub(crate) fn process(&mut self, input: &[i16]) -> Result<Vec<i16>, MediaCpalError> {
        self.in_f32.clear();
        self.in_f32.extend(input.iter().map(|&s| i16_to_f32(s)));
        let in_len = self.in_f32.len();
        let adapter = InterleavedSlice::new(self.in_f32.as_slice(), MONO, in_len)
            .map_err(|e| MediaCpalError::Resampler("input", e.to_string()))?;
        let mut out = InterleavedSlice::new_mut(self.out_f32.as_mut_slice(), MONO, FRAME_SAMPLES)
            .map_err(|e| MediaCpalError::Resampler("input", e.to_string()))?;
        self.inner
            .process_into_buffer(&adapter, &mut out, None)
            .map_err(|e| MediaCpalError::Resampler("input", e.to_string()))?;
        Ok(self.out_f32.iter().map(|&s| f32_to_i16(s)).collect())
    }
}

/// Playback-side resampler: 48 kHz -> device NATIVE rate, FIXED INPUT of exactly
/// [`FRAME_SAMPLES`] (960) per [`Self::process`]; the number of native output frames
/// produced varies per call.
pub(crate) struct PlaybackResampler {
    inner: Async<f32>,
    /// Scratch for the 48 kHz `f32` input (always [`FRAME_SAMPLES`] long).
    in_f32: Vec<f32>,
    /// Scratch for the native-rate `f32` output (sized to the resampler's max).
    out_f32: Vec<f32>,
}

impl PlaybackResampler {
    /// Build a resampler from 48 kHz to `native_rate` Hz. `native_rate` must be > 0.
    pub(crate) fn new(native_rate: u32) -> Result<Self, MediaCpalError> {
        let ratio = f64::from(native_rate.max(1)) / f64::from(SAMPLE_RATE_HZ);
        let inner =
            Async::<f32>::new_poly(ratio, 1.0, DEGREE, FRAME_SAMPLES, MONO, FixedAsync::Input)
                .map_err(|e| MediaCpalError::Resampler("output", e.to_string()))?;
        let out_cap = inner.output_frames_max();
        Ok(Self {
            inner,
            in_f32: vec![0.0; FRAME_SAMPLES],
            out_f32: vec![0.0; out_cap],
        })
    }

    /// Resample a single [`FRAME_SAMPLES`]-long 48 kHz mono frame to native-rate mono
    /// `i16`. `input.len()` MUST equal [`FRAME_SAMPLES`] (the fixed input chunk).
    pub(crate) fn process(&mut self, input: &[i16]) -> Result<Vec<i16>, MediaCpalError> {
        if input.len() != FRAME_SAMPLES {
            return Err(MediaCpalError::Resampler(
                "output",
                format!(
                    "playback frame must be {FRAME_SAMPLES} samples, got {}",
                    input.len()
                ),
            ));
        }
        for (dst, &src) in self.in_f32.iter_mut().zip(input.iter()) {
            *dst = i16_to_f32(src);
        }
        let out_cap = self.out_f32.len();
        let adapter = InterleavedSlice::new(self.in_f32.as_slice(), MONO, FRAME_SAMPLES)
            .map_err(|e| MediaCpalError::Resampler("output", e.to_string()))?;
        let mut out = InterleavedSlice::new_mut(self.out_f32.as_mut_slice(), MONO, out_cap)
            .map_err(|e| MediaCpalError::Resampler("output", e.to_string()))?;
        let (_in_n, out_n) = self
            .inner
            .process_into_buffer(&adapter, &mut out, None)
            .map_err(|e| MediaCpalError::Resampler("output", e.to_string()))?;
        // `out_n <= out_f32.len()` (rubato never writes past the buffer); `.get` keeps
        // the slice panic-free regardless.
        let written = self.out_f32.get(..out_n).unwrap_or(&[]);
        Ok(written.iter().map(|&s| f32_to_i16(s)).collect())
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;

    /// A pure continuous-phase sine in `i16`, for energy round-trip checks.
    fn sine(rate: u32, freq_hz: f32, samples: usize) -> Vec<i16> {
        (0..samples)
            .map(|i| {
                let t = i as f32 / rate as f32;
                (((2.0 * std::f32::consts::PI * freq_hz * t).sin()) * 8000.0) as i16
            })
            .collect()
    }

    fn rms(pcm: &[i16]) -> f64 {
        if pcm.is_empty() {
            return 0.0;
        }
        let sum: f64 = pcm.iter().map(|&s| (s as f64) * (s as f64)).sum();
        (sum / pcm.len() as f64).sqrt()
    }

    #[test]
    fn passthrough_decision() {
        assert!(!needs_resampling(48_000), "48 kHz is exact passthrough");
        assert!(needs_resampling(16_000));
        assert!(needs_resampling(44_100));
    }

    #[test]
    fn capture_emits_exactly_frame_samples() {
        // 16 kHz -> 48 kHz, fixed output: every process() yields exactly 960.
        let mut rs = CaptureResampler::new(16_000).unwrap();
        let input = sine(16_000, 440.0, 16_000);
        let mut consumed = 0;
        let mut frames = 0;
        loop {
            let need = rs.input_frames_next();
            if consumed + need > input.len() {
                break;
            }
            let out = rs.process(&input[consumed..consumed + need]).unwrap();
            assert_eq!(out.len(), FRAME_SAMPLES, "fixed-output frame is always 960");
            consumed += need;
            frames += 1;
        }
        assert!(frames > 0, "produced at least one frame");
    }

    #[test]
    fn playback_output_length_is_ratio_correct() {
        // 48 kHz -> 44.1 kHz: 960 in => ~882 out (allow the resampler a few-sample
        // slack from its fractional position).
        let mut rs = PlaybackResampler::new(44_100).unwrap();
        let frame = sine(48_000, 440.0, FRAME_SAMPLES);
        let out = rs.process(&frame).unwrap();
        let expected = (FRAME_SAMPLES as f64 * 44_100.0 / 48_000.0).round() as i64;
        let got = out.len() as i64;
        assert!(
            (got - expected).abs() <= 8,
            "expected ~{expected} native samples, got {got}"
        );
    }

    #[test]
    fn wrong_length_playback_frame_errors() {
        let mut rs = PlaybackResampler::new(16_000).unwrap();
        assert!(rs.process(&[0; FRAME_SAMPLES - 1]).is_err());
    }

    #[test]
    fn sine_round_trips_with_energy_preserved() {
        // Capture 16 kHz -> 48 kHz, then play back 48 kHz -> 16 kHz; the recovered
        // signal should be non-silent, finite, and in a sane energy band.
        let native = 16_000u32;
        let input = sine(native, 440.0, native as usize); // ~1 s
        let in_rms = rms(&input);

        let mut cap = CaptureResampler::new(native).unwrap();
        let mut play = PlaybackResampler::new(native).unwrap();

        let mut recovered: Vec<i16> = Vec::new();
        let mut consumed = 0;
        loop {
            let need = cap.input_frames_next();
            if consumed + need > input.len() {
                break;
            }
            let frame48 = cap.process(&input[consumed..consumed + need]).unwrap();
            consumed += need;
            let back = play.process(&frame48).unwrap();
            recovered.extend_from_slice(&back);
        }
        assert!(!recovered.is_empty(), "round-trip produced output");
        assert!(
            recovered.iter().all(|&s| s.abs() < i16::MAX),
            "no clip/blowup"
        );
        let out_rms = rms(&recovered);
        assert!(
            out_rms > in_rms * 0.3,
            "not silence: in={in_rms} out={out_rms}"
        );
        assert!(
            out_rms < in_rms * 2.0,
            "no energy blowup: in={in_rms} out={out_rms}"
        );
    }

    #[test]
    fn handles_44100_capture() {
        // 44.1 kHz is the other common hardware rate; just confirm it builds and a
        // process yields a full frame.
        let mut rs = CaptureResampler::new(44_100).unwrap();
        let input = sine(44_100, 440.0, 44_100);
        let need = rs.input_frames_next();
        let out = rs.process(&input[..need]).unwrap();
        assert_eq!(out.len(), FRAME_SAMPLES);
    }
}
