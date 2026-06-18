//! The device-capture/playback SEAM, plus deterministic synthetic backends.
//!
//! The traits are the real seam M3's cpal backends will implement; only the traits
//! and the synthetic [`ToneSource`] / [`RecordingSink`] ship now (the same injection
//! pattern `media-core` used for `FrameProtector` / `FakeProtector`). The synthetics
//! are gated behind `test-util` so the M2 runner loop tests can drive a full pipeline
//! without real hardware.

/// A source of capture PCM frames (the microphone seam).
///
/// `next_frame` yields the next [`crate::FRAME_SAMPLES`]-long frame, or `None` when
/// the source is exhausted/stopped. The poll shape matches the sans-io discipline:
/// M3's cpal impl drains a lock-free capture ring and returns `None` when it is empty.
pub trait AudioSource {
    /// The next captured frame, or `None` if no frame is currently available.
    fn next_frame(&mut self) -> Option<Vec<i16>>;
}

/// A sink for decoded PCM frames (the speaker seam).
///
/// M3's cpal impl pushes each frame onto a playback ring; the synthetic
/// [`RecordingSink`] simply records them for assertions.
pub trait AudioSink {
    /// Consume one decoded frame for playback.
    fn play_frame(&mut self, pcm: &[i16]);
}

// ---------------------------------------------------------------------------
// Synthetic backends (deterministic; no RNG, no clock). `test-util` only.
// ---------------------------------------------------------------------------

/// A deterministic sine-wave [`AudioSource`]: emits `freq_hz` at `amplitude` for a
/// fixed number of 20 ms frames, then `None`. Output is a pure function of an
/// internal sample index, so it is bit-identical across runs (no RNG, no clock).
#[cfg(any(test, feature = "test-util"))]
pub struct ToneSource {
    freq_hz: f32,
    amplitude: i16,
    frames_remaining: usize,
    /// Absolute sample index, so phase is CONTINUOUS across frame boundaries (a real
    /// tone, not a per-frame restarting chirp).
    sample_index: u64,
}

#[cfg(any(test, feature = "test-util"))]
impl ToneSource {
    /// A tone of `freq_hz` Hz at `amplitude` (peak `i16`), lasting `frames` frames.
    pub fn new(freq_hz: f32, amplitude: i16, frames: usize) -> Self {
        Self {
            freq_hz,
            amplitude,
            frames_remaining: frames,
            sample_index: 0,
        }
    }
}

#[cfg(any(test, feature = "test-util"))]
impl AudioSource for ToneSource {
    fn next_frame(&mut self) -> Option<Vec<i16>> {
        if self.frames_remaining == 0 {
            return None;
        }
        self.frames_remaining -= 1;
        let mut frame = Vec::with_capacity(crate::FRAME_SAMPLES);
        for _ in 0..crate::FRAME_SAMPLES {
            let t = self.sample_index as f32 / crate::SAMPLE_RATE_HZ as f32;
            let sample =
                f32::from(self.amplitude) * (std::f32::consts::TAU * self.freq_hz * t).sin();
            // `as i16` saturates on overflow; |sample| <= amplitude <= i16::MAX anyway.
            frame.push(sample.round() as i16);
            self.sample_index += 1;
        }
        Some(frame)
    }
}

/// An [`AudioSink`] that records every frame it is handed, in order, for assertions.
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Default, Clone)]
pub struct RecordingSink {
    frames: Vec<Vec<i16>>,
}

#[cfg(any(test, feature = "test-util"))]
impl RecordingSink {
    /// A new, empty sink.
    pub fn new() -> Self {
        Self::default()
    }

    /// The recorded frames, in playback order.
    pub fn frames(&self) -> &[Vec<i16>] {
        &self.frames
    }

    /// How many frames have been played.
    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }

    /// Root-mean-square energy over ALL recorded samples (0.0 if empty). A non-trivial
    /// value means audio energy survived the round trip; ~0 means silence.
    pub fn rms(&self) -> f64 {
        frames_rms(&self.frames)
    }
}

#[cfg(any(test, feature = "test-util"))]
impl AudioSink for RecordingSink {
    fn play_frame(&mut self, pcm: &[i16]) {
        self.frames.push(pcm.to_vec());
    }
}

/// Root-mean-square energy over a set of PCM frames (0.0 if there are no samples).
/// Shared by [`RecordingSink::rms`] and the tests' input-energy computation.
#[cfg(any(test, feature = "test-util"))]
pub fn frames_rms(frames: &[Vec<i16>]) -> f64 {
    let mut sum_sq = 0.0_f64;
    let mut count = 0_u64;
    for frame in frames {
        for &sample in frame {
            let s = f64::from(sample);
            sum_sq += s * s;
            count += 1;
        }
    }
    if count == 0 {
        0.0
    } else {
        (sum_sq / count as f64).sqrt()
    }
}
