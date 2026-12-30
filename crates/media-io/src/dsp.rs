//! Voice processing: echo cancellation, noise suppression and automatic gain (DEFERRED.md #69).
//!
//! A [`VoiceProcessor`] sits between the microphone and the encoder (capture side) and
//! watches what the speaker plays (render side), so it can subtract the far end's voice
//! when it leaks back into the mic. Without it, a call on laptop speakers echoes: the far
//! end hears itself a round trip later.
//!
//! The engine is `sonora`, a pure-Rust port of the WebRTC audio-processing module (the
//! same AEC3 / noise suppressor / AGC2 Chrome and Discord-style clients use). No sonora
//! type crosses this module: settings are [`VoiceProcessing`], errors flatten to
//! [`MediaIoError::Dsp`].
//!
//! # How the shell drives it
//! - **Render:** every PCM frame handed to the speaker (the mixed far end, or silence when
//!   nobody is talking) goes through [`VoiceProcessor::analyze_render`] FIRST.
//! - **Capture:** every mic frame goes through [`VoiceProcessor::process_capture`] before
//!   it is measured (self speaking ring) and encoded.
//!
//! Both calls take whole [`crate::FRAME_SAMPLES`] (20 ms) frames and process them as two
//! 10 ms halves, which is the unit WebRTC's module works in. The render and capture paths
//! may run on separate ticks: AEC3 buffers render internally and estimates the acoustic
//! delay itself (no device-latency hint is needed for it to converge).
//!
//! Sans-io like the rest of this crate: no clock, no I/O, deterministic for the same input.

use sonora::config::{
    AdaptiveDigital, EchoCanceller, FixedDigital, GainController2, HighPassFilter,
    NoiseSuppression as SonoraNs, NoiseSuppressionLevel,
};
use sonora::{AudioProcessing, Config, StreamConfig};

use crate::{MediaIoError, CHANNELS, FRAME_SAMPLES, SAMPLE_RATE_HZ};

/// Samples in one 10 ms processing block (WebRTC's fixed unit) at [`SAMPLE_RATE_HZ`].
const BLOCK_SAMPLES: usize = SAMPLE_RATE_HZ as usize / 100;

/// Fixed gain (dB) the auto-gain stage adds AFTER its adaptive gain, just before its
/// limiter. The adaptive stage alone settles speech near -22 dBFS RMS (WebRTC's default
/// target), which played back quieter than other audio on the listener's device
/// (2026-12-29 report: "the voice is really quiet"). With this boost speech settles
/// near -17 dBFS RMS and the limiter turns the louder peaks into gentle compression
/// instead of clipping. It raises steady background noise by the same amount; the
/// noise suppressor (on by default) keeps that low.
const SEND_BOOST_DB: f32 = 6.0;

/// How hard the noise suppressor works. `Off` disables it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum NoiseSuppression {
    /// No noise suppression.
    Off,
    /// About 6 dB of suppression.
    Low,
    /// About 12 dB of suppression (the default).
    #[default]
    Moderate,
    /// About 18 dB of suppression.
    High,
    /// About 21 dB of suppression.
    VeryHigh,
}

/// Which voice-processing stages are on. A purely LOCAL preference: it changes what this
/// device sends (capture side), never the wire format or anything a peer must agree on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VoiceProcessing {
    /// Cancel the far end's voice when it leaks from the speaker into the mic.
    pub echo_cancellation: bool,
    /// Suppress steady background noise (fans, hum, keyboard hiss).
    pub noise_suppression: NoiseSuppression,
    /// Bring a quiet or loud mic to a steady speaking level (AGC2 adaptive digital gain,
    /// a fixed boost and a limiter). Digital only: it never touches the OS mic volume.
    pub auto_gain: bool,
}

impl Default for VoiceProcessing {
    /// Everything on: echo cancellation, moderate noise suppression, auto gain. The
    /// expected setup for speakers + a laptop mic, and harmless with headphones (AEC3
    /// detects that no echo exists and stops suppressing).
    fn default() -> Self {
        Self {
            echo_cancellation: true,
            noise_suppression: NoiseSuppression::Moderate,
            auto_gain: true,
        }
    }
}

impl VoiceProcessing {
    /// Every stage off: the processor is an exact passthrough.
    pub const OFF: Self = Self {
        echo_cancellation: false,
        noise_suppression: NoiseSuppression::Off,
        auto_gain: false,
    };

    /// True when no stage is on (the processor then touches nothing).
    pub fn is_off(&self) -> bool {
        *self == Self::OFF
    }

    /// The sonora config for these settings. A high-pass filter (removes DC and rumble
    /// below ~80 Hz) rides along whenever any stage is on, as WebRTC clients do.
    fn to_config(self) -> Config {
        let noise_suppression = match self.noise_suppression {
            NoiseSuppression::Off => None,
            NoiseSuppression::Low => Some(NoiseSuppressionLevel::Low),
            NoiseSuppression::Moderate => Some(NoiseSuppressionLevel::Moderate),
            NoiseSuppression::High => Some(NoiseSuppressionLevel::High),
            NoiseSuppression::VeryHigh => Some(NoiseSuppressionLevel::VeryHigh),
        }
        .map(|level| SonoraNs {
            level,
            ..SonoraNs::default()
        });
        Config {
            high_pass_filter: Some(HighPassFilter::default()),
            echo_canceller: self.echo_cancellation.then(EchoCanceller::default),
            noise_suppression,
            gain_controller2: self.auto_gain.then(|| GainController2 {
                // Digital gain only; the OS input volume is the user's to set.
                input_volume_controller: false,
                adaptive_digital: Some(AdaptiveDigital::default()),
                fixed_digital: FixedDigital {
                    gain_db: SEND_BOOST_DB,
                },
            }),
            ..Config::default()
        }
    }
}

/// The per-call voice processor (one per mic/speaker pair). See the module docs.
pub struct VoiceProcessor {
    settings: VoiceProcessing,
    /// `None` exactly when `settings.is_off()`: an all-off processor costs nothing.
    apm: Option<AudioProcessing>,
}

impl std::fmt::Debug for VoiceProcessor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoiceProcessor")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl VoiceProcessor {
    /// A processor with `settings` applied.
    pub fn new(settings: VoiceProcessing) -> Self {
        Self {
            settings,
            apm: build(settings),
        }
    }

    /// The settings in force.
    pub fn settings(&self) -> VoiceProcessing {
        self.settings
    }

    /// Change the settings mid-call. A no-op when unchanged. Turning stages on or off
    /// rebuilds the processor, so the echo canceller re-converges (about a second).
    pub fn set_settings(&mut self, settings: VoiceProcessing) {
        if settings == self.settings {
            return;
        }
        self.settings = settings;
        self.apm = build(settings);
    }

    /// Feed one frame that is about to be PLAYED (the far end). Only the echo canceller
    /// uses it; without that stage this is a no-op. `frame` must be a whole number of
    /// 10 ms blocks (a [`FRAME_SAMPLES`] frame is two).
    pub fn analyze_render(&mut self, frame: &[i16]) -> Result<(), MediaIoError> {
        check_len(frame.len())?;
        if !self.settings.echo_cancellation {
            return Ok(());
        }
        let Some(apm) = self.apm.as_mut() else {
            return Ok(());
        };
        let mut scratch = [0i16; BLOCK_SAMPLES];
        for block in frame.as_chunks::<BLOCK_SAMPLES>().0 {
            apm.process_render_i16(block, &mut scratch)
                .map_err(flatten)?;
        }
        Ok(())
    }

    /// Process one CAPTURED mic frame in place (echo removed, noise suppressed, level
    /// adjusted, per the settings). `frame` must be a whole number of 10 ms blocks.
    pub fn process_capture(&mut self, frame: &mut [i16]) -> Result<(), MediaIoError> {
        check_len(frame.len())?;
        let Some(apm) = self.apm.as_mut() else {
            return Ok(());
        };
        for block in frame.as_chunks_mut::<BLOCK_SAMPLES>().0 {
            let src = *block;
            apm.process_capture_i16(&src, block).map_err(flatten)?;
        }
        Ok(())
    }
}

/// Build the sonora processor for `settings`, or `None` when every stage is off.
fn build(settings: VoiceProcessing) -> Option<AudioProcessing> {
    if settings.is_off() {
        return None;
    }
    let stream = StreamConfig::new(SAMPLE_RATE_HZ, CHANNELS as u16);
    Some(
        AudioProcessing::builder()
            .config(settings.to_config())
            .capture_config(stream)
            .render_config(stream)
            .build(),
    )
}

/// A frame must be a non-empty whole number of 10 ms blocks.
fn check_len(len: usize) -> Result<(), MediaIoError> {
    if len == 0 || !len.is_multiple_of(BLOCK_SAMPLES) {
        return Err(MediaIoError::FrameSize {
            expected: FRAME_SAMPLES,
            got: len,
        });
    }
    Ok(())
}

fn flatten(e: sonora::Error) -> MediaIoError {
    MediaIoError::Dsp(e.to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;

    /// A deterministic pseudo-random source (no RNG crate, no seed from the clock).
    struct Lcg(u64);

    impl Lcg {
        /// Uniform in [-1, 1).
        fn next(&mut self) -> f32 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ((self.0 >> 33) as f32 / (1u64 << 31) as f32) * 2.0 - 1.0
        }
    }

    fn rms(x: &[i16]) -> f64 {
        if x.is_empty() {
            return 0.0;
        }
        (x.iter().map(|&v| f64::from(v).powi(2)).sum::<f64>() / x.len() as f64).sqrt()
    }

    /// Speech-like far-end signal: noise under a slow syllable-rate envelope.
    fn far_end(frames: usize, seed: u64) -> Vec<i16> {
        let mut rng = Lcg(seed);
        (0..frames * FRAME_SAMPLES)
            .map(|i| {
                let env = (i as f32 / SAMPLE_RATE_HZ as f32 * 3.0).sin().abs();
                (rng.next() * 8000.0 * env) as i16
            })
            .collect()
    }

    /// The echo a room adds: the far end `delay` samples later, attenuated, with a weaker
    /// second reflection 1 ms after it.
    fn echo_of(far: &[i16], delay: usize) -> Vec<i16> {
        (0..far.len())
            .map(|i| {
                let a = i
                    .checked_sub(delay)
                    .and_then(|j| far.get(j))
                    .map_or(0.0, |&s| f32::from(s) * 0.5);
                let b = i
                    .checked_sub(delay + 48)
                    .and_then(|j| far.get(j))
                    .map_or(0.0, |&s| f32::from(s) * 0.2);
                (a + b) as i16
            })
            .collect()
    }

    /// Runs `far` through render and `mic` through capture frame by frame; returns the
    /// processed capture.
    fn run(p: &mut VoiceProcessor, far: &[i16], mic: &[i16]) -> Vec<i16> {
        let mut out = Vec::with_capacity(mic.len());
        for (r, c) in far
            .as_chunks::<FRAME_SAMPLES>()
            .0
            .iter()
            .zip(mic.as_chunks::<FRAME_SAMPLES>().0)
        {
            p.analyze_render(r).expect("render");
            let mut frame = c.to_vec();
            p.process_capture(&mut frame).expect("capture");
            out.extend_from_slice(&frame);
        }
        out
    }

    fn aec_only() -> VoiceProcessing {
        VoiceProcessing {
            echo_cancellation: true,
            noise_suppression: NoiseSuppression::Off,
            auto_gain: false,
        }
    }

    #[test]
    fn echo_is_cancelled_after_convergence() {
        // 8 s of far-end speech echoing back 100 ms later.
        let frames = 400;
        let far = far_end(frames, 7);
        let mic = echo_of(&far, 4_800);
        let mut p = VoiceProcessor::new(aec_only());
        let out = run(&mut p, &far, &mic);
        // Measure over the last half, after AEC3 has found the delay and converged.
        let half = mic.len() / 2;
        let before = rms(mic.get(half..).expect("tail"));
        let after = rms(out.get(half..).expect("tail"));
        let erle_db = 20.0 * (before / after.max(1e-9)).log10();
        assert!(
            erle_db > 20.0,
            "echo return loss enhancement {erle_db:.1} dB, want > 20 dB"
        );
    }

    #[test]
    fn near_end_voice_survives_when_the_far_end_is_silent() {
        // Nobody on the far end talks: the mic carries only our own voice, which must
        // come through (the canceller must not eat it).
        let frames = 200;
        let silence = vec![0i16; frames * FRAME_SAMPLES];
        let near = far_end(frames, 11);
        let mut p = VoiceProcessor::new(aec_only());
        let out = run(&mut p, &silence, &near);
        let half = near.len() / 2;
        let before = rms(near.get(half..).expect("tail"));
        let after = rms(out.get(half..).expect("tail"));
        assert!(
            after > before * 0.7,
            "near-end voice dropped from {before:.0} to {after:.0} rms"
        );
    }

    #[test]
    fn noise_suppression_reduces_steady_noise() {
        let frames = 200;
        let mut rng = Lcg(3);
        let noise: Vec<i16> = (0..frames * FRAME_SAMPLES)
            .map(|_| (rng.next() * 1500.0) as i16)
            .collect();
        let silence = vec![0i16; noise.len()];
        let mut p = VoiceProcessor::new(VoiceProcessing {
            echo_cancellation: false,
            noise_suppression: NoiseSuppression::High,
            auto_gain: false,
        });
        let out = run(&mut p, &silence, &noise);
        let half = noise.len() / 2;
        let before = rms(noise.get(half..).expect("tail"));
        let after = rms(out.get(half..).expect("tail"));
        assert!(
            after < before * 0.5,
            "steady noise only went from {before:.0} to {after:.0} rms"
        );
    }

    #[test]
    fn off_is_an_exact_passthrough() {
        let far = far_end(10, 1);
        let mic = far_end(10, 2);
        let mut p = VoiceProcessor::new(VoiceProcessing::OFF);
        assert_eq!(run(&mut p, &far, &mic), mic);
    }

    #[test]
    fn rejects_frames_that_are_not_whole_blocks() {
        let mut p = VoiceProcessor::new(VoiceProcessing::default());
        let mut short = vec![0i16; FRAME_SAMPLES - 1];
        assert!(matches!(
            p.process_capture(&mut short),
            Err(MediaIoError::FrameSize { .. })
        ));
        assert!(p.analyze_render(&[]).is_err());
        // Even when off, a malformed frame is still refused (callers get one contract).
        let mut off = VoiceProcessor::new(VoiceProcessing::OFF);
        assert!(off.process_capture(&mut short).is_err());
    }

    #[test]
    fn settings_switch_on_and_off_mid_stream() {
        let mut p = VoiceProcessor::new(VoiceProcessing::OFF);
        assert!(p.apm.is_none());
        p.set_settings(VoiceProcessing::default());
        assert!(p.apm.is_some());
        assert_eq!(p.settings(), VoiceProcessing::default());
        let mut frame = vec![100i16; FRAME_SAMPLES];
        p.analyze_render(&frame.clone()).expect("render");
        p.process_capture(&mut frame).expect("capture");
        p.set_settings(VoiceProcessing::OFF);
        assert!(p.apm.is_none());
        let mut frame = vec![100i16; FRAME_SAMPLES];
        p.process_capture(&mut frame).expect("capture");
        assert_eq!(frame, vec![100i16; FRAME_SAMPLES]);
    }

    /// Voiced, speech-like near-end signal that the auto-gain stage's voice detector
    /// accepts as speech (plain noise is never boosted, so it cannot test the level):
    /// a ~120 Hz glottal pulse train with vibrato, shaped by the formants of four
    /// vowels in 250 ms syllables, with a pause after every 2.2 s phrase. Scaled so the
    /// active part has an RMS of `level_dbfs`. Deterministic.
    fn voiced_speech(seconds: usize, level_dbfs: f64) -> Vec<i16> {
        use std::f64::consts::PI;
        const VOWELS: [[f64; 3]; 4] = [
            [730.0, 1090.0, 2440.0],
            [270.0, 2290.0, 3010.0],
            [300.0, 870.0, 2240.0],
            [530.0, 1840.0, 2480.0],
        ];
        const BANDWIDTHS: [f64; 3] = [80.0, 90.0, 120.0];
        let rate = f64::from(SAMPLE_RATE_HZ);
        let n = seconds * SAMPLE_RATE_HZ as usize;
        // Two-pole resonators, one per formant: (a1, a2, gain, y[n-1], y[n-2]).
        let resonators = |vowel: &[f64; 3]| -> Vec<[f64; 5]> {
            vowel
                .iter()
                .zip(BANDWIDTHS)
                .map(|(&f, bw)| {
                    let r = (-PI * bw / rate).exp();
                    let th = 2.0 * PI * f / rate;
                    [2.0 * r * th.cos(), -r * r, 1.0 - r, 0.0, 0.0]
                })
                .collect()
        };
        let mut raw = Vec::with_capacity(n);
        let mut phase = 0.0f64;
        let mut current = usize::MAX;
        let mut res = Vec::new();
        for i in 0..n {
            let t = i as f64 / rate;
            let syllable = (t * 4.0) as usize;
            let vowel = syllable % VOWELS.len();
            if vowel != current {
                current = vowel;
                res = resonators(&VOWELS[vowel]);
            }
            let f0 = 120.0 + 15.0 * (t * 1.3 * 2.0 * PI).sin() + 10.0 * (syllable % 3) as f64;
            phase += f0 / rate;
            let pulse = if phase >= 1.0 {
                phase -= 1.0;
                1.0
            } else {
                0.0
            };
            let mut y = 0.0;
            for [a1, a2, g, y1, y2] in res.iter_mut() {
                let out = *g * pulse + *a1 * *y1 + *a2 * *y2;
                *y2 = *y1;
                *y1 = out;
                y += out;
            }
            let envelope = ((t * 4.0).fract() * PI).sin().powf(0.6);
            let speaking = if t % 3.0 < 2.2 { 1.0 } else { 0.0 };
            raw.push(y * envelope * speaking);
        }
        let active: Vec<f64> = raw.iter().copied().filter(|v| *v != 0.0).collect();
        let rms = (active.iter().map(|v| v * v).sum::<f64>() / active.len() as f64).sqrt();
        let scale = 32768.0 * 10f64.powf(level_dbfs / 20.0) / rms;
        raw.iter()
            .map(|v| (v * scale).round().clamp(-32768.0, 32767.0) as i16)
            .collect()
    }

    /// RMS in dBFS over the frames of `out` whose matching `input` frame is speaking.
    fn speech_level_dbfs(input: &[i16], out: &[i16]) -> f64 {
        let mut spoken = Vec::new();
        for (i, o) in input
            .as_chunks::<FRAME_SAMPLES>()
            .0
            .iter()
            .zip(out.as_chunks::<FRAME_SAMPLES>().0)
        {
            if rms(i) > 0.0 {
                spoken.extend_from_slice(o);
            }
        }
        20.0 * (rms(&spoken) / 32768.0).log10()
    }

    /// 2026-12-29: voice in calls was "really quiet" for the listener. With the default
    /// settings a quiet talker's speech must reach the encoder at a comfortable level
    /// (it used to settle near -20 dBFS RMS on this signal, about -22 on real speech),
    /// without being pushed into constant limiting either.
    #[test]
    fn a_quiet_talker_is_sent_at_a_comfortable_level() {
        let seconds = 15;
        for level in [-45.0, -35.0] {
            let mic = voiced_speech(seconds, level);
            let silence = vec![0i16; mic.len()];
            let out = run(
                &mut VoiceProcessor::new(VoiceProcessing::default()),
                &silence,
                &mic,
            );
            // Judge the last third, once the gain has settled.
            let from = mic.len() * 2 / 3 / FRAME_SAMPLES * FRAME_SAMPLES;
            let sent = speech_level_dbfs(&mic[from..], &out[from..]);
            assert!(
                (-18.0..=-10.0).contains(&sent),
                "speech at {level} dBFS was sent at {sent:.1} dBFS"
            );
            let full_scale = out[from..]
                .iter()
                .filter(|s| s.unsigned_abs() >= 32_000)
                .count();
            assert!(
                full_scale * 1000 < out.len() - from,
                "{full_scale} samples at full scale"
            );
        }
    }

    #[test]
    fn without_auto_gain_the_level_is_left_alone() {
        let mic = voiced_speech(6, -35.0);
        let silence = vec![0i16; mic.len()];
        let settings = VoiceProcessing {
            auto_gain: false,
            ..VoiceProcessing::default()
        };
        let out = run(&mut VoiceProcessor::new(settings), &silence, &mic);
        let from = mic.len() / 2 / FRAME_SAMPLES * FRAME_SAMPLES;
        let sent = speech_level_dbfs(&mic[from..], &out[from..]);
        assert!((-37.0..=-33.0).contains(&sent), "sent at {sent:.1} dBFS");
    }
}
