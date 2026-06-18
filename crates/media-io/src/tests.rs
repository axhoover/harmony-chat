//! Deterministic, fully-offline acceptance tests for the media-io shell.
//!
//! Opus output is build/version-specific, so (like `media-keys`) these assert on
//! OUTCOMES — round-trip energy, frame counts, error variants — NOT golden Opus
//! bytes. The one exception is in-process determinism (test 3), which compares two
//! fresh encoders on the same machine/build and so is legitimately byte-exact.
//!
//! The panic-family lints are relaxed here (test code asserts and unwraps freely).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use crate::{
    frames_rms, mix, mix_gained, mix_into, AudioSink, AudioSource, MediaIoError, OpusVoiceCodec,
    RecordingSink, ToneSource, VoiceCodec, FRAME_SAMPLES,
};

const TONE_HZ: f32 = 440.0;
const TONE_AMP: i16 = 8_000;

/// Drive one frame from a source through the codec to a sink, looping over the
/// trait objects — this is the M2 runner loop in miniature and proves the seam
/// composes via dynamic dispatch. Returns the number of frames carried.
fn run_pipeline(
    src: &mut dyn AudioSource,
    codec: &mut OpusVoiceCodec,
    sink: &mut dyn AudioSink,
) -> usize {
    let mut carried = 0;
    while let Some(frame) = src.next_frame() {
        let packet = codec.encode(&frame).unwrap();
        let mut out = vec![0i16; FRAME_SAMPLES];
        let n = codec.decode(&packet, &mut out).unwrap();
        out.truncate(n);
        sink.play_frame(&out);
        carried += 1;
    }
    carried
}

// 1. Tone round-trip preserves frame count and (roughly) energy — NOT silence.
#[test]
fn tone_round_trip_preserves_energy() {
    let frames_n = 25;
    let mut src = ToneSource::new(TONE_HZ, TONE_AMP, frames_n);

    // Capture the exact input frames so we can compute the input RMS for comparison.
    let mut input = Vec::new();
    {
        let mut probe = ToneSource::new(TONE_HZ, TONE_AMP, frames_n);
        while let Some(f) = probe.next_frame() {
            input.push(f);
        }
    }
    let in_rms = frames_rms(&input);
    assert!(in_rms > 1_000.0, "input tone should be energetic: {in_rms}");

    let mut codec = OpusVoiceCodec::new().unwrap();
    let mut sink = RecordingSink::new();
    let carried = run_pipeline(&mut src, &mut codec, &mut sink);

    assert_eq!(carried, frames_n);
    assert_eq!(sink.frame_count(), frames_n);

    let out_rms = sink.rms();
    // Lossy Opus + codec warmup => generous band, but it must NOT be silence and must
    // stay in the same order of magnitude as the input.
    assert!(
        out_rms > 200.0,
        "decoded tone should not be silence: {out_rms}"
    );
    assert!(
        out_rms > in_rms * 0.2 && out_rms < in_rms * 3.0,
        "energy roughly preserved: in={in_rms} out={out_rms}"
    );
}

// 2. Silence round-trips to ~silence.
#[test]
fn silence_round_trips_to_silence() {
    let mut codec = OpusVoiceCodec::new().unwrap();
    let mut sink = RecordingSink::new();
    for _ in 0..25 {
        let silent = vec![0i16; FRAME_SAMPLES];
        let packet = codec.encode(&silent).unwrap();
        let mut out = vec![0i16; FRAME_SAMPLES];
        codec.decode(&packet, &mut out).unwrap();
        sink.play_frame(&out);
    }
    assert!(
        sink.rms() < 100.0,
        "silence should decode to near-silence: {}",
        sink.rms()
    );
}

// 3. In-process determinism: same PCM, two fresh encoders => byte-identical packets.
#[test]
fn encode_is_deterministic() {
    let frame = ToneSource::new(TONE_HZ, TONE_AMP, 1).next_frame().unwrap();
    let mut a = OpusVoiceCodec::new().unwrap();
    let mut b = OpusVoiceCodec::new().unwrap();
    let pa = a.encode(&frame).unwrap();
    let pb = b.encode(&frame).unwrap();
    assert_eq!(pa, pb, "identical input + settings must encode identically");
    assert!(!pa.is_empty());
}

// 4. Wrong-length encode buffer => FrameSize (no panic, no OOB).
#[test]
fn encode_wrong_length_is_frame_size_error() {
    let mut codec = OpusVoiceCodec::new().unwrap();
    let short = vec![0i16; FRAME_SAMPLES - 1];
    match codec.encode(&short) {
        Err(MediaIoError::FrameSize { expected, got }) => {
            assert_eq!(expected, FRAME_SAMPLES);
            assert_eq!(got, FRAME_SAMPLES - 1);
        }
        other => panic!("expected FrameSize, got {other:?}"),
    }

    let long = vec![0i16; FRAME_SAMPLES + 1];
    assert!(matches!(
        codec.encode(&long),
        Err(MediaIoError::FrameSize { .. })
    ));
}

// 5. Too-small decode output => OutputTooSmall (no panic).
#[test]
fn decode_into_small_buffer_is_output_too_small() {
    let mut codec = OpusVoiceCodec::new().unwrap();
    let frame = ToneSource::new(TONE_HZ, TONE_AMP, 1).next_frame().unwrap();
    let packet = codec.encode(&frame).unwrap();

    let mut tiny = vec![0i16; FRAME_SAMPLES - 1];
    match codec.decode(&packet, &mut tiny) {
        Err(MediaIoError::OutputTooSmall { needed, got }) => {
            assert_eq!(needed, FRAME_SAMPLES);
            assert_eq!(got, FRAME_SAMPLES - 1);
        }
        other => panic!("expected OutputTooSmall, got {other:?}"),
    }
}

// 6. Malformed packet => Codec error (no panic).
#[test]
fn decode_garbage_is_codec_error() {
    let mut codec = OpusVoiceCodec::new().unwrap();
    // TOC code 3 (low two bits = 11) with a frame-count byte claiming 63 frames but no
    // payload to hold them => libopus OPUS_INVALID_PACKET.
    let garbage = vec![0xFFu8, 0xFF];
    let mut out = vec![0i16; FRAME_SAMPLES];
    match codec.decode(&garbage, &mut out) {
        Err(MediaIoError::Codec(_)) => {}
        other => panic!("expected Codec error, got {other:?}"),
    }
}

// 7. conceal() always yields a full frame and never errors (the PLC / MediaLoss slot).
#[test]
fn conceal_produces_full_frame() {
    let mut codec = OpusVoiceCodec::new().unwrap();

    // PLC straight off a fresh decoder.
    let mut out = vec![0i16; FRAME_SAMPLES];
    let n = codec.conceal(&mut out).unwrap();
    assert_eq!(n, FRAME_SAMPLES);

    // PLC after some real audio (the realistic mid-stream loss case).
    let frame = ToneSource::new(TONE_HZ, TONE_AMP, 1).next_frame().unwrap();
    let packet = codec.encode(&frame).unwrap();
    codec.decode(&packet, &mut out).unwrap();
    let n2 = codec.conceal(&mut out).unwrap();
    assert_eq!(n2, FRAME_SAMPLES);

    // A too-small conceal buffer is a typed error, not a panic.
    let mut tiny = vec![0i16; FRAME_SAMPLES - 1];
    assert!(matches!(
        codec.conceal(&mut tiny),
        Err(MediaIoError::OutputTooSmall { .. })
    ));
}

// 8. ToneSource emits exactly its configured count of correct-length, deterministic
//    frames, then None; RecordingSink preserves order.
#[test]
fn tone_source_count_and_determinism_and_sink_order() {
    let frames_n = 5;

    let mut src = ToneSource::new(TONE_HZ, TONE_AMP, frames_n);
    let mut collected = Vec::new();
    while let Some(f) = src.next_frame() {
        assert_eq!(f.len(), FRAME_SAMPLES, "every frame is one whole frame");
        collected.push(f);
    }
    assert_eq!(collected.len(), frames_n);
    assert!(src.next_frame().is_none(), "exhausted source yields None");

    // Determinism: a second identical source produces bit-identical frames.
    let mut src2 = ToneSource::new(TONE_HZ, TONE_AMP, frames_n);
    let mut collected2 = Vec::new();
    while let Some(f) = src2.next_frame() {
        collected2.push(f);
    }
    assert_eq!(collected, collected2, "ToneSource output is deterministic");

    // The tone carries real energy (continuous phase => a genuine sine).
    assert!(frames_rms(&collected) > 1_000.0);

    // RecordingSink preserves order.
    let mut sink = RecordingSink::new();
    for f in &collected {
        sink.play_frame(f);
    }
    assert_eq!(sink.frames(), collected.as_slice());
}

// 9. Full synthetic pipeline end to end: ToneSource -> encode -> decode -> Sink
//    reproduces the tone (energy preserved, not silence), exercised through the
//    AudioSource/AudioSink trait objects.
#[test]
fn full_synthetic_pipeline_reproduces_tone() {
    let frames_n = 20;
    let mut src = ToneSource::new(TONE_HZ, TONE_AMP, frames_n);
    let mut codec = OpusVoiceCodec::new().unwrap();
    let mut sink = RecordingSink::new();

    let carried = run_pipeline(&mut src, &mut codec, &mut sink);
    assert_eq!(carried, frames_n);
    assert_eq!(sink.frame_count(), frames_n);
    assert!(
        sink.rms() > 200.0,
        "pipeline output should carry the tone, not silence: {}",
        sink.rms()
    );
}

// =============================================================================
// N-party PCM MIXER (milestone media-mixer): pure, offline.
// =============================================================================

// 10. Sum correctness: the mix is the per-sample sum across all streams.
#[test]
fn mix_is_a_per_sample_sum() {
    let a = [1i16, 2, 3, 4];
    let b = [10i16, 20, 30, 40];
    let c = [100i16, -200, 300, -400];
    assert_eq!(mix(&[&a, &b, &c]), vec![111, -178, 333, -356]);
}

// 11. Single-stream identity: mixing one frame returns it unchanged.
#[test]
fn mix_single_stream_is_identity() {
    let frame = ToneSource::new(TONE_HZ, TONE_AMP, 1).next_frame().unwrap();
    assert_eq!(mix(&[&frame]), frame);
}

// 12. Saturation at BOTH bounds: simultaneous loud speakers clamp, never wrap.
#[test]
fn mix_saturates_at_the_i16_bounds() {
    // Three near-peak positive samples sum past i16::MAX => clamp, not wrap.
    let loud = [i16::MAX; 4];
    assert_eq!(mix(&[&loud, &loud, &loud]), vec![i16::MAX; 4]);
    // Symmetric for the negative rail.
    let quiet = [i16::MIN; 4];
    assert_eq!(mix(&[&quiet, &quiet, &quiet]), vec![i16::MIN; 4]);
    // A mixed case that overshoots exactly one rail.
    let near = [30_000i16, -30_000, 0, 0];
    assert_eq!(
        mix(&[&near, &near]),
        vec![i16::MAX, i16::MIN, 0, 0],
        "60000 clamps to i16::MAX; -60000 clamps to i16::MIN"
    );
}

// 13. Empty input => silence. mix yields an empty Vec; mix_into zeroes its buffer.
#[test]
fn mix_empty_input_is_silence() {
    assert_eq!(mix(&[]), Vec::<i16>::new());

    let mut out = [7i16; 4]; // pre-filled to prove mix_into OVERWRITES, not accumulates
    mix_into(&mut out, &[]);
    assert_eq!(
        out, [0i16; 4],
        "no frames => silence, and the buffer is overwritten"
    );
}

// 14. mix_into overwrites the whole buffer (a reused mix-pump buffer never leaks the
//     previous tick's tail) and tolerates ragged input lengths.
#[test]
fn mix_into_overwrites_and_handles_ragged_lengths() {
    let mut out = [9i16; 4];
    let a = [1i16, 2, 3, 4];
    let b = [10i16, 20]; // shorter: contributes silence past its end
    mix_into(&mut out, &[&a, &b]);
    assert_eq!(out, [11, 22, 3, 4]);

    // An input LONGER than out is truncated to out.len() (no panic, no OOB).
    let long = [1i16, 1, 1, 1, 1, 1];
    let mut small = [0i16; 3];
    mix_into(&mut small, &[&long]);
    assert_eq!(small, [1, 1, 1]);
}

// =============================================================================
// PER-LISTENER GAIN MIXER (milestone call-ui): mix_gained — pure, offline.
// =============================================================================

// 15. Unity gain == mix_into: every stream at 1.0 is the plain saturating sum.
#[test]
fn mix_gained_unity_is_plain_sum() {
    let a = [1i16, 2, 3, 4];
    let b = [10i16, 20, 30, 40];
    let mut out = [0i16; 4];
    mix_gained(&mut out, &[(&a[..], 1.0), (&b[..], 1.0)]);
    assert_eq!(out, [11, 22, 33, 44]);
}

// 16. Per-stream scaling: 0.5 halves, 2.0 doubles, 0.0 silences that one stream —
//     each gain applies to its OWN stream before the sum.
#[test]
fn mix_gained_scales_each_stream() {
    let half = [100i16, 200, -300, 400];
    let mut out = [0i16; 4];
    mix_gained(&mut out, &[(&half[..], 0.5)]);
    assert_eq!(out, [50, 100, -150, 200], "0.5 halves the stream");

    let dbl = [100i16, -200, 300, -400];
    mix_gained(&mut out, &[(&dbl[..], 2.0)]);
    assert_eq!(out, [200, -400, 600, -800], "2.0 doubles the stream");

    // A 0.0-gain stream contributes nothing; the unity stream passes through.
    let loud = [1000i16, 2000, 3000, 4000];
    let muted = [9000i16, 9000, 9000, 9000];
    mix_gained(&mut out, &[(&loud[..], 1.0), (&muted[..], 0.0)]);
    assert_eq!(out, loud, "a 0.0-gain stream is locally muted");
}

// 17. A boosted stream saturates ON ITS OWN at the rails (no per-stream overflow),
//     and the combined sum still clamps to the i16 range — never wraps.
#[test]
fn mix_gained_saturates_at_the_rails() {
    // 2.0 * 20000 = 40000 > i16::MAX => clamps to the positive rail per stream.
    let near = [20_000i16, -20_000, 0, 0];
    let mut out = [0i16; 4];
    mix_gained(&mut out, &[(&near[..], 2.0)]);
    assert_eq!(
        out,
        [i16::MAX, i16::MIN, 0, 0],
        "a boosted stream clamps to the rails, never wraps"
    );

    // Two unity peaks sum past the rail => the combined sum clamps too.
    let peak = [i16::MAX; 4];
    mix_gained(&mut out, &[(&peak[..], 1.0), (&peak[..], 1.0)]);
    assert_eq!(out, [i16::MAX; 4], "the combined sum saturates at i16::MAX");
}

// 18. Overwrite + ragged lengths + empty input: same contract as mix_into.
#[test]
fn mix_gained_overwrites_and_handles_edges() {
    let mut out = [7i16; 4]; // pre-filled to prove OVERWRITE, not accumulate
    mix_gained(&mut out, &[]);
    assert_eq!(out, [0i16; 4], "no frames => silence, buffer overwritten");

    let a = [4i16, 8, 12, 16];
    let b = [10i16, 20]; // shorter: silence past its end
    mix_gained(&mut out, &[(&a[..], 0.5), (&b[..], 1.0)]);
    assert_eq!(out, [12, 24, 6, 8]);
}
