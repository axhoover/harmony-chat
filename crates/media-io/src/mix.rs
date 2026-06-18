//! The N-party PCM MIXER: combine several remote speakers' decoded voice frames into
//! one playout frame (milestone media-mixer).
//!
//! Pure, offline, allocation-light. The shell decodes each remote sender's voice with
//! its own [`crate::OpusVoiceCodec`] (Opus is stateful per stream), then mixes the
//! resulting PCM here — `media-core` deals only in opaque encoded frames and never
//! sees PCM, so mixing MUST live above it (in this shell).
//!
//! The mix is a SATURATING sum: accumulate in `i32` and clamp to the `i16` range, so
//! several simultaneous loud speakers never wrap (a wrap is an audible click) — they
//! saturate at the rails instead. This is the standard mixer for sparse speech.
//! Perceptual limiting / AGC to keep many loud speakers off the rails is a DEFERRED
//! refinement (see DEFERRED.md); v1 simply saturates.

/// Saturating-sum `frames` into a freshly allocated frame (see [`mix_into`]).
///
/// The output is as long as the LONGEST input; a shorter input contributes silence
/// past its end. Empty input (no frames) => an empty `Vec` (silence: nothing to play).
/// Callers in the real-time path should prefer [`mix_into`] to reuse one buffer.
pub fn mix(frames: &[&[i16]]) -> Vec<i16> {
    let len = frames.iter().map(|f| f.len()).max().unwrap_or(0);
    let mut out = vec![0i16; len];
    mix_into(&mut out, frames);
    out
}

/// Saturating-sum `frames` into `out`, OVERWRITING every slot (not adding to it).
///
/// Each `out[i]` becomes the `i32`-accumulated sum of sample `i` across all `frames`,
/// clamped to `[i16::MIN, i16::MAX]`. An input shorter than `out` contributes silence
/// (0) past its end; an input longer than `out` is truncated to `out.len()`. With no
/// frames, `out` is filled with silence. Allocation-free — the mix pump reuses one
/// fixed-size `out` buffer across ticks.
pub fn mix_into(out: &mut [i16], frames: &[&[i16]]) {
    for (i, slot) in out.iter_mut().enumerate() {
        let mut acc: i32 = 0;
        for frame in frames {
            if let Some(&sample) = frame.get(i) {
                acc += i32::from(sample);
            }
        }
        // i32 -> clamped i16: the clamp guarantees the value fits, so `as i16` cannot
        // truncate meaningfully (saturation, never wrap).
        *slot = acc.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
    }
}

/// Saturating-sum `frames` into `out`, each scaled FIRST by its per-frame `gain`.
///
/// The per-listener mixer for milestone call-ui: `gain` is a PLAYBACK-side, LOCAL
/// preference for one sender (0.0 = locally mute that speaker, 1.0 = unchanged,
/// ~2.0 = boost), so the same wire audio sounds different only to this listener. Each
/// `(frame, gain)` is scaled in `f32` and rounded+clamped back to `i16` BEFORE the
/// `i32`-accumulated saturating sum — so a boosted stream clamps to the rails on its
/// own (no wrap) and the combined sum still saturates at the rails, exactly like
/// [`mix_into`]. With every gain `1.0` this is bit-identical to [`mix_into`].
///
/// Semantics otherwise match [`mix_into`]: every `out` slot is OVERWRITTEN; an input
/// shorter than `out` contributes silence past its end; one longer is truncated; no
/// frames => silence. Allocation-free — the mix pump reuses one fixed-size `out`.
pub fn mix_gained(out: &mut [i16], frames: &[(&[i16], f32)]) {
    const MIN: f32 = i16::MIN as f32;
    const MAX: f32 = i16::MAX as f32;
    for (i, slot) in out.iter_mut().enumerate() {
        let mut acc: i32 = 0;
        for (frame, gain) in frames {
            if let Some(&sample) = frame.get(i) {
                // Scale in f32, round to nearest, then clamp this stream to the i16
                // range so a >1.0 gain saturates on its own rather than overflowing
                // the per-stream contribution.
                let scaled = (f32::from(sample) * gain).round().clamp(MIN, MAX);
                acc += scaled as i32;
            }
        }
        *slot = acc.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
    }
}
