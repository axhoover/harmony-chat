//! The ring-buffer pump: the small, deterministic logic the cpal data callbacks
//! and the runner-facing source/sink run, factored out of the device threads so it
//! is unit-testable against a real `rtrb` ring with no hardware.
//!
//! - [`capture_into`] is the INPUT callback body: convert + downmix interleaved
//!   device samples to mono `i16` and push them into the capture ring (overflow =
//!   drop, the mic outrunning the drain).
//! - [`playback_into`] is the OUTPUT callback body: pop one mono `i16` per frame
//!   and write it (converted) across every channel (underrun = silence).
//! - [`pop_frame`] is what `CpalAudioSource::next_frame` calls: pop exactly one
//!   [`harmony_media_io::FRAME_SAMPLES`]-long mono frame, or `None` if not yet full.

use rtrb::{Consumer, Producer};

/// INPUT callback body. For each interleaved frame of `channels` device samples,
/// convert each to `i16` via `conv`, average to mono, and push into `ring`. A full
/// ring drops the sample (the capture side outran the 20 ms drain) — never blocks,
/// never panics. `channels` is clamped to at least 1 so `chunks` is always valid.
pub(crate) fn capture_into<T: Copy>(
    data: &[T],
    channels: usize,
    ring: &mut Producer<i16>,
    conv: impl Fn(T) -> i16,
) {
    let channels = channels.max(1);
    for frame in data.chunks(channels) {
        let sum: i32 = frame.iter().map(|&s| i32::from(conv(s))).sum();
        let n = frame.len().max(1) as i32;
        let mono = (sum / n) as i16;
        // Overflow => drop. Loss is preferable to blocking the realtime callback.
        let _ = ring.push(mono);
    }
}

/// OUTPUT callback body. For each interleaved output frame of `channels` device
/// samples, pop ONE mono `i16` from `ring` (or `silence` on underrun) and write it
/// (converted via `conv`) to every channel of the frame. Never blocks, never panics.
pub(crate) fn playback_into<T: Copy>(
    data: &mut [T],
    channels: usize,
    ring: &mut Consumer<i16>,
    silence: T,
    conv: impl Fn(i16) -> T,
) {
    let channels = channels.max(1);
    for frame in data.chunks_mut(channels) {
        let value = match ring.pop() {
            Ok(s) => conv(s),
            Err(_) => silence, // underrun => silence, never a stall
        };
        for slot in frame.iter_mut() {
            *slot = value;
        }
    }
}

/// Pop exactly `n` mono samples as one frame, or `None` if fewer than `n` are
/// buffered. Since this is the sole consumer (SPSC), a `slots() >= n` check
/// guarantees the `n` pops below succeed.
pub(crate) fn pop_frame(rx: &mut Consumer<i16>, n: usize) -> Option<Vec<i16>> {
    if rx.slots() < n {
        return None;
    }
    let mut frame = Vec::with_capacity(n);
    for _ in 0..n {
        match rx.pop() {
            Ok(s) => frame.push(s),
            Err(_) => return None, // unreachable given the slots() check
        }
    }
    Some(frame)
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
    use crate::convert::{f32_to_i16, i16_to_f32};
    use rtrb::RingBuffer;

    #[test]
    fn capture_downmixes_stereo_f32_into_mono_i16() {
        let (mut tx, mut rx) = RingBuffer::<i16>::new(64);
        // Two stereo frames: (0.5, 0.5) -> 0.5, (1.0, -1.0) -> 0.0.
        let stereo = [0.5_f32, 0.5, 1.0, -1.0];
        capture_into(&stereo, 2, &mut tx, f32_to_i16);
        assert_eq!(rx.slots(), 2);
        let a = rx.pop().unwrap();
        let b = rx.pop().unwrap();
        assert!((a - 16384).abs() <= 1, "0.5 mono ~= 16384, got {a}");
        assert_eq!(b, 0, "L+R cancel to silence");
    }

    #[test]
    fn capture_overflow_drops_without_panicking() {
        let (mut tx, rx) = RingBuffer::<i16>::new(4);
        // Ten mono samples into a 4-slot ring: the rest are dropped, no panic.
        let mono: Vec<f32> = (0..10).map(|_| 0.1).collect();
        capture_into(&mono, 1, &mut tx, f32_to_i16);
        assert_eq!(rx.slots(), 4, "ring caps at capacity; surplus dropped");
    }

    #[test]
    fn playback_fills_stereo_from_mono_and_duplicates() {
        let (mut tx, mut rx) = RingBuffer::<i16>::new(64);
        tx.push(16384).unwrap(); // ~0.5
        tx.push(-16384).unwrap();
        let mut out = [0.0_f32; 4]; // two stereo frames
        playback_into(&mut out, 2, &mut rx, 0.0, i16_to_f32);
        // Each mono sample duplicated across L/R.
        assert!((out[0] - 0.5).abs() < 0.01 && (out[1] - 0.5).abs() < 0.01);
        assert!((out[2] + 0.5).abs() < 0.01 && (out[3] + 0.5).abs() < 0.01);
    }

    #[test]
    fn playback_underrun_writes_silence() {
        let (_tx, mut rx) = RingBuffer::<i16>::new(64); // empty
        let mut out = [7.0_f32; 4];
        playback_into(&mut out, 2, &mut rx, 0.0, i16_to_f32);
        assert_eq!(out, [0.0; 4], "empty ring => all silence");
    }

    #[test]
    fn pop_frame_chunks_exactly_n_or_none() {
        let (mut tx, mut rx) = RingBuffer::<i16>::new(2048);
        // Not enough yet.
        for i in 0..900 {
            tx.push(i).unwrap();
        }
        assert!(pop_frame(&mut rx, 960).is_none());
        // Top up past one frame.
        for i in 900..1000 {
            tx.push(i).unwrap();
        }
        let frame = pop_frame(&mut rx, 960).expect("a full frame");
        assert_eq!(frame.len(), 960);
        assert_eq!(frame[0], 0);
        assert_eq!(frame[959], 959);
        // 40 samples left over (< one frame) => None again.
        assert!(pop_frame(&mut rx, 960).is_none());
        assert_eq!(rx.slots(), 40);
    }
}
