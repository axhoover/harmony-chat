//! Per-(sender, track) receive state: fragment reassembly plus the two
//! kind-specific delivery policies — a voice jitter buffer and a "latest complete
//! frame" screen buffer.
//!
//! Everything here is deterministic: maps are [`BTreeMap`] so iteration/emit order
//! is fixed, and the only clock is the caller-supplied `now_ms`. Reassembly keys on
//! `frame_seq` within a `(sender, track)`; the engine owns the `(sender, track)`
//! key and the AEAD, so these types deal in ciphertext until the engine has
//! `unprotect`ed a completed frame (see [`crate::MediaEngine::handle_inbound`]).

use std::collections::BTreeMap;

use crate::{error::MediaCoreError, wire::FragmentHeader, TrackKind};

/// Nominal voice frame cadence (ms): the expected interarrival gap per `frame_seq`
/// step. Mirrors `media-io`'s `FRAME_MS` (one Opus frame = 20 ms), but is held as a
/// LOCAL const so `media-core` stays sans-io and codec-agnostic — it never depends on
/// the codec crate. Only the jitter estimator reads it.
const VOICE_FRAME_MS: u64 = 20;

/// EWMA denominator for the RFC 3550 §6.4.1 interarrival jitter (`J += (D - J) / 16`).
/// The 1/16 gain is the load-bearing ANTI-OSCILLATION damping: each new arrival nudges
/// the estimate by only one sixteenth of its deviation, so the derived playout target
/// cannot swing frame-to-frame — it drifts smoothly toward sustained jitter and decays
/// smoothly back to the floor when the network calms.
const JITTER_SMOOTHING: f64 = 16.0;

/// Multiplier `K` applied to the smoothed jitter when widening the playout target
/// (`effective = base + K·J`). Small and conservative: a few jitter-widths of headroom
/// absorbs typical bursts without piling on latency. With the `/16` EWMA already
/// damping `J`, a low single-digit `K` keeps the target stable.
const JITTER_TARGET_K: f64 = 3.0;

/// A frame whose fragments have all arrived; the bytes are still SFrame ciphertext
/// (the engine unprotects before delivery).
pub(crate) struct CompletedCipher {
    pub frame_seq: u32,
    pub keyframe: bool,
    pub ciphertext: Vec<u8>,
}

/// One thing the playout/delivery step decided to surface for a `(sender, track)`.
/// The engine stamps `sender`/`track` to build a [`crate::MediaEvent`].
pub(crate) enum Release {
    Frame {
        frame_seq: u32,
        keyframe: bool,
        payload: Vec<u8>,
    },
    Loss {
        missing_seq: u32,
    },
}

/// Result of handing one decrypted voice frame to the jitter buffer.
#[derive(Default)]
pub(crate) struct DeliverOutcome {
    pub releases: Vec<Release>,
    /// The frame arrived after its playout position had already passed and was
    /// discarded (never released late). Counts toward [`crate::MediaStats`].
    pub dropped_late: bool,
}

/// An in-progress frame: the fragments seen so far, keyed by index.
struct PartialFrame {
    frag_count: u16,
    keyframe: bool,
    parts: BTreeMap<u16, Vec<u8>>,
    first_seen_ms: u64,
}

impl PartialFrame {
    fn new(frag_count: u16, keyframe: bool, now_ms: u64) -> Self {
        Self {
            frag_count,
            keyframe,
            parts: BTreeMap::new(),
            first_seen_ms: now_ms,
        }
    }

    fn is_complete(&self) -> bool {
        self.parts.len() == usize::from(self.frag_count)
    }

    /// Concatenate the fragments in index order. Called only when complete; if a
    /// gap somehow remains it yields a short buffer that the AEAD will reject.
    fn assemble(self) -> Vec<u8> {
        let mut out = Vec::new();
        for part in self.parts.into_values() {
            out.extend_from_slice(&part);
        }
        out
    }
}

/// Fragment reassembly shared by both track kinds. Holds the in-progress frames for
/// one `(sender, track)` and reaps ones that never complete.
struct Reassembler {
    partials: BTreeMap<u32, PartialFrame>,
}

impl Reassembler {
    fn new() -> Self {
        Self {
            partials: BTreeMap::new(),
        }
    }

    /// Add one fragment. Returns the completed ciphertext when this fragment was the
    /// last missing piece. Inconsistent `frag_count` across a frame's fragments is a
    /// typed [`MediaCoreError::Reassembly`]; a duplicate index is ignored.
    fn accept(
        &mut self,
        header: &FragmentHeader,
        fragment: &[u8],
        now_ms: u64,
    ) -> Result<Option<CompletedCipher>, MediaCoreError> {
        {
            let partial = self
                .partials
                .entry(header.frame_seq)
                .or_insert_with(|| PartialFrame::new(header.frag_count, header.keyframe, now_ms));
            if partial.frag_count != header.frag_count {
                return Err(MediaCoreError::Reassembly(
                    "frag_count differs within a frame",
                ));
            }
            partial.keyframe |= header.keyframe;
            // Ignore a duplicate index rather than overwriting (idempotent retransmit).
            partial
                .parts
                .entry(header.frag_index)
                .or_insert_with(|| fragment.to_vec());
            if !partial.is_complete() {
                return Ok(None);
            }
        }
        let partial = self
            .partials
            .remove(&header.frame_seq)
            .ok_or(MediaCoreError::Reassembly("completed frame vanished"))?;
        Ok(Some(CompletedCipher {
            frame_seq: header.frame_seq,
            keyframe: partial.keyframe,
            ciphertext: partial.assemble(),
        }))
    }

    /// Drop in-progress frames first seen more than `deadline_ms` before `now_ms`.
    /// Returns how many were reaped (a media-loss counter; never a panic).
    fn expire(&mut self, now_ms: u64, deadline_ms: u64) -> u64 {
        let stale: Vec<u32> = self
            .partials
            .iter()
            .filter(|(_, p)| now_ms.saturating_sub(p.first_seen_ms) > deadline_ms)
            .map(|(seq, _)| *seq)
            .collect();
        for seq in &stale {
            self.partials.remove(seq);
        }
        stale.len() as u64
    }

    /// Drop in-progress frames with `frame_seq < before` (superseded by a newer
    /// keyframe / completed frame on a screen track).
    fn drop_older_than(&mut self, before: u32) {
        let older: Vec<u32> = self.partials.range(..before).map(|(seq, _)| *seq).collect();
        for seq in &older {
            self.partials.remove(seq);
        }
    }

    /// Earliest GC instant among in-progress frames, if any.
    fn next_expiry(&self, deadline_ms: u64) -> Option<u64> {
        self.partials
            .values()
            .map(|p| p.first_seen_ms.saturating_add(deadline_ms))
            .min()
    }
}

/// A decrypted voice frame waiting for its playout instant.
struct ReadyVoiceFrame {
    keyframe: bool,
    payload: Vec<u8>,
    deadline_ms: u64,
}

/// Voice jitter buffer: releases decrypted frames in `frame_seq` order once their
/// playout instant has arrived. The hold per frame is an ADAPTIVE target delay
/// (`arrival + effective_target`), where `effective_target` floors at the configured
/// `voice_target_delay_ms` and widens with observed interarrival jitter, bounded by
/// `voice_max_adaptive_delay_ms` (see [`Self::effective_target_ms`]). A frame whose
/// sequence position has already played is dropped (never released late); a gap that
/// comes due emits a [`Release::Loss`] and playout continues.
pub(crate) struct VoiceReceiver {
    reasm: Reassembler,
    buffer: BTreeMap<u32, ReadyVoiceFrame>,
    /// Next sequence to release. `None` until the first release/loss anchors playout
    /// to the lowest sequence seen so far (so start-of-stream reordering is kept).
    next_seq: Option<u32>,
    /// Arrival `now_ms` of the most recently received frame (in ARRIVAL order, not
    /// seq order). Anchors the next interarrival measurement. `None` until the first
    /// frame arrives.
    prev_arrival_ms: Option<u64>,
    /// `frame_seq` of that most recently received frame, to scale the EXPECTED
    /// interarrival gap by the seq distance at the nominal cadence.
    prev_seq: Option<u32>,
    /// Smoothed RFC 3550 §6.4.1 interarrival jitter estimate `J` (ms). Non-negative;
    /// `0.0` while calm.
    jitter_ms: f64,
}

impl VoiceReceiver {
    fn new() -> Self {
        Self {
            reasm: Reassembler::new(),
            buffer: BTreeMap::new(),
            next_seq: None,
            prev_arrival_ms: None,
            prev_seq: None,
            jitter_ms: 0.0,
        }
    }

    /// Fold one arrival into the RFC 3550 §6.4.1 interarrival jitter estimate. `D` is
    /// the absolute deviation between the ACTUAL gap since the previously received
    /// frame and the gap EXPECTED from their seq distance at the nominal voice
    /// cadence; `J += (D - J) / 16` damps it. Updated on EVERY received frame in
    /// arrival order (RFC-faithful), including reordered or about-to-be-late ones —
    /// they are exactly the symptom that should widen the buffer. `now_ms` is
    /// caller-driven and monotonic non-decreasing, so the gap is never negative.
    fn observe_arrival(&mut self, frame_seq: u32, now_ms: u64) {
        if let (Some(pa), Some(ps)) = (self.prev_arrival_ms, self.prev_seq) {
            let actual = now_ms.saturating_sub(pa) as f64;
            let seq_delta = i64::from(frame_seq)
                .saturating_sub(i64::from(ps))
                .unsigned_abs();
            let expected = (seq_delta.saturating_mul(VOICE_FRAME_MS)) as f64;
            let d = (actual - expected).abs();
            self.jitter_ms += (d - self.jitter_ms) / JITTER_SMOOTHING;
        }
        self.prev_arrival_ms = Some(now_ms);
        self.prev_seq = Some(frame_seq);
    }

    /// The adaptive playout target (ms): the `base` floor widened by the smoothed
    /// jitter and clamped to `[base, base + max_adaptive]`. `max_adaptive == 0`
    /// pins it to `base` (adaptation off / fixed buffer). `jitter_ms` is
    /// non-negative so the widened value never falls below `base`.
    fn effective_target_ms(&self, base: u64, max_adaptive: u64) -> u64 {
        let ceil = base.saturating_add(max_adaptive);
        // The EWMA can never produce a non-finite estimate; a stray NaN is treated as
        // "no information" (fall back to the base floor), leaving +inf to saturate.
        let j = if self.jitter_ms.is_nan() {
            0.0
        } else {
            self.jitter_ms
        };
        let widened = (base as f64 + JITTER_TARGET_K * j).round();
        if widened <= base as f64 {
            base
        } else if widened >= ceil as f64 {
            ceil
        } else {
            // Safe cast: `base as f64` < `widened` < `ceil as f64`, both in u64 range.
            (widened as u64).clamp(base, ceil)
        }
    }

    /// Buffer a decrypted frame for playout, then release whatever is now due. The
    /// per-frame hold is the ADAPTIVE target at the moment of arrival.
    fn deliver(
        &mut self,
        frame_seq: u32,
        keyframe: bool,
        payload: Vec<u8>,
        now_ms: u64,
        base_target_ms: u64,
        max_adaptive_ms: u64,
    ) -> DeliverOutcome {
        let mut outcome = DeliverOutcome::default();
        // Update the jitter estimate on EVERY arrival, before the late-drop check.
        self.observe_arrival(frame_seq, now_ms);
        if matches!(self.next_seq, Some(ns) if frame_seq < ns) {
            // Its playout position already passed: drop, never release late.
            outcome.dropped_late = true;
            return outcome;
        }
        let target = self.effective_target_ms(base_target_ms, max_adaptive_ms);
        self.buffer.entry(frame_seq).or_insert(ReadyVoiceFrame {
            keyframe,
            payload,
            deadline_ms: now_ms.saturating_add(target),
        });
        outcome.releases = self.release_due(now_ms);
        outcome
    }

    /// Release all frames whose playout instant has passed, in sequence order,
    /// declaring losses for gaps that are due.
    fn release_due(&mut self, now_ms: u64) -> Vec<Release> {
        let mut out = Vec::new();
        loop {
            let target = match self.next_seq {
                Some(ns) => ns,
                None => match self.buffer.keys().next() {
                    Some(first) => *first,
                    None => break,
                },
            };
            if let Some(frame) = self.buffer.get(&target) {
                if now_ms < frame.deadline_ms {
                    break;
                }
                if let Some(frame) = self.buffer.remove(&target) {
                    out.push(Release::Frame {
                        frame_seq: target,
                        keyframe: frame.keyframe,
                        payload: frame.payload,
                    });
                }
                self.next_seq = Some(target.saturating_add(1));
            } else {
                // Gap at `target`. The head of the buffer (smallest seq > target)
                // being due means we have waited long enough: declare the gap lost.
                match self.buffer.values().next() {
                    Some(head) if now_ms >= head.deadline_ms => {
                        out.push(Release::Loss {
                            missing_seq: target,
                        });
                        self.next_seq = Some(target.saturating_add(1));
                    }
                    _ => break,
                }
            }
        }
        out
    }

    /// Next instant at which `release_due` would emit something.
    fn next_release(&self) -> Option<u64> {
        let target = match self.next_seq {
            Some(ns) => ns,
            None => *self.buffer.keys().next()?,
        };
        match self.buffer.get(&target) {
            Some(frame) => Some(frame.deadline_ms),
            None => self.buffer.values().next().map(|head| head.deadline_ms),
        }
    }
}

/// Screen reassembly: "latest complete frame" semantics. A completed frame is
/// emitted immediately (no jitter delay); a newer keyframe supersedes older
/// still-incomplete frames; stale fragments for an already-emitted (or older) frame
/// are ignored.
pub(crate) struct ScreenReceiver {
    reasm: Reassembler,
    latest_emitted: Option<u32>,
}

impl ScreenReceiver {
    fn new() -> Self {
        Self {
            reasm: Reassembler::new(),
            latest_emitted: None,
        }
    }

    fn accept(
        &mut self,
        header: &FragmentHeader,
        fragment: &[u8],
        now_ms: u64,
    ) -> Result<Option<CompletedCipher>, MediaCoreError> {
        if matches!(self.latest_emitted, Some(le) if header.frame_seq <= le) {
            return Ok(None); // stale: an equal/newer frame already played
        }
        if header.keyframe {
            self.reasm.drop_older_than(header.frame_seq);
        }
        self.reasm.accept(header, fragment, now_ms)
    }

    /// Record a frame as emitted and drop now-stale older in-progress frames.
    fn note_emitted(&mut self, frame_seq: u32) {
        self.latest_emitted = Some(frame_seq);
        self.reasm.drop_older_than(frame_seq);
    }
}

/// One peer's receive state for one track, dispatched by kind.
pub(crate) enum TrackReceiver {
    Voice(VoiceReceiver),
    Screen(ScreenReceiver),
}

impl TrackReceiver {
    pub(crate) fn new(kind: TrackKind) -> Self {
        match kind {
            TrackKind::Voice => TrackReceiver::Voice(VoiceReceiver::new()),
            TrackKind::Screen => TrackReceiver::Screen(ScreenReceiver::new()),
        }
    }

    /// Feed one fragment; returns a completed ciphertext frame if this fragment
    /// finished one.
    pub(crate) fn accept(
        &mut self,
        header: &FragmentHeader,
        fragment: &[u8],
        now_ms: u64,
    ) -> Result<Option<CompletedCipher>, MediaCoreError> {
        match self {
            TrackReceiver::Voice(v) => v.reasm.accept(header, fragment, now_ms),
            TrackReceiver::Screen(s) => s.accept(header, fragment, now_ms),
        }
    }

    /// Hand a completed, decrypted frame to the kind-specific delivery policy. Voice
    /// uses the adaptive jitter target bounded by `base_target_ms` (floor) and
    /// `max_adaptive_ms` (cap); screen ignores both (immediate emit).
    pub(crate) fn deliver(
        &mut self,
        frame_seq: u32,
        keyframe: bool,
        payload: Vec<u8>,
        now_ms: u64,
        base_target_ms: u64,
        max_adaptive_ms: u64,
    ) -> DeliverOutcome {
        match self {
            TrackReceiver::Voice(v) => v.deliver(
                frame_seq,
                keyframe,
                payload,
                now_ms,
                base_target_ms,
                max_adaptive_ms,
            ),
            TrackReceiver::Screen(s) => {
                s.note_emitted(frame_seq);
                DeliverOutcome {
                    releases: vec![Release::Frame {
                        frame_seq,
                        keyframe,
                        payload,
                    }],
                    dropped_late: false,
                }
            }
        }
    }

    /// Time-driven progress: GC stale partials and release due voice frames.
    pub(crate) fn on_timeout(&mut self, now_ms: u64, cfg: crate::MediaConfig) -> TimeoutOutcome {
        match self {
            TrackReceiver::Voice(v) => {
                let incomplete_dropped = v.reasm.expire(now_ms, cfg.incomplete_frame_deadline_ms);
                TimeoutOutcome {
                    releases: v.release_due(now_ms),
                    incomplete_dropped,
                }
            }
            TrackReceiver::Screen(s) => {
                let incomplete_dropped = s.reasm.expire(now_ms, cfg.incomplete_frame_deadline_ms);
                TimeoutOutcome {
                    releases: Vec::new(),
                    incomplete_dropped,
                }
            }
        }
    }

    /// Earliest future instant at which `on_timeout` would do something.
    pub(crate) fn next_deadline(&self, cfg: crate::MediaConfig) -> Option<u64> {
        let (reasm, release) = match self {
            TrackReceiver::Voice(v) => (&v.reasm, v.next_release()),
            TrackReceiver::Screen(s) => (&s.reasm, None),
        };
        let expiry = reasm.next_expiry(cfg.incomplete_frame_deadline_ms);
        match (release, expiry) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, b) => b,
        }
    }
}

/// What one receiver's time-driven step produced.
pub(crate) struct TimeoutOutcome {
    pub releases: Vec<Release>,
    pub incomplete_dropped: u64,
}

/// Deterministic, fully-offline unit tests for the ADAPTIVE jitter target (#72a).
/// These drive [`VoiceReceiver`] directly with synthetic `(frame_seq, now_ms)`
/// arrivals — no engine, no crypto, no sockets — so the estimator and the
/// effective-target / late-drop behavior are pinned exactly.
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod jitter_tests {
    use super::*;

    /// Run one `(frame_seq, now_ms)` arrival schedule through a fresh receiver with
    /// the given `(base, max_adaptive)` and return `(total_late_drops, the receiver)`
    /// so the caller can inspect the final jitter / effective target.
    fn run(schedule: &[(u32, u64)], base: u64, max_adaptive: u64) -> (u64, VoiceReceiver) {
        let mut v = VoiceReceiver::new();
        let mut late = 0u64;
        for &(seq, now) in schedule {
            let out = v.deliver(seq, false, vec![seq as u8], now, base, max_adaptive);
            late += u64::from(out.dropped_late);
        }
        (late, v)
    }

    // Steady, in-order, exactly-on-cadence arrivals → no measured jitter, so the
    // effective target never rises above the base (no needless added latency).
    #[test]
    fn calm_arrivals_keep_target_at_base() {
        let base = 20;
        let schedule: Vec<(u32, u64)> = (0..16u32).map(|i| (i, u64::from(i) * 20)).collect();
        let (late, v) = run(&schedule, base, 200);
        assert_eq!(late, 0, "in-order calm arrivals are never late");
        assert_eq!(v.jitter_ms, 0.0, "zero deviation => zero jitter estimate");
        assert_eq!(
            v.effective_target_ms(base, 200),
            base,
            "calm target stays pinned at the base floor"
        );
    }

    // Bursty / high-variance arrivals → the smoothed jitter rises, so the effective
    // target widens above the base (bounded by the cap).
    #[test]
    fn bursty_arrivals_widen_target() {
        let base = 20;
        // Pairs of frames arrive together, then a 60 ms gap — heavy interarrival
        // deviation against the 20 ms cadence.
        let mut schedule = Vec::new();
        let mut t = 0u64;
        for pair in 0..8u32 {
            schedule.push((pair * 2, t));
            schedule.push((pair * 2 + 1, t));
            t += 60;
        }
        let (_late, v) = run(&schedule, base, 200);
        assert!(
            v.jitter_ms > 1.0,
            "bursts build a real jitter estimate: {}",
            v.jitter_ms
        );
        let eff = v.effective_target_ms(base, 200);
        assert!(eff > base, "target widened above base: {eff} vs {base}");
        assert!(eff <= base + 200, "target stays within the cap: {eff}");
    }

    // The widened target is clamped to [base, base + cap]; cap 0 pins it to base.
    #[test]
    fn effective_target_is_clamped() {
        let mut v = VoiceReceiver::new();
        // A moderate jitter widens within the band.
        v.jitter_ms = 10.0;
        assert_eq!(
            v.effective_target_ms(20, 200),
            50,
            "20 + 3*10 = 50, in band"
        );
        // A huge jitter saturates at the ceiling base + cap.
        v.jitter_ms = 1.0e9;
        assert_eq!(v.effective_target_ms(20, 200), 220, "clamped to base + cap");
        // Cap 0 disables adaptation entirely, regardless of jitter.
        assert_eq!(v.effective_target_ms(80, 0), 80, "cap 0 => fixed at base");
        // A non-finite estimate can never arise from the EWMA, but is handled.
        v.jitter_ms = f64::INFINITY;
        assert_eq!(
            v.effective_target_ms(20, 200),
            220,
            "infinite clamps to ceil"
        );
    }

    // After jitter subsides (calm, on-cadence arrivals), the estimate decays
    // MONOTONICALLY back toward zero — no oscillation — and the effective target
    // converges to the base floor.
    #[test]
    fn jitter_subsides_target_narrows_monotonically() {
        let base = 20;
        let mut v = VoiceReceiver::new();
        // Warm up jitter with in-order but jittered timing (gaps alternate 5/35 ms,
        // so every deviation D is 15 ms). Track the LAST arrival instant so the calm
        // phase continues exactly on cadence (a clean D=0 transition).
        let mut t = 0u64;
        let mut last = 0u64;
        for seq in 0..12u32 {
            v.deliver(seq, false, vec![0], t, base, 200);
            last = t;
            t += if seq % 2 == 0 { 5 } else { 35 };
        }
        let warm = v.jitter_ms;
        assert!(warm > 1.0, "warmup built jitter: {warm}");
        let warm_target = v.effective_target_ms(base, 200);
        assert!(
            warm_target > base,
            "warmup widened the target: {warm_target}"
        );

        // Now feed calm, exactly-on-cadence arrivals (20 ms apart from `last`);
        // capture the decay.
        let mut prev = warm;
        let mut t = last;
        for seq in 12u32..12 + 120 {
            t += 20;
            v.deliver(seq, false, vec![0], t, base, 200);
            let j = v.jitter_ms;
            assert!(
                j <= prev + 1e-9,
                "jitter is non-increasing under calm (no oscillation): {j} > {prev}"
            );
            prev = j;
        }
        assert!(
            v.jitter_ms < warm * 0.05,
            "jitter decayed toward zero: {}",
            v.jitter_ms
        );
        assert_eq!(
            v.effective_target_ms(base, 200),
            base,
            "target converged back to the base floor"
        );
    }

    // The headline guarantee: on an IDENTICAL bursty + reordered arrival schedule,
    // the adaptive buffer (cap > 0) suffers FEWER late drops than the fixed buffer
    // (cap 0), because its widened hold keeps a reordered low-seq frame in time.
    #[test]
    fn adaptive_avoids_late_drops_a_fixed_buffer_suffers() {
        let base = 20;
        // 0..3 burst in at t=0; seq 5 jumps ahead at t=100; a release driver (seq 6)
        // at t=130 advances playout; the reordered seq 4 then arrives at t=140.
        let schedule = [
            (0, 0u64),
            (1, 0),
            (2, 0),
            (3, 0),
            (5, 100),
            (6, 130),
            (4, 140),
        ];

        let (fixed_late, _) = run(&schedule, base, 0);
        let (adaptive_late, _) = run(&schedule, base, 200);

        assert_eq!(fixed_late, 1, "the fixed buffer drops the reordered seq 4");
        assert_eq!(
            adaptive_late, 0,
            "the adaptive buffer's wider hold keeps seq 4 in time"
        );
        assert!(
            adaptive_late < fixed_late,
            "adaptation strictly reduces late drops"
        );
    }

    // The estimate (and thus the effective target) is INDEPENDENT per receiver —
    // one sender's bursts never widen another's calm buffer.
    #[test]
    fn estimate_is_per_receiver_independent() {
        let base = 20;
        let calm: Vec<(u32, u64)> = (0..12u32).map(|i| (i, u64::from(i) * 20)).collect();
        let bursty: Vec<(u32, u64)> = (0..12u32).map(|i| (i, u64::from(i / 2) * 60)).collect();

        let (_, calm_v) = run(&calm, base, 200);
        let (_, bursty_v) = run(&bursty, base, 200);

        assert_eq!(
            calm_v.effective_target_ms(base, 200),
            base,
            "calm stays at base"
        );
        assert!(
            bursty_v.effective_target_ms(base, 200) > base,
            "bursty widened, independently of the calm receiver"
        );
    }
}
