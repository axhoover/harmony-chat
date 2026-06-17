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
/// playout instant (`arrival + voice_target_delay_ms`) has arrived. A frame whose
/// sequence position has already played is dropped (never released late); a gap that
/// comes due emits a [`Release::Loss`] and playout continues.
pub(crate) struct VoiceReceiver {
    reasm: Reassembler,
    buffer: BTreeMap<u32, ReadyVoiceFrame>,
    /// Next sequence to release. `None` until the first release/loss anchors playout
    /// to the lowest sequence seen so far (so start-of-stream reordering is kept).
    next_seq: Option<u32>,
}

impl VoiceReceiver {
    fn new() -> Self {
        Self {
            reasm: Reassembler::new(),
            buffer: BTreeMap::new(),
            next_seq: None,
        }
    }

    /// Buffer a decrypted frame for playout, then release whatever is now due.
    fn deliver(
        &mut self,
        frame_seq: u32,
        keyframe: bool,
        payload: Vec<u8>,
        now_ms: u64,
        target_delay_ms: u64,
    ) -> DeliverOutcome {
        let mut outcome = DeliverOutcome::default();
        if matches!(self.next_seq, Some(ns) if frame_seq < ns) {
            // Its playout position already passed: drop, never release late.
            outcome.dropped_late = true;
            return outcome;
        }
        self.buffer.entry(frame_seq).or_insert(ReadyVoiceFrame {
            keyframe,
            payload,
            deadline_ms: now_ms.saturating_add(target_delay_ms),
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

    /// Hand a completed, decrypted frame to the kind-specific delivery policy.
    pub(crate) fn deliver(
        &mut self,
        frame_seq: u32,
        keyframe: bool,
        payload: Vec<u8>,
        now_ms: u64,
        target_delay_ms: u64,
    ) -> DeliverOutcome {
        match self {
            TrackReceiver::Voice(v) => {
                v.deliver(frame_seq, keyframe, payload, now_ms, target_delay_ms)
            }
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
