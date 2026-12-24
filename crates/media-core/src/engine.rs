//! [`MediaEngine`] — the poll-based send/receive state machine that ties the wire
//! framing, the injected AEAD, the roster/epoch state, and the per-track receive
//! buffers together. Pure and deterministic: see the crate docs.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::{
    error::MediaCoreError,
    protect::FrameProtector,
    receive::{Release, TrackReceiver},
    wire::{FragmentHeader, HEADER_LEN},
    Kid, MediaConfig, MediaEvent, OutboundMedia, PeerId, TrackId, TrackKind,
};

/// Diagnostic counters for media that was dropped silently (i.e. NOT surfaced as a
/// returned error). Cumulative for the engine's lifetime; cheap to copy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MediaStats {
    /// In-progress frames reaped because they never completed before
    /// `incomplete_frame_deadline_ms`.
    pub incomplete_dropped: u64,
    /// Voice frames discarded on arrival because their playout position had already
    /// passed (kept the buffer in-order rather than releasing late).
    pub late_dropped: u64,
}

/// The media-plane engine. Generic over the injected [`FrameProtector`] (the only
/// crypto), in the sans-io spirit — production wires a real SFrame protector; tests
/// wire the deterministic fake in [`crate::test_util`].
///
/// NOTE: this milestone takes the protector in [`MediaEngine::new`] (the handoff's
/// 3-arg `new` sketch omitted it); everything else matches the target API.
pub struct MediaEngine<P: FrameProtector> {
    local: PeerId,
    local_kid: Kid,
    cfg: MediaConfig,
    protector: P,
    epoch: u64,

    /// Current call roster: each peer and its SFrame key id (used to `unprotect`
    /// that peer's frames). Excludes `local`.
    peers: BTreeMap<PeerId, Kid>,
    /// Call-global track kinds (see crate docs). Registering a local track teaches
    /// both "I send this track" and "this track id is voice/screen on the wire".
    track_kinds: BTreeMap<TrackId, TrackKind>,
    /// Next `frame_seq` to assign per local track (monotonic; survives a track
    /// remove+re-add so sequence numbers never collide).
    local_seq: BTreeMap<TrackId, u32>,
    /// Per-(sender, track) receive state.
    receivers: BTreeMap<(PeerId, TrackId), TrackReceiver>,

    outbound: VecDeque<OutboundMedia>,
    events: VecDeque<MediaEvent>,
    stats: MediaStats,
}

impl<P: FrameProtector> MediaEngine<P> {
    /// Create an engine for `local` (this peer), its key id, the tunables, and the
    /// injected AEAD.
    pub fn new(local: PeerId, local_kid: Kid, cfg: MediaConfig, protector: P) -> Self {
        Self {
            local,
            local_kid,
            cfg,
            protector,
            epoch: 0,
            peers: BTreeMap::new(),
            track_kinds: BTreeMap::new(),
            local_seq: BTreeMap::new(),
            receivers: BTreeMap::new(),
            outbound: VecDeque::new(),
            events: VecDeque::new(),
            stats: MediaStats::default(),
        }
    }

    /// This peer's identity.
    pub fn local(&self) -> &PeerId {
        &self.local
    }

    /// This peer's current SFrame key id (the value `send_frame` `protect`s with).
    /// Set at construction; update it with [`Self::set_local_kid`] when the call
    /// epoch advances (the RFC 9605 §5.2 KID folds the epoch's low bits).
    pub fn local_kid(&self) -> Kid {
        self.local_kid
    }

    /// Re-stamp this peer's SFrame key id. The host calls this alongside
    /// [`Self::set_epoch`] on every epoch advance, since the §5.2 KID changes with
    /// the epoch. The send-side CTR is keyed by `(epoch, kid)`, so the fresh
    /// `(epoch, kid)` pair gets its own counter — existing counters are untouched.
    pub fn set_local_kid(&mut self, kid: Kid) {
        self.local_kid = kid;
    }

    /// Shared access to the injected protector (introspection / tests).
    pub fn protector(&self) -> &P {
        &self.protector
    }

    /// Mutable access to the injected protector, so a host that OWNS the protector
    /// (e.g. the message-plane engine's per-space call-key state) can push
    /// new-epoch base keys into its provider as the MLS epoch advances — e.g.
    /// `media.protector_mut().provider_mut().insert_epoch(epoch, base_key)`.
    ///
    /// This mirrors `SframeProtector::provider_mut` and its dependency-cycle
    /// rationale (DEFERRED.md): keeping [`MediaEngine`] GENERIC over `P` avoids
    /// naming any concrete protector/provider type here, so `media-core` stays
    /// sans-io and crypto-agnostic. The receive/send paths are unaffected — they
    /// only ever call the [`FrameProtector`] trait methods on `&self.protector`.
    pub fn protector_mut(&mut self) -> &mut P {
        &mut self.protector
    }

    /// Cumulative drop counters (see [`MediaStats`]).
    pub fn stats(&self) -> MediaStats {
        self.stats
    }

    // --- call / roster / epoch control (fed externally; no negotiation here) ---

    /// Set the current call epoch. Frames are `protect`ed/`unprotect`ed at the
    /// engine's current epoch (the wire header carries none this milestone), so a
    /// host must advance every participant's epoch together.
    pub fn set_epoch(&mut self, epoch: u64) {
        self.epoch = epoch;
    }

    /// The current call epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Add (or re-key) a peer in the call roster.
    pub fn add_peer(&mut self, peer: PeerId, kid: Kid) {
        self.peers.insert(peer, kid);
    }

    /// Remove a peer and discard all of its receive state.
    pub fn remove_peer(&mut self, peer: PeerId) {
        self.peers.remove(&peer);
        let drop_keys: Vec<(PeerId, TrackId)> = self
            .receivers
            .range((peer, TrackId(u8::MIN))..=(peer, TrackId(u8::MAX)))
            .map(|(k, _)| *k)
            .collect();
        for key in &drop_keys {
            self.receivers.remove(key);
        }
    }

    /// Register a local track (and, per the call-global namespace, its wire kind).
    pub fn add_local_track(&mut self, track: TrackId, kind: TrackKind) {
        self.track_kinds.insert(track, kind);
        self.local_seq.entry(track).or_insert(0);
    }

    /// Stop sending a local track. The monotonic `frame_seq` counter is retained so
    /// a later re-add does not reuse sequence numbers.
    pub fn remove_local_track(&mut self, track: TrackId) {
        self.track_kinds.remove(&track);
    }

    /// Current number of peers in the roster.
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    // --- send path: plaintext encoded media frame in -> datagrams out ---

    /// Frame one encoded media `payload`: `protect` the whole frame, fragment the
    /// ciphertext under the MTU, and enqueue one [`OutboundMedia`] per fragment, each
    /// fanned out to the entire current roster.
    pub fn send_frame(
        &mut self,
        track: TrackId,
        payload: &[u8],
        keyframe: bool,
        now_ms: u64,
    ) -> Result<(), MediaCoreError> {
        self.send_frame_to(track, payload, keyframe, now_ms, None)
    }

    /// [`Self::send_frame`] to an AUDIENCE: `Some(set)` fans the frame out only to the
    /// roster peers in `set` (a peer outside the roster is ignored), `None` to the
    /// whole roster. The frame still takes the track's next `frame_seq`, so a peer left
    /// out of some frames sees a sequence GAP: a voice receiver conceals it, a screen
    /// receiver waits for the next keyframe. An audience with no roster peer in it
    /// protects nothing and enqueues nothing (the SFrame counter is not spent), but
    /// still consumes the `frame_seq`.
    pub fn send_frame_to(
        &mut self,
        track: TrackId,
        payload: &[u8],
        keyframe: bool,
        _now_ms: u64,
        audience: Option<&BTreeSet<PeerId>>,
    ) -> Result<(), MediaCoreError> {
        if !self.track_kinds.contains_key(&track) {
            return Err(MediaCoreError::UnknownTrack);
        }
        if self.peers.is_empty() {
            return Err(MediaCoreError::RosterEmpty);
        }
        let usable = self
            .cfg
            .max_datagram_payload
            .checked_sub(HEADER_LEN)
            .filter(|u| *u > 0)
            .ok_or(MediaCoreError::Fragmentation(
                "max_datagram_payload leaves no room for the header",
            ))?;

        let recipients: Vec<PeerId> = match audience {
            None => self.peers.keys().cloned().collect(),
            Some(set) => self
                .peers
                .keys()
                .filter(|peer| set.contains(*peer))
                .cloned()
                .collect(),
        };
        if recipients.is_empty() {
            let seq = self.local_seq.entry(track).or_insert(0);
            *seq = seq.wrapping_add(1);
            return Ok(());
        }

        let ciphertext = self
            .protector
            .protect(self.epoch, self.local_kid, payload)?;

        // An empty ciphertext still ships as a single empty fragment.
        let chunks: Vec<&[u8]> = if ciphertext.is_empty() {
            vec![&[][..]]
        } else {
            ciphertext.chunks(usable).collect()
        };
        let frag_count = u16::try_from(chunks.len()).map_err(|_| {
            MediaCoreError::Fragmentation("frame needs more than u16::MAX fragments")
        })?;

        let frame_seq = *self.local_seq.entry(track).or_insert(0);
        let last = frag_count.saturating_sub(1);
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let frag_index = u16::try_from(idx)
                .map_err(|_| MediaCoreError::Fragmentation("fragment index overflow"))?;
            let header = FragmentHeader {
                track,
                keyframe,
                frame_end: frag_index == last,
                frag_count,
                frag_index,
                frame_seq,
            };
            self.outbound.push_back(OutboundMedia {
                recipients: recipients.clone(),
                datagram: header.encode(chunk),
            });
        }
        self.local_seq.insert(track, frame_seq.wrapping_add(1));
        Ok(())
    }

    // --- receive path: inbound datagram in (sender from authenticated transport) ---

    /// Parse, reassemble, and (when a frame completes) `unprotect` and deliver one
    /// inbound datagram from `sender`. A malformed datagram, unknown peer/track, or
    /// AEAD failure returns a typed error AND leaves the engine usable (the frame is
    /// simply dropped); reassembly progress for other frames is unaffected.
    pub fn handle_inbound(
        &mut self,
        sender: PeerId,
        datagram: &[u8],
        now_ms: u64,
    ) -> Result<(), MediaCoreError> {
        let (header, payload) = FragmentHeader::decode(datagram)?;
        let kid = *self.peers.get(&sender).ok_or(MediaCoreError::UnknownPeer)?;
        let kind = *self
            .track_kinds
            .get(&header.track)
            .ok_or(MediaCoreError::UnknownTrack)?;
        let key = (sender, header.track);

        let completed = {
            let recv = self
                .receivers
                .entry(key)
                .or_insert_with(|| TrackReceiver::new(kind));
            recv.accept(&header, payload, now_ms)?
        };

        if let Some(c) = completed {
            // The whole frame's AEAD authenticates it; failure drops the frame.
            let plaintext = self.protector.unprotect(self.epoch, kid, &c.ciphertext)?;
            let recv = self
                .receivers
                .get_mut(&key)
                .ok_or(MediaCoreError::Reassembly("receiver vanished mid-deliver"))?;
            let outcome = recv.deliver(c.frame_seq, c.keyframe, plaintext, now_ms, self.cfg);
            self.stats.late_dropped += u64::from(outcome.dropped_late);
            for release in outcome.releases {
                self.events
                    .push_back(release_to_event(&sender, header.track, release));
            }
        }
        Ok(())
    }

    // --- time-driven progress ---

    /// Advance time to `now_ms`: GC stale partial frames and release any voice
    /// frames whose playout instant has arrived (emitting [`MediaEvent`]s). Drains in
    /// deterministic `(sender, track)` order.
    pub fn handle_timeout(&mut self, now_ms: u64) -> Result<(), MediaCoreError> {
        let cfg = self.cfg;
        for ((sender, track), recv) in self.receivers.iter_mut() {
            let outcome = recv.on_timeout(now_ms, cfg);
            self.stats.incomplete_dropped += outcome.incomplete_dropped;
            for release in outcome.releases {
                self.events
                    .push_back(release_to_event(sender, *track, release));
            }
        }
        Ok(())
    }

    /// The next `now_ms` at which [`MediaEngine::handle_timeout`] would do something
    /// (release a due voice frame, declare a due loss, or GC a stale partial), or
    /// `None` if nothing is pending.
    pub fn poll_timeout(&self) -> Option<u64> {
        let cfg = self.cfg;
        self.receivers
            .values()
            .filter_map(|recv| recv.next_deadline(cfg))
            .min()
    }

    // --- outputs (drain after each call above) ---

    /// Take the next outbound datagram, or `None` when drained.
    pub fn poll_outbound(&mut self) -> Option<OutboundMedia> {
        self.outbound.pop_front()
    }

    /// Take the next surfaced event, or `None` when drained.
    pub fn poll_event(&mut self) -> Option<MediaEvent> {
        self.events.pop_front()
    }
}

/// Stamp a per-(sender, track) [`Release`] into a public [`MediaEvent`].
fn release_to_event(sender: &PeerId, track: TrackId, release: Release) -> MediaEvent {
    match release {
        Release::Frame {
            frame_seq,
            keyframe,
            payload,
        } => MediaEvent::Frame {
            sender: *sender,
            track,
            frame_seq,
            keyframe,
            payload,
        },
        Release::Loss { missing_seq } => MediaEvent::Loss {
            sender: *sender,
            track,
            missing_seq,
        },
    }
}
