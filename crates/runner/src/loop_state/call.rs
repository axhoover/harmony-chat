//! Voice calls: call lifecycle, media connections, capture, decode + mix playback, active-speaker VAD, the call ping, and the SFrame nonce-safety counter reserve.

use super::*;
use harmony_model::{call_order_key, CallOrderKey};

/// Voice calls: active spaces, media peers, the nonce-safety counter reserve, audio I/O, the mixer and VAD, and call stats.
pub(crate) struct CallState {
    /// Spaces with an ACTIVE local media call (set by [`LoopState::do_start_call`], cleared
    /// by [`LoopState::do_end_call`] / leave). Drives outbound dispatch, inbound space
    /// attribution, and which spaces get media connections established.
    pub(crate) media_spaces: HashSet<SpaceId>,
    /// The voice ROOM (the channel whose call) we are in, per media-active space.
    pub(crate) rooms: HashMap<SpaceId, ChannelId>,
    /// The order key `(logical, id)` of the join THIS device logged for its call,
    /// per space. Our account's newest call op tells whether another of our
    /// devices took the call over since ([`call_takeover`]).
    pub(crate) my_join: HashMap<SpaceId, CallOrderKey>,
    /// Which room each member of a space is in, from the newest logged
    /// [`Content::Call`] op of each author (see [`note_call_op`]): the op's order
    /// key, and `Some(room)` after a join or `None` after a leave. Media from a
    /// member KNOWN to be in another room is dropped ([`LoopState::drop_other_rooms`]).
    pub(crate) peer_rooms: HashMap<SpaceId, HashMap<IdentityId, PeerRoom>>,
    /// Per-media-active-space: the OTHER DEVICES we have dialed a media connection to
    /// (each MLS leaf is its own media peer), with the account each belongs to. Diffed
    /// against the live roster each tick (and on reconnect) so a new device is connected
    /// and a departed one is `disconnect_media`'d. Excludes this device (but includes our
    /// own other devices).
    pub(crate) media_peers: HashMap<SpaceId, BTreeMap<DeviceId, IdentityId>>,
    /// ACTIVE nonce-safety gate (DEFERRED.md): spaces revived from the
    /// persisted store at STARTUP, mapped to their persisted MLS epoch. Media MUST NOT
    /// be sent on such a space until its epoch advances past this (a fresh epoch =>
    /// fresh `base_key` => SFrame CTR=0 safe). Cleared once the epoch has advanced;
    /// populated ONLY at startup (a restart), never on reconnect.
    pub(crate) media_rekey_pending: HashMap<SpaceId, u64>,
    /// ACTIVE nonce-safety (milestone media-nonce-persist): the in-memory mirror of the
    /// DURABLE SFrame send-counter reservation, keyed by `(space, epoch)` (one local
    /// KID per `(space, epoch)`). Holds the last value persisted via
    /// [`Engine::save_media_counter`]; the send path refills + re-persists a fresh
    /// [`RESERVE_BLOCK`] BEFORE the live counter reaches it (reserve-before-use), so the
    /// persisted reservation is ALWAYS `>=` every counter ever used. Seeded at startup
    /// from the loaded reservation (instant call start); a fresh epoch starts a fresh
    /// reservation. An old-epoch entry is harmless and left to be overwritten.
    pub(crate) media_reserved: BTreeMap<(SpaceId, u64), u64>,
    /// The injected audio device backend, or `None` (no capture/playback loop). When
    /// `Some`, [`LoopState::do_start_call`] builds a [`MediaCallIo`] per call and the 20 ms
    /// capture tick + inbound-playback interception run; when `None` (the
    /// [`Runner::spawn`] default) `media_io` stays empty and behavior is unchanged.
    pub(crate) media_backend: Option<DynMediaBackend>,
    /// Per-media-active-space audio I/O (BTree for deterministic iteration). Populated
    /// by [`LoopState::do_start_call`] ONLY when [`LoopState::media_backend`] is `Some`; an entry is
    /// dropped (stopping its capture/playback) on `end_call` / leave.
    pub(crate) media_io: BTreeMap<SpaceId, MediaCallIo>,
    /// Per-identity PLAYBACK gain (milestone call-ui), set via
    /// [`RunnerHandle::set_volume`]. GLOBAL across spaces; an absent entry means unity
    /// ([`DEFAULT_VOLUME`]). Applied at the mix in [`LoopState::on_mix_tick`] — a purely
    /// local, listening-side preference that never touches capture, the wire, or any
    /// peer. `0.0` locally mutes that speaker; `~2.0` boosts.
    pub(crate) volumes: BTreeMap<IdentityId, f32>,
    /// DEAFENED (set via [`RunnerHandle::set_deafened`]): the mix pump plays nothing
    /// and hands the echo canceller silence, as when nobody talks. Local only: the
    /// speaking VAD still runs, and nothing reaches the wire or any peer.
    pub(crate) deafened: bool,
    /// The voice-processing stages (echo cancellation, noise suppression, auto gain) for
    /// our captured audio, set via [`RunnerHandle::set_voice_processing`]. Every call's and
    /// the self-test's [`VoiceProcessor`] is built from it and follows its changes.
    pub(crate) voice_processing: VoiceProcessing,
    /// Per-space, per-sender-DEVICE debounced ACTIVE-SPEAKER state (milestone call-ui;
    /// an account is speaking while any of its devices is, see [`LoopState::on_mix_tick`]),
    /// driven from the PRE-gain decoded energy each [`LoopState::on_mix_tick`]. A flip emits
    /// [`EngineEvent::SpeakingChanged`] (never per tick). An entry is created on the
    /// first frame from a sender and pruned when their staging is dropped (roster shrink
    /// / `end_call`). Empty without an audio backend (no PCM exists to measure).
    pub(crate) speaking: BTreeMap<SpaceId, BTreeMap<DeviceId, VadState>>,
    /// Per-space debounced SELF active-speaker state, driven from our OWN captured mic
    /// energy each [`LoopState::on_capture_tick`] (so the user gets feedback their mic is live).
    /// Kept SEPARATE from [`LoopState::speaking`] (which on_mix_tick owns for remote senders) so
    /// the two VADs never fight over our identity. A flip emits a self
    /// [`EngineEvent::SpeakingChanged`]; pruned on `end_call` / leave.
    pub(crate) self_vad: BTreeMap<SpaceId, VadState>,
    /// The local audio self-monitor ("hear myself"), or `None` when off. Built from
    /// [`LoopState::media_backend`]; serviced in [`LoopState::on_capture_tick`], bypassing the
    /// network entirely. See [`SelfTestIo`].
    pub(crate) self_test: Option<SelfTestIo>,
    /// Per-media-active-space observability counters. Inserted
    /// by [`LoopState::do_start_call`], dropped on `end_call` / leave, surfaced via
    /// [`RunnerHandle::call_stats`], and logged as an INFO heartbeat on [`LoopState::on_tick`].
    pub(crate) call_stats: BTreeMap<SpaceId, CallStats>,
    /// `now_ms` of the last call-stats heartbeat log (throttle anchor, ~2 s cadence).
    pub(crate) last_stats_log_ms: u64,
    /// `now_ms` of the last per-participant media-RTT poll (throttle anchor, ~2 s
    /// cadence). Gates [`LoopState::poll_media_rtt`] in [`LoopState::on_tick`] so the call-scoped
    /// ping refreshes roughly every [`RTT_POLL_INTERVAL_MS`] while a call is active.
    pub(crate) last_rtt_poll_ms: u64,
    /// Per media peer, how many of our media frames to it are still queued in a
    /// detached send task: a link that cannot keep up shows here first. Drives the
    /// screen share's congestion handling ([`watch`](super::watch)).
    pub(crate) send_backlog: HashMap<DeviceId, Arc<AtomicUsize>>,
    /// Where each call device asked to be dialed for media (its newest
    /// `MediaReach` beat by `sent_ms`), see `loop_state/reach.rs`.
    pub(crate) reach: crate::loop_state::reach::ReachState,
}

/// Per-call audio I/O for ONE media-active space.
/// Present ONLY when a [`MediaBackend`] was injected; with no backend the runner's
/// `media_io` map stays empty and no capture/playback loop runs.
///
/// One `encoder` per call (the local mic stream) and one `decoder` per remote
/// `sender` — Opus carries inter-frame state, so each direction/stream needs its own
/// codec (and `OpusVoiceCodec` is `Send` but NOT `Sync`). Decoders are created LAZILY
/// on the first [`EngineEvent::MediaFrame`] from a sender. The `source`/`sink` are the
/// injected device seam; dropping this whole struct (on `end_call` / leave) stops both.
pub(crate) struct MediaCallIo {
    /// The single local-mic encoder for this call.
    pub(crate) encoder: OpusVoiceCodec,
    /// Per-remote-sender decoders, created on first frame (Opus is stateful per stream).
    pub(crate) decoders: BTreeMap<DeviceId, OpusVoiceCodec>,
    /// Per-remote-sender decoded-PCM STAGING FIFO (milestone media-mixer). Instead of
    /// playing each decoded/concealed frame straight to the sink — which interleaves and
    /// garbles 2+ simultaneous speakers — [`LoopState::play_media_events`] pushes the
    /// frame here, and the mix pump ([`LoopState::on_mix_tick`]) pops ONE per sender each
    /// ~20 ms, saturating-sums them, and plays the single combined frame. A short bounded
    /// FIFO (drop-oldest past [`VOICE_STAGING_CAP`]) absorbs the small misalignment
    /// between media-core's per-sender release timing and the fixed mix cadence; it never
    /// blocks. A departed sender's entry is pruned on roster shrink (see
    /// [`LoopState::sync_all_media_connections`]).
    pub(crate) staged: BTreeMap<DeviceId, VecDeque<Vec<i16>>>,
    /// The account each remote device in [`Self::staged`] belongs to (from the
    /// engine's media events), so per-person volume and the speaking indicator,
    /// which the UI keys by account, can be applied per device stream.
    pub(crate) owners: BTreeMap<DeviceId, IdentityId>,
    /// The injected capture source (the mic). Polled once per 20 ms capture tick.
    pub(crate) source: Box<dyn AudioSource + Send>,
    /// The injected playback sink (the speaker). Fed ONE mixed frame per mix-pump tick.
    pub(crate) sink: Box<dyn AudioSink + Send>,
    /// Echo cancellation / noise suppression / auto gain for this call's mic (DEFERRED.md
    /// #69). Sees every frame the mix pump plays (render) and cleans every captured frame
    /// before it is measured and encoded.
    pub(crate) dsp: VoiceProcessor,
}

impl MediaCallIo {
    /// Get-or-create the per-`sender` Opus decoder (lazily, Opus being stateful per
    /// stream). `None` only if libopus construction failed (logged) — the frame is
    /// then dropped. Takes the `decoders` field directly (not `&mut self`) so the
    /// caller can borrow the disjoint `staged` field afterward.
    pub(crate) fn ensure_decoder<'a>(
        decoders: &'a mut BTreeMap<DeviceId, OpusVoiceCodec>,
        sender: &DeviceId,
    ) -> Option<&'a mut OpusVoiceCodec> {
        if !decoders.contains_key(sender) {
            match OpusVoiceCodec::new() {
                Ok(dec) => {
                    decoders.insert(*sender, dec);
                }
                Err(e) => {
                    tracing::warn!(error = %e, "voice decoder init failed; frame dropped");
                    return None;
                }
            }
        }
        decoders.get_mut(sender)
    }

    /// Push one decoded/concealed frame onto `sender`'s staging FIFO, dropping the
    /// OLDEST frame first if the shallow [`VOICE_STAGING_CAP`] bound is hit (a late
    /// frame, never a block). Takes the `staged` field directly so it composes with a
    /// disjoint `decoders` borrow at the call site.
    pub(crate) fn push_staged(
        staged: &mut BTreeMap<DeviceId, VecDeque<Vec<i16>>>,
        sender: &DeviceId,
        frame: &[i16],
    ) {
        let fifo = staged.entry(*sender).or_default();
        if fifo.len() >= VOICE_STAGING_CAP {
            fifo.pop_front();
        }
        fifo.push_back(frame.to_vec());
    }
}

/// Local audio self-monitor ("hear myself") state. Pulls mic
/// PCM, encodes, decodes, and plays it back LOCALLY — NO network — so a user can
/// confirm their real mic + codec + speaker work before joining a call. One
/// [`OpusVoiceCodec`] suffices (its encoder/decoder states are independent). Built
/// from the injected [`MediaBackend`]; absent when self-test is off or no backend.
/// It contends with a real call for the single device, so it is meant to be used
/// while NOT in a call (documented on [`RunnerHandle::start_self_test`]).
pub(crate) struct SelfTestIo {
    pub(crate) source: Box<dyn AudioSource + Send>,
    pub(crate) sink: Box<dyn AudioSink + Send>,
    pub(crate) codec: OpusVoiceCodec,
    /// The same voice processing a call applies, so the self-test plays back what peers
    /// would hear (noise suppressed, level evened out).
    pub(crate) dsp: VoiceProcessor,
}

/// RMS energy threshold (on the i16 sample scale, 0..32767) above which a decoded voice
/// frame counts as speech. Comfortably above the codec's near-silence floor (silence
/// round-trips to RMS < ~100) yet well below normal speech (RMS in the high hundreds to
/// thousands), so background hiss does not register but real talking does.
pub(crate) const SPEAKING_RMS_THRESHOLD: f32 = 500.0;

/// How long (ms) energy must stay below [`SPEAKING_RMS_THRESHOLD`] before a speaker is
/// declared SILENT again. ~250 ms spans the natural gaps between words/syllables, so the
/// indicator holds steady through a sentence instead of strobing. (12–13 mix ticks at the
/// 20 ms pump cadence.)
pub(crate) const SPEAKING_HOLD_MS: u64 = 250;

/// Per-sender debounced active-speaker state. `Default` is "silent, never heard loud".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VadState {
    /// Whether this sender currently counts as speaking.
    pub(crate) speaking: bool,
    /// Wall-clock ms of the last frame whose energy was at/above threshold; the anchor
    /// for the silent-hold window. `0` until the first loud frame.
    pub(crate) last_loud_ms: u64,
}

/// What a roster sync leaves for its caller, which holds the engine mutably.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct CallFollowUps {
    /// Spaces where a new account joined while we are in a call: log our join again.
    pub(crate) announce: Vec<SpaceId>,
    /// Spaces where another device of our account joined another room: hang up here.
    pub(crate) taken_over: Vec<SpaceId>,
}

/// A member's newest call op: its [`CallOrderKey`] (wall clock, logical, id; the
/// order `harmony_model::fold_calls` uses) and the room it left them in (`None`
/// after a leave).
pub(crate) type PeerRoom = (CallOrderKey, Option<ChannelId>);

/// Fold one logged op into `rooms` if it is a valid [`Content::Call`]: per author
/// the op with the greatest [`CallOrderKey`] wins (the order of
/// `harmony_model::fold_calls`), so the result does not depend on arrival order.
/// PURE.
///
/// TRUST: feed it only ops that arrived under MLS from their author (the live
/// stream, our own sends, the store). The engine keeps call ops out of a
/// newcomer's history bundle in both directions (`engine::bundle`), because a
/// bundle's ops are vouched for by one member only: a forged "X joined another
/// room" with a huge clock would otherwise silence X here.
///
/// ONE ROOM PER ACCOUNT: a logged op names its author's ACCOUNT, not a device, so
/// two devices of one account cannot sit in two rooms of a space. The device whose
/// join is older hangs up ([`LoopState::sync_all_media_connections`]).
pub(crate) fn note_call_op(rooms: &mut HashMap<IdentityId, PeerRoom>, op: &Message) {
    let Content::Call(event) = &op.content else {
        return;
    };
    if op.content.validate().is_err() {
        return;
    }
    let key = call_order_key(op);
    let newer = rooms.get(&op.author).is_none_or(|(held, _)| key > *held);
    if newer {
        let room = event.is_join().then(|| event.channel());
        rooms.insert(op.author.clone(), (key, room));
    }
}

/// Whether media from `sender` belongs to another room than `mine`: true only when
/// their newest call op is a join of a DIFFERENT channel. A member we know nothing
/// about (their join has not arrived yet) is let through, so audio is never lost
/// to a late op; rooms are a courtesy, not a confidentiality boundary. PURE.
pub(crate) fn in_other_room(
    rooms: Option<&HashMap<IdentityId, PeerRoom>>,
    sender: &IdentityId,
    mine: ChannelId,
) -> bool {
    rooms
        .and_then(|rooms| rooms.get(sender))
        .and_then(|(_, room)| *room)
        .is_some_and(|room| room != mine)
}

/// What our ACCOUNT's newest call op means for the call THIS device is in, given
/// the join this device logged (`mine`). PURE.
///
/// A call op names an account, not a device, so one account is in at most one
/// call of a space, on one device (logic review L5, Alex 2026-12-25: like
/// Discord, joining on a second device hangs up the first):
/// - a NEWER join by another of our devices (any room, this one included): it
///   took the call; hang up here without logging a leave (that would take the
///   account out of the call the other device is in);
/// - a NEWER leave by another of our devices (it left a call it had already
///   lost to us, before it saw our join): log our join again, so everyone sees
///   us in the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CallTakeover {
    Ours,
    TakenOver,
    Reannounce,
}

pub(crate) fn call_takeover(newest: Option<&PeerRoom>, mine: &CallOrderKey) -> CallTakeover {
    match newest {
        Some((key, room)) if key > mine => {
            if room.is_some() {
                CallTakeover::TakenOver
            } else {
                CallTakeover::Reannounce
            }
        }
        _ => CallTakeover::Ours,
    }
}

/// Whether the roster gained an ACCOUNT (not just another device of a known one, and
/// not a device of ours): someone who could not read the join we logged earlier. PURE.
pub(crate) fn new_account_joined(
    previous: &BTreeMap<DeviceId, IdentityId>,
    current: &BTreeMap<DeviceId, IdentityId>,
    me: &IdentityId,
) -> bool {
    current
        .values()
        .any(|owner| owner != me && !previous.values().any(|known| known == owner))
}

/// RMS (root-mean-square) energy of a decoded PCM frame on the i16 scale. `0.0` for an
/// empty frame. Accumulates squares in `f64` so a full 960-sample peak frame never
/// overflows (960 · 32767² ≈ 1e12, far inside f64's exact-integer range).
pub(crate) fn frame_rms(frame: &[i16]) -> f32 {
    if frame.is_empty() {
        return 0.0;
    }
    let sumsq: f64 = frame.iter().map(|&s| f64::from(s) * f64::from(s)).sum();
    (sumsq / frame.len() as f64).sqrt() as f32
}

/// Pure, debounced VAD step: given the prior `state`, this slot's frame `energy` (RMS),
/// and `now_ms`, return the next state and whether `speaking` FLIPPED. A frame at/above
/// [`SPEAKING_RMS_THRESHOLD`] flips to (or holds) speaking and refreshes the loud anchor;
/// a sub-threshold frame keeps speaking only until [`SPEAKING_HOLD_MS`] has elapsed since
/// the last loud frame, then drops to silent. Deterministic — no clock, no I/O — so it is
/// unit-tested against a synthetic energy sequence.
pub(crate) fn speaking_next(state: VadState, energy: f32, now_ms: u64) -> (VadState, bool) {
    let loud = energy >= SPEAKING_RMS_THRESHOLD;
    let mut next = state;
    if loud {
        next.last_loud_ms = now_ms;
    }
    next.speaking = if loud {
        true
    } else {
        // Hold the speaking state through brief gaps; drop it once the silence persists.
        state.speaking && now_ms.saturating_sub(next.last_loud_ms) < SPEAKING_HOLD_MS
    };
    let changed = next.speaking != state.speaking;
    (next, changed)
}

/// The startup decision for one revived space's SFrame send counter (milestone
/// media-nonce-persist): resume instantly from a durable reservation, or fall back to
/// the post-restart epoch advance when none is restorable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MediaRestore {
    /// A durable reservation `R` survived: seed the send counter to it (it is `>=` every
    /// counter used pre-restart) and send immediately — no epoch advance.
    ResumeAt(u64),
    /// No restorable reservation: arm the conservative forced epoch advance (the
    /// [`RunnerError::MediaRekeying`] gate) before any media send.
    GateRekey,
}

/// Pure startup decision: a loaded reservation resumes the counter; its absence falls
/// back to the epoch advance. Deterministic with no I/O — the nonce-safety fallback
/// test drives it directly. A missing reservation must NEVER risk a reuse; it just
/// costs the (rare) slow path. See [`LoopState::restore_media_counters`].
pub(crate) fn media_restore_action(loaded: Option<u64>) -> MediaRestore {
    match loaded {
        Some(reserved) => MediaRestore::ResumeAt(reserved),
        None => MediaRestore::GateRekey,
    }
}

/// Fold per-device speaking state into per-account state: an account is speaking
/// while ANY of its devices is. Devices whose owner is unknown are skipped.
pub(crate) fn speaking_accounts(
    vad: &BTreeMap<DeviceId, VadState>,
    owners: &BTreeMap<DeviceId, IdentityId>,
) -> BTreeMap<IdentityId, bool> {
    let mut out: BTreeMap<IdentityId, bool> = BTreeMap::new();
    for (device, state) in vad {
        if let Some(owner) = owners.get(device) {
            let entry = out.entry(owner.clone()).or_insert(false);
            *entry |= state.speaking;
        }
    }
    out
}

impl LoopState {
    /// Feed one inbound media frame from the attested carrier into the engine. The
    /// carrier already authenticated `sender` (RFC 9605 §7.2 binding via attestation),
    /// so the runner trusts it verbatim and passes it straight through — the engine's
    /// own §7.2 check then rejects a sender that is not in the space's roster.
    ///
    /// SPACE ATTRIBUTION: a [`MediaInbound`] carries sender + frame but NO space
    /// (the carrier ships opaque frames). We attribute it to the media-active space
    /// where `sender` is a member. With a single concurrent call this is unambiguous;
    /// concurrent calls on multiple spaces would need an on-wire space tag (a
    /// transport follow-up, DEFERRED). We never guess by trial-decrypting every space.
    pub(crate) async fn on_media_inbound<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        inbound: MediaInbound,
    ) {
        let MediaInbound { sender, frame, .. } = inbound;
        let space = match self.attribute_media_space(engine, &sender) {
            Some(space) => space,
            None => {
                tracing::trace!(
                    "inbound media frame from a sender with no media-active channel; dropped"
                );
                return;
            }
        };
        match engine.handle_media_inbound(&space, sender, &frame, now_ms()) {
            Ok(step) => self.drain(step).await,
            Err(e) => {
                tracing::warn!(error = %e, space = ?space, "media inbound rejected");
            }
        }
    }

    /// Attribute an inbound media frame (whose `sender` the carrier authenticated) to a
    /// media-active space: the one where `sender` is a member. Returns `None` when no
    /// media-active space has `sender` as a member (e.g. a stray frame after we ended
    /// our call). If several match (concurrent calls — not the intended single-call
    /// mode), picks the smallest space id deterministically and warns.
    pub(crate) fn attribute_media_space<S: RunnerStore>(
        &self,
        engine: &Engine<S>,
        sender: &DeviceId,
    ) -> Option<SpaceId> {
        let matches: Vec<SpaceId> = self
            .call
            .media_spaces
            .iter()
            .filter(|space| engine.device_owner(space, sender).is_some())
            .cloned()
            .collect();
        if matches.len() > 1 {
            tracing::warn!(
                "inbound media sender is in {} concurrent media-active channels; \
                 attributing deterministically (needs an on-wire channel tag)",
                matches.len()
            );
        }
        // Deterministic pick among matches (the single-call mode has exactly one).
        matches.into_iter().min_by(|a, b| a.0.cmp(&b.0))
    }

    /// Poll the per-participant media-connection RTT for every active call and emit one
    /// [`EngineEvent::PeerRtt`] per peer we currently hold an attested connection to
    /// (milestone call-ping). CALL-SCOPED + FREE: it reads iroh's existing connection
    /// RTT estimate ([`IrohTransport::media_rtt`]) — no extra traffic, no new protocol —
    /// and a media connection exists ONLY during a call, so message-plane-only members
    /// never get a ping. A no-op when no call is active (`media_spaces` empty). We emit
    /// only for peers `media_rtt` returns `Some` for (a connection still being dialed
    /// has none yet). Per-tick emission is fine — the call view re-renders cheaply and
    /// the estimate drifts each sample anyway.
    pub(crate) fn poll_media_rtt(&mut self) {
        let mut events: Vec<EngineEvent> = Vec::new();
        for space in &self.call.media_spaces {
            let Some(peers) = self.call.media_peers.get(space) else {
                continue;
            };
            for (device, identity) in peers {
                if let Some(rtt) = self.transport.media_rtt(device) {
                    events.push(EngineEvent::PeerRtt {
                        space: space.clone(),
                        identity: identity.clone(),
                        rtt_ms: rtt.as_millis() as u32,
                    });
                }
            }
        }
        self.drain_events(events);
    }

    /// Start a media call on `space`: mark it media-active, register the default
    /// shared track layout (the negotiation stand-in — every peer registers the SAME
    /// layout so a sender's track kind matches receivers' expectations), force the
    /// post-restart nonce-safety epoch advance if this space was resumed at restart,
    /// then dial + attest a media connection to every current other member. Member
    /// addresses come from the learned-peer book and are SELF-ASSERTED / liveness-only;
    /// [`IrohTransport::connect_media`] attests each, so a wrong/stale address is a
    /// benign "member unreachable for media", never a security event.
    /// [`EngineError::NotJoined`] if we are not an active member of `space`.
    pub(crate) async fn do_start_call<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        channel: ChannelId,
    ) -> Result<(), RunnerError> {
        if engine.epoch(&space).is_none() {
            return Err(RunnerError::Engine(harmony_engine::EngineError::NotJoined(
                space,
            )));
        }
        // Calls live only in voice channels (the engine refuses the join op
        // anywhere else); refuse before touching media.
        if !engine.is_voice_channel(&space, &channel)? {
            return Err(RunnerError::Engine(
                harmony_engine::EngineError::NotAVoiceChannel(channel),
            ));
        }
        // One room per space: moving to another channel's call leaves this one first.
        match self.call.rooms.get(&space) {
            Some(room) if *room == channel => return Ok(()),
            Some(_) => self.do_end_call(engine, space.clone()).await,
            None => {}
        }
        // Who is already in which room, from the log (a restart forgets the map).
        // Every call op in the store arrived under MLS: bundles never carry one.
        match engine.space_meta(&space) {
            Ok(ops) => {
                let rooms = self.call.peer_rooms.entry(space.clone()).or_default();
                for op in &ops {
                    note_call_op(rooms, op);
                }
            }
            Err(e) => tracing::warn!(error = %e, ?space, "could not read the call ops"),
        }
        self.call.rooms.insert(space.clone(), channel);
        self.call.media_spaces.insert(space.clone());
        // Register the shared call layout so frames can be both sent and received
        // (media-core's track-kind namespace is call-global).
        if let Err(e) = engine.add_local_track(&space, CALL_VOICE_TRACK, TrackKind::Voice) {
            tracing::warn!(error = %e, ?space, "could not register voice track");
        }
        if let Err(e) = engine.add_local_track(&space, CALL_SCREEN_TRACK, TrackKind::Screen) {
            tracing::warn!(error = %e, ?space, "could not register screen track");
        }
        // Force the post-restart epoch advance early (best-effort) so the send gate
        // opens before the first frame; `do_send_media` re-checks it regardless.
        let _ = self.ensure_media_ready(engine, &space).await;
        // Dial every current other member (receiving is automatic via the transport's
        // accept loop once that member dials us).
        let members: Vec<(DeviceId, IdentityId)> = engine.peer_devices(&space);
        self.media_connect_members(&space, members.iter().map(|(device, _)| *device));
        // Wire the audio device loop for this call, if a backend is injected. The codec
        // is the real `OpusVoiceCodec` (deterministic, fine offline); only the DEVICE
        // (source/sink) is injected. A codec-construction failure WARNS and leaves the
        // call audio-less (never aborts the call). Cloning the `Arc` avoids holding a
        // `&self.call.media_backend` borrow across the `&mut self.call.media_io` insert.
        if let Some(backend) = self.call.media_backend.clone() {
            match OpusVoiceCodec::new() {
                Ok(encoder) => {
                    self.call.media_io.insert(
                        space.clone(),
                        MediaCallIo {
                            encoder,
                            decoders: BTreeMap::new(),
                            staged: BTreeMap::new(),
                            owners: BTreeMap::new(),
                            source: backend.capture(),
                            sink: backend.playback(),
                            dsp: VoiceProcessor::new(self.call.voice_processing),
                        },
                    );
                }
                Err(e) => {
                    tracing::warn!(error = %e, ?space, "voice codec init failed; call has no audio");
                }
            }
        }
        self.call
            .call_stats
            .insert(space.clone(), CallStats::default());
        // Announce our presence in the call on the message plane (best-effort) so
        // every peer learns a call is active and who is in it (see
        // [`Self::emit_call_event`]). The local echo also updates our own indicator.
        self.emit_call_event(engine, &space, CallEvent::Join(channel))
            .await;
        self.call
            .media_peers
            .insert(space, members.into_iter().collect());
        Ok(())
    }

    /// End the media call on `space`: announce our departure on the message plane,
    /// drop its local tracks, and `disconnect_media` every peer we connected to
    /// (detached). Idempotent — a no-op if no call is active.
    pub(crate) async fn do_end_call<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
    ) {
        self.end_call(engine, space, true).await;
    }

    /// [`Self::do_end_call`]; `log_leave` false when another of our devices took
    /// the call over. Even when true, the leave is logged only while our account's
    /// newest call op is still OUR join: if another device's join is newer, the
    /// account is in the call there and a leave from us would take it out.
    pub(crate) async fn end_call<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        log_leave: bool,
    ) {
        // Stop watching shares there (the sharers stop sending to us at once).
        self.stop_watching(engine, &space).await;
        let join = self.call.my_join.remove(&space);
        if self.call.media_spaces.remove(&space) {
            let me = engine.identity().clone();
            let still_ours = join.is_none_or(|join| {
                call_takeover(
                    self.call
                        .peer_rooms
                        .get(&space)
                        .and_then(|rooms| rooms.get(&me)),
                    &join,
                ) != CallTakeover::TakenOver
            });
            // Broadcast the Leave BEFORE tearing down (the space is still joined here,
            // and on `do_leave` the MLS leave happens after this returns).
            if let Some(room) = self
                .call
                .rooms
                .get(&space)
                .copied()
                .filter(|_| log_leave && still_ours)
            {
                self.emit_call_event(engine, &space, CallEvent::Leave(room))
                    .await;
            }
            if let Err(e) = engine.remove_local_track(&space, CALL_VOICE_TRACK) {
                tracing::debug!(error = %e, ?space, "could not remove voice track");
            }
            if let Err(e) = engine.remove_local_track(&space, CALL_SCREEN_TRACK) {
                tracing::debug!(error = %e, ?space, "could not remove screen track");
            }
        }
        self.call.rooms.remove(&space);
        if let Some(peers) = self.call.media_peers.remove(&space) {
            for device in peers.into_keys() {
                let transport = Arc::clone(&self.transport);
                self.tasks
                    .spawn(async move { transport.disconnect_media(device).await });
            }
        }
        // Drop the audio device loop (stops capture + playback for this call). No-op when
        // no backend was wired. `do_leave` reaches this via [`Self::do_end_call`].
        self.call.media_io.remove(&space);
        // Stop any screen share on this space too (its Drop stops the capture stream),
        // and tell the viewers. Still a member here (see the Leave note above).
        if self.screen.screen_io.remove(&space).is_some() {
            self.announce_screen_share(engine, &space, false).await;
        }
        self.call.call_stats.remove(&space);
        // Drop active-speaker tracking for the space (no flip events needed — the UI
        // clears the space's speaking set on end_call / leave).
        self.call.speaking.remove(&space);
        self.call.self_vad.remove(&space);
        // A phone that left the screen during the call goes offline now.
        self.goodbye_if_off_screen(engine).await;
    }

    /// Broadcast a voice-call presence transition ([`CallEvent`]) on the message plane
    /// (best-effort). Rides the ordered, encrypted chat rail so peers — online and,
    /// via store-and-forward, offline — learn who is in the call; the app folds these
    /// into the active-call indicator + the grey "started a call" / "Call ended" lines.
    /// A send failure only costs the status line (a liveness loss), never the call.
    pub(crate) async fn emit_call_event<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
        kind: CallEvent,
    ) {
        match engine.send_op(space, Content::Call(kind), None, now_ms()) {
            Ok(step) => {
                // Remember our own join's order key (its local echo).
                if kind.is_join() {
                    if let Some(join) = step.events.iter().find_map(|e| match e {
                        EngineEvent::MessageReceived(m)
                            if m.space == *space && matches!(m.content, Content::Call(_)) =>
                        {
                            Some(call_order_key(m))
                        }
                        _ => None,
                    }) {
                        self.call.my_join.insert(space.clone(), join);
                    }
                }
                self.drain(step).await
            }
            Err(e) => {
                tracing::warn!(error = %e, ?space, ?kind, "could not broadcast call event")
            }
        }
    }

    /// Send one media frame: gate on the post-restart nonce-safety re-key, then ask the
    /// engine to SFrame-protect + fragment + fan it out, and dispatch the resulting
    /// `Effect::Media` datagram over the attested carrier. Returns
    /// [`RunnerError::MediaRekeying`] (a soft, transient refusal — nothing emitted)
    /// while the space still needs its post-restart epoch advance.
    pub(crate) async fn do_send_media<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        track: TrackId,
        payload: Vec<u8>,
        keyframe: bool,
    ) -> Result<(), RunnerError> {
        if !self.ensure_media_ready(engine, &space).await {
            return Err(RunnerError::MediaRekeying(space));
        }
        // Reserve-before-use: durably persist the send-counter reservation AHEAD of the
        // counter this frame will consume. A failed durable write drops the frame (a
        // soft, retryable refusal) rather than risk a nonce reuse.
        if !self.reserve_media_ahead(engine, &space) {
            return Err(RunnerError::MediaRekeying(space));
        }
        match engine.send_media(&space, track, &payload, keyframe, now_ms()) {
            Ok(step) => {
                self.drain(step).await;
                Ok(())
            }
            Err(e) => Err(RunnerError::Engine(e)),
        }
    }

    /// ACTIVE nonce-safety gate (DEFERRED.md). A space revived from a
    /// persisted store at restart resumes at an MLS epoch under which media may already
    /// have been sent; reusing that epoch's `base_key` with the fresh protector's CTR
    /// reset to 0 would repeat a `(key, nonce)` pair — catastrophic for GCM authenticity
    /// (Böck et al., WOOT 2016). So media MUST NOT be sent until the epoch advances (a
    /// fresh epoch => fresh exporter secret => fresh `base_key` => CTR 0 safe again).
    ///
    /// Returns `true` when `space` is clear to send. For a space still pending its
    /// post-restart advance it forces ONE `self_update` (if no commit is already in
    /// flight) and returns `false`; the caller refuses the frame and retries once the
    /// epoch moves. Only a genuine restart populates the pending set — reconnect does
    /// not (it keeps the running protector's in-memory CTR), so this never fires on
    /// `ConnectivityUp`.
    pub(crate) async fn ensure_media_ready<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
    ) -> bool {
        let pending_epoch = match self.call.media_rekey_pending.get(space) {
            Some(epoch) => *epoch,
            // Fresh this session: the protector started at CTR=0 on a fresh epoch.
            None => return true,
        };
        match engine.epoch(space) {
            // Epoch advanced since restart (our forced self_update, OR any foreign
            // commit) => base_key changed => CTR=0 is safe. Clear the gate.
            Some(now) if now > pending_epoch => {
                self.call.media_rekey_pending.remove(space);
                true
            }
            // Still at the persisted epoch: force exactly one advance and refuse for now.
            _ => {
                if !engine.has_pending_commit(space) {
                    match engine.self_update(space, now_ms()) {
                        Ok(step) => self.drain(step).await,
                        Err(e) => {
                            tracing::warn!(error = %e, ?space, "post-restart media re-key self_update failed");
                        }
                    }
                }
                false
            }
        }
    }

    /// STARTUP nonce-safety restore (milestone media-nonce-persist). For each revived
    /// space, try to resume its SFrame send counter from the DURABLE reservation: if a
    /// reservation exists, seed the protector to it (>= every counter used pre-restart)
    /// and prime the in-memory high-water — the space is then clear to send media
    /// INSTANTLY, with NO epoch advance. If NONE is restorable (a legacy DB, or no media
    /// ever sent at this epoch), fall back to today's behavior: mark
    /// [`Self::media_rekey_pending`] so [`Self::ensure_media_ready`] forces one epoch
    /// advance before any send. Populated ONLY here (a restart), never on reconnect.
    pub(crate) fn restore_media_counters<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        for space in engine.active_spaces() {
            let Some(group_epoch) = engine.epoch(&space) else {
                continue;
            };
            // The (epoch, local_kid) the next send would protect under, and the loaded
            // durable reservation for it (if any). A missing call key OR a load error
            // both collapse to the conservative epoch-advance fallback.
            let restored = match engine.media_send_ctr(&space) {
                Some((epoch, kid, _live)) => {
                    match engine.load_media_counter(&space, epoch, kid.0) {
                        Ok(reserved) => reserved.map(|r| (epoch, kid, r)),
                        Err(e) => {
                            tracing::warn!(error = %e, ?space, "media counter load failed; using epoch-advance fallback");
                            None
                        }
                    }
                }
                None => None,
            };
            match media_restore_action(restored.map(|(_, _, r)| r)) {
                MediaRestore::ResumeAt(reserved) => {
                    // Safe: `restored` is `Some` exactly when `media_restore_action`
                    // returns `ResumeAt`, so epoch+kid are present.
                    if let Some((epoch, kid, _)) = restored {
                        engine.seed_media_send_ctr(&space, epoch, kid, reserved);
                        self.call
                            .media_reserved
                            .insert((space.clone(), epoch), reserved);
                        tracing::debug!(
                            ?space,
                            epoch,
                            reserved,
                            "media send counter restored; instant call start"
                        );
                    }
                }
                MediaRestore::GateRekey => {
                    self.call
                        .media_rekey_pending
                        .insert(space.clone(), group_epoch);
                    tracing::debug!(
                        ?space,
                        epoch = group_epoch,
                        "no media counter reservation; epoch-advance fallback armed"
                    );
                }
            }
        }
    }

    /// Ensure the DURABLE SFrame send-counter reservation for `space`'s CURRENT
    /// `(epoch, local_kid)` stays strictly ahead of the live counter, refilling a full
    /// [`RESERVE_BLOCK`] and persisting it BEFORE the counter is consumed
    /// (reserve-before-use). Returns `true` when it is safe to emit the next frame.
    ///
    /// Returns `false` — the caller MUST drop the frame, never send — only when the
    /// durable write fails: emitting then could let the live counter reach the persisted
    /// reservation with no higher one on disk, the exact nonce-reuse hazard. A space
    /// with no call keys returns `true` (nothing to reserve; the real send reports any
    /// error). Called once per frame on every media send path, BEFORE `engine.send_media`.
    pub(crate) fn reserve_media_ahead<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
    ) -> bool {
        let Some((epoch, kid, live)) = engine.media_send_ctr(space) else {
            return true;
        };
        let key = (space.clone(), epoch);
        let need_refill = match self.call.media_reserved.get(&key) {
            // Refill once the live counter is within the watermark of the reservation
            // (or has somehow reached/passed it — `saturating_sub` => 0 => refill).
            Some(reserved) => reserved.saturating_sub(live) <= REFILL_WATERMARK,
            // No reservation yet this (space, epoch): must reserve before the first use.
            None => true,
        };
        if need_refill {
            let new_reserved = live.saturating_add(RESERVE_BLOCK);
            if let Err(e) = engine.save_media_counter(space, epoch, kid.0, new_reserved) {
                tracing::warn!(error = %e, ?space, "could not persist media counter reservation; dropping frame");
                return false;
            }
            self.call.media_reserved.insert(key, new_reserved);
        }
        true
    }

    /// CLEAN-SHUTDOWN nonce-safety: for each `(space, epoch)` we RESERVED this session
    /// (an entry in [`Self::media_reserved`]), persist the EXACT current send counter so a
    /// graceful restart resumes with ZERO wasted counters (only a crash burns the reserved
    /// tail). The next-to-emit counter is still `>=` every used value, so it is a safe
    /// reservation to restore from.
    ///
    /// Spaces we NEVER reserved (no media sent and no reservation restored) are
    /// deliberately left with NO reservation: we cannot prove their revived epoch's CTR 0
    /// is unused, so the next restart must conservatively fall back to the epoch advance.
    /// Writing a `0` reservation for them would wrongly promise an instant resume.
    pub(crate) fn persist_media_counters_on_shutdown<S: RunnerStore>(
        &self,
        engine: &mut Engine<S>,
    ) {
        // Snapshot the reserved (space, epoch) set first (the loop borrows `engine` mut).
        let reserved: Vec<(SpaceId, u64)> = self.call.media_reserved.keys().cloned().collect();
        for (space, epoch) in reserved {
            // Persist the live counter only while this reservation's epoch is still the
            // CURRENT one (so the kid matches); a superseded epoch's durable row already
            // holds a value >= everything it ever used, so leave it untouched.
            if let Some((cur_epoch, kid, live)) = engine.media_send_ctr(&space) {
                if cur_epoch == epoch {
                    if let Err(e) = engine.save_media_counter(&space, epoch, kid.0, live) {
                        tracing::warn!(error = %e, ?space, "could not persist media counter on shutdown");
                    }
                }
            }
        }
    }

    /// Establish (dial + attest) a media connection to each of `members` for `space`.
    /// The learned-peer book holds addresses WITHOUT an identity binding (the endpoint
    /// key is distinct from the messaging identity, items 14/17), so we try every
    /// learned candidate and let [`IrohTransport::connect_media`]'s attestation accept
    /// the one that proves the expected identity and reject the rest (a benign liveness
    /// miss). Detached + fire-and-forget so a slow handshake never blocks the loop.
    pub(crate) fn media_connect_members(
        &mut self,
        space: &SpaceId,
        members: impl Iterator<Item = DeviceId>,
    ) {
        let learned = self
            .sync
            .catch_up_peers
            .get(space)
            .cloned()
            .unwrap_or_default();
        let now = now_ms();
        for member in members {
            let transport = Arc::clone(&self.transport);
            let learned = learned.clone();
            let space = space.clone();
            // The address the member itself gave (`loop_state/reach.rs`) goes first.
            let own = self.call.reach.addr(&space, &member, now);
            self.tasks.spawn(async move {
                // The learned book holds only peers we exchanged a direct message
                // with; add the space's gossip neighbours, so two members who each
                // joined through someone else can still reach each other.
                let mut candidates =
                    with_neighbors(learned, transport.space_neighbor_addrs(&space).await);
                if let Some(own) = own {
                    candidates.retain(|p| p.endpoint_pubkey != own.endpoint_pubkey);
                    candidates.insert(0, own);
                }
                for addr in candidates {
                    match transport.connect_media(&addr, member).await {
                        Ok(()) => return, // attested as the expected member
                        Err(e) => {
                            tracing::trace!(error = %e, "media dial candidate failed; trying next");
                        }
                    }
                }
                tracing::debug!("no reachable, attesting media address for a call device");
            });
        }
    }

    /// Reconcile each media-active space's transport connections with its live MLS
    /// roster: dial a newly-added member, `disconnect_media` a departed one, and tear a
    /// call down entirely if the space is no longer active (left). Called every tick —
    /// a membership change surfaces as an event that carries no identity, so the runner
    /// diffs the roster here instead. Steady state (no change) does no work.
    ///
    /// Returns what the caller (which holds the engine mutably) must still do: see
    /// [`CallFollowUps`].
    pub(crate) fn sync_all_media_connections<S: RunnerStore>(
        &mut self,
        engine: &Engine<S>,
    ) -> CallFollowUps {
        let spaces: Vec<SpaceId> = self.call.media_spaces.iter().cloned().collect();
        let mut speaking_events: Vec<EngineEvent> = Vec::new();
        let mut follow_ups = CallFollowUps::default();
        let me = engine.identity().clone();
        for space in spaces {
            // Space no longer active (we left it): drop the call.
            if engine.epoch(&space).is_none() {
                self.call.media_spaces.remove(&space);
                self.call.rooms.remove(&space);
                self.call.peer_rooms.remove(&space);
                self.call.media_io.remove(&space);
                self.screen.screen_io.remove(&space);
                self.call.call_stats.remove(&space);
                // Drop the space's active-speaker tracking wholesale (the UI clears
                // its own per-space set on ChannelLeft / end_call).
                self.call.speaking.remove(&space);
                self.call.self_vad.remove(&space);
                if let Some(peers) = self.call.media_peers.remove(&space) {
                    for device in peers.into_keys() {
                        let transport = Arc::clone(&self.transport);
                        self.tasks
                            .spawn(async move { transport.disconnect_media(device).await });
                    }
                }
                continue;
            }
            let current: BTreeMap<DeviceId, IdentityId> =
                engine.peer_devices(&space).into_iter().collect();
            let previous = self
                .call
                .media_peers
                .get(&space)
                .cloned()
                .unwrap_or_default();
            let added: Vec<DeviceId> = current
                .keys()
                .filter(|d| !previous.contains_key(*d))
                .copied()
                .collect();
            // A NEW ACCOUNT joined the space mid-call: it cannot read the join we
            // logged before its first epoch (and its history bundle carries no call
            // ops), so say again which room we are in.
            let newcomer = new_account_joined(&previous, &current, &me);
            if newcomer {
                follow_ups.announce.push(space.clone());
            }
            if !added.is_empty() {
                self.media_connect_members(&space, added.into_iter());
            }
            if let Some(rooms) = self.call.peer_rooms.get_mut(&space) {
                // Forget the rooms of accounts that are no longer members.
                rooms.retain(|who, _| *who == me || current.values().any(|owner| owner == who));
                // Our account's newest call op is another device's: it took the
                // call (hang up here), or it left a call it had lost to us (say
                // again that we are in ours). See [`call_takeover`].
                if let Some(join) = self.call.my_join.get(&space) {
                    match call_takeover(rooms.get(&me), join) {
                        CallTakeover::TakenOver => follow_ups.taken_over.push(space.clone()),
                        CallTakeover::Reannounce => {
                            if !follow_ups.announce.contains(&space) {
                                follow_ups.announce.push(space.clone());
                            }
                        }
                        CallTakeover::Ours => {}
                    }
                }
            }
            let departed: Vec<(DeviceId, IdentityId)> = previous
                .into_iter()
                .filter(|(d, _)| !current.contains_key(d))
                .collect();
            for (device, owner) in departed {
                // A departed device stops contributing to the mix and stops leaking
                // memory: drop its decoder + staging FIFO (milestone media-mixer). Its
                // already-staged frames are discarded, not played out.
                let mut owners = BTreeMap::new();
                if let Some(io) = self.call.media_io.get_mut(&space) {
                    io.decoders.remove(&device);
                    io.staged.remove(&device);
                    owners = io.owners.clone();
                    io.owners.remove(&device);
                }
                owners.entry(device).or_insert_with(|| owner.clone());
                // Drop its VAD state too; if that silences its account, flip the
                // indicator off so the UI does not leave a departed member glowing.
                if let Some(vad) = self.call.speaking.get_mut(&space) {
                    let was = speaking_accounts(vad, &owners)
                        .get(&owner)
                        .copied()
                        .unwrap_or(false);
                    vad.remove(&device);
                    let now = speaking_accounts(vad, &owners)
                        .get(&owner)
                        .copied()
                        .unwrap_or(false);
                    if was && !now {
                        speaking_events.push(EngineEvent::SpeakingChanged {
                            space: space.clone(),
                            identity: owner.clone(),
                            speaking: false,
                        });
                    }
                }
                let transport = Arc::clone(&self.transport);
                self.tasks
                    .spawn(async move { transport.disconnect_media(device).await });
            }
            self.call.media_peers.insert(space, current);
        }
        self.drain_events(speaking_events);
        follow_ups
    }

    /// Carry out what [`Self::sync_all_media_connections`] found: announce our room
    /// again where a new account joined, and hang up where another device of our
    /// account took the call to another room (one room per account, see
    /// [`note_call_op`]).
    pub(crate) async fn follow_up_calls<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        follow_ups: CallFollowUps,
    ) {
        for space in follow_ups.taken_over {
            // No leave: the account is still in the call, on the other device.
            self.end_call(engine, space.clone(), false).await;
            self.drain_events(vec![EngineEvent::CallMovedToAnotherDevice { space }]);
        }
        for space in follow_ups.announce {
            if let Some(room) = self.call.rooms.get(&space).copied() {
                self.emit_call_event(engine, &space, CallEvent::Join(room))
                    .await;
            }
        }
    }

    /// Dispatch one [`OutboundMedia`] over the attested media carrier: send the SAME
    /// opaque (already-SFrame-encrypted) frame to each recipient device as a detached,
    /// fire-and-forget task (real-time — a failed/slow send must never block the loop).
    /// A recipient with no attested connection yet
    /// ([`TransportError::NoMediaConnection`]) drops the frame (the connection is still
    /// being established; media is loss-tolerant) — logged at trace, never an error.
    pub(crate) fn dispatch_media(&mut self, out: OutboundMedia) {
        let OutboundMedia {
            recipients,
            datagram,
        } = out;
        for recipient in recipients {
            let transport = Arc::clone(&self.transport);
            let frame = datagram.clone();
            let queued = Arc::clone(self.call.send_backlog.entry(recipient).or_default());
            queued.fetch_add(1, Ordering::Relaxed);
            self.tasks.spawn(async move {
                if let Err(e) = transport.send_media_frame(recipient, frame).await {
                    tracing::trace!(error = %e, "media frame send dropped");
                }
                queued.fetch_sub(1, Ordering::Relaxed);
            });
        }
    }

    /// The earliest tokio instant any media-active space next needs `tick` servicing
    /// (a due voice frame, a due loss, or an incomplete-frame GC), or `None` if no call
    /// is active / nothing is pending. Drives the media-poll branch of the select loop
    /// so voice playout releases promptly between the coarse periodic ticks.
    pub(crate) fn next_media_deadline<S: RunnerStore>(
        &self,
        engine: &Engine<S>,
    ) -> Option<tokio::time::Instant> {
        let now = now_ms();
        let mut earliest: Option<u64> = None;
        for space in &self.call.media_spaces {
            if let Some(at) = engine.media_poll_timeout(space) {
                earliest = Some(earliest.map_or(at, |e| e.min(at)));
            }
        }
        earliest
            .map(|at| tokio::time::Instant::now() + Duration::from_millis(at.saturating_sub(now)))
    }

    /// A media-poll deadline came due: tick the engine (releases due voice frames,
    /// declares due losses, GCs stale partials across spaces) and drain the result.
    /// Identical to the periodic tick for media purposes — the deadline just fires it
    /// sooner than the coarse interval when voice playout is due.
    pub(crate) async fn on_media_tick<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        match engine.tick(now_ms()) {
            Ok(step) => self.drain(step).await,
            Err(e) => tracing::warn!(error = %e, "media tick failed"),
        }
    }

    /// The 20 ms voice CAPTURE tick: for each
    /// media-active space with an audio backend, pull one mic frame, Opus-encode it,
    /// and ship it on [`CALL_VOICE_TRACK`] via the same `send_media` -> `drain` path the
    /// explicit send uses. A no-op (immediate return) when no call has an audio backend,
    /// so a no-backend runner pays nothing here.
    ///
    /// Borrow discipline: encoding only touches `media_io`, but `ensure_media_ready` /
    /// `engine.send_media` / `drain` need `&mut self`/`&mut engine` across `await`s, so
    /// we PULL + ENCODE first (releasing the `media_io` borrow), then gate + send. A
    /// frame encoded during the brief post-restart re-key window is simply dropped (the
    /// gate is closed) — voice is loss-tolerant. Voice frames are NEVER keyframes.
    pub(crate) async fn on_capture_tick<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        // The local self-monitor runs first and independently of any call (it bypasses
        // the network), so it works even with no media-active space.
        self.service_self_test();
        if self.call.media_io.is_empty() {
            return;
        }
        // Phase 1: pull one frame per media-active space and encode it, recording our OWN
        // mic energy per space (for the self speaking indicator below). Only borrows
        // `media_io` (no `await`), so no engine/`self` borrow is held across a suspend. A
        // space with no frame this tick records energy 0 so a held self-speaking state can
        // expire (muted mic yields silence => energy 0 => not speaking, no special-casing).
        let mut encoded: Vec<(SpaceId, Vec<u8>)> = Vec::new();
        let mut mic_energy: Vec<(SpaceId, f32)> = Vec::new();
        for (space, io) in self.call.media_io.iter_mut() {
            let mut pcm = match io.source.next_frame() {
                Some(pcm) => pcm,
                None => {
                    mic_energy.push((space.clone(), 0.0));
                    continue; // mic produced nothing this tick (silence/exhausted)
                }
            };
            // Echo cancellation / noise suppression / auto gain BEFORE the energy is
            // measured and the frame encoded, so the self speaking ring and the peers both
            // get the cleaned signal. A processor error keeps the raw frame (never a drop).
            if let Err(e) = io.dsp.process_capture(&mut pcm) {
                tracing::debug!(error = %e, ?space, "voice processing skipped a frame");
            }
            mic_energy.push((space.clone(), frame_rms(&pcm)));
            match io.encoder.encode(&pcm) {
                Ok(bytes) => encoded.push((space.clone(), bytes)),
                Err(e) => {
                    tracing::warn!(error = %e, ?space, "voice encode failed; frame dropped")
                }
            }
        }
        // Phase 1b: SELF active-speaker VAD over our own mic energy — gives the user feedback
        // their mic is live (a speaking ring on their OWN tile). Debounced exactly like the
        // remote VAD; a flip emits a self `SpeakingChanged`. Kept in `self_vad` (separate from
        // the remote `speaking` map) so on_mix_tick never fights it. No `media_io` borrow held.
        let me = engine.identity().clone();
        let now = now_ms();
        let mut self_speaking_events: Vec<EngineEvent> = Vec::new();
        for (space, energy) in &mic_energy {
            let prev = self.call.self_vad.get(space).copied().unwrap_or_default();
            let (next, changed) = speaking_next(prev, *energy, now);
            self.call.self_vad.insert(space.clone(), next);
            if changed {
                self_speaking_events.push(EngineEvent::SpeakingChanged {
                    space: space.clone(),
                    identity: me.clone(),
                    speaking: next.speaking,
                });
            }
        }
        self.drain_events(self_speaking_events);
        // Phase 2: gate + send + drain. No `media_io` borrow held across these `await`s.
        for (space, bytes) in encoded {
            // Same post-restart nonce-safety gate the explicit send uses: a closed gate
            // drops this frame (do not buffer) until the epoch advances.
            if !self.ensure_media_ready(engine, &space).await {
                continue;
            }
            // Reserve-before-use: persist the counter reservation ahead of this frame; a
            // failed durable write drops the frame rather than risk a nonce reuse.
            if !self.reserve_media_ahead(engine, &space) {
                continue;
            }
            let len = bytes.len() as u64;
            // Only to our voice room: members of another room would drop it unheard.
            let audience = self.voice_recipients(&space);
            if audience.as_ref().is_some_and(BTreeSet::is_empty) {
                continue;
            }
            match engine.send_media_to(
                &space,
                CALL_VOICE_TRACK,
                &bytes,
                false,
                now_ms(),
                audience.as_ref(),
            ) {
                Ok(step) => {
                    if let Some(stats) = self.call.call_stats.get_mut(&space) {
                        stats.frames_sent += 1;
                        stats.bytes_sent += len;
                    }
                    self.drain(step).await;
                }
                Err(e) => {
                    tracing::warn!(error = %e, ?space, "captured voice send_media failed")
                }
            }
        }
    }

    /// Service the local audio self-monitor: pull one mic frame, encode then decode it,
    /// and play it straight back — entirely LOCAL, NO network. A no-op when self-test
    /// is off or the mic produced nothing this tick. Encode/decode errors warn + drop.
    pub(crate) fn service_self_test(&mut self) {
        let Some(st) = self.call.self_test.as_mut() else {
            return;
        };
        let Some(mut pcm) = st.source.next_frame() else {
            return;
        };
        if let Err(e) = st.dsp.process_capture(&mut pcm) {
            tracing::debug!(error = %e, "self-test voice processing skipped a frame");
        }
        let packet = match st.codec.encode(&pcm) {
            Ok(packet) => packet,
            Err(e) => {
                tracing::warn!(error = %e, "self-test encode failed");
                return;
            }
        };
        let mut out = [0i16; FRAME_SAMPLES];
        match st.codec.decode(&packet, &mut out) {
            Ok(n) => {
                if let Some(frame) = out.get(..n) {
                    // The echo canceller must see what the speaker plays.
                    if let Err(e) = st.dsp.analyze_render(frame) {
                        tracing::debug!(error = %e, "self-test render analysis skipped");
                    }
                    st.sink.play_frame(frame);
                }
            }
            Err(e) => tracing::warn!(error = %e, "self-test decode failed"),
        }
    }

    /// Build the self-monitor from the injected backend (a fresh mic source + speaker
    /// sink + codec). A no-op (warn) if no backend is configured or the codec fails to
    /// initialize. Replaces any existing self-test (its old devices are dropped).
    pub(crate) fn do_start_self_test(&mut self) {
        let Some(backend) = self.call.media_backend.clone() else {
            tracing::warn!("audio self-test requested but no media backend is configured");
            return;
        };
        match OpusVoiceCodec::new() {
            Ok(codec) => {
                self.call.self_test = Some(SelfTestIo {
                    source: backend.capture(),
                    sink: backend.playback(),
                    codec,
                    dsp: VoiceProcessor::new(self.call.voice_processing),
                });
                tracing::info!("audio self-test started (hear yourself; no network)");
            }
            Err(e) => tracing::warn!(error = %e, "self-test codec init failed"),
        }
    }

    /// Fold every logged call op among `events` into [`CallState::peer_rooms`].
    pub(crate) fn note_call_ops(&mut self, events: &[EngineEvent]) {
        for event in events {
            if let EngineEvent::MessageReceived(message) = event {
                if matches!(message.content, Content::Call(_)) {
                    let rooms = self
                        .call
                        .peer_rooms
                        .entry(message.space.clone())
                        .or_default();
                    note_call_op(rooms, message);
                }
            }
        }
    }

    /// Drop inbound media frames (voice and screen) from members who are in ANOTHER
    /// voice room of the same space than ours, so only our room is heard and seen.
    pub(crate) fn drop_other_rooms(&self, events: &mut Vec<EngineEvent>) {
        if self.call.rooms.is_empty() {
            return;
        }
        events.retain(|event| match event {
            EngineEvent::MediaFrame { space, sender, .. } => match self.call.rooms.get(space) {
                Some(mine) => !in_other_room(self.call.peer_rooms.get(space), sender, *mine),
                None => true,
            },
            // A lost frame names only the device: conceal nothing for a member of
            // another room either.
            EngineEvent::MediaLoss { space, device, .. } => {
                let owner = self
                    .call
                    .media_peers
                    .get(space)
                    .and_then(|peers| peers.get(device));
                match (self.call.rooms.get(space), owner) {
                    (Some(mine), Some(owner)) => {
                        !in_other_room(self.call.peer_rooms.get(space), owner, *mine)
                    }
                    _ => true,
                }
            }
            _ => true,
        });
    }

    /// Decode inbound VOICE frames/losses and STAGE the resulting PCM per sender for the
    /// mix pump (milestone media-mixer). Called from [`Self::drain`] BEFORE events are
    /// forwarded; the events are still forwarded afterward (unchanged). A no-op when no
    /// call has an audio backend (`media_io` empty). Decode/conceal errors warn and drop
    /// the frame (a liveness loss, never an abort).
    ///
    /// This does NOT play to the sink directly — doing so would interleave 2+ simultaneous
    /// speakers and garble the output. Instead it pushes each decoded frame onto the
    /// sender's staging FIFO; [`Self::on_mix_tick`] pops one per sender each ~20 ms and
    /// plays a single mixed frame. (Synchronous, no `await` — no `media_io` borrow is held
    /// across a suspend point, matching the loop's borrow discipline.)
    ///
    /// - [`EngineEvent::MediaFrame`] on [`CALL_VOICE_TRACK`]: get-or-create the
    ///   per-`sender` decoder (Opus is stateful per stream), decode into an exactly
    ///   [`FRAME_SAMPLES`]-long buffer, and stage the written samples.
    /// - [`EngineEvent::MediaLoss`] on [`CALL_VOICE_TRACK`]: run Opus PLC (`conceal`) for
    ///   the gap and stage the concealed frame — but ONLY if a decoder already exists (a
    ///   loss before any frame has no stream state to conceal against, so it is a no-op).
    pub(crate) fn play_media_events(&mut self, events: &[EngineEvent]) {
        if self.call.media_io.is_empty() {
            return;
        }
        for event in events {
            match event {
                EngineEvent::MediaFrame {
                    space,
                    sender: owner,
                    device: sender,
                    track,
                    payload,
                    ..
                } if *track == CALL_VOICE_TRACK => {
                    let io = match self.call.media_io.get_mut(space) {
                        Some(io) => io,
                        None => continue,
                    };
                    io.owners.insert(*sender, owner.clone());
                    // Decode into an exactly-`FRAME_SAMPLES` buffer (libopus treats
                    // `out.len()` as the max frame size), then stage the PCM. The decoder
                    // borrow ends at `.decode(..)`, so `push_staged` can take the disjoint
                    // `io.staged` field afterward. `decoded` gates the stats update below.
                    let decoded = match MediaCallIo::ensure_decoder(&mut io.decoders, sender) {
                        Some(decoder) => {
                            let mut out = [0i16; FRAME_SAMPLES];
                            match decoder.decode(payload, &mut out) {
                                Ok(n) => {
                                    if let Some(frame) = out.get(..n) {
                                        MediaCallIo::push_staged(&mut io.staged, sender, frame);
                                    }
                                    true
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "voice decode failed; frame dropped");
                                    false
                                }
                            }
                        }
                        None => false, // decoder init failed (logged in `ensure_decoder`)
                    };
                    if let Some(stats) = self.call.call_stats.get_mut(space) {
                        if decoded {
                            stats.frames_recv += 1;
                            stats.bytes_recv += payload.len() as u64;
                        } else {
                            stats.decode_errors += 1;
                        }
                    }
                }
                EngineEvent::MediaLoss {
                    space,
                    device: sender,
                    track,
                    ..
                } if *track == CALL_VOICE_TRACK => {
                    let io = match self.call.media_io.get_mut(space) {
                        Some(io) => io,
                        None => continue,
                    };
                    // A loss before any frame from this sender is a no-op (no PLC state).
                    if !io.decoders.contains_key(sender) {
                        continue;
                    }
                    let mut out = [0i16; FRAME_SAMPLES];
                    let written = match io.decoders.get_mut(sender) {
                        Some(decoder) => match decoder.conceal(&mut out) {
                            Ok(n) => Some(n),
                            Err(e) => {
                                tracing::warn!(error = %e, "voice conceal failed; loss slot dropped");
                                None
                            }
                        },
                        None => continue,
                    };
                    if let Some(n) = written {
                        if let Some(frame) = out.get(..n) {
                            MediaCallIo::push_staged(&mut io.staged, sender, frame);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// Apply new voice-processing settings (DEFERRED.md #69): remembered for later calls
    /// and pushed into every live call's and the self-test's processor at once.
    pub(crate) fn set_voice_processing(&mut self, settings: VoiceProcessing) {
        self.call.voice_processing = settings;
        for io in self.call.media_io.values_mut() {
            io.dsp.set_settings(settings);
        }
        if let Some(st) = self.call.self_test.as_mut() {
            st.dsp.set_settings(settings);
        }
    }

    /// The ~20 ms voice MIX PUMP (milestone media-mixer): for each media-active call,
    /// pop ONE staged frame from every remote sender, saturating-sum them into a single
    /// frame, and play it ONCE. A sender with nothing staged this slot contributes
    /// silence (it is simply absent from the sum) — correct. When EVERY sender is silent
    /// the pump plays nothing, matching the pre-mixer behaviour (the sink is never fed a
    /// steady stream of silence frames).
    ///
    /// Driven by a dedicated, regular ticker rather than per media-tick: media-core
    /// releases frames on its own per-sender, jitter-driven cadence (`on_media_tick`),
    /// which is irregular and unaligned across senders. A fixed mix clock with the
    /// staging FIFOs absorbing the misalignment is what lets 3+ speakers combine into one
    /// coherent output. Synchronous (no `await`); reuses one stack mix buffer.
    ///
    /// Two playback-side, LOCAL features ride this pump (milestone call-ui), neither of
    /// which touches capture, the wire, or any peer:
    /// - PER-USER VOLUME: each popped frame is scaled by its sender's
    ///   [`Self::volumes`] gain via [`mix_gained`] before the saturating sum, so a
    ///   sender sounds louder/quieter (or muted at `0.0`) to THIS listener only.
    /// - ACTIVE-SPEAKER VAD: each sender's PRE-gain frame energy drives a debounced
    ///   [`speaking_next`] decision; a FLIP emits [`EngineEvent::SpeakingChanged`]. The
    ///   energy is pre-gain on purpose — "is talking" reflects reality even if you have
    ///   turned that person down to 0. A sender with nothing staged this slot ticks at
    ///   energy 0, so its hold window can expire and flip it back to silent.
    pub(crate) fn on_mix_tick(&mut self) {
        if self.call.media_io.is_empty() {
            return;
        }
        let now = now_ms();
        let deafened = self.call.deafened;
        let mut speaking_events: Vec<EngineEvent> = Vec::new();
        for (space, io) in self.call.media_io.iter_mut() {
            // Pop one frame per sender that has audio staged this slot, keyed by sender
            // (so gain + VAD can be attributed; an empty FIFO yields nothing).
            let mut popped: Vec<(DeviceId, Vec<i16>)> = Vec::new();
            for (sender, fifo) in io.staged.iter_mut() {
                if let Some(frame) = fifo.pop_front() {
                    popped.push((*sender, frame));
                }
            }

            // Active-speaker VAD over the PRE-gain energy, per DEVICE stream. Tick every
            // device we currently track (a frame this slot OR a live VadState): a
            // frame-less device ticks at energy 0, which lets a held "speaking" state
            // expire to silent. The UI shows ACCOUNTS, so an account is speaking while
            // any of its devices is, and only a flip of that aggregate is emitted.
            let vad = self.call.speaking.entry(space.clone()).or_default();
            let before = speaking_accounts(vad, &io.owners);
            let mut senders: BTreeSet<DeviceId> = popped.iter().map(|(s, _)| *s).collect();
            senders.extend(vad.keys().copied());
            for sender in senders {
                let energy = popped
                    .iter()
                    .find(|(s, _)| s == &sender)
                    .map_or(0.0, |(_, f)| frame_rms(f));
                let prev = vad.get(&sender).copied().unwrap_or_default();
                let (next, _) = speaking_next(prev, energy, now);
                vad.insert(sender, next);
            }
            let after = speaking_accounts(vad, &io.owners);
            for (identity, speaking) in &after {
                if before.get(identity).copied().unwrap_or(false) != *speaking {
                    speaking_events.push(EngineEvent::SpeakingChanged {
                        space: space.clone(),
                        identity: identity.clone(),
                        speaking: *speaking,
                    });
                }
            }

            if popped.is_empty() || deafened {
                // Every sender silent this slot (or we are deafened): play nothing (as
                // before the mixer), but tell the echo canceller the speaker is silent
                // so its render timeline stays aligned with the mic's.
                if let Err(e) = io.dsp.analyze_render(&[0i16; FRAME_SAMPLES]) {
                    tracing::debug!(error = %e, ?space, "render analysis skipped");
                }
                continue;
            }
            // Scale each sender's frame by its local playback gain, then saturating-sum.
            let gained: Vec<(&[i16], f32)> = popped
                .iter()
                .map(|(sender, frame)| {
                    let gain = io
                        .owners
                        .get(sender)
                        .and_then(|owner| self.call.volumes.get(owner))
                        .copied()
                        .unwrap_or(DEFAULT_VOLUME);
                    (frame.as_slice(), gain)
                })
                .collect();
            let mut out = [0i16; FRAME_SAMPLES];
            mix_gained(&mut out, &gained);
            // The echo canceller learns the far end from exactly what the speaker plays.
            if let Err(e) = io.dsp.analyze_render(&out) {
                tracing::debug!(error = %e, ?space, "render analysis skipped");
            }
            io.sink.play_frame(&out);
        }
        // Emit only the flips (never per tick), after the media_io/speaking borrows end.
        self.drain_events(speaking_events);
    }
}

/// The media dial candidates: every `learned` peer first (they answered us
/// directly), then each gossip neighbour not already among them. PURE.
pub(crate) fn with_neighbors(
    mut learned: Vec<PeerAddr>,
    neighbors: Vec<PeerAddr>,
) -> Vec<PeerAddr> {
    for peer in neighbors {
        if !learned
            .iter()
            .any(|p| p.endpoint_pubkey == peer.endpoint_pubkey)
        {
            learned.push(peer);
        }
    }
    learned
}

#[cfg(test)]
mod takeover_tests {
    //! One account, one call (logic review L5): which device keeps it.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    fn key(n: u8, logical: u64) -> CallOrderKey {
        (1_000, logical, [n; 32])
    }

    fn op(n: u8, wall: u64, logical: u64, room: Option<ChannelId>) -> PeerRoom {
        ((wall, logical, [n; 32]), room)
    }

    #[test]
    fn a_newer_join_from_another_device_takes_the_call_even_in_the_same_room() {
        let room = ChannelId([4; 32]);
        let mine = key(1, 10);
        // Our own join is the newest: the call is ours.
        let ours: PeerRoom = op(1, 1_000, 10, Some(room));
        assert_eq!(call_takeover(Some(&ours), &mine), CallTakeover::Ours);
        // Another device joined the SAME room later: hang up here.
        let same: PeerRoom = op(2, 1_000, 12, Some(room));
        assert_eq!(call_takeover(Some(&same), &mine), CallTakeover::TakenOver);
        // ... or another room.
        let other: PeerRoom = op(2, 1_000, 12, Some(ChannelId([5; 32])));
        assert_eq!(call_takeover(Some(&other), &mine), CallTakeover::TakenOver);
        // An OLDER op of another device changes nothing.
        let older: PeerRoom = op(2, 1_000, 9, Some(room));
        assert_eq!(call_takeover(Some(&older), &mine), CallTakeover::Ours);
        // Same logical time: the greater id wins, exactly as the fold orders ops.
        let tie_low: PeerRoom = op(0, 1_000, 10, Some(room));
        assert_eq!(call_takeover(Some(&tie_low), &mine), CallTakeover::Ours);
        let tie_high: PeerRoom = op(9, 1_000, 10, Some(room));
        assert_eq!(
            call_takeover(Some(&tie_high), &mine),
            CallTakeover::TakenOver
        );
    }

    #[test]
    fn a_late_leave_from_a_device_that_lost_the_call_is_answered_with_our_join() {
        let mine = key(1, 10);
        let late_leave: PeerRoom = op(2, 1_000, 11, None);
        assert_eq!(
            call_takeover(Some(&late_leave), &mine),
            CallTakeover::Reannounce
        );
        assert_eq!(call_takeover(None, &mine), CallTakeover::Ours);
    }

    #[test]
    fn a_device_back_from_being_away_keeps_the_call_it_joined_after_its_sibling_left() {
        // The laptop logged a join and a leave earlier (high Lamport times); the
        // phone had not seen them when it joined, so its join has a LOWER Lamport
        // time but a later wall clock. The phone's call is the person's newest
        // act: the laptop's old ops must neither hang it up nor hide it (Alex,
        // 2026-12-29: the phone did not show in the call on Windows).
        let mine: CallOrderKey = (5_000, 3, [1; 32]);
        let laptop_left = op(2, 4_000, 40, None);
        assert_eq!(call_takeover(Some(&laptop_left), &mine), CallTakeover::Ours);
        let laptop_joined_earlier = op(2, 4_000, 40, Some(ChannelId([4; 32])));
        assert_eq!(
            call_takeover(Some(&laptop_joined_earlier), &mine),
            CallTakeover::Ours,
            "an older join by a device that was in the call before must not hang us up"
        );
        // And the rooms seen by everyone keep the phone's join over the laptop's
        // older leave, whatever order they arrive in.
        let room = ChannelId([4; 32]);
        let alice = IdentityId([7; 32]);
        let at = |n: u8, wall: u64, logical: u64, event: CallEvent| Message {
            id: MessageId([n; 32]),
            space: SpaceId([9; 32]),
            author: alice.clone(),
            time: harmony_core_types::SendTime {
                logical,
                wall_clock_ms: wall,
            },
            content: Content::Call(event),
            lifetime_ms: None,
        };
        let leave = at(2, 4_000, 40, CallEvent::Leave(room));
        let join = at(1, 5_000, 3, CallEvent::Join(room));
        for order in [[&leave, &join], [&join, &leave]] {
            let mut rooms = HashMap::new();
            for op in order {
                note_call_op(&mut rooms, op);
            }
            assert_eq!(rooms.get(&alice).and_then(|(_, r)| *r), Some(room));
        }
    }
}
