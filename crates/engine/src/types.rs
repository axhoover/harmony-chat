//! The engine's public surface: the effect step it returns and the events,
//! key-exchange artifacts, effect lanes, and error type it carries.

use harmony_account::AccountError;
use harmony_core_types::{
    AvatarRef, ContentError, DeviceId, FileRef, IdentityId, Message, MessageId, PresenceState,
    SignatureKey, SpaceId, StatusError,
};
use harmony_crypto::CryptoError;
use harmony_identity::IdentityError;
use harmony_media_core::{MediaCoreError, OutboundMedia, TrackId};
use harmony_media_keys::MediaKeysError;
use harmony_relay::{RelayError, StoreForwardError, WireError};
use harmony_store::StoreError;
use thiserror::Error;

/// What one engine call produced: UI [`events`](Self::events) and the side effects
/// the async driver must carry out, in the order the engine produced them.
///
/// Every effect names its carrier ([`Effect`]): a space broadcast, an addressed
/// key-exchange artifact, a profile or file blob operation, or a media datagram.
/// The runner dispatches `effects` in order with one `match`; tests route them by
/// hand through the typed views ([`Self::outbound`], [`Self::key_exchange`], ...).
/// A feature that needs a NEW carrier adds an [`Effect`] variant; one that rides an
/// existing carrier adds nothing here.
#[derive(Debug, Default)]
pub struct EngineStep {
    pub events: Vec<EngineEvent>,
    pub effects: Vec<Effect>,
}

/// One side effect for the runner to carry out. See [`EngineStep`].
#[derive(Clone, Debug)]
pub enum Effect {
    /// A relay-framed frame to broadcast on a space overlay.
    Broadcast(Outbound),
    /// Addressed key material (a KeyPackage or a Welcome). The recipient is not
    /// yet a space member, so it cannot ride a space broadcast, and a Welcome
    /// is released only once the add-commit behind it is finalized.
    KeyExchange(KeyExchange),
    /// A profile/avatar operation that rides neither a broadcast nor key exchange:
    /// an out-of-space record pull, an avatar fetch, or serving our own record.
    Profile(ProfileEffect),
    /// An on-demand fetch of a post's attachment or a custom emoji's image.
    File(FileEffect),
    /// One already-SFrame-encrypted media datagram to fan out over the attested
    /// media carrier.
    Media(OutboundMedia),
}

impl From<Outbound> for Effect {
    fn from(out: Outbound) -> Self {
        Effect::Broadcast(out)
    }
}
impl From<KeyExchange> for Effect {
    fn from(kx: KeyExchange) -> Self {
        Effect::KeyExchange(kx)
    }
}
impl From<ProfileEffect> for Effect {
    fn from(e: ProfileEffect) -> Self {
        Effect::Profile(e)
    }
}
impl From<FileEffect> for Effect {
    fn from(e: FileEffect) -> Self {
        Effect::File(e)
    }
}
impl From<OutboundMedia> for Effect {
    fn from(m: OutboundMedia) -> Self {
        Effect::Media(m)
    }
}

impl EngineStep {
    /// Append one effect, after every effect already in the step.
    pub fn push(&mut self, effect: impl Into<Effect>) {
        self.effects.push(effect.into());
    }

    /// Append another step's events and effects after this one's.
    pub fn append(&mut self, other: EngineStep) {
        self.events.extend(other.events);
        self.effects.extend(other.effects);
    }

    /// True when the step has neither events nor effects.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty() && self.effects.is_empty()
    }

    /// The space broadcasts, in order.
    pub fn outbound(&self) -> Vec<&Outbound> {
        self.effects
            .iter()
            .filter_map(|e| match e {
                Effect::Broadcast(o) => Some(o),
                _ => None,
            })
            .collect()
    }

    /// The key-exchange artifacts, in order.
    pub fn key_exchange(&self) -> Vec<&KeyExchange> {
        self.effects
            .iter()
            .filter_map(|e| match e {
                Effect::KeyExchange(k) => Some(k),
                _ => None,
            })
            .collect()
    }

    /// The profile effects, in order.
    pub fn profile_io(&self) -> Vec<&ProfileEffect> {
        self.effects
            .iter()
            .filter_map(|e| match e {
                Effect::Profile(p) => Some(p),
                _ => None,
            })
            .collect()
    }

    /// The file effects, in order.
    pub fn file_io(&self) -> Vec<&FileEffect> {
        self.effects
            .iter()
            .filter_map(|e| match e {
                Effect::File(f) => Some(f),
                _ => None,
            })
            .collect()
    }

    /// The media datagrams, in order.
    pub fn media(&self) -> Vec<&OutboundMedia> {
        self.effects
            .iter()
            .filter_map(|e| match e {
                Effect::Media(m) => Some(m),
                _ => None,
            })
            .collect()
    }

    /// Take the space broadcasts out of the step, leaving every other effect.
    pub fn take_outbound(&mut self) -> Vec<Outbound> {
        let mut taken = Vec::new();
        self.effects.retain(|e| match e {
            Effect::Broadcast(o) => {
                taken.push(o.clone());
                false
            }
            _ => true,
        });
        taken
    }
}

/// An opaque, already-relay-framed frame to broadcast on a space overlay.
#[derive(Clone, Debug)]
pub struct Outbound {
    pub space: SpaceId,
    /// Relay-framed bytes (a `TAG_LIVE` MLS frame or a `TAG_RELAY` control
    /// message); feed verbatim into a peer's [`Engine::handle_inbound`].
    pub frame: Vec<u8>,
    /// The id of the user-visible chat message this frame carries, if any.
    /// `Some` ONLY for a local [`Engine::send_op`], so the runner can report
    /// that message's send outcome ([`EngineEvent::MessageSent`] /
    /// [`EngineEvent::MessageSendFailed`]) back to the UI. `None` for relay,
    /// commit, profile-announce, and catch-up frames — they carry no single
    /// message whose "sending…" state the user is watching.
    pub origin: Option<MessageId>,
    /// The DIRECT CONVERSATION this frame carries, when `space` is only the
    /// shared space carrying a direct-message envelope (docs/direct-messages.md).
    /// A send outcome for `origin` belongs to this conversation, not to `space`.
    pub conversation: Option<SpaceId>,
}

impl Outbound {
    /// A broadcast frame with no user-visible origin message (relay / commit /
    /// profile-announce / catch-up).
    pub(crate) fn broadcast(space: SpaceId, frame: Vec<u8>) -> Self {
        Self {
            space,
            frame,
            origin: None,
            conversation: None,
        }
    }
}

/// Addressed key material that does not ride a space broadcast.
#[derive(Clone, Debug)]
pub enum KeyExchange {
    /// A KeyPackage we published so a peer can add us to `space`. The async
    /// runner advertises it (directory / direct send); a peer feeds `bytes` into
    /// [`Engine::add_member`].
    KeyPackage { space: SpaceId, bytes: Vec<u8> },
    /// A Welcome inviting a new member to `space`, released once our add-commit
    /// finalized. Deliver `bytes` to the invitee's [`Engine::join_from_welcome`].
    /// We do not surface the invitee id — the crypto layer does not expose it; the
    /// deliverer knows its target out of band, or passed it as the opaque `route`
    /// to [`Engine::add_member_routed`]. The route is persisted with the pending
    /// commit, so it survives a restart between staging the add and releasing the
    /// Welcome (DEFERRED.md #6c).
    Welcome {
        space: SpaceId,
        bytes: Vec<u8>,
        route: Option<PeerHint>,
        /// The sealed state bundle for the newcomer (space state + recent history
        /// it cannot decrypt), to deliver beside the Welcome and feed to
        /// [`Engine::apply_state_bundle`] after the join. `None` if it could not be
        /// built (the join still works; the newcomer just starts empty).
        state: Option<Vec<u8>>,
        /// The device key of the member this Welcome seats (read from the add's
        /// KeyPackage), so the host can keep the Welcome in a mailbox and resend
        /// it when that device asks again (DEFERRED.md #8).
        invitee: Option<harmony_core_types::SignatureKey>,
        /// The space's topic key SEALED under this Welcome's epoch (the newcomer
        /// exporter, `crypto/src/newcomer.rs`), for a Welcome delivered through a
        /// channel the newcomer does not hold privately (the relay folder). Opened
        /// by [`Engine::join_from_sealed_welcome`]. `None` if no topic key is stored
        /// or sealing failed (a direct delivery does not need it).
        newcomer_key: Option<Vec<u8>>,
    },
}

/// Opaque transport addressing for ONE peer, threaded through the engine without
/// interpretation. The engine depends on neither iroh nor `harmony-transport`, so
/// it cannot hold a `PeerAddr`; the runner encodes a `PeerAddr` into these bytes
/// when it issues a [`Engine::refresh_profile`] and decodes them back when it
/// handles the matching [`ProfileEffect`]. To the engine they are just bytes it
/// receives and echoes.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PeerHint(pub Vec<u8>);

/// Profile / avatar effects: out-of-space pulls and content-addressed blob I/O
/// the runner performs against `harmony-transport`. Distinct from [`Outbound`]
/// (space broadcast) and [`KeyExchange`] (addressed key material).
///
/// CORE INVARIANT: none of these ever carries avatar BYTES. A record carries an
/// [`AvatarRef`] (hash/size/mime); the bytes move only via [`Self::FetchAvatar`]
/// -> `fetch_blob`.
#[derive(Clone, Debug)]
pub enum ProfileEffect {
    /// Make our latest signed record answerable to profile pulls. The runner
    /// registers `answer` (opaque, engine-encoded: the record plus our account
    /// record, so a puller who shares no space with us can still verify it)
    /// under our [`IdentityId`] on the transport's profile responder. Re-emitted
    /// whenever our profile or our account changes.
    PublishOwnProfileRecord {
        identity: IdentityId,
        answer: Vec<u8>,
    },
    /// Pull `identity`'s latest record directly from `peer`. The runner fetches the
    /// opaque record bytes and feeds them into [`Engine::on_profile_record_received`].
    RequestProfileRecord {
        identity: IdentityId,
        peer: PeerHint,
    },
    /// Fetch the avatar bytes referenced by `avatar` from `provider`. The runner
    /// calls `fetch_blob` and feeds the result into [`Engine::on_avatar_fetched`]
    /// or [`Engine::on_avatar_fetch_failed`].
    FetchAvatar {
        provider: PeerHint,
        avatar: AvatarRef,
    },
}

/// File-attachment effects: on-demand blob fetches the runner performs against
/// `harmony-transport`. Distinct from [`ProfileEffect`] only so the file path is
/// self-contained. CORE INVARIANT (as for avatars): the file BYTES never propagate;
/// they move only via this fetch, keyed by [`FileRef::hash`].
#[derive(Clone, Debug)]
pub enum FileEffect {
    /// Fetch the file bytes referenced by `file` from `provider`. The runner calls
    /// `fetch_file` and feeds the result into [`Engine::on_file_fetched`] or
    /// [`Engine::on_file_fetch_failed`].
    FetchFile { provider: PeerHint, file: FileRef },
}

/// How a space's relay (depot) is doing, as the runner reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DepotStatus {
    /// The space has no relay.
    Off,
    /// Configured; the first exchange has not finished yet.
    Connecting,
    /// The last exchange with the relay succeeded.
    Ok,
    /// The relay cannot be used (unreachable, refused the login, or the folder
    /// holds files Harmony did not put there). The runner keeps retrying.
    Failing { error: String },
}

/// Events the engine surfaces up to the UI.
#[derive(Debug)]
pub enum EngineEvent {
    /// A decrypted, author-verified message was appended to the log (a peer's
    /// message OR our own local echo).
    MessageReceived(Message),
    /// THIS device just sent `message`: pushed right BEFORE the
    /// [`Self::MessageReceived`] of its local echo. A message another device of
    /// our account sent has our author too but no such event, so a host shows a
    /// "sending…" state only for what this device sends (it alone gets
    /// [`Self::MessageSent`] / [`Self::MessageSendFailed`] for it).
    SentFromHere { space: SpaceId, message: MessageId },
    /// An admitting member's state bundle was applied after we joined `space`:
    /// `count` ops we did not hold, vouched for by `from` (their original authors
    /// did not sign them; see [`Engine::apply_state_bundle`]).
    HistoryShared {
        space: SpaceId,
        from: IdentityId,
        count: usize,
    },
    /// One of OUR messages was HANDED ON (docs/sync-model.md D5): put on a live
    /// space overlay with a connected neighbour, or stored in the space's relay
    /// folder. Emitted by the RUNNER (only the transport shell knows). Clears the
    /// "sending…" state. Not yet a receipt: see [`EngineEvent::MessageDelivered`].
    MessageSent { space: SpaceId, message: MessageId },
    /// Another device in the space acknowledged holding one of OUR messages
    /// (docs/sync-model.md D5, "received"). Engine-emitted from explicit
    /// acknowledgements, at most once per message; it overrides an earlier
    /// [`EngineEvent::MessageSendFailed`] (F5). Never for a direct conversation,
    /// which sends no acknowledgements.
    MessageDelivered { space: SpaceId, message: MessageId },
    /// A device's op numbering in `space` shows ops we never got (a gap, or a
    /// tail its acknowledgement lists): the engine asked for catch-up. For
    /// diagnostics; the repair needs nothing from the host.
    GapDetected { space: SpaceId },
    /// One of OUR messages could NOT be put on a live overlay (no connected peer
    /// within the send window, or the broadcast errored). RUNNER-emitted. The UI
    /// marks it failed and offers resend/delete; the runner retains the frame so a
    /// resend re-broadcasts the SAME bytes (no new MLS generation, no duplicate id).
    MessageSendFailed {
        space: SpaceId,
        message: MessageId,
        reason: String,
    },
    /// A locally-held message was removed from the durable log (a user discarding a
    /// failed send). Engine-emitted from [`Engine::delete_message`]; the UI drops it.
    MessageDeleted { space: SpaceId, message: MessageId },
    /// This client's live connectivity to `space`'s overlay changed: `connected`
    /// is true when at least one gossip neighbour is present, false when none are.
    /// RUNNER-emitted (only the transport shell knows the mesh state); drives the
    /// per-space online/offline indicator. NOT per-member presence.
    ConnectionChanged { space: SpaceId, connected: bool },
    /// A specific member's PER-MEMBER presence on `space` changed: `online` is
    /// true when we have a fresh heartbeat from them, false when they sent a
    /// goodbye OR their last beat aged past the freshness window. Engine-emitted
    /// from an inbound [`harmony_core_types::MemberState`] (signed by `identity`'s device) or the
    /// [`Engine::tick`] staleness sweep. Drives the members-sidebar dots. Distinct
    /// from [`Self::ConnectionChanged`], which is OUR OWN overlay connectivity.
    PresenceChanged {
        space: SpaceId,
        identity: IdentityId,
        online: bool,
    },
    /// A peer on `space` advertised a wire-protocol version NEWER than ours: they
    /// run a build whose wire format this build may not fully understand (Compat-M3,
    /// DEFERRED.md #93). Engine-emitted from an inbound [`harmony_core_types::MemberState`]
    /// (signed by `identity`'s device). FLIP-ONLY, like [`Self::PresenceChanged`]
    /// /[`Self::SpeakingChanged`]: pushed only when `identity` is NEWLY detected ahead,
    /// never per beat. Drives a non-blocking "a peer is on a newer version — update"
    /// banner. A LOCAL signal — never propagated. `peer_protocol` is the version they
    /// advertised (always `> harmony_engine::PROTOCOL_VERSION`).
    PeerVersionAhead {
        space: SpaceId,
        identity: IdentityId,
        peer_protocol: u32,
    },
    /// A member's manual PRESENCE STATUS on `space` changed: their chosen
    /// [`PresenceState`] and/or `custom` free-text message. Engine-emitted from an
    /// inbound [`harmony_core_types::MemberState`] (signed by `identity`'s
    /// device). FLIP-ONLY, like [`Self::PresenceChanged`]: pushed only when the recorded
    /// `(state, custom)` actually changes (reorder-guarded by the beat's `sent_ms`),
    /// never per beat. A PRESENTATION overlay shown only while the member is online;
    /// distinct from the profile bio. The app colours the member's dot by `state`
    /// (Active/Away/Dnd) and shows `custom`. Ephemeral — never logged or relayed.
    StatusChanged {
        space: SpaceId,
        identity: IdentityId,
        state: PresenceState,
        custom: String,
    },
    /// `identity` is typing in `space`: an inbound [`harmony_core_types::TypingBeat`]
    /// (authenticated to `identity` by MLS). Pushed for EVERY beat, because each one
    /// renews the indicator; the app shows `identity` as typing for a short window
    /// after the newest beat and clears it when a message from them arrives. Senders
    /// repeat a beat at most every few seconds, so this is low-rate. Ephemeral —
    /// never logged or relayed.
    Typing {
        space: SpaceId,
        channel: harmony_core_types::ChannelId,
        identity: IdentityId,
    },
    /// A member STARTED (`sharing = true`) or STOPPED (`sharing = false`) sharing
    /// their screen on `space` (DEFERRED.md #85a). Engine-emitted when an inbound
    /// [`harmony_core_types::MemberState`] (signed by `identity`'s device) CHANGES the
    /// recorded share state, and for OUR OWN transitions from
    /// [`crate::Engine::send_screen_share`]. FLIP-ONLY: every heartbeat repeats the
    /// state, so this fires once per change, and a lost transition is corrected by the
    /// next heartbeat (a late older-stamped beat is dropped). The app drops the member's `<video>` tile
    /// at once on `false`; the video itself still rides the media plane. Ephemeral —
    /// never logged or relayed.
    ScreenShareChanged {
        space: SpaceId,
        identity: IdentityId,
        sharing: bool,
    },
    /// A member's device told us whose screen shares it is watching on `space`
    /// (a [`harmony_core_types::WatchBeat`], signed by that device): `watching_us` is
    /// whether the beat names OUR account. Emitted per beat (not flip-only) with the
    /// sender's `sent_ms`, so the runner can reorder-guard it and time out a watcher
    /// whose beats stop. The runner consumes it to decide whom to send our screen
    /// frames to; it never reaches the app. Ephemeral, never logged or relayed.
    WatchBeat {
        space: SpaceId,
        identity: IdentityId,
        device: DeviceId,
        watching_us: bool,
        sent_ms: u64,
    },
    /// A member's device told us where to dial it for call media on `space` (a
    /// [`harmony_core_types::MediaReach`], signed by that device). Emitted per beat;
    /// the runner consumes it (dials a call device it has no media connection to)
    /// and never forwards it to the app. Ephemeral, never logged or relayed.
    MediaReach {
        space: SpaceId,
        identity: IdentityId,
        device: DeviceId,
        reach: harmony_core_types::MediaReach,
    },
    /// The members currently watching OUR screen share on `space` changed (sorted
    /// accounts; empty once nobody watches). RUNNER-emitted and LOCAL, like
    /// [`Self::SpeakingChanged`]: the sharer's own tile shows how many watch.
    ShareWatchers {
        space: SpaceId,
        watchers: Vec<IdentityId>,
    },
    /// What the person has read in `channel` of `space` changed on another of
    /// their devices (rule R17): its badges should be counted again
    /// (`RunnerHandle::unread_lines`). RUNNER-emitted.
    ReadMarkChanged {
        space: SpaceId,
        channel: harmony_core_types::ChannelId,
    },
    /// The person's settings as their devices agree on them (rule R17): each
    /// key's newest entry in the note to self (cleared ones included), less any
    /// this device is still writing. `synced` = this account has another device
    /// and a note to self to share them through, so the app should write every
    /// setting the list lacks. Sent at start and on every change. RUNNER-emitted.
    PersonalSettings {
        entries: Vec<harmony_core_types::PersonalEntry>,
        synced: bool,
    },
    /// We founded or joined `space` (it is now active).
    SpaceJoined(SpaceId),
    /// We LEFT `space`: all local state for it (membership, history, relay
    /// buffers/marks, learned peers) has been purged. The UI drops it. Other
    /// members learn of it only from the `Leave` the host sent first with
    /// `Engine::announce_leave` (DEFERRED.md #35).
    SpaceLeft(SpaceId),
    /// Another device of OUR account left `space` (its `Leave` arrived here).
    /// Leaving is per account, so the host should leave `space` on this device
    /// too, WITHOUT sending another `Leave`.
    AccountLeftSpace(SpaceId),
    /// A commit by `by` removed THIS device from `space` (a kick, a ban, or a
    /// revocation of this device). The group can no longer send or read, so the
    /// host should leave `space` quietly (no `Leave`: we have no leaf to send it
    /// from) and tell the person. Emitted once, in place of `MembershipChanged`.
    /// `by` is `None` when the removal was found at startup
    /// ([`crate::Engine::removed_spaces`]), where the remover is not known.
    RemovedFromSpace {
        space: SpaceId,
        by: Option<IdentityId>,
    },
    /// A foreign membership/self-update commit was applied; membership changed.
    MembershipChanged { space: SpaceId },
    /// `space`'s context (name, description, icon, invites, approvals) is now
    /// `context`: after we create or join a space, and after any commit changes it.
    SpaceContextChanged {
        space: SpaceId,
        /// Boxed: a context is far larger than any other event.
        context: Box<harmony_core_types::SpaceContext>,
    },
    /// RUNNER-emitted: the health of `space`'s relay (its depot, `docs/relay.md`),
    /// on every CHANGE (flip-only, like `SyncStateChanged`).
    DepotStatusChanged { space: SpaceId, status: DepotStatus },
    /// `space` was DELETED by its owner (DEFERRED.md #119): emitted once, when we
    /// first apply the deleting commit (or create the deletion ourselves). Its
    /// history is already erased from our log. The space stays joined, HIDDEN,
    /// for a while so we keep relaying the deletion to members who were offline;
    /// the host then forgets it ([`crate::Engine::deleted_spaces`]).
    SpaceDeleted {
        space: SpaceId,
        deletion: harmony_core_types::SpaceDeletion,
    },
    /// RUNNER-emitted: a member refused our request to join `space` (DEFERRED.md
    /// #117). For `Unknown` the join keeps asking (a contact may not have seen
    /// the invite yet), once per refusal. Any other reason is reported only once
    /// EVERY contact of the join has refused, and the join then stops.
    JoinRefused {
        space: SpaceId,
        reason: harmony_core_types::InviteRefusal,
    },
    /// RUNNER-emitted: our request to join `space` waits for a member's approval
    /// (the invite is in approval mode). The join keeps asking; once approved,
    /// the next ask is admitted.
    JoinAwaitingApproval { space: SpaceId },
    /// A locally-issued commit was finalized (won its epoch / settled uncontested)
    /// and merged.
    CommitFinalized { space: SpaceId },
    /// A locally-issued commit LOST its epoch and was rolled back. The `intent`
    /// is returned so the host MAY re-originate it on the new epoch; the engine
    /// never auto-retries (see CLAUDE.md "rollback != intent").
    CommitRejected {
        space: SpaceId,
        intent: CommitIntent,
    },
    /// An inbound frame's CLEARTEXT epoch is AHEAD of our local epoch: we missed a
    /// commit and are stranded on a stale epoch. NOT a stale/wrong-epoch drop — the
    /// engine has flagged this so the host pulls the gap (the runner routes a
    /// catch-up request over the reliable direct space). Rate-limited so a burst
    /// of future-epoch frames does not spam catch-up.
    BehindDetected {
        space: SpaceId,
        /// The epoch the incoming frame was produced at; we must reach at least it.
        target_epoch: u64,
    },
    /// `space`'s MLS epoch is (or is no longer) IN FLUX: `syncing` is true while a
    /// membership commit / self-update is propagating and we are not yet converged —
    /// either our OWN commit is pending OR we have witnessed an inbound frame at a
    /// higher epoch than ours (we are behind, catch-up in flight). During this window
    /// a chat send is DEFERRED (queued + flushed at the converged epoch — see
    /// [`Engine::dispatch_send`]) rather than encrypted to a soon-superseded epoch and
    /// silently dropped by ahead peers. Like [`Self::SpeakingChanged`], emitted ONLY on
    /// a FLIP (never per frame), so it cannot flood the event stream. Drives the
    /// composer's non-blocking "Syncing…" indicator (the user keeps typing; sends ride
    /// the existing "sending…" path and deliver once converged). A LOCAL, derived
    /// signal — never propagated.
    /// `own_change` is true when the ONLY reason is our own pending commit (we
    /// changed a setting, a role or the membership and it waits out the settle
    /// window), so the app can say so instead of "catching up". Emitted again when
    /// that flag alone flips.
    SyncStateChanged {
        space: SpaceId,
        syncing: bool,
        own_change: bool,
    },
    /// A frame was authenticated by MLS but its self-declared author did not match
    /// the authenticated sender; it was dropped (not stored, not buffered).
    Dropped { space: SpaceId, reason: String },
    /// A direct conversation or request appeared or changed (docs/direct-messages.md).
    DirectChanged(crate::DirectSummary),
    /// A direct conversation or request is gone from this device (deleted,
    /// blocked, expired, or superseded by the other side's request).
    DirectRemoved { conversation: SpaceId },
    /// One of our messages in `conversation` waits because no shared space can
    /// carry it now ("Waiting for a shared space"); it goes when one can.
    DirectWaiting {
        conversation: SpaceId,
        message: MessageId,
    },
    /// A verified, newer [`ProfileRecord`] for `identity` was accepted into the
    /// profile cache (last-writer-wins). Carries the display fields so the UI can
    /// update its name/colour map without re-reading the store. Emitted for our
    /// OWN profile on [`Engine::set_profile`] too, so the local view stays in sync.
    /// An account's state changed (identity v2): a device was certified or revoked,
    /// or its root key rotated. `identity` may be our own account. `revoked` lists
    /// device keys that stopped being valid; the UI refreshes its device lists.
    AccountChanged {
        identity: IdentityId,
        rotated: bool,
        revoked: Vec<SignatureKey>,
    },
    /// Two incompatible histories of `identity`'s account were seen: someone holds
    /// its recovery phrase. The lowest-hash branch was kept; surface a loud warning.
    AccountForked { identity: IdentityId },
    /// THIS device was revoked (or retired by a recovery rotation) by another of
    /// our devices. The host should sign out and wipe local state.
    DeviceSignedOut,
    ProfileUpdated {
        identity: IdentityId,
        display_name: String,
        color: String,
        status: String,
    },
    /// The avatar bytes referenced by an accepted profile are now available locally
    /// (fetched and verified: BLAKE3 == ref hash, length == ref size). The UI can
    /// now render `identity`'s avatar from the blob store by `hash`. Distinct from
    /// [`Self::ProfileUpdated`], which fires when the RECORD (and its [`AvatarRef`])
    /// is accepted — the bytes may still be pending a fetch at that point.
    AvatarUpdated {
        identity: IdentityId,
        hash: [u8; 32],
    },
    /// The file bytes for `hash` are now available locally (fetched + verified:
    /// BLAKE3 == the [`FileRef`] hash). The UI can now render/download the
    /// attachment of any post referencing `hash`. The engine
    /// never holds the bytes — the UI reads them from the blob store by hash.
    FileAvailable { hash: [u8; 32] },
    /// A file fetch for `hash` has received `received` of `total` bytes so far
    /// (DEFERRED.md #24). RUNNER-emitted (the engine never sees transport progress),
    /// like [`Self::SpeakingChanged`]; throttled at the source to a few per second,
    /// plus the final report. `received` counts only bytes pulled in this fetch, so a
    /// resumed fetch can finish below `total`; [`Self::FileAvailable`] is the
    /// authoritative "done".
    FileProgress {
        hash: [u8; 32],
        received: u64,
        total: u64,
    },
    /// A file fetch for `hash` could not be completed (provider unreachable — the
    /// sender is likely offline — timed out, or the bytes failed verification). A
    /// SOFT signal: the UI clears the in-flight "downloading" state and offers a
    /// retry. NOT a hard error; the cached metadata/placeholder is unchanged.
    FileUnavailable { hash: [u8; 32], reason: String },
    /// An out-of-band profile-record pull for `identity` could not be fulfilled
    /// (the provider was unreachable, or held no record). RUNNER-emitted (the
    /// engine core never originates it): a SOFT signal so a profile card can show a
    /// "couldn't refresh" affordance while keeping its cached view. NOT a hard
    /// error — the cached profile is unchanged.
    ProfileRefreshFailed {
        identity: IdentityId,
        reason: String,
    },
    /// A decrypted, fully reassembled MEDIA frame from `sender` on `space` — the
    /// media-plane analogue of [`Self::MessageReceived`]. `payload` is the opaque
    /// encoded media (Opus / screen codec) the shell decodes and renders; the engine
    /// never interprets it. Surfaced by [`Engine::handle_media_inbound`] (a screen
    /// frame, released immediately) or [`Engine::tick`] (a voice frame whose jitter
    /// playout instant arrived).
    MediaFrame {
        space: SpaceId,
        /// The sending account.
        sender: IdentityId,
        /// The sending device (each device is its own decoder stream).
        device: DeviceId,
        track: TrackId,
        frame_seq: u32,
        keyframe: bool,
        payload: Vec<u8>,
    },
    /// A voice gap on `space` from `sender`: `missing_seq` never arrived before its
    /// playout instant. The shell MAY run packet-loss concealment for that slot;
    /// playout continues with later frames. Surfaced from the jitter buffer via
    /// [`Engine::tick`] / [`Engine::handle_media_inbound`].
    MediaLoss {
        space: SpaceId,
        sender: IdentityId,
        device: DeviceId,
        track: TrackId,
        missing_seq: u32,
    },
    /// A call participant's ACTIVE-SPEAKER state on `space` flipped: `speaking` is
    /// true when `identity`'s decoded voice crossed the energy threshold, false after
    /// a short hold window of silence. RUNNER-emitted from the playback mix pump — the
    /// engine never sees PCM, so this is computed shell-side on the PRE-gain decoded
    /// frame (it reflects whether they are really talking, independent of the local
    /// listener's per-user volume). Emitted ONLY on a flip (debounced), never per tick,
    /// so it cannot flood the event stream. Drives the call UI's speaking indicator.
    SpeakingChanged {
        space: SpaceId,
        identity: IdentityId,
        speaking: bool,
    },
    /// The estimated round-trip time to a call participant `identity` on `space`,
    /// in milliseconds. RUNNER-emitted from iroh's per-peer media-connection RTT — the
    /// engine never sees transport RTT, so (like [`Self::SpeakingChanged`] /
    /// [`Self::PeerVersionAhead`]) this is a shell-side event the engine core never
    /// originates. CALL-SCOPED: it is read off the media connection that exists ONLY
    /// during a call, so no ping is shown for message-plane-only (non-call) members.
    /// Emitted PERIODICALLY (a ~2 s poll), NOT on change — the value drifts every
    /// sample, and the call UI re-renders cheaply. Drives a small per-participant ping
    /// label. A LOCAL, derived signal — never propagated.
    PeerRtt {
        space: SpaceId,
        identity: IdentityId,
        rtt_ms: u32,
    },
    /// A decrypted SCREEN-share frame from `sender` on `space` — the screen-plane
    /// analogue of a voice [`Self::MediaFrame`], but RUNNER-EMITTED: the runner
    /// translates the inbound screen-track [`Self::MediaFrame`] into this so the GUI
    /// gets a clean, screen-specific event (and the heavy bytes move ONCE, not cloned
    /// into both a raw `MediaFrame` and this). `data` is a self-contained fragmented-MP4
    /// segment (`ftyp+moov+moof+mdat`, all-intra H.264) ready to `appendBuffer` straight
    /// to a `<video>`'s `SourceBuffer` (the webview decodes it; nothing in Rust does).
    /// The engine never interprets these bytes — like [`Self::SpeakingChanged`], this is
    /// a shell-side event the engine core never originates. `keyframe` is always true in
    /// M1 (every screen frame is independently decodable).
    ScreenFrame {
        space: SpaceId,
        sender: IdentityId,
        frame_seq: u32,
        keyframe: bool,
        data: Vec<u8>,
    },
    /// OUR screen share on `space` ended by itself: the shared window was closed or its
    /// display disconnected, so the runner stopped the share (and told the viewers, which
    /// also yields our own [`Self::ScreenShareChanged`]). RUNNER-emitted and LOCAL, like
    /// [`Self::SpeakingChanged`]; lets the app flip its Share button back and say why.
    ScreenShareEnded { space: SpaceId },
    /// OUR call on `space` ended on THIS device because another device of our account
    /// logged a newer join, in this room or another (an account is in a call on ONE
    /// device, `call::call_takeover`). RUNNER-emitted and LOCAL, like [`Self::ScreenShareEnded`]; lets the
    /// app clear its call controls and say why.
    CallMovedToAnotherDevice { space: SpaceId },
    /// A membership change on `space` (an add, removal or key update) was refused
    /// because its commit or Welcome would not fit its carrier
    /// ([`EngineError::CommitTooLarge`]): the space has outgrown what one change can
    /// carry. RUNNER-emitted and LOCAL, for a change the runner issued on its own
    /// (a queued join request), so the person learns why nobody new can join.
    MembershipChangeTooLarge {
        space: SpaceId,
        /// `"commit"` or `"welcome"`.
        what: &'static str,
        len: usize,
        max: usize,
    },
    /// We are the designated member to remove revoked or departed devices from
    /// `space`, but the removal commit would not fit its carrier
    /// ([`EngineError::CommitTooLarge`]), so it was not sent. This is a
    /// CONFIDENTIALITY problem, not just a failed change: until they are removed,
    /// those devices still hold the epoch secrets and can DECRYPT new traffic
    /// (their own frames are dropped). Retried on the next epoch change. The add
    /// guard keeps rosters below the size where this can happen, so it should
    /// never fire; the app shows it loudly if it does (DEFERRED.md #108).
    RevokedDevicesNotRemoved {
        space: SpaceId,
        /// How many devices are still seated.
        devices: usize,
        len: usize,
        max: usize,
    },
    /// A non-fatal anomaly (a frame for an un-joined space, a stale commit, an
    /// undecryptable replayed frame). Surfaced rather than silently swallowed.
    Warning(String),
}

/// What a locally-issued, still-pending commit was FOR. Returned in
/// [`EngineEvent::CommitRejected`] so the host can choose to re-originate.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CommitIntent {
    /// Add the member described by these published KeyPackage bytes.
    AddMember { key_package: Vec<u8> },
    /// Remove the member with this identity.
    RemoveMember { identity: IdentityId },
    /// Rotate our own leaf key.
    SelfUpdate,
    /// Remove these revoked device leaves (identity v2).
    RemoveDevices { device_keys: Vec<SignatureKey> },
    /// Change the space context (applied to the context as it is at staging, so
    /// re-originating it after a lost epoch keeps the winner's change).
    UpdateContext {
        edit: harmony_core_types::ContextEdit,
    },
}

/// Typed engine errors, wrapping the source errors of every layer it drives.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("persistence error: {0}")]
    Store(#[from] StoreError),
    #[error("commit-conflict resolution failed: {0}")]
    Resolver(#[from] RelayError),
    #[error("media key bridge error: {0}")]
    MediaKeys(#[from] MediaKeysError),
    #[error("media plane error: {0}")]
    MediaCore(#[from] MediaCoreError),
    #[error(
        "media call keys are stale for channel {0:?}: the media epoch lags the MLS \
         epoch and could not be refreshed; refused to encrypt on a superseded epoch"
    )]
    MediaKeysStale(SpaceId),
    /// A watching beat may name at most
    /// [`MAX_WATCHED_SHARES`](harmony_core_types::MAX_WATCHED_SHARES) sharers.
    #[error("cannot watch {0} screen shares at once")]
    TooManyWatched(usize),
    /// A media address beat over its caps
    /// ([`MediaReach::is_valid`](harmony_core_types::MediaReach::is_valid)).
    #[error("media address beat over its caps")]
    InvalidReach,
    #[error("store-and-forward error: {0}")]
    StoreForward(#[from] StoreForwardError),
    #[error("transport frame error: {0}")]
    Wire(#[from] WireError),
    #[error("message serialization error: {0}")]
    Serialization(String),
    #[error("keystore error: {0}")]
    Identity(#[from] IdentityError),
    #[error("account error: {0}")]
    Account(#[from] AccountError),
    /// The device is not a valid device of a space member's account (revoked,
    /// retired by a rotation, or never certified).
    #[error("device is not valid for its account")]
    DeviceNotValid,
    #[error("invalid custom status: {0}")]
    Status(#[from] StatusError),
    /// The op failed the per-kind validation table ([`Content::validate`]).
    ///
    /// [`Content::validate`]: harmony_core_types::Content::validate
    #[error("invalid message: {0}")]
    InvalidContent(#[from] ContentError),
    #[error(
        "message content is too large to broadcast inline: {len} bytes exceeds the \
         {max}-byte gossip-frame cap; send it as a file attachment instead (#7)"
    )]
    MessageTooLarge { len: usize, max: usize },
    #[error(
        "refused to wire-send a decode-only Content::Unknown (framed content kind {0}); \
         it is a LOCAL placeholder produced when decoding an unsupported framed message, \
         never re-transmitted"
    )]
    UnsendableContent(u32),
    /// An edit or delete named a message that cannot be revised: it is not in our
    /// log (or has expired), it is someone else's, or its kind cannot be edited.
    /// A pin, vote or thread reply names a target that does not fit it: missing,
    /// not a post, not a poll, an option it lacks, or a thread reply as a root.
    #[error("cannot {action}: {reason}")]
    BadTarget {
        /// `"pin"`, `"vote"` or `"reply in a thread"`.
        action: &'static str,
        reason: &'static str,
    },
    #[error("cannot {action} that message: {reason}")]
    NotRevisable {
        /// `"edit"` or `"delete"`.
        action: &'static str,
        reason: &'static str,
    },
    /// Our roles in the space do not allow sending this op.
    #[error("you do not have permission to do that in this space")]
    NotPermitted {
        /// What sending it needs ([`harmony_core_types::permission_for`]).
        needed: harmony_core_types::Permissions,
    },
    /// A call join named a channel that is not a voice channel of the space
    /// (calls live only in voice channels).
    #[error("calls happen only in voice channels")]
    NotAVoiceChannel(harmony_core_types::ChannelId),
    /// The owner of a space that has other members tried to leave it.
    #[error(
        "you own this space: make someone else the owner, or delete the space, before you leave"
    )]
    OwnerMustTransfer,
    /// The space was deleted by its owner (DEFERRED.md #119): nothing more can be
    /// sent to it, and it admits nobody.
    #[error("this space was deleted")]
    SpaceDeleted(SpaceId),
    /// A deletion notice was refused or could not be made (logic review L10).
    #[error("deletion notice: {0}")]
    DeletionNotice(String),
    #[error("invalid profile: {0}")]
    InvalidProfile(String),
    #[error("not joined to channel {0:?}")]
    NotJoined(SpaceId),
    #[error("already have channel {0:?}")]
    AlreadyJoined(SpaceId),
    /// A space name, description, invite or other context change that breaks a
    /// limit ([`harmony_core_types::SpaceContext::validate`]).
    #[error("invalid space settings: {0}")]
    InvalidSpaceContext(String),
    /// The space carries no context this build can read.
    #[error("space {0:?} has no readable context")]
    NoSpaceContext(SpaceId),
    /// The space's settings hold something a newer Harmony added. This build
    /// shows what it can read but never rewrites them, so nothing it does not
    /// know is lost (logic review L4).
    #[error("this space uses settings from a newer version of Harmony: update to change them")]
    ContextNeedsUpdate(SpaceId),
    #[error("no pending key package for channel {0:?}")]
    NotJoining(SpaceId),
    /// A relay Welcome's topic key does not match the invite's check: the
    /// Welcome is for a group someone else made, not the invited space
    /// (docs/relay.md §8).
    #[error("this welcome is not for the space the invite names: {0:?}")]
    NotTheInvitedSpace(SpaceId),
    #[error("a commit is already in flight for channel {0:?}; finalize or resolve it first")]
    CommitInFlight(SpaceId),
    /// A commit (or the Welcome of an add) came out bigger than its carrier can
    /// send, so it was rolled back rather than finalized where nobody could follow.
    /// The space is too large for this membership change as currently encoded.
    #[error(
        "the {what} for space {space:?} is {len} bytes, over the {max}-byte carrier \
         limit; it was rolled back (the space is too large for this change)"
    )]
    CommitTooLarge {
        space: SpaceId,
        /// `"commit"` or `"welcome"`.
        what: &'static str,
        len: usize,
        max: usize,
    },
    #[error("engine state inconsistency: {0}")]
    Inconsistent(&'static str),
    /// A relay-control message named a different space than the one it
    /// arrived on (the gossip topic, or the direct envelope's space). Serving
    /// or applying it would cross spaces, so it is dropped.
    #[error("catch-up message for channel {named:?} arrived on channel {carrier:?}")]
    CatchUpSpaceMismatch {
        /// The space the frame arrived on.
        carrier: SpaceId,
        /// The space the relay message names.
        named: SpaceId,
    },
    /// A frame handed to a direct catch-up entry point was not the kind it
    /// expects ([`Engine::answer_catch_up`] takes a request,
    /// [`Engine::apply_catch_up`] a batch).
    #[error("expected a {0} frame")]
    UnexpectedFrame(&'static str),
    /// Not a direct conversation (or not in the state the call needs).
    #[error("{0:?} is not a direct conversation in that state")]
    NotDirect(SpaceId),
    /// There is already a conversation with that person.
    #[error("there is already a conversation: {0:?}")]
    DirectExists(SpaceId),
    /// No space we share with that person lets us message them.
    #[error("no shared space lets you message {0:?}")]
    NoSharedSpace(IdentityId),
    /// The request already carries as many messages as it may.
    #[error("wait until they accept: a request carries at most a few short messages")]
    DirectRequestFull,
    /// That kind of content has no place in a direct conversation.
    #[error("that cannot be sent in a direct conversation")]
    NotInDirect,
}

/// One page of a channel's feed ([`Engine::history_page`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HistoryPage {
    /// The page's feed lines and the ops that target them, in `(logical, id)`
    /// order.
    pub messages: Vec<Message>,
    /// Whether the channel has older lines than this page holds.
    pub more: bool,
    /// The posts that the page's replies quote but that are NOT in the page
    /// (older, or in another channel), so a view can show the quote without
    /// loading those posts as lines of its own. A deleted target is absent (its
    /// row is erased), which a view shows as a deleted quote.
    pub reply_targets: Vec<Message>,
}

/// The result of [`Engine::apply_catch_up`] (a batch received over the direct
/// space).
#[derive(Debug, Default)]
pub struct CatchUpApplied {
    /// Effects of replaying the batch's frames, handled like any other step
    /// (events to surface, frames to broadcast).
    pub step: EngineStep,
    /// When the responder has more past this window, the relay-framed catch-up
    /// request to send BACK TO THAT SAME PEER over the direct space, so a
    /// far-behind peer pulls window by window (DEFERRED.md #103). `None` when the
    /// batch finished the catch-up or made no progress.
    pub follow_up: Option<Vec<u8>>,
}
