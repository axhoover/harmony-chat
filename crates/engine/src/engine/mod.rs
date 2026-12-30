//! The `Engine` itself: the sans-io state machine, its per-space state, the
//! SFrame call-key derivation, and the inbound/outbound payload helpers.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use harmony_account::{AccountRecord, AccountState, DeviceStatus, MergeOutcome};
use harmony_core_types::{
    validate_status_custom, AccountAnnounce, AppPayload, AvatarRef, CallEvent, ChannelChange,
    ChannelId, Content, DeviceId, EmojiChange, FileRef, IdentityId, MediaReach, MemberState,
    Message, MessageId, PinChange, PolicyChange, Post, PresenceState, ProfileRecord, Reaction,
    SendTime, Signal, SignatureKey, SpaceId, TypingBeat, Vote, WatchBeat,
    MAX_MESSAGE_CONTENT_BYTES, MAX_WATCHED_SHARES,
};
use harmony_crypto::{
    device_in_key_package, frame_meta, signer_from_device, CryptoError, DeviceCredential,
    DeviceSigner, Incoming, PendingMember, SpaceGroup, VerifiedDevice,
};
use harmony_identity::{verify_profile, Keystore};
// The MLS-exporter -> SFrame `base_key` bridge (`harmony-media-keys`) + the real
// SFrame AEAD (`harmony-media-sframe`) + the sans-io media plane
// (`harmony-media-core`). The engine derives each epoch's `base_key` into an
// engine-owned `SframeProtector`, injects it into a per-space `MediaEngine`, and
// frames/routes opaque media datagrams as `Effect::Media` effects.
// `CipherSuite` is re-exported below for `EngineConfig`.
use harmony_media_core::{MediaConfig, MediaEngine, MediaEvent, TrackId, TrackKind};
use harmony_media_keys::{derive_base_key, mls_kid, MlsBaseKeyProvider, MlsEpochExporter};
use harmony_media_sframe::{CipherSuite, Kid, SframeProtector};
use harmony_ordering::LamportClock;
use harmony_relay::{
    decode_frame, frame_live, frame_relay, frame_signal, resolve_epoch, winner, CommitId,
    FrameKind, FrameTag, InboundFrame, OpRef, Outcome, Relay, RelayInstance, RelayMsg,
};
use harmony_store::{
    AccountStore, ForkPointStore, GroupStateStore, GroupStateWrite, MediaCounterStore,
    MembershipSlot, MembershipStore, MessageLog, OpLinkStore, ProfileStore, RelayMarkStore,
    SentOpStore, SpacePeerStore, SpaceTopicStore, WriteBatch,
};
use serde::{Deserialize, Serialize};

use crate::config::EngineConfig;
use crate::types::{
    CatchUpApplied, CommitIntent, EngineError, EngineEvent, EngineStep, FileEffect, HistoryPage,
    KeyExchange, Outbound, PeerHint, ProfileEffect,
};

/// Every durable store the engine is generic over (a trait alias with a blanket
/// impl, so any type implementing all of them qualifies).
pub trait EngineStore:
    MessageLog
    + GroupStateStore
    + RelayMarkStore
    + MediaCounterStore
    + ProfileStore
    + AccountStore
    + SpacePeerStore
    + SpaceTopicStore
    + MembershipStore
    + OpLinkStore
    + SentOpStore
    + ForkPointStore
    + WriteBatch
{
}
impl<S> EngineStore for S where
    S: MessageLog
        + GroupStateStore
        + RelayMarkStore
        + MediaCounterStore
        + ProfileStore
        + AccountStore
        + SpacePeerStore
        + SpaceTopicStore
        + MembershipStore
        + SentOpStore
        + OpLinkStore
        + ForkPointStore
        + WriteBatch
{
}

/// Minimum gap (ms) between re-issuing a catch-up for the SAME behind-epoch on a
/// space. Behind-detection escalates immediately to a HIGHER target epoch, but a
/// repeat at the same gap is suppressed until this cools down — so a burst of
/// future-epoch frames (or a catch-up still in flight) does not spam requests. The
/// runner additionally fires its own spaced attempts per request; this only bounds
/// how often the ENGINE re-flags the same gap.
const BEHIND_REQUEST_COOLDOWN_MS: u64 = 5_000;

/// How many epochs AHEAD of our CURRENT epoch a witnessed cleartext epoch may be
/// before we still TRUST it as a "we are behind" signal (SECURITY engine-1). The
/// cleartext framing epoch is UNAUTHENTICATED, so a malicious peer can stamp any
/// value (e.g. `u64::MAX`). Under the single-concurrent-commit invariant
/// (DEFERRED.md #5) a genuine gap grows by exactly one epoch per resolved commit,
/// so a real behind-frame is at most a few epochs ahead; a witnessed epoch MORE
/// than this many ahead of ours is treated as crafted/unreachable and IGNORED for
/// `is_behind` / deferral / the syncing UI, so it can neither stall our sends nor
/// pin the composer. This BOUND — not the (publicly-satisfiable) group-id sanity
/// filter — is the real defense against an injected high cleartext epoch. A
/// generous-but-finite safety margin, NOT a catch-up SLA: a genuinely larger gap
/// still recovers via the (deliberately unbounded) catch-up trigger; it simply
/// stops DEFERRING beyond this many epochs (the message is still locally logged).
const EPOCH_BEHIND_LOOKAHEAD: u64 = 16;

/// DoS bound on a passive peer's same-epoch foreign-commit settle buffer (HIGH-1):
/// the max distinct commits buffered before the window resolves. We buffer on an
/// UNAUTHENTICATED cleartext peek ([`frame_meta`]), so a non-member can inject
/// commit-shaped frames; when the buffer is full we keep only the LOWEST-hash
/// commits (evicting the current max), so a flood of high-hash forged commits can
/// never push out the genuine low-hash winner. Under the single-concurrent-commit
/// invariant (DEFERRED.md #5) only TWO authentic competitors ever exist, so 32 is
/// generous headroom. Even if the true winner were somehow evicted, the worst case
/// is "apply nothing → stay behind → heal via catch-up" — never applying a
/// non-winning AUTHENTIC commit (see [`Engine::resolve_passive_settle`]).
const MAX_FOREIGN_SETTLE_COMMITS: usize = 32;

/// How long (ms) after a member's last liveness signal (a presence beat OR a
/// recent chat message) we keep treating them as online. Must exceed the runner's
/// ~5-minute heartbeat cadence with slack for a dropped beat, so a member who is
/// merely quiet (not gone) does not flap offline. A member who sends an explicit
/// goodbye goes offline immediately, independent of this.
const PRESENCE_STALE_MS: u64 = 11 * 60_000;

/// How recent (ms) an inbound chat message's wall-clock stamp must be for it to
/// count as a liveness signal that marks its sender online. A redelivered or
/// catch-up message older than this updates presence for nobody (the sender may be
/// long gone); only fresh traffic implies the sender is here now.
const RECENT_MESSAGE_MS: u64 = 5 * 60_000;

/// How far each epoch raises the largest Lamport time an op may carry
/// ([`logical_cap`]). An honest clock moves one step per op seen or sent, so no
/// space comes near 2^32 ops in one epoch.
pub const LOGICAL_PER_EPOCH: u64 = 1 << 32;

/// The largest Lamport time an op sent in `epoch` may carry (docs/trust-model.md
/// F8, logic review L1): `(epoch + 1) * 2^32`, saturating.
///
/// An op stamped beyond the cap of the epoch it was SENT in is dropped on receipt
/// (live, catch-up, relay or history bundle) and never observed. The rule depends
/// only on the op and the agreed epoch, so every member accepts and drops the same
/// ops whatever it saw before. A member who stamps an op AT the cap pins clocks
/// there only until the next commit: our own send past the cap waits and stages a
/// self-update ([`Engine::dispatch_send`]), whose epoch raises the cap again. Each
/// space keeps its own clock, so one space's ops never push another's past its cap.
pub const fn logical_cap(epoch: u64) -> u64 {
    epoch.saturating_add(1).saturating_mul(LOGICAL_PER_EPOCH)
}

/// This build's wire-protocol generation — the value advertised in every
/// [`MemberState`] beat and compared against inbound ones to detect skew
/// (Compat-M3, DEFERRED.md #93). A peer that advertises a version GREATER than this
/// is on a newer wire we may not fully understand, so we surface a flip-only
/// [`EngineEvent::PeerVersionAhead`] and the UI prompts the user to update.
///
/// BUMP THIS ON EVERY WIRE-FORMAT CHANGE (a new `AppEnvelope` kind, a new
/// `content_kinds` entry, any change to an existing wire struct). History: 2 was the
/// kind-tagged envelope; 3 manual status; 4 keyed space topics (#105); 5 custom emoji
/// (#90); 6 the screen-share beat (#85a); 7 the post-quantum suites; 8 edit/delete and
/// typing; 9 identity v2. 10 is the single chat path (frame version 3): every logged
/// message is a `(content_kind, content_body)` pair, and the message id, author and
/// space are derived by the receiver instead of carried on the wire. 11 moved the
/// ephemeral beats (presence, version, status, screen share, typing) off the MLS
/// application ratchet onto the signal lane (`TAG_SIGNAL`). 12 replaced the text, file,
/// mention and reply content kinds with one `Post` and renumbered the registry. 13
/// merged the presence, version, status and screen-share beats into one `MemberState`
/// signal (kind 5; kinds 0 to 3 retired). 14 made a group a SPACE with channels inside
/// it: `Post` carries its channel, `TypingBeat` names one, and the `CHANNEL` content
/// kind (7) creates, renames and deletes channels.
/// 15 added the `Leave` content kind (6, DEFERRED.md #35).
/// 16 made every signature hybrid Ed25519 + ML-DSA-44 (`harmony-sig`): MLS leaves,
/// signals, account logs, device certs, revocations, profiles and attestation
/// (DEFERRED.md #107).
/// 17 sends a newcomer the admitter's sealed STATE BUNDLE (space state + recent
/// history) beside the Welcome; adds pins (`PIN` = 9), poll votes (`VOTE` = 10), the
/// `thread` and `poll` fields of `Post`, and channel topics and arrangement
/// (`ChannelChange::{Topic, Arrange}`).
/// 18 (invites v2, DEFERRED.md #117): 32-byte random `SpaceId`s (topic domain v3), the
/// space context in MLS group-context extension 0xF0A1, and the `ADMISSION` content
/// kind (8).
/// 19 (roles, DEFERRED.md #118): the role table in the space context's `roles` slot,
/// permission checks on every logged op, every member checking whom a commit adds
/// or removes, the `MODERATE` content kind (12) and `ChannelChange::Private`.
/// 20: a call per channel (`CallEvent::{JoinIn, LeaveIn}` inside the `CALL` body).
/// 21: `SpaceContext::deleted` (the owner deletes a space for everyone, DEFERRED.md
/// #119).
/// 22: the space context's `depot` slot (an always-on WebDAV relay, `docs/relay.md`).
/// 23: bans (`SpaceContext::banned`, `ContextEdit::{Ban, Unban}`,
/// `InviteRefusal::Banned`, the `BAN_MEMBERS` permission bit) and calls only in
/// voice channels (`CallEvent` is `Join(ChannelId)` / `Leave(ChannelId)`; the
/// `#general` room is gone).
/// 24: joins through the relay folder (`docs/relay.md` §8): per-invite join folders
/// (`harmony_depot::join`), the topic key sealed for a newcomer under the Welcome
/// epoch's exporter (`crypto/src/newcomer.rs`), and invite links (version 3) that
/// may carry the relay link and always carry a check on the topic key.
/// 25: files through the relay (`docs/relay.md` §9): `DepotConfig::{media_mb,
/// media_file_mb}` in the space context, the sealed file buffer
/// (`harmony_depot::media`) and the held-files list in every ack file.
/// 26: direct messages (`docs/direct-messages.md`): `TAG_DIRECT` envelopes carried
/// through shared spaces, the `direct` flag on a buffered catch-up frame,
/// `SpaceContext::direct` and the `SEND_DIRECT_MESSAGES` permission.
/// 27: the watching signal (`signal_kinds::WATCHING`, [`WatchBeat`]): a sharer sends
/// its screen frames only to the devices that say they watch it, so a peer that
/// never sends the beat sees no share.
/// 28: the logic review (2026-12-25): an op is dropped above the cap of the epoch it
/// was sent in ([`logical_cap`], each space its own clock), a commit that removes an
/// account's last leaf drops its roles, ownership goes only to a seated account,
/// and `SpaceContext::parent` ties a private channel to its parent.
/// 29: the media address signal (`signal_kinds::REACH`, [`MediaReach`]): a call
/// member says where to dial its device, so call members the overlay does not link
/// still hear each other; and `Content::Personal`, a person's own entries (the
/// spaces their devices follow) logged in their note to self.
/// 30: per-device op numbering and explicit acknowledgements (docs/sync-model.md
/// D4, D5): every chat op travels as a `KIND_OP` frame carrying its sender
/// device's sequence number, and devices say what they hold with the ack signal
/// (`signal_kinds::ACK`, [`AckBeat`]); buffers prune by those acks, never by what
/// a device sent (F2b).
/// 31: repair from any member's copy (docs/sync-model.md rule R16): every chat
/// op travels as a `KIND_LINKED_OP` frame that also carries the chain value of
/// its device's previous op, and the `REPAIR_ASK` / `REPAIR_OP` signals let a
/// member serve an op another missed, checked against the next op's link.
/// 32: a person's settings follow them to every device (docs/sync-model.md
/// D3, rule R17): new `PersonalKey` / `PersonalValue` families in the note to
/// self, starting with read marks that name ops by their author device's number.
pub const PROTOCOL_VERSION: u32 = 32;

/// Bounded trust on a peer's ADVERTISED protocol version (mirrors
/// [`EPOCH_BEHIND_LOOKAHEAD`]). A beat's `protocol` is self-asserted by the (authenticated)
/// sender, so a malicious member could claim `protocol = u32::MAX` and make the victim's
/// UI show an "update to version 4294967295" banner for an impossible version. We only
/// treat a peer as AHEAD when their version is within this many generations of ours —
/// you do not jump 16 wire generations at once, so anything beyond is implausible and is
/// IGNORED for the "ahead" / banner signal. This caps the absurd-version griefing to a
/// believable window. It does NOT stop a member from falsely claiming `+1` (a plausible
/// lie); that is an accepted residual — the banner is non-blocking + dismissible
/// (DEFERRED.md #93).
const MAX_VERSION_LOOKAHEAD: u32 = 16;

/// Minimum gap (ms) between auto-deletion sweeps of the message log in
/// [`Engine::tick`]. The host ticks far more often than this; the sweep is an
/// O(log size) scan, so we throttle it. Bounds how long an expired message can
/// linger past its deadline before it is purged (the display path filters expired
/// messages immediately regardless).
const EXPIRY_SWEEP_INTERVAL_MS: u64 = 30_000;

/// Max bytes of one outbound media datagram payload, handed to every per-space
/// [`MediaEngine`]. Deliberately LARGE: the transport carrier rides one whole media
/// frame per QUIC uni stream (the MoQ pattern, DEFERRED.md), so `media-core` must
/// NOT fragment — each frame becomes exactly one [`OutboundMedia`] unit => one stream.
/// This value MUST stay `<=` the transport's `MAX_MEDIA_FRAME_BYTES` (1 MiB) wire cap,
/// with headroom for the 12-byte fragmentation header `media-core` prepends. 1 MB
/// (just under the 1 MiB cap) covers a full screen keyframe without fragmenting.
pub(crate) const MEDIA_MAX_DATAGRAM_PAYLOAD: usize = 1_000_000;

/// Voice jitter-buffer target playout delay (ms): the FLOOR a received voice frame
/// is held after arrival before release, smoothing jitter. The effective per-(sender,
/// track) target adapts UP from this floor toward observed jitter, bounded by
/// [`MEDIA_VOICE_MAX_ADAPTIVE_DELAY_MS`] (`media-core` owns the estimator — #72a).
const MEDIA_VOICE_TARGET_DELAY_MS: u64 = 80;

/// How far (ms) above [`MEDIA_VOICE_TARGET_DELAY_MS`] the adaptive jitter target may
/// widen under sustained interarrival jitter (so the effective voice hold ranges over
/// `[80, 280]` ms). Bounds worst-case added latency; `media-core` clamps to it.
const MEDIA_VOICE_MAX_ADAPTIVE_DELAY_MS: u64 = 200;

/// Drop an in-progress (partially reassembled) media frame this long (ms) after its
/// first fragment arrived. A documented default.
const MEDIA_INCOMPLETE_FRAME_DEADLINE_MS: u64 = 1_000;

/// The [`MediaConfig`] every per-space [`MediaEngine`] is built with: the
/// `max_datagram_payload` comes from [`EngineConfig::media_max_datagram_payload`]
/// (LARGE in production for whole-frame-per-stream, small in fragmentation tests);
/// the jitter/GC defaults are the `MEDIA_*` constants.
fn media_config(max_datagram_payload: usize) -> MediaConfig {
    MediaConfig {
        max_datagram_payload,
        voice_target_delay_ms: MEDIA_VOICE_TARGET_DELAY_MS,
        voice_max_adaptive_delay_ms: MEDIA_VOICE_MAX_ADAPTIVE_DELAY_MS,
        incomplete_frame_deadline_ms: MEDIA_INCOMPLETE_FRAME_DEADLINE_MS,
    }
}

/// The concrete per-space media-plane engine: `media-core`'s [`MediaEngine`]
/// injected with the engine-owned [`SframeProtector`] (whose base keys come from the
/// MLS-derived [`MlsBaseKeyProvider`]). The engine OWNS this for the space's life,
/// so its send-side CTR and base-key cache persist across sends.
type CallMediaEngine = MediaEngine<SframeProtector<MlsBaseKeyProvider>>;

/// Per-space behind-detection bookkeeping: the highest target epoch we have
/// already issued a catch-up for, and when. Drives the idempotent / rate-limited
/// re-issue rule (see [`Engine::should_flag_behind`]).
struct BehindMark {
    target_epoch: u64,
    last_request_ms: u64,
}

/// Per-space record of the last profile announcement we broadcast there, used
/// to dedup so a join/membership burst does not re-announce the same profile to
/// the same membership. We re-announce when our profile [`version`](Self::version)
/// changes (a local edit) OR when a member appears who was not in
/// [`roster`](Self::roster) at the last announce (a new joiner who must learn us).
struct AnnounceMark {
    version: u64,
    /// The DEVICES announced to: a new device of a member account needs the
    /// profile too, so a roster of accounts would miss it.
    roster: HashSet<DeviceId>,
}

/// One member's last-known presence on a space: the latest beat's `online`
/// flag, the sender's `sent_ms` (reorder guard — an older-stamped beat never
/// overrides a newer state), and `last_seen_ms` (our local arrival time of the
/// most recent beat, the staleness-sweep anchor).
///
/// (Named `MemberPresence`, not `PresenceState`, to avoid colliding with the
/// core-types [`PresenceState`] enum — the MANUAL Active/Away/Dnd status, a
/// distinct presentation overlay carried in [`MemberStatus`].)
#[derive(Clone, Copy)]
struct MemberPresence {
    online: bool,
    sent_ms: u64,
    last_seen_ms: u64,
}

/// One member's last-known MANUAL status on a space (the presentation overlay): the
/// latest beat's [`PresenceState`] + `custom` message, plus the sender's `sent_ms`
/// (reorder guard — an older-stamped beat never overrides a newer one). Mirrors
/// [`MemberPresence`] but for the Active/Away/Dnd + custom overlay; ephemeral, never
/// logged or relayed.
#[derive(Clone)]
struct MemberStatus {
    state: PresenceState,
    custom: String,
    sent_ms: u64,
}

/// One account's manual status on a space: each device's newest beat, plus the
/// value last shown (so [`EngineEvent::StatusChanged`] stays flip-only when the
/// view is recomputed after any device's beat or presence change).
#[derive(Clone, Default)]
struct AccountStatus {
    devices: BTreeMap<DeviceId, MemberStatus>,
    shown: Option<(PresenceState, String)>,
}

/// The status an account shows, from its devices' beats (docs/sync-model.md, F4):
/// only devices that are online count, unless none is; among those, Do not
/// disturb wins over Active, which wins over Away (a person busy anywhere is
/// busy; a person active anywhere is not away); a tie goes to the lowest
/// [`DeviceId`], so every peer picks the same device whatever order beats came in.
/// Each device's screen-share state of one account: `(sharing, sent_ms)` of its
/// newest beat (docs/sync-model.md, rule R4).
type DeviceShares = BTreeMap<DeviceId, (bool, u64)>;

fn account_status_view(
    devices: &BTreeMap<DeviceId, MemberStatus>,
    online: impl Fn(&DeviceId) -> bool,
) -> Option<(PresenceState, String)> {
    let rank = |state: PresenceState| match state {
        PresenceState::Dnd => 2,
        PresenceState::Active => 1,
        PresenceState::Away => 0,
    };
    let any_online = devices.keys().any(&online);
    let mut best: Option<&MemberStatus> = None;
    for (device, status) in devices {
        if any_online && !online(device) {
            continue;
        }
        if best.is_none_or(|b| rank(status.state) > rank(b.state)) {
            best = Some(status);
        }
    }
    best.map(|s| (s.state, s.custom.clone()))
}

/// A locally-issued, staged-but-unmerged commit awaiting finalization.
///
/// DURABLE (DEFERRED.md #6c): every save of the space's group state also saves
/// this record ([`PendingCommitRecord`], same store transaction), so a restart that
/// revives a blob with a staged commit also revives what it was for and RESUMES it
/// (see [`Engine::new`]) instead of discarding it — discarding risked a fork when
/// the network had already applied it, and left us unable to ever process our own
/// commit when catch-up replayed it back.
struct PendingCommit {
    /// The exact wire bytes of our staged commit (used as our entry in the
    /// resolver's contested set, and buffered into the relay once finalized).
    commit_bytes: Vec<u8>,
    /// What the commit was for, so a loser can re-originate.
    intent: CommitIntent,
    /// `now_ms` at which we issued it (settle-window anchor). For a commit revived
    /// at restart this is re-anchored by the first [`Engine::tick`] (see
    /// [`Self::revived`]).
    issued_at_ms: u64,
    /// The Welcome to release once an `AddMember` commit is finalized; `None` for
    /// remove / self-update.
    welcome: Option<Vec<u8>>,
    /// The host's opaque route for `welcome` (see [`Engine::add_member_routed`]).
    welcome_route: Option<PeerHint>,
    /// Revived from disk at restart and not yet re-armed: the first
    /// [`Engine::tick`] restarts its settle window from that tick's `now_ms` (the
    /// old anchor is from a previous run, and while we were down we could not hear
    /// a competitor) and re-broadcasts it, exactly as if we had been offline.
    revived: bool,
}

/// The on-disk form of a [`PendingCommit`]: what the commit was for, saved with the
/// group-state blob that holds it staged. Opaque to the store.
#[derive(Serialize, Deserialize)]
struct PendingCommitRecord {
    commit_bytes: Vec<u8>,
    intent: CommitIntent,
    welcome: Option<Vec<u8>>,
    welcome_route: Option<PeerHint>,
}

/// A PASSIVE peer's buffer of same-epoch FOREIGN commits, collected over the
/// passive settle window so the resolve picks the BLAKE3 min-hash AUTHENTIC winner
/// (converging with the committers) instead of applying whichever commit the network
/// delivered first. HIGH-1 — closes same-epoch divergence by delivery reordering.
struct ForeignSettle {
    /// The contested epoch this buffer collects competitors FOR (our epoch when it
    /// opened). If our epoch advances past it (catch-up or any other path) before the
    /// window expires, the buffer is STALE and discarded — the honest winner is at the
    /// old epoch we already moved past.
    epoch: u64,
    /// `now_ms` when the buffer opened (the settle anchor).
    opened_at_ms: u64,
    /// Raw wire bytes of each DISTINCT same-epoch foreign commit observed (deduped;
    /// capped at [`MAX_FOREIGN_SETTLE_COMMITS`], keeping the lowest-hash on overflow).
    commits: Vec<Vec<u8>>,
}

/// An active membership in a space, plus any commit we have in flight for it and
/// its SFrame call-key state (derived from the MLS key schedule; dormant until the
/// media-frame milestone — see [`CallKeys`]).
struct ActiveSpace {
    group: SpaceGroup,
    pending: Option<PendingCommit>,
    /// PASSIVE-peer settle buffer: same-epoch foreign commits collected while we hold
    /// NO local pending commit, resolved to the min-hash winner at window expiry
    /// (HIGH-1). `None` in steady state. Mutually exclusive with [`Self::pending`] —
    /// a local commit is refused while this is open (`CommitInFlight`).
    foreign_settle: Option<ForeignSettle>,
    /// While the group keeps the previous epoch's keys (docs/sync-model.md D1):
    /// the current epoch and when this device first saw it keeping them. The
    /// tick drops them [`harmony_crypto::PAST_EPOCH_KEEP_MS`] after that.
    past_epoch_since: Option<(u64, u64)>,
    /// Per-space SFrame call keys, kept current with the MLS epoch. Built when the
    /// space becomes active and re-derived at every epoch-establishing transition.
    call_keys: CallKeys,
}

/// Per-space SFrame call-key state + the media-plane engine, bridged from the MLS
/// key schedule (RFC 9605 §5.2 via `harmony-media-keys`).
///
/// PROTECTOR OWNERSHIP (the central design choice — DEFERRED.md). `MediaEngine`
/// takes its [`FrameProtector`] BY VALUE, so the per-space [`MediaEngine`] is the
/// HOME of the engine-owned [`SframeProtector`]: its per-`(epoch, kid)` send counter
/// and its [`MlsBaseKeyProvider`] base-key cache live there for the space's whole
/// life (so the CTR never rewinds across sends). On an epoch advance we push the new
/// `base_key` into that owned provider via
/// `media.protector_mut().provider_mut().insert_epoch(..)` — a media-core passthrough
/// (`protector_mut`) chosen over a concrete `MediaEngine::insert_epoch`, which could
/// not stay generic without `media-core` naming `MlsBaseKeyProvider` and cycling back
/// to `media-keys`. `media-core`'s [`MediaEngine::local_kid`]/`set_local_kid` carry the
/// local KID, so it is NOT duplicated here; we keep only `peer_kids`.
struct CallKeys {
    /// The call cipher suite ([`EngineConfig::call_cipher_suite`]); sizes the
    /// exported `base_key` and the protector's AEAD.
    suite: CipherSuite,
    /// The §5.2 epoch reorder-window width ([`EngineConfig::call_epoch_bits`]); folded
    /// into every KID and bounds the provider's epoch cache.
    e_bits: u32,
    /// The per-space media-plane engine. Owns the [`SframeProtector`] and the local
    /// KID; we drive its `set_epoch` / `set_local_kid` / `add_peer` / `remove_peer`
    /// from the MLS epoch + membership on every advance (see [`derive_call_keys`]).
    media: CallMediaEngine,
    /// Each current DEVICE's expected KID at the current epoch (every MLS leaf has
    /// its own) — passed as `sender_kid` to `unprotect` (the RFC §7.2 binding check)
    /// on the receive path. Includes ourselves (harmless; `peer_kids[my device] ==
    /// media.local_kid()`). Also the authoritative roster snapshot we diff against
    /// to sync the media roster on an epoch advance.
    peer_kids: BTreeMap<DeviceId, Kid>,
    /// Which account each device in [`Self::peer_kids`] belongs to, so media
    /// events can name the account as well as the device.
    device_owner: BTreeMap<DeviceId, IdentityId>,
    /// TEST-ONLY: force [`derive_call_keys`] to fail, so the deterministic
    /// `media_lane_tests` can drive the staleness guard (a real OpenMLS group never
    /// fails to export). Never set in non-test code.
    #[cfg(test)]
    fail_derivation: bool,
}

impl CallKeys {
    /// A fresh call-key state for `suite`/`e_bits` with no base keys yet — the caller
    /// runs [`derive_call_keys`] for the initial epoch immediately after. `me` is this
    /// DEVICE, handed to the owned [`MediaEngine`] as its local [`PeerId`];
    /// `max_datagram_payload` sizes its fragmentation (see [`media_config`]).
    fn new(suite: CipherSuite, e_bits: u32, me: DeviceId, max_datagram_payload: usize) -> Self {
        let protector = SframeProtector::new(suite, MlsBaseKeyProvider::new(suite, e_bits));
        // local_kid Kid(0) is a placeholder; derive_call_keys re-stamps it for the
        // initial epoch before any send.
        let media = MediaEngine::new(me, Kid(0), media_config(max_datagram_payload), protector);
        Self {
            suite,
            e_bits,
            media,
            peer_kids: BTreeMap::new(),
            device_owner: BTreeMap::new(),
            #[cfg(test)]
            fail_derivation: false,
        }
    }
}

/// (Re)derive a space's SFrame call keys for the group's CURRENT MLS epoch, refresh
/// the local + per-member KIDs from live leaf indices (RFC 9605 §5.2), and drive the
/// per-space [`MediaEngine`] into lockstep (its epoch, local KID, and roster). Run
/// at every epoch-establishing transition (create / join / own-commit finalize /
/// foreign-commit apply / restart revival).
///
/// Idempotent at a stable epoch: re-inserting the same epoch's (byte-identical)
/// `base_key` is a no-op `Ok` in the provider; the KIDs recompute to the same values.
/// Leaf indices are stable across epochs — only each KID's epoch field changes (so
/// every member is re-`add_peer`ed with its new-epoch KID, and the local KID is
/// re-stamped).
///
/// PURE w.r.t. the message plane: it reads the group and mutates only `call_keys`,
/// never the store / relay / clock. A derivation failure (an inactive group, the
/// nonce-safety redefine-guard, a KID-field overflow) bubbles as a typed
/// [`EngineError`]; the caller decides whether to surface it (it never corrupts
/// message-plane state, which is already committed by the time this runs). On such a
/// failure the [`MediaEngine`]'s epoch is left UNTOUCHED (behind the MLS epoch),
/// which is exactly what [`Engine::send_media`]'s staleness guard detects.
fn derive_call_keys(
    group: &SpaceGroup,
    call_keys: &mut CallKeys,
    me: &DeviceId,
) -> Result<(), EngineError> {
    // TEST-ONLY staleness injection (a real OpenMLS group never fails to export).
    #[cfg(test)]
    if call_keys.fail_derivation {
        return Err(harmony_media_keys::MediaKeysError::BadGroupSize.into());
    }
    let epoch = group.current_epoch();
    // §5.2 base_key = MLS-Exporter("SFrame 1.0 Base Key", "", AEAD.Nk). The SFrame
    // label lives entirely in `harmony-media-keys`; the engine never names it.
    let base_key = derive_base_key(&MlsEpochExporter::new(group), call_keys.suite)?;
    // Push it into the owned provider; the provider's passive nonce-safety guard
    // refuses to redefine an epoch's base_key with different bytes. Done BEFORE any
    // media-engine epoch move so a failure leaves the media epoch lagging (staleness).
    call_keys
        .media
        .protector_mut()
        .provider_mut()
        .insert_epoch(epoch, base_key)?;
    // The insert may have evicted old epochs from the provider's bounded window:
    // drop their SFrame send counters + replay windows too (DEFERRED.md #102), so
    // per-(epoch, kid) state stays bounded on a long-lived channel. Nonce-safe: an
    // evicted epoch can neither seal again nor be re-provisioned (`EpochEvicted`).
    call_keys.media.protector_mut().prune_unkeyed();

    // Recompute KIDs from live membership. `group_size` sizes the §5.2 sender-index
    // field; `context` is 0 (one logical stream per sender this milestone).
    let gsize = group.group_size();
    let local_kid = mls_kid(group.own_leaf_index(), epoch, 0, gsize, call_keys.e_bits)?;
    let mut new_peer_kids: BTreeMap<DeviceId, Kid> = BTreeMap::new();
    let mut owners: BTreeMap<DeviceId, IdentityId> = BTreeMap::new();
    for (leaf, device) in group.devices() {
        let kid = mls_kid(leaf, epoch, 0, gsize, call_keys.e_bits)?;
        new_peer_kids.insert(device.device_id, kid);
        owners.insert(device.device_id, device.identity);
    }

    // Drive the owned media engine into lockstep with the MLS epoch + membership.
    // All KIDs (local + per-member) fold the new epoch's low bits, so EVERY member is
    // re-keyed. The base_key is already inserted above; set the epoch the media engine
    // protects/unprotects at, re-stamp our local KID, then sync the roster (which
    // EXCLUDES self — `send_frame` fans out to the roster, and we never send to
    // ourselves). A member that left the group is removed; everyone else is re-added
    // with their new-epoch KID (a re-add just re-keys; in-flight reassembly survives,
    // though a mid-rekey straggler from the prior epoch will fail `unprotect` and drop
    // — DEFERRED.md).
    call_keys.media.set_epoch(epoch);
    call_keys.media.set_local_kid(local_kid);
    let removed: Vec<DeviceId> = call_keys
        .peer_kids
        .keys()
        .filter(|old| *old != me && !new_peer_kids.contains_key(*old))
        .copied()
        .collect();
    for old in removed {
        call_keys.media.remove_peer(old);
    }
    for (device, kid) in &new_peer_kids {
        if device != me {
            call_keys.media.add_peer(*device, *kid);
        }
    }
    call_keys.peer_kids = new_peer_kids;
    call_keys.device_owner = owners;
    Ok(())
}

/// Per-space state: either we have published a KeyPackage and await a Welcome,
/// or we hold an active membership. Both arms are boxed — each wraps a heavy
/// provider-backed OpenMLS value — to keep the enum (and the space map) compact.
enum SpaceEntry {
    Joining(Box<Joining>),
    Active(Box<ActiveSpace>),
}

/// A join in progress: our KeyPackage's private keys and the KeyPackage itself,
/// kept so a retried request re-sends the SAME KeyPackage (DEFERRED.md #8) and
/// persisted ([`harmony_store::MembershipSlot::PendingJoin`]) so the join
/// survives a restart.
struct Joining {
    member: PendingMember,
    key_package: Vec<u8>,
}

/// The headless client core. Generic over the durable stores so tests inject
/// `harmony_store::MemoryStore` and production injects `harmony_store::RedbStore`.
pub struct Engine<S> {
    keystore: Keystore,
    me: IdentityId,
    /// This device (identity v2): its id, public key, and the self-contained
    /// credential (account log + root-signed cert) carried in our MLS leaves.
    device: DeviceId,
    device_key: SignatureKey,
    credential: DeviceCredential,
    signer: DeviceSigner,
    /// Other accounts' verified state (log, live devices, revocations), learned
    /// from roster credentials and [`AppPayload::Account`] records and persisted
    /// via [`AccountStore`]. The receive path drops frames from any device this
    /// cache does not hold as valid. Our OWN account lives in the keystore.
    accounts: BTreeMap<IdentityId, AccountState>,
    /// Digests of the OTHER accounts' leaf credentials this run has already
    /// admitted into [`Self::accounts`] (`accounts::admitted_digest`), so the
    /// roster walk after every epoch change verifies only credentials it has not
    /// seen, not every member's signatures again. Sound because re-admitting an
    /// admitted credential is a no-op whatever happened since: its log and cert
    /// are already merged, account states are never dropped, and a later
    /// rotation, fork or revocation only makes the repeat fail (which teaches
    /// nothing). Only successful admissions are remembered, and never our own
    /// account's (a merge into the keystore can report a fork again). In memory
    /// only: a restart verifies each roster once.
    admitted_credentials: HashSet<[u8; 32]>,
    /// Per-space dedup for our account-record announce: the hash of the record
    /// last announced and the roster it reached (mirrors [`AnnounceMark`]).
    account_announced: HashMap<SpaceId, ([u8; 32], HashSet<DeviceId>)>,
    /// One Lamport clock per space ([`logical_cap`]): an op seen in one space
    /// never moves another space's clock.
    clocks: HashMap<SpaceId, LamportClock>,
    relay: Relay,
    store: S,
    spaces: HashMap<SpaceId, SpaceEntry>,
    /// Per-space behind-detection state, for rate-limiting catch-up requests.
    behind: HashMap<SpaceId, BehindMark>,
    /// Per-space profile-announcement dedup state (see [`AnnounceMark`]).
    /// In-memory only: a restart simply re-announces on the next trigger.
    announced: HashMap<SpaceId, AnnounceMark>,
    /// Avatar content hashes whose BYTES we hold locally (our own served avatar +
    /// any we have fetched and verified this session). Used to avoid re-fetching an
    /// avatar we already have. In-memory only: a restart starts empty and re-fetches
    /// on demand (the blob store, not this set, is the durable byte cache).
    available_avatars: HashSet<[u8; 32]>,
    /// Maps an avatar hash to the identity whose accepted record references it, so a
    /// completed fetch can resolve the owner (to re-check size and emit the event).
    avatar_owners: HashMap<[u8; 32], IdentityId>,
    /// Per-space, per-member presence (last heartbeat). In-memory only and
    /// ephemeral: a restart starts empty and re-learns presence from live beats.
    /// Never persisted, never buffered for catch-up (see [`MemberState`]).
    ///
    /// Kept per DEVICE and shown per account as a join (any device online means
    /// the account is online): docs/sync-model.md, F4. Keyed per account, a
    /// phone's goodbye marked its owner offline while the laptop was online.
    presence: HashMap<SpaceId, HashMap<IdentityId, BTreeMap<DeviceId, MemberPresence>>>,
    /// Per-space, per-member MANUAL status (from [`MemberState`] beats): the presentation
    /// overlay (Active/Away/Dnd + custom). In-memory only and ephemeral, exactly like
    /// [`Self::presence`]: never persisted, logged, or relay-observed. Reorder-guarded
    /// by the beat's `sent_ms`; drives the FLIP-ONLY [`EngineEvent::StatusChanged`].
    /// Per device, like [`Self::presence`]; the account's shown status is
    /// [`account_status_view`] over its devices.
    status: HashMap<SpaceId, HashMap<IdentityId, AccountStatus>>,
    /// Per-space, per-member last-applied screen-share state (from
    /// [`MemberState`] beats, ours included): `(sharing, sent_ms)`. In-memory only and
    /// ephemeral, exactly like [`Self::status`]: never persisted, logged, or
    /// relay-observed. Reorder-guarded by `sent_ms`; drives
    /// [`EngineEvent::ScreenShareChanged`] (DEFERRED.md #85a).
    /// Per device; the account shares while ANY of its devices does.
    screen_share: HashMap<SpaceId, HashMap<IdentityId, DeviceShares>>,
    /// Per-space, per-member last-advertised wire-protocol version (from inbound
    /// [`MemberState`] beats; Compat-M3, DEFERRED.md #93). The recorded value derives the
    /// "is this peer AHEAD of us?" boolean, so [`EngineEvent::PeerVersionAhead`] stays
    /// FLIP-ONLY (a repeat beat at the same version re-emits nothing). In-memory only
    /// and ephemeral, exactly like [`Self::presence`]: never persisted, logged, or
    /// relay-observed.
    peer_protocols: HashMap<SpaceId, HashMap<IdentityId, u32>>,
    /// Our OWN manual availability and custom message, carried on every
    /// [`MemberState`] beat we send (set by [`Engine::set_status`]; one value for all
    /// spaces). Ephemeral: a restart starts at `Active` until the host sets it again.
    local_status: (PresenceState, String),
    /// `now_ms` of the last auto-deletion sweep, so [`Engine::tick`] throttles it
    /// to [`EXPIRY_SWEEP_INTERVAL_MS`] rather than scanning the log every tick.
    last_expiry_sweep_ms: u64,
    /// Per-space queue of our own messages that were sent while a local commit was
    /// in flight: held back (already local-echoed + logged) and flushed — re-encrypted
    /// at the new epoch — once the commit finalizes, so they are never encrypted to an
    /// epoch a peer is about to supersede. See [`Engine::dispatch_send`].
    pending_sends: HashMap<SpaceId, Vec<Message>>,
    /// Test-only: a role table this engine BELIEVES instead of the space's agreed
    /// one, to play a modified client (`override_role_table_for_test`).
    role_overrides: HashMap<SpaceId, harmony_core_types::RoleTable>,
    /// Spaces whose relay folder SEQUENCES commits right now (docs/sync-model.md
    /// D2, [`Engine::set_commit_sequencer`]): commits are applied only as the
    /// folder decides, never from gossip or catch-up, and our own commit is
    /// final only when the folder picks it.
    sequenced: HashSet<SpaceId>,
    /// The HIGHEST MLS epoch we have WITNESSED on an inbound frame's cleartext framing
    /// for a space, folded up ONLY for values within [`EPOCH_BEHIND_LOOKAHEAD`] of our
    /// current epoch (SECURITY engine-1 — a crafted/unreachable cleartext epoch is NOT
    /// folded, so it can never poison this mark). Paired with the group's CURRENT epoch
    /// it DERIVES "am I behind?" ([`Self::is_behind`]): witnessed > current means a peer
    /// committed and we have not caught up yet. DERIVED, not a stored flag, so it
    /// SELF-CLEARS the instant an applied commit brings current up to witnessed. Distinct
    /// from [`Self::behind`], which is catch-up RATE-LIMIT bookkeeping (cleared on any
    /// successful frame) and is NOT a durable behind signal. In-memory only: a restart
    /// re-learns it from live frames (and a restarted peer's revived epoch is already
    /// current for what it holds).
    witnessed_epoch: HashMap<SpaceId, u64>,
    /// When a frame last claimed an epoch past ours (within the look-ahead), per
    /// space: an acknowledgement at our epoch from every other roster device
    /// received after it shows nobody on our side is ahead (rule R18).
    witnessed_at: HashMap<SpaceId, u64>,
    /// The encoded space context we last reported per space
    /// ([`EngineEvent::SpaceContextChanged`]), so the event fires only on a change.
    /// In-memory only: the host reads [`Engine::space_context`] at startup.
    context_seen: HashMap<SpaceId, Vec<u8>>,
    /// Spaces whose agreed context says they were DELETED (DEFERRED.md #119), from
    /// the context itself (so it survives a restart with the group state). In a
    /// deleted space no op is sent, stored or shown, and nobody is admitted.
    deleted: HashMap<SpaceId, harmony_core_types::SpaceDeletion>,
    /// Last [`EngineEvent::SyncStateChanged`] value we emitted per space, so the
    /// sync-state event is FLIP-ONLY (like `SpeakingChanged`): we push it only when
    /// [`Self::is_syncing`] differs from this map (see [`Self::emit_sync_if_changed`]).
    /// In-memory only.
    sync_emitted: HashMap<SpaceId, (bool, bool)>,
    /// File content hashes whose BYTES we hold locally (a file we sent + any we have
    /// fetched + verified this session). Avoids re-fetching a file we already have.
    /// In-memory only: a restart starts empty and re-fetches on demand (the durable
    /// blob store, not this set, is the byte cache).
    available_files: HashSet<[u8; 32]>,
    /// Nesting depth of [`Self::batched`]; `> 0` while a store write batch is open.
    batch_depth: u32,
    /// Spaces whose group state changed inside the open batch and has not been
    /// written yet (see [`Self::persist_group`]). Written once each by
    /// [`Self::flush_dirty_groups`] just before the outermost batch ends, so a
    /// catch-up batch of N frames writes each changed state entry once, not N
    /// times. Always empty outside a batch.
    dirty_groups: BTreeSet<SpaceId>,
    /// Spaces whose group state was written inside the open batch. If the
    /// batch then fails to commit, those writes never reached the disk, so each
    /// group forgets what it believes is persisted and its next save is a full
    /// one ([`SpaceGroup::forget_persisted`]). Always empty outside a batch.
    batch_saved: BTreeSet<SpaceId>,
    /// Per space, the device keys of leaves whose account LEFT (a received
    /// [`Content::Leave`], DEFERRED.md #35) and that no commit has removed yet. The
    /// designated member removes them (see [`Self::remove_revoked_leaves`]); every
    /// applied commit prunes the devices it removed. Durable
    /// ([`harmony_store::MembershipSlot::Departures`]) so a restart of the designated member still
    /// removes them: the `Leave` op that marked them is never re-processed.
    departing: HashMap<SpaceId, BTreeSet<SignatureKey>>,
    /// Direct conversations and requests (docs/direct-messages.md), durable in
    /// [`harmony_store::MembershipSlot::Direct`].
    direct: BTreeMap<SpaceId, direct::DirectRecord>,
    /// Who may reach us directly, as the host decides.
    direct_policy: direct::DirectPolicy,
    /// In-memory routing state for direct envelopes.
    direct_rt: direct::DirectRuntime,
    /// Per-device op numbering and acknowledgements per space
    /// (docs/sync-model.md D4/D5), loaded lazily from the store.
    delivery: HashMap<SpaceId, delivery::SpaceDelivery>,
    /// Repair from any member's copy (rule R16), per space; memory only.
    repair: HashMap<SpaceId, repair::SpaceRepair>,
    /// When fork points were last pruned by age (rule R18).
    fork_pruned_ms: Option<u64>,
    /// When a revive at a fork point last failed, per space (R18, rate limit).
    fork_tried: HashMap<SpaceId, u64>,
    /// Old-epoch commits to process again on the tick: ones that arrived while
    /// a failed revive was recent (R18, [`fork::FORK_WAITING_MAX`] per space).
    fork_deferred: HashMap<SpaceId, Vec<Vec<u8>>>,
    /// Old-epoch commits that applied at no fork point we hold, tried again
    /// after we switch sides ([`fork::FORK_WAITING_MAX`] per space).
    fork_unplaced: HashMap<SpaceId, Vec<Vec<u8>>>,
    /// Per space, each channel's read mark (rule R17), loaded on first use.
    read_marks: HashMap<SpaceId, BTreeMap<ChannelId, harmony_core_types::ReadMark>>,
    config: EngineConfig,
}

impl<S: EngineStore> Engine<S> {
    /// Build an engine from an unlocked keystore and durable stores.
    ///
    /// Restart-aware: revives every space whose group state is persisted (so a
    /// restarted peer keeps decrypting WITHOUT re-pulling history), warms the
    /// relay catch-up cursors from the [`RelayMarkStore`], and seeds the Lamport
    /// clock past the highest logical time already in the durable log so a restart
    /// never re-issues a timestamp it already used.
    ///
    /// `relay_instance` names this run's store-and-forward numbering. It MUST be
    /// fresh for every construction, minted by the host from the OS CSPRNG (the
    /// engine itself has no randomness): peers key their catch-up cursors by it,
    /// so reusing one across a restart would make them compare this run's fresh
    /// sequence numbers against their cursors for the previous run and skip
    /// frames (trust-model F1).
    pub fn new(
        keystore: Keystore,
        store: S,
        config: EngineConfig,
        relay_instance: RelayInstance,
    ) -> Result<Self, EngineError> {
        let me = keystore.identity();
        let device = keystore.device_id();
        let device_key = keystore.device_key();
        let credential = keystore.credential()?;
        // The ONLY place the device secret leaves the keystore: a zeroizing
        // export, consumed immediately to build the MLS signer, then dropped.
        let signer = {
            let seed = keystore.export_device_seed();
            signer_from_device(&seed)
        };
        // Warm the account cache from disk. An undecodable or unverifiable row
        // is skipped (the roster and fresh announces will re-teach it).
        let mut accounts = BTreeMap::new();
        for (identity, bytes) in store.list_accounts()? {
            let state = AccountRecord::from_bytes(&bytes)
                .and_then(|record| AccountState::from_record(&record));
            if let Ok(state) = state {
                if state.identity() == identity && identity != me {
                    accounts.insert(identity, state);
                }
            }
        }

        let mut relay = Relay::with_config(relay_instance, config.relay_enabled, config.ttl_ms);
        relay.load_cursors(&store)?;
        // Commits we buffered before a restart (DEFERRED.md #119), so a member
        // who missed one can still pull it from us.
        relay.load_commits(&store, |b| {
            harmony_crypto::frame_meta(b).ok().map(|m| m.epoch)
        })?;

        let mut clocks: HashMap<SpaceId, LamportClock> = HashMap::new();
        let mut spaces = HashMap::new();
        let departing = departures::load_all(&store)?;
        let direct = direct::load_records(&store)?;
        // Joins still waiting for a Welcome (DEFERRED.md #8). A space that also
        // has group state is a join that completed; group state wins.
        for (space, joining) in lifecycle::load_pending_joins(&store)? {
            spaces.insert(space, SpaceEntry::Joining(Box::new(joining)));
        }
        for space in store.list_spaces()? {
            let entries = store.load_state(&space)?;
            let mut group = SpaceGroup::load_state(&space, entries)?;
            group.set_context_guard(space_context::context_guard);
            // Staged-commit revival (DEFERRED.md #6c). A commit we staged (via
            // add/remove/self_update) is saved with the group state, together with
            // its PendingCommitRecord, the moment it is staged; so a blob that comes
            // back with a staged commit normally comes back with its record too, and
            // we RESUME it: the first `tick` restarts its settle window and
            // re-broadcasts it, and from there it finalizes, wins, or loses exactly
            // as if we had merely been offline. Resuming (rather than discarding, as
            // before) matters when the network had already APPLIED the commit: our
            // E+1 is then the network's E+1 — catch-up replaying our own commit back
            // finalizes it ([`LiveAction::OwnCommitConfirmed`]) — whereas a discard
            // left us unable to process our own commit ever again and free to fork
            // the epoch with a NEW commit at E.
            //
            // A staged commit WITHOUT a readable record cannot be resumed (we do not
            // know its intent or Welcome); that only happens for a corrupt store, as
            // the record is written in the same transaction as the blob. Discard it
            // so the space is not wedged (OpenMLS refuses a second pending commit),
            // the pre-#6c behaviour, with its fork residual (DEFERRED.md #6).
            let mut pending = None;
            if group.has_pending_commit() {
                let record = store
                    .load_pending_commit(&space)?
                    .and_then(|bytes| postcard::from_bytes::<PendingCommitRecord>(&bytes).ok());
                match record {
                    Some(record) => {
                        pending = Some(PendingCommit {
                            commit_bytes: record.commit_bytes,
                            intent: record.intent,
                            issued_at_ms: 0,
                            welcome: record.welcome,
                            welcome_route: record.welcome_route,
                            revived: true,
                        });
                    }
                    None => group.discard_pending_commit()?,
                }
            }
            if let Some(logical) = store.max_logical(&space)? {
                clocks.entry(space.clone()).or_default().observe(logical);
            }
            // Derive call keys for the revived epoch. Best-effort: there is no
            // `EngineStep` to surface a Warning into during construction, and the
            // state is dormant, so a failure simply leaves this space's keys to be
            // (re)derived at the next epoch advance. NOTE: resuming a persisted group
            // and sending media at the SAME epoch would replay CTR=0 under the same
            // base_key — the runner MUST force an epoch advance before any media send
            // on restart (the ACTIVE nonce-safety half, DEFERRED.md).
            let mut call_keys = CallKeys::new(
                config.call_cipher_suite,
                config.call_epoch_bits,
                device,
                config.media_max_datagram_payload,
            );
            let _ = derive_call_keys(&group, &mut call_keys, &device);
            spaces.insert(
                space,
                SpaceEntry::Active(Box::new(ActiveSpace {
                    group,
                    pending,
                    foreign_settle: None,
                    past_epoch_since: None,
                    call_keys,
                })),
            );
        }

        let mut engine = Self {
            keystore,
            me,
            device,
            device_key,
            credential,
            signer,
            accounts,
            admitted_credentials: HashSet::new(),
            account_announced: HashMap::new(),
            clocks,
            relay,
            store,
            spaces,
            behind: HashMap::new(),
            announced: HashMap::new(),
            available_avatars: HashSet::new(),
            avatar_owners: HashMap::new(),
            presence: HashMap::new(),
            status: HashMap::new(),
            screen_share: HashMap::new(),
            peer_protocols: HashMap::new(),
            local_status: (PresenceState::Active, String::new()),
            context_seen: HashMap::new(),
            deleted: HashMap::new(),
            last_expiry_sweep_ms: 0,
            pending_sends: HashMap::new(),
            role_overrides: HashMap::new(),
            sequenced: HashSet::new(),
            witnessed_epoch: HashMap::new(),
            witnessed_at: HashMap::new(),
            sync_emitted: HashMap::new(),
            available_files: HashSet::new(),
            batch_depth: 0,
            dirty_groups: BTreeSet::new(),
            batch_saved: BTreeSet::new(),
            departing,
            direct,
            direct_policy: direct::DirectPolicy::default(),
            direct_rt: direct::DirectRuntime::default(),
            delivery: HashMap::new(),
            repair: HashMap::new(),
            fork_pruned_ms: None,
            fork_tried: HashMap::new(),
            fork_deferred: HashMap::new(),
            fork_unplaced: HashMap::new(),
            read_marks: HashMap::new(),
            config,
        };
        // Learn every revived roster's accounts (rotations and devices certified
        // while we were down). Best-effort: there is no step to warn into here.
        let mut scratch = EngineStep::default();
        for space in engine.active_spaces() {
            engine.sync_roster_accounts(&space, &mut scratch)?;
            if let Some(deletion) = engine.space_context(&space).and_then(|c| c.deleted) {
                engine.deleted.insert(space, deletion);
            }
        }
        engine.keep_missing_tombstones(&mut scratch);
        Ok(engine)
    }

    /// Our public messaging identity.
    pub fn identity(&self) -> &IdentityId {
        &self.me
    }

    /// The owned, unlocked keystore (for factor management by the host).
    pub fn keystore(&self) -> &Keystore {
        &self.keystore
    }

    /// The decrypted, totally-ordered message history for `space`.
    pub fn history(&self, space: &SpaceId) -> Result<Vec<Message>, EngineError> {
        Ok(self.store.history(space)?)
    }

    /// One page of `channel`'s feed in `space`: up to `limit` feed lines (posts,
    /// and in `#general` call lines and unsupported placeholders) older than
    /// `before` (`None`: the newest), together with every edit, delete and
    /// reaction that targets them, all in `(logical, id)` order. `more` says
    /// whether older lines remain. Reads only those rows (indexes), never the
    /// whole space, so a view can open a channel of any size at once.
    pub fn history_page(
        &self,
        space: &SpaceId,
        channel: &ChannelId,
        before: Option<(u64, &MessageId)>,
        limit: usize,
    ) -> Result<HistoryPage, EngineError> {
        let mut lines =
            self.store
                .channel_lines(space, channel, before, limit.saturating_add(1))?;
        let more = lines.len() > limit;
        if more {
            lines.remove(0);
        }
        let mut messages = Vec::with_capacity(lines.len());
        let in_page: HashSet<&MessageId> = lines.iter().map(|m| &m.id).collect();
        let mut quoted: Vec<&MessageId> = Vec::new();
        for line in &lines {
            messages.extend(self.store.targeting(space, &line.id)?);
            if let Some(target) = line.content.post().and_then(|p| p.reply_to.as_ref()) {
                if !in_page.contains(target) && !quoted.contains(&target) {
                    quoted.push(target);
                }
            }
        }
        let mut reply_targets = Vec::with_capacity(quoted.len());
        for target in quoted {
            if let Some(message) = self.store.get(space, target)? {
                reply_targets.push(message);
            }
        }
        messages.extend(lines);
        messages.sort_by(|a, b| (a.time.logical, &a.id).cmp(&(b.time.logical, &b.id)));
        messages.dedup_by(|a, b| a.id == b.id);
        Ok(HistoryPage {
            messages,
            more,
            reply_targets,
        })
    }

    /// Every space-wide op of `space` (channel changes, custom-emoji changes and
    /// call events), which every view of it folds whatever page it shows.
    pub fn space_meta(&self, space: &SpaceId) -> Result<Vec<Message>, EngineError> {
        Ok(self.store.space_meta(space)?)
    }

    /// Up to `limit` of `channel`'s feed lines in `space` newer than the logical
    /// clock `after`, oldest first: what the channel's unread and mention badges
    /// count past its last-read watermark.
    pub fn channel_lines_after(
        &self,
        space: &SpaceId,
        channel: &ChannelId,
        after: u64,
        limit: usize,
    ) -> Result<Vec<Message>, EngineError> {
        Ok(self
            .store
            .channel_lines_after(space, channel, after, limit)?)
    }

    /// One logged message by id, or `None` if it is not in `space`'s log. Prefer
    /// this over searching [`Self::history`]: it decodes only the matching row and
    /// searches newest-first (see [`MessageLog::get`]).
    pub fn message(
        &self,
        space: &SpaceId,
        message: &MessageId,
    ) -> Result<Option<Message>, EngineError> {
        Ok(self.store.get(space, message)?)
    }

    /// The current MLS epoch for an active space (for tests / diagnostics).
    pub fn epoch(&self, space: &SpaceId) -> Option<u64> {
        match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => Some(a.group.epoch()),
            _ => None,
        }
    }

    /// The current epoch's authenticator for an active space (RFC 9420 §8.7),
    /// so a test can tell two devices at the same epoch NUMBER in different
    /// groups (a fork). A secret of the epoch: for tests and local checks only.
    pub fn epoch_authenticator(&self, space: &SpaceId) -> Option<Vec<u8>> {
        match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => Some(a.group.epoch_authenticator()),
            _ => None,
        }
    }

    /// The largest Lamport time an op of `space` may carry in its CURRENT epoch
    /// ([`logical_cap`]; epoch 0 for a space without an active group).
    pub fn current_logical_cap(&self, space: &SpaceId) -> u64 {
        logical_cap(self.epoch(space).unwrap_or(0))
    }

    /// Tick `space`'s Lamport clock for an op we originate there.
    pub(super) fn tick_clock(&mut self, space: &SpaceId) -> u64 {
        self.clocks.entry(space.clone()).or_default().tick()
    }

    /// Merge a Lamport time seen on an op of `space` into that space's clock.
    pub(super) fn observe_clock(&mut self, space: &SpaceId, logical: u64) {
        self.clocks
            .entry(space.clone())
            .or_default()
            .observe(logical);
    }

    /// Whether a locally-issued commit is currently in flight for `space`.
    pub fn has_pending_commit(&self, space: &SpaceId) -> bool {
        matches!(self.spaces.get(space), Some(SpaceEntry::Active(a)) if a.pending.is_some())
    }

    /// Whether `identity` is an ACTIVE member of `space`.
    ///
    /// Lets the host tell a RECONNECTING peer (already in the group, e.g. revived
    /// from its persisted store) apart from a NEW joiner: re-adding an existing
    /// member fails MLS's duplicate-signature-key check, so the host must skip the
    /// add for one that is already a member. A `Joining` (not-yet-welcomed) entry
    /// is not yet a member, so this is `false` for it.
    pub fn is_member(&self, space: &SpaceId, identity: &IdentityId) -> bool {
        matches!(self.spaces.get(space), Some(SpaceEntry::Active(a)) if a.group.is_member(identity))
    }

    /// The device a published KeyPackage presents: its credential is verified
    /// (account log + root-signed cert for the leaf key), but the package's own
    /// signature is not (the verifying add happens in [`Self::add_member`]). The
    /// host pairs this with [`Self::has_device`] to tell a new device (of a new
    /// or an existing member) from a redundant re-add of a device already seated.
    pub fn key_package_device(&self, key_package: &[u8]) -> Result<VerifiedDevice, EngineError> {
        Ok(device_in_key_package(key_package)?)
    }

    /// Whether this exact device has a leaf in `space` (re-adding it would fail
    /// MLS's duplicate-signature-key check).
    pub fn has_device(&self, space: &SpaceId, device_key: &SignatureKey) -> bool {
        matches!(self.spaces.get(space), Some(SpaceEntry::Active(a)) if a.group.has_device(device_key))
    }

    /// This device's id.
    pub fn device_id(&self) -> DeviceId {
        self.device
    }

    /// This device's public signing key.
    pub fn device_key(&self) -> SignatureKey {
        self.device_key.clone()
    }

    /// The OTHER devices seated in `space` (every leaf but ours), as
    /// `(device, account)`: the media plane's call roster. Empty if inactive.
    pub fn peer_devices(&self, space: &SpaceId) -> Vec<(DeviceId, IdentityId)> {
        match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a
                .group
                .devices()
                .into_iter()
                .filter(|(_, d)| d.device_id != self.device)
                .map(|(_, d)| (d.device_id, d.identity))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// The account a device seated in `space` belongs to, or `None`.
    pub fn device_owner(&self, space: &SpaceId, device: &DeviceId) -> Option<IdentityId> {
        match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a
                .group
                .devices()
                .into_iter()
                .find(|(_, d)| &d.device_id == device)
                .map(|(_, d)| d.identity),
            _ => None,
        }
    }

    /// The current roster of `space`: the [`IdentityId`] of every active member,
    /// or an empty vec if we are not an active member. Read-only (no MLS types
    /// leak). The runner reads this to hand the relay the per-space roster that
    /// keys COMMIT retention (a member who joined but never originated must still be
    /// able to pull the commit they missed); the engine also uses it internally
    /// when pruning. See `harmony_relay::Relay::prune` and CLAUDE.md.
    /// Whether this peer buffers and serves catch-up for others, and for how long
    /// (ms) a buffered frame is kept. The host keeps a deleted space (hidden)
    /// that long so the deletion still reaches members who were offline.
    pub fn relay_retention(&self) -> Option<u64> {
        self.relay.relay_enabled().then(|| self.relay.ttl_ms())
    }

    pub fn members(&self, space: &SpaceId) -> Vec<IdentityId> {
        match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a.group.members(),
            _ => Vec::new(),
        }
    }

    /// The spaces we are an ACTIVE member of (a Welcome-completed membership,
    /// not a still-pending join). Lets a host repopulate its UI after a restart:
    /// [`Engine::new`] revives exactly these from the persisted store.
    pub fn active_spaces(&self) -> Vec<SpaceId> {
        self.spaces
            .iter()
            .filter_map(|(id, entry)| match entry {
                SpaceEntry::Active(_) => Some(id.clone()),
                SpaceEntry::Joining(_) => None,
            })
            .collect()
    }

    /// The spaces whose join is still waiting for a Welcome (DEFERRED.md #8):
    /// the host keeps retrying the join request for each, also after a restart.
    pub fn joining_spaces(&self) -> Vec<SpaceId> {
        self.spaces
            .iter()
            .filter_map(|(id, entry)| match entry {
                SpaceEntry::Joining(_) => Some(id.clone()),
                SpaceEntry::Active(_) => None,
            })
            .collect()
    }

    /// The spaces whose stored group no longer seats this device: a commit that
    /// removed us was applied, but the host never left (it stopped first, or an
    /// older build applied it). The host leaves each one quietly at startup.
    pub fn removed_spaces(&self) -> Vec<SpaceId> {
        self.spaces
            .iter()
            .filter_map(|(id, entry)| match entry {
                SpaceEntry::Active(a) if !a.group.is_active() => Some(id.clone()),
                _ => None,
            })
            .collect()
    }

    /// The cached display profile for `identity`, or `None` if we have never
    /// received (or set, for ourselves) one. Read-through to the durable
    /// [`ProfileStore`]; a store read error surfaces as `None` (the UI falls back
    /// to the deterministic identity-derived label/colour).
    pub fn profile(&self, identity: &IdentityId) -> Option<ProfileRecord> {
        self.store.get_profile(identity).ok().flatten()
    }

    /// Our own cached profile, if we have set one.
    pub fn own_profile(&self) -> Option<ProfileRecord> {
        self.profile(&self.me)
    }

    /// Every cached profile, for warming a UI's initial paint. A store read error
    /// surfaces as an empty list.
    pub fn profiles(&self) -> Vec<ProfileRecord> {
        self.store.list_profiles().unwrap_or_default()
    }

    /// The hash of every file (attachment or custom-emoji image) a live message
    /// of `space` references, from the store's reference index, plus the space's
    /// icon (from its agreed context). The relay's file buffer (`docs/relay.md`
    /// §9) uses it to know which buffered files this device wants.
    pub fn space_blob_hashes(&self, space: &SpaceId) -> Vec<[u8; 32]> {
        let mut hashes = self.store.blob_hashes(space).unwrap_or_default();
        if let Some(icon) = self.space_icon(space) {
            if !hashes.contains(&icon.hash) {
                hashes.push(icon.hash);
            }
        }
        hashes
    }

    /// Whether this engine knows we hold the bytes of blob `hash` (we sent it, or
    /// a fetch completed this run). The host's blob store is the authority across
    /// restarts; this is the in-memory view.
    pub fn holds_file(&self, hash: &[u8; 32]) -> bool {
        self.available_files.contains(hash)
    }

    /// The [`FileRef`]s, with their authors, that live messages of `space`
    /// reference among `hashes` (attachments and custom-emoji images; only ops
    /// that pass [`Content::validate`]). Decodes the space's history, so the host
    /// calls it only for a space with a file it lacks (sync model rule R1, the
    /// download reconciler's rescan).
    pub fn file_refs_in(
        &self,
        space: &SpaceId,
        hashes: &HashSet<[u8; 32]>,
    ) -> Vec<(IdentityId, harmony_core_types::FileRef)> {
        let mut out: Vec<(IdentityId, harmony_core_types::FileRef)> = Vec::new();
        for message in self.store.history(space).unwrap_or_default() {
            if message.content.validate().is_err() {
                continue;
            }
            for file in message.content.file_refs() {
                if hashes.contains(&file.hash)
                    && !out
                        .iter()
                        .any(|(author, f)| f.hash == file.hash && *author == message.author)
                {
                    out.push((message.author.clone(), file.clone()));
                }
            }
        }
        out
    }

    /// `space`'s icon, as its agreed context names it (`SpaceMeta::icon`). Only
    /// the reference: the bytes are a blob the host fetches from members.
    pub fn space_icon(&self, space: &SpaceId) -> Option<harmony_core_types::FileRef> {
        self.space_context(space)
            .and_then(|context| context.meta.icon)
    }

    /// Every blob hash we must KEEP locally: the file referenced by any live message
    /// (across all active spaces), every space's icon, plus every cached avatar. The host hands this to
    /// the transport's blob GC as the protect-set — so a file whose message has
    /// EXPIRED (and is therefore no longer in the log) drops out and its bytes are
    /// reclaimed, while a file still referenced by a live message stays. Read-only;
    /// a store read error skips that source rather than failing.
    pub fn referenced_blob_hashes(&self) -> HashSet<[u8; 32]> {
        let mut keep = HashSet::new();
        for space in self.active_spaces() {
            // Attachments, and custom-emoji images (#90) from the space's emoji
            // set and from reactions that carry one: the store's reference index,
            // not a decode of the history.
            if let Ok(hashes) = self.store.blob_hashes(&space) {
                keep.extend(hashes);
            }
            // The space's icon, named by its context rather than by a message.
            if let Some(icon) = self.space_icon(&space) {
                keep.insert(icon.hash);
            }
        }
        // A direct conversation whose request is not accepted yet is no group
        // (not active) but logs our messages, and their files must outlive the wait.
        for conversation in self.direct.keys() {
            if let Ok(hashes) = self.store.blob_hashes(conversation) {
                keep.extend(hashes);
            }
        }
        for profile in self.store.list_profiles().unwrap_or_default() {
            if let Some(avatar) = profile.avatar {
                keep.insert(avatar.hash);
            }
        }
        keep
    }

    /// Update the store-and-forward TTL backstop (ms) at runtime, plumbing to the
    /// [`Relay`]. Affects only how long *future*-buffered frames are retained; the
    /// engine makes no relay/ordering decision here — it forwards the host's
    /// preference to the relay it owns.
    pub fn set_ttl_ms(&mut self, ttl_ms: u64) {
        self.config.ttl_ms = ttl_ms;
        self.relay.set_ttl_ms(ttl_ms);
    }

    /// Recover the owned keystore and store (e.g. to simulate a restart in tests,
    /// or hand the durable store to a new engine instance).
    pub fn into_parts(self) -> (Keystore, S) {
        (self.keystore, self.store)
    }

    // === Space operations (each returns an EngineStep of effects) ===

    /// Run `f` with every store write it makes coalesced into ONE durable sync
    /// ([`WriteBatch`]): a sent or received message used to cost one fsync for the
    /// log append plus one for the MLS state snapshot (and a flushed send queue one
    /// per message). Safe because this engine is sans-io: `f`'s effects (outbound
    /// frames, events) leave only through the returned value, which is handed back
    /// only AFTER `end_batch` made the writes durable — so a frame whose ratchet
    /// advance was batched is never transmitted before that advance is on disk
    /// (the reason `dispatch_send` persists before emitting). If the sync fails the
    /// step is dropped and the error returned, exactly as a failed per-write
    /// persist did before. `f`'s own error takes precedence over a flush or sync
    /// error.
    ///
    /// Group state changed inside the batch is written ONCE per space, at the
    /// end ([`Self::flush_dirty_groups`]), before the sync. That is the same
    /// durability as writing it as it happens (nothing is durable before the
    /// sync, and no effect leaves before it), but a batch that advances a space's
    /// ratchet many times (a catch-up replay) writes the changed entries once, not
    /// per frame. The flush runs even when `f` fails: the in-memory ratchet may
    /// have advanced before the failure, and persisting it is what prevents
    /// secret reuse.
    ///
    /// The store commits the whole batch as one transaction. If that fails,
    /// nothing written in the batch is on disk, so every group written in it
    /// forgets its persisted baseline and is written in full next time.
    fn batched<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, EngineError>,
    ) -> Result<T, EngineError> {
        self.store.begin_batch();
        self.batch_depth = self.batch_depth.saturating_add(1);
        let result = f(self);
        let outermost = self.batch_depth == 1;
        // Flushed while `batch_depth` still counts this batch, so the writes are
        // recorded in `batch_saved` (they are part of the store batch too).
        let flushed = if outermost {
            self.flush_dirty_groups()
        } else {
            Ok(())
        };
        self.batch_depth = self.batch_depth.saturating_sub(1);
        let synced = self.store.end_batch();
        if outermost {
            let saved = std::mem::take(&mut self.batch_saved);
            if synced.is_err() {
                for space in saved {
                    if let Some(SpaceEntry::Active(a)) = self.spaces.get_mut(&space) {
                        a.group.forget_persisted();
                    }
                }
            }
        }
        let value = result?;
        flushed?;
        synced?;
        Ok(value)
    }

    /// Write the group state of every space [`Self::persist_group`] marked dirty
    /// in the batch now ending. A space that is no longer active (left, or
    /// re-joining) is skipped: leaving deletes its state, and writing it back here
    /// would resurrect it. Every dirty space is attempted; the first error is
    /// returned.
    fn flush_dirty_groups(&mut self) -> Result<(), EngineError> {
        let mut first_err = None;
        for space in std::mem::take(&mut self.dirty_groups) {
            if !matches!(self.spaces.get(&space), Some(SpaceEntry::Active(_))) {
                continue;
            }
            if let Err(e) = self.write_group(&space) {
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    /// Persist a space's MLS group state (the entries changed since its last
    /// save) durably, together with
    /// the record of any commit staged in it ([`PendingCommitRecord`]; one store
    /// transaction, so the two never disagree on disk — DEFERRED.md #6c).
    fn persist_group(&mut self, space: &SpaceId) -> Result<(), EngineError> {
        if self.batch_depth > 0 {
            // Written once at the end of the batch (see `batched`).
            if !matches!(self.spaces.get(space), Some(SpaceEntry::Active(_))) {
                return Err(EngineError::Inconsistent(
                    "persist_group called for a non-active channel",
                ));
            }
            self.dirty_groups.insert(space.clone());
            return Ok(());
        }
        self.write_group(space)
    }

    /// Write `space`'s group state (and its pending-commit record) to the store
    /// now, regardless of any open batch.
    fn write_group(&mut self, space: &SpaceId) -> Result<(), EngineError> {
        let Some(SpaceEntry::Active(a)) = self.spaces.get_mut(space) else {
            return Err(EngineError::Inconsistent(
                "persist_group called for a non-active channel",
            ));
        };
        let record = match &a.pending {
            Some(p) => Some(postcard_body(&PendingCommitRecord {
                commit_bytes: p.commit_bytes.clone(),
                intent: p.intent.clone(),
                welcome: p.welcome.clone(),
                welcome_route: p.welcome_route.clone(),
            })?),
            None => None,
        };
        save_group_state(&mut self.store, space, &mut a.group, record.as_deref())?;
        if self.batch_depth > 0 {
            self.batch_saved.insert(space.clone());
        }
        // This write covers any deferred one for the space. Only on success: a
        // failed write leaves the space dirty, so the batch-end flush retries it.
        self.dirty_groups.remove(space);
        Ok(())
    }

    /// Write the whole state of a group we just created or joined, before it is
    /// inserted as an active space (so a failure leaves no space behind).
    fn save_new_group(
        &mut self,
        space: &SpaceId,
        group: &mut SpaceGroup,
    ) -> Result<(), EngineError> {
        save_group_state(&mut self.store, space, group, None)?;
        if self.batch_depth > 0 {
            self.batch_saved.insert(space.clone());
        }
        Ok(())
    }

    /// Persist a commit we JUST staged (add/remove/self_update) before its bytes
    /// leave as an outbound step, so a crash at any later point revives it with its
    /// record and resumes it (DEFERRED.md #6c). If the write fails the staging is
    /// rolled back (nothing was broadcast yet) and the error returned, leaving the
    /// space as it was before the call.
    fn persist_staged(&mut self, space: &SpaceId) -> Result<(), EngineError> {
        // Written NOW, not deferred to the batch end: a failure must be seen here,
        // while the staging can still be rolled back.
        let Err(e) = self.write_group(space) else {
            return Ok(());
        };
        if let Some(SpaceEntry::Active(a)) = self.spaces.get_mut(space) {
            a.pending = None;
            if a.group.discard_pending_commit().is_err() {
                return Err(EngineError::Inconsistent(
                    "a staged commit could not be persisted, nor rolled back",
                ));
            }
        }
        Err(e)
    }
}

/// Write the entries of `group` changed since its last save (and `record`, the
/// pending-commit record, in the same store write), then mark them persisted.
/// On a store error nothing is marked, so the next save repeats the change.
fn save_group_state<S: EngineStore>(
    store: &mut S,
    space: &SpaceId,
    group: &mut SpaceGroup,
    record: Option<&[u8]>,
) -> Result<(), EngineError> {
    let delta = group.state_delta()?;
    store.save_state(
        space,
        GroupStateWrite {
            replace: delta.replace,
            put: &delta.put,
            delete: &delta.delete,
        },
        record,
    )?;
    group.mark_persisted(delta);
    Ok(())
}

mod accounts;
mod bundle;
mod call;
mod codec;
mod commit;
mod deletion;
mod delivery;
mod departures;
mod depot;
mod direct;
mod fork;
pub use depot::{depot_frame_is_commit, DepotApplied, DepotFrame, DEPOT_COMMIT_WINDOW_MS};
pub use direct::{
    DirectPolicy, DirectStatus, DirectSummary, JOIN_ASK_RESEND_MS, MAX_DIRECT_OUTBOX,
    MAX_DIRECT_ROUTES, MAX_REQUEST_ITEMS, MAX_REQUEST_ITEM_BYTES, REQUEST_EXPIRY_MS,
    REQUEST_RESEND_MS, SIBLING_NOTICE_INTERVAL_MS,
};
mod inbound;
mod lifecycle;
mod ops;
mod profile;
mod read_marks;
mod repair;
mod roles;
mod signals;
mod space_context;
pub use roles::{decode_roles, encode_roles, ROLES_VERSION};
pub use space_context::{
    apply_context_edit, authorize_commit, authorize_context_change, authorize_owner,
    context_fully_read, decode_space_context, encode_space_context, AdmissionCheck, ContextRefusal,
};
mod sync;
mod testing;
pub use bundle::NEWCOMER_HISTORY_OPS;
use call::*;
use codec::*;
use commit::*;
use delivery::app_frame_tag;
use inbound::*;

/// One-line helper: an [`EngineStep`] that broadcasts a live MLS frame.
fn broadcast_live(space: &SpaceId, mls: &[u8]) -> EngineStep {
    let mut step = EngineStep::default();
    step.push(Outbound::broadcast(space.clone(), frame_live(mls)));
    step
}

#[cfg(test)]
mod status_view_tests {
    use super::*;

    fn status(state: PresenceState, custom: &str) -> MemberStatus {
        MemberStatus {
            state,
            custom: custom.into(),
            sent_ms: 1,
        }
    }

    /// Sync model rule R4: an account's shown status comes from its ONLINE
    /// devices (all of them when none is online), Do not disturb over Active over
    /// Away, ties to the lowest device, whatever order the beats came in.
    #[test]
    fn the_account_status_is_a_join_of_its_online_devices() {
        let (mac, phone) = (DeviceId([1; 16]), DeviceId([2; 16]));
        let mut devices = BTreeMap::new();
        devices.insert(mac, status(PresenceState::Away, "mac"));
        devices.insert(phone, status(PresenceState::Dnd, "phone"));
        // Both online: Do not disturb anywhere wins.
        assert_eq!(
            account_status_view(&devices, |_| true),
            Some((PresenceState::Dnd, "phone".into()))
        );
        // The phone went offline: its stale choice no longer counts.
        assert_eq!(
            account_status_view(&devices, |d| *d == mac),
            Some((PresenceState::Away, "mac".into()))
        );
        // Nobody online: still a deterministic answer from every device.
        assert_eq!(
            account_status_view(&devices, |_| false),
            Some((PresenceState::Dnd, "phone".into()))
        );
        // A tie goes to the lowest device id.
        devices.insert(phone, status(PresenceState::Away, "phone"));
        assert_eq!(
            account_status_view(&devices, |_| true),
            Some((PresenceState::Away, "mac".into()))
        );
        assert_eq!(account_status_view(&BTreeMap::new(), |_| true), None);
    }
}
