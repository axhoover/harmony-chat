//! The `Engine` itself: the sans-io state machine, its per-channel state, the
//! SFrame call-key derivation, and the inbound/outbound payload helpers.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use harmony_account::{AccountRecord, AccountState, DeviceStatus, MergeOutcome};
use harmony_core_types::{
    validate_custom_emoji, validate_status_custom, AccountAnnounce, AppPayload, AvatarRef,
    CallEvent, ChannelId, Content, DeviceId, EmojiChange, EmojiRef, FileRef, IdentityId, Message,
    MessageId, PresenceBeat, PresenceState, ProfileRecord, Reaction, ReactionOp, ScreenShareBeat,
    SendTime, StatusBeat, TypingBeat, VersionBeat, MAX_MESSAGE_CONTENT_BYTES,
};
use harmony_crypto::{
    device_in_key_package, frame_meta, signer_from_device, ChannelGroup, CryptoError,
    DeviceCredential, Incoming, PendingMember, SignatureKeyPair, VerifiedDevice,
};
use harmony_identity::{verify_profile, Keystore};
// The MLS-exporter -> SFrame `base_key` bridge (`harmony-media-keys`) + the real
// SFrame AEAD (`harmony-media-sframe`) + the sans-io media plane
// (`harmony-media-core`). The engine derives each epoch's `base_key` into an
// engine-owned `SframeProtector`, injects it into a per-channel `MediaEngine`, and
// frames/routes opaque media datagrams through the `EngineStep.media` lane.
// `CipherSuite` is re-exported below for `EngineConfig`.
use harmony_media_core::{MediaConfig, MediaEngine, MediaEvent, TrackId, TrackKind};
use harmony_media_keys::{derive_base_key, mls_kid, MlsBaseKeyProvider, MlsEpochExporter};
use harmony_media_sframe::{CipherSuite, Kid, SframeProtector};
use harmony_ordering::LamportClock;
use harmony_relay::{
    decode_frame, frame_live, frame_relay, resolve_epoch, winner, CommitId, FrameKind,
    InboundFrame, Outcome, Relay, RelayInstance, RelayMsg,
};
use harmony_store::{
    AccountStore, ChannelPeerStore, ChannelTopicStore, GroupStateStore, MediaCounterStore,
    MessageLog, ProfileStore, RelayMarkStore, WriteBatch,
};
use serde::{Deserialize, Serialize};

use crate::config::EngineConfig;
use crate::types::{
    CatchUpApplied, CommitIntent, EngineError, EngineEvent, EngineStep, FileEffect, KeyExchange,
    Outbound, PeerHint, ProfileEffect,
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
    + ChannelPeerStore
    + ChannelTopicStore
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
        + ChannelPeerStore
        + ChannelTopicStore
        + WriteBatch
{
}

/// Minimum gap (ms) between re-issuing a catch-up for the SAME behind-epoch on a
/// channel. Behind-detection escalates immediately to a HIGHER target epoch, but a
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

/// This build's wire-protocol generation — the value advertised in every
/// [`Engine::send_version`] beat and compared against inbound ones to detect skew
/// (Compat-M3, DEFERRED.md #93). A peer that advertises a version GREATER than this
/// is on a newer wire we may not fully understand, so we surface a flip-only
/// [`EngineEvent::PeerVersionAhead`] and the UI prompts the user to update.
///
/// BUMP THIS ON EVERY WIRE-FORMAT CHANGE (a new `AppEnvelope` kind, a new framed
/// `content_kind`, any change to an existing wire struct). It started at 2 (the V2
/// envelope + framed content-ext era, Compat-M1/M2) and is now 3 — bumped when the
/// SKIPPABLE manual-status kind `KIND_STATUS`=5 was added (presence-status milestone),
/// then 4 when channel gossip topics became keyed by a per-channel random topic key
/// carried with the Welcome (DEFERRED.md #105) — a deliberate compat break: a v3 peer
/// derives a different topic and cannot decode the keyed Welcome — then 5 for custom
/// emoji (DEFERRED.md #90): the framed `CONTENT_KIND_EMOJI` content kind and the nested
/// `EmojiRef::Custom` reaction variant (which an older peer drops, by the refresh rule) —
/// then 6 when the SKIPPABLE screen-share start/stop kind `KIND_SCREEN_SHARE`=6 was added
/// (#85a), then 7 for the post-quantum move (docs/post-quantum.md): the hybrid X-Wing
/// MLS ciphersuite, the hybrid X25519MLKEM768 TLS group, AES-256-GCM SFrame and a 256 KiB
/// gossip cap. A hard break: a v6 peer cannot join or read a v7 channel at all (so it
/// never even sees this beat; the bump records the generation) — then 8 for
/// message edit/delete (`CONTENT_KIND_EDIT`/`CONTENT_KIND_DELETE`) and the skippable typing beat
/// (`KIND_TYPING`=7). Then 9 for identity v2 (accounts with per-device MLS leaves,
/// device credentials in leaves and attestations, and the `KIND_ACCOUNT`=8 record): a v8
/// peer cannot parse a v2 credential.
/// It is the monotonic skew signal, NOT the `MessageId` scheme (which stays
/// content-addressed and unchanged across versions).
pub const PROTOCOL_VERSION: u32 = 9;

/// Bounded trust on a peer's ADVERTISED protocol version (mirrors
/// [`EPOCH_BEHIND_LOOKAHEAD`]). A `VersionBeat` is self-asserted by the (authenticated)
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

/// Max bytes of one outbound media datagram payload, handed to every per-channel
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

/// The [`MediaConfig`] every per-channel [`MediaEngine`] is built with: the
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

/// The concrete per-channel media-plane engine: `media-core`'s [`MediaEngine`]
/// injected with the engine-owned [`SframeProtector`] (whose base keys come from the
/// MLS-derived [`MlsBaseKeyProvider`]). The engine OWNS this for the channel's life,
/// so its send-side CTR and base-key cache persist across sends.
type CallMediaEngine = MediaEngine<SframeProtector<MlsBaseKeyProvider>>;

/// Per-channel behind-detection bookkeeping: the highest target epoch we have
/// already issued a catch-up for, and when. Drives the idempotent / rate-limited
/// re-issue rule (see [`Engine::should_flag_behind`]).
struct BehindMark {
    target_epoch: u64,
    last_request_ms: u64,
}

/// Per-channel record of the last profile announcement we broadcast there, used
/// to dedup so a join/membership burst does not re-announce the same profile to
/// the same membership. We re-announce when our profile [`version`](Self::version)
/// changes (a local edit) OR when a member appears who was not in
/// [`roster`](Self::roster) at the last announce (a new joiner who must learn us).
struct AnnounceMark {
    version: u64,
    roster: HashSet<IdentityId>,
}

/// One member's last-known presence on a channel: the latest beat's `online`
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

/// One member's last-known MANUAL status on a channel (the presentation overlay): the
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

/// A locally-issued, staged-but-unmerged commit awaiting finalization.
///
/// DURABLE (DEFERRED.md #6c): every save of the channel's group state also saves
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

/// An active membership in a channel, plus any commit we have in flight for it and
/// its SFrame call-key state (derived from the MLS key schedule; dormant until the
/// media-frame milestone — see [`CallKeys`]).
struct ActiveChannel {
    group: ChannelGroup,
    pending: Option<PendingCommit>,
    /// PASSIVE-peer settle buffer: same-epoch foreign commits collected while we hold
    /// NO local pending commit, resolved to the min-hash winner at window expiry
    /// (HIGH-1). `None` in steady state. Mutually exclusive with [`Self::pending`] —
    /// a local commit is refused while this is open (`CommitInFlight`).
    foreign_settle: Option<ForeignSettle>,
    /// Per-channel SFrame call keys, kept current with the MLS epoch. Built when the
    /// channel becomes active and re-derived at every epoch-establishing transition.
    call_keys: CallKeys,
}

/// Per-channel SFrame call-key state + the media-plane engine, bridged from the MLS
/// key schedule (RFC 9605 §5.2 via `harmony-media-keys`).
///
/// PROTECTOR OWNERSHIP (the central design choice — DEFERRED.md). `MediaEngine`
/// takes its [`FrameProtector`] BY VALUE, so the per-channel [`MediaEngine`] is the
/// HOME of the engine-owned [`SframeProtector`]: its per-`(epoch, kid)` send counter
/// and its [`MlsBaseKeyProvider`] base-key cache live there for the channel's whole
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
    /// The per-channel media-plane engine. Owns the [`SframeProtector`] and the local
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

/// (Re)derive a channel's SFrame call keys for the group's CURRENT MLS epoch, refresh
/// the local + per-member KIDs from live leaf indices (RFC 9605 §5.2), and drive the
/// per-channel [`MediaEngine`] into lockstep (its epoch, local KID, and roster). Run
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
    group: &ChannelGroup,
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

/// Per-channel state: either we have published a KeyPackage and await a Welcome,
/// or we hold an active membership. Both arms are boxed — each wraps a heavy
/// provider-backed OpenMLS value — to keep the enum (and the channel map) compact.
enum ChannelEntry {
    Joining(Box<PendingMember>),
    Active(Box<ActiveChannel>),
}

/// The headless client core. Generic over the durable stores so tests inject
/// `harmony_store::MemoryStore` and production injects `harmony_store::RedbStore`.
pub struct Engine<S> {
    keystore: Keystore,
    me: IdentityId,
    /// This device (identity v2): its id, public key, and the self-contained
    /// credential (account log + root-signed cert) carried in our MLS leaves.
    device: DeviceId,
    device_key: [u8; 32],
    credential: DeviceCredential,
    signer: SignatureKeyPair,
    /// Other accounts' verified state (log, live devices, revocations), learned
    /// from roster credentials and [`AppPayload::Account`] records and persisted
    /// via [`AccountStore`]. The receive path drops frames from any device this
    /// cache does not hold as valid. Our OWN account lives in the keystore.
    accounts: BTreeMap<IdentityId, AccountState>,
    /// Per-channel dedup for our account-record announce: the hash of the record
    /// last announced and the roster it reached (mirrors [`AnnounceMark`]).
    account_announced: HashMap<ChannelId, ([u8; 32], HashSet<IdentityId>)>,
    clock: LamportClock,
    relay: Relay,
    store: S,
    channels: HashMap<ChannelId, ChannelEntry>,
    /// Per-channel behind-detection state, for rate-limiting catch-up requests.
    behind: HashMap<ChannelId, BehindMark>,
    /// Per-channel profile-announcement dedup state (see [`AnnounceMark`]).
    /// In-memory only: a restart simply re-announces on the next trigger.
    announced: HashMap<ChannelId, AnnounceMark>,
    /// Avatar content hashes whose BYTES we hold locally (our own served avatar +
    /// any we have fetched and verified this session). Used to avoid re-fetching an
    /// avatar we already have. In-memory only: a restart starts empty and re-fetches
    /// on demand (the blob store, not this set, is the durable byte cache).
    available_avatars: HashSet<[u8; 32]>,
    /// Maps an avatar hash to the identity whose accepted record references it, so a
    /// completed fetch can resolve the owner (to re-check size and emit the event).
    avatar_owners: HashMap<[u8; 32], IdentityId>,
    /// Per-channel, per-member presence (last heartbeat). In-memory only and
    /// ephemeral: a restart starts empty and re-learns presence from live beats.
    /// Never persisted, never buffered for catch-up (see [`PresenceBeat`]).
    presence: HashMap<ChannelId, HashMap<IdentityId, MemberPresence>>,
    /// Per-channel, per-member MANUAL status (last [`StatusBeat`]): the presentation
    /// overlay (Active/Away/Dnd + custom). In-memory only and ephemeral, exactly like
    /// [`Self::presence`]: never persisted, logged, or relay-observed. Reorder-guarded
    /// by the beat's `sent_ms`; drives the FLIP-ONLY [`EngineEvent::StatusChanged`].
    status: HashMap<ChannelId, HashMap<IdentityId, MemberStatus>>,
    /// Per-channel, per-member last-applied screen-share state (from
    /// [`ScreenShareBeat`]s, ours included): `(sharing, sent_ms)`. In-memory only and
    /// ephemeral, exactly like [`Self::status`]: never persisted, logged, or
    /// relay-observed. Reorder-guarded by `sent_ms`; drives
    /// [`EngineEvent::ScreenShareChanged`] (DEFERRED.md #85a).
    screen_share: HashMap<ChannelId, HashMap<IdentityId, (bool, u64)>>,
    /// Per-channel, per-member last-advertised wire-protocol version (from inbound
    /// [`VersionBeat`]s; Compat-M3, DEFERRED.md #93). The recorded value derives the
    /// "is this peer AHEAD of us?" boolean, so [`EngineEvent::PeerVersionAhead`] stays
    /// FLIP-ONLY (a repeat beat at the same version re-emits nothing). In-memory only
    /// and ephemeral, exactly like [`Self::presence`]: never persisted, logged, or
    /// relay-observed.
    peer_protocols: HashMap<ChannelId, HashMap<IdentityId, u32>>,
    /// `now_ms` of the last auto-deletion sweep, so [`Engine::tick`] throttles it
    /// to [`EXPIRY_SWEEP_INTERVAL_MS`] rather than scanning the log every tick.
    last_expiry_sweep_ms: u64,
    /// Per-channel queue of our own messages that were sent while a local commit was
    /// in flight: held back (already local-echoed + logged) and flushed — re-encrypted
    /// at the new epoch — once the commit finalizes, so they are never encrypted to an
    /// epoch a peer is about to supersede. See [`Engine::dispatch_send`].
    pending_sends: HashMap<ChannelId, Vec<Message>>,
    /// The HIGHEST MLS epoch we have WITNESSED on an inbound frame's cleartext framing
    /// for a channel, folded up ONLY for values within [`EPOCH_BEHIND_LOOKAHEAD`] of our
    /// current epoch (SECURITY engine-1 — a crafted/unreachable cleartext epoch is NOT
    /// folded, so it can never poison this mark). Paired with the group's CURRENT epoch
    /// it DERIVES "am I behind?" ([`Self::is_behind`]): witnessed > current means a peer
    /// committed and we have not caught up yet. DERIVED, not a stored flag, so it
    /// SELF-CLEARS the instant an applied commit brings current up to witnessed. Distinct
    /// from [`Self::behind`], which is catch-up RATE-LIMIT bookkeeping (cleared on any
    /// successful frame) and is NOT a durable behind signal. In-memory only: a restart
    /// re-learns it from live frames (and a restarted peer's revived epoch is already
    /// current for what it holds).
    witnessed_epoch: HashMap<ChannelId, u64>,
    /// Last [`EngineEvent::SyncStateChanged`] value we emitted per channel, so the
    /// sync-state event is FLIP-ONLY (like `SpeakingChanged`): we push it only when
    /// [`Self::is_syncing`] differs from this map (see [`Self::emit_sync_if_changed`]).
    /// In-memory only.
    sync_emitted: HashMap<ChannelId, bool>,
    /// File content hashes whose BYTES we hold locally (a file we sent + any we have
    /// fetched + verified this session). Avoids re-fetching a file we already have.
    /// In-memory only: a restart starts empty and re-fetches on demand (the durable
    /// blob store, not this set, is the byte cache).
    available_files: HashSet<[u8; 32]>,
    /// Nesting depth of [`Self::batched`]; `> 0` while a store write batch is open.
    batch_depth: u32,
    /// Channels whose group state changed inside the open batch and has not been
    /// written yet (see [`Self::persist_group`]). Written once each by
    /// [`Self::flush_dirty_groups`] just before the outermost batch ends, so a
    /// catch-up batch of N frames writes the (whole-group-sized) state blob once,
    /// not N times. Always empty outside a batch.
    dirty_groups: BTreeSet<ChannelId>,
    config: EngineConfig,
}

impl<S: EngineStore> Engine<S> {
    /// Build an engine from an unlocked keystore and durable stores.
    ///
    /// Restart-aware: revives every channel whose group state is persisted (so a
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
            signer_from_device(&seed, &device_key)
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

        let mut clock = LamportClock::new();
        let mut channels = HashMap::new();
        for channel in store.list_channels()? {
            let blob = store.load_state(&channel)?;
            let mut group = ChannelGroup::load_state(&channel, &blob)?;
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
            // so the channel is not wedged (OpenMLS refuses a second pending commit),
            // the pre-#6c behaviour, with its fork residual (DEFERRED.md #6).
            let mut pending = None;
            if group.has_pending_commit() {
                let record = store
                    .load_pending_commit(&channel)?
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
            if let Some(logical) = store.max_logical(&channel)? {
                clock.observe(logical);
            }
            // Derive call keys for the revived epoch. Best-effort: there is no
            // `EngineStep` to surface a Warning into during construction, and the
            // state is dormant, so a failure simply leaves this channel's keys to be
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
            channels.insert(
                channel,
                ChannelEntry::Active(Box::new(ActiveChannel {
                    group,
                    pending,
                    foreign_settle: None,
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
            account_announced: HashMap::new(),
            clock,
            relay,
            store,
            channels,
            behind: HashMap::new(),
            announced: HashMap::new(),
            available_avatars: HashSet::new(),
            avatar_owners: HashMap::new(),
            presence: HashMap::new(),
            status: HashMap::new(),
            screen_share: HashMap::new(),
            peer_protocols: HashMap::new(),
            last_expiry_sweep_ms: 0,
            pending_sends: HashMap::new(),
            witnessed_epoch: HashMap::new(),
            sync_emitted: HashMap::new(),
            available_files: HashSet::new(),
            batch_depth: 0,
            dirty_groups: BTreeSet::new(),
            config,
        };
        // Learn every revived roster's accounts (rotations and devices certified
        // while we were down). Best-effort: there is no step to warn into here.
        let mut scratch = EngineStep::default();
        for channel in engine.active_channels() {
            engine.sync_roster_accounts(&channel, &mut scratch)?;
        }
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

    /// The decrypted, totally-ordered message history for `channel`.
    pub fn history(&self, channel: &ChannelId) -> Result<Vec<Message>, EngineError> {
        Ok(self.store.history(channel)?)
    }

    /// One logged message by id, or `None` if it is not in `channel`'s log. Prefer
    /// this over searching [`Self::history`]: it decodes only the matching row and
    /// searches newest-first (see [`MessageLog::get`]).
    pub fn message(
        &self,
        channel: &ChannelId,
        message: &MessageId,
    ) -> Result<Option<Message>, EngineError> {
        Ok(self.store.get(channel, message)?)
    }

    /// The current MLS epoch for an active channel (for tests / diagnostics).
    pub fn epoch(&self, channel: &ChannelId) -> Option<u64> {
        match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => Some(a.group.epoch()),
            _ => None,
        }
    }

    /// In-crate read surface onto a channel's call-key state: the engine-owned SFrame
    /// protector (persistent send-CTR + the per-epoch `base_key` cache, reached
    /// through the per-channel [`MediaEngine`]), our local KID, and the per-member
    /// expected-KID map at the channel's current MLS epoch — or `None` if `channel`
    /// is not active.
    ///
    /// The PUBLIC media surface ([`Engine::send_media`] / [`Engine::handle_media_inbound`])
    /// is what production uses; this accessor stays `pub(crate)` for the deterministic
    /// in-crate tests that assert the binding / window / round-trip at the protector
    /// level (hence `#[allow(dead_code)]`). Returning a borrow of the engine-owned
    /// provider (not an `Arc`/owned copy) keeps `BaseKeyProvider::base_key`'s
    /// `-> Option<&[u8]>` signature clean (DEFERRED.md, resolved engine-side).
    #[allow(dead_code)]
    pub(crate) fn call_keys(
        &self,
        channel: &ChannelId,
    ) -> Option<(
        &SframeProtector<MlsBaseKeyProvider>,
        Kid,
        &BTreeMap<DeviceId, Kid>,
    )> {
        match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => Some((
                a.call_keys.media.protector(),
                a.call_keys.media.local_kid(),
                &a.call_keys.peer_kids,
            )),
            _ => None,
        }
    }

    /// TEST-ONLY: arm/disarm forced call-key derivation failure on `channel`, so the
    /// deterministic media-lane tests can manufacture a lagged media epoch (a real
    /// OpenMLS group never fails to export, so the staleness guard is otherwise
    /// untestable). A no-op for an inactive channel.
    #[cfg(test)]
    pub(crate) fn test_fail_call_key_derivation(&mut self, channel: &ChannelId, fail: bool) {
        if let Some(ChannelEntry::Active(a)) = self.channels.get_mut(channel) {
            a.call_keys.fail_derivation = fail;
        }
    }

    // === Media plane (the second, parallel plane — see CLAUDE.md "Two-plane model") ===
    //
    // These wire `media-core`'s per-channel `MediaEngine` (fed by the call-key
    // protector) into the engine. Everything is OPAQUE bytes + injected `now_ms`: NO
    // transport, NO codec, NO capture here. The runner's `EngineStep.media` lane is
    // intentionally UNCONSUMED until the datagram carrier lands (DEFERRED.md).

    /// Register a local media `track` (and, per `media-core`'s call-global namespace,
    /// its wire [`TrackKind`]) on `channel`. A peer can only RECEIVE a track kind it
    /// has itself registered, so every participant registers the agreed layout. A
    /// passthrough to the per-channel [`MediaEngine`]; [`EngineError::NotJoined`] for a
    /// channel we are not an active member of.
    pub fn add_local_track(
        &mut self,
        channel: &ChannelId,
        track: TrackId,
        kind: TrackKind,
    ) -> Result<(), EngineError> {
        match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => {
                a.call_keys.media.add_local_track(track, kind);
                Ok(())
            }
            _ => Err(EngineError::NotJoined(channel.clone())),
        }
    }

    /// Stop sending a local `track` on `channel` (the monotonic `frame_seq` is
    /// retained so a later re-add never reuses sequence numbers). [`EngineError::NotJoined`]
    /// if inactive.
    pub fn remove_local_track(
        &mut self,
        channel: &ChannelId,
        track: TrackId,
    ) -> Result<(), EngineError> {
        match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => {
                a.call_keys.media.remove_local_track(track);
                Ok(())
            }
            _ => Err(EngineError::NotJoined(channel.clone())),
        }
    }

    /// Send one encoded media `payload` on `track` of `channel`: SFrame-`protect` the
    /// whole frame at the current call epoch, fragment it under the MTU, and return an
    /// [`EngineStep`] whose `media` lane carries one [`OutboundMedia`] per fragment
    /// (the SAME ciphertext fanned out to every other member — SFrame is symmetric
    /// within the epoch). `keyframe` marks an independently-decodable frame.
    ///
    /// STALENESS GUARD (DEFERRED.md): media MUST NOT be encrypted under a
    /// superseded epoch. If the per-channel [`MediaEngine`]'s epoch lags the MLS
    /// `current_epoch` (a prior best-effort [`Self::refresh_call_keys`] warned and
    /// lagged), we attempt ONE fresh derivation; if it still lags we return
    /// [`EngineError::MediaKeysStale`] and emit NOTHING (never panic, never send on
    /// stale keys). [`EngineError::NotJoined`] for an inactive channel; a
    /// [`MediaCoreError`] (e.g. an empty roster, or an over-MTU config) bubbles as
    /// [`EngineError::MediaCore`].
    pub fn send_media(
        &mut self,
        channel: &ChannelId,
        track: TrackId,
        payload: &[u8],
        keyframe: bool,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        // Is the media epoch behind the MLS epoch? (Read first; the borrow of
        // `self.channels` is released before the best-effort refresh below.)
        let lagging = match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => a.call_keys.media.epoch() != a.group.current_epoch(),
            _ => return Err(EngineError::NotJoined(channel.clone())),
        };
        let mut step = EngineStep::default();
        if lagging {
            // Cheap: re-derive at the current epoch (best-effort; may heal the lag).
            self.refresh_call_keys(channel, &mut step);
        }
        let active = match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(channel.clone())),
        };
        if active.call_keys.media.epoch() != active.group.current_epoch() {
            // Still stale after the refresh attempt: refuse to encrypt on the
            // superseded epoch and emit nothing (the step, incl. any refresh warning,
            // is discarded with the error).
            return Err(EngineError::MediaKeysStale(channel.clone()));
        }
        active
            .call_keys
            .media
            .send_frame(track, payload, keyframe, now_ms)?;
        drain_media(channel, &mut active.call_keys, &mut step);
        Ok(step)
    }

    /// Feed one authenticated inbound media `datagram` from `sender` on `channel` into
    /// the per-channel [`MediaEngine`]: reassemble, and (when a frame completes)
    /// `unprotect` and deliver it. `sender` is the transport-AUTHENTICATED device —
    /// the protector enforces that the datagram's SFrame KID matches the KID expected
    /// for that device's leaf (the RFC 9605 §7.2 binding), so a forged / wrong-KID / non-roster
    /// / malformed datagram yields NO [`EngineEvent::MediaFrame`] and a soft
    /// [`EngineEvent::Warning`] — never an abort. Completed frames surface as
    /// [`EngineEvent::MediaFrame`] (screen: immediately; voice: once its jitter
    /// playout instant arrives, possibly only on a later [`Self::tick`]); voice gaps
    /// surface as [`EngineEvent::MediaLoss`]. [`EngineError::NotJoined`] for an
    /// inactive channel.
    pub fn handle_media_inbound(
        &mut self,
        channel: &ChannelId,
        sender: DeviceId,
        datagram: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        let active = match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(channel.clone())),
        };
        if let Err(e) = active
            .call_keys
            .media
            .handle_inbound(sender, datagram, now_ms)
        {
            // Drop the frame, keep the engine usable (the binding/AEAD doing its job,
            // a malformed datagram, or an unknown peer). A LIVENESS event, not fatal.
            step.events.push(EngineEvent::Warning(format!(
                "dropped an inbound media datagram on channel {channel:?}: {e}"
            )));
            return Ok(step);
        }
        drain_media(channel, &mut active.call_keys, &mut step);
        Ok(step)
    }

    /// The next `now_ms` at which [`Self::tick`] would do media work on `channel`
    /// (release a due voice frame, declare a due voice loss, or GC a stale partial),
    /// or `None` if nothing is pending / the channel is inactive. The runner consults
    /// this to schedule its next `tick` precisely (the carrier milestone).
    pub fn media_poll_timeout(&self, channel: &ChannelId) -> Option<u64> {
        match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => a.call_keys.media.poll_timeout(),
            _ => None,
        }
    }

    /// The current SFrame SEND-counter coordinates for `channel`: `(epoch, local_kid,
    /// next_ctr)`, or `None` if the channel is inactive. `epoch`/`local_kid` are the
    /// pair the next [`Self::send_media`] will protect under (the media engine's
    /// current epoch + our re-stamped local KID); `next_ctr` is the counter that send
    /// would emit.
    ///
    /// The runner reads this to drive DURABLE reserve-ahead persistence of the send
    /// counter (CLAUDE.md NONCE-SAFETY, ACTIVE half): persisting a high-water `>=`
    /// `next_ctr` BEFORE the counter is used means a restart can resume past every
    /// used value, so the AES-CTR counter never restarts at 0 under a reused
    /// `base_key`. No SFrame/OpenMLS type crosses here — [`Kid`] is the shared
    /// media-core type.
    pub fn media_send_ctr(&self, channel: &ChannelId) -> Option<(u64, Kid, u64)> {
        match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => {
                let epoch = a.call_keys.media.epoch();
                let local_kid = a.call_keys.media.local_kid();
                let ctr = a.call_keys.media.protector().current_ctr(epoch, local_kid);
                Some((epoch, local_kid, ctr))
            }
            _ => None,
        }
    }

    /// Resume the SFrame send counter for `channel` at a durably-restored reservation
    /// `ctr`, monotonically (the protector's [`seed_ctr`](harmony_media_sframe::SframeProtector::seed_ctr)
    /// never moves it BACKWARD). Applied ONLY when `(epoch, kid)` matches the channel's
    /// CURRENT epoch + local KID: a reservation for a SUPERSEDED epoch is irrelevant —
    /// a fresh epoch already has a fresh `base_key` and is CTR-0-safe — so a stale
    /// restore is ignored rather than risking a wrong-epoch seed. A no-op for an
    /// inactive channel.
    pub fn seed_media_send_ctr(&mut self, channel: &ChannelId, epoch: u64, kid: Kid, ctr: u64) {
        if let Some(ChannelEntry::Active(a)) = self.channels.get(channel) {
            if a.call_keys.media.epoch() == epoch && a.call_keys.media.local_kid() == kid {
                a.call_keys.media.protector().seed_ctr(epoch, kid, ctr);
            }
        }
    }

    /// Whether a locally-issued commit is currently in flight for `channel`.
    pub fn has_pending_commit(&self, channel: &ChannelId) -> bool {
        matches!(self.channels.get(channel), Some(ChannelEntry::Active(a)) if a.pending.is_some())
    }

    /// Whether we are BEHIND on `channel`: the highest epoch we have witnessed on an
    /// inbound frame exceeds our current group epoch (a peer committed and we have not
    /// caught up). DERIVED from [`Self::witnessed_epoch`] vs the live group epoch, so it
    /// self-clears the moment an applied commit closes the gap. `false` for a channel we
    /// are not an active member of, or one we have never seen a future-epoch frame on.
    ///
    /// SECURITY (engine-1): the witnessed value comes from UNAUTHENTICATED cleartext
    /// framing, so we trust it as a behind-signal ONLY within [`EPOCH_BEHIND_LOOKAHEAD`]
    /// of our current epoch. A value beyond that is crafted/unreachable (no authenticated
    /// commit can reach it under the single-concurrent-commit invariant) and is IGNORED
    /// — it can neither defer our sends nor pin the syncing UI. (The fold in
    /// `process_live` already refuses to store an out-of-window value, so this upper
    /// bound is belt-and-suspenders; kept so a forged value can never wedge us even if a
    /// future fold path changes.)
    fn is_behind(&self, channel: &ChannelId) -> bool {
        match (self.witnessed_epoch.get(channel), self.epoch(channel)) {
            (Some(&witnessed), Some(current)) => {
                witnessed > current && witnessed <= current.saturating_add(EPOCH_BEHIND_LOOKAHEAD)
            }
            _ => false,
        }
    }

    /// Whether a PASSIVE same-epoch foreign-commit settle buffer is OPEN for `channel`
    /// (HIGH-1, L1/Nit-2): a foreign commit for our CURRENT epoch is buffered and not yet
    /// resolved. While open we are mid-resolution at epoch E and the committers may have
    /// already advanced to E+1, so a send issued now would be encrypted at E and DROPPED
    /// by them — it must DEFER (like a pending commit / being behind), and the channel
    /// counts as syncing. A STALE buffer (from an epoch we already advanced past, awaiting
    /// the next tick's discard) does NOT count: its epoch ≠ our current epoch. Always
    /// clears within ≤ one passive window (the resolve/discard `take`s it), so this can
    /// never defer a send permanently.
    fn settling_foreign(&self, channel: &ChannelId) -> bool {
        matches!(
            self.channels.get(channel),
            Some(ChannelEntry::Active(a))
                if matches!(&a.foreign_settle, Some(s) if s.epoch == a.group.epoch())
        )
    }

    /// Whether `channel`'s epoch is IN FLUX: our own commit is pending, we are behind, OR
    /// a passive same-epoch foreign-commit settle buffer is open (HIGH-1). A send issued
    /// while syncing is DEFERRED ([`Self::dispatch_send`]) and the composer shows a
    /// non-blocking indicator (the flip-only [`EngineEvent::SyncStateChanged`]).
    pub fn is_syncing(&self, channel: &ChannelId) -> bool {
        self.has_pending_commit(channel)
            || self.is_behind(channel)
            || self.settling_foreign(channel)
    }

    /// Emit [`EngineEvent::SyncStateChanged`] for `channel` ONLY when [`Self::is_syncing`]
    /// has FLIPPED since the last value we emitted (tracked in [`Self::sync_emitted`]).
    /// Flip-only, like `SpeakingChanged`: never per frame, never twice for the same
    /// state, nothing in steady state. Called wherever the syncing inputs change (a
    /// commit enters/leaves pending, an epoch advances, or we cross into/out of behind).
    fn emit_sync_if_changed(&mut self, channel: &ChannelId, step: &mut EngineStep) {
        let syncing = self.is_syncing(channel);
        let prev = self.sync_emitted.get(channel).copied().unwrap_or(false);
        if syncing != prev {
            self.sync_emitted.insert(channel.clone(), syncing);
            step.events.push(EngineEvent::SyncStateChanged {
                channel: channel.clone(),
                syncing,
            });
        }
    }

    /// Whether `identity` is an ACTIVE member of `channel`.
    ///
    /// Lets the host tell a RECONNECTING peer (already in the group, e.g. revived
    /// from its persisted store) apart from a NEW joiner: re-adding an existing
    /// member fails MLS's duplicate-signature-key check, so the host must skip the
    /// add for one that is already a member. A `Joining` (not-yet-welcomed) entry
    /// is not yet a member, so this is `false` for it.
    pub fn is_member(&self, channel: &ChannelId, identity: &IdentityId) -> bool {
        matches!(self.channels.get(channel), Some(ChannelEntry::Active(a)) if a.group.is_member(identity))
    }

    /// The device a published KeyPackage presents: its credential is verified
    /// (account log + root-signed cert for the leaf key), but the package's own
    /// signature is not (the verifying add happens in [`Self::add_member`]). The
    /// host pairs this with [`Self::has_device`] to tell a new device (of a new
    /// or an existing member) from a redundant re-add of a device already seated.
    pub fn key_package_device(&self, key_package: &[u8]) -> Result<VerifiedDevice, EngineError> {
        Ok(device_in_key_package(key_package)?)
    }

    /// Whether this exact device has a leaf in `channel` (re-adding it would fail
    /// MLS's duplicate-signature-key check).
    pub fn has_device(&self, channel: &ChannelId, device_key: &[u8; 32]) -> bool {
        matches!(self.channels.get(channel), Some(ChannelEntry::Active(a)) if a.group.has_device(device_key))
    }

    /// This device's id.
    pub fn device_id(&self) -> DeviceId {
        self.device
    }

    /// This device's public signing key.
    pub fn device_key(&self) -> [u8; 32] {
        self.device_key
    }

    /// The OTHER devices seated in `channel` (every leaf but ours), as
    /// `(device, account)`: the media plane's call roster. Empty if inactive.
    pub fn peer_devices(&self, channel: &ChannelId) -> Vec<(DeviceId, IdentityId)> {
        match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => a
                .group
                .devices()
                .into_iter()
                .filter(|(_, d)| d.device_id != self.device)
                .map(|(_, d)| (d.device_id, d.identity))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// The account a device seated in `channel` belongs to, or `None`.
    pub fn device_owner(&self, channel: &ChannelId, device: &DeviceId) -> Option<IdentityId> {
        match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => a
                .group
                .devices()
                .into_iter()
                .find(|(_, d)| &d.device_id == device)
                .map(|(_, d)| d.identity),
            _ => None,
        }
    }

    /// The current roster of `channel`: the [`IdentityId`] of every active member,
    /// or an empty vec if we are not an active member. Read-only (no MLS types
    /// leak). The runner reads this to hand the relay the per-channel roster that
    /// keys COMMIT retention (a member who joined but never originated must still be
    /// able to pull the commit they missed); the engine also uses it internally
    /// when pruning. See `harmony_relay::Relay::prune` and CLAUDE.md.
    pub fn members(&self, channel: &ChannelId) -> Vec<IdentityId> {
        match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => a.group.members(),
            _ => Vec::new(),
        }
    }

    /// The channels we are an ACTIVE member of (a Welcome-completed membership,
    /// not a still-pending join). Lets a host repopulate its UI after a restart:
    /// [`Engine::new`] revives exactly these from the persisted store.
    pub fn active_channels(&self) -> Vec<ChannelId> {
        self.channels
            .iter()
            .filter_map(|(id, entry)| match entry {
                ChannelEntry::Active(_) => Some(id.clone()),
                ChannelEntry::Joining(_) => None,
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

    /// Every blob hash we must KEEP locally: the file referenced by any live message
    /// (across all active channels) plus every cached avatar. The host hands this to
    /// the transport's blob GC as the protect-set — so a file whose message has
    /// EXPIRED (and is therefore no longer in the log) drops out and its bytes are
    /// reclaimed, while a file still referenced by a live message stays. Read-only;
    /// a store read error skips that source rather than failing.
    pub fn referenced_blob_hashes(&self) -> HashSet<[u8; 32]> {
        let mut keep = HashSet::new();
        for channel in self.active_channels() {
            if let Ok(history) = self.store.history(&channel) {
                for message in history {
                    match message.content {
                        Content::File(file) => {
                            keep.insert(file.hash);
                        }
                        // Custom-emoji images (#90), from the channel's emoji set and
                        // from reactions that carry one.
                        Content::Emoji(change) => {
                            keep.insert(change.image.hash);
                        }
                        Content::Reaction(reaction) => {
                            if let Some((_, image)) = reaction.emoji.custom() {
                                keep.insert(image.hash);
                            }
                        }
                        _ => {}
                    }
                }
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

    // === Channel operations (each returns an EngineStep of effects) ===

    /// Found a brand-new channel (MLS group) with us as the sole member.
    pub fn create_channel(&mut self, channel: &ChannelId) -> Result<EngineStep, EngineError> {
        if self.channels.contains_key(channel) {
            return Err(EngineError::AlreadyJoined(channel.clone()));
        }
        let group = ChannelGroup::create(channel, &self.signer, &self.credential)?;
        let blob = group.save_state()?;
        self.store.save_state(channel, &blob, None)?;
        self.channels.insert(
            channel.clone(),
            ChannelEntry::Active(Box::new(ActiveChannel {
                group,
                pending: None,
                foreign_settle: None,
                call_keys: CallKeys::new(
                    self.config.call_cipher_suite,
                    self.config.call_epoch_bits,
                    self.device,
                    self.config.media_max_datagram_payload,
                ),
            })),
        );
        let mut step = EngineStep::default();
        step.events
            .push(EngineEvent::ChannelJoined(channel.clone()));
        // Derive call keys for the initial (sole-member) epoch.
        self.epoch_advanced(channel, &mut step)?;
        // No announce here: the founder is the sole member, so there is no one to
        // tell, and a frame encrypted at this epoch is undecryptable by any future
        // joiner anyway. Our profile propagates via `set_profile` and the
        // re-announce when a member is added (both buffered for catch-up).
        // Establish the sync baseline for the new channel (a no-op flip: a sole-member
        // channel is never syncing).
        self.emit_sync_if_changed(channel, &mut step);
        Ok(step)
    }

    /// Publish a KeyPackage so others can add us to `channel`, retaining the
    /// private keys locally for a later [`Engine::join_from_welcome`].
    pub fn publish_key_package(&mut self, channel: &ChannelId) -> Result<EngineStep, EngineError> {
        if self.channels.contains_key(channel) {
            return Err(EngineError::AlreadyJoined(channel.clone()));
        }
        let pending = PendingMember::new(channel);
        let kp = pending.publish_key_package(&self.signer, &self.credential)?;
        self.channels
            .insert(channel.clone(), ChannelEntry::Joining(Box::new(pending)));
        let mut step = EngineStep::default();
        step.key_exchange.push(KeyExchange::KeyPackage {
            channel: channel.clone(),
            bytes: kp,
        });
        Ok(step)
    }

    /// Join `channel` from a Welcome produced by another member's add-commit.
    ///
    /// Consumes the staged [`PendingMember`]; a failed join therefore discards it
    /// (the host must re-publish a key package to retry). On success also emits a
    /// catch-up request so a freshly-joined peer pulls history it predates.
    pub fn join_from_welcome(
        &mut self,
        channel: &ChannelId,
        welcome: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let pending = match self.channels.remove(channel) {
            Some(ChannelEntry::Joining(p)) => p,
            Some(other) => {
                // Not a join in progress: leave state untouched.
                self.channels.insert(channel.clone(), other);
                return Err(EngineError::NotJoining(channel.clone()));
            }
            None => return Err(EngineError::NotJoining(channel.clone())),
        };
        let group = pending.join_from_welcome(welcome)?;
        let blob = group.save_state()?;
        self.store.save_state(channel, &blob, None)?;
        self.channels.insert(
            channel.clone(),
            ChannelEntry::Active(Box::new(ActiveChannel {
                group,
                pending: None,
                foreign_settle: None,
                call_keys: CallKeys::new(
                    self.config.call_cipher_suite,
                    self.config.call_epoch_bits,
                    self.device,
                    self.config.media_max_datagram_payload,
                ),
            })),
        );
        let mut step = EngineStep::default();
        step.events
            .push(EngineEvent::ChannelJoined(channel.clone()));
        // Derive call keys for the just-joined epoch (membership now includes us).
        self.epoch_advanced(channel, &mut step)?;
        self.push_catch_up_request(channel, &mut step)?;
        // Announce-on-join: tell the channel who we are (no-op until a profile is
        // set). Buffered for store-and-forward so a LATER joiner can pull it from
        // us; existing members also re-announce when they observe us added.
        self.maybe_announce(channel, now_ms, &mut step)?;
        // Establish the sync baseline for the just-joined channel (a no-op flip: we
        // joined at the current epoch with nothing pending).
        self.emit_sync_if_changed(channel, &mut step);
        Ok(step)
    }

    /// Ask the channel for everything we have not applied (e.g. on reconnect).
    /// Emits a single relay-control [`Outbound`] carrying our per-responder
    /// cursors; the runner broadcasts it or sends it point-to-point.
    pub fn request_catch_up(&self, channel: &ChannelId) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        self.push_catch_up_request(channel, &mut step)?;
        Ok(step)
    }

    /// Add a member from their published KeyPackage bytes. Stages a PENDING
    /// commit (broadcast now; finalized on [`Engine::tick`] or resolved on a
    /// conflict) and holds the Welcome until the commit is finalized.
    pub fn add_member(
        &mut self,
        channel: &ChannelId,
        key_package: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.add_member_routed(channel, key_package, None, now_ms)
    }

    /// [`Self::add_member`], carrying the host's opaque `route` for the eventual
    /// Welcome (where to deliver it). The route is persisted with the pending commit
    /// and handed back on [`KeyExchange::Welcome::route`], so the Welcome still
    /// reaches the invitee if we restart before the add finalizes.
    pub fn add_member_routed(
        &mut self,
        channel: &ChannelId,
        key_package: &[u8],
        route: Option<PeerHint>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        // Identity v2: never seat a device its account has revoked (or retired by
        // a rotation we know of). The credential itself verifies inside crypto.
        let device = device_in_key_package(key_package)?;
        if !self.device_is_valid(&device.identity, &device.device_key) {
            return Err(EngineError::DeviceNotValid);
        }
        let commit = {
            // Direct field access (not a `&mut self` helper) so `self.signer` can
            // be borrowed disjointly from `self.channels`.
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Err(EngineError::NotJoined(channel.clone())),
            };
            if commit_blocked(active) {
                return Err(EngineError::CommitInFlight(channel.clone()));
            }
            let (commit, welcome) = active.group.add_member(&self.signer, key_package)?;
            active.pending = Some(PendingCommit {
                commit_bytes: commit.clone(),
                intent: CommitIntent::AddMember {
                    key_package: key_package.to_vec(),
                },
                issued_at_ms: now_ms,
                welcome: Some(welcome),
                welcome_route: route,
                revived: false,
            });
            commit
        };
        self.persist_staged(channel)?;
        let mut step = broadcast_live(channel, &commit);
        // Our own commit is now pending: the epoch is in flux until it finalizes.
        self.emit_sync_if_changed(channel, &mut step);
        Ok(step)
    }

    /// Remove a member by their identity. Stages a PENDING commit, like
    /// [`Engine::add_member`].
    pub fn remove_member(
        &mut self,
        channel: &ChannelId,
        identity: &IdentityId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let commit = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Err(EngineError::NotJoined(channel.clone())),
            };
            if commit_blocked(active) {
                return Err(EngineError::CommitInFlight(channel.clone()));
            }
            let commit = active.group.remove_member(&self.signer, identity)?;
            active.pending = Some(PendingCommit {
                commit_bytes: commit.clone(),
                intent: CommitIntent::RemoveMember {
                    identity: identity.clone(),
                },
                issued_at_ms: now_ms,
                welcome: None,
                welcome_route: None,
                revived: false,
            });
            commit
        };
        self.persist_staged(channel)?;
        let mut step = broadcast_live(channel, &commit);
        // Our own commit is now pending: the epoch is in flux until it finalizes.
        self.emit_sync_if_changed(channel, &mut step);
        Ok(step)
    }

    /// Rotate our own leaf key. Stages a PENDING commit, like
    /// [`Engine::add_member`].
    pub fn self_update(
        &mut self,
        channel: &ChannelId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let commit = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Err(EngineError::NotJoined(channel.clone())),
            };
            if commit_blocked(active) {
                return Err(EngineError::CommitInFlight(channel.clone()));
            }
            let commit = active.group.self_update(&self.signer)?;
            active.pending = Some(PendingCommit {
                commit_bytes: commit.clone(),
                intent: CommitIntent::SelfUpdate,
                issued_at_ms: now_ms,
                welcome: None,
                welcome_route: None,
                revived: false,
            });
            commit
        };
        self.persist_staged(channel)?;
        let mut step = broadcast_live(channel, &commit);
        // Our own commit is now pending: the epoch is in flux until it finalizes.
        self.emit_sync_if_changed(channel, &mut step);
        Ok(step)
    }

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
    /// Group-state snapshots changed inside the batch are written ONCE per channel,
    /// at the end ([`Self::flush_dirty_groups`]), before the sync. That is the same
    /// durability as writing each one as it happens (none is durable before the
    /// sync, and no effect leaves before it), but a batch that advances a channel's
    /// ratchet many times (a catch-up replay) rewrites the blob once, not per frame.
    /// The flush runs even when `f` fails: the in-memory ratchet may have advanced
    /// before the failure, and persisting it is what prevents secret reuse.
    fn batched<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, EngineError>,
    ) -> Result<T, EngineError> {
        self.store.begin_batch();
        self.batch_depth = self.batch_depth.saturating_add(1);
        let result = f(self);
        self.batch_depth = self.batch_depth.saturating_sub(1);
        let flushed = if self.batch_depth == 0 {
            self.flush_dirty_groups()
        } else {
            Ok(())
        };
        let synced = self.store.end_batch();
        let value = result?;
        flushed?;
        synced?;
        Ok(value)
    }

    /// Write the group state of every channel [`Self::persist_group`] marked dirty
    /// in the batch now ending. A channel that is no longer active (left, or
    /// re-joining) is skipped: leaving deletes its state, and writing it back here
    /// would resurrect it. Every dirty channel is attempted; the first error is
    /// returned.
    fn flush_dirty_groups(&mut self) -> Result<(), EngineError> {
        let mut first_err = None;
        for channel in std::mem::take(&mut self.dirty_groups) {
            if !matches!(self.channels.get(&channel), Some(ChannelEntry::Active(_))) {
                continue;
            }
            if let Err(e) = self.write_group(&channel) {
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    /// Send text to a channel, kept forever (no auto-deletion). Shorthand for
    /// [`Self::send_text_with_lifetime`] with `lifetime_ms = None`.
    pub fn send_text(
        &mut self,
        channel: &ChannelId,
        text: &str,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.send_text_with_lifetime(channel, text, None, now_ms)
    }

    /// Send text to a channel with an author-chosen auto-deletion window: tick
    /// Lamport, build a content-addressed [`Message`] stamped with `lifetime_ms`
    /// (`None` = keep forever), encrypt it, LOCAL-ECHO it into our own log, buffer
    /// it for store-and-forward, and emit the live [`Outbound`]. Every peer (and we
    /// ourselves) deletes the message once the window elapses — see the
    /// [`Engine::tick`] expiry sweep and the receive-path expiry drop.
    pub fn send_text_with_lifetime(
        &mut self,
        channel: &ChannelId,
        text: &str,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.send_content(
            channel,
            Content::Text(text.to_string()),
            lifetime_ms,
            now_ms,
        )
    }

    /// Send a voice-call presence signal ([`Content::Call`]) on `channel`. Rides the
    /// SAME ordered, encrypted rail as chat (local-echo + store-and-forward), so call
    /// presence converges for offline peers too. Kept forever (`lifetime_ms = None`):
    /// it is a small status record, and the app folds the Join/Leave stream to derive
    /// who is in the call and to render the "started a call" / "Call ended" lines.
    pub fn send_call_event(
        &mut self,
        channel: &ChannelId,
        kind: CallEvent,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.send_content(channel, Content::Call(kind), None, now_ms)
    }

    /// Send an @-mention message ([`Content::Mention`]) on `channel`: the display
    /// `text` plus the EXACT [`IdentityId`]s the author selected at compose time.
    /// Rides the SAME path as [`Self::send_text_with_lifetime`] (local-echo +
    /// store-and-forward + the disappearing-message window). The RECEIVE path needs
    /// no change: a `Content::Mention` is just another `AppPayload::Chat(Message)`,
    /// so the author==MLS-sender binding (see `process_live`), the expiry drop, store
    /// append, and store-and-forward all apply unchanged — the engine never
    /// interprets `mentions` (it is rendered/flagged entirely in the app).
    pub fn send_mention(
        &mut self,
        channel: &ChannelId,
        text: &str,
        mentions: Vec<IdentityId>,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.send_content(
            channel,
            Content::Mention {
                text: text.to_string(),
                mentions,
            },
            lifetime_ms,
            now_ms,
        )
    }

    /// Send a reaction ([`Content::Reaction`]) on `channel`: the local user `op`s
    /// `emoji` on `target`. Rides the SAME local-echo + store-and-forward path as
    /// [`Self::send_mention`]; `lifetime_ms` is `None` — a reaction has no independent
    /// auto-delete, and an orphaned reaction (its target later expired or was deleted)
    /// just folds onto a missing target and renders nothing.
    ///
    /// The RECEIVE path is ALREADY COMPLETE and needs no change: a `Content::Reaction`
    /// is just another `AppPayload::Chat(Message)`, so the author==MLS-sender binding
    /// (see [`Self::process_live`]) authenticates the reactor for free, `history()`
    /// returns it, and store / store-and-forward apply unchanged. The engine NEVER
    /// folds or interprets reactions — the app derives counts/chips from the ordered
    /// log (each `(target, emoji, reactor)` key is single-writer, so it converges with
    /// no conflict resolution).
    pub fn send_reaction(
        &mut self,
        channel: &ChannelId,
        target: MessageId,
        emoji: EmojiRef,
        op: ReactionOp,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        // A custom emoji must be valid before anything is ticked or sent (#90); every
        // receiver re-validates before fetching or showing it.
        if let Some((name, image)) = emoji.custom() {
            validate_custom_emoji(name, image)?;
        }
        self.send_content(
            channel,
            Content::Reaction(Reaction { target, emoji, op }),
            None,
            now_ms,
        )
    }

    /// Add a custom emoji to, or remove it from, `channel`'s shared emoji set
    /// (DEFERRED.md #90) by sending a logged [`Content::Emoji`]. The image must already
    /// be served from our blob store (the runner does that); only its [`FileRef`]
    /// travels. Validated with [`validate_custom_emoji`] before anything is ticked or
    /// sent. Never auto-deletes (`lifetime_ms` is `None`): the set must outlive the
    /// chat around it. The engine never folds the set; the app does, from the log.
    pub fn send_custom_emoji(
        &mut self,
        channel: &ChannelId,
        name: &str,
        image: FileRef,
        op: ReactionOp,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        validate_custom_emoji(name, &image)?;
        self.send_content(
            channel,
            Content::Emoji(EmojiChange {
                name: name.to_string(),
                image,
                op,
            }),
            None,
            now_ms,
        )
    }

    /// Send a reply ([`Content::Reply`]) on `channel`: the body `text` (with optional
    /// captured @-mentions) quoting the `reply_to` target. Rides the SAME local-echo +
    /// store-and-forward path as [`Self::send_mention`], so it inherits the
    /// content-addressed id, author==MLS-sender binding, and disappearing-message
    /// window for free.
    ///
    /// Unlike the current content set, a reply is a NEW top-level variant, so it rides
    /// the FRAMED `KIND_CHAT_EXT` wire path (see [`encode_chat_body`]) — a pre-Reply
    /// peer renders it as a [`Content::Unknown`] placeholder instead of dropping it
    /// (Compat-M2, DEFERRED.md #93). The receive path is otherwise unchanged: a decoded
    /// `Content::Reply` flows through [`Self::process_live`]'s Chat arm like any chat.
    pub fn send_reply(
        &mut self,
        channel: &ChannelId,
        reply_to: MessageId,
        text: &str,
        mentions: Vec<IdentityId>,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.send_content(
            channel,
            Content::Reply {
                reply_to,
                text: text.to_string(),
                mentions,
            },
            lifetime_ms,
            now_ms,
        )
    }

    /// Edit one of our OWN earlier messages on `channel`: replace its text with
    /// `text` (+ the @-mentions captured for it) by sending a logged
    /// [`Content::Edit`]. Only text, mention and reply messages can be edited
    /// ([`Content::is_editable`]), and only by their author; anything else is refused
    /// with [`EngineError::NotRevisable`] before the clock ticks. The edit inherits
    /// the target's REMAINING auto-delete window, so edited text never outlives the
    /// message it replaces. The app folds edits from the log (newest wins).
    pub fn send_edit(
        &mut self,
        channel: &ChannelId,
        target: MessageId,
        text: &str,
        mentions: Vec<IdentityId>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let original = self.own_revisable(channel, &target, "edit", now_ms)?;
        if !original.content.is_editable() {
            return Err(EngineError::NotRevisable {
                action: "edit",
                reason: "only text messages can be edited",
            });
        }
        let lifetime = remaining_lifetime(&original, now_ms);
        self.send_content(
            channel,
            Content::Edit {
                target,
                text: text.to_string(),
                mentions,
            },
            lifetime,
            now_ms,
        )
    }

    /// Delete one of our OWN earlier messages on `channel` for everyone: send a
    /// logged [`Content::Delete`] (so peers, including ones that catch up later,
    /// hide it) and erase the target and our edits of it from our own log. Only a
    /// chat line ([`Content::is_chat_line`]) we authored can be deleted; anything
    /// else is refused with [`EngineError::NotRevisable`] before the clock ticks.
    /// The delete inherits the target's remaining auto-delete window.
    ///
    /// Peers that hold the message erase it too when the delete arrives (see
    /// [`Self::erase_deleted`]), but a deletion cannot reach a copy someone already
    /// saved elsewhere, and the relay still replays the target's ciphertext to a
    /// catching-up peer, which then hides it because the delete follows.
    pub fn send_delete(
        &mut self,
        channel: &ChannelId,
        target: MessageId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let original = self.own_revisable(channel, &target, "delete", now_ms)?;
        if !original.content.is_chat_line() {
            return Err(EngineError::NotRevisable {
                action: "delete",
                reason: "only chat messages can be deleted",
            });
        }
        let lifetime = remaining_lifetime(&original, now_ms);
        self.batched(|engine| {
            let mut step = engine.send_content_unbatched(
                channel,
                Content::Delete {
                    target: target.clone(),
                },
                lifetime,
                now_ms,
            )?;
            engine.erase_deleted(channel, &original, &mut step)?;
            Ok(step)
        })
    }

    /// The message `target` from our own log, if WE authored it and it has not
    /// expired; otherwise [`EngineError::NotRevisable`]. Shared by edit and delete.
    fn own_revisable(
        &self,
        channel: &ChannelId,
        target: &MessageId,
        action: &'static str,
        now_ms: u64,
    ) -> Result<Message, EngineError> {
        let original = self
            .store
            .get(channel, target)?
            .filter(|m| !m.is_expired(now_ms))
            .ok_or(EngineError::NotRevisable {
                action,
                reason: "it is not in this channel's history",
            })?;
        if original.author != self.me {
            return Err(EngineError::NotRevisable {
                action,
                reason: "it was sent by someone else",
            });
        }
        Ok(original)
    }

    /// Erase a deleted message `target` from `channel`'s log, together with every
    /// [`Content::Edit`] of it by its author, and surface one
    /// [`EngineEvent::MessageDeleted`] per erased row. The [`Content::Delete`] itself
    /// stays logged, so a later redelivery of the target is still hidden (the app
    /// folds it away). Only called once the delete's author is known to be the
    /// target's author.
    fn erase_deleted(
        &mut self,
        channel: &ChannelId,
        target: &Message,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // Deletions are rare user actions, so one scan for the target's edits is fine.
        let edits: Vec<MessageId> = self
            .store
            .history(channel)?
            .into_iter()
            .filter(|m| {
                m.author == target.author
                    && matches!(&m.content, Content::Edit { target: t, .. } if *t == target.id)
            })
            .map(|m| m.id)
            .collect();
        for id in std::iter::once(target.id.clone()).chain(edits) {
            self.store.remove(channel, &id)?;
            // Never resurrect it from the deferred-send queue either.
            if let Some(queued) = self.pending_sends.get_mut(channel) {
                queued.retain(|m| m.id != id);
            }
            step.events.push(EngineEvent::MessageDeleted {
                channel: channel.clone(),
                message: id,
            });
        }
        Ok(())
    }

    /// Shared send body for any [`Content`]: tick Lamport, build a content-addressed
    /// [`Message`] stamped with `lifetime_ms`, local-echo it into our own log, and
    /// dispatch it (broadcast now, or defer past a pending commit — see
    /// [`Engine::dispatch_send`]). See [`Engine::send_text_with_lifetime`] for the
    /// disappearing-message semantics.
    fn send_content(
        &mut self,
        channel: &ChannelId,
        content: Content,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.batched(|engine| engine.send_content_unbatched(channel, content, lifetime_ms, now_ms))
    }

    /// The body of [`Self::send_content`], run inside its store write batch.
    fn send_content_unbatched(
        &mut self,
        channel: &ChannelId,
        content: Content,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        // Don't tick the clock for a channel we cannot send to.
        if !matches!(self.channels.get(channel), Some(ChannelEntry::Active(_))) {
            return Err(EngineError::NotJoined(channel.clone()));
        }
        // #7 hard guard (defense in depth): refuse a content whose postcard size
        // exceeds the inline gossip cap BEFORE consuming a Lamport tick, an MLS
        // ratchet generation, or a local echo — so an oversize frame can never reach
        // the ~4 KiB-capped overlay. The app proactively blob-ifies an over-cap paste
        // (sends it as a `.txt`), but this closes #7 even for a rare mention-heavy
        // message the app's text-length check might underestimate.
        let content_len = postcard::to_allocvec(&content)
            .map_err(|e| EngineError::Serialization(e.to_string()))?
            .len();
        if content_len > MAX_MESSAGE_CONTENT_BYTES {
            return Err(EngineError::MessageTooLarge {
                len: content_len,
                max: MAX_MESSAGE_CONTENT_BYTES,
            });
        }
        let logical = self.clock.tick();
        let id = message_id(&self.me, channel, logical, &content)?;
        let message = Message {
            id,
            channel: channel.clone(),
            author: self.me.clone(),
            time: SendTime {
                logical,
                wall_clock_ms: now_ms,
            },
            content,
            lifetime_ms,
        };

        // Local echo into our own log immediately (the UI shows it at once).
        self.store.append(message.clone())?;
        let mut step = EngineStep::default();
        step.events
            .push(EngineEvent::MessageReceived(message.clone()));
        // Encrypt + broadcast now, OR defer if a commit is in flight (see
        // `dispatch_send` — never encrypt at an epoch we are about to supersede).
        self.dispatch_send(channel, message, now_ms, &mut step)?;
        Ok(step)
    }

    /// Encrypt `message` at the channel's CURRENT epoch and emit the live
    /// [`Outbound`] (tagged with its id so the runner reports the send outcome) —
    /// UNLESS a local commit is in flight, in which case the message is QUEUED to be
    /// flushed (re-encrypted) once that commit finalizes/resolves and the epoch
    /// advances.
    ///
    /// Why defer: an app frame is encrypted to a specific epoch. If we encrypt at
    /// epoch E while our own add/remove/update commit is pending, a peer that
    /// applies the commit first jumps to E+1 and DROPS our E-frame as stale — the
    /// message is silently eaten, yet our overlay neighbour count made it look sent.
    /// Deferring until the epoch settles (then sending at E+1, the epoch every peer —
    /// including a just-added member — converges to) closes that window. This does
    /// NOT touch the store or emit a local echo; the caller already did.
    fn dispatch_send(
        &mut self,
        channel: &ChannelId,
        message: Message,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // Defer if our OWN commit is in flight OR we are BEHIND (a peer committed and we
        // have not caught up). Either way encrypting now targets a soon-superseded epoch
        // that ahead peers DROP; queue instead and the epoch-advance sites flush at the
        // converged epoch. `is_behind` is DERIVED, so once an applied commit closes the
        // gap the SAME flush re-runs this and the send goes out (still-behind => re-queue,
        // self-correcting across a multi-epoch gap).
        // Also defer while a PASSIVE same-epoch settle buffer is open (HIGH-1, L1): we
        // are mid-resolution at epoch E while the committers may already be at E+1, so a
        // frame encrypted at E would be dropped by them; the resolve's
        // `flush_pending_sends` re-encrypts the queue at the converged epoch.
        let defer = matches!(
            self.channels.get(channel),
            Some(ChannelEntry::Active(a)) if a.pending.is_some()
        ) || self.is_behind(channel)
            || self.settling_foreign(channel);
        if defer {
            self.pending_sends
                .entry(channel.clone())
                .or_default()
                .push(message);
            return Ok(());
        }

        let origin = message.id.clone();
        let plaintext = encode_payload(&AppPayload::Chat(message))?;
        let mls = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Err(EngineError::NotJoined(channel.clone())),
            };
            active.group.encrypt_app(&self.signer, &plaintext)?
        };
        // Buffer so we can serve this frame to catch-up peers.
        self.relay
            .observe(channel, &self.me, now_ms, FrameKind::App, mls.clone());
        // `encrypt_app` advanced our MLS sender ratchet. Persist it NOW: only
        // commits persisted before, so a restart would rewind the ratchet and the
        // next send would reuse an already-consumed generation (SecretReuseError on
        // every receiver). See `persist_group`.
        self.persist_group(channel)?;
        step.outbound.push(Outbound {
            channel: channel.clone(),
            frame: frame_live(&mls),
            origin: Some(origin),
        });
        Ok(())
    }

    /// Flush every message queued for `channel` while a commit was pending,
    /// re-encrypting each at the channel's NOW-CURRENT (post-merge) epoch. Called
    /// from every epoch-advancing path (commit finalize / conflict win/loss / a
    /// foreign commit applied). A no-op if nothing was queued. The messages are
    /// already in the log (local-echoed at send time); this only puts them on the
    /// wire, now at an epoch peers can decrypt.
    fn flush_pending_sends(
        &mut self,
        channel: &ChannelId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        if let Some(queued) = self.pending_sends.remove(channel) {
            for message in queued {
                // `pending` is now None (the commit just merged), so this takes the
                // live-send path and encrypts at the new epoch.
                self.dispatch_send(channel, message, now_ms, step)?;
            }
        }
        Ok(())
    }

    /// Re-send a previously-sent message (typically one the UI flagged as failed):
    /// look it up in the log by id and dispatch it at the channel's CURRENT epoch
    /// (re-encrypting — NOT replaying stale bytes, which a later epoch change would
    /// have made undecryptable). If a commit is in flight it is re-queued like a
    /// fresh send. A no-op (empty step) if the message is not in the log. Does not
    /// re-echo (the UI already shows it).
    pub fn resend(
        &mut self,
        channel: &ChannelId,
        message: &MessageId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.batched(|engine| engine.resend_unbatched(channel, message, now_ms))
    }

    /// The body of [`Self::resend`], run inside its store write batch.
    fn resend_unbatched(
        &mut self,
        channel: &ChannelId,
        message: &MessageId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        if let Some(message) = self.store.get(channel, message)? {
            self.dispatch_send(channel, message, now_ms, &mut step)?;
        }
        Ok(step)
    }

    /// Send a file attachment: only the [`FileRef`] metadata travels on the wire
    /// (and is logged) — the bytes were already served as a blob by the runner and
    /// move out of band on demand. Validates the ref (caps), builds a
    /// [`Content::File`] [`Message`] stamped with `lifetime_ms`, local-echoes it, and
    /// dispatches it (queued behind a pending commit, same as text — see
    /// [`Self::dispatch_send`]). Records the file hash as locally available so we
    /// never try to fetch our own file. Returns [`EngineError::InvalidFile`] (and
    /// changes nothing) if the ref is invalid.
    pub fn send_file(
        &mut self,
        channel: &ChannelId,
        file: FileRef,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.batched(|engine| engine.send_file_unbatched(channel, file, lifetime_ms, now_ms))
    }

    /// The body of [`Self::send_file`], run inside its store write batch.
    fn send_file_unbatched(
        &mut self,
        channel: &ChannelId,
        file: FileRef,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        if !matches!(self.channels.get(channel), Some(ChannelEntry::Active(_))) {
            return Err(EngineError::NotJoined(channel.clone()));
        }
        file.validate()
            .map_err(|e| EngineError::InvalidFile(e.to_string()))?;
        let logical = self.clock.tick();
        let content = Content::File(file.clone());
        let id = message_id(&self.me, channel, logical, &content)?;
        let message = Message {
            id,
            channel: channel.clone(),
            author: self.me.clone(),
            time: SendTime {
                logical,
                wall_clock_ms: now_ms,
            },
            content,
            lifetime_ms,
        };
        // We hold our own file's bytes already; never fetch them.
        self.available_files.insert(file.hash);
        self.store.append(message.clone())?;
        let mut step = EngineStep::default();
        step.events
            .push(EngineEvent::MessageReceived(message.clone()));
        self.dispatch_send(channel, message, now_ms, &mut step)?;
        Ok(step)
    }

    /// Intent: if `message` on `channel` is a [`Content::File`] whose BYTES we do not
    /// hold locally, emit a [`FileEffect::FetchFile`] to pull them from `peer`. Pure:
    /// no state change. The host calls this on a click-to-fetch (it has only the id).
    /// A no-op if the message is unknown, is not a file, or we already hold the bytes.
    /// A host that already holds the [`FileRef`] (a live-received file message)
    /// should call [`Self::fetch_file_ref_if_missing`] and skip the log lookup.
    pub fn fetch_file_if_missing(
        &mut self,
        channel: &ChannelId,
        message: &MessageId,
        peer: PeerHint,
    ) -> Result<EngineStep, EngineError> {
        match self.store.get(channel, message)?.map(|m| m.content) {
            Some(Content::File(file)) => Ok(self.fetch_file_ref_if_missing(file, peer)),
            _ => Ok(EngineStep::default()),
        }
    }

    /// Intent: emit a [`FileEffect::FetchFile`] for `file` from `peer` unless we
    /// already hold its BYTES. Pure (no state change, no store access). The host
    /// calls this with the [`FileRef`] of a file message it just received; `file`
    /// is the logged ref, so it is trusted exactly as much as that message.
    pub fn fetch_file_ref_if_missing(&self, file: FileRef, peer: PeerHint) -> EngineStep {
        let mut step = EngineStep::default();
        if !self.available_files.contains(&file.hash) {
            step.file_io.push(FileEffect::FetchFile {
                provider: peer,
                file,
            });
        }
        step
    }

    /// A fetch for `hash` completed: the runner's transport pulled the blob into the
    /// local store, bao-verified against `hash` as it streamed and size-checked against
    /// the [`FileRef`] (`harmony_transport::IrohTransport::fetch_file`). The bytes never
    /// pass through the engine (DEFERRED.md #24), so there is nothing left to verify
    /// here: mark the file locally available and emit [`EngineEvent::FileAvailable`].
    pub fn on_file_fetched(&mut self, hash: [u8; 32]) -> EngineStep {
        let mut step = EngineStep::default();
        self.available_files.insert(hash);
        step.events.push(EngineEvent::FileAvailable { hash });
        step
    }

    /// A blob fetch for a file failed (provider unreachable / sender offline, a
    /// timeout, an unknown hash, or a length/hash mismatch). Surfaces a soft
    /// [`EngineEvent::FileUnavailable`] so the UI can clear its "downloading" state
    /// and offer a retry; no state change here. The host MAY retry (a click-to-fetch);
    /// the engine never auto-retries.
    pub fn on_file_fetch_failed(&mut self, hash: [u8; 32], reason: String) -> EngineStep {
        let mut step = EngineStep::default();
        step.events
            .push(EngineEvent::FileUnavailable { hash, reason });
        step
    }

    /// Delete a locally-held message from the durable log by id.
    ///
    /// Intended for a FAILED send the user chooses to discard: that frame never
    /// reached anyone else, so dropping our local copy keeps no one out of sync.
    /// (Deleting a message others already hold removes it only HERE — there is no
    /// retraction protocol; that is a deliberate non-goal of this feature.) Emits
    /// [`EngineEvent::MessageDeleted`] so the UI can drop it from the feed.
    pub fn delete_message(
        &mut self,
        channel: &ChannelId,
        message: &MessageId,
    ) -> Result<EngineStep, EngineError> {
        self.store.remove(channel, message)?;
        // If it was still queued behind a pending commit (deleted before it ever
        // went out), drop it from the queue so the flush does not resurrect it.
        if let Some(queued) = self.pending_sends.get_mut(channel) {
            queued.retain(|m| &m.id != message);
        }
        let mut step = EngineStep::default();
        step.events.push(EngineEvent::MessageDeleted {
            channel: channel.clone(),
            message: message.clone(),
        });
        Ok(step)
    }

    /// Broadcast an ephemeral presence beat on `channel`: `online` true for a
    /// periodic heartbeat, false for a clean-quit goodbye. Encrypts an
    /// [`AppPayload::Presence`] app frame and emits a single live [`Outbound`] with
    /// NO `origin` (so it carries no send-outcome tracking). It is NOT logged and
    /// NOT observed by the relay — presence is ephemeral and meaningless once stale.
    ///
    /// A no-op (empty step) for a channel we are not an active member of, so the
    /// runner can beat every active channel without pre-checking membership.
    ///
    /// COST: `encrypt_app` advances our MLS application ratchet, so we persist the
    /// group state (same rule as [`Self::send_text`]) to avoid a restart rewinding
    /// it. Each beat therefore costs one ratchet generation + one state snapshot;
    /// see [`PresenceBeat`] for the catch-up interaction this implies.
    pub fn send_presence(
        &mut self,
        channel: &ChannelId,
        online: bool,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let beat = PresenceBeat {
            online,
            sent_ms: now_ms,
        };
        let plaintext = encode_payload(&AppPayload::Presence(beat))?;
        let mls = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Ok(EngineStep::default()),
            };
            active.group.encrypt_app(&self.signer, &plaintext)?
        };
        // Ratchet advanced; persist it. NOT appended to the log, NOT relay-observed.
        self.persist_group(channel)?;
        Ok(broadcast_live(channel, &mls))
    }

    /// Broadcast our wire-protocol-version advertisement on `channel` (Compat-M3,
    /// DEFERRED.md #93): encrypts an [`AppPayload::Version`] app frame carrying
    /// [`PROTOCOL_VERSION`] and emits a single live [`Outbound`] with NO `origin`.
    /// Mirrors [`Self::send_presence`] exactly — it is NOT logged and NOT observed by
    /// the relay (ephemeral; a stale version advertisement must never replay to a
    /// catching-up peer), and a no-op (empty step) for a channel we are not an active
    /// member of, so the runner can advertise on every active channel without a
    /// membership pre-check. `now_ms` is accepted for signature symmetry with the
    /// presence/heartbeat plumbing the runner calls it alongside; a version beat
    /// carries no timestamp of its own.
    ///
    /// COST: `encrypt_app` advances our MLS application ratchet, so we persist the
    /// group state (same rule as [`Self::send_presence`]).
    pub fn send_version(
        &mut self,
        channel: &ChannelId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let _ = now_ms; // no per-beat timestamp; param mirrors send_presence
        let plaintext = encode_payload(&AppPayload::Version(VersionBeat {
            protocol: PROTOCOL_VERSION,
        }))?;
        let mls = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Ok(EngineStep::default()),
            };
            active.group.encrypt_app(&self.signer, &plaintext)?
        };
        // Ratchet advanced; persist it. NOT appended to the log, NOT relay-observed.
        self.persist_group(channel)?;
        Ok(broadcast_live(channel, &mls))
    }

    /// Broadcast our MANUAL status on `channel`: the chosen [`PresenceState`] + an
    /// optional `custom` message (a presentation overlay on the auto online/offline
    /// dot). Mirrors [`Self::send_presence`] exactly — encrypts an
    /// [`AppPayload::Status`] app frame, emits a single `origin`-less live
    /// [`Outbound`], is NOT logged and NOT relay-observed (ephemeral; a stale status
    /// must never replay to a catching-up peer), and is a no-op (empty step) for a
    /// channel we are not an active member of.
    ///
    /// `custom` is validated against its caps + control-char rule
    /// ([`validate_status_custom`]) BEFORE any ratchet generation; an invalid custom
    /// returns [`EngineError::Status`] and emits nothing.
    ///
    /// COST: `encrypt_app` advances our MLS application ratchet, so we persist the
    /// group state (same rule as [`Self::send_presence`]).
    pub fn send_status(
        &mut self,
        channel: &ChannelId,
        state: PresenceState,
        custom: &str,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        validate_status_custom(custom)?;
        let beat = StatusBeat {
            state,
            custom: custom.to_string(),
            sent_ms: now_ms,
        };
        let plaintext = encode_payload(&AppPayload::Status(beat))?;
        let mls = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Ok(EngineStep::default()),
            };
            active.group.encrypt_app(&self.signer, &plaintext)?
        };
        // Ratchet advanced; persist it. NOT appended to the log, NOT relay-observed.
        self.persist_group(channel)?;
        Ok(broadcast_live(channel, &mls))
    }

    /// Broadcast an ephemeral "I am typing" beat on `channel` (see [`TypingBeat`]).
    /// Mirrors [`Self::send_status`]: one `origin`-less live [`Outbound`], NOT logged
    /// and NOT relay-observed, and a no-op (empty step) for a channel we are not an
    /// active member of. The caller throttles how often it beats (the runner sends
    /// at most one per channel every few seconds).
    ///
    /// COST: like every ephemeral beat it advances our MLS application ratchet, so we
    /// persist the group state.
    pub fn send_typing(
        &mut self,
        channel: &ChannelId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let plaintext = encode_payload(&AppPayload::Typing(TypingBeat { sent_ms: now_ms }))?;
        let mls = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Ok(EngineStep::default()),
            };
            active.group.encrypt_app(&self.signer, &plaintext)?
        };
        self.persist_group(channel)?;
        Ok(broadcast_live(channel, &mls))
    }

    /// Broadcast that we STARTED (`sharing = true`) or STOPPED (`sharing = false`)
    /// sharing our screen on `channel` (DEFERRED.md #85a). The runner calls it once per
    /// transition, never periodically. Mirrors [`Self::send_status`]: encrypts an
    /// [`AppPayload::ScreenShare`] app frame, emits a single `origin`-less live
    /// [`Outbound`], is NOT logged and NOT relay-observed (a stale share state must
    /// never replay to a catching-up peer), and is a no-op (empty step) for a channel
    /// we are not an active member of.
    ///
    /// The step also carries our OWN [`EngineEvent::ScreenShareChanged`] (applied
    /// through the same reorder guard as an inbound beat), so the local UI clears the
    /// self-preview tile on stop as promptly as a viewer clears the remote one.
    ///
    /// COST: `encrypt_app` advances our MLS application ratchet, so we persist the
    /// group state (same rule as [`Self::send_presence`]).
    pub fn send_screen_share(
        &mut self,
        channel: &ChannelId,
        sharing: bool,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let beat = ScreenShareBeat {
            sharing,
            sent_ms: now_ms,
        };
        let plaintext = encode_payload(&AppPayload::ScreenShare(beat))?;
        let mls = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Ok(EngineStep::default()),
            };
            active.group.encrypt_app(&self.signer, &plaintext)?
        };
        // Ratchet advanced; persist it. NOT appended to the log, NOT relay-observed.
        self.persist_group(channel)?;
        let mut step = broadcast_live(channel, &mls);
        let me = self.me.clone();
        self.apply_screen_share(channel, &me, beat, &mut step);
        Ok(step)
    }

    /// A snapshot of `channel`'s per-member presence: `(identity, online)` for every
    /// member we have heard a beat from this session. A member we have not heard
    /// from is absent (the UI renders it as unknown). Read-only; ephemeral.
    pub fn presence(&self, channel: &ChannelId) -> Vec<(IdentityId, bool)> {
        self.presence
            .get(channel)
            .map(|members| {
                members
                    .iter()
                    .map(|(id, state)| (id.clone(), state.online))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Apply a liveness signal from `sender` on `channel`: a presence beat
    /// (`online` is the beat's flag) OR a recent chat message (`online = true`).
    /// Updates the live presence map — reorder-guarded by `stamp_ms` (the sender's
    /// wall-clock stamp), so a late older-stamped signal never overrides a newer
    /// state — and emits [`EngineEvent::PresenceChanged`] when the resulting online
    /// state flips or the member is newly seen. Pure in-memory; never logs.
    fn apply_presence(
        &mut self,
        channel: &ChannelId,
        sender: &IdentityId,
        online: bool,
        stamp_ms: u64,
        now_ms: u64,
        step: &mut EngineStep,
    ) {
        let members = self.presence.entry(channel.clone()).or_default();
        let changed = match members.get_mut(sender) {
            Some(state) => {
                // Any signal proves liveness now; only a newer-stamped one may flip
                // the online flag.
                state.last_seen_ms = state.last_seen_ms.max(now_ms);
                if stamp_ms >= state.sent_ms {
                    let flipped = state.online != online;
                    state.online = online;
                    state.sent_ms = stamp_ms;
                    flipped
                } else {
                    false
                }
            }
            None => {
                members.insert(
                    sender.clone(),
                    MemberPresence {
                        online,
                        sent_ms: stamp_ms,
                        last_seen_ms: now_ms,
                    },
                );
                true
            }
        };
        if changed {
            step.events.push(EngineEvent::PresenceChanged {
                channel: channel.clone(),
                identity: sender.clone(),
                online,
            });
        }
    }

    /// Record `sender`'s advertised wire-protocol `protocol` on `channel` and emit a
    /// FLIP-ONLY [`EngineEvent::PeerVersionAhead`] when they are on a HIGHER generation
    /// than ours ([`PROTOCOL_VERSION`]) AND we had not already flagged them ahead
    /// (Compat-M3, DEFERRED.md #93). The "ahead" boolean is derived from the recorded
    /// version, so a repeat beat at the same version re-emits nothing — exactly like
    /// [`Self::apply_presence`]'s flip guard. Pure in-memory; never logs/stores/relays.
    ///
    /// The advertised version is self-asserted, so "ahead" is BOUNDED-TRUST: a version
    /// beyond [`MAX_VERSION_LOOKAHEAD`] generations past ours is implausible (a forged
    /// `u32::MAX` would otherwise show an "update to version 4294967295" banner) and is
    /// IGNORED for the banner signal. We still RECORD the raw value; we just do not flag
    /// it ahead. The flip guard uses the same bounded predicate so it stays consistent.
    fn apply_peer_version(
        &mut self,
        channel: &ChannelId,
        sender: &IdentityId,
        protocol: u32,
        step: &mut EngineStep,
    ) {
        // A plausible "ahead" version: strictly newer than us, but within a believable
        // window (you do not jump 16 wire generations at once).
        let in_ahead_band =
            |v: u32| PROTOCOL_VERSION < v && v <= PROTOCOL_VERSION + MAX_VERSION_LOOKAHEAD;
        let peers = self.peer_protocols.entry(channel.clone()).or_default();
        let was_ahead = peers
            .get(sender)
            .map(|prev| in_ahead_band(*prev))
            .unwrap_or(false);
        peers.insert(sender.clone(), protocol);
        let ahead = in_ahead_band(protocol);
        if ahead && !was_ahead {
            step.events.push(EngineEvent::PeerVersionAhead {
                channel: channel.clone(),
                identity: sender.clone(),
                peer_protocol: protocol,
            });
        }
    }

    /// Apply an inbound manual [`StatusBeat`] from `sender` on `channel`: record their
    /// `(state, custom)` overlay — reorder-guarded by the beat's `sent_ms`, so a
    /// late-arriving older-stamped beat never overrides a newer one — and emit a
    /// FLIP-ONLY [`EngineEvent::StatusChanged`] when the recorded value actually
    /// changes (or the member is newly seen). Mirrors [`Self::apply_presence`]'s flip
    /// guard. Pure in-memory; never logs/stores/relays.
    fn apply_status(
        &mut self,
        channel: &ChannelId,
        sender: &IdentityId,
        state: PresenceState,
        custom: String,
        sent_ms: u64,
        step: &mut EngineStep,
    ) {
        let members = self.status.entry(channel.clone()).or_default();
        let changed = match members.get_mut(sender) {
            Some(prev) => {
                // Only a newer-stamped beat may update; a change is a different
                // (state, custom) pair.
                if sent_ms >= prev.sent_ms {
                    let flipped = prev.state != state || prev.custom != custom;
                    prev.state = state;
                    prev.custom = custom.clone();
                    prev.sent_ms = sent_ms;
                    flipped
                } else {
                    false
                }
            }
            None => {
                members.insert(
                    sender.clone(),
                    MemberStatus {
                        state,
                        custom: custom.clone(),
                        sent_ms,
                    },
                );
                true
            }
        };
        if changed {
            step.events.push(EngineEvent::StatusChanged {
                channel: channel.clone(),
                identity: sender.clone(),
                state,
                custom,
            });
        }
    }

    /// Apply a [`ScreenShareBeat`] from `sender` on `channel` (inbound, or our own
    /// from [`Self::send_screen_share`]) and emit [`EngineEvent::ScreenShareChanged`]
    /// when it is accepted. A beat is accepted when it is the first we have from
    /// `sender` or is stamped STRICTLY later than the last accepted one, so a
    /// late-arriving older "started" never undoes a newer "stopped".
    ///
    /// Unlike [`Self::apply_status`], every accepted beat emits, not only a change of
    /// value. Beats are sent once per transition (never periodically), so this cannot
    /// flood; and if a sharer's "started" beat was lost, its later "stopped" still
    /// reaches the UI instead of being swallowed as a no-change. Pure in-memory; never
    /// logs/stores/relays.
    fn apply_screen_share(
        &mut self,
        channel: &ChannelId,
        sender: &IdentityId,
        beat: ScreenShareBeat,
        step: &mut EngineStep,
    ) {
        let members = self.screen_share.entry(channel.clone()).or_default();
        let accepted = match members.get(sender) {
            Some(&(_, last_ms)) => beat.sent_ms > last_ms,
            None => true,
        };
        if !accepted {
            return;
        }
        members.insert(sender.clone(), (beat.sharing, beat.sent_ms));
        step.events.push(EngineEvent::ScreenShareChanged {
            channel: channel.clone(),
            identity: sender.clone(),
            sharing: beat.sharing,
        });
    }

    /// Leave `channel`, purging ALL local state for it: in-memory membership (any
    /// active group or pending join), the relay's buffers/cursor, and every durable
    /// per-channel record — group-state snapshot, message history, relay mark, and
    /// learned peers. Emits [`EngineEvent::ChannelLeft`].
    ///
    /// This is a LOCAL leave (CLAUDE.md scope): it does NOT issue an MLS removal, so
    /// the OTHER members' group state still lists this peer as a member (a "ghost"
    /// leaf) — they may keep encrypting to a member who is gone. A propagated
    /// self-removal would need an MLS self-Remove proposal committed by another
    /// member (online coordination through the conflict resolver) and is out of
    /// scope; see DEFERRED.md. Because we delete the group-state snapshot,
    /// [`Self::active_channels`] no longer lists the channel, so a restart neither
    /// revives nor re-subscribes it — the durable record that we left.
    ///
    /// Idempotent: leaving a channel we are not in still purges any persisted
    /// remnants and emits the event, never an error.
    pub fn leave_channel(&mut self, channel: &ChannelId) -> Result<EngineStep, EngineError> {
        // Drop in-memory membership and per-channel bookkeeping.
        self.channels.remove(channel);
        self.dirty_groups.remove(channel);
        self.behind.remove(channel);
        self.witnessed_epoch.remove(channel);
        self.sync_emitted.remove(channel);
        self.announced.remove(channel);
        self.presence.remove(channel);
        self.status.remove(channel);
        self.screen_share.remove(channel);
        self.peer_protocols.remove(channel);
        self.pending_sends.remove(channel);
        // Drop the relay's in-memory state (buffer, ack marks, catch-up cursors).
        self.relay.forget_channel(channel);
        // Purge the durable per-channel records. Each delete is idempotent.
        self.store.clear_channel(channel)?;
        self.store.delete_state(channel)?;
        self.store.delete_marks(channel)?;
        self.store.delete_peers(channel)?;
        self.store.delete_topic_key(channel)?;
        let mut step = EngineStep::default();
        step.events.push(EngineEvent::ChannelLeft(channel.clone()));
        Ok(step)
    }

    /// Persist the runner's learned bootstrap-peers blob for `channel` (opaque
    /// bytes; the runner postcard-encodes the `PeerAddr`s). A durable pass-through
    /// only — the engine never interprets transport addressing — so a restarted
    /// peer (including a founder) can re-dial known members on reconnect.
    pub fn save_channel_peers(
        &mut self,
        channel: &ChannelId,
        blob: &[u8],
    ) -> Result<(), EngineError> {
        self.store.save_peers(channel, blob)?;
        Ok(())
    }

    /// Load the persisted learned-peers blob for `channel`, or `None` if none.
    pub fn channel_peers(&self, channel: &ChannelId) -> Result<Option<Vec<u8>>, EngineError> {
        Ok(self.store.load_peers(channel)?)
    }

    /// Persist `channel`'s 32-byte gossip topic key (DEFERRED.md #105). A durable
    /// pass-through like [`Self::save_channel_peers`]: the engine never derives a
    /// topic or interprets the key. The runner writes it BEFORE the channel's
    /// group state exists (create / join-from-Welcome), so a revived member can
    /// always rejoin its overlay; [`Self::leave_channel`] deletes it.
    pub fn save_topic_key(
        &mut self,
        channel: &ChannelId,
        key: &[u8; 32],
    ) -> Result<(), EngineError> {
        self.store.save_topic_key(channel, key)?;
        Ok(())
    }

    /// Load `channel`'s persisted gossip topic key, or `None` if none is stored.
    pub fn topic_key(&self, channel: &ChannelId) -> Result<Option<[u8; 32]>, EngineError> {
        Ok(self.store.load_topic_key(channel)?)
    }

    /// Delete `channel`'s persisted gossip topic key (idempotent). Used by the
    /// runner to drop a key it saved for a join that then failed.
    pub fn delete_topic_key(&mut self, channel: &ChannelId) -> Result<(), EngineError> {
        self.store.delete_topic_key(channel)?;
        Ok(())
    }

    /// Durably persist the SFrame send-counter reservation for `(channel, epoch, kid)`
    /// (the ACTIVE nonce-safety half). A transactional pass-through to the
    /// [`MediaCounterStore`]; the runner calls it BEFORE consuming the counters it
    /// covers (reserve-before-use), and on clean shutdown to record the exact counter.
    pub fn save_media_counter(
        &mut self,
        channel: &ChannelId,
        epoch: u64,
        kid: u64,
        reserved: u64,
    ) -> Result<(), EngineError> {
        self.store
            .save_media_counter(channel, epoch, kid, reserved)?;
        Ok(())
    }

    /// Load the persisted send-counter reservation for `(channel, epoch, kid)`, or
    /// `None` if none was ever saved (a fresh epoch, or a legacy DB) — the runner's
    /// signal to fall back to the post-restart epoch advance.
    pub fn load_media_counter(
        &self,
        channel: &ChannelId,
        epoch: u64,
        kid: u64,
    ) -> Result<Option<u64>, EngineError> {
        Ok(self.store.load_media_counter(channel, epoch, kid)?)
    }

    // === Profile propagation (the signed-record rail) ===

    /// Set (and propagate) our own display profile, optionally with an avatar.
    ///
    /// Bumps our profile version (last-writer-wins), validates the fields (caps,
    /// `#rrggbb` colour, avatar size cap) and signs the canonical record with our
    /// long-term identity key via [`Keystore::sign_profile`]; on any violation it
    /// returns [`EngineError::InvalidProfile`] and changes nothing. On success it
    /// persists the record, emits [`EngineEvent::ProfileUpdated`] for ourselves,
    /// emits [`ProfileEffect::PublishOwnProfileRecord`] so the runner makes the
    /// record answerable to direct profile pulls, and announces it to every channel
    /// we are an active member of.
    ///
    /// `avatar` is an [`AvatarRef`] the runner has ALREADY served as a blob (its
    /// bytes are local and offered); the engine records the hash as locally
    /// available so it never tries to fetch its own avatar.
    pub fn set_profile(
        &mut self,
        display_name: &str,
        color: &str,
        status: &str,
        avatar: Option<AvatarRef>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let version = self.own_profile().map(|p| p.version).unwrap_or(0) + 1;
        // Validate + sign in one place; an invalid record is never constructed.
        let record = self
            .keystore
            .sign_profile(display_name, color, status, avatar, version, now_ms)
            .map_err(|e| EngineError::InvalidProfile(e.to_string()))?;
        self.store.upsert_profile(record.clone())?;
        if let Some(a) = &record.avatar {
            self.available_avatars.insert(a.hash);
            self.avatar_owners.insert(a.hash, self.me.clone());
        }

        let mut step = EngineStep::default();
        step.events.push(profile_updated_event(&record));
        // Make the record answerable to direct profile pulls (record ONLY — never
        // avatar bytes; see the CORE INVARIANT).
        if let Some(answer) = self.own_profile_answer() {
            step.profile_io
                .push(ProfileEffect::PublishOwnProfileRecord {
                    identity: self.me.clone(),
                    answer,
                });
        }
        // Announce to every active channel. The dedup mark re-broadcasts on later
        // membership growth, so new joiners still learn us (see `maybe_announce`).
        let channels: Vec<ChannelId> = self
            .channels
            .iter()
            .filter_map(|(id, entry)| match entry {
                ChannelEntry::Active(_) => Some(id.clone()),
                ChannelEntry::Joining(_) => None,
            })
            .collect();
        for channel in channels {
            self.maybe_announce(&channel, now_ms, &mut step)?;
        }
        Ok(step)
    }

    /// Test-only: encrypt an arbitrary [`AppPayload`] into a live [`Outbound`] on
    /// `channel`, bypassing [`Self::send_text`] / [`Self::set_profile`]. This is
    /// the ONLY way a test can mint a frame that is MLS-authenticated as us yet
    /// carries a crafted (e.g. forged) payload — exactly what the receive-side
    /// verification is meant to reject. It is `#[doc(hidden)]` and exists purely
    /// for the deterministic test harness; production code never calls it.
    #[doc(hidden)]
    pub fn encrypt_payload_for_test(
        &mut self,
        channel: &ChannelId,
        payload: &AppPayload,
    ) -> Result<Outbound, EngineError> {
        let plaintext = encode_payload(payload)?;
        self.encrypt_plaintext_for_test(channel, &plaintext)
    }

    /// Test-only: the content-addressed [`MessageId`] the engine derives for a
    /// message, so a test can craft a frame whose id passes the receive-side
    /// recompute and exercise the checks behind it. `#[doc(hidden)]`; production
    /// code never calls it.
    #[doc(hidden)]
    pub fn message_id_for_test(
        author: &IdentityId,
        channel: &ChannelId,
        logical: u64,
        content: &Content,
    ) -> Result<MessageId, EngineError> {
        message_id(author, channel, logical, content)
    }

    /// Test-only: mint a live frame carrying a V2 [`AppEnvelope`] with an
    /// ARBITRARY wire `kind`, MLS-authenticated as us. The ONLY way a test can
    /// forge an UNKNOWN-kind frame to exercise the receiver's graceful skip — the
    /// envelope type and the `APP_PAYLOAD_V2` framing are private to this module.
    /// `#[doc(hidden)]`; production code never calls it.
    #[doc(hidden)]
    pub fn encrypt_unknown_kind_for_test(
        &mut self,
        channel: &ChannelId,
        kind: u32,
        body: Vec<u8>,
    ) -> Result<Outbound, EngineError> {
        let frame = postcard::to_allocvec(&AppEnvelope { kind, body })
            .map_err(|e| EngineError::Serialization(e.to_string()))?;
        let mut plaintext = Vec::with_capacity(1 + frame.len());
        plaintext.push(APP_PAYLOAD_V2);
        plaintext.extend_from_slice(&frame);
        self.encrypt_plaintext_for_test(channel, &plaintext)
    }

    /// Test-only: mint a live frame on the FRAMED chat-extension path
    /// (`KIND_CHAT_EXT`; Compat-M2) with a synthetic `content_kind` + `content_body`,
    /// MLS-authenticated as us. The ONLY way a test can forge a framed unknown-content
    /// frame to exercise the receiver's [`Content::Unknown`] placeholder (the framed
    /// wire form is private to this module). `header`'s id/channel/author/time/lifetime
    /// ride the wire verbatim (its `content` is IGNORED — the framed body replaces it),
    /// so a test can assert the header round-trips intact. The frame is encrypted on
    /// `header.channel`. `#[doc(hidden)]`; production never calls it.
    #[doc(hidden)]
    pub fn encrypt_framed_content_for_test(
        &mut self,
        header: &Message,
        content_kind: u32,
        content_body: Vec<u8>,
    ) -> Result<Outbound, EngineError> {
        let wire = WireMessage {
            id: header.id.clone(),
            channel: header.channel.clone(),
            author: header.author.clone(),
            time: header.time,
            lifetime_ms: header.lifetime_ms,
            content_kind,
            content_body,
        };
        let body =
            postcard::to_allocvec(&wire).map_err(|e| EngineError::Serialization(e.to_string()))?;
        let frame = postcard::to_allocvec(&AppEnvelope {
            kind: KIND_CHAT_EXT,
            body,
        })
        .map_err(|e| EngineError::Serialization(e.to_string()))?;
        let mut plaintext = Vec::with_capacity(1 + frame.len());
        plaintext.push(APP_PAYLOAD_V2);
        plaintext.extend_from_slice(&frame);
        self.encrypt_plaintext_for_test(&header.channel, &plaintext)
    }

    /// Test-only (`#[doc(hidden)]`): produce the RAW MLS bytes of a Commit that seats
    /// an impersonating leaf (credential != signature key) WITHOUT advancing our own
    /// epoch — a spoofed commit a modified client would broadcast. An honest peer
    /// processing it rejects it with [`CryptoError::LeafIdentityMismatch`], which the
    /// receive path now classifies as a graceful drop (Item C). Returns the bare MLS
    /// frame bytes (no relay framing) so a test can wrap it as a live frame
    /// ([`frame_live`]) or place it in a catch-up batch. Production never calls it.
    #[doc(hidden)]
    pub fn spoofed_commit_for_test(&mut self, channel: &ChannelId) -> Result<Vec<u8>, EngineError> {
        let active = match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(channel.clone())),
        };
        let victim = self.credential.clone();
        Ok(active
            .group
            .spoofed_add_commit_for_test(&self.signer, &victim)?)
    }

    /// Test-only (`#[doc(hidden)]`): mint a live app frame MLS-authenticated as us on
    /// `channel`, then OVERWRITE its cleartext framing epoch with `forged_epoch` — the
    /// shape of the engine-1 attack (an injected, never-real cleartext epoch carried on
    /// the REAL, public group id, so it passes the group-id sanity filter). The rewrite
    /// breaks the frame's MLS authentication, so `process_incoming` would reject the
    /// body; only the unauthenticated [`frame_meta`] peek reads the forged epoch — the
    /// value the bounded look-ahead must IGNORE once it exceeds
    /// `current + EPOCH_BEHIND_LOOKAHEAD`. Returns RAW MLS bytes (no relay framing) so a
    /// test can wrap them with `frame_live`. Production never calls it.
    #[doc(hidden)]
    pub fn forge_frame_epoch_for_test(
        &mut self,
        channel: &ChannelId,
        forged_epoch: u64,
    ) -> Result<Vec<u8>, EngineError> {
        let active = match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(channel.clone())),
        };
        let mut mls = active.group.encrypt_app(&self.signer, b"forge")?;
        let meta = frame_meta(&mls).map_err(EngineError::Crypto)?;
        // The cleartext framing encodes the group id immediately followed by the 8-byte
        // big-endian epoch (RFC 9420 §6). Locate [group_id ‖ current_epoch] and overwrite
        // the trailing 8 epoch bytes IN PLACE (length-preserving, so it re-deserializes
        // and `frame_meta` then reports `forged_epoch`).
        let mut needle = meta.group_id.clone();
        needle.extend_from_slice(&meta.epoch.to_be_bytes());
        let pos = mls
            .windows(needle.len())
            .position(|w| w == needle.as_slice())
            .ok_or_else(|| {
                EngineError::Serialization("could not locate the framing epoch to forge".into())
            })?;
        let epoch_at = pos + meta.group_id.len();
        mls[epoch_at..epoch_at + 8].copy_from_slice(&forged_epoch.to_be_bytes());
        Ok(mls)
    }

    /// Shared test-only helper: MLS-encrypt raw app-frame `plaintext` as us into a
    /// live broadcast [`Outbound`] on `channel`.
    fn encrypt_plaintext_for_test(
        &mut self,
        channel: &ChannelId,
        plaintext: &[u8],
    ) -> Result<Outbound, EngineError> {
        let active = match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(channel.clone())),
        };
        let mls = active.group.encrypt_app(&self.signer, plaintext)?;
        Ok(Outbound::broadcast(channel.clone(), frame_live(&mls)))
    }

    // === Receive path ===

    /// Handle one inbound transport frame. `sender_hint` is the transport
    /// neighbour that relayed it — NOT authenticated; never used for authorship
    /// or acks (those come from MLS). Decodes the relay tag and routes a live MLS
    /// frame or a relay-control message.
    pub fn handle_inbound(
        &mut self,
        channel: &ChannelId,
        sender_hint: &IdentityId,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.batched(|engine| engine.handle_inbound_unbatched(channel, sender_hint, bytes, now_ms))
    }

    /// The body of [`Self::handle_inbound`], run inside its store write batch.
    fn handle_inbound_unbatched(
        &mut self,
        channel: &ChannelId,
        sender_hint: &IdentityId,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        // Deliberately untrusted: the authenticated originator always comes from
        // crypto, never from the transport neighbour.
        let _ = sender_hint;

        let mut step = EngineStep::default();
        match decode_frame(bytes)? {
            InboundFrame::Live(mls) => {
                self.process_live(channel, mls, FrameSource::Live, now_ms, &mut step)?;
            }
            InboundFrame::Relay(msg) => match msg {
                RelayMsg::CatchUpRequest { .. } => {
                    // Answer with the oldest window the requester is missing, sized
                    // to ONE gossip message, broadcast back on the channel. Nothing
                    // to send (opted out, or the requester is current) sends nothing.
                    let budget = self.config.catch_up_gossip_budget;
                    if let Some(batch) = self.serve_catch_up(channel, &msg, budget)? {
                        step.outbound
                            .push(Outbound::broadcast(channel.clone(), batch));
                    }
                }
                RelayMsg::CatchUpBatch { .. } => {
                    // Replay, then ask again if the responder has more (a request
                    // broadcast reaches it the same way its batch reached us).
                    if self.replay_catch_up(channel, msg, now_ms, &mut step)? {
                        self.push_catch_up_request(channel, &mut step)?;
                    }
                }
            },
        }
        // Inbound processing may have flipped the syncing state (we crossed into
        // behind on a future-epoch frame, or an applied/replayed commit caught us up).
        // Flip-only: emits at most once, nothing if the net state is unchanged.
        self.emit_sync_if_changed(channel, &mut step);
        Ok(step)
    }

    /// Explicit, host-driven tick (NO timer): finalize uncontested pending commits
    /// past the settle window, resolve any passive same-epoch foreign-commit settle
    /// buffers past the passive window (HIGH-1), then prune the relay buffer.
    pub fn tick(&mut self, now_ms: u64) -> Result<EngineStep, EngineError> {
        self.batched(|engine| engine.tick_unbatched(now_ms))
    }

    /// The body of [`Self::tick`], run inside its store write batch.
    fn tick_unbatched(&mut self, now_ms: u64) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        // Re-arm commits revived from disk at restart (DEFERRED.md #6c): restart the
        // settle window from now (we could not hear a competitor while down) and
        // re-broadcast, so peers still at the base epoch see it; a peer that already
        // applied it ignores the stale copy. Done once, on the first tick.
        for (channel, entry) in self.channels.iter_mut() {
            if let ChannelEntry::Active(a) = entry {
                if let Some(p) = a.pending.as_mut().filter(|p| p.revived) {
                    p.revived = false;
                    p.issued_at_ms = now_ms;
                    step.outbound.push(Outbound::broadcast(
                        channel.clone(),
                        frame_live(&p.commit_bytes),
                    ));
                }
            }
        }
        let settle = self.config.settle_window_ms;
        let ready: Vec<ChannelId> = self
            .channels
            .iter()
            .filter_map(|(channel, entry)| match entry {
                ChannelEntry::Active(a) => a.pending.as_ref().and_then(|p| {
                    (now_ms.saturating_sub(p.issued_at_ms) >= settle).then(|| channel.clone())
                }),
                ChannelEntry::Joining(_) => None,
            })
            .collect();
        for channel in ready {
            self.finalize_pending(&channel, now_ms, &mut step)?;
        }
        // Resolve every PASSIVE same-epoch foreign-commit settle buffer whose window
        // has elapsed (HIGH-1): apply only the BLAKE3 min-hash AUTHENTIC winner so we
        // converge with the committers even if the loser was delivered first. Disjoint
        // from the finalize sweep above (that handles OUR own pending commit).
        let passive_window = self.config.passive_settle_window_ms;
        let settle_ready: Vec<ChannelId> = self
            .channels
            .iter()
            .filter_map(|(channel, entry)| match entry {
                ChannelEntry::Active(a) => a.foreign_settle.as_ref().and_then(|s| {
                    (now_ms.saturating_sub(s.opened_at_ms) >= passive_window)
                        .then(|| channel.clone())
                }),
                ChannelEntry::Joining(_) => None,
            })
            .collect();
        for channel in settle_ready {
            self.resolve_passive_settle(&channel, now_ms, &mut step)?;
        }
        // Hand the relay the CURRENT roster of every active channel so commit
        // retention can hold a commit until EVERY member (even one that joined but
        // never originated) has acked past it — only the TTL reaps a vanished
        // member. The roster crosses as plain IdentityIds; the relay never parses
        // MLS. App-frame retention stays best-effort and ignores the roster.
        let rosters: HashMap<ChannelId, Vec<IdentityId>> = self
            .channels
            .iter()
            .filter_map(|(channel, entry)| match entry {
                ChannelEntry::Active(a) => Some((channel.clone(), a.group.members())),
                ChannelEntry::Joining(_) => None,
            })
            .collect();
        self.relay.prune(now_ms, &rosters);

        // Sweep stale presence: a member whose last beat aged past the freshness
        // window flips offline (a silent death with no goodbye). Collect first so we
        // do not hold a borrow of `self.presence` while pushing events.
        let mut stale: Vec<(ChannelId, IdentityId)> = Vec::new();
        for (channel, members) in &self.presence {
            for (identity, state) in members {
                if state.online && now_ms.saturating_sub(state.last_seen_ms) > PRESENCE_STALE_MS {
                    stale.push((channel.clone(), identity.clone()));
                }
            }
        }
        for (channel, identity) in stale {
            if let Some(state) = self
                .presence
                .get_mut(&channel)
                .and_then(|m| m.get_mut(&identity))
            {
                state.online = false;
            }
            step.events.push(EngineEvent::PresenceChanged {
                channel,
                identity,
                online: false,
            });
        }

        // Sweep auto-deleted (expired) messages from the durable log, throttled so
        // we do not scan every tick. Each removed message surfaces as a
        // `MessageDeleted` so the UI drops it from the feed. This deletes OUR copy
        // (and every peer runs the same sweep over its own copy); there is no
        // retraction protocol — expiry converges because every peer holds the same
        // author-stamped lifetime.
        if now_ms.saturating_sub(self.last_expiry_sweep_ms) >= EXPIRY_SWEEP_INTERVAL_MS {
            self.last_expiry_sweep_ms = now_ms;
            for (channel, message) in self.store.delete_expired(now_ms)? {
                step.events
                    .push(EngineEvent::MessageDeleted { channel, message });
            }
        }

        // Drive each active channel's media-plane timers: release voice frames whose
        // jitter playout instant has arrived (and declare due losses), and GC stale
        // partial frames. The resulting MediaFrame/MediaLoss events drain onto the
        // step; timeouts never produce outbound datagrams. `handle_timeout` is
        // infallible in practice — a surprise error degrades to a Warning, never a
        // failed tick.
        for (channel, entry) in self.channels.iter_mut() {
            if let ChannelEntry::Active(a) = entry {
                if let Err(e) = a.call_keys.media.handle_timeout(now_ms) {
                    step.events.push(EngineEvent::Warning(format!(
                        "media timeout failed for channel {channel:?}: {e}"
                    )));
                    continue;
                }
                drain_media(channel, &mut a.call_keys, &mut step);
            }
        }
        // Identity v2: remove leaves of devices their account revoked (the
        // designated member does it, one commit per channel at a time).
        for channel in self.active_channels() {
            self.remove_revoked_leaves(&channel, now_ms, &mut step)?;
        }
        Ok(step)
    }

    // === Internals ===

    /// Whether to (re)flag a behind-detected gap for `channel`, rate-limiting so a
    /// burst of future-epoch frames does not spam catch-up. Returns `true` (and
    /// records the decision) when the gap is NEW/larger than one we already flagged,
    /// or when [`BEHIND_REQUEST_COOLDOWN_MS`] has elapsed since the last flag for
    /// this channel; `false` otherwise. The mark is cleared on forward progress
    /// (see [`Self::process_live`]), so a fresh strand re-flags immediately.
    fn should_flag_behind(&mut self, channel: &ChannelId, target_epoch: u64, now_ms: u64) -> bool {
        match self.behind.get_mut(channel) {
            Some(mark) => {
                let escalated = target_epoch > mark.target_epoch;
                let cooled =
                    now_ms.saturating_sub(mark.last_request_ms) >= BEHIND_REQUEST_COOLDOWN_MS;
                if escalated || cooled {
                    mark.target_epoch = mark.target_epoch.max(target_epoch);
                    mark.last_request_ms = now_ms;
                    true
                } else {
                    false
                }
            }
            None => {
                self.behind.insert(
                    channel.clone(),
                    BehindMark {
                        target_epoch,
                        last_request_ms: now_ms,
                    },
                );
                true
            }
        }
    }

    /// Answer a catch-up request that arrived over the DIRECT channel (the runner's
    /// point-to-point carrier). `frame` is the relay-framed request; returns the
    /// relay-framed batch to send BACK to the requester, sized to
    /// [`EngineConfig::catch_up_direct_budget`], or `None` when there is nothing to
    /// send (relaying disabled, or the requester is current).
    pub fn answer_catch_up(
        &self,
        channel: &ChannelId,
        frame: &[u8],
    ) -> Result<Option<Vec<u8>>, EngineError> {
        let msg = match decode_frame(frame)? {
            InboundFrame::Relay(msg @ RelayMsg::CatchUpRequest { .. }) => msg,
            _ => return Err(EngineError::UnexpectedFrame("catch-up request")),
        };
        self.serve_catch_up(channel, &msg, self.config.catch_up_direct_budget)
    }

    /// Apply a catch-up batch that arrived over the DIRECT channel. Replays its
    /// frames in order exactly like [`Self::handle_inbound`] would, and returns a
    /// follow-up request for the same peer when it has more (see
    /// [`CatchUpApplied::follow_up`]).
    ///
    /// The engine cannot tell who sent `frame`: the CALLER must only pass a batch
    /// from a peer it asked (trust-model F1). A forged batch cannot inject content
    /// (MLS authenticates every frame) and can only move the cursor of the
    /// responder run it names, but a caller that applies batches from anyone lets
    /// anyone force replay work.
    pub fn apply_catch_up(
        &mut self,
        channel: &ChannelId,
        frame: &[u8],
        now_ms: u64,
    ) -> Result<CatchUpApplied, EngineError> {
        // A batch replays many frames (each a log append + ratchet snapshot) and
        // persists the cursor: coalesce them all into ONE durable sync, exactly as
        // `handle_inbound` does for a gossip-carried batch.
        self.batched(|engine| engine.apply_catch_up_unbatched(channel, frame, now_ms))
    }

    fn apply_catch_up_unbatched(
        &mut self,
        channel: &ChannelId,
        frame: &[u8],
        now_ms: u64,
    ) -> Result<CatchUpApplied, EngineError> {
        let msg = match decode_frame(frame)? {
            InboundFrame::Relay(msg @ RelayMsg::CatchUpBatch { .. }) => msg,
            _ => return Err(EngineError::UnexpectedFrame("catch-up batch")),
        };
        let mut step = EngineStep::default();
        let more = self.replay_catch_up(channel, msg, now_ms, &mut step)?;
        let follow_up = if more {
            Some(frame_relay(&self.relay.make_catch_up_request(channel))?)
        } else {
            None
        };
        // Replayed commits may have caught us up (flip-only, as in handle_inbound).
        self.emit_sync_if_changed(channel, &mut step);
        Ok(CatchUpApplied { step, follow_up })
    }

    /// Refuse a relay message that names a different channel than the one it
    /// arrived on: serving it would leak one channel's buffer onto another's
    /// carrier, and applying it would move one channel's cursor while replaying
    /// its frames against another channel's group.
    fn check_relay_channel(carrier: &ChannelId, msg: &RelayMsg) -> Result<(), EngineError> {
        let named = match msg {
            RelayMsg::CatchUpRequest { channel, .. } | RelayMsg::CatchUpBatch { channel, .. } => {
                channel
            }
        };
        if named == carrier {
            Ok(())
        } else {
            Err(EngineError::CatchUpChannelMismatch {
                carrier: carrier.clone(),
                named: named.clone(),
            })
        }
    }

    /// Serve `req` from our buffer under `budget` bytes, returning the framed batch.
    fn serve_catch_up(
        &self,
        channel: &ChannelId,
        req: &RelayMsg,
        budget: usize,
    ) -> Result<Option<Vec<u8>>, EngineError> {
        Self::check_relay_channel(channel, req)?;
        match self.relay.handle_request(req, budget)? {
            Some(batch) => Ok(Some(frame_relay(&batch)?)),
            None => Ok(None),
        }
    }

    /// Replay a catch-up batch's new frames IN SEQ ORDER through the SAME live
    /// handling (so a replayed commit advances the epoch BEFORE the app frame
    /// encrypted to it), persist the cursor if it moved, and report whether to
    /// ask the responder for more.
    fn replay_catch_up(
        &mut self,
        channel: &ChannelId,
        batch: RelayMsg,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<bool, EngineError> {
        Self::check_relay_channel(channel, &batch)?;
        let applied = self.relay.apply_batch(batch)?;
        for mls in applied.frames {
            self.process_live(channel, mls, FrameSource::CatchUp, now_ms, step)?;
        }
        if applied.cursors_changed {
            self.relay.persist_cursors(channel, &mut self.store)?;
        }
        Ok(applied.ask_more)
    }

    fn push_catch_up_request(
        &self,
        channel: &ChannelId,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let req = self.relay.make_catch_up_request(channel);
        step.outbound
            .push(Outbound::broadcast(channel.clone(), frame_relay(&req)?));
        Ok(())
    }

    /// Process one decoded LIVE (MLS) frame: an application message or a handshake
    /// commit (possibly a conflicting one). Split into two phases so the crypto
    /// borrow of `self.channels` is released before touching `self.store` /
    /// `self.relay`.
    fn process_live(
        &mut self,
        channel: &ChannelId,
        mls: Vec<u8>,
        source: FrameSource,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // Phase 1 — drive crypto (and, on a conflict, the resolver) under the
        // channel borrow; reduce the outcome to an owned `LiveAction`. Also surface the
        // frame's cleartext epoch (if readable) so phase 2 can advance `witnessed_epoch`.
        let (action, witnessed) = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                // Mid-join: we are subscribed to the gossip topic but not yet an MLS
                // member, so live frames we cannot process are EXPECTED here. Drop
                // them silently — surfacing a Warning per frame is just noise during
                // the join window (the Welcome + catch-up bring us current).
                Some(ChannelEntry::Joining(_)) => return Ok(()),
                // Not joining at all: more surprising, but still non-fatal. Surface
                // it (the app logs Warning at debug).
                None => {
                    step.events.push(EngineEvent::Warning(format!(
                        "dropped a live frame for channel {channel:?} we have not joined"
                    )));
                    return Ok(());
                }
            };
            // Read the frame's CLEARTEXT framing (no decryption, no state change). If
            // its epoch is AHEAD of ours we missed a commit and are BEHIND: surface it
            // and trigger catch-up rather than dropping it as a generic undecryptable /
            // wrong-epoch frame. epoch == ours -> process normally; epoch < ours -> fall
            // through (genuinely stale; process_incoming classifies and ignores it). An
            // unreadable header (not a channel protocol message) also falls through to be
            // classified there.
            let local_epoch = active.group.epoch();
            let meta = frame_meta(&mls).ok();
            // SECURITY (engine-1): the cleartext epoch is UNAUTHENTICATED — no signature,
            // MAC, or membership check. The group-id check below is only a CHEAP SANITY
            // FILTER: it rejects a frame whose MLS group id is not this channel's (a
            // genuinely-misrouted or wrong-group frame) before `process_incoming` would
            // raise a wrong-group MLS error and abort a catch-up batch. It is NOT the
            // anti-poison defense — the channel id is PUBLIC, so anyone (member or not)
            // can stamp the correct group id alongside a forged `epoch = u64::MAX`. The
            // REAL defense against a crafted high cleartext epoch is the bounded
            // look-ahead ([`EPOCH_BEHIND_LOOKAHEAD`], applied in the fold below and in
            // `is_behind`): an out-of-window value never marks us behind, defers a send,
            // or pins the syncing UI.
            if let Some(meta) = meta.as_ref() {
                if meta.group_id.as_slice() != active.group.group_id() {
                    step.events.push(EngineEvent::Warning(format!(
                        "dropped a live frame on channel {channel:?} whose MLS group id \
                         does not match the channel (cleartext epoch {})",
                        meta.epoch
                    )));
                    return Ok(());
                }
            }
            // The cleartext epoch of any READABLE, same-group frame (future, current, or
            // past) — phase 2 folds it into `witnessed_epoch` IF within the trusted
            // look-ahead; an unreadable header yields `None` and leaves the mark untouched.
            let witnessed = meta.as_ref().map(|m| m.epoch);
            let action = match meta {
                // The catch-up TRIGGER is deliberately UNBOUNDED (no look-ahead cap): a
                // genuinely very-behind peer (a long absence in an active channel) can be
                // many epochs back and MUST still be able to pull catch-up and recover.
                // Trusting this for the DEFER/UI signal is what the bound guards (in the
                // fold + `is_behind`); a crafted high epoch here only costs one
                // rate-limited catch-up request that finds nothing — never a wedge.
                Some(meta) if meta.epoch > local_epoch => LiveAction::Behind {
                    target_epoch: meta.epoch,
                },
                // PASSIVE same-epoch settle buffer (HIGH-1): a foreign COMMIT FOR our
                // CURRENT epoch, arriving LIVE while we hold NO pending commit of our
                // own, is BUFFERED — not applied — so the settle resolve can pick the
                // BLAKE3 min-hash AUTHENTIC winner (converging with the committers)
                // instead of whichever commit the network delivered first. Without this
                // a relay that delivers the LOSER first strands us on a divergent E+1
                // branch (same epoch NUMBER, so catch-up never detects it). NOT taken
                // for: a CatchUp batch (already-resolved winners, must apply in order),
                // a frame while our OWN commit is pending (the Conflict/resolve_epoch
                // path below handles it), or a non-commit / stale / future frame.
                Some(ref meta)
                    if source == FrameSource::Live
                        && meta.is_commit
                        && meta.epoch == local_epoch
                        && active.pending.is_none() =>
                {
                    // Clone: `mls` must stay intact for any other LiveAction arm in
                    // phase 2 (the borrow checker can't see the arms are exclusive).
                    buffer_foreign_commit(
                        &mut active.foreign_settle,
                        local_epoch,
                        now_ms,
                        mls.clone(),
                    );
                    // No-op outcome: no store write, clock tick, event, or relay observe
                    // — the commit is not applied yet (that happens at resolve time).
                    LiveAction::Nothing
                }
                _ => match active.group.process_incoming(&mls) {
                    Ok(Incoming::Application {
                        plaintext,
                        sender,
                        sender_device,
                    }) => LiveAction::App {
                        plaintext,
                        sender,
                        sender_device,
                    },
                    Ok(Incoming::MembershipChanged { committer }) => {
                        LiveAction::Applied { committer }
                    }
                    Ok(Incoming::Conflict {
                        foreign_commit,
                        committer,
                    }) => {
                        // A competitor for our pending epoch arrived. Resolve now
                        // (single-concurrent-commit scope): the coordinator-free
                        // BLAKE3 tie-break converges every peer onto the same winner.
                        let pending = active.pending.take();
                        let local = pending.as_ref().map(|p| p.commit_bytes.clone());
                        let outcome = resolve_epoch(
                            &mut active.group,
                            local,
                            core::slice::from_ref(&foreign_commit),
                        )?;
                        match (outcome, pending) {
                            (Outcome::LocalWon, Some(p)) => LiveAction::Won {
                                commit_bytes: p.commit_bytes,
                                welcome: p.welcome,
                                welcome_route: p.welcome_route,
                            },
                            (Outcome::LocalLost, Some(p)) => LiveAction::Lost {
                                committer,
                                intent: p.intent,
                            },
                            // A Conflict implies we had a pending commit; if not, the
                            // resolver applied the foreign winner without contest.
                            (_, _) => LiveAction::Applied { committer },
                        }
                    }
                    // Stale / wrong-epoch commit with nothing pending: the deferred
                    // late-arrival boundary. Log and ignore; state is unchanged.
                    Err(CryptoError::CommitConflict) => {
                        step.events.push(EngineEvent::Warning(format!(
                            "ignored a stale / wrong-epoch commit on channel {channel:?}"
                        )));
                        LiveAction::Nothing
                    }
                    // We have been evicted; drop the frame, don't crash.
                    Err(CryptoError::NotAMember(ch)) => {
                        step.events.push(EngineEvent::Warning(format!(
                            "dropped a frame for channel {ch:?}: we are not a member"
                        )));
                        LiveAction::Nothing
                    }
                    // Undecryptable app ciphertext (e.g. a replayed frame from an epoch
                    // we predate during catch-up): skip it, never fatal.
                    Err(CryptoError::DecryptFailed) => {
                        step.events.push(EngineEvent::Warning(format!(
                            "skipped an undecryptable frame on channel {channel:?}"
                        )));
                        LiveAction::Nothing
                    }
                    // SECURITY (Item C, CRITICAL-1 audit): a commit whose authenticated
                    // sender's leaf VIOLATES the identity binding (credential !=
                    // signature key) — a rejected impersonation attempt. Drop it
                    // GRACEFULLY, alongside CommitConflict / DecryptFailed, so one
                    // spoofed frame cannot `?`-abort an honest catch-up batch.
                    Err(CryptoError::LeafIdentityMismatch) => {
                        step.events.push(EngineEvent::Warning(format!(
                            "dropped a commit on channel {channel:?}: leaf identity \
                             binding violation (possible impersonation)"
                        )));
                        LiveAction::Nothing
                    }
                    // Our own commit, replayed back (DEFERRED.md #6c). If CATCH-UP served
                    // the very commit we hold staged, a peer buffered it, and peers buffer
                    // a commit only once they APPLIED it (the winner, never a loser or a
                    // still-settling competitor), so the network has it: finalize.
                    // Anything else (a live echo proves nothing; or we no longer hold it:
                    // a corrupt-store discard, a superseded attempt) is a benign skip;
                    // never abort a catch-up batch over it.
                    Err(CryptoError::OwnCommit) => {
                        if matches!(source, FrameSource::CatchUp)
                            && active
                                .pending
                                .as_ref()
                                .is_some_and(|p| p.commit_bytes == mls)
                        {
                            LiveAction::OwnCommitConfirmed
                        } else {
                            step.events.push(EngineEvent::Warning(format!(
                                "skipped our own commit replayed on channel {channel:?}: \
                                 it is not the commit we hold staged"
                            )));
                            LiveAction::Nothing
                        }
                    }
                    Err(e) => return Err(EngineError::Crypto(e)),
                },
            };
            (action, witnessed)
        };

        // Phase 2 — apply effects (store / relay / clock / events) with no channel
        // borrow held. Advance the WITNESSED epoch high-water (max-fold) from any
        // readable frame — the input to `is_behind`, so a future-epoch frame marks us
        // behind and an applied commit that catches us up clears it derivationally.
        // SECURITY (engine-1): fold ONLY a value within [`EPOCH_BEHIND_LOOKAHEAD`] of our
        // CURRENT (post-action) epoch. A genuine gap advances one epoch per resolved
        // commit (single-concurrent-commit), so a real behind-frame is always within the
        // bound; a crafted/unreachable cleartext epoch (e.g. an injected `u64::MAX`) is
        // NOT folded, so it can neither mark us behind now NOR poison the high-water to
        // permanently disable genuine behind-detection later (a max-fold would otherwise
        // pin it forever). A genuinely larger gap still recovers via the unbounded
        // catch-up trigger above; it just does not DEFER (the send is logged regardless).
        if let Some(witnessed) = witnessed {
            if let Some(current) = self.epoch(channel) {
                if witnessed > current
                    && witnessed <= current.saturating_add(EPOCH_BEHIND_LOOKAHEAD)
                {
                    let mark = self.witnessed_epoch.entry(channel.clone()).or_insert(0);
                    *mark = (*mark).max(witnessed);
                }
            }
        }
        // Any successful processing means we are no longer behind for THIS frame, so
        // clear the behind RATE-LIMIT mark; a later, higher gap re-arms it.
        if !matches!(action, LiveAction::Behind { .. } | LiveAction::Nothing) {
            self.behind.remove(channel);
        }
        match action {
            LiveAction::Nothing => {}
            LiveAction::Behind { target_epoch } => {
                // Surface the gap (the host/runner reacts by pulling catch-up over
                // the reliable direct channel). Idempotent / rate-limited: re-flag
                // only on a NEW (higher) gap or once the per-channel cooldown elapses,
                // so a burst of future-epoch frames does not spam catch-up.
                if self.should_flag_behind(channel, target_epoch, now_ms) {
                    step.events.push(EngineEvent::BehindDetected {
                        channel: channel.clone(),
                        target_epoch,
                    });
                }
            }
            LiveAction::App {
                plaintext,
                sender,
                sender_device,
            } => {
                // Decrypting this frame advanced our receive ratchet for `sender`.
                // Persist it so a restart does not rewind it and then have to
                // re-ratchet across the whole gap (which can exceed MLS's
                // out-of-order window after a long absence). Done before decode so a
                // malformed/forged payload still records the advance we already made.
                self.persist_group(channel)?;
                // Identity v2: MLS proved the frame came from this leaf, and the
                // leaf's credential was valid when it was seated. The account may
                // since have revoked that device (or retired it by a recovery
                // rotation): drop anything it sends from then on, until its leaf
                // is removed. An account record is exempt, because a revoked
                // device's own record cannot un-revoke it (the merge is a 2P-set)
                // and may carry statements we still lack.
                if !self.device_is_valid(&sender, &sender_device) {
                    let is_account =
                        matches!(decode_payload(&plaintext), Ok(Some(AppPayload::Account(_))));
                    if !is_account {
                        step.events.push(EngineEvent::Dropped {
                            channel: channel.clone(),
                            reason: format!("frame from a revoked device of {sender:?}"),
                        });
                        return Ok(());
                    }
                }
                // One app frame now carries an `AppPayload`; route by variant. A
                // V2 envelope whose KIND we don't understand (a newer peer's
                // feature) decodes to `None` — SKIP it gracefully with a single
                // Warning rather than dropping/erroring. The receive ratchet
                // already advanced + persisted above, so we stay in MLS sync; we
                // just don't store/relay this one frame. A typed decode error
                // (malformed body for a KNOWN kind, or an unparseable version
                // byte) still bubbles via `?`.
                let payload = match decode_payload(&plaintext)? {
                    Some(payload) => payload,
                    None => {
                        step.events.push(EngineEvent::Warning(format!(
                            "skipped unsupported app-payload kind from {sender:?}"
                        )));
                        return Ok(());
                    }
                };
                match payload {
                    AppPayload::Chat(message) => {
                        // Author binding: the self-declared author MUST equal the
                        // MLS-authenticated sender, else drop (don't store/buffer).
                        if message.author != sender {
                            step.events.push(EngineEvent::Dropped {
                                channel: channel.clone(),
                                reason: format!(
                                    "author {:?} != MLS-authenticated sender {:?}",
                                    message.author, sender
                                ),
                            });
                            return Ok(());
                        }
                        // Content-addressing integrity (Item A / engine-2): the wire id
                        // MUST equal blake3 over (author, channel, logical, content) —
                        // the same derivation `message_id` runs on SEND. The store key is
                        // (channel, logical, id) with first-writer-wins append, so a
                        // FORGED id lets a member CENSOR-AND-REPLACE a peer's message
                        // (occupy its slot) or HIJACK a reply/reaction target. Recompute
                        // and DROP on mismatch: with `author` already bound to the
                        // (leaf-bound, CRITICAL-1) MLS sender above, this restores id
                        // uniqueness + content-addressing unconditionally for every
                        // honest peer (which always conforms — no wire change).
                        //
                        // EXEMPTION (decode-only): a `Content::Unknown` placeholder was
                        // rebuilt from a framed `content_kind` THIS build cannot decode
                        // (Compat-M2), so we cannot reconstruct the originator's real
                        // content to recompute its id — accept the wire id verbatim. The
                        // author binding still holds and it renders only as an inert
                        // "unsupported message" placeholder. Residual: a forged-id
                        // placeholder could in principle occupy a slot, but only by
                        // PREDICTING a victim message's exact (logical, content) hash,
                        // which is content-addressed and infeasible to guess (see #93).
                        if !matches!(message.content, Content::Unknown { .. }) {
                            // Nit-7: recompute re-serializes an ALREADY-decoded Content,
                            // so an error here is not expected — but if postcard ever
                            // fails, DROP this one frame gracefully rather than `?`-abort
                            // a whole catch-up batch (mirroring the other receive drops).
                            let expected = match message_id(
                                &message.author,
                                &message.channel,
                                message.time.logical,
                                &message.content,
                            ) {
                                Ok(id) => id,
                                Err(e) => {
                                    step.events.push(EngineEvent::Warning(format!(
                                        "could not recompute message id from {sender:?} on \
                                         channel {channel:?}: {e}; dropping the frame"
                                    )));
                                    return Ok(());
                                }
                            };
                            if expected != message.id {
                                step.events.push(EngineEvent::Dropped {
                                    channel: channel.clone(),
                                    reason: format!(
                                        "message id from {sender:?} does not match its \
                                         content hash (forged content-address)"
                                    ),
                                });
                                return Ok(());
                            }
                        }
                        // Cross-channel binding (LOW-5): the store keys a message by ITS
                        // OWN `message.channel`, so a frame whose embedded channel differs
                        // from the channel it ARRIVED on would be logged into a DIFFERENT
                        // channel than the MLS group that authenticated it — letting a
                        // member of channel A plant a row into channel B's log. The
                        // author/id checks above bind the message to its sender + content
                        // but NOT to the arrival channel (the id hashes `message.channel`,
                        // the sender-controlled embedded value). Require the embedded
                        // channel to equal the arrival channel and DROP otherwise.
                        if message.channel != *channel {
                            step.events.push(EngineEvent::Dropped {
                                channel: channel.clone(),
                                reason: format!(
                                    "message channel {:?} != arrival channel {channel:?} \
                                     (cross-channel binding violation)",
                                    message.channel
                                ),
                            });
                            return Ok(());
                        }
                        // Already past its auto-deletion window on arrival (a live
                        // frame whose lifetime elapsed before it reached us, or a
                        // catch-up replay of an expired message): never log, surface,
                        // or relay it onward. The sender ratchet already advanced above.
                        if message.is_expired(now_ms) {
                            return Ok(());
                        }
                        self.store.append(message.clone())?;
                        self.relay
                            .observe(channel, &sender, now_ms, FrameKind::App, mls);
                        self.clock.observe(message.time.logical);
                        // A FRESH message is itself a liveness signal: mark its
                        // sender online (so a chatty member never needs an explicit
                        // beat). A redelivered/catch-up message older than the recency
                        // window does NOT — its sender may be long gone. Captured
                        // before the message is moved into the event.
                        let recent =
                            now_ms.saturating_sub(message.time.wall_clock_ms) <= RECENT_MESSAGE_MS;
                        let stamp = message.time.wall_clock_ms;
                        // A delete-for-everyone erases its target (and the author's
                        // edits of it) from our log, but only when the delete's
                        // author wrote the target: `sender` is MLS-authenticated, so
                        // nobody can erase someone else's message.
                        let erase = match &message.content {
                            Content::Delete { target } => self
                                .store
                                .get(channel, target)?
                                .filter(|t| t.author == sender && t.content.is_chat_line()),
                            _ => None,
                        };
                        step.events.push(EngineEvent::MessageReceived(message));
                        if let Some(target) = erase {
                            self.erase_deleted(channel, &target, step)?;
                        }
                        if recent {
                            self.apply_presence(channel, &sender, true, stamp, now_ms, step);
                        }
                    }
                    AppPayload::Profile(record) => {
                        self.handle_profile_record(channel, record, &sender, step)?;
                    }
                    AppPayload::Account(announce) => {
                        self.handle_account_announce(channel, &announce.record, step)?;
                    }
                    AppPayload::Presence(beat) => {
                        // Ephemeral: update the live presence map and surface any
                        // change. NEVER logged, NEVER relay-observed (so catch-up
                        // never replays a stale beat). `sender` is MLS-authenticated,
                        // so presence binds to identity without a transport mapping.
                        // The receive ratchet already advanced + persisted above.
                        self.apply_presence(
                            channel,
                            &sender,
                            beat.online,
                            beat.sent_ms,
                            now_ms,
                            step,
                        );
                    }
                    AppPayload::Version(beat) => {
                        // Ephemeral version advertisement (Compat-M3, #93). Record the
                        // sender's wire generation and surface a FLIP-ONLY
                        // PeerVersionAhead if it is newer than ours. Like presence:
                        // NEVER logged, NEVER relay-observed (so catch-up never replays
                        // a stale version). `sender` is MLS-authenticated, so the
                        // warning binds to a real identity. The receive ratchet already
                        // advanced + persisted above. Deliberately does NOT touch
                        // presence state — a version beat is not a liveness signal.
                        self.apply_peer_version(channel, &sender, beat.protocol, step);
                    }
                    AppPayload::Typing(_) => {
                        // Ephemeral typing beat: surface it (the app times the
                        // indicator with its own clock). NEVER logged, NEVER
                        // relay-observed; not a presence signal either.
                        step.events.push(EngineEvent::Typing {
                            channel: channel.clone(),
                            identity: sender.clone(),
                        });
                    }
                    AppPayload::Status(beat) => {
                        // Ephemeral manual-status overlay. Record it (reorder-guarded
                        // by `sent_ms`) and surface a FLIP-ONLY StatusChanged. Like
                        // presence: NEVER logged, NEVER relay-observed (so catch-up
                        // never replays a stale status). `sender` is MLS-authenticated,
                        // so the overlay binds to a real identity. The receive ratchet
                        // already advanced + persisted above. Deliberately does NOT
                        // touch presence — a status beat is not a liveness signal (the
                        // online dot stays driven by presence alone).
                        //
                        // SECURITY (Item D, audit #3): the caps + control-char rules in
                        // `validate_status_custom` run only on SEND. A malicious member
                        // could ship over-cap / control-bearing text to be rendered
                        // under their name. RE-VALIDATE on receipt and DROP a bad beat
                        // rather than store it raw (honest peers always conform).
                        if let Err(e) = validate_status_custom(&beat.custom) {
                            step.events.push(EngineEvent::Warning(format!(
                                "dropped an invalid status from {sender:?} on channel \
                                 {channel:?}: {e}"
                            )));
                            return Ok(());
                        }
                        self.apply_status(
                            channel,
                            &sender,
                            beat.state,
                            beat.custom,
                            beat.sent_ms,
                            step,
                        );
                    }
                    AppPayload::ScreenShare(beat) => {
                        // Ephemeral screen-share transition (#85a). Record it
                        // (reorder-guarded by `sent_ms`) and surface ScreenShareChanged
                        // so a viewer drops the tile at once on stop. Like presence:
                        // NEVER logged, NEVER relay-observed. `sender` is
                        // MLS-authenticated, so a member can only announce its OWN
                        // share state. Not a liveness signal.
                        self.apply_screen_share(channel, &sender, beat, step);
                    }
                }
            }
            LiveAction::Applied { committer } => {
                // `mls` IS the applied commit's wire bytes. Shared with the passive
                // settle resolve (see [`Self::apply_foreign_commit_effects`]).
                self.apply_foreign_commit_effects(channel, committer, mls, now_ms, step)?;
            }
            LiveAction::Won {
                commit_bytes,
                welcome,
                welcome_route,
            } => {
                // Our own commit won; buffer OUR commit bytes (not the loser's
                // incoming frame) as the epoch-advancing frame.
                self.relay
                    .observe(channel, &self.me, now_ms, FrameKind::Commit, commit_bytes);
                self.persist_group(channel)?;
                // Epoch advanced (our commit won): re-key the call plane.
                self.epoch_advanced(channel, step)?;
                step.events.push(EngineEvent::CommitFinalized {
                    channel: channel.clone(),
                });
                if let Some(bytes) = welcome {
                    step.key_exchange.push(KeyExchange::Welcome {
                        channel: channel.clone(),
                        bytes,
                        route: welcome_route,
                    });
                }
                // Our add finalized: re-announce so the new member learns us
                // (deduped — only fires when the roster actually grew).
                self.maybe_announce(channel, now_ms, step)?;
                // The epoch advanced: flush any sends held back while pending.
                self.flush_pending_sends(channel, now_ms, step)?;
            }
            LiveAction::OwnCommitConfirmed => {
                // The network applied the commit we staged before a restart (a peer
                // buffered it and replayed it to us): it is canonical, so finalize it
                // now rather than waiting out the settle window.
                self.finalize_pending(channel, now_ms, step)?;
            }
            LiveAction::Lost { committer, intent } => {
                // `mls` IS the winning foreign commit (crypto returns the inbound
                // frame verbatim as foreign_commit); buffer it to serve onward.
                self.relay
                    .observe(channel, &committer, now_ms, FrameKind::Commit, mls);
                self.persist_group(channel)?;
                // Epoch advanced (to the winner, though our commit lost): re-key the
                // call plane so we hold the new epoch's base_key + KIDs too.
                self.epoch_advanced(channel, step)?;
                step.events.push(EngineEvent::CommitRejected {
                    channel: channel.clone(),
                    intent,
                });
                // Our commit lost, but the epoch still advanced (to the winner): flush
                // any sends held back while it was pending, at the new epoch. The
                // engine does not auto-re-originate the rolled-back INTENT, but our
                // queued chat sends are not the intent and must not be stranded.
                self.flush_pending_sends(channel, now_ms, step)?;
            }
        }
        Ok(())
    }

    /// The shared post-apply effects for a FOREIGN membership/self-update commit that
    /// just advanced our epoch: buffer the WINNING commit for catch-up, persist the
    /// new group state, re-key the call plane, surface the membership change,
    /// re-announce to a possibly-grown roster, and flush any deferred sends at the new
    /// epoch. Used by BOTH the live [`LiveAction::Applied`] arm and the passive settle
    /// resolve ([`Self::resolve_passive_settle`]) so the two paths cannot drift.
    /// `commit_bytes` is the exact wire bytes of the applied (winning) commit. Does NOT
    /// emit the sync-state flip — each caller does that at its own boundary
    /// (`handle_inbound`'s trailing flip for the live arm; the resolve for the tick).
    fn apply_foreign_commit_effects(
        &mut self,
        channel: &ChannelId,
        committer: IdentityId,
        commit_bytes: Vec<u8>,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // Observe the WINNER so catch-up serves the converged commit, not a loser.
        self.relay
            .observe(channel, &committer, now_ms, FrameKind::Commit, commit_bytes);
        self.persist_group(channel)?;
        // Epoch advanced: re-key the call plane and recompute KIDs from the new roster.
        self.epoch_advanced(channel, step)?;
        step.events.push(EngineEvent::MembershipChanged {
            channel: channel.clone(),
        });
        // A new member may have just joined: re-announce so they learn us (deduped —
        // only fires when the roster actually grew).
        self.maybe_announce(channel, now_ms, step)?;
        // The epoch advanced: flush any sends held back while behind / a commit pending,
        // now at the converged epoch every peer can decrypt.
        self.flush_pending_sends(channel, now_ms, step)?;
        Ok(())
    }

    /// Resolve a PASSIVE peer's same-epoch foreign-commit settle buffer at window
    /// expiry (HIGH-1), applying ONLY the BLAKE3 min-hash AUTHENTIC winner so we
    /// converge with the committers under delivery reordering.
    ///
    /// - If the epoch already advanced (catch-up or any other path) while we buffered,
    ///   the buffer is STALE — discard it (no apply, no error). The honest winner is at
    ///   the old epoch we have already moved past (the common heal-via-catch-up race).
    /// - Otherwise apply the winner by TRIAL IN ASCENDING-HASH ORDER: repeatedly take
    ///   the current lowest-hash candidate ([`winner`]), try [`ChannelGroup::process_incoming`];
    ///   the FIRST that yields [`Incoming::MembershipChanged`] is the winner (stop and
    ///   run its effects). On ANY failure (a forged / unauthenticatable / wrong commit,
    ///   or a non-membership result) DROP that candidate and try the next-lowest. This
    ///   applies the lowest-hash commit that AUTHENTICATES — exactly the committers'
    ///   `winner` over their AUTHENTIC competitor set — while naturally rejecting forged
    ///   injections. (Feeding the raw buffer straight to `resolve_epoch` would let a
    ///   forged low-hash commit win the tie-break and then ERROR, so the honest winner
    ///   would never be tried.)
    /// - If NONE apply (every buffered commit was forged / unauthenticatable, or the
    ///   real winner was withheld), apply NOTHING and warn. SAFE: we stay at E, are
    ///   genuinely behind the real network epoch, and the EXISTING Behind/catch-up path
    ///   heals us when real `E+1` traffic arrives. The load-bearing safety property is:
    ///   never apply a NON-WINNING authentic commit; applying nothing is always safe.
    ///
    /// RESIDUAL (the window is a liveness/safety knob, not an absolute boundary): the
    /// "never apply a non-winning authentic commit" property holds only for competitors
    /// that ARRIVED before the window closed. If only the LOSER is in the buffer at
    /// expiry (the winner is still in flight), we apply the loser and the late winner is
    /// then a stale wrong-epoch commit (dropped) → the same permanent same-epoch
    /// divergence as HIGH-1, now gated behind "inter-arrival spread > window" rather than
    /// "any reorder". This is reachable by ordinary LATENCY, not only suppression; it
    /// degrades to the documented late-arrival boundary (`harmony_relay::resolver`) and
    /// is tuned by [`EngineConfig::passive_settle_window_ms`]. Fully closing it is the
    /// deferred same-epoch fork-detection / partition-healing work (DEFERRED.md #6).
    ///
    /// The buffer is cleared in every case (taken up front).
    fn resolve_passive_settle(
        &mut self,
        channel: &ChannelId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // Take the buffer (cleared no matter which branch we take below).
        let buffer = match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => match a.foreign_settle.take() {
                Some(buffer) => buffer,
                None => return Ok(()),
            },
            _ => return Ok(()),
        };
        let current = match self.epoch(channel) {
            Some(e) => e,
            None => return Ok(()),
        };
        // Epoch advanced past the contested one while we buffered: STALE — discard.
        if buffer.epoch != current {
            return Ok(());
        }

        // Trial-apply in ascending hash order; the first that authenticates wins.
        let mut remaining = buffer.commits;
        let mut applied: Option<(IdentityId, Vec<u8>)> = None;
        while !remaining.is_empty() {
            let idx = match winner(&remaining) {
                Some(i) => i,
                None => break,
            };
            let candidate = remaining.swap_remove(idx);
            let result = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a.group.process_incoming(&candidate),
                _ => return Ok(()),
            };
            match result {
                Ok(Incoming::MembershipChanged { committer }) => {
                    applied = Some((committer, candidate));
                    break;
                }
                // Forged / unauthenticatable / stale / a non-membership result: drop
                // this candidate and try the next-lowest hash.
                Ok(_) | Err(_) => continue,
            }
        }

        match applied {
            Some((committer, commit_bytes)) => {
                self.apply_foreign_commit_effects(channel, committer, commit_bytes, now_ms, step)?;
                // The contested epoch resolved: re-evaluate the syncing flip.
                self.emit_sync_if_changed(channel, step);
            }
            None => {
                step.events.push(EngineEvent::Warning(format!(
                    "passive settle on channel {channel:?} found no applicable commit \
                     among the buffered same-epoch competitors (all failed \
                     authentication); staying at epoch {current} and relying on catch-up"
                )));
            }
        }
        Ok(())
    }

    /// Finalize a single uncontested pending commit: merge it, buffer it, persist
    /// the new group state, and release any held Welcome.
    fn finalize_pending(
        &mut self,
        channel: &ChannelId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let (commit_bytes, welcome, welcome_route) = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Err(EngineError::NotJoined(channel.clone())),
            };
            let pending = match active.pending.take() {
                Some(p) => p,
                None => return Ok(()),
            };
            active.group.merge_pending()?;
            (pending.commit_bytes, pending.welcome, pending.welcome_route)
        };
        self.relay
            .observe(channel, &self.me, now_ms, FrameKind::Commit, commit_bytes);
        self.persist_group(channel)?;
        // Epoch advanced (uncontested commit finalized): re-key the call plane.
        self.epoch_advanced(channel, step)?;
        step.events.push(EngineEvent::CommitFinalized {
            channel: channel.clone(),
        });
        if let Some(bytes) = welcome {
            step.key_exchange.push(KeyExchange::Welcome {
                channel: channel.clone(),
                bytes,
                route: welcome_route,
            });
        }
        // An uncontested add just finalized: re-announce so the new member learns
        // us (deduped — only fires when the roster actually grew).
        self.maybe_announce(channel, now_ms, step)?;
        // The epoch advanced: flush any sends held back while this commit was in
        // flight, now re-encrypted at the new epoch so every peer (and the new
        // member) can decrypt them.
        self.flush_pending_sends(channel, now_ms, step)?;
        // The pending commit resolved: the channel is no longer syncing (unless we are
        // also behind on a still-higher witnessed epoch). Flip-only.
        self.emit_sync_if_changed(channel, step);
        Ok(())
    }

    /// Everything that follows an MLS epoch change on `channel` (create, join,
    /// own-commit finalize, foreign-commit apply): learn the roster's accounts
    /// from its leaf credentials, then re-key the call plane.
    fn epoch_advanced(
        &mut self,
        channel: &ChannelId,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        self.sync_roster_accounts(channel, step)?;
        self.refresh_call_keys(channel, step);
        Ok(())
    }

    /// (Re)derive `channel`'s SFrame call keys for the current MLS epoch (see
    /// [`derive_call_keys`]). BEST-EFFORT: a derivation failure is surfaced as an
    /// [`EngineEvent::Warning`] and otherwise ignored — the message plane is the
    /// source of truth and its state is already committed by the time this runs, so a
    /// dormant-call-key hiccup must never abort `handle_inbound` / `tick` / a channel
    /// op. A no-op for a non-active channel. Disjoint field borrows let us read
    /// `a.group` while mutating `a.call_keys`.
    fn refresh_call_keys(&mut self, channel: &ChannelId, step: &mut EngineStep) {
        let me = self.device;
        if let Some(ChannelEntry::Active(a)) = self.channels.get_mut(channel) {
            if let Err(e) = derive_call_keys(&a.group, &mut a.call_keys, &me) {
                step.events.push(EngineEvent::Warning(format!(
                    "SFrame call-key derivation failed for channel {channel:?}: {e}"
                )));
            }
        }
    }

    /// Snapshot a channel's MLS group state and persist it durably, together with
    /// the record of any commit staged in it ([`PendingCommitRecord`]; one store
    /// transaction, so the two never disagree on disk — DEFERRED.md #6c).
    fn persist_group(&mut self, channel: &ChannelId) -> Result<(), EngineError> {
        if self.batch_depth > 0 {
            // Written once at the end of the batch (see `batched`).
            if !matches!(self.channels.get(channel), Some(ChannelEntry::Active(_))) {
                return Err(EngineError::Inconsistent(
                    "persist_group called for a non-active channel",
                ));
            }
            self.dirty_groups.insert(channel.clone());
            return Ok(());
        }
        self.write_group(channel)
    }

    /// Write `channel`'s group state (and its pending-commit record) to the store
    /// now, regardless of any open batch.
    fn write_group(&mut self, channel: &ChannelId) -> Result<(), EngineError> {
        let (blob, record) = match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => {
                let record = match &a.pending {
                    Some(p) => Some(postcard_body(&PendingCommitRecord {
                        commit_bytes: p.commit_bytes.clone(),
                        intent: p.intent.clone(),
                        welcome: p.welcome.clone(),
                        welcome_route: p.welcome_route.clone(),
                    })?),
                    None => None,
                };
                (a.group.save_state()?, record)
            }
            _ => {
                return Err(EngineError::Inconsistent(
                    "persist_group called for a non-active channel",
                ))
            }
        };
        self.store.save_state(channel, &blob, record.as_deref())?;
        // This write covers any deferred one for the channel. Only on success: a
        // failed write leaves the channel dirty, so the batch-end flush retries it.
        self.dirty_groups.remove(channel);
        Ok(())
    }

    /// Persist a commit we JUST staged (add/remove/self_update) before its bytes
    /// leave as an outbound step, so a crash at any later point revives it with its
    /// record and resumes it (DEFERRED.md #6c). If the write fails the staging is
    /// rolled back (nothing was broadcast yet) and the error returned, leaving the
    /// channel as it was before the call.
    fn persist_staged(&mut self, channel: &ChannelId) -> Result<(), EngineError> {
        // Written NOW, not deferred to the batch end: a failure must be seen here,
        // while the staging can still be rolled back.
        let Err(e) = self.write_group(channel) else {
            return Ok(());
        };
        if let Some(ChannelEntry::Active(a)) = self.channels.get_mut(channel) {
            a.pending = None;
            if a.group.discard_pending_commit().is_err() {
                return Err(EngineError::Inconsistent(
                    "a staged commit could not be persisted, nor rolled back",
                ));
            }
        }
        Err(e)
    }

    /// Verify and (last-writer-wins) accept an inbound [`ProfileRecord`] decoded
    /// from an [`AppPayload::Profile`] app frame on `channel`. `sender` is the
    /// MLS-authenticated originator. Every rejection is a typed event, never a
    /// panic and never a partial cache update:
    /// - identity != sender (a member announcing someone else's profile) -> drop;
    /// - bad detached signature -> drop;
    /// - malformed colour -> drop;
    /// - not strictly newer than the cached version (stale / reordered) -> warn.
    ///
    /// On acceptance the cache is updated and [`EngineEvent::ProfileUpdated`] fires.
    fn handle_profile_record(
        &mut self,
        channel: &ChannelId,
        record: ProfileRecord,
        sender: &IdentityId,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // (a) A member may announce only their OWN profile.
        if &record.identity != sender {
            step.events.push(EngineEvent::Dropped {
                channel: channel.clone(),
                reason: format!(
                    "profile identity {:?} != MLS-authenticated sender {:?}",
                    record.identity, sender
                ),
            });
            return Ok(());
        }
        // (b) Verify signature + fields, then last-writer-wins. On the MLS rail we
        // cache the record (including its AvatarRef) but do NOT fetch avatar bytes:
        // bytes are pulled only via the explicit refresh path, which carries a
        // provider to fetch from (see `on_profile_record_received`).
        match self.evaluate_record(&record) {
            ProfileVerdict::Reject(reason) => {
                step.events.push(EngineEvent::Dropped {
                    channel: channel.clone(),
                    reason: format!("profile for {:?} rejected: {reason}", record.identity),
                });
            }
            ProfileVerdict::Stale => {
                step.events.push(EngineEvent::Warning(format!(
                    "ignored a stale profile for {:?} (version {})",
                    record.identity, record.version
                )));
            }
            ProfileVerdict::Accept => self.commit_record(record, step)?,
        }
        Ok(())
    }

    // === Out-of-channel profile pull + avatar fetch ===

    /// Verify + validate + last-writer-wins check for an inbound record WITHOUT
    /// mutating state. Pure CPU: domain-separated signature (binds to the record's
    /// own identity, [`verify_profile`]), then field/colour/avatar-size caps
    /// ([`ProfileRecord::validate`]), then the strictly-newer-version rule.
    fn evaluate_record(&self, record: &ProfileRecord) -> ProfileVerdict {
        // Identity v2: a profile is signed by one of the account's devices, so it
        // verifies against that account's state (our own lives in the keystore).
        let account = if record.identity == self.me {
            Some(self.keystore.account())
        } else {
            self.accounts.get(&record.identity)
        };
        let Some(account) = account else {
            return ProfileVerdict::Reject("unknown account".to_string());
        };
        if verify_profile(record, account).is_err() {
            return ProfileVerdict::Reject(
                "signature did not verify under a live device".to_string(),
            );
        }
        if let Err(e) = record.validate() {
            return ProfileVerdict::Reject(e.to_string());
        }
        let cached = self
            .profile(&record.identity)
            .map(|p| p.version)
            .unwrap_or(0);
        if record.version <= cached {
            return ProfileVerdict::Stale;
        }
        ProfileVerdict::Accept
    }

    /// Commit an accepted record: durable last-writer-wins upsert, remember any
    /// avatar owner (so a later fetch can resolve it), and surface
    /// [`EngineEvent::ProfileUpdated`].
    fn commit_record(
        &mut self,
        record: ProfileRecord,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        if let Some(a) = &record.avatar {
            self.avatar_owners.insert(a.hash, record.identity.clone());
        }
        self.store.upsert_profile(record.clone())?;
        step.events.push(profile_updated_event(&record));
        Ok(())
    }

    /// Intent: pull `identity`'s latest profile record directly from `peer`, out of
    /// band from any channel. Emits [`ProfileEffect::RequestProfileRecord`]; the
    /// runner performs the pull and feeds the answer to
    /// [`Self::on_profile_record_received`]. Pure: no state change here.
    pub fn refresh_profile(&mut self, identity: &IdentityId, peer: PeerHint) -> EngineStep {
        let mut step = EngineStep::default();
        step.profile_io.push(ProfileEffect::RequestProfileRecord {
            identity: identity.clone(),
            peer,
        });
        step
    }

    /// Intent: if we hold a profile for `identity` whose avatar BYTES we do not yet
    /// have locally, emit a [`ProfileEffect::FetchAvatar`] to pull them from `peer`.
    /// Pure: no state change.
    ///
    /// Unlike [`Self::on_profile_record_received`] (which fetches only on a strictly
    /// newer record), this is independent of record freshness — it covers the common
    /// case where we ALREADY cached the [`AvatarRef`] (e.g. via the in-channel
    /// announce rail, which deliberately does not fetch bytes) but never pulled the
    /// image. The host calls it on a profile open (pull-on-click) and when a record
    /// referencing an unheld avatar is accepted, so the bytes actually arrive.
    pub fn fetch_avatar_if_missing(&mut self, identity: &IdentityId, peer: PeerHint) -> EngineStep {
        let mut step = EngineStep::default();
        if let Some(avatar) = self.profile(identity).and_then(|p| p.avatar) {
            if !self.available_avatars.contains(&avatar.hash) {
                step.profile_io.push(ProfileEffect::FetchAvatar {
                    provider: peer,
                    avatar,
                });
            }
        }
        step
    }

    /// Ingest opaque postcard bytes of a [`ProfileRecord`] pulled from `provider`.
    /// Decodes, verifies (the signature binds to the record's OWN identity — no
    /// channel/sender context needed), validates fields/colour and the avatar size
    /// cap, and last-writer-wins upserts. A silently-invalid or stale record is
    /// dropped with a diagnostic [`EngineEvent::Warning`] and NO state change. On a
    /// fresh accept, if the record references an avatar whose bytes we do not already
    /// hold, emits [`ProfileEffect::FetchAvatar`] to pull them from the SAME provider.
    pub fn on_profile_record_received(
        &mut self,
        bytes: &[u8],
        provider: PeerHint,
    ) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        let record = match self.ingest_profile_answer(bytes, &mut step)? {
            Some(record) => record,
            None => return Ok(step),
        };
        match self.evaluate_record(&record) {
            ProfileVerdict::Reject(reason) => {
                step.events.push(EngineEvent::Warning(format!(
                    "rejected a pulled profile for {:?}: {reason}",
                    record.identity
                )));
            }
            ProfileVerdict::Stale => {
                step.events.push(EngineEvent::Warning(format!(
                    "ignored a stale pulled profile for {:?} (version {})",
                    record.identity, record.version
                )));
            }
            ProfileVerdict::Accept => {
                // `avatar` is Copy; capture it before `record` is moved into commit.
                let avatar = record.avatar;
                self.commit_record(record, &mut step)?;
                if let Some(avatar) = avatar {
                    if !self.available_avatars.contains(&avatar.hash) {
                        step.profile_io
                            .push(ProfileEffect::FetchAvatar { provider, avatar });
                    }
                }
            }
        }
        Ok(step)
    }

    /// Ingest avatar bytes a fetch produced for `hash`. Re-validates BLAKE3(bytes)
    /// == `hash` and, when we know the referencing record, that the length matches
    /// its [`AvatarRef::size`]. On success marks the avatar locally available and
    /// emits [`EngineEvent::AvatarUpdated`]; on any mismatch drops the bytes with a
    /// diagnostic [`EngineEvent::Warning`] and changes nothing. Never panics.
    pub fn on_avatar_fetched(&mut self, hash: [u8; 32], bytes: &[u8]) -> EngineStep {
        let mut step = EngineStep::default();
        if blake3::hash(bytes).as_bytes() != &hash {
            step.events.push(EngineEvent::Warning(
                "fetched avatar bytes failed hash verification; discarded".to_string(),
            ));
            return step;
        }
        let owner = self.avatar_owners.get(&hash).cloned();
        // If we know the referencing record, the declared size must match too.
        if let Some(identity) = &owner {
            if let Some(size) = self
                .profile(identity)
                .and_then(|p| p.avatar)
                .filter(|a| a.hash == hash)
                .map(|a| a.size)
            {
                if bytes.len() as u64 != u64::from(size) {
                    step.events.push(EngineEvent::Warning(
                        "fetched avatar length does not match the referenced size; discarded"
                            .to_string(),
                    ));
                    return step;
                }
            }
        }
        self.available_avatars.insert(hash);
        if let Some(identity) = owner {
            step.events
                .push(EngineEvent::AvatarUpdated { identity, hash });
        }
        step
    }

    /// A blob fetch for an avatar failed (provider unreachable, unknown hash, length
    /// mismatch at the transport). Surfaces a diagnostic; no state change. The host
    /// MAY retry via [`Self::refresh_profile`]; the engine never auto-retries.
    pub fn on_avatar_fetch_failed(&mut self, hash: [u8; 32], reason: String) -> EngineStep {
        let _ = hash;
        let mut step = EngineStep::default();
        step.events.push(EngineEvent::Warning(format!(
            "avatar fetch failed: {reason}"
        )));
        step
    }

    /// Broadcast our own profile to `channel`, deduped via the per-channel
    /// [`AnnounceMark`]: skip if we already announced this exact version to a
    /// membership that already contained everyone currently present (no new member
    /// to inform). A no-op until we have set a profile, or for a channel we are not
    /// an active member of.
    ///
    /// The announce is BOTH broadcast live AND buffered for store-and-forward
    /// (`relay.observe`), exactly like a chat frame: a peer who is already meshed
    /// gets it live, and a peer catching up may pull it from the buffer. Buffering
    /// is BEST-EFFORT and shares chat's retention rules — the implicit-ack GC can
    /// prune a sole originator's frame before a brand-new joiner pulls it (the
    /// documented "lurker gap"), so the durable cross-restart guarantee is the
    /// persisted [`ProfileStore`], not this buffer. The dedup mark guarantees each
    /// (version, new-membership) is announced at most once.
    fn maybe_announce(
        &mut self,
        channel: &ChannelId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // Our account record first, so a new member can verify the profile below
        // even when it was signed on another of our devices.
        self.maybe_announce_account(channel, now_ms, step)?;
        let record = match self.own_profile() {
            Some(record) => record,
            None => return Ok(()), // nothing to announce yet
        };
        let roster: HashSet<IdentityId> = match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => a.group.members().into_iter().collect(),
            _ => return Ok(()), // not an active member: nothing to announce on
        };
        if let Some(mark) = self.announced.get(channel) {
            // Same version AND no member here we have not already announced to.
            if mark.version == record.version && roster.is_subset(&mark.roster) {
                return Ok(());
            }
        }
        let plaintext = encode_payload(&AppPayload::Profile(record.clone()))?;
        let mls = {
            let active = match self.channels.get_mut(channel) {
                Some(ChannelEntry::Active(a)) => a,
                _ => return Ok(()),
            };
            active.group.encrypt_app(&self.signer, &plaintext)?
        };
        // Buffer for catch-up (reliable joiner delivery) and broadcast live.
        self.relay
            .observe(channel, &self.me, now_ms, FrameKind::App, mls.clone());
        // A profile announce is an app frame too: `encrypt_app` advanced the sender
        // ratchet, so persist it or a restart rewinds it (same rule as `send_text`).
        self.persist_group(channel)?;
        step.outbound
            .push(Outbound::broadcast(channel.clone(), frame_live(&mls)));
        self.announced.insert(
            channel.clone(),
            AnnounceMark {
                version: record.version,
                roster,
            },
        );
        Ok(())
    }
}

mod accounts;

/// Whether a frame handed to [`Engine::process_live`] arrived in REAL TIME or as
/// part of a [`RelayMsg::CatchUpBatch`] replay. HIGH-1: only a `Live` foreign commit
/// for our CURRENT epoch is BUFFERED for the passive settle window; a `CatchUp` batch
/// carries already-RESOLVED winners in seq order and MUST apply immediately (buffering
/// would strand the replay — the next replayed frame is encrypted to the post-commit
/// epoch).
#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameSource {
    /// A real-time gossip frame ([`InboundFrame::Live`]).
    Live,
    /// A frame replayed from a store-and-forward catch-up batch.
    CatchUp,
}

/// Whether a NEW local commit must be refused on this channel because the epoch is
/// already contested: our OWN commit is pending, OR a passive same-epoch foreign-commit
/// settle buffer is open at the CURRENT epoch (HIGH-1, item 5). Refusing keeps the
/// single-concurrent-commit invariant — the user re-issues after the brief settle. A
/// buffer from an already-advanced epoch (a stale leftover the next tick discards) does
/// NOT block, so a commit at the new epoch is allowed.
fn commit_blocked(active: &ActiveChannel) -> bool {
    if active.pending.is_some() {
        return true;
    }
    let epoch = active.group.epoch();
    matches!(&active.foreign_settle, Some(s) if s.epoch == epoch)
}

/// Buffer one same-epoch FOREIGN commit into a PASSIVE peer's settle buffer (HIGH-1):
/// create the buffer if absent, DEDUP byte-identical entries, and enforce the DoS cap
/// ([`MAX_FOREIGN_SETTLE_COMMITS`]) by keeping only the LOWEST-hash commits — so a
/// flood of high-hash forged commits can never evict the genuine low-hash winner.
///
/// `epoch` is the contested epoch (our current epoch). A buffer left over from a
/// DIFFERENT (already-advanced) epoch is reset first, so we never mix epochs if a
/// catch-up advanced us between buffering and the next live commit.
fn buffer_foreign_commit(
    settle: &mut Option<ForeignSettle>,
    epoch: u64,
    now_ms: u64,
    commit: Vec<u8>,
) {
    // Reset a stale buffer from an epoch we have already moved past.
    if matches!(settle, Some(b) if b.epoch != epoch) {
        *settle = None;
    }
    let buffer = settle.get_or_insert_with(|| ForeignSettle {
        epoch,
        opened_at_ms: now_ms,
        commits: Vec::new(),
    });
    // DEDUP byte-identical commits (a relay can re-deliver the same frame).
    if buffer.commits.iter().any(|c| c == &commit) {
        return;
    }
    if buffer.commits.len() < MAX_FOREIGN_SETTLE_COMMITS {
        buffer.commits.push(commit);
        return;
    }
    // Full: accept the newcomer ONLY if its hash is lower than the current MAX in the
    // buffer, then evict that max. Keeps the lowest-hash set so a forged high-hash
    // flood cannot displace the real winner. (Reuses `relay::winner`'s `CommitId`.)
    let incoming = CommitId::of(&commit);
    if let Some((max_idx, max_id)) = buffer
        .commits
        .iter()
        .enumerate()
        .map(|(i, c)| (i, CommitId::of(c)))
        .max_by_key(|(_, id)| *id)
    {
        if incoming < max_id {
            buffer.commits[max_idx] = commit;
        }
    }
}

/// Phase-1 outcome of [`Engine::process_live`]: an owned summary computed under
/// the channel borrow, applied (store/relay/events) in phase 2 with no borrow.
enum LiveAction {
    Nothing,
    /// The frame's cleartext epoch is ahead of ours: we missed a commit.
    Behind {
        target_epoch: u64,
    },
    App {
        plaintext: Vec<u8>,
        sender: IdentityId,
        sender_device: [u8; 32],
    },
    Applied {
        committer: IdentityId,
    },
    Won {
        commit_bytes: Vec<u8>,
        welcome: Option<Vec<u8>>,
        welcome_route: Option<PeerHint>,
    },
    /// Catch-up replayed back OUR OWN commit — byte-identical to the one we hold
    /// staged. A peer buffered it, i.e. applied it: finalize it now (DEFERRED.md #6c).
    OwnCommitConfirmed,
    Lost {
        committer: IdentityId,
        intent: CommitIntent,
    },
}

/// Drain a per-channel [`MediaEngine`]'s outputs into `step`: outbound datagrams onto
/// the `media` lane, and surfaced frames/losses onto `events` (stamped with
/// `channel`). Called after every `send_frame` / `handle_inbound` / `handle_timeout`.
fn drain_media(channel: &ChannelId, call_keys: &mut CallKeys, step: &mut EngineStep) {
    while let Some(out) = call_keys.media.poll_outbound() {
        step.media.push(out);
    }
    while let Some(ev) = call_keys.media.poll_event() {
        if let Some(event) = media_event_to_engine(channel, &call_keys.device_owner, ev) {
            step.events.push(event);
        }
    }
}

/// Stamp a `media-core` [`MediaEvent`] (per-`(sender, track)`) with its `channel` to
/// build the engine-level [`EngineEvent`], naming the sending device's account.
/// Pure mapping — opaque bytes + Id types only. `None` for a device no longer in
/// the roster (a straggler released after it left), which nobody should render.
fn media_event_to_engine(
    channel: &ChannelId,
    owners: &BTreeMap<DeviceId, IdentityId>,
    ev: MediaEvent,
) -> Option<EngineEvent> {
    let sender_of = |device: &DeviceId| owners.get(device).cloned();
    Some(match ev {
        MediaEvent::Frame {
            sender,
            track,
            frame_seq,
            keyframe,
            payload,
        } => EngineEvent::MediaFrame {
            channel: channel.clone(),
            sender: sender_of(&sender)?,
            device: sender,
            track,
            frame_seq,
            keyframe,
            payload,
        },
        MediaEvent::Loss {
            sender,
            track,
            missing_seq,
        } => EngineEvent::MediaLoss {
            channel: channel.clone(),
            sender: sender_of(&sender)?,
            device: sender,
            track,
            missing_seq,
        },
    })
}

/// One-line helper: an [`EngineStep`] that broadcasts a live MLS frame.
fn broadcast_live(channel: &ChannelId, mls: &[u8]) -> EngineStep {
    let mut step = EngineStep::default();
    step.outbound
        .push(Outbound::broadcast(channel.clone(), frame_live(mls)));
    step
}

/// Content-addressed [`MessageId`]: BLAKE3 over the canonical, unambiguous
/// encoding of `(author, channel, logical, content)`. Identical inputs hash
/// identically on every peer, so a redelivered message maps to the same id and
/// `MessageLog::append` is idempotent.
fn message_id(
    author: &IdentityId,
    channel: &ChannelId,
    logical: u64,
    content: &Content,
) -> Result<MessageId, EngineError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"harmony-message-id:v1");
    hasher.update(&author.0);
    let chan = channel.0.as_bytes();
    hasher.update(&(chan.len() as u64).to_le_bytes());
    hasher.update(chan);
    hasher.update(&logical.to_le_bytes());
    let content_bytes =
        postcard::to_allocvec(content).map_err(|e| EngineError::Serialization(e.to_string()))?;
    hasher.update(&content_bytes);
    Ok(MessageId(*hasher.finalize().as_bytes()))
}

/// A forever-stable, kind-tagged, length-delimited wire frame for an app payload
/// (cross-version compat layer, Compat-M1; DEFERRED.md #93). `kind` selects the
/// payload (see the `KIND_*` registry); `body` is its opaque postcard bytes.
///
/// The point: an OLD peer always parses this struct (a `u32` + a length-prefixed
/// `Vec<u8>`), reads `kind`, and decodes `body` ONLY for a kind it KNOWS — an
/// unknown kind is SKIPPED, not a hard error, because postcard's `Vec<u8>`
/// length-prefix lets it walk past the body it can't interpret. New wire info
/// rides a NEW `kind` (append-only, mirroring the frozen `Content`-index rule),
/// NEVER a new positional field on an existing struct. Compat-M2 reuses this exact
/// pattern one layer down at the `Content` level.
#[derive(Debug, Serialize, Deserialize)]
struct AppEnvelope {
    kind: u32,
    body: Vec<u8>,
}

/// The FRAMED wire form of a chat [`Message`] for the cross-version EXTENSION path
/// (`KIND_CHAT_EXT`; Compat-M2, DEFERRED.md #93). It splits the message's STABLE
/// HEADER from a LENGTH-DELIMITED `content_body`, where the legacy `KIND_CHAT` body
/// (`postcard(Message)`) is all-or-nothing: a peer that does not recognise
/// `content_kind` walks PAST the body (postcard's `Vec<u8>` length prefix does the
/// skip) and rebuilds the message with [`Content::Unknown`] — a visible "unsupported
/// message" placeholder rather than a silent drop.
///
/// The header (`id`/`channel`/`author`/`time`/`lifetime_ms`) carries exactly the
/// non-content [`Message`] fields and decodes even when the content does not, so the
/// reconstructed message keeps its REAL content-addressed id, author, time, and
/// lifetime (no `MessageId` recompute — the receive path never re-hashes) and the
/// author==MLS-sender binding still holds. Append fields to the END only, like any
/// versioned wire struct (the new-info-rides-a-new-kind rule still governs the OUTER
/// envelope).
///
/// In Compat-M2 nothing is ENCODED onto this path; a FUTURE top-level `Content`
/// variant routes its send here and adds a `content_kind` arm to
/// [`decode_framed_content`].
#[derive(Debug, Serialize, Deserialize)]
struct WireMessage {
    id: MessageId,
    channel: ChannelId,
    author: IdentityId,
    time: SendTime,
    lifetime_ms: Option<u64>,
    /// Append-only framed-content discriminant (see [`decode_framed_content`]).
    content_kind: u32,
    /// The postcard body of the inner `Content`, length-delimited so an unknown
    /// `content_kind` is skippable.
    content_body: Vec<u8>,
}

/// Append-only registry of FRAMED `content_kind`s carried in a [`WireMessage`]
/// (`KIND_CHAT_EXT`; Compat-M2, DEFERRED.md #93). APPEND new kinds only — never
/// reorder/renumber (they ride the wire exactly like the frozen `Content`
/// discriminants and the outer `KIND_*` registry). A peer that does not recognise a
/// `content_kind` here decodes the message to a [`Content::Unknown`] placeholder
/// instead of dropping the frame (see [`decode_framed_content`]).
///
/// `CONTENT_KIND_REPLY` is the FIRST entry — the first production use of the framed
/// path. A [`Content::Reply`] is the new top-level variant that rides it, so a
/// pre-Reply peer placeholders the message instead of dropping it.
const CONTENT_KIND_REPLY: u32 = 0;
/// A [`Content::Emoji`] custom-emoji set change (DEFERRED.md #90); the framed body is
/// `postcard(EmojiChange)`.
const CONTENT_KIND_EMOJI: u32 = 1;
/// A [`Content::Edit`] of the author's own message; the framed body is
/// `postcard(EditBody)`.
const CONTENT_KIND_EDIT: u32 = 2;
/// A [`Content::Delete`] of the author's own message; the framed body is
/// `postcard(MessageId)` (the target).
const CONTENT_KIND_DELETE: u32 = 3;

/// The framed body of a [`Content::Edit`] under [`CONTENT_KIND_EDIT`]: the edited
/// message's id, its new text, and the @-mention ids captured for that text.
#[derive(Serialize, Deserialize)]
struct EditBody {
    target: MessageId,
    text: String,
    mentions: Vec<IdentityId>,
}

/// The framed body of a [`Content::Reply`] carried under [`CONTENT_KIND_REPLY`]: the
/// reply's target id, the body text, and the captured @-mention ids. This is the
/// length-delimited `WireMessage::content_body`, so a pre-Reply peer that does not know
/// `CONTENT_KIND_REPLY` walks past it (postcard's `Vec<u8>` length prefix) and rebuilds
/// the message as a [`Content::Unknown`] placeholder. Mirrors `Content::Reply`'s shape;
/// append fields to the END only, like any versioned wire struct.
#[derive(Debug, Serialize, Deserialize)]
struct ReplyBody {
    reply_to: MessageId,
    text: String,
    mentions: Vec<IdentityId>,
}

/// On-wire format tag for the app-frame payload encoding. The leading byte is the
/// HARD version boundary: an unknown byte is a typed error (a peer speaking a
/// framing we cannot length-parse, so we cannot safely skip within it). Within a
/// version, the soft/skippable evolution axis is the `AppEnvelope` `kind`.
const APP_PAYLOAD_V1: u8 = 1; // legacy: `[V1] ‖ postcard(AppPayload)` (read-only courtesy)
const APP_PAYLOAD_V2: u8 = 2; // current: `[V2] ‖ postcard(AppEnvelope{kind, body})`

/// Append-only registry of `AppEnvelope` wire kinds. APPEND new kinds only — never
/// reorder/renumber (these ride the wire exactly like the frozen `Content`
/// discriminants). Tier-0 core kinds (chat/profile/presence) must always interop.
const KIND_CHAT: u32 = 0; // body = postcard(Message)
const KIND_PROFILE: u32 = 1; // body = postcard(ProfileRecord)
const KIND_PRESENCE: u32 = 2; // body = postcard(PresenceBeat)
/// The FRAMED chat-extension path (Compat-M2; DEFERRED.md #93). body =
/// postcard([`WireMessage`]) — a chat `Message` whose CONTENT is length-delimited, so
/// a future top-level `Content` variant degrades to a [`Content::Unknown`] placeholder
/// on an older peer instead of dropping. The CURRENT content set still rides
/// `KIND_CHAT` (no regression); NOTHING is emitted on this kind in M2 (the machinery
/// ships before any new variant uses it, exactly as `KIND_CHAT` etc. shipped in M1).
const KIND_CHAT_EXT: u32 = 3;
/// The wire-protocol-version advertisement path (Compat-M3; DEFERRED.md #93). body =
/// postcard([`VersionBeat`]). A SKIPPABLE Tier-1 kind: a pre-M3 peer that doesn't know
/// it returns `Ok(None)` and skips the frame (the existing M1 unknown-kind path), so
/// adding it never breaks an older peer's chat/profile/presence (Tier-0) interop.
const KIND_VERSION: u32 = 4;
/// The manual-status advertisement path (presence-status milestone). body =
/// postcard([`StatusBeat`]). A SKIPPABLE Tier-1 kind exactly like [`KIND_VERSION`]:
/// a peer that does not know it returns `Ok(None)` and skips the frame, so the
/// manual Active/Away/Dnd + custom overlay never breaks an older peer's presence
/// (Tier-0) interop — they just keep showing the plain online dot.
const KIND_STATUS: u32 = 5;
/// The screen-share start/stop path (DEFERRED.md #85a). body =
/// postcard([`ScreenShareBeat`]). SKIPPABLE like [`KIND_STATUS`]: a peer that does not
/// know it skips the frame and falls back to the idle-timeout tile removal.
const KIND_SCREEN_SHARE: u32 = 6;
/// An ephemeral typing beat: body = postcard([`TypingBeat`]). SKIPPABLE like
/// [`KIND_STATUS`].
const KIND_TYPING: u32 = 7;
/// Identity v2 account record (log, device certs, revocations). Body =
/// postcard([`AccountAnnounce`]). Broadcast live and buffered for catch-up.
const KIND_ACCOUNT: u32 = 8;

/// Canonical wire encoding of an [`AppPayload`] (the plaintext that is encrypted
/// into an app frame): `[APP_PAYLOAD_V2] ‖ postcard(AppEnvelope{ kind, body })`,
/// where `body` is the postcard of the INNER type (not the `AppPayload` enum). We
/// always EMIT V2; the V1 flat form is only READ (see [`decode_payload`]).
fn encode_payload(payload: &AppPayload) -> Result<Vec<u8>, EngineError> {
    let (kind, body) = match payload {
        AppPayload::Chat(message) => encode_chat_body(message)?,
        AppPayload::Profile(record) => (KIND_PROFILE, postcard_body(record)?),
        AppPayload::Presence(beat) => (KIND_PRESENCE, postcard_body(beat)?),
        AppPayload::Version(beat) => (KIND_VERSION, postcard_body(beat)?),
        AppPayload::Status(beat) => (KIND_STATUS, postcard_body(beat)?),
        AppPayload::ScreenShare(beat) => (KIND_SCREEN_SHARE, postcard_body(beat)?),
        AppPayload::Typing(beat) => (KIND_TYPING, postcard_body(beat)?),
        AppPayload::Account(announce) => (KIND_ACCOUNT, postcard_body(announce)?),
    };
    let frame = postcard::to_allocvec(&AppEnvelope { kind, body })
        .map_err(|e| EngineError::Serialization(e.to_string()))?;
    let mut out = Vec::with_capacity(1 + frame.len());
    out.push(APP_PAYLOAD_V2);
    out.extend_from_slice(&frame);
    Ok(out)
}

/// Encode a chat [`Message`] into its `(wire kind, body)`. The CURRENT content set
/// (`Text`/`File`/`Call`/`Mention`/`Reaction`) rides the LEGACY `KIND_CHAT` path
/// (`postcard(Message)`) — UNCHANGED, so M1↔M2 chat has ZERO regression. A NEW
/// top-level variant rides the FRAMED `KIND_CHAT_EXT` path so an older peer renders a
/// [`Content::Unknown`] placeholder instead of dropping the frame (Compat-M2,
/// DEFERRED.md #93). The DECODE-ONLY [`Content::Unknown`] placeholder is refused
/// outright (re-emitting its raw bytes would corrupt the content-addressed id).
fn encode_chat_body(message: &Message) -> Result<(u32, Vec<u8>), EngineError> {
    // Frame the stable header + a length-delimited content body under `content_kind`.
    let framed = |content_kind: u32, content_body: Vec<u8>| {
        let wire = WireMessage {
            id: message.id.clone(),
            channel: message.channel.clone(),
            author: message.author.clone(),
            time: message.time,
            lifetime_ms: message.lifetime_ms,
            content_kind,
            content_body,
        };
        Ok((KIND_CHAT_EXT, postcard_body(&wire)?))
    };
    match &message.content {
        Content::Unknown { kind, .. } => Err(EngineError::UnsendableContent(*kind)),
        // A reply is the first variant to ride the framed extension path: frame the
        // stable header + a length-delimited `ReplyBody` under `CONTENT_KIND_REPLY`.
        Content::Reply {
            reply_to,
            text,
            mentions,
        } => framed(
            CONTENT_KIND_REPLY,
            postcard_body(&ReplyBody {
                reply_to: reply_to.clone(),
                text: text.clone(),
                mentions: mentions.clone(),
            })?,
        ),
        // A custom-emoji set change rides the framed path too (#90).
        Content::Emoji(change) => framed(CONTENT_KIND_EMOJI, postcard_body(change)?),
        // Edits and deletes of the author's own messages.
        Content::Edit {
            target,
            text,
            mentions,
        } => framed(
            CONTENT_KIND_EDIT,
            postcard_body(&EditBody {
                target: target.clone(),
                text: text.clone(),
                mentions: mentions.clone(),
            })?,
        ),
        Content::Delete { target } => framed(CONTENT_KIND_DELETE, postcard_body(target)?),
        // The legacy content set stays on `KIND_CHAT` (no regression).
        Content::Text(_)
        | Content::File(_)
        | Content::Call(_)
        | Content::Mention { .. }
        | Content::Reaction(_) => Ok((KIND_CHAT, postcard_body(message)?)),
    }
}

/// Postcard-encode a value into an envelope `body`, mapping a serialization failure to
/// a typed [`EngineError`].
fn postcard_body<T: Serialize>(value: &T) -> Result<Vec<u8>, EngineError> {
    postcard::to_allocvec(value).map_err(|e| EngineError::Serialization(e.to_string()))
}

/// Inverse of [`encode_payload`]. The return type distinguishes three outcomes so
/// an understood-but-unsupported wire KIND degrades WITHOUT error:
/// - `Ok(Some(_))`: a kind we know, decoded.
/// - `Ok(None)`: a V2 envelope whose `kind` we do not know — SKIP gracefully
///   (the caller advances nothing of state; the receive ratchet already moved).
/// - `Err(_)`: a malformed envelope/body for a KNOWN kind, an unparseable future
///   version byte, or empty bytes — a typed error, never a panic or a misparse.
///
/// Nothing else in the stack decodes an [`AppPayload`]: `relay` forwards opaque MLS
/// ciphertext and `store` logs already-typed `Message`s, so neither sees this
/// envelope. This function is the SOLE app-frame wire decoder.
fn decode_payload(bytes: &[u8]) -> Result<Option<AppPayload>, EngineError> {
    match bytes.split_first() {
        Some((&APP_PAYLOAD_V2, frame)) => {
            let envelope: AppEnvelope = postcard::from_bytes(frame)
                .map_err(|e| EngineError::Serialization(e.to_string()))?;
            decode_envelope(&envelope)
        }
        // Read-old courtesy: a not-yet-upgraded peer still emits the flat V1 form.
        // We never EMIT V1, but a V2 peer must still understand it.
        Some((&APP_PAYLOAD_V1, body)) => postcard::from_bytes(body)
            .map(Some)
            .map_err(|e| EngineError::Serialization(e.to_string())),
        Some((&version, _)) => Err(EngineError::Serialization(format!(
            "unknown app-payload format version {version}"
        ))),
        None => Err(EngineError::Serialization("empty app payload".into())),
    }
}

/// Decode a V2 [`AppEnvelope`] into an [`AppPayload`], or `Ok(None)` for an unknown
/// (skippable) kind. A KNOWN kind whose `body` fails to decode is a typed error.
fn decode_envelope(envelope: &AppEnvelope) -> Result<Option<AppPayload>, EngineError> {
    let payload = match envelope.kind {
        KIND_CHAT => AppPayload::Chat(decode_body(&envelope.body)?),
        KIND_PROFILE => AppPayload::Profile(decode_body(&envelope.body)?),
        KIND_PRESENCE => AppPayload::Presence(decode_body(&envelope.body)?),
        KIND_VERSION => AppPayload::Version(decode_body(&envelope.body)?),
        KIND_STATUS => AppPayload::Status(decode_body(&envelope.body)?),
        KIND_SCREEN_SHARE => AppPayload::ScreenShare(decode_body(&envelope.body)?),
        KIND_TYPING => AppPayload::Typing(decode_body(&envelope.body)?),
        KIND_ACCOUNT => AppPayload::Account(decode_body(&envelope.body)?),
        // The framed chat-extension path (Compat-M2). A MALFORMED `WireMessage` is a
        // typed error like any known kind's bad body; but an unknown (or undecodable)
        // INNER `content_kind` degrades to a `Content::Unknown` placeholder, NOT an
        // error — that graceful degrade is the headline. The reconstructed message
        // then flows through the SAME `process_live` Chat arm as any chat (author
        // binding, store-append in order, relay-forward of the original ciphertext).
        KIND_CHAT_EXT => {
            let wire: WireMessage = decode_body(&envelope.body)?;
            let content = decode_framed_content(wire.content_kind, wire.content_body);
            AppPayload::Chat(Message {
                id: wire.id,
                channel: wire.channel,
                author: wire.author,
                time: wire.time,
                content,
                lifetime_ms: wire.lifetime_ms,
            })
        }
        // Understood-but-unsupported: a NEWER peer's kind we cannot interpret.
        // Skip it (graceful degrade) rather than dropping the whole frame.
        _ => return Ok(None),
    };
    Ok(Some(payload))
}

/// Map a framed `content_kind` + its length-delimited `content_body` (from a
/// `KIND_CHAT_EXT` [`WireMessage`]) to a [`Content`]. This is the append-only
/// FRAMED-content registry — and it is EMPTY in Compat-M2: the current content set
/// rides the legacy `KIND_CHAT` path, so every `content_kind` is unknown here and
/// folds to the [`Content::Unknown`] placeholder.
///
/// A FUTURE top-level `Content` variant adds an arm that postcard-decodes
/// `content_body` into that variant; a body that FAILS to decode for a KNOWN kind
/// ALSO folds to `Content::Unknown` (every undecodable framed content becomes the
/// placeholder, never an error). `content_body` is consumed by value so the
/// placeholder retains the exact raw bytes (storable, persists in order).
fn decode_framed_content(content_kind: u32, content_body: Vec<u8>) -> Content {
    match content_kind {
        // A reply: decode the framed `ReplyBody` back into `Content::Reply`. A body
        // that FAILS to decode (a corrupt/forged frame for the KNOWN kind) ALSO folds
        // to the placeholder — every undecodable framed content becomes `Unknown`,
        // never an error.
        CONTENT_KIND_REPLY => match decode_body::<ReplyBody>(&content_body) {
            Ok(reply) => Content::Reply {
                reply_to: reply.reply_to,
                text: reply.text,
                mentions: reply.mentions,
            },
            Err(_) => Content::Unknown {
                kind: content_kind,
                raw: content_body,
            },
        },
        // A custom-emoji set change (#90); an undecodable body is a placeholder too.
        CONTENT_KIND_EMOJI => match decode_body::<EmojiChange>(&content_body) {
            Ok(change) => Content::Emoji(change),
            Err(_) => Content::Unknown {
                kind: content_kind,
                raw: content_body,
            },
        },
        CONTENT_KIND_EDIT => match decode_body::<EditBody>(&content_body) {
            Ok(edit) => Content::Edit {
                target: edit.target,
                text: edit.text,
                mentions: edit.mentions,
            },
            Err(_) => Content::Unknown {
                kind: content_kind,
                raw: content_body,
            },
        },
        CONTENT_KIND_DELETE => match decode_body::<MessageId>(&content_body) {
            Ok(target) => Content::Delete { target },
            Err(_) => Content::Unknown {
                kind: content_kind,
                raw: content_body,
            },
        },
        // An unknown framed `content_kind` (a newer peer's variant): the placeholder.
        _ => Content::Unknown {
            kind: content_kind,
            raw: content_body,
        },
    }
}

/// Postcard-decode an envelope `body` into a known inner type; a malformed body is
/// a typed [`EngineError`], never a panic.
fn decode_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, EngineError> {
    postcard::from_bytes(body).map_err(|e| EngineError::Serialization(e.to_string()))
}

/// The lifetime an edit or delete of `target` carries so it expires exactly when
/// `target` does: `None` when `target` is kept forever, else the window left between
/// `now_ms` and `target`'s expiry (stamped from `now_ms`, so it lands on the same
/// instant). The caller has already refused an expired target.
fn remaining_lifetime(target: &Message, now_ms: u64) -> Option<u64> {
    target
        .expires_at()
        .map(|at| at.saturating_sub(now_ms).max(1))
}

/// Build a [`EngineEvent::ProfileUpdated`] from an accepted record.
fn profile_updated_event(record: &ProfileRecord) -> EngineEvent {
    EngineEvent::ProfileUpdated {
        identity: record.identity.clone(),
        display_name: record.display_name.clone(),
        color: record.color.clone(),
        status: record.status.clone(),
    }
}

/// Outcome of [`Engine::evaluate_record`], decided before any state mutation: a
/// fresh valid record to commit, a valid-but-not-newer record to ignore, or an
/// invalid record to drop with the given reason.
enum ProfileVerdict {
    Accept,
    Stale,
    Reject(String),
}

/// Unit tests for the app-frame wire codec (Compat-M1; DEFERRED.md #93). These hit
/// the PRIVATE [`encode_payload`] / [`decode_payload`] and the `AppEnvelope` /
/// version / kind constants directly, so they live in-crate (a child module sees
/// the module's privates) rather than in `tests/`. Pure: no network/clock/crypto.
#[cfg(test)]
mod payload_codec_tests {
    use super::*;

    fn sample_message() -> Message {
        Message {
            id: MessageId([7u8; 32]),
            channel: ChannelId("general".to_string()),
            author: IdentityId([3u8; 32]),
            time: SendTime {
                logical: 42,
                wall_clock_ms: 1_000,
            },
            content: Content::Text("hi".to_string()),
            lifetime_ms: None,
        }
    }

    fn sample_profile() -> ProfileRecord {
        ProfileRecord {
            identity: IdentityId([5u8; 32]),
            device_key: [6u8; 32],
            version: 3,
            display_name: "alice".to_string(),
            color: "#abcdef".to_string(),
            status: "around".to_string(),
            updated_ms: 9_000,
            avatar: None,
            signature: [0u8; 64],
        }
    }

    fn sample_beat() -> PresenceBeat {
        PresenceBeat {
            online: true,
            sent_ms: 12_345,
        }
    }

    fn sample_version_beat() -> VersionBeat {
        VersionBeat { protocol: 7 }
    }

    fn sample_status_beat() -> StatusBeat {
        StatusBeat {
            state: PresenceState::Away,
            custom: "brb ☕".to_string(),
            sent_ms: 54_321,
        }
    }

    // === 1. Round-trip each kind: encode (V2) -> decode == Some(same). ===
    #[test]
    fn round_trips_chat() {
        let bytes = encode_payload(&AppPayload::Chat(sample_message())).expect("encode");
        assert_eq!(bytes[0], APP_PAYLOAD_V2, "we always emit V2");
        match decode_payload(&bytes).expect("decode") {
            Some(AppPayload::Chat(m)) => {
                assert_eq!(m.id, sample_message().id);
                assert!(matches!(m.content, Content::Text(t) if t == "hi"));
            }
            other => panic!("expected Some(Chat), got {other:?}"),
        }
    }

    #[test]
    fn round_trips_profile() {
        let bytes = encode_payload(&AppPayload::Profile(sample_profile())).expect("encode");
        match decode_payload(&bytes).expect("decode") {
            Some(AppPayload::Profile(r)) => {
                assert_eq!(r.identity, sample_profile().identity);
                assert_eq!(r.version, 3);
                assert_eq!(r.display_name, "alice");
            }
            other => panic!("expected Some(Profile), got {other:?}"),
        }
    }

    #[test]
    fn round_trips_presence() {
        let bytes = encode_payload(&AppPayload::Presence(sample_beat())).expect("encode");
        match decode_payload(&bytes).expect("decode") {
            Some(AppPayload::Presence(b)) => {
                assert!(b.online);
                assert_eq!(b.sent_ms, 12_345);
            }
            other => panic!("expected Some(Presence), got {other:?}"),
        }
    }

    /// Compat-M3 (#93): a [`VersionBeat`] rides its OWN append-only wire kind
    /// (`KIND_VERSION`=4) and round-trips. The wire kind is the skippable axis — an
    /// older peer that does not know kind 4 still returns `Ok(None)` (see
    /// `unknown_kind_is_skipped_not_errored`, which exercises an unknown kind), so the
    /// version advertisement degrades gracefully on a pre-M3 peer.
    #[test]
    fn round_trips_version() {
        let bytes = encode_payload(&AppPayload::Version(sample_version_beat())).expect("encode");
        assert_eq!(bytes[0], APP_PAYLOAD_V2, "we always emit V2");
        // It rides the dedicated version kind (peek past the V2 version byte).
        let envelope: AppEnvelope = postcard::from_bytes(&bytes[1..]).expect("envelope");
        assert_eq!(envelope.kind, KIND_VERSION, "version rides KIND_VERSION");
        match decode_payload(&bytes).expect("decode") {
            Some(AppPayload::Version(b)) => assert_eq!(b.protocol, 7),
            other => panic!("expected Some(Version), got {other:?}"),
        }
    }

    /// Presence-status milestone: a [`StatusBeat`] rides its OWN append-only wire kind
    /// (`KIND_STATUS`=5) and round-trips. SKIPPABLE like `KIND_VERSION`: a peer that
    /// does not know kind 5 returns `Ok(None)` (see `unknown_kind_is_skipped_not_errored`),
    /// so the manual-status overlay degrades gracefully on an older peer.
    #[test]
    fn round_trips_status() {
        let bytes = encode_payload(&AppPayload::Status(sample_status_beat())).expect("encode");
        assert_eq!(bytes[0], APP_PAYLOAD_V2, "we always emit V2");
        let envelope: AppEnvelope = postcard::from_bytes(&bytes[1..]).expect("envelope");
        assert_eq!(envelope.kind, KIND_STATUS, "status rides KIND_STATUS");
        match decode_payload(&bytes).expect("decode") {
            Some(AppPayload::Status(b)) => {
                assert_eq!(b.state, PresenceState::Away);
                assert_eq!(b.custom, "brb ☕");
                assert_eq!(b.sent_ms, 54_321);
            }
            other => panic!("expected Some(Status), got {other:?}"),
        }
    }

    /// #85a: a [`ScreenShareBeat`] rides its OWN append-only wire kind
    /// (`KIND_SCREEN_SHARE`=6) and round-trips.
    #[test]
    fn round_trips_screen_share() {
        let beat = ScreenShareBeat {
            sharing: true,
            sent_ms: 77,
        };
        let bytes = encode_payload(&AppPayload::ScreenShare(beat)).expect("encode");
        assert_eq!(bytes[0], APP_PAYLOAD_V2, "we always emit V2");
        let envelope: AppEnvelope = postcard::from_bytes(&bytes[1..]).expect("envelope");
        assert_eq!(envelope.kind, KIND_SCREEN_SHARE);
        match decode_payload(&bytes).expect("decode") {
            Some(AppPayload::ScreenShare(b)) => assert_eq!(b, beat),
            other => panic!("expected Some(ScreenShare), got {other:?}"),
        }
    }

    // === 2. An unknown V2 kind decodes to Ok(None) (skip), never an error. ===
    #[test]
    fn unknown_kind_is_skipped_not_errored() {
        let frame = postcard::to_allocvec(&AppEnvelope {
            kind: 99,
            body: vec![0xde, 0xad, 0xbe, 0xef],
        })
        .expect("encode envelope");
        let mut bytes = vec![APP_PAYLOAD_V2];
        bytes.extend_from_slice(&frame);
        assert!(
            matches!(decode_payload(&bytes), Ok(None)),
            "an understood-but-unsupported kind is skipped, not an error"
        );
    }

    // === 3. Read-old courtesy: a flat V1 frame still decodes to Some(..). ===
    #[test]
    fn reads_legacy_v1_frame() {
        // The pre-M1 wire form: `[V1] ‖ postcard(AppPayload)` (the WHOLE enum).
        let body = postcard::to_allocvec(&AppPayload::Chat(sample_message())).expect("encode v1");
        let mut bytes = vec![APP_PAYLOAD_V1];
        bytes.extend_from_slice(&body);
        match decode_payload(&bytes).expect("decode v1") {
            Some(AppPayload::Chat(m)) => assert_eq!(m.id, sample_message().id),
            other => panic!("expected Some(Chat) from V1, got {other:?}"),
        }
    }

    // === 4. Malformed -> typed EngineError, never a panic. ===
    #[test]
    fn known_kind_with_garbage_body_is_typed_error() {
        // A KNOWN kind (chat) whose body is not a valid postcard `Message`.
        let frame = postcard::to_allocvec(&AppEnvelope {
            kind: KIND_CHAT,
            body: vec![0xff, 0xff, 0xff],
        })
        .expect("encode envelope");
        let mut bytes = vec![APP_PAYLOAD_V2];
        bytes.extend_from_slice(&frame);
        assert!(
            matches!(decode_payload(&bytes), Err(EngineError::Serialization(_))),
            "a garbage body for a known kind is a typed error"
        );
    }

    #[test]
    fn bogus_version_byte_is_typed_error() {
        assert!(
            matches!(
                decode_payload(&[0xaa, 0x01, 0x02]),
                Err(EngineError::Serialization(_))
            ),
            "an unparseable future version byte is a typed error (drop), not a skip"
        );
    }

    #[test]
    fn empty_payload_is_typed_error() {
        assert!(matches!(
            decode_payload(&[]),
            Err(EngineError::Serialization(_))
        ));
    }

    // === Compat-M2: the framed chat-extension path (KIND_CHAT_EXT). ===

    /// Hand-frame a `KIND_CHAT_EXT` plaintext from `header` + a synthetic
    /// `content_kind`/`content_body` (the wire side of `encrypt_framed_content_for_test`,
    /// without the MLS layer), so the pure codec can be exercised in-crate.
    fn framed_plaintext(header: &Message, content_kind: u32, content_body: Vec<u8>) -> Vec<u8> {
        let wire = WireMessage {
            id: header.id.clone(),
            channel: header.channel.clone(),
            author: header.author.clone(),
            time: header.time,
            lifetime_ms: header.lifetime_ms,
            content_kind,
            content_body,
        };
        let body = postcard::to_allocvec(&wire).expect("encode wire message");
        let frame = postcard::to_allocvec(&AppEnvelope {
            kind: KIND_CHAT_EXT,
            body,
        })
        .expect("encode envelope");
        let mut bytes = vec![APP_PAYLOAD_V2];
        bytes.extend_from_slice(&frame);
        bytes
    }

    /// A framed frame whose INNER `content_kind` is unknown decodes to a
    /// `Content::Unknown` placeholder (NOT an error, NOT a skip), and the STABLE
    /// header (id/channel/author/time/lifetime) round-trips intact — so the message
    /// keeps its real identity and the author-binding can still be checked.
    #[test]
    fn framed_unknown_content_decodes_to_placeholder_with_header_intact() {
        let header = Message {
            lifetime_ms: Some(60_000),
            ..sample_message()
        };
        let body = vec![0xca, 0xfe, 0xba, 0xbe];
        let bytes = framed_plaintext(&header, 99, body.clone());
        match decode_payload(&bytes).expect("decode framed") {
            Some(AppPayload::Chat(m)) => {
                // Header survived verbatim (no MessageId recompute on the receive path).
                assert_eq!(m.id, header.id);
                assert_eq!(m.channel, header.channel);
                assert_eq!(m.author, header.author);
                assert_eq!(m.time, header.time);
                assert_eq!(m.lifetime_ms, header.lifetime_ms);
                // Unsupported content folded to the placeholder, retaining raw bytes.
                assert!(matches!(
                    m.content,
                    Content::Unknown { kind, raw } if kind == 99 && raw == body
                ));
            }
            other => panic!("expected Some(Chat) with Unknown content, got {other:?}"),
        }
    }

    /// A MALFORMED `WireMessage` body for `KIND_CHAT_EXT` (vs an unknown INNER kind)
    /// is a typed error — the envelope frame layer is still all-or-nothing; only the
    /// length-delimited INNER content degrades gracefully.
    #[test]
    fn framed_garbage_wire_message_is_typed_error() {
        let frame = postcard::to_allocvec(&AppEnvelope {
            kind: KIND_CHAT_EXT,
            body: vec![0xff, 0xff, 0xff],
        })
        .expect("encode envelope");
        let mut bytes = vec![APP_PAYLOAD_V2];
        bytes.extend_from_slice(&frame);
        assert!(matches!(
            decode_payload(&bytes),
            Err(EngineError::Serialization(_))
        ));
    }

    /// No regression: the CURRENT content set still rides the LEGACY `KIND_CHAT` path
    /// (so a Compat-M1 peer interops), and decodes to its TYPED `Content` — never the
    /// framed path, never `Content::Unknown`.
    #[test]
    fn current_content_rides_legacy_kind_chat() {
        let cases = [
            Content::Text("hi".to_string()),
            Content::Mention {
                text: "hey @bob".to_string(),
                mentions: vec![IdentityId([4u8; 32])],
            },
            Content::Reaction(Reaction {
                target: MessageId([1u8; 32]),
                emoji: EmojiRef::Unicode("👍".to_string()),
                op: ReactionOp::Add,
            }),
        ];
        for content in cases {
            let message = Message {
                content: content.clone(),
                ..sample_message()
            };
            let bytes = encode_payload(&AppPayload::Chat(message)).expect("encode");
            // The wire KIND is the legacy chat kind (peek past the V2 version byte).
            let envelope: AppEnvelope = postcard::from_bytes(&bytes[1..]).expect("envelope");
            assert_eq!(envelope.kind, KIND_CHAT, "current content rides KIND_CHAT");
            match decode_payload(&bytes).expect("decode") {
                Some(AppPayload::Chat(m)) => assert!(
                    !matches!(m.content, Content::Unknown { .. }),
                    "a known content never decodes to the placeholder"
                ),
                other => panic!("expected Some(Chat), got {other:?}"),
            }
        }
    }

    /// A `Content::Reply` is the FIRST top-level variant to ride the FRAMED
    /// `KIND_CHAT_EXT` path (Compat-M2): `encode_payload` emits it on `KIND_CHAT_EXT`
    /// (NOT the legacy `KIND_CHAT`) under the inner `CONTENT_KIND_REPLY`, and it
    /// round-trips back to an identical `Content::Reply` — stable header + reply payload
    /// intact. This is what makes a pre-Reply peer placeholder it (see
    /// `framed_unknown_content_decodes_to_placeholder_with_header_intact`) rather than
    /// drop it.
    #[test]
    fn reply_rides_framed_kind_chat_ext_and_round_trips() {
        let message = Message {
            content: Content::Reply {
                reply_to: MessageId([0x22; 32]),
                text: "agreed @bob".to_string(),
                mentions: vec![IdentityId([4u8; 32])],
            },
            ..sample_message()
        };
        let bytes = encode_payload(&AppPayload::Chat(message.clone())).expect("encode");
        // It rides the framed extension kind, not the legacy chat kind…
        let envelope: AppEnvelope = postcard::from_bytes(&bytes[1..]).expect("envelope");
        assert_eq!(
            envelope.kind, KIND_CHAT_EXT,
            "a reply rides the framed KIND_CHAT_EXT path, not legacy KIND_CHAT"
        );
        // …with the inner framed content kind = CONTENT_KIND_REPLY.
        let wire: WireMessage = postcard::from_bytes(&envelope.body).expect("wire message");
        assert_eq!(wire.content_kind, CONTENT_KIND_REPLY);
        // Round-trips back to an identical reply, header intact (no MessageId recompute).
        match decode_payload(&bytes).expect("decode") {
            Some(AppPayload::Chat(m)) => {
                assert_eq!(m.id, message.id);
                assert_eq!(m.author, message.author);
                assert_eq!(m.time, message.time);
                match m.content {
                    Content::Reply {
                        reply_to,
                        text,
                        mentions,
                    } => {
                        assert_eq!(reply_to, MessageId([0x22; 32]));
                        assert_eq!(text, "agreed @bob");
                        assert_eq!(mentions, vec![IdentityId([4u8; 32])]);
                    }
                    other => panic!("expected Reply, got {other:?}"),
                }
            }
            other => panic!("expected Some(Chat), got {other:?}"),
        }
    }

    /// #90: a custom-emoji set change rides the framed `KIND_CHAT_EXT` path under
    /// `CONTENT_KIND_EMOJI` and round-trips with its header intact.
    #[test]
    fn emoji_change_rides_framed_kind_chat_ext_and_round_trips() {
        let change = EmojiChange {
            name: "party_parrot".to_string(),
            image: FileRef {
                hash: [7u8; 32],
                size: 2_048,
                name: "party_parrot.gif".to_string(),
                mime: "image/gif".to_string(),
            },
            op: ReactionOp::Add,
        };
        let message = Message {
            content: Content::Emoji(change.clone()),
            ..sample_message()
        };
        let bytes = encode_payload(&AppPayload::Chat(message.clone())).expect("encode");
        let envelope: AppEnvelope = postcard::from_bytes(&bytes[1..]).expect("envelope");
        assert_eq!(envelope.kind, KIND_CHAT_EXT);
        let wire: WireMessage = postcard::from_bytes(&envelope.body).expect("wire message");
        assert_eq!(wire.content_kind, CONTENT_KIND_EMOJI);
        match decode_payload(&bytes).expect("decode") {
            Some(AppPayload::Chat(m)) => {
                assert_eq!(m.id, message.id);
                assert!(
                    matches!(&m.content, Content::Emoji(c) if *c == change),
                    "{:?}",
                    m.content
                );
            }
            other => panic!("expected Some(Chat), got {other:?}"),
        }
    }

    /// Edits and deletes ride the framed `KIND_CHAT_EXT` path under their own content
    /// kinds and round-trip intact.
    #[test]
    fn edit_and_delete_ride_framed_kinds_and_round_trip() {
        let target = MessageId([3u8; 32]);
        let cases = [
            (
                Content::Edit {
                    target: target.clone(),
                    text: "fixed typo".to_string(),
                    mentions: vec![IdentityId([5u8; 32])],
                },
                CONTENT_KIND_EDIT,
            ),
            (
                Content::Delete {
                    target: target.clone(),
                },
                CONTENT_KIND_DELETE,
            ),
        ];
        for (content, kind) in cases {
            let message = Message {
                content: content.clone(),
                ..sample_message()
            };
            let bytes = encode_payload(&AppPayload::Chat(message.clone())).expect("encode");
            let envelope: AppEnvelope = postcard::from_bytes(&bytes[1..]).expect("envelope");
            assert_eq!(envelope.kind, KIND_CHAT_EXT);
            let wire: WireMessage = postcard::from_bytes(&envelope.body).expect("wire");
            assert_eq!(wire.content_kind, kind);
            match decode_payload(&bytes).expect("decode") {
                Some(AppPayload::Chat(m)) => {
                    assert_eq!(m.id, message.id);
                    assert_eq!(
                        postcard::to_allocvec(&m.content).expect("enc"),
                        postcard::to_allocvec(&content).expect("enc"),
                    );
                }
                other => panic!("expected Some(Chat), got {other:?}"),
            }
        }
    }

    /// A typing beat rides its own skippable kind and round-trips.
    #[test]
    fn round_trips_typing() {
        let bytes =
            encode_payload(&AppPayload::Typing(TypingBeat { sent_ms: 42 })).expect("encode");
        let envelope: AppEnvelope = postcard::from_bytes(&bytes[1..]).expect("envelope");
        assert_eq!(envelope.kind, KIND_TYPING);
        assert!(matches!(
            decode_payload(&bytes).expect("decode"),
            Some(AppPayload::Typing(TypingBeat { sent_ms: 42 }))
        ));
    }

    /// `encode_payload` REFUSES to wire-send a `Content::Unknown` (it is a decode-only
    /// placeholder) — a typed error, never silent re-transmission of raw bytes.
    #[test]
    fn unknown_content_is_unsendable() {
        let message = Message {
            content: Content::Unknown {
                kind: 42,
                raw: vec![0x01, 0x02],
            },
            ..sample_message()
        };
        assert!(matches!(
            encode_payload(&AppPayload::Chat(message)),
            Err(EngineError::UnsendableContent(42))
        ));
    }
}
