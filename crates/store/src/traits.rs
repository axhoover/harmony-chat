//! The persistence traits. Each has a `RedbStore` (durable) and a `MemoryStore`
//! (in-memory test fake) implementation in sibling modules.

use harmony_core_types::{ChannelId, IdentityId, Message, MessageId, ProfileRecord};

use crate::StoreError;

/// Append-only, totally-ordered message log.
///
/// `&mut self` on writes lets in-memory fakes mutate without interior
/// mutability; the redb impl is internally transactional and does not need it,
/// but keeps the signature uniform.
pub trait MessageLog {
    /// Append a message. Idempotent: appending an already-present [`MessageId`]
    /// is a silent no-op (store-and-forward will redeliver), never an error or a
    /// duplicate.
    fn append(&mut self, message: Message) -> Result<(), StoreError>;

    /// All messages for `channel`, in the total order
    /// `(logical timestamp, MessageId bytes)`.
    fn history(&self, channel: &ChannelId) -> Result<Vec<Message>, StoreError>;

    /// The highest logical timestamp among `channel`'s messages, or `None` if the
    /// channel has none. The log is keyed in `(logical, MessageId)` order, so this
    /// reads only the LAST row; used at startup to seed the Lamport clock without
    /// decoding the whole history.
    fn max_logical(&self, channel: &ChannelId) -> Result<Option<u64>, StoreError>;

    /// The message with id `message` in `channel`, or `None` if absent. Served
    /// from an id index: one lookup, never a scan of the channel.
    fn get(&self, channel: &ChannelId, message: &MessageId) -> Result<Option<Message>, StoreError>;

    /// Every logged message in `channel` whose [`Content::target`] is `target` (its
    /// edits, deletes and reactions), in `(logical, id)` order. Served from an index,
    /// never a scan of the channel.
    ///
    /// [`Content::target`]: harmony_core_types::Content::target
    fn targeting(
        &self,
        channel: &ChannelId,
        target: &MessageId,
    ) -> Result<Vec<Message>, StoreError>;

    /// Remove a single message by id from `channel`, if present. Idempotent: a
    /// missing id is a silent no-op. Used to discard a FAILED local send (see
    /// `Engine::delete_message`) — there is no retraction of messages others hold.
    fn remove(&mut self, channel: &ChannelId, message: &MessageId) -> Result<(), StoreError>;

    /// Remove ALL messages for `channel`. Idempotent: an empty channel is a no-op.
    /// Used when LEAVING a channel (see `Engine::leave_channel`) — the local copy of
    /// the channel's history is deleted; this never touches other peers' logs.
    fn clear_channel(&mut self, channel: &ChannelId) -> Result<(), StoreError>;

    /// Remove every message whose auto-deletion window has elapsed by `now_ms`
    /// (see [`Message::is_expired`]), across ALL channels, returning the
    /// `(channel, id)` of each removed message so the caller can surface a deletion
    /// to the UI. Idempotent: nothing expired is a no-op returning an empty vec.
    /// One scan; the caller throttles how often it runs.
    fn delete_expired(&mut self, now_ms: u64) -> Result<Vec<(ChannelId, MessageId)>, StoreError>;
}

/// One persisted catch-up cursor: "of the frames the responder run `instance`
/// numbered on this channel, everything up to and including `seq` is applied".
///
/// `instance` is the opaque 16-byte id of ONE run of ONE responder's relay
/// buffer (`harmony_relay::RelayInstance`). Sequence numbers are only
/// comparable within one instance, which is why a cursor is keyed by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayMark {
    /// The responder run whose numbering `seq` refers to.
    pub instance: [u8; 16],
    /// The highest of that instance's seqs this node has applied.
    pub seq: u64,
}

/// Durable per-channel store-and-forward catch-up cursors for `harmony-relay`.
///
/// A channel holds a small ordered SET of [`RelayMark`]s, one per responder run
/// this node has caught up from (most recently used first). On rejoin the relay
/// sends them all and each responder resumes from its own entry, so persisting
/// them means a restarted peer does NOT re-request history it already applied.
/// The opaque per-channel frame buffers themselves are intentionally NOT
/// persisted (memory-only in the relay). Cursors are per channel; they never
/// conflate progress across channels.
pub trait RelayMarkStore {
    /// Replace `channel`'s cursor set with `marks` (in the given order). One
    /// atomic write.
    fn save_marks(&mut self, channel: &ChannelId, marks: &[RelayMark]) -> Result<(), StoreError>;

    /// Load `channel`'s cursor set in saved order, or an empty set if none was
    /// ever saved (empty == "caught up to nothing").
    fn load_marks(&self, channel: &ChannelId) -> Result<Vec<RelayMark>, StoreError>;

    /// Every channel's persisted cursor set. Used by the relay to warm its
    /// in-memory cursors at startup.
    fn list_marks(&self) -> Result<Vec<(ChannelId, Vec<RelayMark>)>, StoreError>;

    /// Delete `channel`'s cursor set. Idempotent: a missing set is a no-op. Used
    /// when leaving a channel so a re-join later starts catch-up afresh.
    fn delete_marks(&mut self, channel: &ChannelId) -> Result<(), StoreError>;
}

/// Durable per-`(channel, epoch, kid)` SFrame **send-counter reservation** for the
/// media plane (milestone media-nonce-persist).
///
/// The ACTIVE half of the NONCE-SAFETY invariant (CLAUDE.md). The persisted value is
/// a *reserve-ahead high-water*: it is always written BEFORE the counter it covers is
/// used, so on disk it is `>=` every SFrame send counter ever emitted for that
/// `(channel, epoch, kid)`. On restart the shell resumes the in-memory send counter
/// at this value, which is therefore `>=` anything used pre-crash — so the AES-CTR
/// counter never restarts at 0 under a `base_key` it already used (a catastrophic GCM
/// `(key, nonce)` reuse). The `kid` is the RFC 9605 §5.2 SFrame KID as a plain `u64`;
/// this crate never interprets it (no media-core/SFrame type crosses the boundary),
/// exactly like [`GroupStateStore`]'s opaque blob.
pub trait MediaCounterStore {
    /// Persist (overwriting any prior value) the send-counter reservation for
    /// `(channel, epoch, kid)`. One atomic, durable write — atomicity is what makes
    /// reserve-before-use sound (a half-written reservation can never be observed).
    fn save_media_counter(
        &mut self,
        channel: &ChannelId,
        epoch: u64,
        kid: u64,
        reserved: u64,
    ) -> Result<(), StoreError>;

    /// Load the send-counter reservation for `(channel, epoch, kid)`, or `None` if
    /// none was ever saved (a fresh epoch, or a legacy DB written before this table
    /// existed — `None`, never an error). A `None` here is the signal to fall back to
    /// the conservative post-restart epoch advance.
    fn load_media_counter(
        &self,
        channel: &ChannelId,
        epoch: u64,
        kid: u64,
    ) -> Result<Option<u64>, StoreError>;
}

/// Durable storage for opaque MLS group-state snapshot blobs, keyed by channel.
///
/// The blob is produced and consumed by `harmony-crypto`; this crate never
/// interprets it.
pub trait GroupStateStore {
    /// Persist (overwriting any prior snapshot) the group-state blob for
    /// `channel`, TOGETHER WITH the engine's record of the local commit staged in
    /// that blob (`pending_commit`), in ONE atomic write. `None` clears any prior
    /// record. Saving both at once means the record on disk always describes the
    /// blob saved with it, so a restart that finds a staged commit in the blob also
    /// finds what it was for (DEFERRED.md #6c). Both blobs are opaque here.
    fn save_state(
        &mut self,
        channel: &ChannelId,
        blob: &[u8],
        pending_commit: Option<&[u8]>,
    ) -> Result<(), StoreError>;

    /// The pending-commit record saved with `channel`'s current group state, if
    /// any (see [`Self::save_state`]).
    fn load_pending_commit(&self, channel: &ChannelId) -> Result<Option<Vec<u8>>, StoreError>;

    /// Load the most recently saved group-state blob for `channel`, or
    /// [`StoreError::NotFound`] if none was ever saved.
    fn load_state(&self, channel: &ChannelId) -> Result<Vec<u8>, StoreError>;

    /// Every channel that currently has a saved group state.
    fn list_channels(&self) -> Result<Vec<ChannelId>, StoreError>;

    /// Delete `channel`'s group-state snapshot and its pending-commit record.
    /// Idempotent: absent state is a no-op. After this, `list_channels` no longer reports the channel, so a
    /// restarted peer does not revive (and re-subscribe to) it — the durable
    /// signal that we have LEFT.
    fn delete_state(&mut self, channel: &ChannelId) -> Result<(), StoreError>;
}

/// Durable storage for a per-channel **bootstrap-peers** blob, keyed by channel.
///
/// The runner persists the dialable addresses (`PeerAddr`s) it has learned for a
/// channel so a restarted peer — including a founder, which has no join-time
/// inviter — can re-dial known members and re-form the gossip mesh. The blob is
/// opaque here (the runner postcard-encodes a `Vec<PeerAddr>`); this crate never
/// interprets it, exactly like [`GroupStateStore`].
pub trait ChannelPeerStore {
    /// Persist (overwriting any prior blob) the learned-peers blob for `channel`.
    /// One atomic write.
    fn save_peers(&mut self, channel: &ChannelId, blob: &[u8]) -> Result<(), StoreError>;

    /// Load the learned-peers blob for `channel`, or `None` if none was saved.
    fn load_peers(&self, channel: &ChannelId) -> Result<Option<Vec<u8>>, StoreError>;

    /// Delete `channel`'s learned-peers blob. Idempotent: absent is a no-op. Used
    /// when leaving so we stop re-dialing a channel we are no longer in.
    fn delete_peers(&mut self, channel: &ChannelId) -> Result<(), StoreError>;
}

/// Durable storage for each channel's 32-byte gossip **topic key**
/// (DEFERRED.md #105), keyed by channel.
///
/// The key is mixed into the channel's gossip topic, so a restarted member must
/// read back the exact key to rejoin its overlay. Raw bytes here; the runner
/// wraps them in the transport's `TopicKey`. Written BEFORE the channel's group
/// state (create / join-from-Welcome), so a revived member always has its key.
pub trait ChannelTopicStore {
    /// Persist (overwriting any prior key) `channel`'s topic key. One atomic write.
    fn save_topic_key(&mut self, channel: &ChannelId, key: &[u8; 32]) -> Result<(), StoreError>;

    /// Load `channel`'s topic key, or `None` if none was saved. A stored value of
    /// the wrong length is [`StoreError::Corrupt`], never silently truncated.
    fn load_topic_key(&self, channel: &ChannelId) -> Result<Option<[u8; 32]>, StoreError>;

    /// Delete `channel`'s topic key. Idempotent: absent is a no-op. Used on leave.
    fn delete_topic_key(&mut self, channel: &ChannelId) -> Result<(), StoreError>;
}

/// Which per-channel MEMBERSHIP record a [`MembershipStore`] row holds. Each slot is
/// one opaque blob per channel that its owner (engine or runner) encodes; this crate
/// never interprets it. The discriminant is the on-disk key prefix: append-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MembershipSlot {
    /// The engine's set of DEPARTING devices of a channel (DEFERRED.md #35): leaves
    /// whose account sent a `Leave` and that a commit has not removed yet.
    Departures = 0,
    /// The engine's PENDING JOIN of a channel (DEFERRED.md #8): the KeyPackage and
    /// its private keys, kept until a Welcome arrives so the join survives a
    /// restart (the runner keeps the invite's contacts in [`ChannelPeerStore`]).
    PendingJoin = 1,
    /// The runner's WELCOME MAILBOX of a channel (DEFERRED.md #8): Welcomes this
    /// member issued and has not yet seen delivered, retried until the joiner is
    /// reached or the entry expires.
    WelcomeMailbox = 2,
}

impl MembershipSlot {
    /// The on-disk key prefix byte of this slot.
    pub fn tag(self) -> u8 {
        self as u8
    }
}

/// Durable per-channel membership records (see [`MembershipSlot`]): one opaque blob
/// per `(slot, channel)`. A PendingJoin row exists BEFORE the channel has any group
/// state, so this is keyed independently of [`GroupStateStore`].
pub trait MembershipStore {
    /// Persist (overwriting) the `slot` blob of `channel`. One atomic write.
    fn save_membership(
        &mut self,
        slot: MembershipSlot,
        channel: &ChannelId,
        blob: &[u8],
    ) -> Result<(), StoreError>;

    /// Load the `slot` blob of `channel`, or `None` if none was saved.
    fn load_membership(
        &self,
        slot: MembershipSlot,
        channel: &ChannelId,
    ) -> Result<Option<Vec<u8>>, StoreError>;

    /// Delete the `slot` blob of `channel`. Idempotent: absent is a no-op.
    fn delete_membership(
        &mut self,
        slot: MembershipSlot,
        channel: &ChannelId,
    ) -> Result<(), StoreError>;

    /// Every `(channel, blob)` saved under `slot`, in channel-name order.
    fn list_membership(
        &self,
        slot: MembershipSlot,
    ) -> Result<Vec<(ChannelId, Vec<u8>)>, StoreError>;
}

/// Durable, last-writer-wins cache of peers' display [`ProfileRecord`]s, keyed by
/// [`IdentityId`].
///
/// The persistent half of profile propagation: the engine verifies a received
/// record (author == MLS sender, valid signature) and then upserts it here, so a
/// restarted peer still renders known names/colours WITHOUT waiting for a fresh
/// announce (`Engine::new` reads back through this trait). Opaque to the relay/MLS
/// layers.
pub trait ProfileStore {
    /// Insert or update a profile, last-writer-wins: the record is stored only if
    /// no record exists for its identity yet, or its [`ProfileRecord::version`] is
    /// strictly greater than the stored one. A stale (lower-or-equal version)
    /// record is a silent no-op. One atomic write.
    fn upsert_profile(&mut self, record: ProfileRecord) -> Result<(), StoreError>;

    /// The cached profile for `identity`, or `None` if none is known.
    fn get_profile(&self, identity: &IdentityId) -> Result<Option<ProfileRecord>, StoreError>;

    /// Every cached profile (for warming a UI's initial paint).
    fn list_profiles(&self) -> Result<Vec<ProfileRecord>, StoreError>;
}

/// Durable cache of other accounts' merged account records (identity v2: the
/// account log, device certs and revocations), keyed by [`IdentityId`].
///
/// The bytes are OPAQUE here (the engine encodes and verifies them with
/// `harmony-account`), exactly like [`ChannelPeerStore`]: the store never
/// interprets them. The engine merges before writing, so a plain overwrite is
/// correct; the cache lets a restarted peer still refuse a revoked device it
/// learned about earlier.
pub trait AccountStore {
    /// Store (overwrite) the merged record for `identity`. One atomic write.
    fn put_account(&mut self, identity: &IdentityId, record: &[u8]) -> Result<(), StoreError>;

    /// Every cached record, as `(identity, bytes)`.
    fn list_accounts(&self) -> Result<Vec<(IdentityId, Vec<u8>)>, StoreError>;
}

/// Coalesce several logical writes into ONE durable sync.
///
/// Every write method on the other traits is, by default, individually durable
/// (one committed transaction + one fsync). Between [`Self::begin_batch`] and the
/// matching [`Self::end_batch`] a store MAY instead commit writes non-durably —
/// they are still immediately visible to later reads, atomic per call, and applied
/// in order — and then make ALL of them durable together in `end_batch`, with one
/// sync. A crash before `end_batch` returns rolls the store back to its state at
/// `begin_batch` (every write of the batch lost, none torn).
///
/// The caller's contract: produce NO externally visible effect that depends on a
/// batched write (e.g. transmitting a frame whose MLS ratchet advance was batched)
/// until `end_batch` has returned `Ok`. The engine upholds this by batching only
/// within a single sans-io call, whose effects leave only via the returned step.
///
/// Batches nest: only the outermost `end_batch` syncs. Both methods default to
/// no-ops, which is correct for a store whose writes are already durable (or
/// never durable, like [`crate::MemoryStore`]).
pub trait WriteBatch {
    /// Start (or nest into) a batch.
    fn begin_batch(&mut self) {}

    /// Leave the batch; the outermost call makes every batched write durable.
    /// Returns an error if that sync fails, in which case the batched writes are
    /// visible in this process but NOT guaranteed durable.
    fn end_batch(&mut self) -> Result<(), StoreError> {
        Ok(())
    }
}
