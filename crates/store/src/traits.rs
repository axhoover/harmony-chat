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

/// Durable per-channel store-and-forward high-water marks for `harmony-relay`.
///
/// The mark is the *catch-up cursor*: the highest buffering-peer sequence number
/// this node has already applied for a channel. On rejoin the relay asks for
/// "everything after my mark", so persisting it means a restarted peer does NOT
/// re-request a channel's entire history. The opaque per-channel frame buffers
/// themselves are intentionally NOT persisted (memory-only in the relay). The
/// mark is per-(this peer, channel); it never conflates progress across channels.
pub trait RelayMarkStore {
    /// Persist (overwriting any prior value) the catch-up mark for `channel`.
    /// One atomic write. Idempotent re-writes of the same value are fine.
    fn save_mark(&mut self, channel: &ChannelId, mark: u64) -> Result<(), StoreError>;

    /// Load the catch-up mark for `channel`, or `0` if none was ever saved
    /// (`0` == "caught up to nothing", i.e. request from the very beginning).
    fn load_mark(&self, channel: &ChannelId) -> Result<u64, StoreError>;

    /// Every `(channel, mark)` pair currently persisted. Used by the relay to
    /// warm its in-memory cursor cache at startup.
    fn list_marks(&self) -> Result<Vec<(ChannelId, u64)>, StoreError>;

    /// Delete `channel`'s catch-up mark. Idempotent: a missing mark is a no-op.
    /// Used when leaving a channel so a re-join later starts catch-up afresh.
    fn delete_mark(&mut self, channel: &ChannelId) -> Result<(), StoreError>;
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
    /// `channel`. One atomic write.
    fn save_state(&mut self, channel: &ChannelId, blob: &[u8]) -> Result<(), StoreError>;

    /// Load the most recently saved group-state blob for `channel`, or
    /// [`StoreError::NotFound`] if none was ever saved.
    fn load_state(&self, channel: &ChannelId) -> Result<Vec<u8>, StoreError>;

    /// Every channel that currently has a saved group state.
    fn list_channels(&self) -> Result<Vec<ChannelId>, StoreError>;

    /// Delete `channel`'s group-state snapshot. Idempotent: absent state is a
    /// no-op. After this, `list_channels` no longer reports the channel, so a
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
