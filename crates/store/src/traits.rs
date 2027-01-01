//! The persistence traits. Each has a `RedbStore` (durable) and a `MemoryStore`
//! (in-memory test fake) implementation in sibling modules.

use harmony_core_types::{
    ChannelId, DeviceId, IdentityId, Message, MessageId, ProfileRecord, SpaceId,
};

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

    /// All messages for `space`, in the total order
    /// `(logical timestamp, MessageId bytes)`.
    fn history(&self, space: &SpaceId) -> Result<Vec<Message>, StoreError>;

    /// The highest logical timestamp among `space`'s messages, or `None` if the
    /// space has none. The log is keyed in `(logical, MessageId)` order, so this
    /// reads only the LAST row; used at startup to seed the Lamport clock without
    /// decoding the whole history.
    fn max_logical(&self, space: &SpaceId) -> Result<Option<u64>, StoreError>;

    /// The message with id `message` in `space`, or `None` if absent. Served
    /// from an id index: one lookup, never a scan of the space.
    fn get(&self, space: &SpaceId, message: &MessageId) -> Result<Option<Message>, StoreError>;

    /// Every logged message in `space` whose [`Content::target`] is `target` (its
    /// edits, deletes and reactions), in `(logical, id)` order. Served from an index,
    /// never a scan of the space.
    ///
    /// [`Content::target`]: harmony_core_types::Content::target
    fn targeting(&self, space: &SpaceId, target: &MessageId) -> Result<Vec<Message>, StoreError>;

    /// Up to `limit` of `channel`'s feed lines (see [`crate::feed_channel`]) in
    /// `space` that sort strictly BEFORE `before` in `(logical, id)` order (`None`:
    /// the newest), returned oldest first. This is one page of a channel's feed;
    /// the redb store answers it from its channel-lines index, reading only the
    /// rows it returns. The default implementation scans the history.
    fn channel_lines(
        &self,
        space: &SpaceId,
        channel: &ChannelId,
        before: Option<(u64, &MessageId)>,
        limit: usize,
    ) -> Result<Vec<Message>, StoreError> {
        let mut lines: Vec<Message> = self
            .history(space)?
            .into_iter()
            .filter(|m| crate::feed_channel(&m.content) == Some(*channel))
            .filter(|m| before.is_none_or(|(logical, id)| (m.time.logical, &m.id) < (logical, id)))
            .collect();
        let skip = lines.len().saturating_sub(limit);
        Ok(lines.split_off(skip))
    }

    /// Up to `limit` of `channel`'s feed lines in `space` with a logical clock
    /// strictly AFTER `after`, oldest first: what a channel's unread and mention
    /// badges count past its last-read watermark. Index-served on redb; the
    /// default implementation scans the history.
    fn channel_lines_after(
        &self,
        space: &SpaceId,
        channel: &ChannelId,
        after: u64,
        limit: usize,
    ) -> Result<Vec<Message>, StoreError> {
        Ok(self
            .history(space)?
            .into_iter()
            .filter(|m| crate::feed_channel(&m.content) == Some(*channel))
            .filter(|m| m.time.logical > after)
            .take(limit)
            .collect())
    }

    /// Every space-wide op of `space` (see [`crate::is_space_meta`]): channel
    /// changes, custom-emoji changes and call events, oldest first. Index-served
    /// on redb; the default implementation scans the history.
    fn space_meta(&self, space: &SpaceId) -> Result<Vec<Message>, StoreError> {
        Ok(self
            .history(space)?
            .into_iter()
            .filter(|m| crate::is_space_meta(&m.content))
            .collect())
    }

    /// Every blob hash referenced by a message stored in `space` (its
    /// [`Content::file_refs`]: attachments and custom-emoji images), each once, in
    /// byte order. Served from a reference-count index kept with the log, never a
    /// decode of the history; the host hands the union to the blob GC as the set
    /// of files to keep.
    ///
    /// [`Content::file_refs`]: harmony_core_types::Content::file_refs
    fn blob_hashes(&self, space: &SpaceId) -> Result<Vec<[u8; 32]>, StoreError>;

    /// Remove a single message by id from `space`, if present. Idempotent: a
    /// missing id is a silent no-op. Used to discard a FAILED local send (see
    /// `Engine::delete_message`) — there is no retraction of messages others hold.
    fn remove(&mut self, space: &SpaceId, message: &MessageId) -> Result<(), StoreError>;

    /// Remove ALL messages for `space`. Idempotent: an empty space is a no-op.
    /// Used when LEAVING a space (see `Engine::leave_space`) — the local copy of
    /// the space's history is deleted; this never touches other peers' logs.
    fn clear_space(&mut self, space: &SpaceId) -> Result<(), StoreError>;

    /// Remove every message whose auto-deletion window has elapsed by `now_ms`
    /// (see [`Message::is_expired`]), across ALL spaces, returning the
    /// `(space, id)` of each removed message so the caller can surface a deletion
    /// to the UI. Idempotent: nothing expired is a no-op returning an empty vec.
    /// One scan; the caller throttles how often it runs.
    fn delete_expired(&mut self, now_ms: u64) -> Result<Vec<(SpaceId, MessageId)>, StoreError>;
}

/// One persisted catch-up cursor: "of the frames the responder run `instance`
/// numbered on this space, everything up to and including `seq` is applied".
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

/// One space's durable commit buffer, oldest first, as `(buffered_at_ms, bytes)`
/// ([`RelayMarkStore::list_relay_commits`]).
pub type SpaceCommits = (SpaceId, Vec<(u64, Vec<u8>)>);

/// Durable per-space store-and-forward catch-up cursors for `harmony-relay`.
///
/// A space holds a small ordered SET of [`RelayMark`]s, one per responder run
/// this node has caught up from (most recently used first). On rejoin the relay
/// sends them all and each responder resumes from its own entry, so persisting
/// them means a restarted peer does NOT re-request history it already applied.
/// Of the opaque per-space frame buffers only COMMIT frames are persisted
/// (see [`Self::append_relay_commit`]). Cursors are per space; they never
/// conflate progress across spaces.
pub trait RelayMarkStore {
    /// Replace `space`'s cursor set with `marks` (in the given order). One
    /// atomic write.
    fn save_marks(&mut self, space: &SpaceId, marks: &[RelayMark]) -> Result<(), StoreError>;

    /// Load `space`'s cursor set in saved order, or an empty set if none was
    /// ever saved (empty == "caught up to nothing").
    fn load_marks(&self, space: &SpaceId) -> Result<Vec<RelayMark>, StoreError>;

    /// Every space's persisted cursor set. Used by the relay to warm its
    /// in-memory cursors at startup.
    fn list_marks(&self) -> Result<Vec<(SpaceId, Vec<RelayMark>)>, StoreError>;

    /// Delete `space`'s cursor set. Idempotent: a missing set is a no-op. Used
    /// when leaving a space so a re-join later starts catch-up afresh.
    fn delete_marks(&mut self, space: &SpaceId) -> Result<(), StoreError>;

    /// Append one buffered COMMIT frame to `space`'s durable commit buffer, after
    /// every commit appended before it. `buffered_at_ms` is when the relay first
    /// buffered it (the TTL counts from there, across restarts).
    ///
    /// Application frames stay memory-only; commits are rare and an offline
    /// member who missed one can decrypt nothing after it, so they survive a
    /// restart of the peer buffering them (async admin changes, DEFERRED.md #119).
    fn append_relay_commit(
        &mut self,
        space: &SpaceId,
        buffered_at_ms: u64,
        bytes: &[u8],
    ) -> Result<(), StoreError>;

    /// Keep only the NEWEST `keep` commits of `space`'s durable commit buffer
    /// (the relay prunes and evicts commits oldest first, so what it still holds
    /// is always a suffix). `keep == 0` empties it. Idempotent.
    fn trim_relay_commits(&mut self, space: &SpaceId, keep: usize) -> Result<(), StoreError>;

    /// Every space's durable commit buffer, each oldest first, as
    /// `(buffered_at_ms, bytes)`.
    fn list_relay_commits(&self) -> Result<Vec<SpaceCommits>, StoreError>;
}

/// Durable per-`(space, epoch, kid)` SFrame **send-counter reservation** for the
/// media plane (milestone media-nonce-persist).
///
/// The ACTIVE half of the NONCE-SAFETY invariant (CLAUDE.md). The persisted value is
/// a *reserve-ahead high-water*: it is always written BEFORE the counter it covers is
/// used, so on disk it is `>=` every SFrame send counter ever emitted for that
/// `(space, epoch, kid)`. On restart the shell resumes the in-memory send counter
/// at this value, which is therefore `>=` anything used pre-crash — so the AES-CTR
/// counter never restarts at 0 under a `base_key` it already used (a catastrophic GCM
/// `(key, nonce)` reuse). The `kid` is the RFC 9605 §5.2 SFrame KID as a plain `u64`;
/// this crate never interprets it (no media-core/SFrame type crosses the boundary),
/// exactly like [`GroupStateStore`]'s opaque entries.
pub trait MediaCounterStore {
    /// Persist (overwriting any prior value) the send-counter reservation for
    /// `(space, epoch, kid)`. One atomic, durable write — atomicity is what makes
    /// reserve-before-use sound (a half-written reservation can never be observed).
    fn save_media_counter(
        &mut self,
        space: &SpaceId,
        epoch: u64,
        kid: u64,
        reserved: u64,
    ) -> Result<(), StoreError>;

    /// Load the send-counter reservation for `(space, epoch, kid)`, or `None` if
    /// none was ever saved (a fresh epoch, or a legacy DB written before this table
    /// existed — `None`, never an error). A `None` here is the signal to fall back to
    /// the conservative post-restart epoch advance.
    fn load_media_counter(
        &self,
        space: &SpaceId,
        epoch: u64,
        kid: u64,
    ) -> Result<Option<u64>, StoreError>;
}

/// A space's MLS group state as stored: its opaque OpenMLS storage entries,
/// `(key, value)`, in key order.
pub type GroupStateEntries = Vec<(Vec<u8>, Vec<u8>)>;

/// One save of a space's MLS group state: the OpenMLS storage entries that
/// changed since the previous save, as opaque `(key, value)` byte pairs.
///
/// The store keeps a space's group state as one row per OpenMLS storage key, so
/// a ratchet step (which changes one small entry) rewrites only that entry rather
/// than the whole state, whose size grows with the member count. `harmony-crypto`
/// computes the change; this crate never interprets the keys or values.
#[derive(Clone, Copy, Debug)]
pub struct GroupStateWrite<'a> {
    /// Drop every entry stored for the space before applying `put` (a full
    /// write: `put` then holds the whole state). Used for a new group, and after
    /// a failed batch, when what is on disk is no longer known.
    pub replace: bool,
    /// Entries to insert or overwrite.
    pub put: &'a [(Vec<u8>, Vec<u8>)],
    /// Keys to remove. Removing an absent key is a no-op.
    pub delete: &'a [Vec<u8>],
}

/// Durable storage for MLS group state, keyed by space: the group's OpenMLS
/// storage entries plus the engine's record of a commit staged in them.
///
/// The entries are produced and consumed by `harmony-crypto`; this crate never
/// interprets them.
pub trait GroupStateStore {
    /// Apply `write` to `space`'s stored entries, TOGETHER WITH the engine's
    /// record of the local commit staged in that state (`pending_commit`), in ONE
    /// atomic write. `None` clears any prior record. Saving both at once means the
    /// record on disk always describes the state saved with it, so a restart that
    /// finds a staged commit in the state also finds what it was for (DEFERRED.md
    /// #6c). After this the space is listed by [`Self::list_spaces`], even if
    /// it holds no entries.
    fn save_state(
        &mut self,
        space: &SpaceId,
        write: GroupStateWrite<'_>,
        pending_commit: Option<&[u8]>,
    ) -> Result<(), StoreError>;

    /// The pending-commit record saved with `space`'s current group state, if
    /// any (see [`Self::save_state`]).
    fn load_pending_commit(&self, space: &SpaceId) -> Result<Option<Vec<u8>>, StoreError>;

    /// Every stored entry of `space`'s group state, as `(key, value)` in key
    /// order, or [`StoreError::NotFound`] if no state was ever saved for it.
    fn load_state(&self, space: &SpaceId) -> Result<GroupStateEntries, StoreError>;

    /// Every space that currently has a saved group state.
    fn list_spaces(&self) -> Result<Vec<SpaceId>, StoreError>;

    /// Delete `space`'s group state (every entry) and its pending-commit record.
    /// Idempotent: absent state is a no-op. After this, `list_spaces` no longer reports the space, so a
    /// restarted peer does not revive (and re-subscribe to) it — the durable
    /// signal that we have LEFT.
    fn delete_state(&mut self, space: &SpaceId) -> Result<(), StoreError>;
}

/// Durable storage for a per-space **bootstrap-peers** blob, keyed by space.
///
/// The runner persists the dialable addresses (`PeerAddr`s) it has learned for a
/// space so a restarted peer — including a founder, which has no join-time
/// inviter — can re-dial known members and re-form the gossip mesh. The blob is
/// opaque here (the runner postcard-encodes a `Vec<PeerAddr>`); this crate never
/// interprets it, exactly like [`GroupStateStore`].
pub trait SpacePeerStore {
    /// Persist (overwriting any prior blob) the learned-peers blob for `space`.
    /// One atomic write.
    fn save_peers(&mut self, space: &SpaceId, blob: &[u8]) -> Result<(), StoreError>;

    /// Load the learned-peers blob for `space`, or `None` if none was saved.
    fn load_peers(&self, space: &SpaceId) -> Result<Option<Vec<u8>>, StoreError>;

    /// Delete `space`'s learned-peers blob. Idempotent: absent is a no-op. Used
    /// when leaving so we stop re-dialing a space we are no longer in.
    fn delete_peers(&mut self, space: &SpaceId) -> Result<(), StoreError>;
}

/// Durable storage for each space's 32-byte gossip **topic key**
/// (DEFERRED.md #105), keyed by space.
///
/// The key is mixed into the space's gossip topic, so a restarted member must
/// read back the exact key to rejoin its overlay. Raw bytes here; the runner
/// wraps them in the transport's `TopicKey`. Written BEFORE the space's group
/// state (create / join-from-Welcome), so a revived member always has its key.
pub trait SpaceTopicStore {
    /// Persist (overwriting any prior key) `space`'s topic key. One atomic write.
    fn save_topic_key(&mut self, space: &SpaceId, key: &[u8; 32]) -> Result<(), StoreError>;

    /// Load `space`'s topic key, or `None` if none was saved. A stored value of
    /// the wrong length is [`StoreError::Corrupt`], never silently truncated.
    fn load_topic_key(&self, space: &SpaceId) -> Result<Option<[u8; 32]>, StoreError>;

    /// Delete `space`'s topic key. Idempotent: absent is a no-op. Used on leave.
    fn delete_topic_key(&mut self, space: &SpaceId) -> Result<(), StoreError>;
}

/// Which per-space MEMBERSHIP record a [`MembershipStore`] row holds. Each slot is
/// one opaque blob per space that its owner (engine or runner) encodes; this crate
/// never interprets it. The discriminant is the on-disk key prefix: append-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MembershipSlot {
    /// The engine's set of DEPARTING devices of a space (DEFERRED.md #35): leaves
    /// whose account sent a `Leave` and that a commit has not removed yet.
    Departures = 0,
    /// The engine's PENDING JOIN of a space (DEFERRED.md #8): the KeyPackage and
    /// its private keys, kept until a Welcome arrives so the join survives a
    /// restart (the runner keeps the invite's contacts in [`SpacePeerStore`]).
    PendingJoin = 1,
    /// The runner's WELCOME MAILBOX of a space (DEFERRED.md #8): Welcomes this
    /// member issued and has not yet seen delivered, retried until the joiner is
    /// reached or the entry expires.
    WelcomeMailbox = 2,
    /// The runner's JOIN TICKET of a space (DEFERRED.md #117): the invite secret
    /// and the note a pending join presents with its KeyPackage, kept until the
    /// join completes or is abandoned.
    JoinTicket = 3,
    /// The engine's record of a DIRECT CONVERSATION (docs/direct-messages.md): its
    /// peer, carrier key and state (a request sent or received, a device waiting
    /// to be added, or active), plus frames waiting for a shared space to carry
    /// them. Keyed by the conversation id, which exists before any group state.
    Direct = 4,
    /// The engine's TOMBSTONE of a space whose owner deleted it (logic review
    /// L10): the owner's signed deletion notice and the key that proves a
    /// member's question about it. Written when the deletion is applied and KEPT
    /// after the space is forgotten (leaving never deletes it), so a member who
    /// was away too long to get the deleting commit can still learn of it.
    Tombstone = 5,
    /// The engine's record of the ops this device SENT in a space
    /// (docs/sync-model.md D4/D5): its last op sequence number, the ops not yet
    /// held by every device that needs them, and the epoch each roster device was
    /// seated in. Leaving keeps the sequence number, so a rejoin never reuses one.
    DeliveryOut = 6,
    /// The engine's record of which numbered ops of each device this device HOLDS
    /// in a space (docs/sync-model.md D4): what its acknowledgements say.
    DeliveryIn = 7,
    /// The engine's READ MARKS of a space's channels (docs/sync-model.md R17):
    /// per channel, the ops read, named by their author device's number.
    ReadMarks = 8,
    /// The last op sequence number this device used in a space (D4), kept on
    /// its own so a send writes eight bytes here plus one [`SentOpStore`] row,
    /// never the whole [`Self::DeliveryOut`] record. Leaving keeps it.
    DeliveryCounter = 9,
    /// The runner's QUEUED CONTEXT EDITS of a space (DEFERRED.md #117): edits
    /// (an invite whose link is already handed out, a setting) waiting behind
    /// another commit, kept so a restart does not lose them. Added without a
    /// schema bump: an older database just has none.
    ContextEdits = 10,
}

impl MembershipSlot {
    /// The on-disk key prefix byte of this slot.
    pub fn tag(self) -> u8 {
        self as u8
    }
}

/// Durable per-space membership records (see [`MembershipSlot`]): one opaque blob
/// per `(slot, space)`. A PendingJoin row exists BEFORE the space has any group
/// state, so this is keyed independently of [`GroupStateStore`].
pub trait MembershipStore {
    /// Persist (overwriting) the `slot` blob of `space`. One atomic write.
    fn save_membership(
        &mut self,
        slot: MembershipSlot,
        space: &SpaceId,
        blob: &[u8],
    ) -> Result<(), StoreError>;

    /// Load the `slot` blob of `space`, or `None` if none was saved.
    fn load_membership(
        &self,
        slot: MembershipSlot,
        space: &SpaceId,
    ) -> Result<Option<Vec<u8>>, StoreError>;

    /// Delete the `slot` blob of `space`. Idempotent: absent is a no-op.
    fn delete_membership(
        &mut self,
        slot: MembershipSlot,
        space: &SpaceId,
    ) -> Result<(), StoreError>;

    /// Every `(space, blob)` saved under `slot`, in space-name order.
    fn list_membership(&self, slot: MembershipSlot) -> Result<Vec<(SpaceId, Vec<u8>)>, StoreError>;
}

/// The engine's durable FORK POINTS (docs/sync-model.md rule R18): per
/// `(space, epoch)` one opaque blob holding the group's state as it was when that
/// epoch began and the commit we left it by, so a device that finds it went down
/// the losing side of a split can go back to that epoch and apply the winner.
/// Added without a schema bump: an older database just has none yet.
pub trait ForkPointStore {
    /// Persist (overwriting) `space`'s fork point for `epoch`.
    fn save_fork_point(
        &mut self,
        space: &SpaceId,
        epoch: u64,
        blob: &[u8],
    ) -> Result<(), StoreError>;

    /// `space`'s fork point for `epoch`, if kept.
    fn load_fork_point(&self, space: &SpaceId, epoch: u64) -> Result<Option<Vec<u8>>, StoreError>;

    /// The epochs of `space` that have a fork point, ascending.
    fn fork_point_epochs(&self, space: &SpaceId) -> Result<Vec<u64>, StoreError>;

    /// Delete `space`'s fork point for `epoch`. Idempotent.
    fn delete_fork_point(&mut self, space: &SpaceId, epoch: u64) -> Result<(), StoreError>;

    /// Delete every fork point of `space`. Idempotent.
    fn delete_fork_points(&mut self, space: &SpaceId) -> Result<(), StoreError>;
}

/// The engine's durable record of each op this device SENT in a space and has
/// not yet seen reach every device that needs it (docs/sync-model.md D4/D5):
/// one opaque row per `(space, seq)`, so sending, acknowledging and resending
/// one op writes only that op's row, whatever the number of ops still tracked.
/// Added without a schema bump: an older database just has no rows.
pub trait SentOpStore {
    /// Persist (overwriting) the record of our op `seq` in `space`.
    fn save_sent_op(&mut self, space: &SpaceId, seq: u64, blob: &[u8]) -> Result<(), StoreError>;

    /// Forget the record of our op `seq` in `space` (idempotent).
    fn delete_sent_op(&mut self, space: &SpaceId, seq: u64) -> Result<(), StoreError>;

    /// Every record kept for `space`, in sequence order.
    fn load_sent_ops(&self, space: &SpaceId) -> Result<Vec<(u64, Vec<u8>)>, StoreError>;

    /// Forget every record kept for `space` (idempotent).
    fn delete_sent_ops(&mut self, space: &SpaceId) -> Result<(), StoreError>;
}

/// The engine's durable record of each numbered op's LINK (docs/sync-model.md
/// rule R16): per `(space, device, seq)` one opaque blob (the op's id, its link
/// to the device's previous op, its Lamport time and author), so this device can
/// serve the op to a member who missed it and check an op served to it. Added
/// without a schema bump: an older database just has no links yet.
pub trait OpLinkStore {
    /// Persist (overwriting) the link of `device`'s op `seq` in `space`.
    fn save_op_link(
        &mut self,
        space: &SpaceId,
        device: &DeviceId,
        seq: u64,
        blob: &[u8],
    ) -> Result<(), StoreError>;

    /// The link of `device`'s op `seq` in `space`, if recorded.
    fn load_op_link(
        &self,
        space: &SpaceId,
        device: &DeviceId,
        seq: u64,
    ) -> Result<Option<Vec<u8>>, StoreError>;

    /// Persist the NUMBER of the op with id `message` in `space`: its author
    /// device and sequence number (rule R17: a read mark names ops by number).
    fn save_op_number(
        &mut self,
        space: &SpaceId,
        message: &MessageId,
        device: &DeviceId,
        seq: u64,
    ) -> Result<(), StoreError>;

    /// The number of the op with id `message` in `space`, if recorded.
    fn load_op_number(
        &self,
        space: &SpaceId,
        message: &MessageId,
    ) -> Result<Option<(DeviceId, u64)>, StoreError>;

    /// Delete every link and op number of `space`. Idempotent.
    fn delete_op_links(&mut self, space: &SpaceId) -> Result<(), StoreError>;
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
    /// Insert or update a profile: the record is stored unless the stored one has a
    /// strictly greater [`ProfileRecord::version`] (a silent no-op). Between two
    /// records of the SAME version the caller (the engine) has already chosen by
    /// its tie-break (docs/sync-model.md, F6), so the store takes what it is given.
    /// One atomic write.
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
/// `harmony-account`), exactly like [`SpacePeerStore`]: the store never
/// interprets them. The engine merges before writing, so a plain overwrite is
/// correct; the cache lets a restarted peer still refuse a revoked device it
/// learned about earlier.
pub trait AccountStore {
    /// Store (overwrite) the merged record for `identity`. One atomic write.
    fn put_account(&mut self, identity: &IdentityId, record: &[u8]) -> Result<(), StoreError>;

    /// Every cached record, as `(identity, bytes)`.
    fn list_accounts(&self) -> Result<Vec<(IdentityId, Vec<u8>)>, StoreError>;
}

/// Coalesce several logical writes into ONE atomic, durable commit.
///
/// Every write method on the other traits is, by default, individually durable
/// (one committed transaction + one fsync). Between [`Self::begin_batch`] and the
/// matching [`Self::end_batch`] a store MAY instead collect the writes into one
/// transaction — still immediately visible to later reads through the store, and
/// applied in order — and commit it in `end_batch`, with one sync. A crash before
/// `end_batch` returns rolls the store back to its state at `begin_batch` (every
/// write of the batch lost, none torn).
///
/// If a write inside a batch fails in the backend (so it may have been applied in
/// part), the store rolls the WHOLE batch back at `end_batch` and returns an
/// error from it; until then, later writes and reads in the batch may still see
/// that partial write. A write that fails for any other reason (a value that
/// does not encode or decode) never leaves a half-written row, and does not fail
/// the batch.
///
/// The caller's contract: produce NO externally visible effect that depends on a
/// batched write (e.g. transmitting a frame whose MLS ratchet advance was batched)
/// until `end_batch` has returned `Ok`, and treat an `Err` from it as "nothing
/// written since `begin_batch` is on disk". The engine upholds this by batching
/// only within a single sans-io call, whose effects leave only via the returned
/// step.
///
/// Batches nest: only the outermost `end_batch` commits. Both methods default to
/// no-ops, which is correct for a store whose writes are already durable (or
/// never durable, like [`crate::MemoryStore`]).
pub trait WriteBatch {
    /// Start (or nest into) a batch.
    fn begin_batch(&mut self) {}

    /// Leave the batch; the outermost call commits every batched write durably.
    /// Returns an error if a write in the batch failed or the commit fails; then
    /// none of the batch's writes is stored.
    fn end_batch(&mut self) -> Result<(), StoreError> {
        Ok(())
    }
}
