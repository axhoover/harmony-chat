//! The durable [`redb`]-backed store. One database file; each trait maps to a
//! distinct table. Every logical write is one committed transaction at redb's
//! default `Durability::Immediate`, so a crash mid-write cannot leave half-written
//! ratchet state on disk. Inside a [`WriteBatch`] every trait write and read goes
//! through ONE open write transaction, begun at the batch's first write and
//! committed by the outermost `end_batch`: one redb commit and one fsync per
//! batch, and the batch is atomic on disk.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use harmony_core_types::{
    ChannelId, DeviceId, IdentityId, Message, MessageId, ProfileRecord, SpaceId,
};
use redb::{Database, ReadableDatabase, ReadableTable, Table, TableDefinition, WriteTransaction};

use crate::error::{backend, serialization};
use crate::{
    blob_ref_key, decode_message, expiry_index_key, feed_channel, fork_point_epoch, fork_point_key,
    group_entry_key, id_index_key, is_space_meta, line_index_key, media_counter_key,
    membership_key, membership_space, message_blob_hashes, message_key, op_link_key, op_number_key,
    op_number_value, parse_op_number, sent_op_key, sent_op_seq, space_bounds, space_from_str,
    space_prefix, space_str, target_index_key, AccountStore, ForkPointStore, GroupStateEntries,
    GroupStateStore, GroupStateWrite, MediaCounterStore, MembershipSlot, MembershipStore,
    MessageLog, OpLinkStore, ProfileStore, RelayMark, RelayMarkStore, SentOpStore, SpacePeerStore,
    SpaceTopicStore, StoreError, WriteBatch, EXPIRY_PREFIX_LEN,
};

const MESSAGES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("messages");
/// Every space with a saved group state (key: space name), so listing them
/// needs no scan of [`GROUP_ENTRIES`].
const GROUPS: TableDefinition<&str, ()> = TableDefinition::new("groups");
/// A space's MLS group state, one row per OpenMLS storage entry: key
/// [`group_entry_key`] (`space ‖ openmls key`), value the entry's opaque bytes.
/// A ratchet step rewrites only the entries it changed.
const GROUP_ENTRIES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("group_entries");
/// space -> the engine's opaque record of the local commit staged in that
/// space's [`GROUP_ENTRIES`]. Written in the SAME transaction as the entries
/// (see `GroupStateStore::save_state`), so the two never disagree on disk.
const PENDING_COMMITS: TableDefinition<&str, &[u8]> = TableDefinition::new("pending_commits");
/// Secondary expiry index for the auto-delete sweep (#33). Key is the composite
/// [`expiry_index_key`] (`expires_at_ms` BE ‖ the message's MESSAGES key); value is
/// `()` — this is a pure ordered set of `(expiry, message)` so `delete_expired` does a
/// bounded range scan over `expires_at <= now` instead of a full MESSAGES scan. Only
/// messages with a finite lifetime are indexed; keep-forever messages never appear.
const EXPIRY_INDEX: TableDefinition<&[u8], ()> = TableDefinition::new("expiry_index");
/// Id index: [`id_index_key`] (`space ‖ id`) -> the message's logical clock, so a
/// lookup or removal by id finds the MESSAGES row without scanning the space.
const MESSAGE_IDS: TableDefinition<&[u8], u64> = TableDefinition::new("message_ids");
/// Targets index: [`target_index_key`] (`space ‖ target ‖ id`) -> `()`, one entry
/// per edit, delete or reaction, so a message's dependants are a prefix range scan.
const TARGETS: TableDefinition<&[u8], ()> = TableDefinition::new("targets");
/// Blob-reference index: [`blob_ref_key`] (`space ‖ blob hash`) -> how many of
/// the space's stored messages reference that blob, so the blob GC's keep-set
/// is a prefix scan, not a decode of the history.
const BLOB_REFS: TableDefinition<&[u8], u64> = TableDefinition::new("blob_refs");
/// Store-internal metadata, keyed by a sentinel string. Kept distinct from the
/// per-space tables so a key can never collide with a space name.
/// The channel-lines index (`line_index_key` → `()`): every message that shows as
/// a feed line, by `(space, channel, logical, id)`, so a page of one channel is a
/// short range scan (see [`MessageLog::channel_lines`]).
const CHANNEL_LINES: TableDefinition<&[u8], ()> = TableDefinition::new("channel_lines");
/// The space-wide-ops index (the MESSAGES key → `()`): channel, custom-emoji and
/// call ops, which every view of a space folds (see [`MessageLog::space_meta`]).
const SPACE_META: TableDefinition<&[u8], ()> = TableDefinition::new("space_meta");
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
/// Key (in [`META`]) of the storage schema version the database was written with.
const SCHEMA_VERSION_KEY: &str = "schema_version";
/// The storage schema this build reads and writes. BUMP IT on any change to a
/// stored layout (a table's key or value encoding, `postcard(Message)` included,
/// so any change to `Message` or `Content`). There are no migrations: a database
/// with another version is refused with [`StoreError::SchemaMismatch`].
/// History: 2 the `Post` kind + the `MESSAGE_IDS`/`TARGETS` indexes; 3 `Post.channel` and
/// `Content::Channel`; 4 per-entry MLS state and `BLOB_REFS`; 5 `Content::Leave` and the
/// `MEMBERSHIP` table; 6 hybrid Ed25519 + ML-DSA-44 keys in the stored MLS state, account
/// records and profiles; 7 the `CHANNEL_LINES` and `SPACE_META` indexes (lazy history windows);
/// 8 pins, poll votes, `Post.{thread,poll}`, channel topics/arrangement and `Content::Policy`;
/// 9 32-byte `SpaceId`s in every key, `Content::Admission` and the `JoinTicket` membership
/// slot (DEFERRED.md #117); 10 `Content::Moderate` and `ChannelChange::Private` (roles and
/// private channels, DEFERRED.md #118); 11 `CallEvent::{JoinIn, LeaveIn}` (a call line is
/// indexed under the channel whose call it is about); 12 the `RELAY_COMMITS` durable
/// commit buffer; 13 `CallEvent::{Join, Leave}(ChannelId)` (calls only in voice
/// channels) and `SpaceContext::banned` in the stored MLS group context; 14 relay joins (the runner's `JoinTicket` holds the invite's relay
/// link and topic check, a mailbox Welcome may be routed into the relay folder, and the
/// pending add's route names either; docs/relay.md §8); 15 the relay's file buffer limits
/// (`DepotConfig::{media_mb, media_file_mb}`) in the stored MLS group context. Direct
/// conversations (protocol 26) needed no bump: the `Direct` membership slot is new
/// rows only, and a stored context without `SpaceContext::direct` still decodes
/// (`decode_space_context`). Still 15 with `Content::Personal` (protocol 29): it
/// is the LAST variant, so every stored row keeps its encoding, and a stored join
/// ticket without `JoinTicket::followed` reads as not followed.
pub const SCHEMA_VERSION: u64 = 15;
/// Per-space relay catch-up cursor sets (trust-model F1). Key is the space
/// name; value is the cursors in saved order, each a fixed
/// [`RELAY_MARK_RECORD_LEN`]-byte record (see [`encode_relay_marks`]). The table
/// name is new: the old single-`u64` `relay_marks` table is not read (no
/// backward compatibility; a stale one in an old DB file is simply ignored).
const RELAY_CURSORS: TableDefinition<&str, &[u8]> = TableDefinition::new("relay_cursors");

/// Each space's durable store-and-forward COMMIT buffer (DEFERRED.md #119). Key is
/// `space (32) ‖ order (u64 BE)`, the order rising per space in append order; the
/// value is `buffered_at_ms (u64 BE) ‖ the frame's bytes`.
const RELAY_COMMITS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("relay_commits");

/// The [`RELAY_COMMITS`] key of `space`'s commit number `order`.
fn relay_commit_key(space: &SpaceId, order: u64) -> [u8; 40] {
    let mut key = [0u8; 40];
    key[..32].copy_from_slice(&space.0);
    key[32..].copy_from_slice(&order.to_be_bytes());
    key
}

/// Bytes per persisted [`RelayMark`]: the 16-byte instance id, then the `u64`
/// seq big-endian.
const RELAY_MARK_RECORD_LEN: usize = 16 + 8;

/// Encode a cursor set as concatenated fixed-length records, in order.
fn encode_relay_marks(marks: &[RelayMark]) -> Vec<u8> {
    let mut out = Vec::with_capacity(marks.len().saturating_mul(RELAY_MARK_RECORD_LEN));
    for mark in marks {
        out.extend_from_slice(&mark.instance);
        out.extend_from_slice(&mark.seq.to_be_bytes());
    }
    out
}

/// Decode [`encode_relay_marks`]'s output. A length that is not a whole number of
/// records is [`StoreError::Corrupt`].
fn decode_relay_marks(bytes: &[u8]) -> Result<Vec<RelayMark>, StoreError> {
    let (records, rest) = bytes.as_chunks::<RELAY_MARK_RECORD_LEN>();
    if !rest.is_empty() {
        return Err(StoreError::Corrupt(format!(
            "relay cursor set of {} bytes is not a multiple of {RELAY_MARK_RECORD_LEN}",
            bytes.len()
        )));
    }
    Ok(records
        .iter()
        .map(|record| {
            // Fixed-size copies out of a fixed-size record: lengths are exact.
            let (instance_bytes, seq_bytes) = record.split_at(16);
            let mut instance = [0u8; 16];
            instance.copy_from_slice(instance_bytes);
            let mut seq = [0u8; 8];
            seq.copy_from_slice(seq_bytes);
            RelayMark {
                instance,
                seq: u64::from_be_bytes(seq),
            }
        })
        .collect())
}
/// Per-`(space, epoch, kid)` SFrame send-counter reservations (the ACTIVE
/// nonce-safety half). Key is the composite [`media_counter_key`] byte string; value
/// is the `u64` reserve-ahead high-water (redb's native `u64`, no postcard).
const MEDIA_COUNTERS: TableDefinition<&[u8], u64> = TableDefinition::new("media_counters");
/// Profile cache. Key is the 32-byte [`IdentityId`]; value is a postcard-encoded
/// [`ProfileRecord`].
const PROFILES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("profiles");
/// Account-record cache (identity v2). Key is the 32-byte [`IdentityId`]; value is
/// the engine's opaque, already-merged record bytes.
const ACCOUNTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("accounts");
/// Per-space learned bootstrap peers, stored as ONE opaque blob per space
/// (the runner postcard-encodes a `Vec<PeerAddr>`). Keyed by space name; this
/// crate never interprets the bytes — same boundary discipline as [`GROUP_ENTRIES`].
const SPACE_PEERS: TableDefinition<&str, &[u8]> = TableDefinition::new("channel_peers");

/// Per-space 32-byte gossip topic keys (DEFERRED.md #105). Keyed by space
/// name; the value is the raw key, length-checked on load.
const SPACE_TOPIC_KEYS: TableDefinition<&str, &[u8]> = TableDefinition::new("channel_topic_keys");

/// Per-space membership records ([`MembershipStore`]), keyed by
/// [`membership_key`] = `[slot tag][space utf8]`; values are opaque blobs.
const MEMBERSHIP: TableDefinition<&[u8], &[u8]> = TableDefinition::new("membership");
/// Each numbered op's link (`OpLinkStore`), keyed `space ‖ device ‖ seq BE`.
/// Created on open, so an older database simply starts with none.
/// Our sent ops still tracked for delivery (`SentOpStore`), keyed
/// `space ‖ seq BE`. Created on open, so an older database starts with none.
const SENT_OPS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("sent_ops");
const OP_LINKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("op_links");
/// Each space's fork points (`ForkPointStore`), keyed `space ‖ epoch BE`.
/// Created on open, so an older database simply starts with none.
const FORK_POINTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("fork_points");
/// `space ‖ message id` → `device ‖ seq`: the number of each numbered op
/// (rule R17). A new table, created on open, so no schema bump: an op with no
/// entry is judged by its Lamport time, as before.
const OP_NUMBERS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("op_numbers");

/// A durable store backed by a single redb database file. Implements every
/// persistence trait over distinct tables in that file.
pub struct RedbStore {
    db: Database,
    /// [`WriteBatch`] nesting depth; `> 0` ⇒ trait writes join [`Self::batch_txn`].
    batch_depth: u32,
    /// The current batch's write transaction, begun at its first write and
    /// committed (or rolled back) by the outermost `end_batch`. Every read inside
    /// the batch goes through it too, so the batch reads its own writes.
    batch_txn: Option<WriteTransaction>,
    /// Whether a write in the current batch changed anything (so the outermost
    /// `end_batch` must commit).
    batch_dirty: bool,
    /// Whether a write in the current batch failed in the backend, so it may be
    /// applied in part: the outermost `end_batch` rolls the batch back.
    batch_failed: bool,
    /// See [`Self::durable_commit_counter`].
    durable_commits: Arc<AtomicU64>,
    /// See [`Self::group_state_write_counter`].
    group_state_writes: Arc<AtomicU64>,
    /// See [`Self::group_state_bytes_counter`].
    group_state_bytes: Arc<AtomicU64>,
    /// See [`Self::record_bytes_counter`].
    record_bytes: Arc<AtomicU64>,
    /// See [`Self::batch_failure_injector`].
    inject_batch_failure: Arc<AtomicBool>,
}

/// Run `$body` with `$txn` bound to a transaction that sees every write made so
/// far: the open batch transaction if there is one (read-your-writes inside a
/// batch), else a fresh read transaction. A macro rather than a function because
/// the two transaction types open different table types; the body is written
/// once against [`ReadableTable`].
macro_rules! with_read_txn {
    ($store:expr, |$txn:ident| $body:expr) => {
        match $store.batch_txn.as_ref() {
            Some($txn) => $body,
            None => {
                let $txn = &$store.db.begin_read().map_err(backend)?;
                $body
            }
        }
    };
}

impl RedbStore {
    /// Open (creating if absent) the store at `path`.
    ///
    /// Creates every table up front in one transaction so later read
    /// transactions never fail on a missing table.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let db = Database::create(path).map_err(|e| StoreError::Io(e.to_string()))?;
        let txn = db.begin_write().map_err(backend)?;
        {
            txn.open_table(MESSAGES).map_err(backend)?;
            txn.open_table(GROUPS).map_err(backend)?;
            txn.open_table(GROUP_ENTRIES).map_err(backend)?;
            txn.open_table(PENDING_COMMITS).map_err(backend)?;
            txn.open_table(RELAY_CURSORS).map_err(backend)?;
            txn.open_table(RELAY_COMMITS).map_err(backend)?;
            txn.open_table(MEDIA_COUNTERS).map_err(backend)?;
            txn.open_table(PROFILES).map_err(backend)?;
            txn.open_table(ACCOUNTS).map_err(backend)?;
            txn.open_table(SPACE_PEERS).map_err(backend)?;
            txn.open_table(SPACE_TOPIC_KEYS).map_err(backend)?;
            txn.open_table(MEMBERSHIP).map_err(backend)?;
            txn.open_table(OP_LINKS).map_err(backend)?;
            txn.open_table(FORK_POINTS).map_err(backend)?;
            txn.open_table(OP_NUMBERS).map_err(backend)?;
            txn.open_table(SENT_OPS).map_err(backend)?;
            txn.open_table(EXPIRY_INDEX).map_err(backend)?;
            txn.open_table(MESSAGE_IDS).map_err(backend)?;
            txn.open_table(TARGETS).map_err(backend)?;
            txn.open_table(BLOB_REFS).map_err(backend)?;
            txn.open_table(CHANNEL_LINES).map_err(backend)?;
            txn.open_table(SPACE_META).map_err(backend)?;
            txn.open_table(META).map_err(backend)?;
        }
        check_schema(&txn)?;
        txn.commit().map_err(backend)?;
        let store = Self {
            db,
            batch_depth: 0,
            batch_txn: None,
            batch_dirty: false,
            batch_failed: false,
            durable_commits: Arc::new(AtomicU64::new(0)),
            group_state_writes: Arc::new(AtomicU64::new(0)),
            group_state_bytes: Arc::new(AtomicU64::new(0)),
            record_bytes: Arc::new(AtomicU64::new(0)),
            inject_batch_failure: Arc::new(AtomicBool::new(false)),
        };
        Ok(store)
    }

    /// Run one trait write. `f` returns its value and whether it changed the
    /// database.
    ///
    /// Outside a batch, `f` runs in its own transaction, committed durably (one
    /// fsync, counted in [`Self::durable_commit_counter`]) if it changed anything
    /// and aborted otherwise; an error drops the transaction, so the write is all
    /// or nothing. Inside a batch, `f` runs in the batch's transaction (begun
    /// here if this is its first write). A backend error there may leave `f`'s
    /// write applied in part and cannot be undone alone, so it marks the batch
    /// failed and the outermost `end_batch` rolls the whole batch back. Any
    /// other error (a value that does not encode or decode) is found before the
    /// row it concerns is touched, so it never leaves a half-written row and does
    /// not fail the batch.
    fn write<T>(
        &mut self,
        f: impl FnOnce(&WriteTransaction) -> Result<(T, bool), StoreError>,
    ) -> Result<T, StoreError> {
        if self.batch_depth == 0 {
            let txn = self.db.begin_write().map_err(backend)?;
            let (value, changed) = f(&txn)?;
            if changed {
                txn.commit().map_err(backend)?;
                self.durable_commits.fetch_add(1, Ordering::Relaxed);
            } else {
                txn.abort().map_err(backend)?;
            }
            return Ok(value);
        }
        let txn = match self.batch_txn.take() {
            Some(txn) => txn,
            None => self.db.begin_write().map_err(backend)?,
        };
        let result = f(&txn);
        self.batch_txn = Some(txn);
        match result {
            Ok((value, changed)) => {
                self.batch_dirty |= changed;
                Ok(value)
            }
            Err(e) => {
                if matches!(e, StoreError::Backend(_) | StoreError::Io(_)) {
                    self.batch_failed = true;
                }
                Err(e)
            }
        }
    }

    /// A shared counter of the DURABLE commits (each one fsync) this store's trait
    /// writes have made since `open`: one per un-batched write, one per batch that
    /// wrote anything. Diagnostic only (tests and benchmarks hold a clone of the
    /// `Arc` after moving the store into an engine); nothing reads it to decide
    /// behaviour.
    pub fn durable_commit_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.durable_commits)
    }

    /// A shared counter of the group-state saves ([`GroupStateStore::save_state`])
    /// made since `open`, durable or batched, so tests and benchmarks pin how many
    /// a call makes. Diagnostic only, like [`Self::durable_commit_counter`].
    pub fn group_state_write_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.group_state_writes)
    }

    /// A shared counter of the group-state bytes (entry keys + values) written by
    /// [`GroupStateStore::save_state`] since `open`: what a save costs, which the
    /// per-entry layout keeps small and near-independent of the member count.
    /// Diagnostic only, like [`Self::durable_commit_counter`].
    pub fn group_state_bytes_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.group_state_bytes)
    }

    /// A shared counter of the bytes of the engine's bookkeeping records written
    /// since `open`: every [`MembershipStore::save_membership`] blob, every
    /// [`SentOpStore::save_sent_op`] row and every [`ForkPointStore`] point. What one send costs in records, which
    /// must not grow with the number of ops still tracked. Diagnostic only, like
    /// [`Self::durable_commit_counter`].
    pub fn record_bytes_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.record_bytes)
    }

    /// TEST-ONLY: a shared flag that, once set, makes the next outermost
    /// `end_batch` fail and roll its batch back as a backend error in one of its
    /// writes would (the flag clears itself). Lets engine tests exercise what
    /// happens when a batch's writes never reach the disk.
    #[doc(hidden)]
    pub fn batch_failure_injector(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.inject_batch_failure)
    }
}

/// A batch still open when the store is dropped (a caller that never ended it)
/// is rolled back, as a crash would. Its transaction must end before the
/// database handle drops, which would otherwise wait for it forever.
impl Drop for RedbStore {
    fn drop(&mut self) {
        if let Some(txn) = self.batch_txn.take() {
            // Nothing to report to from a destructor; an abort that fails leaves
            // the transaction uncommitted all the same.
            let _ = txn.abort();
        }
    }
}

/// Check the database's schema version inside the opening transaction, stamping a
/// brand-new database with [`SCHEMA_VERSION`]. A database with no version but with
/// data predates the gate; it and one with another version are refused.
fn check_schema(txn: &WriteTransaction) -> Result<(), StoreError> {
    use redb::ReadableTableMetadata;
    let mut meta = txn.open_table(META).map_err(backend)?;
    let found = meta
        .get(SCHEMA_VERSION_KEY)
        .map_err(backend)?
        .map(|v| v.value());
    match found {
        Some(SCHEMA_VERSION) => Ok(()),
        Some(found) => Err(StoreError::SchemaMismatch {
            found,
            expected: SCHEMA_VERSION,
        }),
        None => {
            let fresh = txn
                .open_table(MESSAGES)
                .map_err(backend)?
                .is_empty()
                .map_err(backend)?
                && txn
                    .open_table(GROUPS)
                    .map_err(backend)?
                    .is_empty()
                    .map_err(backend)?;
            if !fresh {
                return Err(StoreError::SchemaMismatch {
                    found: 0,
                    expected: SCHEMA_VERSION,
                });
            }
            meta.insert(SCHEMA_VERSION_KEY, SCHEMA_VERSION)
                .map_err(backend)?;
            Ok(())
        }
    }
}

/// The message log's row table and its six secondary indexes, opened together
/// in one write transaction. Every insert and removal goes through [`Self::insert`]
/// and [`Self::remove`], so a row and its index entries always commit atomically
/// (an index never points at a missing row, nor misses a committed one). This is
/// the ONE place a MESSAGES row is added or removed (DEFERRED.md #33).
struct LogTables<'txn> {
    messages: Table<'txn, &'static [u8], &'static [u8]>,
    expiry: Table<'txn, &'static [u8], ()>,
    ids: Table<'txn, &'static [u8], u64>,
    targets: Table<'txn, &'static [u8], ()>,
    blobs: Table<'txn, &'static [u8], u64>,
    lines: Table<'txn, &'static [u8], ()>,
    meta: Table<'txn, &'static [u8], ()>,
}

impl<'txn> LogTables<'txn> {
    fn open(txn: &'txn WriteTransaction) -> Result<Self, StoreError> {
        Ok(Self {
            messages: txn.open_table(MESSAGES).map_err(backend)?,
            expiry: txn.open_table(EXPIRY_INDEX).map_err(backend)?,
            ids: txn.open_table(MESSAGE_IDS).map_err(backend)?,
            targets: txn.open_table(TARGETS).map_err(backend)?,
            blobs: txn.open_table(BLOB_REFS).map_err(backend)?,
            lines: txn.open_table(CHANNEL_LINES).map_err(backend)?,
            meta: txn.open_table(SPACE_META).map_err(backend)?,
        })
    }

    /// Insert `message` and its index entries. `false` (and no change) if a row
    /// with its id is already present: ids are content-addressed, so a redelivery
    /// maps to the identical row.
    fn insert(&mut self, message: &Message) -> Result<bool, StoreError> {
        let space = &message.space.0;
        let id_key = id_index_key(space, &message.id.0);
        if self.ids.get(id_key.as_slice()).map_err(backend)?.is_some() {
            return Ok(false);
        }
        let key = message_key(space, message.time.logical, &message.id.0);
        let value = postcard::to_allocvec(message).map_err(serialization)?;
        self.messages
            .insert(key.as_slice(), value.as_slice())
            .map_err(backend)?;
        self.ids
            .insert(id_key.as_slice(), message.time.logical)
            .map_err(backend)?;
        // Only finite-lifetime messages are swept, so only they are indexed.
        if let Some(at) = message.expires_at() {
            let ekey = expiry_index_key(at, &key);
            self.expiry.insert(ekey.as_slice(), ()).map_err(backend)?;
        }
        if let Some(target) = message.content.target() {
            let tkey = target_index_key(space, &target.0, &message.id.0);
            self.targets.insert(tkey.as_slice(), ()).map_err(backend)?;
        }
        for hash in message_blob_hashes(message) {
            let bkey = blob_ref_key(space, &hash);
            let count = self
                .blobs
                .get(bkey.as_slice())
                .map_err(backend)?
                .map_or(0, |count| count.value());
            self.blobs
                .insert(bkey.as_slice(), count.saturating_add(1))
                .map_err(backend)?;
        }
        if let Some(channel) = feed_channel(&message.content) {
            let lkey = line_index_key(space, &channel, message.time.logical, &message.id.0);
            self.lines.insert(lkey.as_slice(), ()).map_err(backend)?;
        }
        if is_space_meta(&message.content) {
            self.meta.insert(key.as_slice(), ()).map_err(backend)?;
        }
        Ok(true)
    }

    /// Remove `message`'s row and every index entry derived from it. Callers pass
    /// a message just read back from the store (so it is present): removing an
    /// absent one would wrongly decrement its blobs' reference counts.
    fn remove(&mut self, message: &Message) -> Result<(), StoreError> {
        let space = &message.space.0;
        let key = message_key(space, message.time.logical, &message.id.0);
        self.messages.remove(key.as_slice()).map_err(backend)?;
        let id_key = id_index_key(space, &message.id.0);
        self.ids.remove(id_key.as_slice()).map_err(backend)?;
        if let Some(at) = message.expires_at() {
            let ekey = expiry_index_key(at, &key);
            self.expiry.remove(ekey.as_slice()).map_err(backend)?;
        }
        if let Some(target) = message.content.target() {
            let tkey = target_index_key(space, &target.0, &message.id.0);
            self.targets.remove(tkey.as_slice()).map_err(backend)?;
        }
        for hash in message_blob_hashes(message) {
            let bkey = blob_ref_key(space, &hash);
            let count = self
                .blobs
                .get(bkey.as_slice())
                .map_err(backend)?
                .map_or(0, |count| count.value());
            if count > 1 {
                self.blobs
                    .insert(bkey.as_slice(), count - 1)
                    .map_err(backend)?;
            } else {
                self.blobs.remove(bkey.as_slice()).map_err(backend)?;
            }
        }
        if let Some(channel) = feed_channel(&message.content) {
            let lkey = line_index_key(space, &channel, message.time.logical, &message.id.0);
            self.lines.remove(lkey.as_slice()).map_err(backend)?;
        }
        if is_space_meta(&message.content) {
            self.meta.remove(key.as_slice()).map_err(backend)?;
        }
        Ok(())
    }

    /// The stored message with id `id` in `space`, found through the id index.
    fn get(&self, space: &[u8], id: &[u8; 32]) -> Result<Option<Message>, StoreError> {
        get_by_id(&self.ids, &self.messages, space, id)
    }
}

/// The MESSAGES row a channel-lines index key points at: its trailing
/// `logical ‖ id` completes the row's [`message_key`].
fn line_row(
    messages: &impl ReadableTable<&'static [u8], &'static [u8]>,
    space: &[u8],
    line_key: &[u8],
) -> Result<Message, StoreError> {
    let corrupt = || StoreError::Corrupt("malformed channel-lines key".into());
    let tail = line_key.len().checked_sub(8 + 32).ok_or_else(corrupt)?;
    let logical = line_key
        .get(tail..tail + 8)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(u64::from_be_bytes)
        .ok_or_else(corrupt)?;
    let id = line_key
        .get(tail + 8..)
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(corrupt)?;
    let key = message_key(space, logical, &id);
    match messages.get(key.as_slice()).map_err(backend)? {
        Some(value) => decode_message(value.value()),
        None => Err(StoreError::Corrupt(
            "channel-lines entry without a row".into(),
        )),
    }
}

/// Read-side lookup by id: the id index gives the logical clock, which completes
/// the MESSAGES key. Generic over redb's read-only and writable tables.
fn get_by_id(
    ids: &impl ReadableTable<&'static [u8], u64>,
    messages: &impl ReadableTable<&'static [u8], &'static [u8]>,
    space: &[u8],
    id: &[u8; 32],
) -> Result<Option<Message>, StoreError> {
    let id_key = id_index_key(space, id);
    let Some(logical) = ids.get(id_key.as_slice()).map_err(backend)? else {
        return Ok(None);
    };
    let key = message_key(space, logical.value(), id);
    match messages.get(key.as_slice()).map_err(backend)? {
        Some(value) => decode_message(value.value()).map(Some),
        None => Ok(None),
    }
}

impl MessageLog for RedbStore {
    fn append(&mut self, message: Message) -> Result<(), StoreError> {
        self.write(|txn| {
            let mut tables = LogTables::open(txn)?;
            let inserted = tables.insert(&message)?;
            Ok(((), inserted))
        })
    }

    fn history(&self, space: &SpaceId) -> Result<Vec<Message>, StoreError> {
        with_read_txn!(self, |txn| {
            let table = txn.open_table(MESSAGES).map_err(backend)?;
            let (lo, hi) = space_bounds(&space.0);
            let mut out = Vec::new();
            for entry in table
                .range(lo.as_slice()..=hi.as_slice())
                .map_err(backend)?
            {
                let (_key, value) = entry.map_err(backend)?;
                out.push(decode_message(value.value())?);
            }
            Ok(out)
        })
    }

    fn max_logical(&self, space: &SpaceId) -> Result<Option<u64>, StoreError> {
        with_read_txn!(self, |txn| {
            let table = txn.open_table(MESSAGES).map_err(backend)?;
            let (lo, hi) = space_bounds(&space.0);
            // Keys sort by (space, logical, id), so the space's last row carries
            // its highest logical time. Decode just that one row.
            let last = table
                .range(lo.as_slice()..=hi.as_slice())
                .map_err(backend)?
                .next_back();
            match last {
                Some(entry) => {
                    let (_key, value) = entry.map_err(backend)?;
                    Ok(Some(decode_message(value.value())?.time.logical))
                }
                None => Ok(None),
            }
        })
    }

    fn get(&self, space: &SpaceId, message: &MessageId) -> Result<Option<Message>, StoreError> {
        with_read_txn!(self, |txn| {
            let ids = txn.open_table(MESSAGE_IDS).map_err(backend)?;
            let messages = txn.open_table(MESSAGES).map_err(backend)?;
            get_by_id(&ids, &messages, &space.0, &message.0)
        })
    }

    fn targeting(&self, space: &SpaceId, target: &MessageId) -> Result<Vec<Message>, StoreError> {
        with_read_txn!(self, |txn| {
            let targets = txn.open_table(TARGETS).map_err(backend)?;
            let ids = txn.open_table(MESSAGE_IDS).map_err(backend)?;
            let messages = txn.open_table(MESSAGES).map_err(backend)?;
            let lo = target_index_key(&space.0, &target.0, &[0x00; 32]);
            let hi = target_index_key(&space.0, &target.0, &[0xFF; 32]);
            let mut out = Vec::new();
            for entry in targets
                .range(lo.as_slice()..=hi.as_slice())
                .map_err(backend)?
            {
                let (key, _) = entry.map_err(backend)?;
                // The dependant's id is the last 32 bytes of the key.
                let Some(tail) = key.value().len().checked_sub(32) else {
                    continue;
                };
                let Ok(id) = <[u8; 32]>::try_from(&key.value()[tail..]) else {
                    continue;
                };
                if let Some(message) = get_by_id(&ids, &messages, &space.0, &id)? {
                    out.push(message);
                }
            }
            out.sort_by(|a, b| (a.time.logical, &a.id).cmp(&(b.time.logical, &b.id)));
            Ok(out)
        })
    }

    fn channel_lines(
        &self,
        space: &SpaceId,
        channel: &ChannelId,
        before: Option<(u64, &MessageId)>,
        limit: usize,
    ) -> Result<Vec<Message>, StoreError> {
        with_read_txn!(self, |txn| {
            let lines = txn.open_table(CHANNEL_LINES).map_err(backend)?;
            let messages = txn.open_table(MESSAGES).map_err(backend)?;
            let lo = line_index_key(&space.0, channel, u64::MIN, &[0x00; 32]);
            // Exclusive upper bound: the cursor's own key (it is already shown),
            // else one past the channel's last possible key.
            let hi = match before {
                Some((logical, id)) => line_index_key(&space.0, channel, logical, &id.0),
                None => {
                    let mut hi = line_index_key(&space.0, channel, u64::MAX, &[0xFF; 32]);
                    hi.push(0);
                    hi
                }
            };
            let mut out = Vec::with_capacity(limit.min(1024));
            for entry in lines
                .range(lo.as_slice()..hi.as_slice())
                .map_err(backend)?
                .rev()
                .take(limit)
            {
                let (key, _) = entry.map_err(backend)?;
                out.push(line_row(&messages, &space.0, key.value())?);
            }
            out.reverse();
            Ok(out)
        })
    }

    fn channel_lines_after(
        &self,
        space: &SpaceId,
        channel: &ChannelId,
        after: u64,
        limit: usize,
    ) -> Result<Vec<Message>, StoreError> {
        with_read_txn!(self, |txn| {
            let lines = txn.open_table(CHANNEL_LINES).map_err(backend)?;
            let messages = txn.open_table(MESSAGES).map_err(backend)?;
            let Some(first) = after.checked_add(1) else {
                return Ok(Vec::new());
            };
            let lo = line_index_key(&space.0, channel, first, &[0x00; 32]);
            let hi = line_index_key(&space.0, channel, u64::MAX, &[0xFF; 32]);
            let mut out = Vec::new();
            for entry in lines
                .range(lo.as_slice()..=hi.as_slice())
                .map_err(backend)?
                .take(limit)
            {
                let (key, _) = entry.map_err(backend)?;
                out.push(line_row(&messages, &space.0, key.value())?);
            }
            Ok(out)
        })
    }

    fn space_meta(&self, space: &SpaceId) -> Result<Vec<Message>, StoreError> {
        with_read_txn!(self, |txn| {
            let meta = txn.open_table(SPACE_META).map_err(backend)?;
            let messages = txn.open_table(MESSAGES).map_err(backend)?;
            let (lo, hi) = space_bounds(&space.0);
            let mut out = Vec::new();
            for entry in meta.range(lo.as_slice()..=hi.as_slice()).map_err(backend)? {
                let (key, _) = entry.map_err(backend)?;
                match messages.get(key.value()).map_err(backend)? {
                    Some(value) => out.push(decode_message(value.value())?),
                    None => {
                        return Err(StoreError::Corrupt("space-meta entry without a row".into()))
                    }
                }
            }
            Ok(out)
        })
    }

    fn blob_hashes(&self, space: &SpaceId) -> Result<Vec<[u8; 32]>, StoreError> {
        with_read_txn!(self, |txn| {
            let blobs = txn.open_table(BLOB_REFS).map_err(backend)?;
            let lo = blob_ref_key(&space.0, &[0x00; 32]);
            let hi = blob_ref_key(&space.0, &[0xFF; 32]);
            let mut out = Vec::new();
            for entry in blobs
                .range(lo.as_slice()..=hi.as_slice())
                .map_err(backend)?
            {
                let (key, _count) = entry.map_err(backend)?;
                // The hash is the last 32 bytes of the key.
                let hash = key
                    .value()
                    .len()
                    .checked_sub(32)
                    .and_then(|tail| <[u8; 32]>::try_from(&key.value()[tail..]).ok())
                    .ok_or_else(|| StoreError::Corrupt("short blob-reference key".into()))?;
                out.push(hash);
            }
            Ok(out)
        })
    }

    fn remove(&mut self, space: &SpaceId, message: &MessageId) -> Result<(), StoreError> {
        self.write(|txn| {
            let mut tables = LogTables::open(txn)?;
            match tables.get(&space.0, &message.0)? {
                Some(found) => {
                    tables.remove(&found)?;
                    Ok(((), true))
                }
                None => Ok(((), false)),
            }
        })
    }

    fn clear_space(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        self.write(|txn| {
            let mut tables = LogTables::open(txn)?;
            let (lo, hi) = space_bounds(&space.0);
            // Decode first (the range borrows MESSAGES), then remove each row with
            // its index entries.
            let victims: Vec<Message> = tables
                .messages
                .range(lo.as_slice()..=hi.as_slice())
                .map_err(backend)?
                .map(|entry| {
                    entry
                        .map_err(backend)
                        .and_then(|(_, value)| decode_message(value.value()))
                })
                .collect::<Result<_, _>>()?;
            for message in &victims {
                tables.remove(message)?;
            }
            Ok(((), true))
        })
    }

    fn delete_expired(&mut self, now_ms: u64) -> Result<Vec<(SpaceId, MessageId)>, StoreError> {
        self.write(|txn| {
            let mut removed = Vec::new();
            let mut tables = LogTables::open(txn)?;
            // Range-scan the expiry index for keys with `expires_at <= now`. Index keys
            // are `expires_at BE ‖ message_key`, so the exclusive upper bound is the
            // 8-byte BE prefix of `now+1`: every real entry at `now+1` has a longer key
            // (it appends a non-empty message_key) and sorts strictly after it, while
            // every entry at `<= now` sorts strictly before. (`is_expired` deletes at
            // `now >= expires_at`, i.e. `expires_at <= now` — the same set.) This is a
            // bounded scan over only the due entries, never a full MESSAGES scan.
            let high = now_ms.saturating_add(1).to_be_bytes();
            let expired_keys: Vec<Vec<u8>> = tables
                .expiry
                .range(..high.as_slice())
                .map_err(backend)?
                .map(|entry| entry.map(|(k, _)| k.value().to_vec()))
                .collect::<Result<_, _>>()
                .map_err(backend)?;
            let changed = !expired_keys.is_empty();
            for index_key in expired_keys {
                // The MESSAGES key is the suffix after the 8-byte expiry prefix.
                // (`get` not `[..]`: a malformed short key can never panic the sweep.)
                let row = match index_key.get(EXPIRY_PREFIX_LEN..) {
                    Some(mkey) => match tables.messages.get(mkey).map_err(backend)? {
                        Some(value) => Some(decode_message(value.value())?),
                        None => None,
                    },
                    None => None,
                };
                if let Some(message) = row {
                    tables.remove(&message)?;
                    removed.push((message.space, message.id));
                }
                // Always drop the index entry — including a defensively-skipped or
                // already-gone row — so the index self-heals and never re-returns it.
                tables
                    .expiry
                    .remove(index_key.as_slice())
                    .map_err(backend)?;
            }
            // Commit when anything changed (rows and/or index entries were
            // removed); a no-op sweep writes nothing.
            Ok((removed, changed))
        })
    }
}

impl GroupStateStore for RedbStore {
    fn save_state(
        &mut self,
        space: &SpaceId,
        write: GroupStateWrite<'_>,
        pending_commit: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        self.write(|txn| {
            let mut entries = txn.open_table(GROUP_ENTRIES).map_err(backend)?;
            if write.replace {
                remove_group_entries(&mut entries, &space.0)?;
            }
            for key in write.delete {
                let row = group_entry_key(&space.0, key);
                entries.remove(row.as_slice()).map_err(backend)?;
            }
            for (key, value) in write.put {
                let row = group_entry_key(&space.0, key);
                entries
                    .insert(row.as_slice(), value.as_slice())
                    .map_err(backend)?;
            }
            let mut groups = txn.open_table(GROUPS).map_err(backend)?;
            groups
                .insert(space_str(space).as_str(), ())
                .map_err(backend)?;
            let mut pending = txn.open_table(PENDING_COMMITS).map_err(backend)?;
            match pending_commit {
                Some(record) => {
                    pending
                        .insert(space_str(space).as_str(), record)
                        .map_err(backend)?;
                }
                None => {
                    pending.remove(space_str(space).as_str()).map_err(backend)?;
                }
            }
            Ok(((), true))
        })?;
        let bytes: usize = write.put.iter().map(|(k, v)| k.len() + v.len()).sum();
        self.group_state_writes.fetch_add(1, Ordering::Relaxed);
        self.group_state_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
        Ok(())
    }

    fn load_pending_commit(&self, space: &SpaceId) -> Result<Option<Vec<u8>>, StoreError> {
        with_read_txn!(self, |txn| {
            let table = txn.open_table(PENDING_COMMITS).map_err(backend)?;
            let record = table
                .get(space_str(space).as_str())
                .map_err(backend)?
                .map(|record| record.value().to_vec());
            Ok(record)
        })
    }

    fn load_state(&self, space: &SpaceId) -> Result<GroupStateEntries, StoreError> {
        with_read_txn!(self, |txn| {
            let groups = txn.open_table(GROUPS).map_err(backend)?;
            if groups
                .get(space_str(space).as_str())
                .map_err(backend)?
                .is_none()
            {
                return Err(StoreError::NotFound(space.clone()));
            }
            let entries = txn.open_table(GROUP_ENTRIES).map_err(backend)?;
            let prefix = space_prefix(&space.0, 0);
            let mut out = Vec::new();
            for entry in entries.range(prefix.as_slice()..).map_err(backend)? {
                let (key, value) = entry.map_err(backend)?;
                // Rows sort by key, so the space's rows are one run from its prefix.
                let Some(entry_key) = key.value().strip_prefix(prefix.as_slice()) else {
                    break;
                };
                out.push((entry_key.to_vec(), value.value().to_vec()));
            }
            Ok(out)
        })
    }

    fn list_spaces(&self) -> Result<Vec<SpaceId>, StoreError> {
        with_read_txn!(self, |txn| {
            let table = txn.open_table(GROUPS).map_err(backend)?;
            let mut out = Vec::new();
            for entry in table.iter().map_err(backend)? {
                let (key, _value) = entry.map_err(backend)?;
                out.push(space_from_str(key.value())?);
            }
            Ok(out)
        })
    }

    fn delete_state(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        self.write(|txn| {
            let mut entries = txn.open_table(GROUP_ENTRIES).map_err(backend)?;
            remove_group_entries(&mut entries, &space.0)?;
            let mut groups = txn.open_table(GROUPS).map_err(backend)?;
            groups.remove(space_str(space).as_str()).map_err(backend)?;
            let mut pending = txn.open_table(PENDING_COMMITS).map_err(backend)?;
            pending.remove(space_str(space).as_str()).map_err(backend)?;
            Ok(((), true))
        })
    }
}

/// Remove every [`GROUP_ENTRIES`] row of `space`.
fn remove_group_entries(
    entries: &mut Table<'_, &'static [u8], &'static [u8]>,
    space: &[u8],
) -> Result<(), StoreError> {
    let prefix = space_prefix(space, 0);
    // Collect first: the range borrows the table.
    let mut rows = Vec::new();
    for entry in entries.range(prefix.as_slice()..).map_err(backend)? {
        let (key, _value) = entry.map_err(backend)?;
        if !key.value().starts_with(prefix.as_slice()) {
            break;
        }
        rows.push(key.value().to_vec());
    }
    for row in rows {
        entries.remove(row.as_slice()).map_err(backend)?;
    }
    Ok(())
}

impl SpacePeerStore for RedbStore {
    fn save_peers(&mut self, space: &SpaceId, blob: &[u8]) -> Result<(), StoreError> {
        self.write(|txn| {
            let mut table = txn.open_table(SPACE_PEERS).map_err(backend)?;
            table
                .insert(space_str(space).as_str(), blob)
                .map_err(backend)?;
            Ok(((), true))
        })
    }

    fn load_peers(&self, space: &SpaceId) -> Result<Option<Vec<u8>>, StoreError> {
        with_read_txn!(self, |txn| {
            let table = txn.open_table(SPACE_PEERS).map_err(backend)?;
            let blob = table
                .get(space_str(space).as_str())
                .map_err(backend)?
                .map(|blob| blob.value().to_vec());
            Ok(blob)
        })
    }

    fn delete_peers(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        self.write(|txn| {
            let mut table = txn.open_table(SPACE_PEERS).map_err(backend)?;
            table.remove(space_str(space).as_str()).map_err(backend)?;
            Ok(((), true))
        })
    }
}

impl SpaceTopicStore for RedbStore {
    fn save_topic_key(&mut self, space: &SpaceId, key: &[u8; 32]) -> Result<(), StoreError> {
        self.write(|txn| {
            let mut table = txn.open_table(SPACE_TOPIC_KEYS).map_err(backend)?;
            table
                .insert(space_str(space).as_str(), key.as_slice())
                .map_err(backend)?;
            Ok(((), true))
        })
    }

    fn load_topic_key(&self, space: &SpaceId) -> Result<Option<[u8; 32]>, StoreError> {
        with_read_txn!(self, |txn| {
            let table = txn.open_table(SPACE_TOPIC_KEYS).map_err(backend)?;
            let found = table.get(space_str(space).as_str()).map_err(backend)?;
            match found {
                None => Ok(None),
                Some(value) => <[u8; 32]>::try_from(value.value()).map(Some).map_err(|_| {
                    StoreError::Corrupt(format!(
                        "topic key for {:?} is {} bytes, expected 32",
                        space,
                        value.value().len()
                    ))
                }),
            }
        })
    }

    fn delete_topic_key(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        self.write(|txn| {
            let mut table = txn.open_table(SPACE_TOPIC_KEYS).map_err(backend)?;
            table.remove(space_str(space).as_str()).map_err(backend)?;
            Ok(((), true))
        })
    }
}

impl ForkPointStore for RedbStore {
    fn save_fork_point(
        &mut self,
        space: &SpaceId,
        epoch: u64,
        blob: &[u8],
    ) -> Result<(), StoreError> {
        let key = fork_point_key(&space.0, epoch);
        self.record_bytes
            .fetch_add(blob.len() as u64, Ordering::Relaxed);
        self.write(|txn| {
            let mut table = txn.open_table(FORK_POINTS).map_err(backend)?;
            table.insert(key.as_slice(), blob).map_err(backend)?;
            Ok(((), true))
        })
    }

    fn load_fork_point(&self, space: &SpaceId, epoch: u64) -> Result<Option<Vec<u8>>, StoreError> {
        let key = fork_point_key(&space.0, epoch);
        with_read_txn!(self, |txn| {
            let table = txn.open_table(FORK_POINTS).map_err(backend)?;
            let blob = table
                .get(key.as_slice())
                .map_err(backend)?
                .map(|blob| blob.value().to_vec());
            Ok(blob)
        })
    }

    fn fork_point_epochs(&self, space: &SpaceId) -> Result<Vec<u64>, StoreError> {
        let lo = fork_point_key(&space.0, 0);
        let hi = fork_point_key(&space.0, u64::MAX);
        with_read_txn!(self, |txn| {
            let table = txn.open_table(FORK_POINTS).map_err(backend)?;
            let epochs: Vec<u64> = table
                .range(lo.as_slice()..=hi.as_slice())
                .map_err(backend)?
                .map(|row| {
                    row.map(|(key, _)| fork_point_epoch(key.value()))
                        .map_err(backend)
                })
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .flatten()
                .collect();
            Ok(epochs)
        })
    }

    fn delete_fork_point(&mut self, space: &SpaceId, epoch: u64) -> Result<(), StoreError> {
        let key = fork_point_key(&space.0, epoch);
        self.write(|txn| {
            let mut table = txn.open_table(FORK_POINTS).map_err(backend)?;
            let removed = table.remove(key.as_slice()).map_err(backend)?.is_some();
            Ok(((), removed))
        })
    }

    fn delete_fork_points(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        let lo = fork_point_key(&space.0, 0);
        let hi = fork_point_key(&space.0, u64::MAX);
        self.write(|txn| {
            let mut table = txn.open_table(FORK_POINTS).map_err(backend)?;
            let keys: Vec<Vec<u8>> = table
                .range(lo.as_slice()..=hi.as_slice())
                .map_err(backend)?
                .map(|row| row.map(|(key, _)| key.value().to_vec()).map_err(backend))
                .collect::<Result<_, _>>()?;
            for key in &keys {
                table.remove(key.as_slice()).map_err(backend)?;
            }
            Ok(((), !keys.is_empty()))
        })
    }
}

impl SentOpStore for RedbStore {
    fn save_sent_op(&mut self, space: &SpaceId, seq: u64, blob: &[u8]) -> Result<(), StoreError> {
        let key = sent_op_key(&space.0, seq);
        self.record_bytes
            .fetch_add(blob.len() as u64, Ordering::Relaxed);
        self.write(|txn| {
            let mut table = txn.open_table(SENT_OPS).map_err(backend)?;
            table.insert(key.as_slice(), blob).map_err(backend)?;
            Ok(((), true))
        })
    }

    fn delete_sent_op(&mut self, space: &SpaceId, seq: u64) -> Result<(), StoreError> {
        let key = sent_op_key(&space.0, seq);
        self.write(|txn| {
            let mut table = txn.open_table(SENT_OPS).map_err(backend)?;
            let removed = table.remove(key.as_slice()).map_err(backend)?.is_some();
            Ok(((), removed))
        })
    }

    fn load_sent_ops(&self, space: &SpaceId) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
        let lo = sent_op_key(&space.0, 0);
        let hi = sent_op_key(&space.0, u64::MAX);
        with_read_txn!(self, |txn| {
            let table = txn.open_table(SENT_OPS).map_err(backend)?;
            let mut rows = Vec::new();
            for row in table
                .range(lo.as_slice()..=hi.as_slice())
                .map_err(backend)?
            {
                let (key, value) = row.map_err(backend)?;
                if let Some(seq) = sent_op_seq(key.value()) {
                    rows.push((seq, value.value().to_vec()));
                }
            }
            Ok(rows)
        })
    }

    fn delete_sent_ops(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        let lo = sent_op_key(&space.0, 0);
        let hi = sent_op_key(&space.0, u64::MAX);
        self.write(|txn| {
            let mut table = txn.open_table(SENT_OPS).map_err(backend)?;
            let keys: Vec<Vec<u8>> = table
                .range(lo.as_slice()..=hi.as_slice())
                .map_err(backend)?
                .map(|row| row.map(|(key, _)| key.value().to_vec()).map_err(backend))
                .collect::<Result<_, _>>()?;
            for key in &keys {
                table.remove(key.as_slice()).map_err(backend)?;
            }
            Ok(((), !keys.is_empty()))
        })
    }
}

impl OpLinkStore for RedbStore {
    fn save_op_link(
        &mut self,
        space: &SpaceId,
        device: &DeviceId,
        seq: u64,
        blob: &[u8],
    ) -> Result<(), StoreError> {
        let key = op_link_key(&space.0, &device.0, seq);
        self.write(|txn| {
            let mut table = txn.open_table(OP_LINKS).map_err(backend)?;
            table.insert(key.as_slice(), blob).map_err(backend)?;
            Ok(((), true))
        })
    }

    fn load_op_link(
        &self,
        space: &SpaceId,
        device: &DeviceId,
        seq: u64,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let key = op_link_key(&space.0, &device.0, seq);
        with_read_txn!(self, |txn| {
            let table = txn.open_table(OP_LINKS).map_err(backend)?;
            let blob = table
                .get(key.as_slice())
                .map_err(backend)?
                .map(|blob| blob.value().to_vec());
            Ok(blob)
        })
    }

    fn save_op_number(
        &mut self,
        space: &SpaceId,
        message: &MessageId,
        device: &DeviceId,
        seq: u64,
    ) -> Result<(), StoreError> {
        let key = op_number_key(&space.0, &message.0);
        let value = op_number_value(device, seq);
        self.write(|txn| {
            let mut table = txn.open_table(OP_NUMBERS).map_err(backend)?;
            table
                .insert(key.as_slice(), value.as_slice())
                .map_err(backend)?;
            Ok(((), true))
        })
    }

    fn load_op_number(
        &self,
        space: &SpaceId,
        message: &MessageId,
    ) -> Result<Option<(DeviceId, u64)>, StoreError> {
        let key = op_number_key(&space.0, &message.0);
        with_read_txn!(self, |txn| {
            let table = txn.open_table(OP_NUMBERS).map_err(backend)?;
            let value = table.get(key.as_slice()).map_err(backend)?;
            Ok(value.and_then(|v| parse_op_number(v.value())))
        })
    }

    fn delete_op_links(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        let lo = op_link_key(&space.0, &[0; 16], 0);
        let hi = op_link_key(&space.0, &[0xff; 16], u64::MAX);
        let (nlo, nhi) = (
            op_number_key(&space.0, &[0; 32]),
            op_number_key(&space.0, &[0xff; 32]),
        );
        self.write(|txn| {
            let mut removed = false;
            for (def, lo, hi) in [(OP_LINKS, &lo, &hi), (OP_NUMBERS, &nlo, &nhi)] {
                let mut table = txn.open_table(def).map_err(backend)?;
                let keys: Vec<Vec<u8>> = table
                    .range(lo.as_slice()..=hi.as_slice())
                    .map_err(backend)?
                    .map(|row| row.map(|(key, _)| key.value().to_vec()).map_err(backend))
                    .collect::<Result<_, _>>()?;
                for key in &keys {
                    table.remove(key.as_slice()).map_err(backend)?;
                }
                removed |= !keys.is_empty();
            }
            Ok(((), removed))
        })
    }
}

impl MembershipStore for RedbStore {
    fn save_membership(
        &mut self,
        slot: MembershipSlot,
        space: &SpaceId,
        blob: &[u8],
    ) -> Result<(), StoreError> {
        let key = membership_key(slot, &space.0);
        self.record_bytes
            .fetch_add(blob.len() as u64, Ordering::Relaxed);
        self.write(|txn| {
            let mut table = txn.open_table(MEMBERSHIP).map_err(backend)?;
            table.insert(key.as_slice(), blob).map_err(backend)?;
            Ok(((), true))
        })
    }

    fn load_membership(
        &self,
        slot: MembershipSlot,
        space: &SpaceId,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let key = membership_key(slot, &space.0);
        with_read_txn!(self, |txn| {
            let table = txn.open_table(MEMBERSHIP).map_err(backend)?;
            let blob = table
                .get(key.as_slice())
                .map_err(backend)?
                .map(|blob| blob.value().to_vec());
            Ok(blob)
        })
    }

    fn delete_membership(
        &mut self,
        slot: MembershipSlot,
        space: &SpaceId,
    ) -> Result<(), StoreError> {
        let key = membership_key(slot, &space.0);
        self.write(|txn| {
            let mut table = txn.open_table(MEMBERSHIP).map_err(backend)?;
            let removed = table.remove(key.as_slice()).map_err(backend)?.is_some();
            Ok(((), removed))
        })
    }

    fn list_membership(&self, slot: MembershipSlot) -> Result<Vec<(SpaceId, Vec<u8>)>, StoreError> {
        with_read_txn!(self, |txn| {
            let table = txn.open_table(MEMBERSHIP).map_err(backend)?;
            let start = [slot.tag()];
            let mut out = Vec::new();
            for row in table.range(start.as_slice()..).map_err(backend)? {
                let (key, value) = row.map_err(backend)?;
                let key = key.value();
                if key.first() != Some(&slot.tag()) {
                    break;
                }
                out.push((membership_space(key)?, value.value().to_vec()));
            }
            Ok(out)
        })
    }
}

impl RelayMarkStore for RedbStore {
    fn save_marks(&mut self, space: &SpaceId, marks: &[RelayMark]) -> Result<(), StoreError> {
        let bytes = encode_relay_marks(marks);
        self.write(|txn| {
            let mut table = txn.open_table(RELAY_CURSORS).map_err(backend)?;
            table
                .insert(space_str(space).as_str(), bytes.as_slice())
                .map_err(backend)?;
            Ok(((), true))
        })
    }

    fn load_marks(&self, space: &SpaceId) -> Result<Vec<RelayMark>, StoreError> {
        with_read_txn!(self, |txn| {
            let table = txn.open_table(RELAY_CURSORS).map_err(backend)?;
            let found = table.get(space_str(space).as_str()).map_err(backend)?;
            match found {
                Some(value) => decode_relay_marks(value.value()),
                None => Ok(Vec::new()),
            }
        })
    }

    fn list_marks(&self) -> Result<Vec<(SpaceId, Vec<RelayMark>)>, StoreError> {
        with_read_txn!(self, |txn| {
            let table = txn.open_table(RELAY_CURSORS).map_err(backend)?;
            let mut out = Vec::new();
            for entry in table.iter().map_err(backend)? {
                let (key, value) = entry.map_err(backend)?;
                out.push((
                    space_from_str(key.value())?,
                    decode_relay_marks(value.value())?,
                ));
            }
            Ok(out)
        })
    }

    fn delete_marks(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        self.write(|txn| {
            let mut table = txn.open_table(RELAY_CURSORS).map_err(backend)?;
            table.remove(space_str(space).as_str()).map_err(backend)?;
            Ok(((), true))
        })
    }

    fn append_relay_commit(
        &mut self,
        space: &SpaceId,
        buffered_at_ms: u64,
        bytes: &[u8],
    ) -> Result<(), StoreError> {
        self.write(|txn| {
            let mut table = txn.open_table(RELAY_COMMITS).map_err(backend)?;
            let (lo, hi) = (
                relay_commit_key(space, 0),
                relay_commit_key(space, u64::MAX),
            );
            let last = table
                .range(lo.as_slice()..=hi.as_slice())
                .map_err(backend)?
                .next_back()
                .transpose()
                .map_err(backend)?
                .map(|(key, _)| relay_commit_order(key.value()))
                .transpose()?;
            let order = match last {
                Some(order) => order
                    .checked_add(1)
                    .ok_or_else(|| StoreError::Corrupt("relay commit order overflow".into()))?,
                None => 0,
            };
            let mut value = Vec::with_capacity(8 + bytes.len());
            value.extend_from_slice(&buffered_at_ms.to_be_bytes());
            value.extend_from_slice(bytes);
            table
                .insert(relay_commit_key(space, order).as_slice(), value.as_slice())
                .map_err(backend)?;
            Ok(((), true))
        })
    }

    fn trim_relay_commits(&mut self, space: &SpaceId, keep: usize) -> Result<(), StoreError> {
        self.write(|txn| {
            let mut table = txn.open_table(RELAY_COMMITS).map_err(backend)?;
            let (lo, hi) = (
                relay_commit_key(space, 0),
                relay_commit_key(space, u64::MAX),
            );
            let keys: Vec<Vec<u8>> = table
                .range(lo.as_slice()..=hi.as_slice())
                .map_err(backend)?
                .map(|entry| entry.map(|(key, _)| key.value().to_vec()).map_err(backend))
                .collect::<Result<_, _>>()?;
            let drop = keys.len().saturating_sub(keep);
            for key in &keys[..drop] {
                table.remove(key.as_slice()).map_err(backend)?;
            }
            Ok(((), drop > 0))
        })
    }

    fn list_relay_commits(&self) -> Result<Vec<crate::SpaceCommits>, StoreError> {
        with_read_txn!(self, |txn| {
            let table = txn.open_table(RELAY_COMMITS).map_err(backend)?;
            let mut out: Vec<crate::SpaceCommits> = Vec::new();
            for entry in table.iter().map_err(backend)? {
                let (key, value) = entry.map_err(backend)?;
                let (key, value) = (key.value(), value.value());
                let (Some(space), Some((at, bytes))) = (
                    key.get(..32).and_then(|s| <[u8; 32]>::try_from(s).ok()),
                    value.split_first_chunk::<8>(),
                ) else {
                    return Err(StoreError::Corrupt("malformed relay commit row".into()));
                };
                let space = SpaceId(space);
                let item = (u64::from_be_bytes(*at), bytes.to_vec());
                match out.last_mut() {
                    Some((last, items)) if *last == space => items.push(item),
                    _ => out.push((space, vec![item])),
                }
            }
            Ok(out)
        })
    }
}

/// The order number in a [`RELAY_COMMITS`] key.
fn relay_commit_order(key: &[u8]) -> Result<u64, StoreError> {
    key.get(32..)
        .and_then(|tail| <[u8; 8]>::try_from(tail).ok())
        .map(u64::from_be_bytes)
        .ok_or_else(|| StoreError::Corrupt("malformed relay commit key".into()))
}

impl MediaCounterStore for RedbStore {
    fn save_media_counter(
        &mut self,
        space: &SpaceId,
        epoch: u64,
        kid: u64,
        reserved: u64,
    ) -> Result<(), StoreError> {
        let key = media_counter_key(&space.0, epoch, kid);
        // Outside a batch this commits at redb's default Immediate durability: the
        // reservation is on disk before this returns, which is exactly what makes
        // reserve-before-use sound. (Inside a batch it is durable when the batch
        // commits, before any frame the batch produced leaves.)
        self.write(|txn| {
            let mut table = txn.open_table(MEDIA_COUNTERS).map_err(backend)?;
            table.insert(key.as_slice(), reserved).map_err(backend)?;
            Ok(((), true))
        })
    }

    fn load_media_counter(
        &self,
        space: &SpaceId,
        epoch: u64,
        kid: u64,
    ) -> Result<Option<u64>, StoreError> {
        let key = media_counter_key(&space.0, epoch, kid);
        with_read_txn!(self, |txn| {
            // The table is created up front in `open`, so a space with no saved
            // counter reads back as `None`, never an error.
            let table = txn.open_table(MEDIA_COUNTERS).map_err(backend)?;
            let reserved = table
                .get(key.as_slice())
                .map_err(backend)?
                .map(|v| v.value());
            Ok(reserved)
        })
    }
}

impl AccountStore for RedbStore {
    fn put_account(&mut self, identity: &IdentityId, record: &[u8]) -> Result<(), StoreError> {
        self.write(|txn| {
            let mut table = txn.open_table(ACCOUNTS).map_err(backend)?;
            table
                .insert(identity.0.as_slice(), record)
                .map_err(backend)?;
            Ok(((), true))
        })
    }

    fn list_accounts(&self) -> Result<Vec<(IdentityId, Vec<u8>)>, StoreError> {
        with_read_txn!(self, |txn| {
            let table = txn.open_table(ACCOUNTS).map_err(backend)?;
            let mut out = Vec::new();
            for entry in table.iter().map_err(backend)? {
                let (key, value) = entry.map_err(backend)?;
                let id: [u8; 32] = key
                    .value()
                    .try_into()
                    .map_err(|_| StoreError::Serialization("account key is not 32 bytes".into()))?;
                out.push((IdentityId(id), value.value().to_vec()));
            }
            Ok(out)
        })
    }
}

impl ProfileStore for RedbStore {
    fn upsert_profile(&mut self, record: ProfileRecord) -> Result<(), StoreError> {
        let key = record.identity.0;
        self.write(|txn| {
            let mut table = txn.open_table(PROFILES).map_err(backend)?;
            // Never go back a version; an equal version is the engine's
            // tie-break (docs/sync-model.md, F6), already decided by the caller.
            let keep = match table.get(key.as_slice()).map_err(backend)? {
                Some(existing) => {
                    let current: ProfileRecord =
                        postcard::from_bytes(existing.value()).map_err(serialization)?;
                    record.version >= current.version
                }
                None => true,
            };
            if keep {
                let value = postcard::to_allocvec(&record).map_err(serialization)?;
                table
                    .insert(key.as_slice(), value.as_slice())
                    .map_err(backend)?;
            }
            Ok(((), keep))
        })
    }

    fn get_profile(&self, identity: &IdentityId) -> Result<Option<ProfileRecord>, StoreError> {
        with_read_txn!(self, |txn| {
            let table = txn.open_table(PROFILES).map_err(backend)?;
            let found = table.get(identity.0.as_slice()).map_err(backend)?;
            match found {
                Some(value) => {
                    let record: ProfileRecord =
                        postcard::from_bytes(value.value()).map_err(serialization)?;
                    Ok(Some(record))
                }
                None => Ok(None),
            }
        })
    }

    fn list_profiles(&self) -> Result<Vec<ProfileRecord>, StoreError> {
        with_read_txn!(self, |txn| {
            let table = txn.open_table(PROFILES).map_err(backend)?;
            let mut out = Vec::new();
            for entry in table.iter().map_err(backend)? {
                let (_key, value) = entry.map_err(backend)?;
                let record: ProfileRecord =
                    postcard::from_bytes(value.value()).map_err(serialization)?;
                out.push(record);
            }
            Ok(out)
        })
    }
}

#[cfg(test)]
impl RedbStore {
    /// Test-only: how many entries the expiry index currently holds. Lets tests assert
    /// that keep-forever messages are never indexed and that every removal path cleans
    /// up after itself (no stale entries).
    pub(crate) fn test_expiry_index_len(&self) -> Result<usize, StoreError> {
        use redb::ReadableTableMetadata;
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(EXPIRY_INDEX).map_err(backend)?;
        Ok(table.len().map_err(backend)? as usize)
    }

    /// Test-only: how many entries the id and targets indexes hold, so tests can
    /// assert every removal path cleans them up.
    pub(crate) fn test_index_lens(&self) -> Result<(usize, usize), StoreError> {
        use redb::ReadableTableMetadata;
        let txn = self.db.begin_read().map_err(backend)?;
        let ids = txn.open_table(MESSAGE_IDS).map_err(backend)?;
        let targets = txn.open_table(TARGETS).map_err(backend)?;
        Ok((
            ids.len().map_err(backend)? as usize,
            targets.len().map_err(backend)? as usize,
        ))
    }

    /// Test-only: `(channel-lines, space-meta)` index entry counts.
    pub(crate) fn test_window_index_lens(&self) -> Result<(usize, usize), StoreError> {
        use redb::ReadableTableMetadata;
        let txn = self.db.begin_read().map_err(backend)?;
        let lines = txn.open_table(CHANNEL_LINES).map_err(backend)?;
        let meta = txn.open_table(SPACE_META).map_err(backend)?;
        Ok((
            lines.len().map_err(backend)? as usize,
            meta.len().map_err(backend)? as usize,
        ))
    }

    /// Test-only: mark the open batch as failed, as a backend error in one of its
    /// writes would.
    pub(crate) fn test_fail_batch(&mut self) {
        self.batch_failed = true;
    }

    /// Test-only: overwrite (or, with `None`, remove) the stored schema version, to
    /// simulate a database written by another build.
    pub(crate) fn test_set_schema_version(&self, version: Option<u64>) -> Result<(), StoreError> {
        let txn = self.db.begin_write().map_err(backend)?;
        {
            let mut meta = txn.open_table(META).map_err(backend)?;
            match version {
                Some(v) => {
                    meta.insert(SCHEMA_VERSION_KEY, v).map_err(backend)?;
                }
                None => {
                    meta.remove(SCHEMA_VERSION_KEY).map_err(backend)?;
                }
            }
        }
        txn.commit().map_err(backend)?;
        Ok(())
    }
}

impl WriteBatch for RedbStore {
    fn begin_batch(&mut self) {
        self.batch_depth = self.batch_depth.saturating_add(1);
    }

    fn end_batch(&mut self) -> Result<(), StoreError> {
        match self.batch_depth {
            // Unbalanced end: nothing is batched, every write was already durable.
            0 => return Ok(()),
            1 => {}
            _ => {
                self.batch_depth -= 1;
                return Ok(());
            }
        }
        self.batch_depth = 0;
        let failed = std::mem::take(&mut self.batch_failed)
            | self.inject_batch_failure.swap(false, Ordering::Relaxed);
        let dirty = std::mem::take(&mut self.batch_dirty);
        let Some(txn) = self.batch_txn.take() else {
            return Ok(());
        };
        if failed {
            txn.abort().map_err(backend)?;
            return Err(StoreError::Backend(
                "a write in the batch failed; the batch was rolled back".into(),
            ));
        }
        if !dirty {
            txn.abort().map_err(backend)?;
            return Ok(());
        }
        // ONE durable commit for every write of the batch (one fsync).
        txn.commit().map_err(backend)?;
        self.durable_commits.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}
