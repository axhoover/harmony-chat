//! The durable [`redb`]-backed store. One database file; each trait maps to a
//! distinct table. Every logical write is one committed transaction at redb's
//! default `Durability::Immediate`, so a crash mid-write cannot leave half-written
//! ratchet state on disk. Inside a [`WriteBatch`] the trait writes commit with
//! `Durability::None` and the outermost `end_batch` issues ONE `Immediate` commit,
//! which (per redb) makes every preceding non-durable commit durable with it: one
//! fsync per batch instead of one per write.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use harmony_core_types::{ChannelId, IdentityId, Message, MessageId, ProfileRecord};
use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, Table, TableDefinition, WriteTransaction,
};

use crate::error::{backend, serialization};
use crate::{
    channel_bounds, decode_message, expiry_index_key, id_index_key, media_counter_key,
    membership_channel, membership_key, message_key, target_index_key, AccountStore,
    ChannelPeerStore, ChannelTopicStore, GroupStateStore, MediaCounterStore, MembershipSlot,
    MembershipStore, MessageLog, ProfileStore, RelayMark, RelayMarkStore, StoreError, WriteBatch,
    EXPIRY_PREFIX_LEN,
};

const MESSAGES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("messages");
const GROUP_STATE: TableDefinition<&str, &[u8]> = TableDefinition::new("group_state");
/// channel -> the engine's opaque record of the local commit staged in that
/// channel's [`GROUP_STATE`] blob. Written in the SAME transaction as the blob
/// (see `GroupStateStore::save_state`), so the two never disagree on disk.
const PENDING_COMMITS: TableDefinition<&str, &[u8]> = TableDefinition::new("pending_commits");
/// Secondary expiry index for the auto-delete sweep (#33). Key is the composite
/// [`expiry_index_key`] (`expires_at_ms` BE ‖ the message's MESSAGES key); value is
/// `()` — this is a pure ordered set of `(expiry, message)` so `delete_expired` does a
/// bounded range scan over `expires_at <= now` instead of a full MESSAGES scan. Only
/// messages with a finite lifetime are indexed; keep-forever messages never appear.
const EXPIRY_INDEX: TableDefinition<&[u8], ()> = TableDefinition::new("expiry_index");
/// Id index: [`id_index_key`] (`channel ‖ id`) -> the message's logical clock, so a
/// lookup or removal by id finds the MESSAGES row without scanning the channel.
const MESSAGE_IDS: TableDefinition<&[u8], u64> = TableDefinition::new("message_ids");
/// Targets index: [`target_index_key`] (`channel ‖ target ‖ id`) -> `()`, one entry
/// per edit, delete or reaction, so a message's dependants are a prefix range scan.
const TARGETS: TableDefinition<&[u8], ()> = TableDefinition::new("targets");
/// Store-internal metadata, keyed by a sentinel string. Kept distinct from the
/// per-channel tables so a key can never collide with a channel name.
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
/// Key (in [`META`]) of the storage schema version the database was written with.
const SCHEMA_VERSION_KEY: &str = "schema_version";
/// The storage schema this build reads and writes. BUMP IT on any change to a
/// stored layout (a table's key or value encoding, `postcard(Message)` included,
/// so any change to `Message` or `Content`). There are no migrations: a database
/// with another version is refused with [`StoreError::SchemaMismatch`].
pub const SCHEMA_VERSION: u64 = 3;
/// Per-channel relay catch-up cursor sets (trust-model F1). Key is the channel
/// name; value is the cursors in saved order, each a fixed
/// [`RELAY_MARK_RECORD_LEN`]-byte record (see [`encode_relay_marks`]). The table
/// name is new: the old single-`u64` `relay_marks` table is not read (no
/// backward compatibility; a stale one in an old DB file is simply ignored).
const RELAY_CURSORS: TableDefinition<&str, &[u8]> = TableDefinition::new("relay_cursors");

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
/// Per-`(channel, epoch, kid)` SFrame send-counter reservations (the ACTIVE
/// nonce-safety half). Key is the composite [`media_counter_key`] byte string; value
/// is the `u64` reserve-ahead high-water (redb's native `u64`, no postcard).
const MEDIA_COUNTERS: TableDefinition<&[u8], u64> = TableDefinition::new("media_counters");
/// Profile cache. Key is the 32-byte [`IdentityId`]; value is a postcard-encoded
/// [`ProfileRecord`].
const PROFILES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("profiles");
/// Account-record cache (identity v2). Key is the 32-byte [`IdentityId`]; value is
/// the engine's opaque, already-merged record bytes.
const ACCOUNTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("accounts");
/// Per-channel learned bootstrap peers, stored as ONE opaque blob per channel
/// (the runner postcard-encodes a `Vec<PeerAddr>`). Keyed by channel name; this
/// crate never interprets the bytes — same boundary discipline as [`GROUP_STATE`].
const CHANNEL_PEERS: TableDefinition<&str, &[u8]> = TableDefinition::new("channel_peers");

/// Per-channel 32-byte gossip topic keys (DEFERRED.md #105). Keyed by channel
/// name; the value is the raw key, length-checked on load.
const CHANNEL_TOPIC_KEYS: TableDefinition<&str, &[u8]> = TableDefinition::new("channel_topic_keys");

/// Per-channel membership records ([`MembershipStore`]), keyed by
/// [`membership_key`] = `[slot tag][channel utf8]`; values are opaque blobs.
const MEMBERSHIP: TableDefinition<&[u8], &[u8]> = TableDefinition::new("membership");

/// A durable store backed by a single redb database file. Implements every
/// persistence trait over distinct tables in that file.
pub struct RedbStore {
    db: Database,
    /// [`WriteBatch`] nesting depth; `> 0` ⇒ trait writes commit non-durably.
    batch_depth: u32,
    /// Whether a non-durable commit happened in the current batch (so the
    /// outermost `end_batch` must sync). Atomic only so `commit_txn` can take
    /// `&self`; the store is single-owner.
    batch_dirty: AtomicBool,
    /// See [`Self::durable_commit_counter`].
    durable_commits: Arc<AtomicU64>,
    /// See [`Self::group_state_write_counter`].
    group_state_writes: Arc<AtomicU64>,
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
            txn.open_table(GROUP_STATE).map_err(backend)?;
            txn.open_table(PENDING_COMMITS).map_err(backend)?;
            txn.open_table(RELAY_CURSORS).map_err(backend)?;
            txn.open_table(MEDIA_COUNTERS).map_err(backend)?;
            txn.open_table(PROFILES).map_err(backend)?;
            txn.open_table(ACCOUNTS).map_err(backend)?;
            txn.open_table(CHANNEL_PEERS).map_err(backend)?;
            txn.open_table(CHANNEL_TOPIC_KEYS).map_err(backend)?;
            txn.open_table(MEMBERSHIP).map_err(backend)?;
            txn.open_table(EXPIRY_INDEX).map_err(backend)?;
            txn.open_table(MESSAGE_IDS).map_err(backend)?;
            txn.open_table(TARGETS).map_err(backend)?;
            txn.open_table(META).map_err(backend)?;
        }
        check_schema(&txn)?;
        txn.commit().map_err(backend)?;
        let store = Self {
            db,
            batch_depth: 0,
            batch_dirty: AtomicBool::new(false),
            durable_commits: Arc::new(AtomicU64::new(0)),
            group_state_writes: Arc::new(AtomicU64::new(0)),
        };
        Ok(store)
    }

    /// Begin a write transaction for a trait write: durable (`Immediate`, redb's
    /// default) outside a batch, non-durable (`None`) inside one. Pair with
    /// [`Self::commit_txn`].
    fn write_txn(&self) -> Result<WriteTransaction, StoreError> {
        let mut txn = self.db.begin_write().map_err(backend)?;
        if self.batch_depth > 0 {
            txn.set_durability(Durability::None).map_err(backend)?;
        }
        Ok(txn)
    }

    /// Commit a transaction from [`Self::write_txn`]. Inside a batch this records
    /// that the outermost `end_batch` owes a sync; outside one it is a durable
    /// commit (one fsync) and is counted in [`Self::durable_commit_counter`].
    fn commit_txn(&self, txn: WriteTransaction) -> Result<(), StoreError> {
        txn.commit().map_err(backend)?;
        if self.batch_depth > 0 {
            self.batch_dirty.store(true, Ordering::Relaxed);
        } else {
            self.durable_commits.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// A shared counter of the DURABLE commits (each one fsync) this store's trait
    /// writes have made since `open`: one per un-batched write, one per batch that
    /// wrote anything. Diagnostic only (tests and benchmarks hold a clone of the
    /// `Arc` after moving the store into an engine); nothing reads it to decide
    /// behaviour.
    pub fn durable_commit_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.durable_commits)
    }

    /// A shared counter of the group-state snapshots ([`GroupStateStore::save_state`])
    /// written since `open`, durable or batched. Each one rewrites the channel's
    /// whole MLS state blob, which grows with the member count, so tests and
    /// benchmarks pin how many a call makes. Diagnostic only, like
    /// [`Self::durable_commit_counter`].
    pub fn group_state_write_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.group_state_writes)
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
                    .open_table(GROUP_STATE)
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

/// The message log's row table and its three secondary indexes, opened together
/// in one write transaction. Every insert and removal goes through [`Self::insert`]
/// and [`Self::remove`], so a row and its index entries always commit atomically
/// (an index never points at a missing row, nor misses a committed one). This is
/// the ONE place a MESSAGES row is added or removed (DEFERRED.md #33).
struct LogTables<'txn> {
    messages: Table<'txn, &'static [u8], &'static [u8]>,
    expiry: Table<'txn, &'static [u8], ()>,
    ids: Table<'txn, &'static [u8], u64>,
    targets: Table<'txn, &'static [u8], ()>,
}

impl<'txn> LogTables<'txn> {
    fn open(txn: &'txn WriteTransaction) -> Result<Self, StoreError> {
        Ok(Self {
            messages: txn.open_table(MESSAGES).map_err(backend)?,
            expiry: txn.open_table(EXPIRY_INDEX).map_err(backend)?,
            ids: txn.open_table(MESSAGE_IDS).map_err(backend)?,
            targets: txn.open_table(TARGETS).map_err(backend)?,
        })
    }

    /// Insert `message` and its index entries. `false` (and no change) if a row
    /// with its id is already present: ids are content-addressed, so a redelivery
    /// maps to the identical row.
    fn insert(&mut self, message: &Message) -> Result<bool, StoreError> {
        let channel = &message.channel.0;
        let id_key = id_index_key(channel, &message.id.0);
        if self.ids.get(id_key.as_slice()).map_err(backend)?.is_some() {
            return Ok(false);
        }
        let key = message_key(channel, message.time.logical, &message.id.0);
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
            let tkey = target_index_key(channel, &target.0, &message.id.0);
            self.targets.insert(tkey.as_slice(), ()).map_err(backend)?;
        }
        Ok(true)
    }

    /// Remove `message`'s row and every index entry derived from it. Idempotent.
    fn remove(&mut self, message: &Message) -> Result<(), StoreError> {
        let channel = &message.channel.0;
        let key = message_key(channel, message.time.logical, &message.id.0);
        self.messages.remove(key.as_slice()).map_err(backend)?;
        let id_key = id_index_key(channel, &message.id.0);
        self.ids.remove(id_key.as_slice()).map_err(backend)?;
        if let Some(at) = message.expires_at() {
            let ekey = expiry_index_key(at, &key);
            self.expiry.remove(ekey.as_slice()).map_err(backend)?;
        }
        if let Some(target) = message.content.target() {
            let tkey = target_index_key(channel, &target.0, &message.id.0);
            self.targets.remove(tkey.as_slice()).map_err(backend)?;
        }
        Ok(())
    }

    /// The stored message with id `id` in `channel`, found through the id index.
    fn get(&self, channel: &str, id: &[u8; 32]) -> Result<Option<Message>, StoreError> {
        get_by_id(&self.ids, &self.messages, channel, id)
    }
}

/// Read-side lookup by id: the id index gives the logical clock, which completes
/// the MESSAGES key. Generic over redb's read-only and writable tables.
fn get_by_id(
    ids: &impl ReadableTable<&'static [u8], u64>,
    messages: &impl ReadableTable<&'static [u8], &'static [u8]>,
    channel: &str,
    id: &[u8; 32],
) -> Result<Option<Message>, StoreError> {
    let id_key = id_index_key(channel, id);
    let Some(logical) = ids.get(id_key.as_slice()).map_err(backend)? else {
        return Ok(None);
    };
    let key = message_key(channel, logical.value(), id);
    match messages.get(key.as_slice()).map_err(backend)? {
        Some(value) => decode_message(value.value()).map(Some),
        None => Ok(None),
    }
}

impl MessageLog for RedbStore {
    fn append(&mut self, message: Message) -> Result<(), StoreError> {
        let txn = self.write_txn()?;
        let inserted = {
            let mut tables = LogTables::open(&txn)?;
            tables.insert(&message)?
        };
        if inserted {
            self.commit_txn(txn)?;
        } else {
            txn.abort().map_err(backend)?;
        }
        Ok(())
    }

    fn history(&self, channel: &ChannelId) -> Result<Vec<Message>, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(MESSAGES).map_err(backend)?;
        let (lo, hi) = channel_bounds(&channel.0);
        let mut out = Vec::new();
        for entry in table
            .range(lo.as_slice()..=hi.as_slice())
            .map_err(backend)?
        {
            let (_key, value) = entry.map_err(backend)?;
            out.push(decode_message(value.value())?);
        }
        Ok(out)
    }

    fn max_logical(&self, channel: &ChannelId) -> Result<Option<u64>, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(MESSAGES).map_err(backend)?;
        let (lo, hi) = channel_bounds(&channel.0);
        // Keys sort by (channel, logical, id), so the channel's last row carries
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
    }

    fn get(&self, channel: &ChannelId, message: &MessageId) -> Result<Option<Message>, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let ids = txn.open_table(MESSAGE_IDS).map_err(backend)?;
        let messages = txn.open_table(MESSAGES).map_err(backend)?;
        get_by_id(&ids, &messages, &channel.0, &message.0)
    }

    fn targeting(
        &self,
        channel: &ChannelId,
        target: &MessageId,
    ) -> Result<Vec<Message>, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let targets = txn.open_table(TARGETS).map_err(backend)?;
        let ids = txn.open_table(MESSAGE_IDS).map_err(backend)?;
        let messages = txn.open_table(MESSAGES).map_err(backend)?;
        let lo = target_index_key(&channel.0, &target.0, &[0x00; 32]);
        let hi = target_index_key(&channel.0, &target.0, &[0xFF; 32]);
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
            if let Some(message) = get_by_id(&ids, &messages, &channel.0, &id)? {
                out.push(message);
            }
        }
        out.sort_by(|a, b| (a.time.logical, &a.id).cmp(&(b.time.logical, &b.id)));
        Ok(out)
    }

    fn remove(&mut self, channel: &ChannelId, message: &MessageId) -> Result<(), StoreError> {
        let txn = self.write_txn()?;
        let removed = {
            let mut tables = LogTables::open(&txn)?;
            match tables.get(&channel.0, &message.0)? {
                Some(found) => {
                    tables.remove(&found)?;
                    true
                }
                None => false,
            }
        };
        if removed {
            self.commit_txn(txn)?;
        } else {
            txn.abort().map_err(backend)?;
        }
        Ok(())
    }

    fn clear_channel(&mut self, channel: &ChannelId) -> Result<(), StoreError> {
        let txn = self.write_txn()?;
        {
            let mut tables = LogTables::open(&txn)?;
            let (lo, hi) = channel_bounds(&channel.0);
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
        }
        self.commit_txn(txn)?;
        Ok(())
    }

    fn delete_expired(&mut self, now_ms: u64) -> Result<Vec<(ChannelId, MessageId)>, StoreError> {
        let txn = self.write_txn()?;
        let mut removed = Vec::new();
        let changed;
        {
            let mut tables = LogTables::open(&txn)?;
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
            changed = !expired_keys.is_empty();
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
                    removed.push((message.channel, message.id));
                }
                // Always drop the index entry — including a defensively-skipped or
                // already-gone row — so the index self-heals and never re-returns it.
                tables
                    .expiry
                    .remove(index_key.as_slice())
                    .map_err(backend)?;
            }
        }
        // Commit when anything changed (rows and/or index entries were removed); abort
        // a no-op sweep to avoid a pointless write, mirroring the prior behavior.
        if changed {
            self.commit_txn(txn)?;
        } else {
            txn.abort().map_err(backend)?;
        }
        Ok(removed)
    }
}

impl GroupStateStore for RedbStore {
    fn save_state(
        &mut self,
        channel: &ChannelId,
        blob: &[u8],
        pending_commit: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let txn = self.write_txn()?;
        {
            let mut table = txn.open_table(GROUP_STATE).map_err(backend)?;
            table.insert(channel.0.as_str(), blob).map_err(backend)?;
            let mut pending = txn.open_table(PENDING_COMMITS).map_err(backend)?;
            match pending_commit {
                Some(record) => {
                    pending
                        .insert(channel.0.as_str(), record)
                        .map_err(backend)?;
                }
                None => {
                    pending.remove(channel.0.as_str()).map_err(backend)?;
                }
            }
        }
        self.commit_txn(txn)?;
        self.group_state_writes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn load_pending_commit(&self, channel: &ChannelId) -> Result<Option<Vec<u8>>, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(PENDING_COMMITS).map_err(backend)?;
        Ok(table
            .get(channel.0.as_str())
            .map_err(backend)?
            .map(|record| record.value().to_vec()))
    }

    fn load_state(&self, channel: &ChannelId) -> Result<Vec<u8>, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(GROUP_STATE).map_err(backend)?;
        match table.get(channel.0.as_str()).map_err(backend)? {
            Some(blob) => Ok(blob.value().to_vec()),
            None => Err(StoreError::NotFound(channel.clone())),
        }
    }

    fn list_channels(&self) -> Result<Vec<ChannelId>, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(GROUP_STATE).map_err(backend)?;
        let mut out = Vec::new();
        for entry in table.iter().map_err(backend)? {
            let (key, _value) = entry.map_err(backend)?;
            out.push(ChannelId(key.value().to_string()));
        }
        Ok(out)
    }

    fn delete_state(&mut self, channel: &ChannelId) -> Result<(), StoreError> {
        let txn = self.write_txn()?;
        {
            let mut table = txn.open_table(GROUP_STATE).map_err(backend)?;
            table.remove(channel.0.as_str()).map_err(backend)?;
            let mut pending = txn.open_table(PENDING_COMMITS).map_err(backend)?;
            pending.remove(channel.0.as_str()).map_err(backend)?;
        }
        self.commit_txn(txn)?;
        Ok(())
    }
}

impl ChannelPeerStore for RedbStore {
    fn save_peers(&mut self, channel: &ChannelId, blob: &[u8]) -> Result<(), StoreError> {
        let txn = self.write_txn()?;
        {
            let mut table = txn.open_table(CHANNEL_PEERS).map_err(backend)?;
            table.insert(channel.0.as_str(), blob).map_err(backend)?;
        }
        self.commit_txn(txn)?;
        Ok(())
    }

    fn load_peers(&self, channel: &ChannelId) -> Result<Option<Vec<u8>>, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(CHANNEL_PEERS).map_err(backend)?;
        Ok(table
            .get(channel.0.as_str())
            .map_err(backend)?
            .map(|blob| blob.value().to_vec()))
    }

    fn delete_peers(&mut self, channel: &ChannelId) -> Result<(), StoreError> {
        let txn = self.write_txn()?;
        {
            let mut table = txn.open_table(CHANNEL_PEERS).map_err(backend)?;
            table.remove(channel.0.as_str()).map_err(backend)?;
        }
        self.commit_txn(txn)?;
        Ok(())
    }
}

impl ChannelTopicStore for RedbStore {
    fn save_topic_key(&mut self, channel: &ChannelId, key: &[u8; 32]) -> Result<(), StoreError> {
        let txn = self.write_txn()?;
        {
            let mut table = txn.open_table(CHANNEL_TOPIC_KEYS).map_err(backend)?;
            table
                .insert(channel.0.as_str(), key.as_slice())
                .map_err(backend)?;
        }
        self.commit_txn(txn)?;
        Ok(())
    }

    fn load_topic_key(&self, channel: &ChannelId) -> Result<Option<[u8; 32]>, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(CHANNEL_TOPIC_KEYS).map_err(backend)?;
        match table.get(channel.0.as_str()).map_err(backend)? {
            None => Ok(None),
            Some(value) => <[u8; 32]>::try_from(value.value()).map(Some).map_err(|_| {
                StoreError::Corrupt(format!(
                    "topic key for {:?} is {} bytes, expected 32",
                    channel,
                    value.value().len()
                ))
            }),
        }
    }

    fn delete_topic_key(&mut self, channel: &ChannelId) -> Result<(), StoreError> {
        let txn = self.write_txn()?;
        {
            let mut table = txn.open_table(CHANNEL_TOPIC_KEYS).map_err(backend)?;
            table.remove(channel.0.as_str()).map_err(backend)?;
        }
        self.commit_txn(txn)?;
        Ok(())
    }
}

impl MembershipStore for RedbStore {
    fn save_membership(
        &mut self,
        slot: MembershipSlot,
        channel: &ChannelId,
        blob: &[u8],
    ) -> Result<(), StoreError> {
        let key = membership_key(slot, &channel.0);
        let txn = self.write_txn()?;
        {
            let mut table = txn.open_table(MEMBERSHIP).map_err(backend)?;
            table.insert(key.as_slice(), blob).map_err(backend)?;
        }
        self.commit_txn(txn)?;
        Ok(())
    }

    fn load_membership(
        &self,
        slot: MembershipSlot,
        channel: &ChannelId,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let key = membership_key(slot, &channel.0);
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(MEMBERSHIP).map_err(backend)?;
        Ok(table
            .get(key.as_slice())
            .map_err(backend)?
            .map(|blob| blob.value().to_vec()))
    }

    fn delete_membership(
        &mut self,
        slot: MembershipSlot,
        channel: &ChannelId,
    ) -> Result<(), StoreError> {
        let key = membership_key(slot, &channel.0);
        let txn = self.write_txn()?;
        {
            let mut table = txn.open_table(MEMBERSHIP).map_err(backend)?;
            table.remove(key.as_slice()).map_err(backend)?;
        }
        self.commit_txn(txn)?;
        Ok(())
    }

    fn list_membership(
        &self,
        slot: MembershipSlot,
    ) -> Result<Vec<(ChannelId, Vec<u8>)>, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(MEMBERSHIP).map_err(backend)?;
        let start = [slot.tag()];
        let mut out = Vec::new();
        for row in table.range(start.as_slice()..).map_err(backend)? {
            let (key, value) = row.map_err(backend)?;
            let key = key.value();
            if key.first() != Some(&slot.tag()) {
                break;
            }
            out.push((membership_channel(key)?, value.value().to_vec()));
        }
        Ok(out)
    }
}

impl RelayMarkStore for RedbStore {
    fn save_marks(&mut self, channel: &ChannelId, marks: &[RelayMark]) -> Result<(), StoreError> {
        let bytes = encode_relay_marks(marks);
        let txn = self.write_txn()?;
        {
            let mut table = txn.open_table(RELAY_CURSORS).map_err(backend)?;
            table
                .insert(channel.0.as_str(), bytes.as_slice())
                .map_err(backend)?;
        }
        self.commit_txn(txn)?;
        Ok(())
    }

    fn load_marks(&self, channel: &ChannelId) -> Result<Vec<RelayMark>, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(RELAY_CURSORS).map_err(backend)?;
        match table.get(channel.0.as_str()).map_err(backend)? {
            Some(value) => decode_relay_marks(value.value()),
            None => Ok(Vec::new()),
        }
    }

    fn list_marks(&self) -> Result<Vec<(ChannelId, Vec<RelayMark>)>, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(RELAY_CURSORS).map_err(backend)?;
        let mut out = Vec::new();
        for entry in table.iter().map_err(backend)? {
            let (key, value) = entry.map_err(backend)?;
            out.push((
                ChannelId(key.value().to_string()),
                decode_relay_marks(value.value())?,
            ));
        }
        Ok(out)
    }

    fn delete_marks(&mut self, channel: &ChannelId) -> Result<(), StoreError> {
        let txn = self.write_txn()?;
        {
            let mut table = txn.open_table(RELAY_CURSORS).map_err(backend)?;
            table.remove(channel.0.as_str()).map_err(backend)?;
        }
        self.commit_txn(txn)?;
        Ok(())
    }
}

impl MediaCounterStore for RedbStore {
    fn save_media_counter(
        &mut self,
        channel: &ChannelId,
        epoch: u64,
        kid: u64,
        reserved: u64,
    ) -> Result<(), StoreError> {
        let key = media_counter_key(&channel.0, epoch, kid);
        let txn = self.write_txn()?;
        {
            let mut table = txn.open_table(MEDIA_COUNTERS).map_err(backend)?;
            table.insert(key.as_slice(), reserved).map_err(backend)?;
        }
        // Commit at redb's default Immediate durability: the reservation is on disk
        // before this returns, which is exactly what makes reserve-before-use sound.
        self.commit_txn(txn)?;
        Ok(())
    }

    fn load_media_counter(
        &self,
        channel: &ChannelId,
        epoch: u64,
        kid: u64,
    ) -> Result<Option<u64>, StoreError> {
        let key = media_counter_key(&channel.0, epoch, kid);
        let txn = self.db.begin_read().map_err(backend)?;
        // The table is created up front in `open`, so a DB written before this feature
        // (no media counters) reads back as an empty table -> `None`, never an error.
        let table = txn.open_table(MEDIA_COUNTERS).map_err(backend)?;
        Ok(table
            .get(key.as_slice())
            .map_err(backend)?
            .map(|v| v.value()))
    }
}

impl AccountStore for RedbStore {
    fn put_account(&mut self, identity: &IdentityId, record: &[u8]) -> Result<(), StoreError> {
        let txn = self.write_txn()?;
        {
            let mut table = txn.open_table(ACCOUNTS).map_err(backend)?;
            table
                .insert(identity.0.as_slice(), record)
                .map_err(backend)?;
        }
        self.commit_txn(txn)
    }

    fn list_accounts(&self) -> Result<Vec<(IdentityId, Vec<u8>)>, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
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
    }
}

impl ProfileStore for RedbStore {
    fn upsert_profile(&mut self, record: ProfileRecord) -> Result<(), StoreError> {
        let key = record.identity.0;
        let txn = self.write_txn()?;
        let mut wrote = false;
        {
            let mut table = txn.open_table(PROFILES).map_err(backend)?;
            // Last-writer-wins: only overwrite when strictly newer.
            let keep = match table.get(key.as_slice()).map_err(backend)? {
                Some(existing) => {
                    let current: ProfileRecord =
                        postcard::from_bytes(existing.value()).map_err(serialization)?;
                    record.version > current.version
                }
                None => true,
            };
            if keep {
                let value = postcard::to_allocvec(&record).map_err(serialization)?;
                table
                    .insert(key.as_slice(), value.as_slice())
                    .map_err(backend)?;
                wrote = true;
            }
        }
        if wrote {
            self.commit_txn(txn)?;
        } else {
            txn.abort().map_err(backend)?;
        }
        Ok(())
    }

    fn get_profile(&self, identity: &IdentityId) -> Result<Option<ProfileRecord>, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(PROFILES).map_err(backend)?;
        match table.get(identity.0.as_slice()).map_err(backend)? {
            Some(value) => {
                let record: ProfileRecord =
                    postcard::from_bytes(value.value()).map_err(serialization)?;
                Ok(Some(record))
            }
            None => Ok(None),
        }
    }

    fn list_profiles(&self) -> Result<Vec<ProfileRecord>, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(PROFILES).map_err(backend)?;
        let mut out = Vec::new();
        for entry in table.iter().map_err(backend)? {
            let (_key, value) = entry.map_err(backend)?;
            let record: ProfileRecord =
                postcard::from_bytes(value.value()).map_err(serialization)?;
            out.push(record);
        }
        Ok(out)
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
        if !self.batch_dirty.swap(false, Ordering::Relaxed) {
            return Ok(());
        }
        // An EMPTY `Immediate` commit: redb persists every prior `Durability::None`
        // commit along with it (one fsync for the whole batch).
        let txn = self.db.begin_write().map_err(backend)?;
        txn.commit().map_err(backend)?;
        self.durable_commits.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}
