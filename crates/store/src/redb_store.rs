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
    Database, Durability, ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction,
};

use crate::error::{backend, serialization};
use crate::{
    channel_bounds, decode_message, expiry_index_key, media_counter_key, message_key, AccountStore,
    ChannelPeerStore, ChannelTopicStore, GroupStateStore, MediaCounterStore, MessageLog,
    ProfileStore, RelayMark, RelayMarkStore, StoreError, WriteBatch, EXPIRY_PREFIX_LEN,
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
/// Tiny single-row meta table for store-internal one-time migration markers. Key is a
/// sentinel string; value is an opaque `1`. Kept distinct from the per-channel tables
/// so a marker key can never collide with a channel name.
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
/// Marker key (in [`META`]) recording that the one-time [`EXPIRY_INDEX`] backfill has
/// run for this DB. Present ⇒ never full-scan MESSAGES to rebuild the index again.
const EXPIRY_BACKFILL_MARKER: &str = "expiry_index_backfilled";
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
            txn.open_table(EXPIRY_INDEX).map_err(backend)?;
            txn.open_table(META).map_err(backend)?;
        }
        txn.commit().map_err(backend)?;
        let store = Self {
            db,
            batch_depth: 0,
            batch_dirty: AtomicBool::new(false),
            durable_commits: Arc::new(AtomicU64::new(0)),
            group_state_writes: Arc::new(AtomicU64::new(0)),
        };
        store.backfill_expiry_index()?;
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

    /// One-time migration (#33): a DB written before [`EXPIRY_INDEX`] existed has
    /// expiring messages that were never indexed. On first open since this feature,
    /// full-scan MESSAGES once, index every message with a finite lifetime, and set
    /// [`EXPIRY_BACKFILL_MARKER`] — all in ONE txn so a crash mid-backfill leaves the
    /// marker unset and the migration retries cleanly. Once the marker is present this
    /// is a single cheap `meta` lookup that does no MESSAGES scan, ever again.
    fn backfill_expiry_index(&self) -> Result<(), StoreError> {
        let txn = self.db.begin_write().map_err(backend)?;
        let mut did_backfill = false;
        {
            let mut meta = txn.open_table(META).map_err(backend)?;
            if meta.get(EXPIRY_BACKFILL_MARKER).map_err(backend)?.is_none() {
                let messages = txn.open_table(MESSAGES).map_err(backend)?;
                let mut index = txn.open_table(EXPIRY_INDEX).map_err(backend)?;
                // Collect the index keys first (the iterator borrows MESSAGES
                // immutably), then insert.
                let mut to_index: Vec<Vec<u8>> = Vec::new();
                for entry in messages.iter().map_err(backend)? {
                    let (key, value) = entry.map_err(backend)?;
                    let message = decode_message(value.value())?;
                    if let Some(exp) = message.expires_at() {
                        to_index.push(expiry_index_key(exp, key.value()));
                    }
                }
                for ekey in &to_index {
                    index.insert(ekey.as_slice(), ()).map_err(backend)?;
                }
                meta.insert(EXPIRY_BACKFILL_MARKER, 1u64).map_err(backend)?;
                did_backfill = true;
            }
        }
        // Commit only when we set the marker; if it was already present nothing
        // changed, so abort to avoid a pointless write.
        if did_backfill {
            txn.commit().map_err(backend)?;
        } else {
            txn.abort().map_err(backend)?;
        }
        Ok(())
    }
}

impl MessageLog for RedbStore {
    fn append(&mut self, message: Message) -> Result<(), StoreError> {
        let key = message_key(&message.channel.0, message.time.logical, &message.id.0);
        // A finite-lifetime message also earns an expiry-index entry; keep-forever
        // (`None`) messages are never indexed. Computed before the txn (pure).
        let expiry_key = message.expires_at().map(|exp| expiry_index_key(exp, &key));
        let txn = self.write_txn()?;
        let inserted;
        {
            let mut table = txn.open_table(MESSAGES).map_err(backend)?;
            // Idempotency: a redelivered message is content-addressed, so it maps
            // to the identical key. If present, do nothing.
            if table.get(key.as_slice()).map_err(backend)?.is_some() {
                inserted = false;
            } else {
                let value = postcard::to_allocvec(&message).map_err(serialization)?;
                table
                    .insert(key.as_slice(), value.as_slice())
                    .map_err(backend)?;
                inserted = true;
            }
        }
        if inserted {
            // Maintain the expiry index in the SAME txn as the MESSAGES insert, so the
            // row and its index entry commit atomically (the index never points at a
            // not-yet-committed row, nor misses a committed one).
            if let Some(ekey) = &expiry_key {
                let mut index = txn.open_table(EXPIRY_INDEX).map_err(backend)?;
                index.insert(ekey.as_slice(), ()).map_err(backend)?;
            }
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
        let table = txn.open_table(MESSAGES).map_err(backend)?;
        let (lo, hi) = channel_bounds(&channel.0);
        // The key ends in the 32-byte id (see `message_key`), so match on the key
        // and decode only the hit. Newest-first: lookups are almost always recent.
        for entry in table
            .range(lo.as_slice()..=hi.as_slice())
            .map_err(backend)?
            .rev()
        {
            let (key, value) = entry.map_err(backend)?;
            if key.value().ends_with(&message.0) {
                return decode_message(value.value()).map(Some);
            }
        }
        Ok(None)
    }

    fn remove(&mut self, channel: &ChannelId, message: &MessageId) -> Result<(), StoreError> {
        let txn = self.write_txn()?;
        // (MESSAGES key, this row's expiry-index key if it had a finite lifetime).
        let mut victim: Option<(Vec<u8>, Option<Vec<u8>>)> = None;
        {
            let mut table = txn.open_table(MESSAGES).map_err(backend)?;
            let (lo, hi) = channel_bounds(&channel.0);
            // The key embeds the logical clock, which we are not given here, so
            // locate the row by scanning the channel range for the matching id.
            for entry in table
                .range(lo.as_slice()..=hi.as_slice())
                .map_err(backend)?
            {
                let (key, value) = entry.map_err(backend)?;
                // The key ends in the id (see `get`): decode only the hit.
                if !key.value().ends_with(&message.0) {
                    continue;
                }
                let m = decode_message(value.value())?;
                if m.id == *message {
                    let mkey = key.value().to_vec();
                    let ekey = m.expires_at().map(|exp| expiry_index_key(exp, &mkey));
                    victim = Some((mkey, ekey));
                    break;
                }
            }
            if let Some((key, _)) = &victim {
                table.remove(key.as_slice()).map_err(backend)?;
            }
        }
        if let Some((_, ekey)) = &victim {
            // Keep the index consistent: a removed row must not leave a dangling
            // index entry behind (same txn as the MESSAGES removal).
            if let Some(ekey) = ekey {
                let mut index = txn.open_table(EXPIRY_INDEX).map_err(backend)?;
                index.remove(ekey.as_slice()).map_err(backend)?;
            }
            self.commit_txn(txn)?;
        } else {
            txn.abort().map_err(backend)?;
        }
        Ok(())
    }

    fn clear_channel(&mut self, channel: &ChannelId) -> Result<(), StoreError> {
        let txn = self.write_txn()?;
        {
            let mut table = txn.open_table(MESSAGES).map_err(backend)?;
            let mut index = txn.open_table(EXPIRY_INDEX).map_err(backend)?;
            let (lo, hi) = channel_bounds(&channel.0);
            // Collect (MESSAGES key, expiry-index key?) first — the range iterator
            // borrows MESSAGES immutably; removal needs a mutable borrow. Decoding each
            // row recovers its expiry so the index never points at a gone row.
            let mut victims: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
            for entry in table
                .range(lo.as_slice()..=hi.as_slice())
                .map_err(backend)?
            {
                let (key, value) = entry.map_err(backend)?;
                let m = decode_message(value.value())?;
                let mkey = key.value().to_vec();
                let ekey = m.expires_at().map(|exp| expiry_index_key(exp, &mkey));
                victims.push((mkey, ekey));
            }
            for (mkey, ekey) in victims {
                table.remove(mkey.as_slice()).map_err(backend)?;
                if let Some(ekey) = ekey {
                    index.remove(ekey.as_slice()).map_err(backend)?;
                }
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
            let mut index = txn.open_table(EXPIRY_INDEX).map_err(backend)?;
            let mut messages = txn.open_table(MESSAGES).map_err(backend)?;
            // Range-scan the expiry index for keys with `expires_at <= now`. Index keys
            // are `expires_at BE ‖ message_key`, so the exclusive upper bound is the
            // 8-byte BE prefix of `now+1`: every real entry at `now+1` has a longer key
            // (it appends a non-empty message_key) and sorts strictly after it, while
            // every entry at `<= now` sorts strictly before. (`is_expired` deletes at
            // `now >= expires_at`, i.e. `expires_at <= now` — the same set.) This is a
            // bounded scan over only the due entries, never a full MESSAGES scan.
            let high = now_ms.saturating_add(1).to_be_bytes();
            let expired_keys: Vec<Vec<u8>> = index
                .range(..high.as_slice())
                .map_err(backend)?
                .map(|entry| entry.map(|(k, _)| k.value().to_vec()))
                .collect::<Result<_, _>>()
                .map_err(backend)?;
            changed = !expired_keys.is_empty();
            for index_key in expired_keys {
                // The MESSAGES key is the suffix after the 8-byte expiry prefix.
                // (`get` not `[..]`: a malformed short key can never panic the sweep.)
                if let Some(mkey) = index_key.get(EXPIRY_PREFIX_LEN..) {
                    // `remove` returns the prior value, so one call both deletes the row
                    // and hands back its bytes to recover (channel, id) for the caller.
                    if let Some(value) = messages.remove(mkey).map_err(backend)? {
                        let message = decode_message(value.value())?;
                        removed.push((message.channel, message.id));
                    }
                }
                // Always drop the index entry — including a defensively-skipped or
                // already-gone row — so the index self-heals and never re-returns it.
                index.remove(index_key.as_slice()).map_err(backend)?;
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

    /// Test-only: simulate a DB written before the expiry index existed by dropping
    /// every index entry. When `clear_marker` is set, also remove the backfill marker
    /// so the next `open` re-runs the one-time migration; when it is NOT, the marker
    /// stays so a reopen must leave the (now-empty) index untouched.
    pub(crate) fn test_strip_expiry_index(&self, clear_marker: bool) -> Result<(), StoreError> {
        let txn = self.db.begin_write().map_err(backend)?;
        {
            let mut index = txn.open_table(EXPIRY_INDEX).map_err(backend)?;
            let keys: Vec<Vec<u8>> = index
                .iter()
                .map_err(backend)?
                .map(|entry| entry.map(|(k, _)| k.value().to_vec()))
                .collect::<Result<_, _>>()
                .map_err(backend)?;
            for key in keys {
                index.remove(key.as_slice()).map_err(backend)?;
            }
            if clear_marker {
                let mut meta = txn.open_table(META).map_err(backend)?;
                meta.remove(EXPIRY_BACKFILL_MARKER).map_err(backend)?;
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
