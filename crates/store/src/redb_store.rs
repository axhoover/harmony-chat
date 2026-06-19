//! The durable [`redb`]-backed store. One database file; each trait maps to a
//! distinct table. Every logical write is one committed transaction at redb's
//! default `Durability::Immediate`, so a crash mid-write cannot leave half-written
//! ratchet state on disk.

use std::path::Path;

use harmony_core_types::{ChannelId, IdentityId, Message, MessageId, ProfileRecord};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};

use crate::error::{backend, serialization};
use crate::{
    channel_bounds, decode_message, media_counter_key, message_key, ChannelPeerStore,
    GroupStateStore, MediaCounterStore, MessageLog, ProfileStore, RelayMarkStore, StoreError,
};

const MESSAGES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("messages");
const GROUP_STATE: TableDefinition<&str, &[u8]> = TableDefinition::new("group_state");
/// Per-channel relay catch-up marks. Key is the channel name; value is the
/// `u64` high-water mark (redb has a native `u64` value impl, no postcard).
const RELAY_MARKS: TableDefinition<&str, u64> = TableDefinition::new("relay_marks");
/// Per-`(channel, epoch, kid)` SFrame send-counter reservations (the ACTIVE
/// nonce-safety half). Key is the composite [`media_counter_key`] byte string; value
/// is the `u64` reserve-ahead high-water (redb's native `u64`, no postcard).
const MEDIA_COUNTERS: TableDefinition<&[u8], u64> = TableDefinition::new("media_counters");
/// Profile cache. Key is the 32-byte [`IdentityId`]; value is a postcard-encoded
/// [`ProfileRecord`].
const PROFILES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("profiles");
/// Per-channel learned bootstrap peers, stored as ONE opaque blob per channel
/// (the runner postcard-encodes a `Vec<PeerAddr>`). Keyed by channel name; this
/// crate never interprets the bytes — same boundary discipline as [`GROUP_STATE`].
const CHANNEL_PEERS: TableDefinition<&str, &[u8]> = TableDefinition::new("channel_peers");

/// A durable store backed by a single redb database file. Implements every
/// persistence trait over distinct tables in that file.
pub struct RedbStore {
    db: Database,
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
            txn.open_table(RELAY_MARKS).map_err(backend)?;
            txn.open_table(MEDIA_COUNTERS).map_err(backend)?;
            txn.open_table(PROFILES).map_err(backend)?;
            txn.open_table(CHANNEL_PEERS).map_err(backend)?;
        }
        txn.commit().map_err(backend)?;
        Ok(Self { db })
    }
}

impl MessageLog for RedbStore {
    fn append(&mut self, message: Message) -> Result<(), StoreError> {
        let key = message_key(&message.channel.0, message.time.logical, &message.id.0);
        let txn = self.db.begin_write().map_err(backend)?;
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
            txn.commit().map_err(backend)?;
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

    fn remove(&mut self, channel: &ChannelId, message: &MessageId) -> Result<(), StoreError> {
        let txn = self.db.begin_write().map_err(backend)?;
        let mut victim: Option<Vec<u8>> = None;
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
                let m = decode_message(value.value())?;
                if m.id == *message {
                    victim = Some(key.value().to_vec());
                    break;
                }
            }
            if let Some(key) = &victim {
                table.remove(key.as_slice()).map_err(backend)?;
            }
        }
        if victim.is_some() {
            txn.commit().map_err(backend)?;
        } else {
            txn.abort().map_err(backend)?;
        }
        Ok(())
    }

    fn clear_channel(&mut self, channel: &ChannelId) -> Result<(), StoreError> {
        let txn = self.db.begin_write().map_err(backend)?;
        {
            let mut table = txn.open_table(MESSAGES).map_err(backend)?;
            let (lo, hi) = channel_bounds(&channel.0);
            // Collect the keys in range first (the range iterator borrows the table
            // immutably; removing needs a mutable borrow), then delete each.
            let keys: Vec<Vec<u8>> = table
                .range(lo.as_slice()..=hi.as_slice())
                .map_err(backend)?
                .map(|entry| entry.map(|(key, _value)| key.value().to_vec()))
                .collect::<Result<_, _>>()
                .map_err(backend)?;
            for key in keys {
                table.remove(key.as_slice()).map_err(backend)?;
            }
        }
        txn.commit().map_err(backend)?;
        Ok(())
    }

    fn delete_expired(&mut self, now_ms: u64) -> Result<Vec<(ChannelId, MessageId)>, StoreError> {
        let txn = self.db.begin_write().map_err(backend)?;
        let mut removed = Vec::new();
        {
            let mut table = txn.open_table(MESSAGES).map_err(backend)?;
            // Decode every row to evaluate expiry; collect victims (the iterator
            // borrows the table immutably) before removing.
            let mut victims: Vec<Vec<u8>> = Vec::new();
            for entry in table.iter().map_err(backend)? {
                let (key, value) = entry.map_err(backend)?;
                let message = decode_message(value.value())?;
                if message.is_expired(now_ms) {
                    victims.push(key.value().to_vec());
                    removed.push((message.channel, message.id));
                }
            }
            for key in &victims {
                table.remove(key.as_slice()).map_err(backend)?;
            }
        }
        if removed.is_empty() {
            txn.abort().map_err(backend)?;
        } else {
            txn.commit().map_err(backend)?;
        }
        Ok(removed)
    }
}

impl GroupStateStore for RedbStore {
    fn save_state(&mut self, channel: &ChannelId, blob: &[u8]) -> Result<(), StoreError> {
        let txn = self.db.begin_write().map_err(backend)?;
        {
            let mut table = txn.open_table(GROUP_STATE).map_err(backend)?;
            table.insert(channel.0.as_str(), blob).map_err(backend)?;
        }
        txn.commit().map_err(backend)?;
        Ok(())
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
        let txn = self.db.begin_write().map_err(backend)?;
        {
            let mut table = txn.open_table(GROUP_STATE).map_err(backend)?;
            table.remove(channel.0.as_str()).map_err(backend)?;
        }
        txn.commit().map_err(backend)?;
        Ok(())
    }
}

impl ChannelPeerStore for RedbStore {
    fn save_peers(&mut self, channel: &ChannelId, blob: &[u8]) -> Result<(), StoreError> {
        let txn = self.db.begin_write().map_err(backend)?;
        {
            let mut table = txn.open_table(CHANNEL_PEERS).map_err(backend)?;
            table.insert(channel.0.as_str(), blob).map_err(backend)?;
        }
        txn.commit().map_err(backend)?;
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
        let txn = self.db.begin_write().map_err(backend)?;
        {
            let mut table = txn.open_table(CHANNEL_PEERS).map_err(backend)?;
            table.remove(channel.0.as_str()).map_err(backend)?;
        }
        txn.commit().map_err(backend)?;
        Ok(())
    }
}

impl RelayMarkStore for RedbStore {
    fn save_mark(&mut self, channel: &ChannelId, mark: u64) -> Result<(), StoreError> {
        let txn = self.db.begin_write().map_err(backend)?;
        {
            let mut table = txn.open_table(RELAY_MARKS).map_err(backend)?;
            table.insert(channel.0.as_str(), mark).map_err(backend)?;
        }
        txn.commit().map_err(backend)?;
        Ok(())
    }

    fn load_mark(&self, channel: &ChannelId) -> Result<u64, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(RELAY_MARKS).map_err(backend)?;
        Ok(table
            .get(channel.0.as_str())
            .map_err(backend)?
            .map(|v| v.value())
            .unwrap_or(0))
    }

    fn list_marks(&self) -> Result<Vec<(ChannelId, u64)>, StoreError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(RELAY_MARKS).map_err(backend)?;
        let mut out = Vec::new();
        for entry in table.iter().map_err(backend)? {
            let (key, value) = entry.map_err(backend)?;
            out.push((ChannelId(key.value().to_string()), value.value()));
        }
        Ok(out)
    }

    fn delete_mark(&mut self, channel: &ChannelId) -> Result<(), StoreError> {
        let txn = self.db.begin_write().map_err(backend)?;
        {
            let mut table = txn.open_table(RELAY_MARKS).map_err(backend)?;
            table.remove(channel.0.as_str()).map_err(backend)?;
        }
        txn.commit().map_err(backend)?;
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
        let txn = self.db.begin_write().map_err(backend)?;
        {
            let mut table = txn.open_table(MEDIA_COUNTERS).map_err(backend)?;
            table.insert(key.as_slice(), reserved).map_err(backend)?;
        }
        // Commit at redb's default Immediate durability: the reservation is on disk
        // before this returns, which is exactly what makes reserve-before-use sound.
        txn.commit().map_err(backend)?;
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

impl ProfileStore for RedbStore {
    fn upsert_profile(&mut self, record: ProfileRecord) -> Result<(), StoreError> {
        let key = record.identity.0;
        let txn = self.db.begin_write().map_err(backend)?;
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
            txn.commit().map_err(backend)?;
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
