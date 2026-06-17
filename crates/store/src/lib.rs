//! Local persistence: the message log + MLS group state, durable and ordered.
//!
//! Two things are persisted, both fully offline (no iroh, no relay logic):
//!
//! 1. **Message log** — an append-only log of decrypted [`Message`]s. Render
//!    order is a *total* order over `(logical timestamp, MessageId bytes)`:
//!    Lamport timestamps can tie across peers, so the content-addressed
//!    [`MessageId`] is the deterministic tiebreak. `append` is idempotent
//!    (store-and-forward redelivers), and the order survives restart.
//!
//! 2. **MLS group state** — opaque snapshot blobs keyed by [`ChannelId`]. This
//!    crate treats them as bytes and **does not depend on `openmls`**;
//!    `harmony-crypto` owns what is inside (it produces the blob via
//!    `ChannelGroup::save_state` and revives it via `ChannelGroup::load_state`).
//!    Persisting the whole provider snapshot keeps the boundary clean: `store`
//!    only does durable, atomic blob storage and never touches MLS internals.
//!
//! The backend is [`redb`] (pure Rust, embedded, transactional). Each logical
//! write is exactly one committed write transaction at redb's default
//! [`Durability::Immediate`], so a crash mid-write cannot leave half-written —
//! and therefore unrecoverable — ratchet state on disk. Values are serialized
//! with [`postcard`] (compact, deterministic, `no_std`-friendly).

use std::collections::BTreeMap;
use std::path::Path;

use harmony_core_types::{
    ChannelId, Content, IdentityId, Message, MessageId, ProfileRecord, SendTime,
};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::Deserialize;
use thiserror::Error;

/// Errors surfaced at the persistence boundary.
#[derive(Debug, Error)]
pub enum StoreError {
    /// An I/O failure opening or accessing the database file.
    #[error("io error: {0}")]
    Io(String),
    /// A backend (redb transaction/table) failure.
    #[error("backend error: {0}")]
    Backend(String),
    /// A value could not be (de)serialized.
    #[error("serialization error: {0}")]
    Serialization(String),
    /// The requested key (e.g. a channel's group state) does not exist.
    #[error("not found: {0:?}")]
    NotFound(ChannelId),
    /// Stored bytes are present but structurally invalid.
    #[error("corrupt data: {0}")]
    Corrupt(String),
}

fn backend(e: impl core::fmt::Display) -> StoreError {
    StoreError::Backend(e.to_string())
}

fn serialization(e: impl core::fmt::Display) -> StoreError {
    StoreError::Serialization(e.to_string())
}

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
/// re-request a channel's entire history (see `harmony-relay`'s restart test).
///
/// This is deliberately ADDITIVE and minimal: marks are tiny per-channel `u64`s,
/// the only relay state that *must* survive restart. The opaque per-channel
/// frame buffers themselves are intentionally NOT persisted here — they are
/// memory-only in the relay (a restarted peer simply re-buffers live traffic and
/// serves less history; other still-online peers cover the gap). The mark is
/// per-(this peer, channel); it never conflates progress across channels (a
/// global cursor would be a bug).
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
/// inviter — can re-dial known members and re-form the gossip mesh instead of
/// waiting to be rediscovered. The blob is opaque here (the runner postcard-encodes
/// a `Vec<PeerAddr>`); this crate never interprets it, exactly like
/// [`GroupStateStore`].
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

/// Durable, last-writer-wins cache of peers' display [`ProfileRecord`]s, keyed by
/// [`IdentityId`].
///
/// This is the persistent half of profile propagation (see CLAUDE.md / the
/// signed-record rail): the engine verifies a received record (author == MLS
/// sender, valid signature) and then upserts it here, so a restarted peer still
/// renders known names/colours WITHOUT waiting for a fresh announce. Persisting
/// across restart is the whole point — `Engine::new` reads back through this
/// trait. Like the other stores it is opaque to the relay/MLS layers.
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

// === Ordering key ===
//
// redb 4.x has no tuple-key impls, so the message-log key is a hand-built,
// order-preserving byte string. Layout:
//
//     [channel_len: u32 BE][channel utf8][logical: u64 BE][message_id: 32 bytes]
//
// Big-endian numerics make lexicographic byte order match numeric order. The
// 4-byte channel length prefix makes each channel's keys a contiguous range
// (every key for one channel shares the identical `[len][channel]` prefix), so
// `history` is a single prefix range scan — correct even if a channel name
// happens to contain arbitrary bytes.

fn message_key(channel: &str, logical: u64, id: &[u8; 32]) -> Vec<u8> {
    let chan = channel.as_bytes();
    let mut key = Vec::with_capacity(4 + chan.len() + 8 + 32);
    key.extend_from_slice(&(chan.len() as u32).to_be_bytes());
    key.extend_from_slice(chan);
    key.extend_from_slice(&logical.to_be_bytes());
    key.extend_from_slice(id);
    key
}

/// Inclusive `[lo, hi]` byte-key bounds covering exactly `channel`'s messages.
fn channel_bounds(channel: &str) -> (Vec<u8>, Vec<u8>) {
    (
        message_key(channel, u64::MIN, &[0x00; 32]),
        message_key(channel, u64::MAX, &[0xFF; 32]),
    )
}

// === Stored-message decode + legacy migration ===
//
// `Message` gained a trailing `lifetime_ms` field. Postcard is a sequential,
// non-self-describing format, so a row written before the field lacks it and a
// straight `Message` decode of those bytes hits EOF. We therefore try the CURRENT
// layout first (which consumes the trailing field for new rows) and fall back to
// the PRE-LIFETIME layout (`LegacyMessage`), defaulting `lifetime_ms` to `None`
// (keep forever). New rows always re-fail the legacy path's "no trailing bytes"
// expectation, so the order is what makes this unambiguous; never the reverse.

/// The pre-`lifetime_ms` shape of [`Message`], for decoding rows written before
/// the auto-delete feature. Field order MUST match the old struct exactly.
#[derive(Deserialize)]
struct LegacyMessage {
    id: MessageId,
    channel: ChannelId,
    author: IdentityId,
    time: SendTime,
    content: Content,
}

/// Decode a stored message value, transparently upgrading a pre-`lifetime_ms` row
/// to a `Message` with `lifetime_ms: None`. Current-layout rows decode directly.
fn decode_message(bytes: &[u8]) -> Result<Message, StoreError> {
    match postcard::from_bytes::<Message>(bytes) {
        Ok(message) => Ok(message),
        Err(_) => {
            let legacy: LegacyMessage = postcard::from_bytes(bytes).map_err(serialization)?;
            Ok(Message {
                id: legacy.id,
                channel: legacy.channel,
                author: legacy.author,
                time: legacy.time,
                content: legacy.content,
                lifetime_ms: None,
            })
        }
    }
}

// === redb-backed store ===

const MESSAGES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("messages");
const GROUP_STATE: TableDefinition<&str, &[u8]> = TableDefinition::new("group_state");
/// Per-channel relay catch-up marks. Key is the channel name; value is the
/// `u64` high-water mark (redb has a native `u64` value impl, no postcard).
const RELAY_MARKS: TableDefinition<&str, u64> = TableDefinition::new("relay_marks");
/// Profile cache. Key is the 32-byte [`IdentityId`]; value is a postcard-encoded
/// [`ProfileRecord`].
const PROFILES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("profiles");
/// Per-channel learned bootstrap peers, stored as ONE opaque blob per channel
/// (the runner postcard-encodes a `Vec<PeerAddr>`). Keyed by channel name; this
/// crate never interprets the bytes — same boundary discipline as [`GROUP_STATE`].
const CHANNEL_PEERS: TableDefinition<&str, &[u8]> = TableDefinition::new("channel_peers");

/// A durable store backed by a single redb database file. Implements both
/// [`MessageLog`] and [`GroupStateStore`] over distinct tables in that file.
pub struct RedbStore {
    db: Database,
}

impl RedbStore {
    /// Open (creating if absent) the store at `path`.
    ///
    /// Creates both tables up front in one transaction so later read
    /// transactions never fail on a missing table.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let db = Database::create(path).map_err(|e| StoreError::Io(e.to_string()))?;
        let txn = db.begin_write().map_err(backend)?;
        {
            txn.open_table(MESSAGES).map_err(backend)?;
            txn.open_table(GROUP_STATE).map_err(backend)?;
            txn.open_table(RELAY_MARKS).map_err(backend)?;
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

// === In-memory fakes (for headless engine tests; no I/O) ===

/// In-memory [`MessageLog`] + [`GroupStateStore`] for tests. Same total order
/// and idempotency semantics as [`RedbStore`], without touching disk.
#[derive(Default)]
pub struct MemoryStore {
    /// Keyed by the same order-preserving byte key as [`RedbStore`], so a
    /// `BTreeMap` yields the `(logical, MessageId)` total order directly.
    messages: BTreeMap<Vec<u8>, Message>,
    group_state: BTreeMap<String, Vec<u8>>,
    relay_marks: BTreeMap<String, u64>,
    profiles: BTreeMap<[u8; 32], ProfileRecord>,
    channel_peers: BTreeMap<String, Vec<u8>>,
}

impl MemoryStore {
    /// A fresh, empty in-memory store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl MessageLog for MemoryStore {
    fn append(&mut self, message: Message) -> Result<(), StoreError> {
        let key = message_key(&message.channel.0, message.time.logical, &message.id.0);
        // Idempotent: keep the first insertion, ignore redeliveries.
        self.messages.entry(key).or_insert(message);
        Ok(())
    }

    fn history(&self, channel: &ChannelId) -> Result<Vec<Message>, StoreError> {
        let (lo, hi) = channel_bounds(&channel.0);
        Ok(self
            .messages
            .range(lo..=hi)
            .map(|(_key, message)| message.clone())
            .collect())
    }

    fn remove(&mut self, channel: &ChannelId, message: &MessageId) -> Result<(), StoreError> {
        let (lo, hi) = channel_bounds(&channel.0);
        let key = self
            .messages
            .range(lo..=hi)
            .find(|(_, m)| m.id == *message)
            .map(|(key, _)| key.clone());
        if let Some(key) = key {
            self.messages.remove(&key);
        }
        Ok(())
    }

    fn clear_channel(&mut self, channel: &ChannelId) -> Result<(), StoreError> {
        let (lo, hi) = channel_bounds(&channel.0);
        let keys: Vec<Vec<u8>> = self
            .messages
            .range(lo..=hi)
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            self.messages.remove(&key);
        }
        Ok(())
    }

    fn delete_expired(&mut self, now_ms: u64) -> Result<Vec<(ChannelId, MessageId)>, StoreError> {
        let mut removed = Vec::new();
        self.messages.retain(|_key, message| {
            if message.is_expired(now_ms) {
                removed.push((message.channel.clone(), message.id.clone()));
                false
            } else {
                true
            }
        });
        Ok(removed)
    }
}

impl GroupStateStore for MemoryStore {
    fn save_state(&mut self, channel: &ChannelId, blob: &[u8]) -> Result<(), StoreError> {
        self.group_state.insert(channel.0.clone(), blob.to_vec());
        Ok(())
    }

    fn load_state(&self, channel: &ChannelId) -> Result<Vec<u8>, StoreError> {
        self.group_state
            .get(&channel.0)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(channel.clone()))
    }

    fn list_channels(&self) -> Result<Vec<ChannelId>, StoreError> {
        Ok(self
            .group_state
            .keys()
            .map(|k| ChannelId(k.clone()))
            .collect())
    }

    fn delete_state(&mut self, channel: &ChannelId) -> Result<(), StoreError> {
        self.group_state.remove(&channel.0);
        Ok(())
    }
}

impl ChannelPeerStore for MemoryStore {
    fn save_peers(&mut self, channel: &ChannelId, blob: &[u8]) -> Result<(), StoreError> {
        self.channel_peers.insert(channel.0.clone(), blob.to_vec());
        Ok(())
    }

    fn load_peers(&self, channel: &ChannelId) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.channel_peers.get(&channel.0).cloned())
    }

    fn delete_peers(&mut self, channel: &ChannelId) -> Result<(), StoreError> {
        self.channel_peers.remove(&channel.0);
        Ok(())
    }
}

impl RelayMarkStore for MemoryStore {
    fn save_mark(&mut self, channel: &ChannelId, mark: u64) -> Result<(), StoreError> {
        self.relay_marks.insert(channel.0.clone(), mark);
        Ok(())
    }

    fn load_mark(&self, channel: &ChannelId) -> Result<u64, StoreError> {
        Ok(self.relay_marks.get(&channel.0).copied().unwrap_or(0))
    }

    fn list_marks(&self) -> Result<Vec<(ChannelId, u64)>, StoreError> {
        Ok(self
            .relay_marks
            .iter()
            .map(|(k, v)| (ChannelId(k.clone()), *v))
            .collect())
    }

    fn delete_mark(&mut self, channel: &ChannelId) -> Result<(), StoreError> {
        self.relay_marks.remove(&channel.0);
        Ok(())
    }
}

impl ProfileStore for MemoryStore {
    fn upsert_profile(&mut self, record: ProfileRecord) -> Result<(), StoreError> {
        // Last-writer-wins: keep the existing record unless the new one is newer.
        match self.profiles.get(&record.identity.0) {
            Some(current) if record.version <= current.version => {}
            _ => {
                self.profiles.insert(record.identity.0, record);
            }
        }
        Ok(())
    }

    fn get_profile(&self, identity: &IdentityId) -> Result<Option<ProfileRecord>, StoreError> {
        Ok(self.profiles.get(&identity.0).cloned())
    }

    fn list_profiles(&self) -> Result<Vec<ProfileRecord>, StoreError> {
        Ok(self.profiles.values().cloned().collect())
    }
}

#[cfg(test)]
mod tests;
