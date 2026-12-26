//! Local persistence: the message log + MLS group state, durable and ordered.
//!
//! Two things are persisted, both fully offline (no iroh, no relay logic):
//!
//! 1. **Message log** — an append-only log of decrypted [`Message`]s. Render
//!    order is a *total* order over `(logical timestamp, MessageId bytes)`:
//!    Lamport timestamps can tie across peers, so the content-addressed
//!    [`MessageId`] is the deterministic tiebreak. `append` is idempotent
//!    (store-and-forward redelivers), and the order survives restart. Six
//!    secondary indexes ride along in the same transactions: by id, by target
//!    (the edits, deletes and reactions of a message), by expiry, the
//!    referenced blobs (for blob GC), the feed lines of each channel (so a view
//!    loads one window of a channel, not the whole space) and the space-wide ops
//!    every view needs (channel list, custom emoji, calls).
//!
//! 2. **MLS group state** — each space's OpenMLS storage entries, one row per
//!    opaque `(key, value)` pair, so a ratchet step rewrites only the entry it
//!    changed. This crate treats them as bytes and **does not depend on
//!    `openmls`**; `harmony-crypto` owns what is inside.
//!
//! The backend is [`redb`] (pure Rust, embedded, transactional); values are
//! serialized with [`postcard`]. The traits live in [`mod@traits`]; the two
//! implementations in [`mod@redb_store`] (durable) and [`mod@memory`] (test fake).

use harmony_core_types::{ChannelId, Content, Message};

mod error;
mod memory;
mod redb_store;
mod traits;

pub use error::StoreError;
pub use memory::MemoryStore;
pub use redb_store::{RedbStore, SCHEMA_VERSION};
pub use traits::*;

// === Ordering key ===
//
// redb 4.x has no tuple-key impls, so the message-log key is a hand-built,
// order-preserving byte string:
//
//     [space_len: u32 BE][space id][logical: u64 BE][message_id: 32 bytes]
//
// Big-endian numerics make lexicographic byte order match numeric order. The
// 4-byte space length prefix makes each space's keys a contiguous range, so
// `history` is a single prefix range scan — correct even if a space name
// happens to contain arbitrary bytes. Both store impls share this key.

pub(crate) fn message_key(space: &[u8], logical: u64, id: &[u8; 32]) -> Vec<u8> {
    let mut key = space_prefix(space, 8 + 32);
    key.extend_from_slice(&logical.to_be_bytes());
    key.extend_from_slice(id);
    key
}

/// `[space_len: u32 BE][space utf8]`, with room for `extra` more bytes: the
/// shared prefix of every per-space key, so each space's keys form one
/// contiguous range whatever bytes the space name holds.
pub(crate) fn space_prefix(space: &[u8], extra: usize) -> Vec<u8> {
    let chan = space;
    let mut key = Vec::with_capacity(4 + chan.len() + extra);
    key.extend_from_slice(&(chan.len() as u32).to_be_bytes());
    key.extend_from_slice(chan);
    key
}

/// Key of the redb id index: `space_prefix ‖ message_id`, valued by the message's
/// logical clock, so a lookup by id rebuilds the [`message_key`] without a scan.
pub(crate) fn id_index_key(space: &[u8], id: &[u8; 32]) -> Vec<u8> {
    let mut key = space_prefix(space, 32);
    key.extend_from_slice(id);
    key
}

/// Key of the redb targets index: `space_prefix ‖ target_id ‖ message_id`, one
/// entry per op that revises or reacts to `target_id` (see
/// [`Content::target`](harmony_core_types::Content::target)). A prefix range scan
/// over `space_prefix ‖ target_id` lists the target's dependants.
pub(crate) fn target_index_key(space: &[u8], target: &[u8; 32], id: &[u8; 32]) -> Vec<u8> {
    let mut key = space_prefix(space, 64);
    key.extend_from_slice(target);
    key.extend_from_slice(id);
    key
}

/// Key of the redb blob-reference index: `space_prefix ‖ blob_hash`, valued by
/// how many stored messages of the space reference that blob.
pub(crate) fn blob_ref_key(space: &[u8], hash: &[u8; 32]) -> Vec<u8> {
    let mut key = space_prefix(space, 32);
    key.extend_from_slice(hash);
    key
}

/// The channel whose feed shows `content` as a line of its own, or `None` for an
/// op that folds onto something else. A post shows in its channel; a call line
/// shows in the channel whose call it names; an unsupported placeholder shows in
/// `#general`. The channel-lines index
/// (and the windowed reads built on it) uses this, so a window of a channel is
/// exactly what that channel's feed renders. A thread reply is a post of its
/// root's channel, so it pages in with that channel (the feed hides it; the
/// thread panel shows it); a vote, like a reaction, loads with the poll it targets.
pub fn feed_channel(content: &Content) -> Option<ChannelId> {
    match content {
        Content::Post(post) => Some(post.channel),
        // A call line shows in the channel whose call it is about.
        Content::Call(event) => Some(event.channel()),
        Content::Leave | Content::Unknown { .. } => Some(ChannelId::GENERAL),
        Content::Edit { .. }
        | Content::Delete { .. }
        | Content::Reaction(_)
        | Content::Emoji(_)
        | Content::Channel(_)
        | Content::Pin(_)
        | Content::Vote(_)
        | Content::Policy(_)
        | Content::Admission(_)
        | Content::Personal(_)
        | Content::Moderate { .. } => None,
    }
}

/// Whether `content` is a SPACE-WIDE op that every view of the space folds
/// whatever window it shows: the channel list, the custom-emoji set, call
/// presence, pins, the space's policy (history sharing) and join requests. These are
/// few next to posts, so they are always loaded whole.
pub fn is_space_meta(content: &Content) -> bool {
    match content {
        // Join requests and their answers (DEFERRED.md #117) are folded space-wide
        // (the invite dialog's waiting list), so they load whole like the rest.
        Content::Channel(_)
        | Content::Emoji(_)
        | Content::Call(_)
        | Content::Pin(_)
        | Content::Policy(_)
        | Content::Admission(_)
        // A person's own entries (their note to self): few, read whole.
        | Content::Personal(_) => true,
        Content::Post(_)
        | Content::Vote(_)
        | Content::Edit { .. }
        | Content::Delete { .. }
        | Content::Reaction(_)
        | Content::Moderate { .. }
        | Content::Leave
        | Content::Unknown { .. } => false,
    }
}

/// Key of the redb channel-lines index: `space_prefix ‖ channel ‖ logical BE ‖
/// message_id`, one entry per message [`feed_channel`] places in a feed. A range
/// scan over `space_prefix ‖ channel` lists that channel's lines in `(logical, id)`
/// order, newest last.
pub(crate) fn line_index_key(
    space: &[u8],
    channel: &ChannelId,
    logical: u64,
    id: &[u8; 32],
) -> Vec<u8> {
    let mut key = space_prefix(space, 32 + 8 + 32);
    key.extend_from_slice(&channel.0);
    key.extend_from_slice(&logical.to_be_bytes());
    key.extend_from_slice(id);
    key
}

/// Key of one OpenMLS storage entry of a space's group state:
/// `space_prefix ‖ openmls_key`. A prefix range scan over [`space_prefix`]
/// lists the space's whole state.
pub(crate) fn group_entry_key(space: &[u8], entry: &[u8]) -> Vec<u8> {
    let mut key = space_prefix(space, entry.len());
    key.extend_from_slice(entry);
    key
}

/// The distinct blob hashes `message` references, in byte order: each blob counts
/// once per message in the blob-reference index, however often it appears.
pub(crate) fn message_blob_hashes(message: &Message) -> std::collections::BTreeSet<[u8; 32]> {
    message
        .content
        .file_refs()
        .into_iter()
        .map(|file| file.hash)
        .collect()
}

/// Inclusive `[lo, hi]` byte-key bounds covering exactly `space`'s messages.
pub(crate) fn space_bounds(space: &[u8]) -> (Vec<u8>, Vec<u8>) {
    (
        message_key(space, u64::MIN, &[0x00; 32]),
        message_key(space, u64::MAX, &[0xFF; 32]),
    )
}

/// Length of the big-endian `expires_at_ms` prefix on an [`expiry_index_key`].
pub(crate) const EXPIRY_PREFIX_LEN: usize = 8;

/// Secondary-index key for the redb expiry index (auto-delete sweep, #33):
///
/// ```text
/// [expires_at_ms: u64 BE][the message's MESSAGES key bytes]
/// ```
///
/// The big-endian expiry prefix makes redb's ordered keys sort by expiry time, so
/// the sweep is a bounded range scan (`..(now+1) BE`) instead of a full MESSAGES
/// scan. The trailing [`message_key`] bytes both make the index key unique and let
/// the sweep recover (and delete) the exact MESSAGES row — its suffix after the
/// 8-byte prefix IS that row's key. redb-only; the memory fake keeps a simple scan.
pub(crate) fn expiry_index_key(expires_at_ms: u64, message_key: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(EXPIRY_PREFIX_LEN + message_key.len());
    key.extend_from_slice(&expires_at_ms.to_be_bytes());
    key.extend_from_slice(message_key);
    key
}

/// Composite key for the media send-counter reservation table:
///
/// ```text
/// [space_len: u32 BE][space id][epoch: u64 BE][kid: u64 BE]
/// ```
///
/// Same hand-built, space-length-prefixed scheme as [`message_key`] (redb 4.x has
/// no tuple-key impls). The length prefix keeps each space's keys unambiguous even
/// if a space name contains arbitrary bytes; epoch+kid are big-endian only for a
/// stable, total byte order (no range scan relies on it). Shared by both store impls.
pub(crate) fn media_counter_key(space: &[u8], epoch: u64, kid: u64) -> Vec<u8> {
    let chan = space;
    let mut key = Vec::with_capacity(4 + chan.len() + 8 + 8);
    key.extend_from_slice(&(chan.len() as u32).to_be_bytes());
    key.extend_from_slice(chan);
    key.extend_from_slice(&epoch.to_be_bytes());
    key.extend_from_slice(&kid.to_be_bytes());
    key
}

/// Decode a stored message value. A row that does not decode is a typed error.
/// The [`MembershipStore`] row key: `[slot tag][space utf8]`, so one slot's rows
/// are a contiguous range in space-name order.
/// Key of an op link: `space ‖ device ‖ seq BE`, so one space's links are one
/// contiguous range.
pub(crate) fn op_link_key(space: &[u8; 32], device: &[u8; 16], seq: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(32 + 16 + 8);
    key.extend_from_slice(space);
    key.extend_from_slice(device);
    key.extend_from_slice(&seq.to_be_bytes());
    key
}

/// The epoch of a [`fork_point_key`].
pub(crate) fn fork_point_epoch(key: &[u8]) -> Option<u64> {
    key.get(32..40)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(u64::from_be_bytes)
}

/// `space ‖ epoch BE`: a fork point's key, so one space's points sort by epoch.
pub(crate) fn fork_point_key(space: &[u8; 32], epoch: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(32 + 8);
    key.extend_from_slice(space);
    key.extend_from_slice(&epoch.to_be_bytes());
    key
}

pub(crate) fn sent_op_key(space: &[u8; 32], seq: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(32 + 8);
    key.extend_from_slice(space);
    key.extend_from_slice(&seq.to_be_bytes());
    key
}

/// The sequence number of a [`sent_op_key`].
pub(crate) fn sent_op_seq(key: &[u8]) -> Option<u64> {
    let tail: [u8; 8] = key.get(32..40)?.try_into().ok()?;
    Some(u64::from_be_bytes(tail))
}

pub(crate) fn op_number_key(space: &[u8; 32], message: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(64);
    key.extend_from_slice(space);
    key.extend_from_slice(message);
    key
}

pub(crate) fn op_number_value(device: &harmony_core_types::DeviceId, seq: u64) -> [u8; 24] {
    let mut value = [0u8; 24];
    value[..16].copy_from_slice(&device.0);
    value[16..].copy_from_slice(&seq.to_be_bytes());
    value
}

pub(crate) fn parse_op_number(value: &[u8]) -> Option<(harmony_core_types::DeviceId, u64)> {
    let device: [u8; 16] = value.get(..16)?.try_into().ok()?;
    let seq: [u8; 8] = value.get(16..24)?.try_into().ok()?;
    Some((
        harmony_core_types::DeviceId(device),
        u64::from_be_bytes(seq),
    ))
}

pub(crate) fn membership_key(slot: MembershipSlot, space: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + space.len());
    key.push(slot.tag());
    key.extend_from_slice(space);
    key
}

/// Split a [`membership_key`] back into its space id (the slot tag is the
/// caller's range). A key of any other length is corruption.
pub(crate) fn membership_space(key: &[u8]) -> Result<harmony_core_types::SpaceId, StoreError> {
    key.get(1..)
        .and_then(|id| <[u8; 32]>::try_from(id).ok())
        .map(harmony_core_types::SpaceId)
        .ok_or_else(|| StoreError::Corrupt("membership row key is not a space id".into()))
}

/// The key of a space in the string-keyed tables (groups, pending commits, relay
/// cursors, peers, topic keys): its id in hex.
pub(crate) fn space_str(space: &harmony_core_types::SpaceId) -> String {
    space.to_hex()
}

/// Parse a [`space_str`] key back; anything else is corruption.
pub(crate) fn space_from_str(key: &str) -> Result<harmony_core_types::SpaceId, StoreError> {
    harmony_core_types::SpaceId::from_hex(key)
        .ok_or_else(|| StoreError::Corrupt("space key is not a space id".into()))
}

pub(crate) fn decode_message(bytes: &[u8]) -> Result<Message, StoreError> {
    postcard::from_bytes::<Message>(bytes).map_err(error::serialization)
}

#[cfg(test)]
mod tests;
