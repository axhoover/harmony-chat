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
//!    `harmony-crypto` owns what is inside.
//!
//! The backend is [`redb`] (pure Rust, embedded, transactional); values are
//! serialized with [`postcard`]. The traits live in [`mod@traits`]; the two
//! implementations in [`mod@redb_store`] (durable) and [`mod@memory`] (test fake).

use harmony_core_types::{ChannelId, Content, IdentityId, Message, MessageId, SendTime};
use serde::Deserialize;

mod error;
mod memory;
mod redb_store;
mod traits;

pub use error::StoreError;
pub use memory::MemoryStore;
pub use redb_store::RedbStore;
pub use traits::*;

// === Ordering key ===
//
// redb 4.x has no tuple-key impls, so the message-log key is a hand-built,
// order-preserving byte string:
//
//     [channel_len: u32 BE][channel utf8][logical: u64 BE][message_id: 32 bytes]
//
// Big-endian numerics make lexicographic byte order match numeric order. The
// 4-byte channel length prefix makes each channel's keys a contiguous range, so
// `history` is a single prefix range scan — correct even if a channel name
// happens to contain arbitrary bytes. Both store impls share this key.

pub(crate) fn message_key(channel: &str, logical: u64, id: &[u8; 32]) -> Vec<u8> {
    let chan = channel.as_bytes();
    let mut key = Vec::with_capacity(4 + chan.len() + 8 + 32);
    key.extend_from_slice(&(chan.len() as u32).to_be_bytes());
    key.extend_from_slice(chan);
    key.extend_from_slice(&logical.to_be_bytes());
    key.extend_from_slice(id);
    key
}

/// Inclusive `[lo, hi]` byte-key bounds covering exactly `channel`'s messages.
pub(crate) fn channel_bounds(channel: &str) -> (Vec<u8>, Vec<u8>) {
    (
        message_key(channel, u64::MIN, &[0x00; 32]),
        message_key(channel, u64::MAX, &[0xFF; 32]),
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
/// [channel_len: u32 BE][channel utf8][epoch: u64 BE][kid: u64 BE]
/// ```
///
/// Same hand-built, channel-length-prefixed scheme as [`message_key`] (redb 4.x has
/// no tuple-key impls). The length prefix keeps each channel's keys unambiguous even
/// if a channel name contains arbitrary bytes; epoch+kid are big-endian only for a
/// stable, total byte order (no range scan relies on it). Shared by both store impls.
pub(crate) fn media_counter_key(channel: &str, epoch: u64, kid: u64) -> Vec<u8> {
    let chan = channel.as_bytes();
    let mut key = Vec::with_capacity(4 + chan.len() + 8 + 8);
    key.extend_from_slice(&(chan.len() as u32).to_be_bytes());
    key.extend_from_slice(chan);
    key.extend_from_slice(&epoch.to_be_bytes());
    key.extend_from_slice(&kid.to_be_bytes());
    key
}

// === Stored-message decode + legacy migration ===
//
// `Message` gained a trailing `lifetime_ms` field. Postcard is a sequential,
// non-self-describing format, so a row written before the field lacks it and a
// straight `Message` decode hits EOF. We try the CURRENT layout first (which
// consumes the trailing field for new rows) and fall back to the PRE-LIFETIME
// layout (`LegacyMessage`), defaulting `lifetime_ms` to `None` (keep forever).
// The order is what makes this unambiguous; never the reverse.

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
pub(crate) fn decode_message(bytes: &[u8]) -> Result<Message, StoreError> {
    match postcard::from_bytes::<Message>(bytes) {
        Ok(message) => Ok(message),
        Err(_) => {
            let legacy: LegacyMessage =
                postcard::from_bytes(bytes).map_err(error::serialization)?;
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

#[cfg(test)]
mod tests;
