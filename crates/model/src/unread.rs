//! Unread and mention counts against a per-space last-read watermark (#74).
//!
//! The watermark is a Lamport `logical` clock the app persists per space: every
//! post by someone else with a greater clock is unread. A tie is already read.

use harmony_core_types::{ChannelId, Content, IdentityId, Message};

use crate::is_valid;

/// Whether `op` is a valid post by someone other than `me` above `last_read`.
fn unread_post(op: &Message, last_read: u64, me: &IdentityId) -> bool {
    &op.author != me
        && op.time.logical > last_read
        && matches!(op.content, Content::Post(_))
        && is_valid(op)
}

/// Count the unread posts in `ops` (any order): valid posts by someone other than
/// `me` whose logical clock is above `last_read`. Reactions, edits, call ops and
/// other kinds never count.
pub fn unread_after(ops: &[Message], last_read: u64, me: &IdentityId) -> u32 {
    let count = ops
        .iter()
        .filter(|op| unread_post(op, last_read, me))
        .count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// Whether `op` is a post whose CAPTURED @-mention list holds `me`. This is the
/// explicit mention list only: a reply to one of `me`'s posts that does not
/// @-mention them is not a mention (DEFERRED.md #89).
pub fn mentions(op: &Message, me: &IdentityId) -> bool {
    op.content
        .post()
        .is_some_and(|post| post.mentions.iter().any(|id| id == me))
}

/// Count the unread posts in `ops` that @-mention `me` ([`mentions`]), so a mention
/// badge clears exactly when the space's watermark passes them.
pub fn mentions_after(ops: &[Message], last_read: u64, me: &IdentityId) -> u32 {
    let count = ops
        .iter()
        .filter(|op| unread_post(op, last_read, me) && mentions(op, me))
        .count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// Whether `op` is a post in `channel`.
fn in_channel(op: &Message, channel: &ChannelId) -> bool {
    op.content
        .post()
        .is_some_and(|post| post.channel == *channel)
}

/// Whether `op` is a reply inside a thread (it shows in its thread, not the feed).
fn in_thread(op: &Message) -> bool {
    op.content.post().is_some_and(|post| post.thread.is_some())
}

/// [`unread_after`] for one channel of the space: unread posts in `channel` against
/// that channel's own watermark. Thread replies do not count (they show in their
/// thread, like Discord's), but a thread reply that @-mentions `me` still counts
/// toward [`mentions_in_channel`].
pub fn unread_in_channel(
    ops: &[Message],
    channel: &ChannelId,
    last_read: u64,
    me: &IdentityId,
) -> u32 {
    let count = ops
        .iter()
        .filter(|op| in_channel(op, channel) && !in_thread(op) && unread_post(op, last_read, me))
        .count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// [`mentions_after`] for one channel of the space.
pub fn mentions_in_channel(
    ops: &[Message],
    channel: &ChannelId,
    last_read: u64,
    me: &IdentityId,
) -> u32 {
    let count = ops
        .iter()
        .filter(|op| in_channel(op, channel) && unread_post(op, last_read, me) && mentions(op, me))
        .count();
    u32::try_from(count).unwrap_or(u32::MAX)
}
