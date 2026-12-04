//! `harmony-model`: what a person sees in a channel, folded from its op log.
//!
//! A channel's log is a set of logged ops ([`Message`]s carrying a [`Content`]).
//! Only [`Content::Post`] is a line a person reads; every other kind folds onto a
//! post (edits, deletes, reactions) or onto channel state (the custom-emoji set,
//! call presence). This crate holds those folds, so the GUI only renders their
//! result and every client folds the same log the same way.
//!
//! **Every fold is a function of the op SET, not of arrival order.** Each rule picks
//! its winner by min or max over [`OrderKey`] `(logical, id)`, a total order every
//! peer agrees on, or walks the ops sorted by it. Catch-up batches, live frames and
//! restarts can therefore hand over the ops in any order, and the result is the same;
//! the permutation tests in `tests.rs` check this for every fold. A new op kind MUST
//! keep this property.
//!
//! **Invalid ops change nothing.** Every fold skips an op that fails the per-kind
//! validation table ([`Content::validate`]), so a misbehaving peer's malformed op is
//! inert on every client. The engine runs the same table before sending.
//!
//! Pure and synchronous: no I/O, no clock, no randomness, no dependency beyond
//! `harmony-core-types`.

use harmony_core_types::{Content, Message, MessageId};

mod calls;
mod emoji;
mod reactions;
mod revisions;
mod unread;

pub use calls::{fold_calls, CallFold, CallLine};
pub use emoji::{emoji_named_in, filter_custom_emoji, fold_custom_emoji, ChannelEmoji, EmojiSet};
pub use reactions::{fold_reactions, ReactionGroup, Reactions};
pub use revisions::{fold_revisions, last_editable, EditView, Revisions};
pub use unread::{mentions, mentions_after, unread_after};

/// The total order every fold uses: the op's Lamport `logical` clock, then its
/// content-addressed id. Every peer computes the same key for the same op.
pub type OrderKey = (u64, [u8; 32]);

/// The [`OrderKey`] of `op`.
pub fn order_key(op: &Message) -> OrderKey {
    (op.time.logical, op.id.0)
}

/// The ops in `ops` that pass the validation table, sorted by [`OrderKey`]. The
/// entry point of every sequential fold, so arrival order never matters.
pub(crate) fn ordered_valid(ops: &[Message]) -> Vec<&Message> {
    let mut out: Vec<&Message> = ops.iter().filter(|op| is_valid(op)).collect();
    out.sort_by_key(|op| order_key(op));
    out
}

/// Whether `op` passes the per-kind validation table. An invalid post renders as an
/// "unsupported message" line; any other invalid op folds onto nothing.
pub fn is_valid(op: &Message) -> bool {
    op.content.validate().is_ok()
}

/// The ids of the valid posts in `ops`, with their authors and whether they can be
/// edited: the targets an edit, delete or reaction may apply to.
pub(crate) fn post_targets(
    ops: &[Message],
) -> std::collections::HashMap<&MessageId, (&harmony_core_types::IdentityId, bool)> {
    ops.iter()
        .filter(|op| matches!(op.content, Content::Post(_)) && is_valid(op))
        .map(|op| (&op.id, (&op.author, op.content.is_editable())))
        .collect()
}

/// Every fold of one channel's ops, computed once for a render.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ChannelModel {
    /// Edits and deletes of posts by their authors.
    pub revisions: Revisions,
    /// Reactions on posts, grouped by emoji.
    pub reactions: Reactions,
    /// The channel's shared custom-emoji set (DEFERRED.md #90).
    pub emoji: EmojiSet,
    /// Call presence: who is in the call, and which ops open or close it.
    pub calls: CallFold,
}

impl ChannelModel {
    /// Fold `ops` (one channel's log, in ANY order) into its model.
    pub fn build(ops: &[Message]) -> Self {
        ChannelModel {
            revisions: fold_revisions(ops),
            reactions: fold_reactions(ops),
            emoji: fold_custom_emoji(ops),
            calls: fold_calls(ops),
        }
    }
}

#[cfg(test)]
mod tests;
