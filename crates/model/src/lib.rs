//! `harmony-model`: what a person sees in a space, folded from its op log.
//!
//! A space's log is a set of logged ops ([`Message`]s carrying a [`Content`]).
//! Only [`Content::Post`] is a line a person reads; every other kind folds onto a
//! post (edits, deletes, reactions) or onto space state (the channel list, the
//! custom-emoji set, call presence, who left). This crate holds those folds, so the GUI only renders their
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
mod channels;
mod community;
mod departures;
mod emoji;
mod incremental;
mod joins;
mod personal;
mod policy;
mod reactions;
mod revisions;
mod search;
mod unread;

pub use calls::{fold_calls, CallFold, CallLine};
pub use channels::{fold_channels, ChannelList, ChannelView, PrivateLink};
pub use community::{
    fold_pins, fold_polls, fold_threads, PinView, Pins, PollTally, Polls, ThreadView, Threads,
};
pub use departures::{fold_departures, Departures};
pub use emoji::{emoji_named_in, filter_custom_emoji, fold_custom_emoji, EmojiSet, SpaceEmoji};
pub use incremental::{Delta, SpaceModel};
pub use joins::{fold_join_requests, JoinRequestView, JoinRequests};
pub use personal::{
    fold_personal, is_setting, personal_order_key, PersonalOrderKey, PersonalState,
};
pub use policy::{fold_policy, SpacePolicy};
pub use reactions::{fold_reactions, ReactionGroup, Reactions};
pub use revisions::{fold_revisions, last_editable, EditView, Revisions};
pub use search::{parse_query, search, Has, ParsedQuery, SearchQuery};
pub use unread::{mentions, mentions_after, mentions_in_channel, unread_after, unread_in_channel};

/// The total order every fold uses: the op's Lamport `logical` clock, then its
/// content-addressed id. Every peer computes the same key for the same op.
pub type OrderKey = (u64, [u8; 32]);

/// The [`OrderKey`] of `op`.
pub fn order_key(op: &Message) -> OrderKey {
    (op.time.logical, op.id.0)
}

/// The order of CALL ops ([`Content::Call`]): the author's wall clock first, then
/// the [`OrderKey`]. Total and the same on every device, so the call fold stays
/// order-independent.
///
/// Why not the Lamport [`OrderKey`] alone: one account is in at most one call, on
/// one device, and its devices take turns by their call ops. A device that was
/// away (an iPhone reopened, a laptop back from sleep) holds a stale Lamport clock
/// until it catches up, so its new join was ordered BEFORE the leave its sibling
/// logged minutes earlier, and every other member saw the account out of the call
/// until the device caught up and joined again (Alex, 2026-12-29). The devices of
/// one person act one after another in real time, which the wall clock orders. A
/// sender stamps a call op after every call op of its account it holds
/// (`Engine::send_op`), so an op it has seen never sorts after its own; a wrong
/// clock moves only its own account's call ops.
pub type CallOrderKey = (u64, u64, [u8; 32]);

/// The [`CallOrderKey`] of `op`.
pub fn call_order_key(op: &Message) -> CallOrderKey {
    (op.time.wall_clock_ms, op.time.logical, op.id.0)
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

#[cfg(test)]
mod tests;
