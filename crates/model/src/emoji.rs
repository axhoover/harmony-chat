//! A channel's shared custom-emoji set (DEFERRED.md #90), folded from its
//! [`Content::Emoji`] ops.
//!
//! Walking the valid ops in [`OrderKey`](crate::OrderKey) order:
//! - an `Add` claims its name if the name is free, so the earliest claim wins on
//!   every client;
//! - a `Remove` frees the name only if it comes from the current owner AND names the
//!   same image (a stale remove of an older image never frees a newer claim).

use std::collections::BTreeMap;

use harmony_core_types::{Content, EmojiChange, FileRef, IdentityId, Message, ReactionOp};

use crate::ordered_valid;

/// One emoji in a channel's set: its `:name:`, its image, and the member whose `Add`
/// holds the name (the only member whose `Remove` frees it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelEmoji {
    pub name: String,
    pub image: FileRef,
    pub owner: IdentityId,
}

/// A channel's custom-emoji set, keyed and sorted by name.
pub type EmojiSet = BTreeMap<String, ChannelEmoji>;

/// Fold `ops` (one channel's ops, in ANY order) into its custom-emoji set. Changes
/// that fail validation are ignored, so a malformed or oversize emoji from a
/// misbehaving peer never enters the set.
pub fn fold_custom_emoji(ops: &[Message]) -> EmojiSet {
    fold_emoji_changes(
        ordered_valid(ops)
            .into_iter()
            .filter_map(|op| match &op.content {
                Content::Emoji(change) => Some((change, &op.author)),
                _ => None,
            }),
    )
}

/// Walk valid emoji changes, already in [`OrderKey`](crate::OrderKey) order, into the
/// set. Shared by the batch fold and the incremental model.
pub(crate) fn fold_emoji_changes<'a>(
    changes: impl Iterator<Item = (&'a EmojiChange, &'a IdentityId)>,
) -> EmojiSet {
    let mut set = EmojiSet::new();
    for (change, author) in changes {
        match change.op {
            ReactionOp::Add => {
                set.entry(change.name.clone())
                    .or_insert_with(|| ChannelEmoji {
                        name: change.name.clone(),
                        image: change.image.clone(),
                        owner: author.clone(),
                    });
            }
            ReactionOp::Remove => {
                let held_by_sender = set
                    .get(&change.name)
                    .is_some_and(|held| held.owner == *author && held.image == change.image);
                if held_by_sender {
                    set.remove(&change.name);
                }
            }
        }
    }
    set
}

/// The set's emoji matching a search `query` (case-insensitive), at most `cap`:
/// name-prefix matches first, then other substring matches, each group in name order.
/// An empty query lists the first `cap` by name.
pub fn filter_custom_emoji<'a>(
    set: &'a EmojiSet,
    query: &str,
    cap: usize,
) -> Vec<&'a ChannelEmoji> {
    let q = query.to_lowercase();
    let prefix = set.values().filter(|e| e.name.starts_with(&q));
    let inner = set
        .values()
        .filter(|e| !e.name.starts_with(&q) && e.name.contains(&q));
    prefix.chain(inner).take(cap).collect()
}

/// The set's emoji whose `:name:` appears literally in `text`, in name order. A cheap
/// pre-filter so a feed line carries only the emoji it might render; the markdown pass
/// decides the exact tokens (and skips code).
pub fn emoji_named_in(set: &EmojiSet, text: &str) -> Vec<ChannelEmoji> {
    if !text.contains(':') {
        return Vec::new();
    }
    set.values()
        .filter(|e| text.contains(&format!(":{}:", e.name)))
        .cloned()
        .collect()
}
