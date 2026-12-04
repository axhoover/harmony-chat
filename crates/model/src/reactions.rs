//! Reactions on posts, folded from a channel's ops.
//!
//! A [`Content::Reaction`] says that its author (the reactor) added or removed one
//! emoji on one post. Each `(post, emoji, reactor)` key has a single writer, the
//! reactor, so the rule is simple: the op with the greatest [`OrderKey`] per key wins,
//! and the reactor is in the group when that op is an `Add`. Groups are ordered by
//! the earliest winning `Add` among their reactors, and reactors within a group by
//! their own winning op, so the chips render in the same order on every client.

use std::collections::{BTreeMap, HashMap};

use harmony_core_types::{Content, EmojiRef, IdentityId, Message, MessageId, ReactionOp};

use crate::incremental::reaction_groups;
use crate::{is_valid, order_key, post_targets, OrderKey};

/// One emoji on one post and the members who currently react with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReactionGroup {
    /// The emoji (a custom one carries its own name and image).
    pub emoji: EmojiRef,
    /// The reactors, in the order of their winning `Add`.
    pub reactors: Vec<IdentityId>,
}

/// Every post's reaction groups, keyed by post id. A post without reactions has no
/// entry; a group never has zero reactors.
pub type Reactions = HashMap<MessageId, Vec<ReactionGroup>>;

/// Fold `ops` (one channel's ops, in ANY order) into its [`Reactions`]. A reaction
/// on a missing or non-post target, or an invalid one (for example a custom emoji
/// that fails validation), folds onto nothing.
pub fn fold_reactions(ops: &[Message]) -> Reactions {
    let targets = post_targets(ops);
    let mut by_target: HashMap<&MessageId, BTreeMap<OrderKey, (EmojiRef, IdentityId, ReactionOp)>> =
        HashMap::new();
    for op in ops.iter().filter(|op| is_valid(op)) {
        let Content::Reaction(reaction) = &op.content else {
            continue;
        };
        if !targets.contains_key(&reaction.target) {
            continue;
        }
        by_target.entry(&reaction.target).or_default().insert(
            order_key(op),
            (reaction.emoji.clone(), op.author.clone(), reaction.op),
        );
    }
    by_target
        .into_iter()
        .map(|(target, reactions)| (target.clone(), reaction_groups(&reactions)))
        .filter(|(_, groups)| !groups.is_empty())
        .collect()
}
