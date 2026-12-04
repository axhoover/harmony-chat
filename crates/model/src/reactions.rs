//! Reactions on posts, folded from a channel's ops.
//!
//! A [`Content::Reaction`] says that its author (the reactor) added or removed one
//! emoji on one post. Each `(post, emoji, reactor)` key has a single writer, the
//! reactor, so the rule is simple: the op with the greatest [`OrderKey`] per key wins,
//! and the reactor is in the group when that op is an `Add`. Groups are ordered by
//! the earliest winning `Add` among their reactors, and reactors within a group by
//! their own winning op, so the chips render in the same order on every client.

use std::collections::HashMap;

use harmony_core_types::{Content, EmojiRef, IdentityId, Message, MessageId, ReactionOp};

use crate::{is_valid, order_key, post_targets, OrderKey};

/// One emoji on one post and the members who currently react with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReactionGroup {
    /// The emoji (a custom one carries its own name and image).
    pub emoji: EmojiRef,
    /// The reactors, in the order of their winning `Add`.
    pub reactors: Vec<IdentityId>,
}

/// One emoji's current reactors on one post, each with the order of its winning op.
type Reactors<'a> = Vec<(OrderKey, &'a IdentityId)>;

/// Every post's reaction groups, keyed by post id. A post without reactions has no
/// entry; a group never has zero reactors.
pub type Reactions = HashMap<MessageId, Vec<ReactionGroup>>;

/// Fold `ops` (one channel's ops, in ANY order) into its [`Reactions`]. A reaction
/// on a missing or non-post target, or an invalid one (for example a custom emoji
/// that fails validation), folds onto nothing.
pub fn fold_reactions(ops: &[Message]) -> Reactions {
    let targets = post_targets(ops);
    // The winning op per (post, emoji, reactor) key.
    let mut latest: HashMap<(&MessageId, &EmojiRef, &IdentityId), (OrderKey, ReactionOp)> =
        HashMap::new();
    for op in ops.iter().filter(|op| is_valid(op)) {
        let Content::Reaction(reaction) = &op.content else {
            continue;
        };
        if !targets.contains_key(&reaction.target) {
            continue;
        }
        let order = order_key(op);
        let key = (&reaction.target, &reaction.emoji, &op.author);
        let wins = latest.get(&key).is_none_or(|(current, _)| order > *current);
        if wins {
            latest.insert(key, (order, reaction.op));
        }
    }

    // Per post: per emoji, the reactors whose winning op is an Add, with its order.
    let mut by_post: HashMap<&MessageId, HashMap<&EmojiRef, Reactors<'_>>> = HashMap::new();
    for ((target, emoji, reactor), (order, op)) in latest {
        if op == ReactionOp::Add {
            by_post
                .entry(target)
                .or_default()
                .entry(emoji)
                .or_default()
                .push((order, reactor));
        }
    }

    let mut out = Reactions::new();
    for (target, emojis) in by_post {
        let mut groups: Vec<(OrderKey, ReactionGroup)> = emojis
            .into_iter()
            .map(|(emoji, mut reactors)| {
                reactors.sort();
                let first = reactors
                    .first()
                    .map(|(order, _)| *order)
                    .unwrap_or_default();
                let group = ReactionGroup {
                    emoji: emoji.clone(),
                    reactors: reactors.into_iter().map(|(_, r)| r.clone()).collect(),
                };
                (first, group)
            })
            .collect();
        groups.sort_by_key(|(first, _)| *first);
        out.insert(
            target.clone(),
            groups.into_iter().map(|(_, group)| group).collect(),
        );
    }
    out
}
