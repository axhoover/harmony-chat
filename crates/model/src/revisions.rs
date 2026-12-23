//! Edits and deletes of posts, folded from a space's ops.
//!
//! An author edits or deletes one of their own posts by sending a logged
//! [`Content::Edit`] / [`Content::Delete`]. The rules:
//!
//! - an edit or delete only counts when its author is the target post's author (the
//!   engine binds every op's author to its MLS sender, so nobody can revise someone
//!   else's post), and an edit only when the post has text;
//! - of several edits of one post, the one with the greatest [`OrderKey`] wins. One
//!   author's clock only moves forward, so that is always their latest edit;
//! - a delete hides the post, and makes its edits irrelevant;
//! - a [`Content::Moderate`] (a moderator removing someone else's post) hides the
//!   post like a delete, whoever wrote it. The model does not judge permissions:
//!   the engine never stores an op its author was not allowed to send.
//!
//! The engine also erases a deleted post (and its edits) from the local log, in
//! either arrival order, so this fold mainly covers the moment between the two.

use std::collections::{HashMap, HashSet};

use harmony_core_types::{Content, IdentityId, Message, MessageId};

use crate::{is_valid, order_key, post_targets, OrderKey};

/// The winning edit of one post.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditView {
    /// The edit op's own id (its send status is the line's send status).
    pub edit_id: MessageId,
    /// The replacement text.
    pub text: String,
    /// The @-mention ids captured for the replacement text.
    pub mentions: Vec<IdentityId>,
    /// The edit's [`OrderKey`], so a later edit replaces it.
    order: OrderKey,
}

impl EditView {
    pub(crate) fn new(
        edit_id: MessageId,
        text: &str,
        mentions: &[IdentityId],
        order: OrderKey,
    ) -> Self {
        EditView {
            edit_id,
            text: text.to_string(),
            mentions: mentions.to_vec(),
            order,
        }
    }
}

/// Every edit and delete that applies to a space's posts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Revisions {
    /// The winning edit of each edited post.
    pub edits: HashMap<MessageId, EditView>,
    /// The posts their authors deleted, or a moderator removed.
    pub deleted: HashSet<MessageId>,
}

impl Revisions {
    /// Whether `id` was deleted by its author or removed by a moderator.
    pub fn is_deleted(&self, id: &MessageId) -> bool {
        self.deleted.contains(id)
    }

    /// The `(text, mentions)` a person should read for `post`: its winning edit,
    /// else its own text. `None` for an op that is not a post.
    pub fn current_text<'a>(&'a self, post: &'a Message) -> Option<(&'a str, &'a [IdentityId])> {
        match self.edits.get(&post.id) {
            Some(edit) => Some((edit.text.as_str(), edit.mentions.as_slice())),
            None => post.content.text_and_mentions(),
        }
    }
}

/// Fold `ops` (one space's ops, in ANY order) into its [`Revisions`]. Pure and
/// total: an edit or delete whose target is missing, belongs to someone else, or
/// (for an edit) has no text simply folds onto nothing, as does an invalid op.
pub fn fold_revisions(ops: &[Message]) -> Revisions {
    let targets = post_targets(ops);
    let mut out = Revisions::default();
    for op in ops.iter().filter(|op| is_valid(op)) {
        match &op.content {
            Content::Delete { target } => {
                if targets
                    .get(target)
                    .is_some_and(|(author, _)| **author == op.author)
                {
                    out.deleted.insert(target.clone());
                }
            }
            // A moderator's removal: logged only if its sender was allowed to
            // remove `author`'s posts (the engine checks), so it counts against
            // a target `author` really wrote.
            Content::Moderate { target, author } => {
                if targets.get(target).is_some_and(|(by, _)| *by == author) {
                    out.deleted.insert(target.clone());
                }
            }
            Content::Edit {
                target,
                text,
                mentions,
            } => {
                let valid = targets
                    .get(target)
                    .is_some_and(|(author, editable)| **author == op.author && *editable);
                if !valid {
                    continue;
                }
                let order = order_key(op);
                let wins = out
                    .edits
                    .get(target)
                    .is_none_or(|current| order > current.order);
                if wins {
                    out.edits.insert(
                        target.clone(),
                        EditView {
                            edit_id: op.id.clone(),
                            text: text.clone(),
                            mentions: mentions.clone(),
                            order,
                        },
                    );
                }
            }
            _ => {}
        }
    }
    // A deleted post's edits no longer matter.
    out.edits.retain(|id, _| !out.deleted.contains(id));
    out
}

/// The newest post in `list` that `me` can still edit (their own, with text, not
/// deleted), for the Up-arrow shortcut in an empty composer. `list` is in display
/// order, so the newest is the last match.
pub fn last_editable<'a>(
    list: &'a [Message],
    revisions: &Revisions,
    me: &IdentityId,
) -> Option<&'a Message> {
    list.iter().rev().find(|m| {
        &m.author == me && m.content.is_editable() && is_valid(m) && !revisions.is_deleted(&m.id)
    })
}
