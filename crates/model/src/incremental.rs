//! The incremental [`SpaceModel`]: apply or erase ONE op and recompute only what
//! it touches.
//!
//! The model keeps a small index of the space's valid ops by what they fold onto:
//! the posts, and per target post the edits, deletes and reactions that name it,
//! plus the (rare) custom-emoji, call and leave ops. Applying an op updates its index entry
//! and recomputes only its target post (or the emoji set, or the call state), from
//! that target's own ops. The result is exactly the batch folds' result over the same
//! op SET, whatever order the ops were applied or erased in; `tests.rs` checks this
//! against `fold_revisions` / `fold_reactions` / `fold_custom_emoji` / `fold_calls`,
//! which stay as the reference implementation.

use std::collections::{BTreeMap, HashMap};

use harmony_core_types::{
    CallEvent, ChannelChange, Content, EmojiChange, EmojiRef, IdentityId, Message, MessageId,
    ReactionOp,
};

use crate::calls::{fold_call_events, CallFold};
use crate::channels::{fold_channel_changes, ChannelList};
use crate::departures::Departures;
use crate::emoji::{fold_emoji_changes, EmojiSet};
use crate::reactions::{ReactionGroup, Reactions};
use crate::revisions::{EditView, Revisions};
use crate::{is_valid, order_key, OrderKey};

/// What one [`SpaceModel::apply`] or [`SpaceModel::erase`] changed, so a view can
/// refresh only that.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Delta {
    /// A post was added.
    PostInserted(MessageId),
    /// A post's edit, delete or reactions changed.
    PostChanged(MessageId),
    /// A post was erased from the log.
    PostRemoved(MessageId),
    /// The space's custom-emoji set changed.
    EmojiSetChanged,
    /// The call state (participants or call lines) changed.
    CallsChanged,
    /// The space's channel list (a channel created, renamed or deleted) changed.
    ChannelsChanged,
    /// A "left the space" line was added or erased (DEFERRED.md #35).
    DeparturesChanged,
    /// The pending requests to join changed (DEFERRED.md #117).
    JoinRequestsChanged,
}

/// Where an indexed op folds, so it can be found again on erase.
#[derive(Clone, Debug)]
enum Slot {
    Post,
    Edit(MessageId),
    Delete(MessageId),
    Reaction(MessageId),
    Emoji,
    Call,
    Channel,
    Leave,
    Admission,
}

#[derive(Clone, Debug)]
struct PostInfo {
    author: IdentityId,
    editable: bool,
}

#[derive(Clone, Debug)]
struct EditOp {
    id: MessageId,
    author: IdentityId,
    text: String,
    mentions: Vec<IdentityId>,
}

/// The ops that name one post as their target, each keyed by its [`OrderKey`].
#[derive(Clone, Debug, Default)]
struct TargetOps {
    edits: BTreeMap<OrderKey, EditOp>,
    /// `None` marks a moderator's removal, which counts whoever wrote the post.
    deletes: BTreeMap<OrderKey, Option<IdentityId>>,
    reactions: BTreeMap<OrderKey, (EmojiRef, IdentityId, ReactionOp)>,
}

impl TargetOps {
    fn is_empty(&self) -> bool {
        self.edits.is_empty() && self.deletes.is_empty() && self.reactions.is_empty()
    }
}

/// Every fold of one space's ops: the views a render reads, plus the index that
/// keeps them current one op at a time.
#[derive(Clone, Debug, Default)]
pub struct SpaceModel {
    /// Edits and deletes of posts by their authors.
    pub revisions: Revisions,
    /// Reactions on posts, grouped by emoji.
    pub reactions: Reactions,
    /// The space's shared custom-emoji set (DEFERRED.md #90).
    pub emoji: EmojiSet,
    /// Call presence: who is in the call, and which ops open or close it.
    pub calls: CallFold,
    /// The space's channels, `#general` first.
    pub channels: ChannelList,
    /// Who left the space, by their `Leave` op.
    pub departures: Departures,
    /// Pending requests to join (DEFERRED.md #117).
    pub join_requests: crate::JoinRequests,
    index: HashMap<MessageId, (OrderKey, Slot)>,
    posts: HashMap<MessageId, PostInfo>,
    targets: HashMap<MessageId, TargetOps>,
    emoji_ops: BTreeMap<OrderKey, (EmojiChange, IdentityId)>,
    call_ops: BTreeMap<OrderKey, (MessageId, IdentityId, CallEvent)>,
    channel_ops: BTreeMap<OrderKey, (MessageId, IdentityId, ChannelChange)>,
    admission_ops: BTreeMap<OrderKey, (MessageId, IdentityId, harmony_core_types::AdmissionOp)>,
}

/// Two models are equal when they SHOW the same thing: the index is bookkeeping.
impl PartialEq for SpaceModel {
    fn eq(&self, other: &Self) -> bool {
        self.revisions == other.revisions
            && self.reactions == other.reactions
            && self.emoji == other.emoji
            && self.calls == other.calls
            && self.channels == other.channels
            && self.departures == other.departures
            && self.join_requests == other.join_requests
    }
}

impl SpaceModel {
    /// Fold `ops` (one space's log, in ANY order) into its model.
    pub fn build(ops: &[Message]) -> Self {
        let mut model = SpaceModel::default();
        for op in ops {
            model.apply(op);
        }
        model
    }

    /// Fold one more op in. Idempotent per op id: applying an op the model already
    /// holds changes nothing. An invalid op, or a kind with nothing to fold, is
    /// ignored.
    pub fn apply(&mut self, op: &Message) -> Vec<Delta> {
        if self.index.contains_key(&op.id) || !is_valid(op) {
            return Vec::new();
        }
        let key = order_key(op);
        let slot = match &op.content {
            Content::Post(_) => {
                self.posts.insert(
                    op.id.clone(),
                    PostInfo {
                        author: op.author.clone(),
                        editable: op.content.is_editable(),
                    },
                );
                Slot::Post
            }
            Content::Edit {
                target,
                text,
                mentions,
            } => {
                self.targets
                    .entry(target.clone())
                    .or_default()
                    .edits
                    .insert(
                        key,
                        EditOp {
                            id: op.id.clone(),
                            author: op.author.clone(),
                            text: text.clone(),
                            mentions: mentions.clone(),
                        },
                    );
                Slot::Edit(target.clone())
            }
            Content::Delete { target } => {
                self.targets
                    .entry(target.clone())
                    .or_default()
                    .deletes
                    .insert(key, Some(op.author.clone()));
                Slot::Delete(target.clone())
            }
            Content::Moderate { target } => {
                self.targets
                    .entry(target.clone())
                    .or_default()
                    .deletes
                    .insert(key, None);
                Slot::Delete(target.clone())
            }
            Content::Reaction(reaction) => {
                self.targets
                    .entry(reaction.target.clone())
                    .or_default()
                    .reactions
                    .insert(
                        key,
                        (reaction.emoji.clone(), op.author.clone(), reaction.op),
                    );
                Slot::Reaction(reaction.target.clone())
            }
            Content::Emoji(change) => {
                self.emoji_ops
                    .insert(key, (change.clone(), op.author.clone()));
                Slot::Emoji
            }
            Content::Call(event) => {
                self.call_ops
                    .insert(key, (op.id.clone(), op.author.clone(), *event));
                Slot::Call
            }
            Content::Channel(change) => {
                self.channel_ops
                    .insert(key, (op.id.clone(), op.author.clone(), change.clone()));
                Slot::Channel
            }
            Content::Leave => {
                self.departures
                    .lines
                    .insert(op.id.clone(), op.author.clone());
                Slot::Leave
            }
            Content::Admission(admission) => {
                self.admission_ops
                    .insert(key, (op.id.clone(), op.author.clone(), admission.clone()));
                Slot::Admission
            }
            Content::Unknown { .. } => return Vec::new(),
        };
        self.index.insert(op.id.clone(), (key, slot.clone()));
        self.refresh(&slot, &op.id, true)
    }

    /// Take an op back out (it expired, or the engine erased it after a delete).
    /// Erasing an op the model does not hold changes nothing.
    pub fn erase(&mut self, id: &MessageId) -> Vec<Delta> {
        let Some((key, slot)) = self.index.remove(id) else {
            return Vec::new();
        };
        match &slot {
            Slot::Post => {
                self.posts.remove(id);
            }
            Slot::Edit(target) | Slot::Delete(target) | Slot::Reaction(target) => {
                if let Some(ops) = self.targets.get_mut(target) {
                    ops.edits.remove(&key);
                    ops.deletes.remove(&key);
                    ops.reactions.remove(&key);
                    if ops.is_empty() {
                        self.targets.remove(target);
                    }
                }
            }
            Slot::Emoji => {
                self.emoji_ops.remove(&key);
            }
            Slot::Call => {
                self.call_ops.remove(&key);
            }
            Slot::Channel => {
                self.channel_ops.remove(&key);
            }
            Slot::Leave => {
                self.departures.lines.remove(id);
            }
            Slot::Admission => {
                self.admission_ops.remove(&key);
            }
        }
        self.refresh(&slot, id, false)
    }

    /// Recompute what `slot` folds onto and report what changed.
    fn refresh(&mut self, slot: &Slot, id: &MessageId, inserted: bool) -> Vec<Delta> {
        match slot {
            Slot::Post => {
                self.recompute_target(id);
                vec![if inserted {
                    Delta::PostInserted(id.clone())
                } else {
                    Delta::PostRemoved(id.clone())
                }]
            }
            Slot::Edit(target) | Slot::Delete(target) | Slot::Reaction(target) => {
                if self.recompute_target(target) {
                    vec![Delta::PostChanged(target.clone())]
                } else {
                    Vec::new()
                }
            }
            Slot::Emoji => {
                let next = self.fold_emoji();
                if next == self.emoji {
                    Vec::new()
                } else {
                    self.emoji = next;
                    vec![Delta::EmojiSetChanged]
                }
            }
            Slot::Call => {
                let next = self.fold_calls();
                if next == self.calls {
                    Vec::new()
                } else {
                    self.calls = next;
                    vec![Delta::CallsChanged]
                }
            }
            Slot::Channel => {
                let next = fold_channel_changes(
                    self.channel_ops
                        .iter()
                        .map(|(order, (id, author, change))| (*order, id, author, change)),
                );
                if next == self.channels {
                    Vec::new()
                } else {
                    self.channels = next;
                    vec![Delta::ChannelsChanged]
                }
            }
            Slot::Leave => vec![Delta::DeparturesChanged],
            Slot::Admission => {
                let next = crate::joins::fold_admission_ops(
                    self.admission_ops
                        .iter()
                        .map(|(order, (id, author, op))| (*order, id, author, op)),
                );
                if next == self.join_requests {
                    Vec::new()
                } else {
                    self.join_requests = next;
                    vec![Delta::JoinRequestsChanged]
                }
            }
        }
    }

    /// Recompute one post's edit, delete and reactions from the ops that target it,
    /// under the same rules as the batch folds. Returns whether anything changed.
    fn recompute_target(&mut self, target: &MessageId) -> bool {
        let (edit, deleted, groups) = match (self.posts.get(target), self.targets.get(target)) {
            (Some(post), Some(ops)) => {
                let deleted = ops
                    .deletes
                    .values()
                    .any(|author| author.as_ref().is_none_or(|a| *a == post.author));
                let edit = if deleted || !post.editable {
                    None
                } else {
                    ops.edits
                        .iter()
                        .rev()
                        .find(|(_, e)| e.author == post.author)
                        .map(|(order, e)| EditView::new(e.id.clone(), &e.text, &e.mentions, *order))
                };
                (edit, deleted, reaction_groups(&ops.reactions))
            }
            _ => (None, false, Vec::new()),
        };
        let mut changed = false;
        if deleted != self.revisions.deleted.contains(target) {
            changed = true;
            if deleted {
                self.revisions.deleted.insert(target.clone());
            } else {
                self.revisions.deleted.remove(target);
            }
        }
        if edit.as_ref() != self.revisions.edits.get(target) {
            changed = true;
            match edit {
                Some(edit) => {
                    self.revisions.edits.insert(target.clone(), edit);
                }
                None => {
                    self.revisions.edits.remove(target);
                }
            }
        }
        let current = self.reactions.get(target).map_or(&[][..], Vec::as_slice);
        if groups.as_slice() != current {
            changed = true;
            if groups.is_empty() {
                self.reactions.remove(target);
            } else {
                self.reactions.insert(target.clone(), groups);
            }
        }
        changed
    }

    fn fold_emoji(&self) -> EmojiSet {
        fold_emoji_changes(
            self.emoji_ops
                .values()
                .map(|(change, author)| (change, author)),
        )
    }

    fn fold_calls(&self) -> CallFold {
        fold_call_events(
            self.call_ops
                .values()
                .map(|(id, author, event)| (id, author, *event)),
        )
    }
}

/// One post's reaction groups from the reactions that target it: the greatest
/// [`OrderKey`] per `(emoji, reactor)` wins, groups ordered by their earliest current
/// `Add`, reactors by their own winning op (the same rule as `fold_reactions`).
pub(crate) fn reaction_groups(
    reactions: &BTreeMap<OrderKey, (EmojiRef, IdentityId, ReactionOp)>,
) -> Vec<ReactionGroup> {
    // Walking in key order, the last op seen per (emoji, reactor) is the winner.
    let mut latest: HashMap<(&EmojiRef, &IdentityId), (OrderKey, ReactionOp)> = HashMap::new();
    for (order, (emoji, reactor, op)) in reactions {
        latest.insert((emoji, reactor), (*order, *op));
    }
    let mut by_emoji: HashMap<&EmojiRef, Vec<(OrderKey, &IdentityId)>> = HashMap::new();
    for ((emoji, reactor), (order, op)) in latest {
        if op == ReactionOp::Add {
            by_emoji.entry(emoji).or_default().push((order, reactor));
        }
    }
    let mut groups: Vec<(OrderKey, ReactionGroup)> = by_emoji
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
    groups.into_iter().map(|(_, group)| group).collect()
}
