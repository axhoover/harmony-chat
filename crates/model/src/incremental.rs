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
    CallEvent, ChannelChange, ChannelId, Content, EmojiChange, EmojiRef, IdentityId, Message,
    MessageId, PinOp, PolicyChange, PollSpec, ReactionOp,
};

use crate::calls::{fold_call_events, CallFold};
use crate::channels::{fold_channel_changes, ChannelList};
use crate::community::{thread_view, PinView, Pins, PollTally, Polls, Threads};
use crate::departures::Departures;
use crate::emoji::{fold_emoji_changes, EmojiSet};
use crate::policy::{fold_policy_changes, SpacePolicy};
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
    /// A space-wide policy (history sharing) changed.
    PolicyChanged,
}

/// Where an indexed op folds, so it can be found again on erase.
#[derive(Clone, Debug)]
enum Slot {
    /// A post, with the thread root it replies in (if any).
    Post(Option<MessageId>),
    Edit(MessageId),
    Delete(MessageId),
    Reaction(MessageId),
    Pin(MessageId),
    Vote(MessageId),
    Emoji,
    /// A call op, with its [`crate::CallOrderKey`].
    Call(crate::CallOrderKey),
    Channel,
    Leave,
    Admission,
    Policy,
}

#[derive(Clone, Debug)]
struct PostInfo {
    author: IdentityId,
    editable: bool,
    channel: ChannelId,
    thread: Option<MessageId>,
    poll: Option<PollSpec>,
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
    /// Each delete or moderator's removal names whose post it removes; it counts
    /// only if that is the post's author.
    deletes: BTreeMap<OrderKey, IdentityId>,
    reactions: BTreeMap<OrderKey, (EmojiRef, IdentityId, ReactionOp)>,
    pins: BTreeMap<OrderKey, (IdentityId, PinOp)>,
    votes: BTreeMap<OrderKey, (IdentityId, Vec<u8>)>,
}

impl TargetOps {
    fn is_empty(&self) -> bool {
        self.edits.is_empty()
            && self.deletes.is_empty()
            && self.reactions.is_empty()
            && self.pins.is_empty()
            && self.votes.is_empty()
    }

    fn remove(&mut self, key: &OrderKey) {
        self.edits.remove(key);
        self.deletes.remove(key);
        self.reactions.remove(key);
        self.pins.remove(key);
        self.votes.remove(key);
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
    /// The pinned posts.
    pub pins: Pins,
    /// Every poll's tally.
    pub polls: Polls,
    /// Every thread with a live reply, keyed by its root post.
    pub threads: Threads,
    /// Who left the space, by their `Leave` op.
    pub departures: Departures,
    /// Pending requests to join (DEFERRED.md #117).
    pub join_requests: crate::JoinRequests,
    /// Space-wide policies (history sharing with new members).
    pub policy: SpacePolicy,
    index: HashMap<MessageId, (OrderKey, Slot)>,
    /// Per thread root, the posts that reply in it.
    thread_replies: HashMap<MessageId, BTreeMap<OrderKey, MessageId>>,
    posts: HashMap<MessageId, PostInfo>,
    targets: HashMap<MessageId, TargetOps>,
    emoji_ops: BTreeMap<OrderKey, (EmojiChange, IdentityId)>,
    call_ops: BTreeMap<crate::CallOrderKey, (MessageId, IdentityId, CallEvent)>,
    channel_ops: BTreeMap<OrderKey, (MessageId, IdentityId, ChannelChange)>,
    admission_ops: BTreeMap<OrderKey, (MessageId, IdentityId, harmony_core_types::AdmissionOp)>,
    policy_ops: BTreeMap<OrderKey, (IdentityId, PolicyChange)>,
}

/// Two models are equal when they SHOW the same thing: the index is bookkeeping.
impl PartialEq for SpaceModel {
    fn eq(&self, other: &Self) -> bool {
        self.revisions == other.revisions
            && self.reactions == other.reactions
            && self.emoji == other.emoji
            && self.calls == other.calls
            && self.channels == other.channels
            && self.pins == other.pins
            && self.polls == other.polls
            && self.threads == other.threads
            && self.departures == other.departures
            && self.join_requests == other.join_requests
            && self.policy == other.policy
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
            Content::Post(post) => {
                self.posts.insert(
                    op.id.clone(),
                    PostInfo {
                        author: op.author.clone(),
                        editable: op.content.is_editable(),
                        channel: post.channel,
                        thread: post.thread.clone(),
                        poll: post.poll.as_deref().cloned(),
                    },
                );
                if let Some(root) = &post.thread {
                    self.thread_replies
                        .entry(root.clone())
                        .or_default()
                        .insert(key, op.id.clone());
                }
                Slot::Post(post.thread.clone())
            }
            Content::Pin(change) => {
                self.targets
                    .entry(change.target.clone())
                    .or_default()
                    .pins
                    .insert(key, (op.author.clone(), change.op));
                Slot::Pin(change.target.clone())
            }
            Content::Vote(vote) => {
                self.targets
                    .entry(vote.poll.clone())
                    .or_default()
                    .votes
                    .insert(key, (op.author.clone(), vote.choices.clone()));
                Slot::Vote(vote.poll.clone())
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
                    .insert(key, op.author.clone());
                Slot::Delete(target.clone())
            }
            Content::Moderate { target, author } => {
                self.targets
                    .entry(target.clone())
                    .or_default()
                    .deletes
                    .insert(key, author.clone());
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
                let call_key = crate::call_order_key(op);
                self.call_ops
                    .insert(call_key, (op.id.clone(), op.author.clone(), *event));
                Slot::Call(call_key)
            }
            Content::Channel(change) => {
                self.channel_ops
                    .insert(key, (op.id.clone(), op.author.clone(), change.clone()));
                Slot::Channel
            }
            Content::Policy(change) => {
                self.policy_ops
                    .insert(key, (op.author.clone(), change.clone()));
                Slot::Policy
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
            // A person's own entries are folded by `fold_personal`, not shown.
            Content::Unknown { .. } | Content::Personal(_) => return Vec::new(),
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
            Slot::Post(root) => {
                self.posts.remove(id);
                if let Some(root) = root {
                    if let Some(replies) = self.thread_replies.get_mut(root) {
                        replies.remove(&key);
                        if replies.is_empty() {
                            self.thread_replies.remove(root);
                        }
                    }
                }
            }
            Slot::Edit(target)
            | Slot::Delete(target)
            | Slot::Reaction(target)
            | Slot::Pin(target)
            | Slot::Vote(target) => {
                if let Some(ops) = self.targets.get_mut(target) {
                    ops.remove(&key);
                    if ops.is_empty() {
                        self.targets.remove(target);
                    }
                }
            }
            Slot::Emoji => {
                self.emoji_ops.remove(&key);
            }
            Slot::Call(call_key) => {
                self.call_ops.remove(call_key);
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
            Slot::Policy => {
                self.policy_ops.remove(&key);
            }
        }
        self.refresh(&slot, id, false)
    }

    /// Recompute what `slot` folds onto and report what changed.
    fn refresh(&mut self, slot: &Slot, id: &MessageId, inserted: bool) -> Vec<Delta> {
        match slot {
            Slot::Post(root) => {
                self.recompute_target(id);
                // As a root, its replies may have arrived first.
                self.recompute_thread(id);
                let mut deltas = vec![if inserted {
                    Delta::PostInserted(id.clone())
                } else {
                    Delta::PostRemoved(id.clone())
                }];
                if let Some(root) = root {
                    if self.recompute_thread(root) {
                        deltas.push(Delta::PostChanged(root.clone()));
                    }
                }
                deltas
            }
            Slot::Edit(target)
            | Slot::Delete(target)
            | Slot::Reaction(target)
            | Slot::Pin(target)
            | Slot::Vote(target) => {
                let mut deltas = Vec::new();
                if self.recompute_target(target) {
                    deltas.push(Delta::PostChanged(target.clone()));
                }
                // A deleted reply leaves its thread.
                let root = self.posts.get(target).and_then(|p| p.thread.clone());
                if let Some(root) = root {
                    if self.recompute_thread(&root) {
                        deltas.push(Delta::PostChanged(root));
                    }
                }
                deltas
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
            Slot::Call(_) => {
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
                    let mut deltas = vec![Delta::ChannelsChanged];
                    // Only voice channels hold calls: a channel created, deleted
                    // or arriving late can change who is in which call.
                    let calls = self.fold_calls();
                    if calls != self.calls {
                        self.calls = calls;
                        deltas.push(Delta::CallsChanged);
                    }
                    deltas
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
            Slot::Policy => {
                let next = fold_policy_changes(
                    self.policy_ops
                        .iter()
                        .map(|(order, (author, change))| (*order, author, change)),
                );
                if next == self.policy {
                    Vec::new()
                } else {
                    self.policy = next;
                    vec![Delta::PolicyChanged]
                }
            }
        }
    }

    /// Recompute one thread from its replies, under the same rule as `fold_threads`.
    /// Returns whether it changed.
    fn recompute_thread(&mut self, root: &MessageId) -> bool {
        let view = match (self.posts.get(root), self.thread_replies.get(root)) {
            (Some(info), Some(replies)) if info.thread.is_none() => thread_view(
                replies
                    .iter()
                    .filter(|(_, reply)| !self.revisions.deleted.contains(*reply))
                    .filter_map(|(order, reply)| {
                        let post = self.posts.get(reply)?;
                        (post.channel == info.channel).then_some((*order, &post.author))
                    }),
            ),
            _ => None,
        };
        if view.as_ref() == self.threads.get(root) {
            return false;
        }
        match view {
            Some(view) => {
                self.threads.insert(root.clone(), view);
            }
            None => {
                self.threads.remove(root);
            }
        }
        true
    }

    /// Recompute one post's pin and poll tally, under the batch folds' rules.
    /// Returns whether either changed. `deleted` is the post's current delete state.
    fn recompute_pin_and_poll(&mut self, target: &MessageId, deleted: bool) -> bool {
        let post = self.posts.get(target);
        let ops = self.targets.get(target);
        let pin = match (post, ops) {
            (Some(_), Some(ops)) if !deleted => {
                ops.pins.iter().next_back().and_then(|(order, (by, pin))| {
                    (*pin == PinOp::Add).then(|| PinView {
                        by: by.clone(),
                        order: *order,
                    })
                })
            }
            _ => None,
        };
        let poll = post.and_then(|p| p.poll.as_ref()).map(|spec| {
            let votes = ops.map(|ops| &ops.votes);
            PollTally::from_votes(
                spec,
                votes
                    .into_iter()
                    .flatten()
                    .map(|(order, (voter, choices))| (order, voter, choices)),
            )
        });
        let mut changed = false;
        if pin.as_ref() != self.pins.get(target) {
            changed = true;
            match pin {
                Some(pin) => {
                    self.pins.insert(target.clone(), pin);
                }
                None => {
                    self.pins.remove(target);
                }
            }
        }
        if poll.as_ref() != self.polls.get(target) {
            changed = true;
            match poll {
                Some(poll) => {
                    self.polls.insert(target.clone(), poll);
                }
                None => {
                    self.polls.remove(target);
                }
            }
        }
        changed
    }

    /// Recompute one post's edit, delete, reactions, pin and poll from the ops that
    /// target it, under the same rules as the batch folds. Returns whether anything
    /// changed.
    fn recompute_target(&mut self, target: &MessageId) -> bool {
        let (edit, deleted, groups) = match (self.posts.get(target), self.targets.get(target)) {
            (Some(post), Some(ops)) => {
                let deleted = ops.deletes.values().any(|author| *author == post.author);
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
        if self.recompute_pin_and_poll(target, deleted) {
            changed = true;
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
            &self.channels,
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
