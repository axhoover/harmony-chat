//! Pins, polls and threads, folded from a space's ops. These are the REFERENCE
//! (batch) folds; [`crate::SpaceModel`] keeps the same views incrementally and
//! `tests.rs` checks the two agree.
//!
//! - **Pins.** A [`Content::Pin`] pins or unpins a post. Per target, the pin op with
//!   the greatest [`OrderKey`] wins (the engine only stores a pin from a member who may manage messages). A pin of
//!   a missing, invalid or deleted post shows nothing.
//! - **Polls.** A post with a [`harmony_core_types::PollSpec`] is a poll. Each
//!   `(poll, voter)` is single-writer: of the voter's votes that FIT the poll (every
//!   choice is an option, and at most one for a single-choice poll) the one with the
//!   greatest [`OrderKey`] counts, and an empty one withdraws.
//! - **Threads.** A post whose `thread` names a valid top-level post of the same
//!   channel is a reply in that thread. A thread view counts its live (not deleted)
//!   replies, its newest reply and its participants in order of first reply.

use std::collections::{BTreeMap, HashMap};

use harmony_core_types::{Content, IdentityId, Message, MessageId, PinOp, PollSpec};

use crate::revisions::fold_revisions;
use crate::{is_valid, order_key, OrderKey};

/// A pinned post: who pinned it and when (the winning pin op's order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinView {
    /// The member whose pin op is in force.
    pub by: IdentityId,
    /// That op's [`OrderKey`]; pins list newest first by it.
    pub order: OrderKey,
}

/// Every pinned post, keyed by its id.
pub type Pins = HashMap<MessageId, PinView>;

/// One poll's tally.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PollTally {
    /// Votes per option, in option order.
    pub counts: Vec<usize>,
    /// Each current voter's choices.
    pub votes: BTreeMap<IdentityId, Vec<u8>>,
}

impl PollTally {
    /// The tally from each voter's winning vote. `votes` is every vote op on the
    /// poll keyed by order; ops that do not fit `spec` are skipped.
    pub(crate) fn from_votes<'a>(
        spec: &PollSpec,
        votes: impl Iterator<Item = (&'a OrderKey, &'a IdentityId, &'a Vec<u8>)>,
    ) -> Self {
        let mut latest: HashMap<&IdentityId, (OrderKey, &Vec<u8>)> = HashMap::new();
        for (order, voter, choices) in votes {
            if !vote_fits(spec, choices) {
                continue;
            }
            match latest.get(voter) {
                Some((seen, _)) if *seen >= *order => {}
                _ => {
                    latest.insert(voter, (*order, choices));
                }
            }
        }
        let mut tally = PollTally {
            counts: vec![0; spec.options.len()],
            votes: BTreeMap::new(),
        };
        for (voter, (_, choices)) in latest {
            if choices.is_empty() {
                continue;
            }
            for choice in choices {
                if let Some(count) = tally.counts.get_mut(usize::from(*choice)) {
                    *count += 1;
                }
            }
            tally.votes.insert(voter.clone(), choices.clone());
        }
        tally
    }

    /// The choices `voter` currently holds (empty if they have not voted).
    pub fn choices_of(&self, voter: &IdentityId) -> &[u8] {
        self.votes.get(voter).map_or(&[], Vec::as_slice)
    }

    /// How many members currently hold a vote.
    pub fn voters(&self) -> usize {
        self.votes.len()
    }
}

/// Whether `choices` fit `spec`: every choice is one of its options, and a
/// single-choice poll takes at most one.
pub(crate) fn vote_fits(spec: &PollSpec, choices: &[u8]) -> bool {
    (spec.multi || choices.len() <= 1)
        && choices.iter().all(|c| usize::from(*c) < spec.options.len())
}

/// Every poll's tally, keyed by the poll post's id. Every valid poll post has an
/// entry, with zero counts until someone votes.
pub type Polls = HashMap<MessageId, PollTally>;

/// One thread, keyed by its root post.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadView {
    /// The live replies.
    pub replies: usize,
    /// The newest reply's order and author.
    pub last: (OrderKey, IdentityId),
    /// Everyone who replied, in order of their first reply.
    pub participants: Vec<IdentityId>,
}

/// Every thread with at least one live reply, keyed by its root post's id.
pub type Threads = HashMap<MessageId, ThreadView>;

/// A thread view from its live replies, each `(order, author)`, in any order.
pub(crate) fn thread_view<'a>(
    replies: impl Iterator<Item = (OrderKey, &'a IdentityId)>,
) -> Option<ThreadView> {
    let mut replies: Vec<(OrderKey, &IdentityId)> = replies.collect();
    replies.sort();
    let (last_order, last_author) = replies.last()?;
    let mut participants: Vec<IdentityId> = Vec::new();
    for (_, author) in &replies {
        if !participants.contains(author) {
            participants.push((*author).clone());
        }
    }
    Some(ThreadView {
        replies: replies.len(),
        last: (*last_order, (*last_author).clone()),
        participants,
    })
}

/// One vote op seen by the batch fold: its order, voter and choices.
type VoteRef<'a> = (OrderKey, &'a IdentityId, &'a Vec<u8>);

/// Fold `ops` (one space's ops, in ANY order) into its pinned posts.
pub fn fold_pins(ops: &[Message]) -> Pins {
    let deleted = fold_revisions(ops).deleted;
    let posts: HashMap<&MessageId, ()> = ops
        .iter()
        .filter(|op| op.content.is_chat_line() && is_valid(op))
        .map(|op| (&op.id, ()))
        .collect();
    let mut latest: HashMap<&MessageId, (OrderKey, &IdentityId, PinOp)> = HashMap::new();
    for op in ops.iter().filter(|op| is_valid(op)) {
        let Content::Pin(change) = &op.content else {
            continue;
        };
        let order = order_key(op);
        match latest.get(&change.target) {
            Some((seen, _, _)) if *seen >= order => {}
            _ => {
                latest.insert(&change.target, (order, &op.author, change.op));
            }
        }
    }
    latest
        .into_iter()
        .filter(|(target, (_, _, pin))| {
            *pin == PinOp::Add && posts.contains_key(target) && !deleted.contains(*target)
        })
        .map(|(target, (order, by, _))| {
            (
                target.clone(),
                PinView {
                    by: by.clone(),
                    order,
                },
            )
        })
        .collect()
}

/// Fold `ops` (one space's ops, in ANY order) into every poll's tally.
pub fn fold_polls(ops: &[Message]) -> Polls {
    let mut votes: HashMap<&MessageId, Vec<VoteRef<'_>>> = HashMap::new();
    for op in ops.iter().filter(|op| is_valid(op)) {
        if let Content::Vote(vote) = &op.content {
            votes
                .entry(&vote.poll)
                .or_default()
                .push((order_key(op), &op.author, &vote.choices));
        }
    }
    ops.iter()
        .filter(|op| is_valid(op))
        .filter_map(|op| {
            let spec = op.content.post()?.poll.as_ref()?;
            let cast = votes.get(&op.id).map(Vec::as_slice).unwrap_or_default();
            let tally = PollTally::from_votes(spec, cast.iter().map(|(o, v, c)| (o, *v, *c)));
            Some((op.id.clone(), tally))
        })
        .collect()
}

/// Fold `ops` (one space's ops, in ANY order) into its threads.
pub fn fold_threads(ops: &[Message]) -> Threads {
    let deleted = fold_revisions(ops).deleted;
    let roots: HashMap<&MessageId, _> = ops
        .iter()
        .filter(|op| is_valid(op))
        .filter_map(|op| {
            let post = op.content.post()?;
            post.thread.is_none().then_some((&op.id, post.channel))
        })
        .collect();
    let mut replies: HashMap<&MessageId, Vec<(OrderKey, &IdentityId)>> = HashMap::new();
    for op in ops.iter().filter(|op| is_valid(op)) {
        let Some(post) = op.content.post() else {
            continue;
        };
        let Some(root) = &post.thread else {
            continue;
        };
        if deleted.contains(&op.id) || roots.get(root) != Some(&post.channel) {
            continue;
        }
        replies
            .entry(root)
            .or_default()
            .push((order_key(op), &op.author));
    }
    replies
        .into_iter()
        .filter_map(|(root, replies)| Some((root.clone(), thread_view(replies.into_iter())?)))
        .collect()
}
