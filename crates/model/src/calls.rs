//! Call presence, folded from a space's [`Content::Call`] ops.
//!
//! Every channel can hold its own call (a room). Walking the valid ops in
//! [`CallOrderKey`](crate::CallOrderKey) order (wall clock first, see there), a join puts its author in the room its event
//! names and a leave takes them out of it. Only two transitions earn a line in that
//! channel's feed: the join that OPENS the room's call (nobody was in it) and the
//! leave that CLOSES it (the last member left). Interior joins and leaves stay silent.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use harmony_core_types::{CallEvent, ChannelId, Content, IdentityId, Message, MessageId};

use crate::{call_order_key, ordered_valid};

/// A call transition that shows as a line in the feed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallLine {
    /// This join opened the call; the payload is who started it.
    Started(IdentityId),
    /// This leave closed the call.
    Ended,
}

/// The call state of one space: every channel can hold its own call (a room).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallFold {
    /// The call ops that open or close a room's call, by op id. Each shows in the
    /// feed of the channel its event names.
    pub lines: HashMap<MessageId, CallLine>,
    /// Everyone in any call of the space after every op.
    pub participants: BTreeSet<IdentityId>,
    /// Which channel's call each participant is in (same keys as `participants`).
    pub rooms: BTreeMap<IdentityId, ChannelId>,
}

impl CallFold {
    /// Who is in `channel`'s call, sorted.
    pub fn in_room(&self, channel: &ChannelId) -> Vec<IdentityId> {
        self.rooms
            .iter()
            .filter(|(_, room)| *room == channel)
            .map(|(who, _)| who.clone())
            .collect()
    }
}

/// Fold `ops` (one space's ops, in ANY order) into its [`CallFold`].
///
/// Only VOICE channels hold calls: a join naming any other channel (a text
/// channel, a deleted or unknown one) is ignored, so the voice-only rule holds
/// for every client's view whatever a modified sender logs.
pub fn fold_calls(ops: &[Message]) -> CallFold {
    let channels = crate::channels::fold_channels(ops);
    let mut calls: Vec<&Message> = ordered_valid(ops)
        .into_iter()
        .filter(|op| matches!(op.content, Content::Call(_)))
        .collect();
    calls.sort_by_key(|op| call_order_key(op));
    fold_call_events(
        &channels,
        calls.into_iter().filter_map(|op| match &op.content {
            Content::Call(event) => Some((&op.id, &op.author, *event)),
            _ => None,
        }),
    )
}

/// Walk valid call events, already in [`CallOrderKey`](crate::CallOrderKey) order, into the
/// call state. Shared by the batch fold and the incremental model.
///
/// A member is in at most one room: a join elsewhere moves them (silently leaving
/// the old room), and a leave counts only for the room they are in. A join in a
/// channel that is not a listed voice channel of `channels` is skipped.
pub(crate) fn fold_call_events<'a>(
    channels: &crate::ChannelList,
    events: impl Iterator<Item = (&'a MessageId, &'a IdentityId, CallEvent)>,
) -> CallFold {
    let mut out = CallFold::default();
    for (id, author, event) in events {
        let room = event.channel();
        if event.is_join() && !channels.is_voice(&room) {
            continue;
        }
        let occupied = |rooms: &BTreeMap<IdentityId, ChannelId>| rooms.values().any(|r| *r == room);
        if event.is_join() {
            if !occupied(&out.rooms) {
                out.lines
                    .insert(id.clone(), CallLine::Started(author.clone()));
            }
            out.rooms.insert(author.clone(), room);
            out.participants.insert(author.clone());
        } else if out.rooms.get(author) == Some(&room) {
            out.rooms.remove(author);
            out.participants.remove(author);
            if !occupied(&out.rooms) {
                out.lines.insert(id.clone(), CallLine::Ended);
            }
        }
    }
    out
}
