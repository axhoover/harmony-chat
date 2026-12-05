//! Call presence, folded from a channel's [`Content::Call`] ops.
//!
//! Walking the valid ops in [`OrderKey`](crate::OrderKey) order, a `Join` adds its
//! author to the call and a `Leave` removes them. Only two transitions earn a line in
//! the feed: the join that OPENS the call (nobody was in it) and the leave that CLOSES
//! it (the last member left). Interior joins and leaves stay silent.

use std::collections::{BTreeSet, HashMap};

use harmony_core_types::{CallEvent, Content, IdentityId, Message, MessageId};

use crate::ordered_valid;

/// A call transition that shows as a line in the feed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallLine {
    /// This join opened the call; the payload is who started it.
    Started(IdentityId),
    /// This leave closed the call.
    Ended,
}

/// The call state of one channel.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallFold {
    /// The call ops that open or close the call, by op id.
    pub lines: HashMap<MessageId, CallLine>,
    /// Who is in the call after every op.
    pub participants: BTreeSet<IdentityId>,
}

/// Fold `ops` (one channel's ops, in ANY order) into its [`CallFold`].
pub fn fold_calls(ops: &[Message]) -> CallFold {
    fold_call_events(
        ordered_valid(ops)
            .into_iter()
            .filter_map(|op| match &op.content {
                Content::Call(event) => Some((&op.id, &op.author, *event)),
                _ => None,
            }),
    )
}

/// Walk valid call events, already in [`OrderKey`](crate::OrderKey) order, into the
/// call state. Shared by the batch fold and the incremental model.
pub(crate) fn fold_call_events<'a>(
    events: impl Iterator<Item = (&'a MessageId, &'a IdentityId, CallEvent)>,
) -> CallFold {
    let mut out = CallFold::default();
    for (id, author, event) in events {
        match event {
            CallEvent::Join => {
                if out.participants.is_empty() {
                    out.lines
                        .insert(id.clone(), CallLine::Started(author.clone()));
                }
                out.participants.insert(author.clone());
            }
            CallEvent::Leave => {
                let was_active = !out.participants.is_empty();
                out.participants.remove(author);
                if was_active && out.participants.is_empty() {
                    out.lines.insert(id.clone(), CallLine::Ended);
                }
            }
        }
    }
    out
}
