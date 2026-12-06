//! "X left the channel" lines, folded from a channel's [`Content::Leave`] ops
//! (DEFERRED.md #35).
//!
//! Every valid `Leave` is one feed line naming its author. The fold is a plain map
//! from op id to author, so it is independent of arrival order by construction.

use std::collections::HashMap;

use harmony_core_types::{Content, IdentityId, Message, MessageId};

use crate::is_valid;

/// The leave lines of one channel: each `Leave` op's id and who left.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Departures {
    /// Who left, by the id of their `Leave` op.
    pub lines: HashMap<MessageId, IdentityId>,
}

/// Fold `ops` (one channel's ops, in ANY order) into its [`Departures`].
pub fn fold_departures(ops: &[Message]) -> Departures {
    Departures {
        lines: ops
            .iter()
            .filter(|op| matches!(op.content, Content::Leave) && is_valid(op))
            .map(|op| (op.id.clone(), op.author.clone()))
            .collect(),
    }
}
