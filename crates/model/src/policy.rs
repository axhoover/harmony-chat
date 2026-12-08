//! Space-wide policies, folded from [`Content::Policy`] ops.
//!
//! - **Share history with new members** (on by default). Until roles land, ANY
//!   member may switch it off with `PolicyChange::ShareHistory(false)`, and it then
//!   stays off: a `ShareHistory(true)` is ignored. Off is the privacy-safe
//!   direction, so no one can widen what newcomers see against another member's
//!   choice, and an op forged into a newcomer's history bundle can only narrow it.

use harmony_core_types::{Content, IdentityId, Message, PolicyChange};

use crate::{order_key, ordered_valid, OrderKey};

/// A space's policies as folded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpacePolicy {
    /// Members share recent history with a newcomer.
    pub share_history: bool,
    /// Who switched history sharing off first (by [`OrderKey`]), if anyone.
    pub history_stopped_by: Option<IdentityId>,
}

impl Default for SpacePolicy {
    fn default() -> Self {
        SpacePolicy {
            share_history: true,
            history_stopped_by: None,
        }
    }
}

/// Fold policy changes, each `(order, author, change)`, in any order.
pub(crate) fn fold_policy_changes<'a>(
    changes: impl Iterator<Item = (OrderKey, &'a IdentityId, &'a PolicyChange)>,
) -> SpacePolicy {
    let first_off = changes
        .filter(|(_, _, change)| matches!(change, PolicyChange::ShareHistory(false)))
        .min_by_key(|(order, _, _)| *order);
    match first_off {
        Some((_, author, _)) => SpacePolicy {
            share_history: false,
            history_stopped_by: Some(author.clone()),
        },
        None => SpacePolicy::default(),
    }
}

/// Fold `ops` (one space's ops, in ANY order) into its policies.
pub fn fold_policy(ops: &[Message]) -> SpacePolicy {
    fold_policy_changes(
        ordered_valid(ops)
            .into_iter()
            .filter_map(|op| match &op.content {
                Content::Policy(change) => Some((order_key(op), &op.author, change)),
                _ => None,
            }),
    )
}
