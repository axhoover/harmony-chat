//! Pending requests to join, folded from a space's [`Content::Admission`] ops
//! (DEFERRED.md #117).
//!
//! Per account, the request with the greatest [`OrderKey`] is current; a `Decline`
//! of that account with a greater key hides it until a newer request arrives.
//! Whether the account was since APPROVED or admitted is space-context and roster
//! state the app checks beside this fold. Order-independent: a per-account max.

use std::collections::BTreeMap;

use harmony_core_types::{AdmissionOp, Content, IdentityId, InviteKey, Message, MessageId};

use crate::{is_valid, order_key, OrderKey};

/// One pending request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinRequestView {
    /// The `Request` op's id.
    pub id: MessageId,
    /// The member that logged it (the one the joiner reached).
    pub reported_by: IdentityId,
    pub name: String,
    pub note: String,
    pub invite: InviteKey,
    pub order: OrderKey,
}

/// The pending requests of one space, by account.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JoinRequests {
    pub pending: BTreeMap<IdentityId, JoinRequestView>,
}

/// Fold admission ops given as `(order, id, author, op)`, in any order.
pub(crate) fn fold_admission_ops<'a>(
    ops: impl Iterator<Item = (OrderKey, &'a MessageId, &'a IdentityId, &'a AdmissionOp)>,
) -> JoinRequests {
    let mut requests: BTreeMap<IdentityId, JoinRequestView> = BTreeMap::new();
    let mut declines: BTreeMap<IdentityId, OrderKey> = BTreeMap::new();
    for (order, id, author, op) in ops {
        match op {
            AdmissionOp::Request {
                account,
                name,
                note,
                invite,
            } => {
                if requests.get(account).is_some_and(|r| r.order >= order) {
                    continue;
                }
                requests.insert(
                    account.clone(),
                    JoinRequestView {
                        id: id.clone(),
                        reported_by: author.clone(),
                        name: name.clone(),
                        note: note.clone(),
                        invite: *invite,
                        order,
                    },
                );
            }
            AdmissionOp::Decline { account } => {
                let newest = declines.entry(account.clone()).or_insert(order);
                if order > *newest {
                    *newest = order;
                }
            }
        }
    }
    requests.retain(|account, request| declines.get(account).is_none_or(|d| *d < request.order));
    JoinRequests { pending: requests }
}

/// Fold `ops` (one space's log, in ANY order) into its pending [`JoinRequests`].
pub fn fold_join_requests(ops: &[Message]) -> JoinRequests {
    fold_admission_ops(
        ops.iter()
            .filter(|op| is_valid(op))
            .filter_map(|op| match &op.content {
                Content::Admission(a) => Some((order_key(op), &op.id, &op.author, a)),
                _ => None,
            }),
    )
}
