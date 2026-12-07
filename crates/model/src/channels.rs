//! A space's channel list, folded from its [`Content::Channel`] ops.
//!
//! - Every space has the built-in [`ChannelId::GENERAL`], listed first.
//! - A `Create` op makes a channel whose id is the op's id, owned by its author.
//! - A `Rename` or `Delete` counts only when its author created the target. The
//!   newest rename by [`OrderKey`] wins; a delete removes the channel for good.
//!
//! Renames and deletes are matched to their target by id after all creates are
//! known, so a rename that sorts (or arrives) before its create still applies.

use std::collections::HashMap;

use harmony_core_types::{
    validate_channel_name, ChannelChange, ChannelId, Content, IdentityId, Message, MessageId,
};

use crate::{order_key, ordered_valid, OrderKey};

/// One channel of a space, as listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelView {
    pub id: ChannelId,
    /// The current name (after the newest valid rename).
    pub name: String,
    /// Who created it (the only member whose rename or delete counts); `None` for
    /// [`ChannelId::GENERAL`].
    pub creator: Option<IdentityId>,
}

/// A space's channels in display order: [`ChannelId::GENERAL`] first, then the rest
/// by the [`OrderKey`] of their `Create` op.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelList {
    channels: Vec<ChannelView>,
}

impl Default for ChannelList {
    fn default() -> Self {
        ChannelList {
            channels: vec![ChannelView {
                id: ChannelId::GENERAL,
                name: ChannelId::GENERAL_NAME.to_string(),
                creator: None,
            }],
        }
    }
}

impl ChannelList {
    /// The channels in display order (never empty: `#general` is always first).
    pub fn iter(&self) -> impl Iterator<Item = &ChannelView> {
        self.channels.iter()
    }

    /// The channel `id`, if it is listed (created and not deleted).
    pub fn get(&self, id: &ChannelId) -> Option<&ChannelView> {
        self.channels.iter().find(|c| c.id == *id)
    }

    /// Whether channel `id` is listed.
    pub fn contains(&self, id: &ChannelId) -> bool {
        self.get(id).is_some()
    }

    /// How many channels are listed (at least one).
    pub fn len(&self) -> usize {
        self.channels.len()
    }

    /// Always false: `#general` is always listed. Present for API completeness.
    pub fn is_empty(&self) -> bool {
        self.channels.is_empty()
    }
}

/// Fold `ops` (one space's ops, in ANY order) into its channel list.
pub fn fold_channels(ops: &[Message]) -> ChannelList {
    fold_channel_changes(
        ordered_valid(ops)
            .into_iter()
            .filter_map(|op| match &op.content {
                Content::Channel(change) => Some((order_key(op), &op.id, &op.author, change)),
                _ => None,
            }),
    )
}

/// Fold valid channel changes (any order) into the list. Shared by the batch fold
/// and the incremental model.
pub(crate) fn fold_channel_changes<'a>(
    changes: impl Iterator<Item = (OrderKey, &'a MessageId, &'a IdentityId, &'a ChannelChange)>,
) -> ChannelList {
    struct Made {
        created: OrderKey,
        creator: IdentityId,
        name: String,
        renamed: Option<OrderKey>,
        deleted: bool,
    }
    let changes: Vec<_> = changes.collect();
    let mut made: HashMap<ChannelId, Made> = HashMap::new();
    for (order, id, author, change) in &changes {
        if let ChannelChange::Create { name } = change {
            // Validated already; the trimmed form is what every client shows.
            let name = validate_channel_name(name).unwrap_or_else(|_| name.clone());
            made.insert(
                ChannelId::created_by(id),
                Made {
                    created: *order,
                    creator: (*author).clone(),
                    name,
                    renamed: None,
                    deleted: false,
                },
            );
        }
    }
    for (order, _, author, change) in &changes {
        match change {
            ChannelChange::Create { .. } => {}
            ChannelChange::Rename { target, name } => {
                if let Some(channel) = made.get_mut(target) {
                    let newer = channel.renamed.is_none_or(|last| *order > last);
                    if channel.creator == **author && newer {
                        channel.name = validate_channel_name(name).unwrap_or_else(|_| name.clone());
                        channel.renamed = Some(*order);
                    }
                }
            }
            ChannelChange::Delete { target } => {
                if let Some(channel) = made.get_mut(target) {
                    if channel.creator == **author {
                        channel.deleted = true;
                    }
                }
            }
        }
    }
    let mut rest: Vec<(OrderKey, ChannelView)> = made
        .into_iter()
        .filter(|(_, m)| !m.deleted)
        .map(|(id, m)| {
            (
                m.created,
                ChannelView {
                    id,
                    name: m.name,
                    creator: Some(m.creator),
                },
            )
        })
        .collect();
    rest.sort_by_key(|(created, _)| *created);
    let mut list = ChannelList::default();
    list.channels.extend(rest.into_iter().map(|(_, view)| view));
    list
}
