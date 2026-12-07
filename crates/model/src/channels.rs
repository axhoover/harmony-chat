//! A space's channel list, folded from its [`Content::Channel`] ops.
//!
//! - Every space has the built-in [`ChannelId::GENERAL`], listed first.
//! - A `Create` op makes a channel whose id is the op's id.
//! - The newest `Rename` by [`OrderKey`] wins; a `Delete` removes the channel for
//!   good.
//!
//! WHO may change channels is not judged here: the engine only stores a channel op
//! whose author held the manage-channels permission in the epoch it was sent
//! (`harmony_core_types::permission_for`), so every logged channel op counts.
//!
//! - A `Private` op links a private channel (a space of its own) and names who was
//!   invited to it; see [`PrivateLink`].
//!
//! Renames and deletes are matched to their target by id after all creates are
//! known, so a rename that sorts (or arrives) before its create still applies.

use std::collections::{BTreeSet, HashMap};

use harmony_core_types::{
    validate_channel_name, ChannelChange, ChannelId, Content, IdentityId, Message, MessageId,
    SpaceId,
};

use crate::{order_key, ordered_valid, OrderKey};

/// One channel of a space, as listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelView {
    pub id: ChannelId,
    /// The current name (after the newest valid rename).
    pub name: String,
    /// Who created it; `None` for [`ChannelId::GENERAL`].
    pub creator: Option<IdentityId>,
}

/// A space's channels in display order: [`ChannelId::GENERAL`] first, then the rest
/// by the [`OrderKey`] of their `Create` op.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelList {
    channels: Vec<ChannelView>,
    private: Vec<PrivateLink>,
}

impl Default for ChannelList {
    fn default() -> Self {
        ChannelList {
            channels: vec![ChannelView {
                id: ChannelId::GENERAL,
                name: ChannelId::GENERAL_NAME.to_string(),
                creator: None,
            }],
            private: Vec::new(),
        }
    }
}

/// A private channel linked into a space (`ChannelChange::Private`): a pointer to
/// a space of its own. It says nothing about who IS in it (only that space's
/// members know), nor its name (that space's context holds it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateLink {
    /// The private channel's own space.
    pub space: SpaceId,
    /// Everyone who logged a link op for it, sorted. A shell should only treat
    /// `space` as belonging here if one of them runs that space, so a member
    /// cannot tuck someone else's space under this one.
    pub linked_by: Vec<IdentityId>,
    /// Everyone any link op for it invited, sorted.
    pub invited: Vec<IdentityId>,
    /// The admitting contacts of the NEWEST link op that carried any.
    pub contacts: Vec<Vec<u8>>,
}

impl ChannelList {
    /// The channels in display order (never empty: `#general` is always first).
    pub fn iter(&self) -> impl Iterator<Item = &ChannelView> {
        self.channels.iter()
    }

    /// The private channels linked into the space, oldest link first.
    pub fn private(&self) -> &[PrivateLink] {
        &self.private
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
    for (order, _, _, change) in &changes {
        match change {
            ChannelChange::Create { .. } => {}
            ChannelChange::Rename { target, name } => {
                if let Some(channel) = made.get_mut(target) {
                    let newer = channel.renamed.is_none_or(|last| *order > last);
                    if newer {
                        channel.name = validate_channel_name(name).unwrap_or_else(|_| name.clone());
                        channel.renamed = Some(*order);
                    }
                }
            }
            ChannelChange::Delete { target } => {
                if let Some(channel) = made.get_mut(target) {
                    channel.deleted = true;
                }
            }
            ChannelChange::Private { .. } => {}
        }
    }
    // Private links: per linked space, the oldest link orders it, every link's
    // invitees are united, and the newest link that names contacts supplies them.
    struct Linked {
        first: OrderKey,
        linked_by: BTreeSet<IdentityId>,
        invited: BTreeSet<IdentityId>,
        contacts: Option<(OrderKey, Vec<Vec<u8>>)>,
    }
    let mut linked: HashMap<SpaceId, Linked> = HashMap::new();
    for (order, _, author, change) in &changes {
        if let ChannelChange::Private {
            space,
            invited,
            contacts,
        } = change
        {
            let link = linked.entry(space.clone()).or_insert_with(|| Linked {
                first: *order,
                linked_by: BTreeSet::new(),
                invited: BTreeSet::new(),
                contacts: None,
            });
            link.first = link.first.min(*order);
            link.linked_by.insert((*author).clone());
            link.invited.extend(invited.iter().cloned());
            let newer = link.contacts.as_ref().is_none_or(|(at, _)| *order > *at);
            if !contacts.is_empty() && newer {
                link.contacts = Some((*order, contacts.clone()));
            }
        }
    }
    let mut private: Vec<(OrderKey, PrivateLink)> = linked
        .into_iter()
        .map(|(space, link)| {
            (
                link.first,
                PrivateLink {
                    space,
                    linked_by: link.linked_by.into_iter().collect(),
                    invited: link.invited.into_iter().collect(),
                    contacts: link.contacts.map(|(_, c)| c).unwrap_or_default(),
                },
            )
        })
        .collect();
    private.sort_by_key(|(first, _)| *first);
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
    list.private = private.into_iter().map(|(_, link)| link).collect();
    list
}
