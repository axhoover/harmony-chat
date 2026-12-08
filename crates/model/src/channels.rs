//! A space's channel list, folded from its [`Content::Channel`] ops.
//!
//! - Every space has the built-in [`ChannelId::GENERAL`], listed first.
//! - A `Create` op makes a channel whose id is the op's id.
//! - The newest `Rename` by [`OrderKey`] wins; a `Delete` removes the channel for
//!   good.
//! - The newest `Topic` and the newest `Arrange` of a channel win (`#general` has a
//!   topic but cannot be arranged).
//! - Display order: `#general`, then the uncategorized channels, then each
//!   category; within a group by `(rank, create order)`. Categories are ordered by
//!   the smallest `(rank, create order)` among their channels, so moving a
//!   category's first channel up moves the category.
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
    validate_category_name, validate_channel_name, validate_channel_topic, ChannelChange,
    ChannelId, ChannelKind, Content, IdentityId, Message, MessageId, SpaceId,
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
    /// Its one-line topic (empty = none).
    pub topic: String,
    /// The category it is filed under (empty = none).
    pub category: String,
    /// Its rank within the category (lower first).
    pub rank: i32,
    /// Text, or voice (the only kind that holds a call). `#general` is text.
    pub kind: ChannelKind,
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
                topic: String::new(),
                category: String::new(),
                rank: 0,
                kind: ChannelKind::Text,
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
    /// Whether `channel` is a listed VOICE channel (the only kind that holds a call).
    pub fn is_voice(&self, channel: &ChannelId) -> bool {
        self.channels
            .iter()
            .any(|view| view.id == *channel && view.kind == ChannelKind::Voice)
    }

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
        kind: ChannelKind,
        name: String,
        renamed: Option<OrderKey>,
        deleted: bool,
        topic: Option<(OrderKey, String)>,
        arranged: Option<(OrderKey, String, i32)>,
    }
    let changes: Vec<_> = changes.collect();
    let mut general_topic: Option<(OrderKey, String)> = None;
    let mut made: HashMap<ChannelId, Made> = HashMap::new();
    for (order, id, author, change) in &changes {
        if let Some((name, kind)) = change.creates() {
            // Validated already; the trimmed form is what every client shows.
            let name = validate_channel_name(name).unwrap_or_else(|_| name.to_string());
            made.insert(
                ChannelId::created_by(id),
                Made {
                    created: *order,
                    creator: (*author).clone(),
                    kind,
                    name,
                    renamed: None,
                    deleted: false,
                    topic: None,
                    arranged: None,
                },
            );
        }
    }
    for (order, _, _, change) in &changes {
        match change {
            ChannelChange::Create { .. } | ChannelChange::CreateVoice { .. } => {}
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
            ChannelChange::Topic { target, topic } => {
                let topic = validate_channel_topic(topic).unwrap_or_else(|_| topic.clone());
                if target.is_general() {
                    if general_topic
                        .as_ref()
                        .is_none_or(|(last, _)| *order > *last)
                    {
                        general_topic = Some((*order, topic));
                    }
                } else if let Some(channel) = made.get_mut(target) {
                    let newer = channel
                        .topic
                        .as_ref()
                        .is_none_or(|(last, _)| *order > *last);
                    if newer {
                        channel.topic = Some((*order, topic));
                    }
                }
            }
            ChannelChange::Arrange {
                target,
                category,
                rank,
            } => {
                if let Some(channel) = made.get_mut(target) {
                    let newer = channel
                        .arranged
                        .as_ref()
                        .is_none_or(|(last, _, _)| *order > *last);
                    if newer {
                        let category =
                            validate_category_name(category).unwrap_or_else(|_| category.clone());
                        channel.arranged = Some((*order, category, *rank));
                    }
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
            let (category, rank) = m
                .arranged
                .map_or((String::new(), 0), |(_, category, rank)| (category, rank));
            (
                m.created,
                ChannelView {
                    id,
                    name: m.name,
                    creator: Some(m.creator),
                    topic: m.topic.map(|(_, t)| t).unwrap_or_default(),
                    category,
                    rank,
                    kind: m.kind,
                },
            )
        })
        .collect();
    // Each category sorts at its first channel's (rank, create order); the
    // uncategorized group comes first.
    let mut category_key: HashMap<String, (i32, OrderKey)> = HashMap::new();
    for (created, view) in &rest {
        let key = (view.rank, *created);
        category_key
            .entry(view.category.clone())
            .and_modify(|k| *k = (*k).min(key))
            .or_insert(key);
    }
    rest.sort_by(|(a_created, a), (b_created, b)| {
        let group = |v: &ChannelView| {
            (
                !v.category.is_empty(),
                category_key.get(&v.category).copied(),
                v.category.clone(),
            )
        };
        group(a)
            .cmp(&group(b))
            .then((a.rank, *a_created).cmp(&(b.rank, *b_created)))
    });
    let mut list = ChannelList::default();
    if let Some(general) = list.channels.first_mut() {
        general.topic = general_topic.map(|(_, t)| t).unwrap_or_default();
    }
    list.channels.extend(rest.into_iter().map(|(_, view)| view));
    list.private = private.into_iter().map(|(_, link)| link).collect();
    list
}
