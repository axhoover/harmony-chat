//! A person's own entries (`Content::Personal`), shared by all their devices
//! through their note to self (docs/sync-model.md, R12).
//!
//! Per key, the entry with the greatest [`OrderKey`] wins, as in every other fold:
//! not wall time, so a device whose clock is off cannot win, and a leave made
//! after seeing a join (a later Lamport time) wins causally. Only entries the
//! account itself wrote count (the engine accepts them only in that account's own
//! note to self; the fold checks the author again).

use std::collections::BTreeMap;

use harmony_core_types::{
    Content, IdentityId, Message, PersonalKey, PersonalValue, SpaceFollow, SpaceId,
};

use crate::{order_key, ordered_valid, OrderKey};

/// The winning entry per key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersonalState {
    /// Per key: the winning entry's order key and value (`None` = cleared).
    pub entries: BTreeMap<PersonalKey, (OrderKey, Option<PersonalValue>)>,
}

impl PersonalState {
    /// What the person's devices should do about `space`, if anything was said.
    pub fn space(&self, space: &SpaceId) -> Option<&SpaceFollow> {
        match self.entries.get(&PersonalKey::Space(space.clone()))? {
            (_, Some(PersonalValue::Space(follow))) => Some(follow),
            (_, None) => None,
        }
    }

    /// Every space the person's devices should be in.
    pub fn joined_spaces(&self) -> Vec<(SpaceId, &SpaceFollow)> {
        self.entries
            .iter()
            .filter_map(|(key, (_, value))| match (key, value) {
                (PersonalKey::Space(space), Some(PersonalValue::Space(f))) if f.joined => {
                    Some((space.clone(), f))
                }
                _ => None,
            })
            .collect()
    }

    /// Every space the person left (their devices leave it too).
    pub fn left_spaces(&self) -> Vec<SpaceId> {
        self.entries
            .iter()
            .filter_map(|(key, (_, value))| match (key, value) {
                (PersonalKey::Space(space), Some(PersonalValue::Space(f))) if !f.joined => {
                    Some(space.clone())
                }
                _ => None,
            })
            .collect()
    }
}

/// Fold `owner`'s personal entries in `ops` (their note to self's log).
pub fn fold_personal(ops: &[Message], owner: &IdentityId) -> PersonalState {
    let mut state = PersonalState::default();
    for op in ordered_valid(ops) {
        let Content::Personal(entry) = &op.content else {
            continue;
        };
        if op.author != *owner {
            continue;
        }
        // Ordered ascending, so a later op always replaces an earlier one.
        state
            .entries
            .insert(entry.key.clone(), (order_key(op), entry.value.clone()));
    }
    state
}
