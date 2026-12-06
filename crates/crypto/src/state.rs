//! Persisting a [`ChannelGroup`] as per-entry changes.
//!
//! The pinned `openmls_rust_crypto` provider keeps all of a group's MLS state in
//! an in-memory `MemoryStorage`, a map from OpenMLS storage key to value whose
//! backing `values` field is public. `harmony-store` keeps the same map on disk,
//! one row per entry. Most operations change few entries: an application
//! message changes only the message-secrets entry (about 2 KB at 2 members, 3.5
//! KB at 32), while the ratchet tree, the largest entry, grows with the member
//! count and changes only on a commit. So instead of a snapshot of the whole map,
//! a save writes the [`StateDelta`] since the previous save.
//!
//! The delta is computed by comparing the map with a copy of what was last
//! persisted ([`ChannelGroup::persisted`]): no I/O happens inside OpenMLS, this
//! crate stays free of the database, and every change is caught whichever
//! OpenMLS code path made it. The cost is that copy (the group's state is held
//! twice in memory) and one comparison of the map per save, which is a byte
//! comparison of unchanged values and far cheaper than the MLS work around it.

use std::collections::HashMap;

use harmony_core_types::ChannelId;
use openmls::prelude::{GroupId, MlsGroup, OpenMlsProvider};
use openmls_rust_crypto::OpenMlsRustCrypto;

use crate::error::CryptoError;
use crate::group::ChannelGroup;

/// A group's OpenMLS storage entries, `(key, value)`, in key order: the whole
/// persisted state.
pub type StateEntries = Vec<(Vec<u8>, Vec<u8>)>;

/// The change to a group's OpenMLS storage since it was last persisted: what
/// [`ChannelGroup::state_delta`] returns and the store applies, as opaque
/// `(key, value)` byte pairs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateDelta {
    /// The delta is the WHOLE state: the stored entries must be dropped before
    /// `put` is applied. Set for the first save of a group, and after
    /// [`ChannelGroup::forget_persisted`].
    pub replace: bool,
    /// Entries added or changed, in key order.
    pub put: StateEntries,
    /// Keys removed, in key order.
    pub delete: Vec<Vec<u8>>,
}

impl StateDelta {
    /// Whether applying this delta would change nothing.
    pub fn is_empty(&self) -> bool {
        !self.replace && self.put.is_empty() && self.delete.is_empty()
    }
}

impl ChannelGroup {
    /// The change to this group's state since it was last persisted (see
    /// [`Self::mark_persisted`]), or the whole state, with
    /// [`StateDelta::replace`] set, if that is unknown.
    ///
    /// Does not change the group: the caller writes the delta, then calls
    /// [`Self::mark_persisted`] only once the write has succeeded, so a failed
    /// write is retried in full by the next save.
    pub fn state_delta(&self) -> Result<StateDelta, CryptoError> {
        let values = self
            .provider
            .storage()
            .values
            .read()
            .map_err(|_| CryptoError::Mls("provider storage lock poisoned".into()))?;
        let mut delta = match &self.persisted {
            None => StateDelta {
                replace: true,
                put: values.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                delete: Vec::new(),
            },
            Some(persisted) => StateDelta {
                replace: false,
                put: values
                    .iter()
                    .filter(|(k, v)| persisted.get(*k) != Some(*v))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                delete: persisted
                    .keys()
                    .filter(|k| !values.contains_key(*k))
                    .cloned()
                    .collect(),
            },
        };
        delta.put.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        delta.delete.sort_unstable();
        Ok(delta)
    }

    /// Record that `delta` (from [`Self::state_delta`], with no change to the
    /// group in between) is now persisted, so the next delta starts from it.
    pub fn mark_persisted(&mut self, delta: StateDelta) {
        if delta.replace {
            self.persisted = Some(delta.put.into_iter().collect());
            return;
        }
        // A partial delta only ever follows a known state; with none, stay
        // unknown so the next save is a full write.
        let Some(persisted) = self.persisted.as_mut() else {
            return;
        };
        for key in delta.delete {
            persisted.remove(&key);
        }
        persisted.extend(delta.put);
    }

    /// Forget what is persisted, so the next [`Self::state_delta`] is a full
    /// write. For when a write that was reported done did not reach the disk (a
    /// store batch that failed to commit after its writes succeeded).
    pub fn forget_persisted(&mut self) {
        self.persisted = None;
    }

    /// Every entry of this group's state, in key order: the full state that
    /// [`Self::load_state`] revives. For tests and measurement; persistence
    /// uses [`Self::state_delta`].
    pub fn state_entries(&self) -> Result<StateEntries, CryptoError> {
        let values = self
            .provider
            .storage()
            .values
            .read()
            .map_err(|_| CryptoError::Mls("provider storage lock poisoned".into()))?;
        let mut entries: Vec<_> = values.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        Ok(entries)
    }

    /// Revive a [`ChannelGroup`] from its persisted entries (the full state, as
    /// the store returns it). `channel` must be the channel the entries were
    /// saved for. The entries count as persisted, so the next save writes only
    /// what changes after this.
    ///
    /// Returns [`CryptoError::NotAMember`] if the entries hold no loadable group
    /// for `channel`.
    pub fn load_state(channel: &ChannelId, entries: StateEntries) -> Result<Self, CryptoError> {
        let provider = OpenMlsRustCrypto::default();
        let values: HashMap<Vec<u8>, Vec<u8>> = entries.into_iter().collect();
        {
            let mut storage = provider
                .storage()
                .values
                .write()
                .map_err(|_| CryptoError::Mls("provider storage lock poisoned".into()))?;
            *storage = values.clone();
        }
        let group_id = GroupId::from_slice(channel.0.as_bytes());
        let group = MlsGroup::load(provider.storage(), &group_id)
            .map_err(CryptoError::mls)?
            .ok_or_else(|| CryptoError::NotAMember(channel.clone()))?;
        let mut revived = Self::from_parts(channel.clone(), group, provider);
        revived.persisted = Some(values);
        Ok(revived)
    }
}
