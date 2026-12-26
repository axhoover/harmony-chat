//! Persisting a [`SpaceGroup`] as per-entry changes.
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
//! persisted ([`SpaceGroup::persisted`]): no I/O happens inside OpenMLS, this
//! crate stays free of the database, and every change is caught whichever
//! OpenMLS code path made it. The cost is that copy (the group's state is held
//! twice in memory) and one comparison of the map per save, which is a byte
//! comparison of unchanged values and far cheaper than the MLS work around it.

use std::collections::HashMap;

use harmony_core_types::{IdentityId, SignatureKey, SpaceId};
use openmls::prelude::{GroupId, MlsGroup, OpenMlsProvider};

use crate::error::CryptoError;
use crate::group::{ContextGuard, Incoming, SpaceGroup};

/// A group's OpenMLS storage entries, `(key, value)`, in key order: the whole
/// persisted state.
pub type StateEntries = Vec<(Vec<u8>, Vec<u8>)>;

/// The change to a group's OpenMLS storage since it was last persisted: what
/// [`SpaceGroup::state_delta`] returns and the store applies, as opaque
/// `(key, value)` byte pairs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateDelta {
    /// The delta is the WHOLE state: the stored entries must be dropped before
    /// `put` is applied. Set for the first save of a group, and after
    /// [`SpaceGroup::forget_persisted`].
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

impl SpaceGroup {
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

    /// The state of the epoch before the current one, as kept for D1 (the
    /// group as it was just before the last commit merged), with that epoch's
    /// number: the engine saves it as a FORK POINT (docs/sync-model.md R18).
    /// `None` when no previous epoch is kept (a fresh join, or after
    /// [`Self::forget_past_epochs`]).
    pub fn previous_state_entries(&self) -> Option<(u64, StateEntries)> {
        let previous = self.previous_epoch()?;
        let values = previous.provider.storage().values.read().ok()?;
        let mut entries: StateEntries =
            values.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        Some((previous.epoch, entries))
    }

    /// Go back to a FORK POINT and apply `commit` there (docs/sync-model.md
    /// R18): revive the group from `entries` (the state as an epoch began),
    /// drop any commit of ours that was staged in it, and process `commit` with
    /// every check a live commit gets (signatures, membership tag, leaf
    /// bindings, commit shape and `guard`). Returns the group at the epoch after
    /// and the commit's authenticated committer; `self` is not touched, so the
    /// caller decides whether to switch. The result counts as never persisted:
    /// its first save is a full write.
    ///
    /// Errors if `commit` is not a commit for that epoch, or fails any check (a
    /// commit of another branch fails the membership tag).
    pub fn fork_from(
        space: &SpaceId,
        entries: StateEntries,
        guard: ContextGuard,
        commit: &[u8],
    ) -> Result<(Self, IdentityId, SignatureKey), CryptoError> {
        let mut group = Self::load_state(space, entries)?;
        group.persisted = None;
        group.set_context_guard(guard);
        if group.has_pending_commit() {
            group.discard_pending_commit()?;
        }
        match group.process_incoming(commit)? {
            Incoming::MembershipChanged {
                committer,
                committer_device,
            } => Ok((group, committer, committer_device)),
            Incoming::Application { .. } | Incoming::Conflict { .. } => Err(CryptoError::Mls(
                "a fork point can only be left by a commit".into(),
            )),
        }
    }

    /// Revive a [`SpaceGroup`] from its persisted entries (the full state, as
    /// the store returns it). `space` must be the space the entries were
    /// saved for. The entries count as persisted, so the next save writes only
    /// what changes after this.
    ///
    /// Returns [`CryptoError::NotAMember`] if the entries hold no loadable group
    /// for `space`.
    pub fn load_state(space: &SpaceId, entries: StateEntries) -> Result<Self, CryptoError> {
        let provider = crate::provider::HarmonyProvider::default();
        let values: HashMap<Vec<u8>, Vec<u8>> = entries.into_iter().collect();
        {
            let mut storage = provider
                .storage()
                .values
                .write()
                .map_err(|_| CryptoError::Mls("provider storage lock poisoned".into()))?;
            *storage = values.clone();
        }
        let group_id = GroupId::from_slice(&space.0);
        let group = MlsGroup::load(provider.storage(), &group_id)
            .map_err(CryptoError::mls)?
            .ok_or_else(|| CryptoError::NotAMember(space.clone()))?;
        let mut revived = Self::from_parts(space.clone(), group, provider);
        revived.persisted = Some(values);
        Ok(revived)
    }
}

/// The flat key-value encoding of a [`crate::PendingMember`]'s key material
/// (DEFERRED.md #8): a count, then length-prefixed key and value bytes. Group state
/// is stored per entry instead (above); a pending member is small and written once.
pub(crate) fn encode_kv(map: &HashMap<Vec<u8>, Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(map.len() as u64).to_le_bytes());
    for (k, v) in map {
        out.extend_from_slice(&(k.len() as u64).to_le_bytes());
        out.extend_from_slice(k);
        out.extend_from_slice(&(v.len() as u64).to_le_bytes());
        out.extend_from_slice(v);
    }
    out
}

/// Decode [`encode_kv`]; a truncated blob is an error.
pub(crate) fn decode_kv(bytes: &[u8]) -> Result<HashMap<Vec<u8>, Vec<u8>>, CryptoError> {
    let mut cur = bytes;
    let count = read_u64(&mut cur)?;
    let mut map = HashMap::new();
    for _ in 0..count {
        let klen = read_len(&mut cur)?;
        let key = read_bytes(&mut cur, klen)?;
        let vlen = read_len(&mut cur)?;
        let value = read_bytes(&mut cur, vlen)?;
        map.insert(key, value);
    }
    Ok(map)
}

fn read_u64(cur: &mut &[u8]) -> Result<u64, CryptoError> {
    if cur.len() < 8 {
        return Err(CryptoError::Mls("truncated pending-member snapshot".into()));
    }
    let (head, tail) = cur.split_at(8);
    let mut buf = [0u8; 8];
    buf.copy_from_slice(head);
    *cur = tail;
    Ok(u64::from_le_bytes(buf))
}

fn read_len(cur: &mut &[u8]) -> Result<usize, CryptoError> {
    usize::try_from(read_u64(cur)?)
        .map_err(|_| CryptoError::Mls("pending-member snapshot length overflows".into()))
}

fn read_bytes(cur: &mut &[u8], len: usize) -> Result<Vec<u8>, CryptoError> {
    if cur.len() < len {
        return Err(CryptoError::Mls("truncated pending-member snapshot".into()));
    }
    let (head, tail) = cur.split_at(len);
    *cur = tail;
    Ok(head.to_vec())
}
