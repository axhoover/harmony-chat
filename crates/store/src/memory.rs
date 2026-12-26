//! In-memory store for headless engine tests; no I/O. Same total order and
//! idempotency semantics as [`RedbStore`](crate::RedbStore), without disk.

use std::collections::{BTreeMap, BTreeSet};

use harmony_core_types::{DeviceId, IdentityId, Message, MessageId, ProfileRecord, SpaceId};

use crate::{
    fork_point_epoch, fork_point_key, media_counter_key, membership_key, membership_space,
    message_blob_hashes, message_key, op_link_key, op_number_key, sent_op_key, sent_op_seq,
    space_bounds, AccountStore, ForkPointStore, GroupStateEntries, GroupStateStore,
    GroupStateWrite, MediaCounterStore, MembershipSlot, MembershipStore, MessageLog, OpLinkStore,
    ProfileStore, RelayMark, RelayMarkStore, SentOpStore, SpacePeerStore, SpaceTopicStore,
    StoreError, WriteBatch,
};

/// In-memory implementation of every persistence trait, for tests.
#[derive(Default)]
pub struct MemoryStore {
    /// Keyed by the same order-preserving byte key as `RedbStore`, so a
    /// `BTreeMap` yields the `(logical, MessageId)` total order directly.
    messages: BTreeMap<Vec<u8>, Message>,
    /// Each space's group-state entries, by OpenMLS storage key.
    group_state: BTreeMap<[u8; 32], BTreeMap<Vec<u8>, Vec<u8>>>,
    pending_commits: BTreeMap<[u8; 32], Vec<u8>>,
    relay_marks: BTreeMap<[u8; 32], Vec<RelayMark>>,
    /// Each space's durable commit buffer, oldest first.
    relay_commits: BTreeMap<[u8; 32], Vec<(u64, Vec<u8>)>>,
    /// Keyed by the same composite byte key as `RedbStore` (`media_counter_key`).
    media_counters: BTreeMap<Vec<u8>, u64>,
    profiles: BTreeMap<[u8; 32], ProfileRecord>,
    space_peers: BTreeMap<[u8; 32], Vec<u8>>,
    space_topic_keys: BTreeMap<[u8; 32], [u8; 32]>,
    accounts: BTreeMap<[u8; 32], Vec<u8>>,
    /// Keyed by the same `membership_key` as `RedbStore`.
    membership: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Keyed by the same `op_link_key` as `RedbStore`.
    op_links: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Keyed by the same `fork_point_key` as `RedbStore`.
    fork_points: BTreeMap<Vec<u8>, Vec<u8>>,
    op_numbers: BTreeMap<Vec<u8>, (DeviceId, u64)>,
    /// Keyed by the same `sent_op_key` as `RedbStore`.
    sent_ops: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl MemoryStore {
    /// A fresh, empty in-memory store.
    pub fn new() -> Self {
        Self::default()
    }
}

/// Nothing is durable in memory, so batching is a no-op.
impl WriteBatch for MemoryStore {}

impl MessageLog for MemoryStore {
    fn append(&mut self, message: Message) -> Result<(), StoreError> {
        let key = message_key(&message.space.0, message.time.logical, &message.id.0);
        // Idempotent: keep the first insertion, ignore redeliveries.
        self.messages.entry(key).or_insert(message);
        Ok(())
    }

    fn history(&self, space: &SpaceId) -> Result<Vec<Message>, StoreError> {
        let (lo, hi) = space_bounds(&space.0);
        Ok(self
            .messages
            .range(lo..=hi)
            .map(|(_key, message)| message.clone())
            .collect())
    }

    fn max_logical(&self, space: &SpaceId) -> Result<Option<u64>, StoreError> {
        let (lo, hi) = space_bounds(&space.0);
        Ok(self
            .messages
            .range(lo..=hi)
            .next_back()
            .map(|(_, message)| message.time.logical))
    }

    fn get(&self, space: &SpaceId, message: &MessageId) -> Result<Option<Message>, StoreError> {
        let (lo, hi) = space_bounds(&space.0);
        Ok(self
            .messages
            .range(lo..=hi)
            .rev()
            .find(|(_, m)| m.id == *message)
            .map(|(_, m)| m.clone()))
    }

    fn targeting(&self, space: &SpaceId, target: &MessageId) -> Result<Vec<Message>, StoreError> {
        // The fake scans; the redb store answers from its targets index. The range is
        // already in `(logical, id)` order.
        let (lo, hi) = space_bounds(&space.0);
        Ok(self
            .messages
            .range(lo..=hi)
            .filter(|(_, m)| m.content.target() == Some(target))
            .map(|(_, m)| m.clone())
            .collect())
    }

    fn blob_hashes(&self, space: &SpaceId) -> Result<Vec<[u8; 32]>, StoreError> {
        // The fake scans; the redb store answers from its reference-count index.
        let (lo, hi) = space_bounds(&space.0);
        let hashes: BTreeSet<[u8; 32]> = self
            .messages
            .range(lo..=hi)
            .flat_map(|(_, m)| message_blob_hashes(m))
            .collect();
        Ok(hashes.into_iter().collect())
    }

    fn remove(&mut self, space: &SpaceId, message: &MessageId) -> Result<(), StoreError> {
        let (lo, hi) = space_bounds(&space.0);
        let key = self
            .messages
            .range(lo..=hi)
            .find(|(_, m)| m.id == *message)
            .map(|(key, _)| key.clone());
        if let Some(key) = key {
            self.messages.remove(&key);
        }
        Ok(())
    }

    fn clear_space(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        let (lo, hi) = space_bounds(&space.0);
        let keys: Vec<Vec<u8>> = self
            .messages
            .range(lo..=hi)
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            self.messages.remove(&key);
        }
        Ok(())
    }

    fn delete_expired(&mut self, now_ms: u64) -> Result<Vec<(SpaceId, MessageId)>, StoreError> {
        let mut removed = Vec::new();
        self.messages.retain(|_key, message| {
            if message.is_expired(now_ms) {
                removed.push((message.space.clone(), message.id.clone()));
                false
            } else {
                true
            }
        });
        Ok(removed)
    }
}

impl GroupStateStore for MemoryStore {
    fn save_state(
        &mut self,
        space: &SpaceId,
        write: GroupStateWrite<'_>,
        pending_commit: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let entries = self.group_state.entry(space.0).or_default();
        if write.replace {
            entries.clear();
        }
        for key in write.delete {
            entries.remove(key);
        }
        for (key, value) in write.put {
            entries.insert(key.clone(), value.clone());
        }
        match pending_commit {
            Some(record) => {
                self.pending_commits.insert(space.0, record.to_vec());
            }
            None => {
                self.pending_commits.remove(&space.0);
            }
        }
        Ok(())
    }

    fn load_pending_commit(&self, space: &SpaceId) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.pending_commits.get(&space.0).cloned())
    }

    fn load_state(&self, space: &SpaceId) -> Result<GroupStateEntries, StoreError> {
        self.group_state
            .get(&space.0)
            .map(|entries| {
                entries
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            })
            .ok_or_else(|| StoreError::NotFound(space.clone()))
    }

    fn list_spaces(&self) -> Result<Vec<SpaceId>, StoreError> {
        Ok(self.group_state.keys().map(|k| SpaceId(*k)).collect())
    }

    fn delete_state(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        self.group_state.remove(&space.0);
        self.pending_commits.remove(&space.0);
        Ok(())
    }
}

impl SpacePeerStore for MemoryStore {
    fn save_peers(&mut self, space: &SpaceId, blob: &[u8]) -> Result<(), StoreError> {
        self.space_peers.insert(space.0, blob.to_vec());
        Ok(())
    }

    fn load_peers(&self, space: &SpaceId) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.space_peers.get(&space.0).cloned())
    }

    fn delete_peers(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        self.space_peers.remove(&space.0);
        Ok(())
    }
}

impl SpaceTopicStore for MemoryStore {
    fn save_topic_key(&mut self, space: &SpaceId, key: &[u8; 32]) -> Result<(), StoreError> {
        self.space_topic_keys.insert(space.0, *key);
        Ok(())
    }

    fn load_topic_key(&self, space: &SpaceId) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(self.space_topic_keys.get(&space.0).copied())
    }

    fn delete_topic_key(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        self.space_topic_keys.remove(&space.0);
        Ok(())
    }
}

impl MembershipStore for MemoryStore {
    fn save_membership(
        &mut self,
        slot: MembershipSlot,
        space: &SpaceId,
        blob: &[u8],
    ) -> Result<(), StoreError> {
        self.membership
            .insert(membership_key(slot, &space.0), blob.to_vec());
        Ok(())
    }

    fn load_membership(
        &self,
        slot: MembershipSlot,
        space: &SpaceId,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .membership
            .get(&membership_key(slot, &space.0))
            .cloned())
    }

    fn delete_membership(
        &mut self,
        slot: MembershipSlot,
        space: &SpaceId,
    ) -> Result<(), StoreError> {
        self.membership.remove(&membership_key(slot, &space.0));
        Ok(())
    }

    fn list_membership(&self, slot: MembershipSlot) -> Result<Vec<(SpaceId, Vec<u8>)>, StoreError> {
        self.membership
            .range(vec![slot.tag()]..)
            .take_while(|(key, _)| key.first() == Some(&slot.tag()))
            .map(|(key, blob)| Ok((membership_space(key)?, blob.clone())))
            .collect()
    }
}

impl ForkPointStore for MemoryStore {
    fn save_fork_point(
        &mut self,
        space: &SpaceId,
        epoch: u64,
        blob: &[u8],
    ) -> Result<(), StoreError> {
        self.fork_points
            .insert(fork_point_key(&space.0, epoch), blob.to_vec());
        Ok(())
    }

    fn load_fork_point(&self, space: &SpaceId, epoch: u64) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .fork_points
            .get(&fork_point_key(&space.0, epoch))
            .cloned())
    }

    fn fork_point_epochs(&self, space: &SpaceId) -> Result<Vec<u64>, StoreError> {
        Ok(self
            .fork_points
            .range(fork_point_key(&space.0, 0)..=fork_point_key(&space.0, u64::MAX))
            .filter_map(|(key, _)| fork_point_epoch(key))
            .collect())
    }

    fn delete_fork_point(&mut self, space: &SpaceId, epoch: u64) -> Result<(), StoreError> {
        self.fork_points.remove(&fork_point_key(&space.0, epoch));
        Ok(())
    }

    fn delete_fork_points(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        self.fork_points
            .retain(|key, _| key.get(..32) != Some(space.0.as_slice()));
        Ok(())
    }
}

impl SentOpStore for MemoryStore {
    fn save_sent_op(&mut self, space: &SpaceId, seq: u64, blob: &[u8]) -> Result<(), StoreError> {
        self.sent_ops
            .insert(sent_op_key(&space.0, seq), blob.to_vec());
        Ok(())
    }

    fn delete_sent_op(&mut self, space: &SpaceId, seq: u64) -> Result<(), StoreError> {
        self.sent_ops.remove(&sent_op_key(&space.0, seq));
        Ok(())
    }

    fn load_sent_ops(&self, space: &SpaceId) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
        Ok(self
            .sent_ops
            .range(sent_op_key(&space.0, 0)..=sent_op_key(&space.0, u64::MAX))
            .filter_map(|(key, blob)| sent_op_seq(key).map(|seq| (seq, blob.clone())))
            .collect())
    }

    fn delete_sent_ops(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        self.sent_ops
            .retain(|key, _| key.get(..32) != Some(space.0.as_slice()));
        Ok(())
    }
}

impl OpLinkStore for MemoryStore {
    fn save_op_link(
        &mut self,
        space: &SpaceId,
        device: &DeviceId,
        seq: u64,
        blob: &[u8],
    ) -> Result<(), StoreError> {
        self.op_links
            .insert(op_link_key(&space.0, &device.0, seq), blob.to_vec());
        Ok(())
    }

    fn load_op_link(
        &self,
        space: &SpaceId,
        device: &DeviceId,
        seq: u64,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .op_links
            .get(&op_link_key(&space.0, &device.0, seq))
            .cloned())
    }

    fn save_op_number(
        &mut self,
        space: &SpaceId,
        message: &MessageId,
        device: &DeviceId,
        seq: u64,
    ) -> Result<(), StoreError> {
        self.op_numbers
            .insert(op_number_key(&space.0, &message.0), (*device, seq));
        Ok(())
    }

    fn load_op_number(
        &self,
        space: &SpaceId,
        message: &MessageId,
    ) -> Result<Option<(DeviceId, u64)>, StoreError> {
        Ok(self
            .op_numbers
            .get(&op_number_key(&space.0, &message.0))
            .copied())
    }

    fn delete_op_links(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        self.op_links
            .retain(|key, _| key.get(..32) != Some(space.0.as_slice()));
        self.op_numbers
            .retain(|key, _| key.get(..32) != Some(space.0.as_slice()));
        Ok(())
    }
}

impl RelayMarkStore for MemoryStore {
    fn save_marks(&mut self, space: &SpaceId, marks: &[RelayMark]) -> Result<(), StoreError> {
        self.relay_marks.insert(space.0, marks.to_vec());
        Ok(())
    }

    fn load_marks(&self, space: &SpaceId) -> Result<Vec<RelayMark>, StoreError> {
        Ok(self.relay_marks.get(&space.0).cloned().unwrap_or_default())
    }

    fn list_marks(&self) -> Result<Vec<(SpaceId, Vec<RelayMark>)>, StoreError> {
        Ok(self
            .relay_marks
            .iter()
            .map(|(k, v)| (SpaceId(*k), v.clone()))
            .collect())
    }

    fn delete_marks(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        self.relay_marks.remove(&space.0);
        Ok(())
    }

    fn append_relay_commit(
        &mut self,
        space: &SpaceId,
        buffered_at_ms: u64,
        bytes: &[u8],
    ) -> Result<(), StoreError> {
        self.relay_commits
            .entry(space.0)
            .or_default()
            .push((buffered_at_ms, bytes.to_vec()));
        Ok(())
    }

    fn trim_relay_commits(&mut self, space: &SpaceId, keep: usize) -> Result<(), StoreError> {
        if keep == 0 {
            self.relay_commits.remove(&space.0);
        } else if let Some(commits) = self.relay_commits.get_mut(&space.0) {
            let drop = commits.len().saturating_sub(keep);
            commits.drain(..drop);
        }
        Ok(())
    }

    fn list_relay_commits(&self) -> Result<Vec<crate::SpaceCommits>, StoreError> {
        Ok(self
            .relay_commits
            .iter()
            .map(|(k, v)| (SpaceId(*k), v.clone()))
            .collect())
    }
}

impl MediaCounterStore for MemoryStore {
    fn save_media_counter(
        &mut self,
        space: &SpaceId,
        epoch: u64,
        kid: u64,
        reserved: u64,
    ) -> Result<(), StoreError> {
        self.media_counters
            .insert(media_counter_key(&space.0, epoch, kid), reserved);
        Ok(())
    }

    fn load_media_counter(
        &self,
        space: &SpaceId,
        epoch: u64,
        kid: u64,
    ) -> Result<Option<u64>, StoreError> {
        Ok(self
            .media_counters
            .get(&media_counter_key(&space.0, epoch, kid))
            .copied())
    }
}

impl AccountStore for MemoryStore {
    fn put_account(&mut self, identity: &IdentityId, record: &[u8]) -> Result<(), StoreError> {
        self.accounts.insert(identity.0, record.to_vec());
        Ok(())
    }

    fn list_accounts(&self) -> Result<Vec<(IdentityId, Vec<u8>)>, StoreError> {
        Ok(self
            .accounts
            .iter()
            .map(|(id, bytes)| (IdentityId(*id), bytes.clone()))
            .collect())
    }
}

impl ProfileStore for MemoryStore {
    fn upsert_profile(&mut self, record: ProfileRecord) -> Result<(), StoreError> {
        // Never go back a version; an equal version is the engine's tie-break
        // (docs/sync-model.md, F6), already decided by the caller.
        match self.profiles.get(&record.identity.0) {
            Some(current) if record.version < current.version => {}
            _ => {
                self.profiles.insert(record.identity.0, record);
            }
        }
        Ok(())
    }

    fn get_profile(&self, identity: &IdentityId) -> Result<Option<ProfileRecord>, StoreError> {
        Ok(self.profiles.get(&identity.0).cloned())
    }

    fn list_profiles(&self) -> Result<Vec<ProfileRecord>, StoreError> {
        Ok(self.profiles.values().cloned().collect())
    }
}
