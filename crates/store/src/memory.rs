//! In-memory store for headless engine tests; no I/O. Same total order and
//! idempotency semantics as [`RedbStore`](crate::RedbStore), without disk.

use std::collections::BTreeMap;

use harmony_core_types::{ChannelId, IdentityId, Message, MessageId, ProfileRecord};

use crate::{
    channel_bounds, media_counter_key, membership_channel, membership_key, message_key,
    AccountStore, ChannelPeerStore, ChannelTopicStore, GroupStateStore, MediaCounterStore,
    MembershipSlot, MembershipStore, MessageLog, ProfileStore, RelayMark, RelayMarkStore,
    StoreError, WriteBatch,
};

/// In-memory implementation of every persistence trait, for tests.
#[derive(Default)]
pub struct MemoryStore {
    /// Keyed by the same order-preserving byte key as `RedbStore`, so a
    /// `BTreeMap` yields the `(logical, MessageId)` total order directly.
    messages: BTreeMap<Vec<u8>, Message>,
    group_state: BTreeMap<String, Vec<u8>>,
    pending_commits: BTreeMap<String, Vec<u8>>,
    relay_marks: BTreeMap<String, Vec<RelayMark>>,
    /// Keyed by the same composite byte key as `RedbStore` (`media_counter_key`).
    media_counters: BTreeMap<Vec<u8>, u64>,
    profiles: BTreeMap<[u8; 32], ProfileRecord>,
    channel_peers: BTreeMap<String, Vec<u8>>,
    channel_topic_keys: BTreeMap<String, [u8; 32]>,
    accounts: BTreeMap<[u8; 32], Vec<u8>>,
    /// Keyed by the same `membership_key` as `RedbStore`.
    membership: BTreeMap<Vec<u8>, Vec<u8>>,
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
        let key = message_key(&message.channel.0, message.time.logical, &message.id.0);
        // Idempotent: keep the first insertion, ignore redeliveries.
        self.messages.entry(key).or_insert(message);
        Ok(())
    }

    fn history(&self, channel: &ChannelId) -> Result<Vec<Message>, StoreError> {
        let (lo, hi) = channel_bounds(&channel.0);
        Ok(self
            .messages
            .range(lo..=hi)
            .map(|(_key, message)| message.clone())
            .collect())
    }

    fn max_logical(&self, channel: &ChannelId) -> Result<Option<u64>, StoreError> {
        let (lo, hi) = channel_bounds(&channel.0);
        Ok(self
            .messages
            .range(lo..=hi)
            .next_back()
            .map(|(_, message)| message.time.logical))
    }

    fn get(&self, channel: &ChannelId, message: &MessageId) -> Result<Option<Message>, StoreError> {
        let (lo, hi) = channel_bounds(&channel.0);
        Ok(self
            .messages
            .range(lo..=hi)
            .rev()
            .find(|(_, m)| m.id == *message)
            .map(|(_, m)| m.clone()))
    }

    fn targeting(
        &self,
        channel: &ChannelId,
        target: &MessageId,
    ) -> Result<Vec<Message>, StoreError> {
        // The fake scans; the redb store answers from its targets index. The range is
        // already in `(logical, id)` order.
        let (lo, hi) = channel_bounds(&channel.0);
        Ok(self
            .messages
            .range(lo..=hi)
            .filter(|(_, m)| m.content.target() == Some(target))
            .map(|(_, m)| m.clone())
            .collect())
    }

    fn remove(&mut self, channel: &ChannelId, message: &MessageId) -> Result<(), StoreError> {
        let (lo, hi) = channel_bounds(&channel.0);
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

    fn clear_channel(&mut self, channel: &ChannelId) -> Result<(), StoreError> {
        let (lo, hi) = channel_bounds(&channel.0);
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

    fn delete_expired(&mut self, now_ms: u64) -> Result<Vec<(ChannelId, MessageId)>, StoreError> {
        let mut removed = Vec::new();
        self.messages.retain(|_key, message| {
            if message.is_expired(now_ms) {
                removed.push((message.channel.clone(), message.id.clone()));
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
        channel: &ChannelId,
        blob: &[u8],
        pending_commit: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        self.group_state.insert(channel.0.clone(), blob.to_vec());
        match pending_commit {
            Some(record) => {
                self.pending_commits
                    .insert(channel.0.clone(), record.to_vec());
            }
            None => {
                self.pending_commits.remove(&channel.0);
            }
        }
        Ok(())
    }

    fn load_pending_commit(&self, channel: &ChannelId) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.pending_commits.get(&channel.0).cloned())
    }

    fn load_state(&self, channel: &ChannelId) -> Result<Vec<u8>, StoreError> {
        self.group_state
            .get(&channel.0)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(channel.clone()))
    }

    fn list_channels(&self) -> Result<Vec<ChannelId>, StoreError> {
        Ok(self
            .group_state
            .keys()
            .map(|k| ChannelId(k.clone()))
            .collect())
    }

    fn delete_state(&mut self, channel: &ChannelId) -> Result<(), StoreError> {
        self.group_state.remove(&channel.0);
        self.pending_commits.remove(&channel.0);
        Ok(())
    }
}

impl ChannelPeerStore for MemoryStore {
    fn save_peers(&mut self, channel: &ChannelId, blob: &[u8]) -> Result<(), StoreError> {
        self.channel_peers.insert(channel.0.clone(), blob.to_vec());
        Ok(())
    }

    fn load_peers(&self, channel: &ChannelId) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.channel_peers.get(&channel.0).cloned())
    }

    fn delete_peers(&mut self, channel: &ChannelId) -> Result<(), StoreError> {
        self.channel_peers.remove(&channel.0);
        Ok(())
    }
}

impl ChannelTopicStore for MemoryStore {
    fn save_topic_key(&mut self, channel: &ChannelId, key: &[u8; 32]) -> Result<(), StoreError> {
        self.channel_topic_keys.insert(channel.0.clone(), *key);
        Ok(())
    }

    fn load_topic_key(&self, channel: &ChannelId) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(self.channel_topic_keys.get(&channel.0).copied())
    }

    fn delete_topic_key(&mut self, channel: &ChannelId) -> Result<(), StoreError> {
        self.channel_topic_keys.remove(&channel.0);
        Ok(())
    }
}

impl MembershipStore for MemoryStore {
    fn save_membership(
        &mut self,
        slot: MembershipSlot,
        channel: &ChannelId,
        blob: &[u8],
    ) -> Result<(), StoreError> {
        self.membership
            .insert(membership_key(slot, &channel.0), blob.to_vec());
        Ok(())
    }

    fn load_membership(
        &self,
        slot: MembershipSlot,
        channel: &ChannelId,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .membership
            .get(&membership_key(slot, &channel.0))
            .cloned())
    }

    fn delete_membership(
        &mut self,
        slot: MembershipSlot,
        channel: &ChannelId,
    ) -> Result<(), StoreError> {
        self.membership.remove(&membership_key(slot, &channel.0));
        Ok(())
    }

    fn list_membership(
        &self,
        slot: MembershipSlot,
    ) -> Result<Vec<(ChannelId, Vec<u8>)>, StoreError> {
        self.membership
            .range(vec![slot.tag()]..)
            .take_while(|(key, _)| key.first() == Some(&slot.tag()))
            .map(|(key, blob)| Ok((membership_channel(key)?, blob.clone())))
            .collect()
    }
}

impl RelayMarkStore for MemoryStore {
    fn save_marks(&mut self, channel: &ChannelId, marks: &[RelayMark]) -> Result<(), StoreError> {
        self.relay_marks.insert(channel.0.clone(), marks.to_vec());
        Ok(())
    }

    fn load_marks(&self, channel: &ChannelId) -> Result<Vec<RelayMark>, StoreError> {
        Ok(self
            .relay_marks
            .get(&channel.0)
            .cloned()
            .unwrap_or_default())
    }

    fn list_marks(&self) -> Result<Vec<(ChannelId, Vec<RelayMark>)>, StoreError> {
        Ok(self
            .relay_marks
            .iter()
            .map(|(k, v)| (ChannelId(k.clone()), v.clone()))
            .collect())
    }

    fn delete_marks(&mut self, channel: &ChannelId) -> Result<(), StoreError> {
        self.relay_marks.remove(&channel.0);
        Ok(())
    }
}

impl MediaCounterStore for MemoryStore {
    fn save_media_counter(
        &mut self,
        channel: &ChannelId,
        epoch: u64,
        kid: u64,
        reserved: u64,
    ) -> Result<(), StoreError> {
        self.media_counters
            .insert(media_counter_key(&channel.0, epoch, kid), reserved);
        Ok(())
    }

    fn load_media_counter(
        &self,
        channel: &ChannelId,
        epoch: u64,
        kid: u64,
    ) -> Result<Option<u64>, StoreError> {
        Ok(self
            .media_counters
            .get(&media_counter_key(&channel.0, epoch, kid))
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
        // Last-writer-wins: keep the existing record unless the new one is newer.
        match self.profiles.get(&record.identity.0) {
            Some(current) if record.version <= current.version => {}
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
