//! Leaving a channel so the other members know (DEFERRED.md #35).
//!
//! A leaving device sends a logged [`Content::Leave`] ([`Engine::announce_leave`])
//! and then purges its local state. Every member that receives it marks every leaf
//! of the author's ACCOUNT as departing ([`Engine::on_leave_op`]); the author's
//! other devices leave too. The departing leaves are then removed by ONE
//! designated member, through the same path that removes revoked devices
//! ([`Engine::remove_revoked_leaves`]), so leaving never adds a second concurrent
//! commit (DEFERRED.md #5). Each applied commit prunes the devices it removed
//! ([`Engine::prune_departures`]).
//!
//! The departing set is per channel and durable, because the `Leave` op that
//! marked it is processed once (MLS refuses to decrypt a frame twice) and a restart
//! must not forget a removal that is still owed.

use super::*;
use harmony_store::MembershipSlot;

/// Load every channel's persisted departing set. An undecodable row is
/// corruption and fails the load, like any other store row.
pub(super) fn load_all<S: EngineStore>(
    store: &S,
) -> Result<HashMap<ChannelId, BTreeSet<[u8; 32]>>, EngineError> {
    let mut out = HashMap::new();
    for (channel, blob) in store.list_membership(MembershipSlot::Departures)? {
        let devices: Vec<[u8; 32]> =
            postcard::from_bytes(&blob).map_err(|e| EngineError::Serialization(e.to_string()))?;
        if !devices.is_empty() {
            out.insert(channel, devices.into_iter().collect());
        }
    }
    Ok(out)
}

impl<S: EngineStore> Engine<S> {
    /// Tell `channel`'s other members that this ACCOUNT is leaving it: encrypt one
    /// [`Content::Leave`] at the current epoch and return its broadcast. Call it
    /// BEFORE [`Self::leave_channel`] and before tearing down the overlay, so the
    /// frame can still go out.
    ///
    /// Unlike [`Self::send_op`], it is never deferred behind a pending commit or a
    /// catch-up (we are about to drop the channel, so a queued send would be lost)
    /// and is not echoed into our log (which is about to be purged). Best-effort:
    /// a member that never receives it, live or through another member's catch-up
    /// buffer, keeps our leaf until someone else removes it.
    pub fn announce_leave(
        &mut self,
        channel: &ChannelId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        if !matches!(self.channels.get(channel), Some(ChannelEntry::Active(_))) {
            return Err(EngineError::NotJoined(channel.clone()));
        }
        let content = Content::Leave;
        let logical = self.clock.tick();
        let message = Message {
            id: message_id(&self.me, channel, logical, &content)?,
            channel: channel.clone(),
            author: self.me.clone(),
            time: SendTime {
                logical,
                wall_clock_ms: now_ms,
            },
            content,
            lifetime_ms: None,
        };
        let plaintext = encode_payload(&AppPayload::Chat(message))?;
        let mls = match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => a.group.encrypt_app(&self.signer, &plaintext)?,
            _ => return Err(EngineError::NotJoined(channel.clone())),
        };
        let mut step = EngineStep::default();
        step.push(Outbound::broadcast(channel.clone(), frame_live(&mls)));
        Ok(step)
    }

    /// Whether `device_key`'s leaf in `channel` belongs to an account that left
    /// and has not been removed yet. An inviter uses this to tell a returning
    /// device (queue its KeyPackage until the old leaf is gone) from a device
    /// that is merely reconnecting (skip it).
    pub fn is_departing(&self, channel: &ChannelId, device_key: &[u8; 32]) -> bool {
        self.departing
            .get(channel)
            .is_some_and(|set| set.contains(device_key))
    }

    /// A [`Content::Leave`] from `author` was just logged on `channel`: mark every
    /// leaf of that account as departing, then remove them now if we are the
    /// designated member. When the author is OUR account (another of our devices
    /// left), emit [`EngineEvent::AccountLeftChannel`] so the host leaves here too.
    pub(super) fn on_leave_op(
        &mut self,
        channel: &ChannelId,
        author: &IdentityId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let devices: Vec<[u8; 32]> = match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => a
                .group
                .devices()
                .into_iter()
                .filter(|(_, d)| &d.identity == author)
                .map(|(_, d)| d.device_key)
                .collect(),
            _ => return Ok(()),
        };
        if author == &self.me {
            step.events
                .push(EngineEvent::AccountLeftChannel(channel.clone()));
            return Ok(());
        }
        if devices.is_empty() {
            return Ok(());
        }
        let set = self.departing.entry(channel.clone()).or_default();
        let before = set.len();
        set.extend(devices);
        if set.len() != before {
            self.persist_departures(channel)?;
        }
        self.remove_revoked_leaves(channel, now_ms, step)
    }

    /// Forget departing devices that no longer have a leaf in `channel` (a commit
    /// removed them). Called on every epoch advance.
    pub(super) fn prune_departures(&mut self, channel: &ChannelId) -> Result<(), EngineError> {
        let Some(set) = self.departing.get_mut(channel) else {
            return Ok(());
        };
        let seated: BTreeSet<[u8; 32]> = match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => a
                .group
                .devices()
                .into_iter()
                .map(|(_, d)| d.device_key)
                .collect(),
            _ => return Ok(()),
        };
        let before = set.len();
        set.retain(|device| seated.contains(device));
        if set.len() != before {
            self.persist_departures(channel)?;
        }
        Ok(())
    }

    /// The departing devices of `channel` (empty if none).
    pub(super) fn departing_devices(&self, channel: &ChannelId) -> BTreeSet<[u8; 32]> {
        self.departing.get(channel).cloned().unwrap_or_default()
    }

    /// Drop `channel`'s departing set, in memory and on disk (we left it).
    pub(super) fn forget_departures(&mut self, channel: &ChannelId) -> Result<(), EngineError> {
        self.departing.remove(channel);
        self.store
            .delete_membership(MembershipSlot::Departures, channel)?;
        Ok(())
    }

    /// Write `channel`'s departing set (or delete the row once it is empty).
    fn persist_departures(&mut self, channel: &ChannelId) -> Result<(), EngineError> {
        match self.departing.get(channel).filter(|set| !set.is_empty()) {
            Some(set) => {
                let devices: Vec<[u8; 32]> = set.iter().copied().collect();
                let blob = postcard::to_allocvec(&devices)
                    .map_err(|e| EngineError::Serialization(e.to_string()))?;
                self.store
                    .save_membership(MembershipSlot::Departures, channel, &blob)?;
            }
            None => {
                self.departing.remove(channel);
                self.store
                    .delete_membership(MembershipSlot::Departures, channel)?;
            }
        }
        Ok(())
    }
}
