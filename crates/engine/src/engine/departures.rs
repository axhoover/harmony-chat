//! Leaving a space so the other members know (DEFERRED.md #35).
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
//! The departing set is per space and durable, because the `Leave` op that
//! marked it is processed once (MLS refuses to decrypt a frame twice) and a restart
//! must not forget a removal that is still owed.

use super::*;
use harmony_store::MembershipSlot;

/// Load every space's persisted departing set. An undecodable row is
/// corruption and fails the load, like any other store row.
pub(super) fn load_all<S: EngineStore>(
    store: &S,
) -> Result<HashMap<SpaceId, BTreeSet<SignatureKey>>, EngineError> {
    let mut out = HashMap::new();
    for (space, blob) in store.list_membership(MembershipSlot::Departures)? {
        let devices: Vec<SignatureKey> =
            postcard::from_bytes(&blob).map_err(|e| EngineError::Serialization(e.to_string()))?;
        if !devices.is_empty() {
            out.insert(space, devices.into_iter().collect());
        }
    }
    Ok(out)
}

impl<S: EngineStore> Engine<S> {
    /// Tell `space`'s other members that this ACCOUNT is leaving it: encrypt one
    /// [`Content::Leave`] at the current epoch and return its broadcast. Call it
    /// BEFORE [`Self::leave_space`] and before tearing down the overlay, so the
    /// frame can still go out.
    ///
    /// Unlike [`Self::send_op`], it is never deferred behind a pending commit or a
    /// catch-up (we are about to drop the space, so a queued send would be lost)
    /// and is not echoed into our log (which is about to be purged). Best-effort:
    /// a member that never receives it, live or through another member's catch-up
    /// buffer, keeps our leaf until someone else removes it.
    ///
    /// The OWNER of a space with other members is refused
    /// ([`EngineError::OwnerMustTransfer`]): transfer ownership first.
    pub fn announce_leave(
        &mut self,
        space: &SpaceId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let others = match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a.group.members().iter().any(|m| m != &self.me),
            _ => return Err(EngineError::NotJoined(space.clone())),
        };
        // Nobody else may remove the owner's devices (every member refuses such
        // a commit), so an owner who simply left would stay seated for good and
        // the space would have no one to run it: hand it over first.
        if others && self.role_table(space).is_owner(&self.me) {
            return Err(EngineError::OwnerMustTransfer);
        }
        let content = Content::Leave;
        let logical = self.tick_clock(space);
        let message = Message {
            id: message_id(&self.me, space, logical, &content)?,
            space: space.clone(),
            author: self.me.clone(),
            time: SendTime {
                logical,
                wall_clock_ms: now_ms,
            },
            content,
            lifetime_ms: None,
        };
        // Numbered and linked like every op (D4, rule R16): the leaver's last
        // op anchors its earlier ones, so members who missed one can still take
        // it from any other member's copy once the leaver is gone.
        let number = match (self.direct.contains_key(space), self.epoch(space)) {
            (false, Some(epoch)) => {
                let seq = self.assign_op_seq(space, &message.id, epoch, now_ms)?;
                Some(self.link_own_op(space, seq, &message)?)
            }
            _ => None,
        };
        let plaintext = encode_numbered(&AppPayload::Chat(message), number)?;
        let mls = match self.spaces.get_mut(space) {
            Some(SpaceEntry::Active(a)) => a.group.encrypt_app(&self.signer, &plaintext)?,
            _ => return Err(EngineError::NotJoined(space.clone())),
        };
        let mut step = EngineStep::default();
        step.push(Outbound::broadcast(space.clone(), frame_live(&mls)));
        Ok(step)
    }

    /// Whether `device_key`'s leaf in `space` belongs to an account that left
    /// and has not been removed yet. An inviter uses this to tell a returning
    /// device (queue its KeyPackage until the old leaf is gone) from a device
    /// that is merely reconnecting (skip it).
    pub fn is_departing(&self, space: &SpaceId, device_key: &SignatureKey) -> bool {
        self.departing
            .get(space)
            .is_some_and(|set| set.contains(device_key))
    }

    /// A [`Content::Leave`] from `author` was just logged on `space`: mark every
    /// leaf of that account as departing, then remove them now if we are the
    /// designated member. When the author is OUR account (another of our devices
    /// left), emit [`EngineEvent::AccountLeftSpace`] so the host leaves here too.
    pub(super) fn on_leave_op(
        &mut self,
        space: &SpaceId,
        author: &IdentityId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let devices: Vec<SignatureKey> = match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a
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
                .push(EngineEvent::AccountLeftSpace(space.clone()));
            return Ok(());
        }
        if devices.is_empty() {
            return Ok(());
        }
        let set = self.departing.entry(space.clone()).or_default();
        let before = set.len();
        set.extend(devices);
        if set.len() != before {
            self.persist_departures(space)?;
        }
        self.remove_revoked_leaves(space, now_ms, step)
    }

    /// Forget departing devices that no longer have a leaf in `space` (a commit
    /// removed them). Called on every epoch advance.
    pub(super) fn prune_departures(&mut self, space: &SpaceId) -> Result<(), EngineError> {
        let Some(set) = self.departing.get_mut(space) else {
            return Ok(());
        };
        let seated: BTreeSet<SignatureKey> = match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a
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
            self.persist_departures(space)?;
        }
        Ok(())
    }

    /// The departing devices of `space` (empty if none).
    pub(super) fn departing_devices(&self, space: &SpaceId) -> BTreeSet<SignatureKey> {
        self.departing.get(space).cloned().unwrap_or_default()
    }

    /// Drop `space`'s departing set, in memory and on disk (we left it).
    pub(super) fn forget_departures(&mut self, space: &SpaceId) -> Result<(), EngineError> {
        self.departing.remove(space);
        self.store
            .delete_membership(MembershipSlot::Departures, space)?;
        Ok(())
    }

    /// Write `space`'s departing set (or delete the row once it is empty).
    fn persist_departures(&mut self, space: &SpaceId) -> Result<(), EngineError> {
        match self.departing.get(space).filter(|set| !set.is_empty()) {
            Some(set) => {
                let devices: Vec<SignatureKey> = set.iter().cloned().collect();
                let blob = postcard::to_allocvec(&devices)
                    .map_err(|e| EngineError::Serialization(e.to_string()))?;
                self.store
                    .save_membership(MembershipSlot::Departures, space, &blob)?;
            }
            None => {
                self.departing.remove(space);
                self.store
                    .delete_membership(MembershipSlot::Departures, space)?;
            }
        }
        Ok(())
    }
}
