//! Per-device op numbering, explicit acknowledgements, and what they drive
//! (docs/sync-model.md D4, D5 and rule R2).
//!
//! - **Numbering.** Every chat op we send in a space carries our DEVICE's next
//!   sequence number ([`KIND_OP`](super::codec)), assigned when it is encrypted;
//!   a resend keeps the number. The counter survives leaving the space, so a
//!   device that rejoins never reuses a number its old peers hold.
//! - **What we hold.** Every numbered op we decrypt (live, catch-up, the relay
//!   folder) is recorded per originating device as [`OpRanges`], durably
//!   (`MembershipSlot::DeliveryIn`). A number above the next expected one is a
//!   visible gap: we ask for catch-up.
//! - **Acknowledgements.** We tell the space what we hold with an [`AckBeat`] on
//!   the signal lane: soon after it changes ([`ACK_MIN_INTERVAL_MS`]) and on a
//!   heartbeat ([`ACK_REFRESH_MS`]). Our own entry lists every op we sent, so a
//!   peer sees a tail it is missing too.
//! - **Pruning.** The store-and-forward buffer drops a frame once every roster
//!   device that needs it acknowledges holding it ([`HoldJudge`]), never because
//!   a device sent something (F2b). A device needs an op sent in an epoch at or
//!   after the one it was seated in (`joined`).
//! - **Delivery and repair.** For each op we sent (`MembershipSlot::DeliveryOut`)
//!   the acks say who holds it: the first other device to hold it makes it
//!   "received" ([`EngineEvent::MessageDelivered`], which also overrides an
//!   earlier "not sent" mark, F5); once every device that needs it holds it we
//!   stop tracking it. ("Handed on" is the runner's
//!   [`EngineEvent::MessageSent`]: a neighbour or the relay took it.) A device
//!   whose fresh ack still lacks it
//!   gets it again: we resend the op, same number, at the current epoch, with
//!   backoff (the previous epoch's keys are gone after ten minutes, D1, so only
//!   its author can repair it under MLS).
//!
//! Direct conversations send no beats (they have no signal carrier), so their
//! frames are pruned by the TTL and their marks stay as the runner sets them.

use super::*;

use harmony_core_types::{AckBeat, HeldOps, OpRanges};

/// The buffer tag of an application frame we hold: its epoch from the cleartext
/// framing (none when unreadable: then only the TTL reaps it) and its op number.
pub(super) fn app_frame_tag(bytes: &[u8], op: Option<OpRef>) -> FrameTag {
    match harmony_crypto::frame_meta(bytes) {
        Ok(meta) => FrameTag::app(meta.epoch, op),
        Err(_) => FrameTag {
            kind: FrameKind::App,
            epoch: None,
            op,
        },
    }
}

/// Soonest a changed acknowledgement is sent again: changes inside this window
/// ride one beat.
pub(super) const ACK_MIN_INTERVAL_MS: u64 = 2_000;
/// Heartbeat of the acknowledgement, sent even when nothing changed, so a peer
/// that missed a beat (or just joined) learns what we hold.
pub(super) const ACK_REFRESH_MS: u64 = 60_000;
/// How long after sending an op we wait before resending it to a device whose
/// acknowledgement (made after the send) still lacks it.
pub(super) const RESEND_AFTER_MS: u64 = 30_000;
/// Most times one op is resent.
pub(super) const MAX_RESENDS: u8 = 5;
/// The first resend backoff; it doubles with each resend.
pub(super) const RESEND_BACKOFF_MS: u64 = 60_000;
/// How long we track an op we sent that has not reached everyone (the relay
/// buffer's TTL: past it, nobody can serve it to a late device either).
pub(super) const SENT_KEEP_MS: u64 = harmony_relay::DEFAULT_TTL_MS;
/// Most sent ops tracked per space; the oldest goes first.
pub(super) const MAX_SENT_TRACKED: usize = 4096;
/// Soonest a visible gap asks for catch-up again on the same space.
pub(super) const GAP_ASK_INTERVAL_MS: u64 = 10_000;

/// One op we sent and have not seen reach every device that needs it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct SentOp {
    pub(super) id: MessageId,
    /// The epoch it was (last) encrypted in.
    pub(super) epoch: u64,
    /// When it was first sent.
    pub(super) sent_ms: u64,
    pub(super) resends: u8,
    /// Not before this time may it be resent again.
    pub(super) next_resend_ms: u64,
    /// Another device holds it (the "received" event fired).
    pub(super) received: bool,
}

/// The durable record of what we SEND in a space.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct DeliveryOut {
    /// The last sequence number we used (0: none yet).
    pub(super) last_seq: u64,
    /// Ops not yet held everywhere, by sequence number.
    pub(super) sent: BTreeMap<u64, SentOp>,
    /// The epoch each roster device was seated in, as we saw it (0: before we
    /// started tracking, so it needs everything we hold).
    pub(super) joined: BTreeMap<DeviceId, u64>,
    /// `joined` has been seeded from a roster.
    pub(super) roster_seen: bool,
}

/// The durable record of what we HOLD in a space.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct DeliveryIn {
    pub(super) held: BTreeMap<DeviceId, OpRanges>,
    /// Per device, the highest op it had sent when we first heard from it with
    /// nothing of its held: older ops were sent before we could read them, so
    /// they are no tail of ours to fetch. (A lost op after that is still
    /// repaired: its author resends what our acknowledgement lacks.)
    pub(super) floor: BTreeMap<DeviceId, u64>,
}

/// The newest acknowledgement a roster device sent us.
#[derive(Clone, Debug)]
pub(super) struct PeerAck {
    pub(super) sent_ms: u64,
    /// When WE received it (our clock), for [`Engine::clear_unconfirmed_behind`].
    pub(super) received_ms: u64,
    pub(super) epoch: u64,
    pub(super) held: HashMap<DeviceId, OpRanges>,
}

impl PeerAck {
    pub(super) fn holds(&self, op: &OpRef) -> bool {
        self.held
            .get(&op.device)
            .is_some_and(|r| r.contains(op.seq))
    }
}

/// A space's delivery bookkeeping: the two durable records plus the peers'
/// acknowledgements (memory only: they repeat).
#[derive(Debug, Default)]
pub(super) struct SpaceDelivery {
    pub(super) out: DeliveryOut,
    pub(super) inn: DeliveryIn,
    pub(super) peers: HashMap<DeviceId, PeerAck>,
    /// The sequence number of each tracked op, by id (rebuilt from `out.sent`).
    by_id: HashMap<MessageId, u64>,
    acks_changed: bool,
    last_ack_ms: Option<u64>,
    last_gap_ask_ms: Option<u64>,
}

impl SpaceDelivery {
    fn index(&mut self) {
        self.by_id = self
            .out
            .sent
            .iter()
            .map(|(seq, op)| (op.id.clone(), *seq))
            .collect();
    }
}

/// Whether a roster device holds a buffered frame, judged from explicit
/// acknowledgements. Built once per prune (an owned snapshot, so the relay can
/// be borrowed mutably while it judges).
#[derive(Default)]
pub(super) struct HoldJudge {
    me: Option<DeviceId>,
    spaces: HashMap<SpaceId, SpaceJudge>,
}

struct SpaceJudge {
    roster: Vec<DeviceId>,
    joined: BTreeMap<DeviceId, u64>,
    peers: HashMap<DeviceId, (u64, HashMap<DeviceId, OpRanges>)>,
}

impl HoldJudge {
    /// Every roster device of `space` that needs the frame holds it. A space we
    /// hold no judgement for keeps everything (the TTL reaps it).
    pub(super) fn held(&self, space: &SpaceId, tag: &FrameTag) -> bool {
        let Some(judge) = self.spaces.get(space) else {
            return false;
        };
        judge
            .roster
            .iter()
            .all(|device| Some(*device) == self.me || judge.holds(device, tag))
    }
}

impl SpaceJudge {
    fn holds(&self, device: &DeviceId, tag: &FrameTag) -> bool {
        let Some(epoch) = tag.epoch else {
            return false;
        };
        // Sent before the device was seated: it cannot decrypt it and does not
        // need it.
        if epoch < self.joined.get(device).copied().unwrap_or(0) {
            return true;
        }
        if let Some(op) = tag.op {
            if op.device == *device {
                return true;
            }
            return self
                .peers
                .get(device)
                .and_then(|(_, held)| held.get(&op.device))
                .is_some_and(|r| r.contains(op.seq));
        }
        // A commit, or an unnumbered frame (a profile or account announce): held
        // once the device has moved past the epoch it was sent in.
        self.peers.get(device).is_some_and(|(at, _)| *at > epoch)
    }
}

impl<S: EngineStore> Engine<S> {
    /// The current roster of `space` as devices, one per leaf (empty when we are
    /// not an active member).
    pub(super) fn roster_devices(&self, space: &SpaceId) -> Vec<DeviceId> {
        match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a
                .group
                .devices()
                .iter()
                .map(|(_, d)| harmony_account::device_id(&d.device_key))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// The other roster devices of `space` whose acknowledgement we have not
    /// received within `quiet_ms` before `now_ms` (never heard counts). Every
    /// device acknowledges every [`ACK_REFRESH_MS`] over the overlay, so a quiet
    /// one is offline, or on the other side of an overlay a network break split;
    /// the runner rejoins the overlay from this (`loop_state/overlay_redial.rs`).
    /// Presence is no help there: it stays online 11 minutes after a beat.
    pub fn quiet_devices(&self, space: &SpaceId, now_ms: u64, quiet_ms: u64) -> Vec<DeviceId> {
        let me = self.device_id();
        let peers = self.delivery.get(space).map(|d| &d.peers);
        self.roster_devices(space)
            .into_iter()
            .filter(|device| *device != me)
            .filter(|device| {
                peers
                    .and_then(|p| p.get(device))
                    .is_none_or(|ack| now_ms.saturating_sub(ack.received_ms) > quiet_ms)
            })
            .collect()
    }

    /// `space`'s delivery bookkeeping, loaded from the store on first use (and
    /// its `joined` map seeded from the current roster).
    pub(super) fn delivery_mut(
        &mut self,
        space: &SpaceId,
    ) -> Result<&mut SpaceDelivery, EngineError> {
        if !self.delivery.contains_key(space) {
            let out = match self
                .store
                .load_membership(MembershipSlot::DeliveryOut, space)?
            {
                Some(bytes) => decode_body(&bytes)?,
                None => DeliveryOut::default(),
            };
            let inn = match self
                .store
                .load_membership(MembershipSlot::DeliveryIn, space)?
            {
                Some(bytes) => decode_body(&bytes)?,
                None => DeliveryIn::default(),
            };
            let mut loaded = SpaceDelivery {
                out,
                inn,
                ..SpaceDelivery::default()
            };
            loaded.index();
            self.delivery.insert(space.clone(), loaded);
            self.note_roster(space)?;
        }
        self.delivery
            .get_mut(space)
            .ok_or_else(|| EngineError::NotJoined(space.clone()))
    }

    fn save_delivery_out(&mut self, space: &SpaceId) -> Result<(), EngineError> {
        if let Some(d) = self.delivery.get(space) {
            let bytes = postcard_body(&d.out)?;
            self.store
                .save_membership(MembershipSlot::DeliveryOut, space, &bytes)?;
        }
        Ok(())
    }

    fn save_delivery_in(&mut self, space: &SpaceId) -> Result<(), EngineError> {
        if let Some(d) = self.delivery.get(space) {
            let bytes = postcard_body(&d.inn)?;
            self.store
                .save_membership(MembershipSlot::DeliveryIn, space, &bytes)?;
        }
        Ok(())
    }

    /// Bring `joined` up to the current roster: a device seen for the first time
    /// after the seeding was seated in the current epoch; a device gone from the
    /// roster is forgotten. Called on every epoch advance (and on first load).
    pub(super) fn note_roster(&mut self, space: &SpaceId) -> Result<(), EngineError> {
        let roster = self.roster_devices(space);
        if roster.is_empty() {
            return Ok(());
        }
        let epoch = self.epoch(space).unwrap_or(0);
        let Some(d) = self.delivery.get_mut(space) else {
            // Loaded (and so seeded) on first use.
            return Ok(());
        };
        let mut changed = false;
        if !d.out.roster_seen {
            d.out.roster_seen = true;
            for device in &roster {
                d.out.joined.insert(*device, 0);
            }
            changed = true;
        } else {
            for device in &roster {
                if !d.out.joined.contains_key(device) {
                    d.out.joined.insert(*device, epoch);
                    changed = true;
                }
            }
            let before = d.out.joined.len();
            d.out.joined.retain(|device, _| roster.contains(device));
            changed |= d.out.joined.len() != before;
        }
        d.peers.retain(|device, _| roster.contains(device));
        if changed {
            self.save_delivery_out(space)?;
        }
        Ok(())
    }

    /// The sequence number for sending `id` in `space` now at `epoch`: the one
    /// it already has when this is a resend, else the next one. Records the op
    /// as sent (durably, in the caller's write batch).
    pub(super) fn assign_op_seq(
        &mut self,
        space: &SpaceId,
        id: &MessageId,
        epoch: u64,
        now_ms: u64,
    ) -> Result<u64, EngineError> {
        let d = self.delivery_mut(space)?;
        let seq = match d.by_id.get(id).copied() {
            Some(seq) => {
                if let Some(op) = d.out.sent.get_mut(&seq) {
                    op.epoch = epoch;
                }
                seq
            }
            None => {
                d.out.last_seq += 1;
                let seq = d.out.last_seq;
                d.out.sent.insert(
                    seq,
                    SentOp {
                        id: id.clone(),
                        epoch,
                        sent_ms: now_ms,
                        resends: 0,
                        next_resend_ms: now_ms.saturating_add(RESEND_AFTER_MS),
                        received: false,
                    },
                );
                d.by_id.insert(id.clone(), seq);
                while d.out.sent.len() > MAX_SENT_TRACKED {
                    if let Some((_, old)) = d.out.sent.pop_first() {
                        d.by_id.remove(&old.id);
                    }
                }
                seq
            }
        };
        d.acks_changed = true;
        self.save_delivery_out(space)?;
        Ok(seq)
    }

    /// Record that we hold `device`'s op `seq` in `space` (we decrypted it,
    /// whatever we then did with it). A number past the next one expected from
    /// that device shows a gap: ask for catch-up (rate-limited). Returns whether
    /// the op was new (false: a resend of one we already hold).
    pub(super) fn note_op_received(
        &mut self,
        space: &SpaceId,
        device: DeviceId,
        seq: u64,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<bool, EngineError> {
        let d = self.delivery_mut(space)?;
        let ranges = d.inn.held.entry(device).or_default();
        let expected = ranges.high().map_or(1, |h| h.saturating_add(1));
        if !ranges.insert(seq) {
            return Ok(false);
        }
        d.acks_changed = true;
        let gap = seq > expected && ranges.ranges().len() > 1;
        self.save_delivery_in(space)?;
        if gap {
            self.ask_for_gap(space, now_ms, step)?;
        }
        Ok(true)
    }

    /// Ask the space for catch-up because we see a gap, at most once per
    /// [`GAP_ASK_INTERVAL_MS`].
    fn ask_for_gap(
        &mut self,
        space: &SpaceId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let d = self.delivery_mut(space)?;
        if d.last_gap_ask_ms
            .is_some_and(|at| now_ms.saturating_sub(at) < GAP_ASK_INTERVAL_MS)
        {
            return Ok(());
        }
        d.last_gap_ask_ms = Some(now_ms);
        self.push_catch_up_request(space, step)?;
        step.events.push(EngineEvent::GapDetected {
            space: space.clone(),
        });
        Ok(())
    }

    /// Apply a roster device's acknowledgement: keep the newest per device, see
    /// whether it shows a tail we lack, then review what we sent.
    pub(super) fn on_ack_beat(
        &mut self,
        space: &SpaceId,
        device: DeviceId,
        beat: AckBeat,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        if !beat.is_valid() {
            step.events.push(EngineEvent::Warning(
                "dropped a malformed acknowledgement".into(),
            ));
            return Ok(());
        }
        if !self.roster_devices(space).contains(&device) {
            return Ok(());
        }
        let current = self.epoch(space).unwrap_or(0);
        let d = self.delivery_mut(space)?;
        if d.peers
            .get(&device)
            .is_some_and(|p| p.sent_ms >= beat.sent_ms)
        {
            return Ok(());
        }
        // The peer's own entry is every op it sent: a number past what we hold
        // from it (or past its floor) is a tail we never got.
        let their_high = beat
            .held
            .iter()
            .find(|h| h.device == device)
            .and_then(|h| h.held.high());
        let mut tail = false;
        let mut floor_set = false;
        if let Some(high) = their_high {
            let ours = d.inn.held.get(&device).and_then(OpRanges::high);
            match (ours, d.inn.floor.get(&device).copied()) {
                (None, None) => {
                    d.inn.floor.insert(device, high);
                    floor_set = true;
                }
                (ours, floor) => tail = ours.max(floor).is_some_and(|known| known < high),
            }
        }
        d.peers.insert(
            device,
            PeerAck {
                sent_ms: beat.sent_ms,
                received_ms: now_ms,
                // A device cannot be past our epoch in any way that matters to us.
                epoch: beat.epoch.min(current.saturating_add(1)),
                held: beat.held.into_iter().map(|h| (h.device, h.held)).collect(),
            },
        );
        if floor_set {
            self.save_delivery_in(space)?;
        }
        if tail {
            self.ask_for_gap(space, now_ms, step)?;
        }
        self.review_sent(space, now_ms, step)
    }

    /// For every op we sent in `space`: fire "received" when another device
    /// first holds it, stop tracking it once every device that needs it holds
    /// it, and resend it when a device's acknowledgement made
    /// well after the send still lacks it. Ops past [`SENT_KEEP_MS`] are dropped.
    pub(super) fn review_sent(
        &mut self,
        space: &SpaceId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let me = self.device_id();
        let roster = self.roster_devices(space);
        let others: Vec<DeviceId> = roster.into_iter().filter(|d| *d != me).collect();
        let d = self.delivery_mut(space)?;
        let mut received = Vec::new();
        let mut done = Vec::new();
        let mut resend = Vec::new();
        let mut expired = Vec::new();
        for (seq, op) in &d.out.sent {
            let op_ref = OpRef {
                device: me,
                seq: *seq,
            };
            let needs: Vec<&DeviceId> = others
                .iter()
                .filter(|x| op.epoch >= d.out.joined.get(*x).copied().unwrap_or(0))
                .collect();
            // Any other device's acknowledgement counts for "received", needed or
            // not (an older member's device that holds it has it).
            if !op.received
                && others
                    .iter()
                    .any(|x| d.peers.get(x).is_some_and(|p| p.holds(&op_ref)))
            {
                received.push(*seq);
            }
            let holders = needs
                .iter()
                .filter(|x| d.peers.get(**x).is_some_and(|p| p.holds(&op_ref)))
                .count();
            // Nobody else seated yet: keep it until someone could hold it.
            if !needs.is_empty() && holders == needs.len() {
                done.push(*seq);
                continue;
            }
            // A device that acknowledged well after the send and has reached the
            // op's epoch, yet lacks it, needs it again.
            let lacking = needs.iter().any(|x| {
                d.peers.get(*x).is_some_and(|p| {
                    !p.holds(&op_ref)
                        && p.epoch >= op.epoch
                        && p.sent_ms >= op.sent_ms.saturating_add(RESEND_AFTER_MS)
                })
            });
            if lacking && op.resends < MAX_RESENDS && now_ms >= op.next_resend_ms {
                resend.push(*seq);
            }
            if now_ms.saturating_sub(op.sent_ms) > SENT_KEEP_MS {
                expired.push(*seq);
            }
        }
        let mut changed = false;
        for seq in &received {
            if let Some(op) = d.out.sent.get_mut(seq) {
                op.received = true;
                changed = true;
                step.events.push(EngineEvent::MessageDelivered {
                    space: space.clone(),
                    message: op.id.clone(),
                });
            }
        }
        for seq in done.iter().chain(expired.iter()) {
            if let Some(op) = d.out.sent.remove(seq) {
                d.by_id.remove(&op.id);
                changed = true;
            }
        }
        let mut again = Vec::new();
        for seq in &resend {
            if let Some(op) = d.out.sent.get_mut(seq) {
                op.resends += 1;
                op.next_resend_ms =
                    now_ms.saturating_add(RESEND_BACKOFF_MS << u32::from(op.resends.min(8)));
                changed = true;
                again.push(op.id.clone());
            }
        }
        if changed {
            self.save_delivery_out(space)?;
        }
        for id in again {
            match self.store.get(space, &id)? {
                Some(message) => self.dispatch_send(space, message, now_ms, step)?,
                // Deleted or expired since: nothing left to deliver.
                None => {
                    if let Some(d) = self.delivery.get_mut(space) {
                        if let Some(seq) = d.by_id.remove(&id) {
                            d.out.sent.remove(&seq);
                        }
                    }
                    self.save_delivery_out(space)?;
                }
            }
        }
        Ok(())
    }

    /// We are "behind" (a frame claimed a later epoch) and yet every other
    /// roster device has acknowledged at OUR epoch since that frame arrived: a
    /// device ahead of us on our side could not have (its acknowledgement would
    /// be sealed under an epoch we cannot open). So the later epoch belongs to
    /// the other side of a split, or was never real: stop deferring sends and
    /// flush them here (rule R18). Were it wrong after all (a late-delivered
    /// acknowledgement), what we send is still numbered, and the author's
    /// resend (D4) delivers it once we catch up.
    pub(super) fn clear_unconfirmed_behind(
        &mut self,
        space: &SpaceId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        if !self.is_behind(space) {
            return Ok(());
        }
        let (Some(&raised), Some(current)) = (self.witnessed_at.get(space), self.epoch(space))
        else {
            return Ok(());
        };
        let me = self.device_id();
        let others: Vec<DeviceId> = self
            .roster_devices(space)
            .into_iter()
            .filter(|d| *d != me)
            .collect();
        let d = self.delivery_mut(space)?;
        let confirmed = !others.is_empty()
            && others.iter().all(|x| {
                d.peers
                    .get(x)
                    .is_some_and(|p| p.epoch == current && p.received_ms > raised)
            });
        if !confirmed {
            return Ok(());
        }
        self.witnessed_epoch.remove(space);
        self.witnessed_at.remove(space);
        self.behind.remove(space);
        step.events.push(EngineEvent::Warning(format!(
            "channel {space:?}: every member acknowledged at epoch {current}, so the later \
             epoch we saw is not ours; sending again"
        )));
        self.flush_pending_sends(space, now_ms, step)?;
        self.emit_sync_if_changed(space, step);
        Ok(())
    }

    /// We left the side of a split that went past `fork_epoch` (rule R18) and
    /// are now at `now_epoch` on the winning side. The ops we sent over there
    /// carry epochs this side may not reach for a while, which would hold back
    /// their resend: date them `now_epoch`, so the first acknowledgement here
    /// that lacks one makes us send it again (D4).
    pub(super) fn rebase_sent_after_fork(
        &mut self,
        space: &SpaceId,
        fork_epoch: u64,
        now_epoch: u64,
    ) -> Result<(), EngineError> {
        let d = self.delivery_mut(space)?;
        let mut changed = false;
        for op in d.out.sent.values_mut() {
            if op.epoch > fork_epoch {
                // Resends made over there reached nobody here: a fresh budget.
                op.epoch = now_epoch;
                op.resends = 0;
                op.next_resend_ms = 0;
                changed = true;
            }
        }
        if changed {
            self.save_delivery_out(space)?;
        }
        Ok(())
    }

    /// Our acknowledgement for `space`, if one is due: soon after what we hold
    /// changed, and on the heartbeat. Conversations send none.
    fn ack_due(&mut self, space: &SpaceId, now_ms: u64) -> Result<Option<AckBeat>, EngineError> {
        if self.direct.contains_key(space) {
            return Ok(None);
        }
        let Some(epoch) = self.epoch(space) else {
            return Ok(None);
        };
        let me = self.device_id();
        let roster = self.roster_devices(space);
        let d = self.delivery_mut(space)?;
        let due = match d.last_ack_ms {
            None => true,
            Some(at) => {
                let since = now_ms.saturating_sub(at);
                (d.acks_changed && since >= ACK_MIN_INTERVAL_MS) || since >= ACK_REFRESH_MS
            }
        };
        if !due {
            return Ok(None);
        }
        d.last_ack_ms = Some(now_ms);
        d.acks_changed = false;
        let mut held: Vec<HeldOps> = d
            .inn
            .held
            .iter()
            .filter(|(device, _)| roster.contains(device) && **device != me)
            .map(|(device, held)| HeldOps {
                device: *device,
                held: held.clone(),
            })
            .collect();
        if d.out.last_seq > 0 {
            held.push(HeldOps {
                device: me,
                held: OpRanges::up_to(d.out.last_seq),
            });
        }
        held.truncate(harmony_core_types::MAX_ACK_DEVICES);
        Ok(Some(AckBeat {
            sent_ms: now_ms,
            epoch,
            held,
        }))
    }

    /// The periodic delivery work, from [`Self::tick`]: send due
    /// acknowledgements and review what we sent (time-based resends).
    pub(super) fn delivery_tick(
        &mut self,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let spaces: Vec<SpaceId> = self
            .spaces
            .iter()
            // A group we were removed from can send nothing more.
            .filter(|(_, e)| matches!(e, SpaceEntry::Active(a) if a.group.is_active()))
            .map(|(s, _)| s.clone())
            .collect();
        for space in spaces {
            if self.deleted.contains_key(&space) {
                continue;
            }
            if let Some(beat) = self.ack_due(&space, now_ms)? {
                let signal = self.send_signal(&space, &Signal::Ack(beat))?;
                step.append(signal);
            }
            self.review_sent(&space, now_ms, step)?;
            self.repair_tick(&space, now_ms, step)?;
            self.clear_unconfirmed_behind(&space, now_ms, step)?;
        }
        Ok(())
    }

    /// A snapshot of every active space's acknowledgements for one prune.
    pub(super) fn hold_judge(&mut self) -> Result<HoldJudge, EngineError> {
        let mut judge = HoldJudge {
            me: Some(self.device_id()),
            spaces: HashMap::new(),
        };
        let spaces: Vec<SpaceId> = self
            .spaces
            .iter()
            .filter(|(_, e)| matches!(e, SpaceEntry::Active(_)))
            .map(|(s, _)| s.clone())
            .collect();
        for space in spaces {
            let roster = self.roster_devices(&space);
            let d = self.delivery_mut(&space)?;
            judge.spaces.insert(
                space,
                SpaceJudge {
                    roster,
                    joined: d.out.joined.clone(),
                    peers: d
                        .peers
                        .iter()
                        .map(|(device, p)| (*device, (p.epoch, p.held.clone())))
                        .collect(),
                },
            );
        }
        Ok(judge)
    }

    /// Forget `space`'s delivery bookkeeping on leaving it, keeping only our
    /// op counter, so a rejoin never reuses a number.
    pub(super) fn forget_delivery(&mut self, space: &SpaceId) -> Result<(), EngineError> {
        let last_seq = self
            .delivery_mut(space)
            .map(|d| d.out.last_seq)
            .unwrap_or(0);
        self.delivery.remove(space);
        self.store
            .delete_membership(MembershipSlot::DeliveryIn, space)?;
        let kept = DeliveryOut {
            last_seq,
            ..DeliveryOut::default()
        };
        let bytes = postcard_body(&kept)?;
        self.store
            .save_membership(MembershipSlot::DeliveryOut, space, &bytes)?;
        Ok(())
    }

    /// What we hold of `device`'s ops in `space` (tests and diagnostics).
    pub fn held_ops(&mut self, space: &SpaceId, device: &DeviceId) -> OpRanges {
        self.delivery_mut(space)
            .ok()
            .and_then(|d| d.inn.held.get(device).cloned())
            .unwrap_or_default()
    }

    /// The last op sequence number this device used in `space` (tests and
    /// diagnostics).
    pub fn last_op_seq(&mut self, space: &SpaceId) -> u64 {
        self.delivery_mut(space).map_or(0, |d| d.out.last_seq)
    }

    /// How many of our ops in `space` have not yet reached every device that
    /// needs them (tests and diagnostics).
    pub fn undelivered_ops(&mut self, space: &SpaceId) -> usize {
        self.delivery_mut(space).map_or(0, |d| d.out.sent.len())
    }
}
