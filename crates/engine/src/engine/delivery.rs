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
//! - **Delivery and repair.** For each op we sent (one `SentOpStore` row each,
//!   so a send writes that row and our counter, never every op still tracked)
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

/// The durable record of what we SEND in a space. On disk it is split three
/// ways so that one send writes little: `last_seq` also in its own slot
/// (`MembershipSlot::DeliveryCounter`), each op of `sent` in its own
/// `SentOpStore` row, and the rest (`MembershipSlot::DeliveryOut`, written with
/// `sent` empty) only when the roster changes.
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
    /// The next review must look at every op (loaded, or the roster changed),
    /// not only those an acknowledgement or the clock could have changed.
    full_review: bool,
    /// When the clock-driven review last ran (resend times and expiry up to
    /// here are accounted for).
    reviewed_ms: Option<u64>,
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
            Some(SpaceEntry::Active(a)) => a.group.device_ids(),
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
            let mut out: DeliveryOut = match self
                .store
                .load_membership(MembershipSlot::DeliveryOut, space)?
            {
                Some(bytes) => decode_body(&bytes)?,
                None => DeliveryOut::default(),
            };
            if let Some(bytes) = self
                .store
                .load_membership(MembershipSlot::DeliveryCounter, space)?
            {
                let counter: u64 = decode_body(&bytes)?;
                out.last_seq = out.last_seq.max(counter);
            }
            // The rows are the record; a `sent` inside the header is only
            // there in a database written before the rows existed.
            let header_sent = std::mem::take(&mut out.sent);
            for (seq, bytes) in self.store.load_sent_ops(space)? {
                out.sent.insert(seq, decode_body(&bytes)?);
            }
            for (seq, op) in header_sent {
                if let std::collections::btree_map::Entry::Vacant(slot) = out.sent.entry(seq) {
                    self.store.save_sent_op(space, seq, &postcard_body(&op)?)?;
                    slot.insert(op);
                }
            }
            out.last_seq = out
                .last_seq
                .max(out.sent.last_key_value().map_or(0, |(seq, _)| *seq));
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
                full_review: true,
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

    /// Persist the roster part of [`DeliveryOut`] (its `sent` ops are rows of
    /// their own, see [`Self::save_sent_op`]).
    fn save_delivery_out(&mut self, space: &SpaceId) -> Result<(), EngineError> {
        if let Some(d) = self.delivery.get(space) {
            let bytes = postcard_body(&DeliveryOutHeader {
                last_seq: d.out.last_seq,
                sent: &BTreeMap::new(),
                joined: &d.out.joined,
                roster_seen: d.out.roster_seen,
            })?;
            self.store
                .save_membership(MembershipSlot::DeliveryOut, space, &bytes)?;
        }
        Ok(())
    }

    /// Persist our last op sequence number in `space`.
    fn save_delivery_counter(&mut self, space: &SpaceId, last_seq: u64) -> Result<(), EngineError> {
        let bytes = postcard_body(&last_seq)?;
        self.store
            .save_membership(MembershipSlot::DeliveryCounter, space, &bytes)?;
        Ok(())
    }

    /// Persist the record of our op `seq` as it is now, or forget it when it
    /// is no longer tracked.
    fn save_sent_op(&mut self, space: &SpaceId, seq: u64) -> Result<(), EngineError> {
        let op = self
            .delivery
            .get(space)
            .and_then(|d| d.out.sent.get(&seq))
            .map(postcard_body)
            .transpose()?;
        match op {
            Some(bytes) => self.store.save_sent_op(space, seq, &bytes)?,
            None => self.store.delete_sent_op(space, seq)?,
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
        // Who needs an op, and who is left to hold it, may have changed.
        d.full_review = true;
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
        let mut evicted = Vec::new();
        let mut counter = None;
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
                    if let Some((old_seq, old)) = d.out.sent.pop_first() {
                        d.by_id.remove(&old.id);
                        evicted.push(old_seq);
                    }
                }
                counter = Some(seq);
                seq
            }
        };
        d.acks_changed = true;
        if let Some(last_seq) = counter {
            self.save_delivery_counter(space, last_seq)?;
        }
        self.save_sent_op(space, seq)?;
        for old in evicted {
            self.save_sent_op(space, old)?;
        }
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
        let me = self.device_id();
        let d = self.delivery_mut(space)?;
        if d.peers
            .get(&device)
            .is_some_and(|p| p.sent_ms >= beat.sent_ms)
        {
            return Ok(());
        }
        // What this device held of OUR ops before this acknowledgement: only
        // ops whose standing with it changed need a fresh look.
        let held_before = d
            .peers
            .get(&device)
            .and_then(|p| p.held.get(&me).cloned())
            .unwrap_or_default();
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
        self.review_sent(
            space,
            now_ms,
            Review::Ack {
                device,
                held_before,
            },
            step,
        )
    }

    /// A member switched post history sharing off in `space`
    /// (`PolicyChange::ShareHistory(false)`, sticky): newcomers get no posts from
    /// before they joined.
    pub(super) fn history_withheld(&self, space: &SpaceId) -> Result<bool, EngineError> {
        Ok(self.store.space_meta(space)?.iter().any(|m| {
            matches!(
                m.content,
                Content::Policy(harmony_core_types::PolicyChange::ShareHistory(false))
            ) && m.content.validate().is_ok()
        }))
    }

    /// For the ops we sent in `space`: fire "received" when another device
    /// first holds one, stop tracking it once every device that needs it holds
    /// it, and resend it when a device's acknowledgement made well after the
    /// send still lacks it. Ops past [`SENT_KEEP_MS`] are dropped.
    ///
    /// `review` says what changed since the last review, so only the ops whose
    /// verdict that could change are judged ([`review_plan`]); a full review
    /// (after a load or a roster change) judges every op.
    pub(super) fn review_sent(
        &mut self,
        space: &SpaceId,
        now_ms: u64,
        review: Review,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let me = self.device_id();
        let roster = self.roster_devices(space);
        let others: Vec<DeviceId> = roster.into_iter().filter(|d| *d != me).collect();
        let d = self.delivery_mut(space)?;
        let review = if d.full_review { Review::All } else { review };
        let mut plan = review_plan(d, me, &others, now_ms, &review);
        d.full_review = false;
        // A resend goes to every current member under the current epoch. With post
        // history switched off, an op sent before some device was seated must not
        // reach that newcomer this way (the bundle withholds it, and repair, R16,
        // refuses it): it is not resent once such a device is in the roster.
        if !plan.resend.is_empty() && self.history_withheld(space)? {
            let seated = self.all_seated_since(space)?;
            if let Some(d) = self.delivery.get(space) {
                plan.resend.retain(|seq| {
                    d.out
                        .sent
                        .get(seq)
                        .zip(seated)
                        .is_some_and(|(op, seated)| op.epoch >= seated)
                });
            }
        }
        let d = self.delivery_mut(space)?;
        if matches!(review, Review::All | Review::Clock) {
            d.reviewed_ms = Some(now_ms);
        }
        let mut touched = BTreeSet::new();
        for seq in &plan.received {
            if let Some(op) = d.out.sent.get_mut(seq) {
                op.received = true;
                touched.insert(*seq);
                step.events.push(EngineEvent::MessageDelivered {
                    space: space.clone(),
                    message: op.id.clone(),
                });
            }
        }
        for seq in plan.done.iter().chain(plan.expired.iter()) {
            if let Some(op) = d.out.sent.remove(seq) {
                d.by_id.remove(&op.id);
                touched.insert(*seq);
            }
        }
        let mut again = Vec::new();
        for seq in &plan.resend {
            if let Some(op) = d.out.sent.get_mut(seq) {
                op.resends += 1;
                op.next_resend_ms =
                    now_ms.saturating_add(RESEND_BACKOFF_MS << u32::from(op.resends.min(8)));
                touched.insert(*seq);
                again.push(op.id.clone());
            }
        }
        for seq in touched {
            self.save_sent_op(space, seq)?;
        }
        for id in again {
            match self.store.get(space, &id)? {
                Some(message) => self.dispatch_send(space, message, now_ms, step)?,
                // Deleted or expired since: nothing left to deliver.
                None => {
                    let gone = self.delivery.get_mut(space).and_then(|d| {
                        let seq = d.by_id.remove(&id)?;
                        d.out.sent.remove(&seq);
                        Some(seq)
                    });
                    if let Some(seq) = gone {
                        self.save_sent_op(space, seq)?;
                    }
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
        let mut changed = Vec::new();
        for (seq, op) in d.out.sent.iter_mut() {
            if op.epoch > fork_epoch {
                // Resends made over there reached nobody here: a fresh budget.
                op.epoch = now_epoch;
                op.resends = 0;
                op.next_resend_ms = 0;
                changed.push(*seq);
            }
        }
        if !changed.is_empty() {
            // Epochs moved back and resend times reset: judge every op afresh.
            d.full_review = true;
        }
        for seq in changed {
            self.save_sent_op(space, seq)?;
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
            self.review_sent(&space, now_ms, Review::Clock, step)?;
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
        self.store.delete_sent_ops(space)?;
        let kept = DeliveryOut {
            last_seq,
            ..DeliveryOut::default()
        };
        let bytes = postcard_body(&kept)?;
        self.store
            .save_membership(MembershipSlot::DeliveryOut, space, &bytes)?;
        self.save_delivery_counter(space, last_seq)?;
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

/// [`DeliveryOut`] as written to its slot: the same layout, borrowed, with
/// `sent` always empty (those are rows of their own).
#[derive(Serialize)]
struct DeliveryOutHeader<'a> {
    last_seq: u64,
    sent: &'a BTreeMap<u64, SentOp>,
    joined: &'a BTreeMap<DeviceId, u64>,
    roster_seen: bool,
}

/// What changed since the last review of a space's sent ops, so the review
/// judges only the ops whose verdict that could change.
#[derive(Debug)]
pub(super) enum Review {
    /// Everything may have changed: judge every op.
    All,
    /// Only time moved: an op's resend time or its keep limit may have passed.
    Clock,
    /// `device` sent a new acknowledgement; before it, `device` held
    /// `held_before` of our ops.
    Ack {
        device: DeviceId,
        held_before: OpRanges,
    },
}

/// The verdicts of one review, by sequence number.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct ReviewPlan {
    pub(super) received: Vec<u64>,
    pub(super) done: Vec<u64>,
    pub(super) resend: Vec<u64>,
    pub(super) expired: Vec<u64>,
}

/// One other roster device as a review sees it: the epoch it was seated in and
/// its newest acknowledgement with what that says it holds of OUR ops.
struct PeerView<'a> {
    device: DeviceId,
    joined: u64,
    ack: Option<(&'a PeerAck, Option<&'a OpRanges>)>,
}

impl PeerView<'_> {
    /// It acknowledged holding our op `seq`.
    fn holds(&self, seq: u64) -> bool {
        self.ack
            .and_then(|(_, mine)| mine)
            .is_some_and(|r| r.contains(seq))
    }

    /// It was seated by the op's epoch, so it can read the op and needs it.
    fn needs(&self, op: &SentOp) -> bool {
        op.epoch >= self.joined
    }

    /// It acknowledged well after the send, has reached the op's epoch, and
    /// still lacks it: it needs it again.
    fn lacks(&self, seq: u64, op: &SentOp) -> bool {
        self.ack.is_some_and(|(p, mine)| {
            !mine.is_some_and(|r| r.contains(seq))
                && p.epoch >= op.epoch
                && p.sent_ms >= op.sent_ms.saturating_add(RESEND_AFTER_MS)
        })
    }
}

/// Judge the sent ops of `d` that `review` could have changed (pure).
///
/// The verdict of an op depends on the roster (`others`, `joined`), the peers'
/// acknowledgements, the op's own fields and the clock. After a review every op
/// it judged stands at "nothing to do" (acting on a verdict changes the op), so
/// an op's verdict can only change when one of those inputs did:
/// - the roster: the caller asks for [`Review::All`];
/// - one device's acknowledgement: the ops it newly holds (or no longer does),
///   those it still lacks yet now counts as lacking, and any not yet marked
///   received that it holds;
/// - the clock: ops sent since the last clock review (not judged yet), ops
///   whose resend time passed since then, and ops past their keep limit.
///
/// Each op picked is judged against every device, exactly as a full review
/// would, so a partial review never decides differently from a full one
/// (`review_plan_matches_a_full_review`).
pub(super) fn review_plan(
    d: &SpaceDelivery,
    me: DeviceId,
    others: &[DeviceId],
    now_ms: u64,
    review: &Review,
) -> ReviewPlan {
    let views: Vec<PeerView<'_>> = others
        .iter()
        .map(|x| PeerView {
            device: *x,
            joined: d.out.joined.get(x).copied().unwrap_or(0),
            ack: d.peers.get(x).map(|p| (p, p.held.get(&me))),
        })
        .collect();
    let picked = |seq: u64, op: &SentOp| -> bool {
        match review {
            Review::All => true,
            Review::Clock => match d.reviewed_ms {
                // Never reviewed by the clock, or the clock went back: what
                // "passed since" means is unknown, so look at every op.
                None => true,
                Some(since) if now_ms < since => true,
                // Sent since (never judged yet), resend time passed since, or
                // past the keep limit.
                Some(since) => {
                    op.sent_ms >= since
                        || now_ms.saturating_sub(op.sent_ms) > SENT_KEEP_MS
                        || (op.next_resend_ms > since && op.next_resend_ms <= now_ms)
                }
            },
            Review::Ack {
                device,
                held_before,
            } => {
                let Some(view) = views.iter().find(|v| v.device == *device) else {
                    return false;
                };
                let now_holds = view.holds(seq);
                // Lacking only matters while a resend could happen now: a
                // later resend time is picked up by the clock review.
                let may_resend = op.resends < MAX_RESENDS && now_ms >= op.next_resend_ms;
                now_holds != held_before.contains(seq)
                    || (now_holds && !op.received)
                    || (may_resend && view.needs(op) && view.lacks(seq, op))
            }
        }
    };
    let mut plan = ReviewPlan::default();
    for (seq, op) in &d.out.sent {
        let seq = *seq;
        if !picked(seq, op) {
            continue;
        }
        // Any other device's acknowledgement counts for "received", needed or
        // not (an older member's device that holds it has it).
        if !op.received && views.iter().any(|v| v.holds(seq)) {
            plan.received.push(seq);
        }
        // Nobody else seated yet: keep it until someone could hold it.
        let mut needing = views.iter().filter(|v| v.needs(op)).peekable();
        if needing.peek().is_some() && needing.all(|v| v.holds(seq)) {
            plan.done.push(seq);
            continue;
        }
        let lacking = views
            .iter()
            .filter(|v| v.needs(op))
            .any(|v| v.lacks(seq, op));
        if lacking && op.resends < MAX_RESENDS && now_ms >= op.next_resend_ms {
            plan.resend.push(seq);
        }
        if now_ms.saturating_sub(op.sent_ms) > SENT_KEEP_MS {
            plan.expired.push(seq);
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small deterministic generator (xorshift64*), so the test needs no
    /// dependency and every run sees the same cases.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }
    }

    fn device(i: u8) -> DeviceId {
        DeviceId([i; 16])
    }

    /// Apply a plan the way [`Engine::review_sent`] does (a resend re-encrypts
    /// the op at the current epoch).
    fn apply(d: &mut SpaceDelivery, plan: &ReviewPlan, now_ms: u64, epoch: u64) {
        for seq in &plan.received {
            if let Some(op) = d.out.sent.get_mut(seq) {
                op.received = true;
            }
        }
        for seq in plan.done.iter().chain(plan.expired.iter()) {
            d.out.sent.remove(seq);
        }
        for seq in &plan.resend {
            if let Some(op) = d.out.sent.get_mut(seq) {
                op.resends += 1;
                op.next_resend_ms =
                    now_ms.saturating_add(RESEND_BACKOFF_MS << u32::from(op.resends.min(8)));
                op.epoch = epoch;
            }
        }
    }

    /// The review that only judges what an acknowledgement or the clock could
    /// have changed decides exactly what a full review would, through random
    /// sends, acknowledgements (gaining, losing and lagging), epoch changes,
    /// clock steps (forward, long and backward) and roster changes.
    #[test]
    fn review_plan_matches_a_full_review() {
        let me = device(0);
        for seed in 1..=40u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
            let mut d = SpaceDelivery::default();
            let mut others: Vec<DeviceId> = (1..=4).map(device).collect();
            for x in &others {
                d.out.joined.insert(*x, rng.below(3));
            }
            let mut now = 1_000_000u64;
            let mut epoch = 3u64;
            let mut peer_clock = 1_000_000u64;
            // Settle: the first review is a full one.
            let plan = review_plan(&d, me, &others, now, &Review::All);
            apply(&mut d, &plan, now, epoch);
            d.reviewed_ms = Some(now);
            let mut reviews = 0usize;
            let mut acted = 0usize;
            for _ in 0..600 {
                let review = match rng.below(10) {
                    // Send an op.
                    0..=2 => {
                        d.out.last_seq += 1;
                        d.out.sent.insert(
                            d.out.last_seq,
                            SentOp {
                                id: MessageId([d.out.last_seq as u8; 32]),
                                epoch,
                                sent_ms: now,
                                resends: 0,
                                next_resend_ms: now.saturating_add(RESEND_AFTER_MS),
                                received: false,
                            },
                        );
                        continue;
                    }
                    // A device acknowledges: it holds a random prefix, maybe
                    // with a hole, and may lag or move on in epochs. Its clock
                    // may run ahead of ours.
                    3..=5 => {
                        let x = others[rng.below(others.len() as u64) as usize];
                        let held_before = d
                            .peers
                            .get(&x)
                            .and_then(|p| p.held.get(&me).cloned())
                            .unwrap_or_default();
                        let mut mine = OpRanges::new();
                        // Only ops we sent: a device cannot hold a number we
                        // have not used (the counter outlives leaving).
                        let high = rng.below(d.out.last_seq + 1);
                        let hole = rng.below(high + 1);
                        for seq in 1..=high {
                            if seq != hole || rng.below(2) == 0 {
                                mine.insert(seq);
                            }
                        }
                        peer_clock = peer_clock.max(now) + rng.below(90_000);
                        let mut held = HashMap::new();
                        held.insert(me, mine);
                        d.peers.insert(
                            x,
                            PeerAck {
                                sent_ms: peer_clock,
                                received_ms: now,
                                epoch: epoch.saturating_sub(rng.below(2)),
                                held,
                            },
                        );
                        Review::Ack {
                            device: x,
                            held_before,
                        }
                    }
                    // Time passes (sometimes long, rarely backwards).
                    6..=8 => {
                        now = match rng.below(20) {
                            0 => now.saturating_sub(rng.below(60_000)),
                            1 => now + SENT_KEEP_MS / 3,
                            _ => now + rng.below(120_000),
                        };
                        Review::Clock
                    }
                    // A commit: a new epoch, sometimes with a new device.
                    _ => {
                        epoch += 1;
                        if rng.below(2) == 0 && others.len() < 6 {
                            let x = device(others.len() as u8 + 1);
                            others.push(x);
                            d.out.joined.insert(x, epoch);
                        }
                        Review::All
                    }
                };
                let full = review_plan(&d, me, &others, now, &Review::All);
                let partial = review_plan(&d, me, &others, now, &review);
                assert_eq!(partial, full, "seed {seed}, review {review:?}");
                reviews += 1;
                acted += usize::from(full != ReviewPlan::default());
                apply(&mut d, &full, now, epoch);
                if matches!(review, Review::All | Review::Clock) {
                    d.reviewed_ms = Some(now);
                }
            }
            assert!(
                acted > reviews / 20,
                "seed {seed}: too few verdicts to mean much"
            );
        }
    }
}
