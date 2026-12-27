//! Repair from ANY member's copy (docs/sync-model.md D4, rule R16).
//!
//! The author's resend (rule R2) repairs an op a device missed only while the
//! author is around: once it has left, gone offline for good or given up, the op
//! stays lost for that device even though other members hold it. Here any member
//! may serve it, and the receiver needs to trust nobody but the author:
//!
//! - **Links.** Every numbered op carries, under MLS, the CHAIN VALUE of its
//!   device's previous op ([`op_chain`]: a hash of that op's id, number and own
//!   link). Every holder records each op's link durably
//!   ([`harmony_store::OpLinkStore`]).
//! - **Ask.** A device that holds op `n + 1` of a device but not ops `m..=n`
//!   (an inner gap, above anything it could not read) asks ONE member whose
//!   acknowledgement holds them, on the signal lane ([`RepairAsk`]), at most
//!   every [`REPAIR_ASK_INTERVAL_MS`] per space and for at most
//!   [`harmony_core_types::MAX_REPAIR_OPS`] ops.
//! - **Answer.** That member serves what it holds of the range from its log,
//!   newest first, one op per signal ([`RepairOp`]), stopping at the first it
//!   lacks (the chain must stay unbroken).
//! - **Check.** A served op is taken only when the op after it, which we hold,
//!   links to it: its id (recomputed from the bytes, so it binds the author,
//!   space, time and content), number and own link must hash to that op's
//!   `prev`, its author must be that op's author, and its Lamport time must be
//!   lower. A member serving it can therefore neither invent nor change an op,
//!   and once taken the op's own link checks the next one down.
//!
//! A taken op then goes through the same gates as one decrypted late: expiry,
//! erasure, the logical cap (below the linking op's time, which passed its own
//! epoch's cap), and the roles. Its send epoch is unknown here, so it is judged
//! by the CURRENT role table, and never from an account banned now.

use super::*;

use harmony_core_types::{RepairAsk, RepairOp, MAX_REPAIR_OPS};

/// Soonest a space asks for a repair again. Longer than the author's first
/// resend wait, so an author who is around repairs its own ops first.
pub(super) const REPAIR_ASK_INTERVAL_MS: u64 = 30_000;
/// Soonest we answer the same device's ask again on one space.
pub(super) const REPAIR_SERVE_INTERVAL_MS: u64 = 5_000;

/// The durable link of one numbered op (rule R16), keyed by `(space, device,
/// seq)` in the store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct OpLink {
    pub(super) id: MessageId,
    /// The chain value of the device's previous op, as this op carried it.
    pub(super) prev: Option<[u8; 32]>,
    pub(super) logical: u64,
    pub(super) author: IdentityId,
    /// The epoch the op was SENT in, when we know it (a live op or our own);
    /// `None` for a repaired op. Only an op sent once every current roster
    /// device was seated is served to others (see `all_seated_since`).
    pub(super) epoch: Option<u64>,
}

/// Whether `op` (device op `seq`) may be taken on the word of `anchor`, the
/// device's op `seq + 1` we hold: its chain value is the anchor's link, its
/// author the anchor's, its time lower.
pub(super) fn links_to(anchor: &OpLink, seq: u64, op: &Message, prev: Option<&[u8; 32]>) -> bool {
    anchor.prev == Some(op_chain(&op.id, seq, prev))
        && anchor.author == op.author
        && op.time.logical < anchor.logical
}

/// Per-space repair bookkeeping (memory only: asks repeat).
#[derive(Debug, Default)]
pub(super) struct SpaceRepair {
    last_ask_ms: Option<u64>,
    /// How many asks we made, to rotate among the holders.
    asks: u64,
    /// When we last served each asking device.
    served: HashMap<DeviceId, u64>,
}

impl<S: EngineStore> Engine<S> {
    /// The link of `device`'s op `seq` in `space`, if we recorded one.
    pub(super) fn op_link(
        &self,
        space: &SpaceId,
        device: &DeviceId,
        seq: u64,
    ) -> Result<Option<OpLink>, EngineError> {
        match self.store.load_op_link(space, device, seq)? {
            Some(bytes) => Ok(Some(decode_body(&bytes)?)),
            None => Ok(None),
        }
    }

    fn save_op_link(
        &mut self,
        space: &SpaceId,
        device: &DeviceId,
        seq: u64,
        link: &OpLink,
    ) -> Result<(), EngineError> {
        let bytes = postcard_body(link)?;
        self.store.save_op_link(space, device, seq, &bytes)?;
        // Its number, by id (rule R17: a read mark names ops by number).
        self.store.save_op_number(space, &link.id, device, seq)?;
        Ok(())
    }

    /// The number and link of OUR op `seq` carrying `message`: kept from the
    /// first send (a resend carries the same link), else made from our previous
    /// op's link and recorded.
    pub(super) fn link_own_op(
        &mut self,
        space: &SpaceId,
        seq: u64,
        message: &Message,
    ) -> Result<OpNumber, EngineError> {
        let me = self.device_id();
        if let Some(link) = self.op_link(space, &me, seq)? {
            if link.id == message.id {
                return Ok(OpNumber {
                    seq,
                    prev: link.prev,
                });
            }
        }
        let prev = match seq.checked_sub(1).filter(|s| *s > 0) {
            Some(before) => self
                .op_link(space, &me, before)?
                .map(|l| op_chain(&l.id, before, l.prev.as_ref())),
            None => None,
        };
        self.save_op_link(
            space,
            &me,
            seq,
            &OpLink {
                id: message.id.clone(),
                prev,
                logical: message.time.logical,
                author: message.author.clone(),
                epoch: self.epoch(space),
            },
        )?;
        Ok(OpNumber { seq, prev })
    }

    /// Record the link of `device`'s op that MLS just delivered to us (the
    /// first copy wins: a resend carries the same link).
    pub(super) fn record_op_link(
        &mut self,
        space: &SpaceId,
        device: DeviceId,
        number: OpNumber,
        message: &Message,
        epoch: u64,
    ) -> Result<(), EngineError> {
        // An op past its send epoch's cap is dropped by every member: it must
        // not vouch for a served op either, or that op could carry a time near
        // the cap's limit past every gate (F8, L1).
        if self.direct.contains_key(space)
            || message.time.logical > logical_cap(epoch)
            || self.op_link(space, &device, number.seq)?.is_some()
        {
            return Ok(());
        }
        self.save_op_link(
            space,
            &device,
            number.seq,
            &OpLink {
                id: message.id.clone(),
                prev: number.prev,
                logical: message.time.logical,
                author: message.author.clone(),
                epoch: Some(epoch),
            },
        )
    }

    /// The repair to ask for in `space`, if any: an inner gap in some device's
    /// numbers whose next op we hold with a link, asked of a member whose
    /// acknowledgement holds the newest missing op. Gaps and holders rotate from
    /// one ask to the next, so one member that cannot serve stalls nothing.
    fn repair_due(&mut self, space: &SpaceId) -> Result<Option<RepairAsk>, EngineError> {
        let me = self.device_id();
        let d = self.delivery_mut(space)?;
        // (device, from, below, holders) for every inner gap above the device's
        // floor (below it are ops sent before we could read them).
        let mut gaps: Vec<(DeviceId, u64, u64, Vec<DeviceId>)> = Vec::new();
        for (device, held) in &d.inn.held {
            if *device == me {
                continue;
            }
            let floor = d.inn.floor.get(device).copied().unwrap_or(0);
            for pair in held.ranges().windows(2) {
                let below = pair[1].0;
                let from = (pair[0].1 + 1)
                    .max(floor + 1)
                    .max(below.saturating_sub(MAX_REPAIR_OPS));
                if from >= below {
                    continue;
                }
                let mut holders: Vec<DeviceId> = d
                    .peers
                    .iter()
                    .filter(|(p, ack)| {
                        **p != me
                            && ack.holds(&OpRef {
                                device: *device,
                                seq: below - 1,
                            })
                    })
                    .map(|(p, _)| *p)
                    .collect();
                holders.sort();
                if !holders.is_empty() {
                    gaps.push((*device, from, below, holders));
                }
            }
        }
        let asks = self.repair.entry(space.clone()).or_default().asks;
        let count = gaps.len() as u64;
        for k in 0..count {
            let Some((device, from, below, holders)) = usize::try_from((asks + k) % count)
                .ok()
                .and_then(|i| gaps.get(i))
            else {
                continue;
            };
            // Only a gap we can check: the op above it must carry a link.
            if !self
                .op_link(space, device, *below)?
                .is_some_and(|l| l.prev.is_some())
            {
                continue;
            }
            let Some(holder) = usize::try_from(asks % holders.len() as u64)
                .ok()
                .and_then(|i| holders.get(i))
            else {
                continue;
            };
            return Ok(Some(RepairAsk {
                sent_ms: 0,
                holder: *holder,
                device: *device,
                from: *from,
                below: *below,
            }));
        }
        Ok(None)
    }

    /// The periodic repair work for `space`, from [`Self::delivery_tick`]: ask
    /// for one gap, at most every [`REPAIR_ASK_INTERVAL_MS`].
    pub(super) fn repair_tick(
        &mut self,
        space: &SpaceId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        if self.direct.contains_key(space) {
            return Ok(());
        }
        let r = self.repair.entry(space.clone()).or_default();
        // The first chance comes a full interval after we start (the author's
        // resend goes first), then at most once per interval.
        let Some(last) = r.last_ask_ms else {
            r.last_ask_ms = Some(now_ms);
            return Ok(());
        };
        if now_ms.saturating_sub(last) < REPAIR_ASK_INTERVAL_MS {
            return Ok(());
        }
        let Some(mut ask) = self.repair_due(space)? else {
            return Ok(());
        };
        ask.sent_ms = now_ms;
        let r = self.repair.entry(space.clone()).or_default();
        r.last_ask_ms = Some(now_ms);
        r.asks = r.asks.wrapping_add(1);
        let signal = self.send_signal(space, &Signal::RepairAsk(ask))?;
        step.append(signal);
        Ok(())
    }

    /// A member asked us (`from`, an authenticated roster device) for ops it
    /// missed: serve what we hold of the range from our log, newest first, one
    /// op per signal, stopping at the first we lack (the asker checks each op
    /// against the one above it, so the chain must not break).
    pub(super) fn on_repair_ask(
        &mut self,
        space: &SpaceId,
        from: DeviceId,
        ask: RepairAsk,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        if ask.holder != self.device_id() || !ask.is_valid() || self.direct.contains_key(space) {
            return Ok(());
        }
        let r = self.repair.entry(space.clone()).or_default();
        if r.served
            .get(&from)
            .is_some_and(|at| now_ms.saturating_sub(*at) < REPAIR_SERVE_INTERVAL_MS)
        {
            return Ok(());
        }
        r.served.insert(from, now_ms);
        // Every current member reads what we serve, so serve only ops sent once
        // all of them were seated: a newcomer must not pull history from before
        // it joined (what MLS and the history policy keep from it).
        let Some(seated) = self.all_seated_since(space)? else {
            return Ok(());
        };
        for seq in (ask.from..ask.below).rev() {
            let Some(link) = self.op_link(space, &ask.device, seq)? else {
                break;
            };
            if !link.epoch.is_some_and(|e| e >= seated) {
                break;
            }
            let Some(message) = self.store.get(space, &link.id)? else {
                break;
            };
            let Ok(wire) = encode_wire(&message) else {
                break;
            };
            let op = RepairOp {
                device: ask.device,
                seq,
                prev: link.prev,
                author: message.author.clone(),
                wire,
            };
            if !op.is_valid() {
                break;
            }
            let signal = self.send_signal(space, &Signal::RepairOp(op))?;
            step.append(signal);
        }
        Ok(())
    }

    /// An op a member served (to us or to another member that asked): take it
    /// if we miss it and the op above it, which we hold, links to it.
    pub(super) fn on_repair_op(
        &mut self,
        space: &SpaceId,
        op: RepairOp,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        if !op.is_valid()
            || self.direct.contains_key(space)
            || op.device == self.device_id()
            || self.held_ops(space, &op.device).contains(op.seq)
        {
            return Ok(());
        }
        let Some(anchor) = self.op_link(space, &op.device, op.seq.saturating_add(1))? else {
            return Ok(());
        };
        let Ok(message) = message_from_wire(&op.author, space, &op.wire) else {
            return Ok(());
        };
        if !links_to(&anchor, op.seq, &message, op.prev.as_ref()) {
            step.events.push(EngineEvent::Dropped {
                space: space.clone(),
                reason: "a served op does not match its device's next op".into(),
            });
            return Ok(());
        }
        // Authentic: it is the device's op. Record it as held and linked, so it
        // checks the op below it in turn, whatever the gates make of it.
        self.save_op_link(
            space,
            &op.device,
            op.seq,
            &OpLink {
                id: message.id.clone(),
                prev: op.prev,
                logical: message.time.logical,
                author: message.author.clone(),
                epoch: None,
            },
        )?;
        self.note_op_received(space, op.device, op.seq, now_ms, step)?;
        self.take_repaired(space, message, now_ms, step)
    }

    /// The gates a late op passes before it is logged (as on the live path),
    /// judged by the current roles since its send epoch is unknown here.
    fn take_repaired(
        &mut self,
        space: &SpaceId,
        message: Message,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        if message.is_expired(now_ms) || self.store.get(space, &message.id)?.is_some() {
            return Ok(());
        }
        // Its time is below the linking op's, which passed its own epoch's cap
        // (`record_op_link`), so it can pin no clock (F8, L1). Checked again
        // against the current epoch's cap, which bounds every send epoch.
        if message.time.logical > logical_cap(self.epoch(space).unwrap_or(0)) {
            return Ok(());
        }
        if self.already_deleted(space, &message)? {
            self.observe_clock(space, message.time.logical);
            return Ok(());
        }
        let banned = self
            .space_context(space)
            .is_some_and(|c| c.banned.iter().any(|b| b.account == message.author));
        if banned || !self.permitted(space, &message.author, &message.content) {
            self.observe_clock(space, message.time.logical);
            step.events.push(EngineEvent::Dropped {
                space: space.clone(),
                reason: format!("a repaired op {:?} may not send now", message.author),
            });
            return Ok(());
        }
        self.store.append(message.clone())?;
        self.observe_clock(space, message.time.logical);
        let erase = match &message.content {
            Content::Delete { target } => self
                .store
                .get(space, target)?
                .filter(|t| t.author == message.author && t.content.is_chat_line()),
            Content::Moderate { target, author } => self
                .store
                .get(space, target)?
                .filter(|t| t.content.is_chat_line() && t.author == *author),
            _ => None,
        };
        let left = matches!(message.content, Content::Leave);
        let author = message.author.clone();
        step.events.push(EngineEvent::MessageReceived(message));
        if left {
            self.on_leave_op(space, &author, now_ms, step)?;
        }
        if let Some(target) = erase {
            self.erase_deleted(space, &target, step)?;
        }
        Ok(())
    }

    /// The latest epoch in which a device of the current roster was seated
    /// (`None` while any of them is untracked): an op sent in it or later was
    /// readable by every current member, so serving it shows nobody anything new.
    pub(super) fn all_seated_since(&mut self, space: &SpaceId) -> Result<Option<u64>, EngineError> {
        let roster = self.roster_devices(space);
        self.delivery_mut(space)?;
        self.note_roster(space)?;
        let Some(d) = self.delivery.get(space) else {
            return Ok(None);
        };
        let mut latest = 0;
        for device in &roster {
            match d.out.joined.get(device) {
                Some(epoch) => latest = latest.max(*epoch),
                None => return Ok(None),
            }
        }
        Ok(Some(latest))
    }

    /// Forget `space`'s links and repair bookkeeping on leaving it.
    pub(super) fn forget_repair(&mut self, space: &SpaceId) -> Result<(), EngineError> {
        self.repair.remove(space);
        self.store.delete_op_links(space)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(author: u8, logical: u64, text: &str) -> Message {
        let space = SpaceId([3; 32]);
        let author = IdentityId([author; 32]);
        let content = Content::Post(Post {
            text: text.into(),
            ..Post::default()
        });
        Message {
            id: message_id(&author, &space, logical, &content).expect("id"),
            space,
            author,
            time: SendTime {
                logical,
                wall_clock_ms: 0,
            },
            content,
            lifetime_ms: None,
        }
    }

    fn link_of(next: &Message, prev: [u8; 32]) -> OpLink {
        OpLink {
            id: next.id.clone(),
            prev: Some(prev),
            logical: next.time.logical,
            author: next.author.clone(),
            epoch: Some(0),
        }
    }

    #[test]
    fn only_the_linked_op_checks_against_its_successor() {
        let op = message(1, 10, "hello");
        let earlier = Some([9u8; 32]);
        let anchor = link_of(
            &message(1, 11, "next"),
            op_chain(&op.id, 4, earlier.as_ref()),
        );
        assert!(links_to(&anchor, 4, &op, earlier.as_ref()));
        // Another number, another own link, another text, another author or a
        // later time: refused.
        assert!(!links_to(&anchor, 5, &op, earlier.as_ref()));
        assert!(!links_to(&anchor, 4, &op, None));
        assert!(!links_to(&anchor, 4, &op, Some(&[8; 32])));
        assert!(!links_to(
            &anchor,
            4,
            &message(1, 10, "hellO"),
            earlier.as_ref()
        ));
        let forged = message(2, 10, "hello");
        let forged_anchor = OpLink {
            prev: Some(op_chain(&forged.id, 4, earlier.as_ref())),
            ..anchor.clone()
        };
        assert!(!links_to(&forged_anchor, 4, &forged, earlier.as_ref()));
        let late = message(1, 12, "hello");
        let late_anchor = OpLink {
            prev: Some(op_chain(&late.id, 4, earlier.as_ref())),
            ..anchor.clone()
        };
        assert!(!links_to(&late_anchor, 4, &late, earlier.as_ref()));
        // An op with no link above it checks nothing.
        let unlinked = OpLink {
            prev: None,
            ..anchor
        };
        assert!(!links_to(&unlinked, 4, &op, earlier.as_ref()));
    }

    #[test]
    fn the_chain_value_binds_the_number_and_the_previous_link() {
        let id = MessageId([1; 32]);
        let a = op_chain(&id, 1, None);
        assert_ne!(a, op_chain(&id, 2, None));
        assert_ne!(a, op_chain(&id, 1, Some(&[0; 32])));
        assert_ne!(
            op_chain(&id, 1, Some(&[0; 32])),
            op_chain(&id, 1, Some(&[1; 32]))
        );
        assert_eq!(a, op_chain(&MessageId([1; 32]), 1, None));
    }
}
