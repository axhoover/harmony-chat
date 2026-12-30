//! Invites v2 (DEFERRED.md #117), the runner side.
//!
//! - **Joiner.** A pending join keeps a [`JoinTicket`] (the invite's secret seed
//!   and the name and note an approving member sees), durably through the
//!   engine's pass-through. Every KeyPackage it sends carries a proof signed by
//!   the invite key over THAT KeyPackage, so a proof cannot be lifted onto
//!   another device's request.
//! - **Admitter.** [`LoopState::admit_or_answer`] runs [`Engine::admission`]: an
//!   admitted joiner is queued for the one-at-a-time add (which counts the
//!   invite's use inside the add commit); a joiner that needs approval gets a
//!   logged `Admission::Request` op (at most one per account per
//!   [`JOIN_REQUEST_REPOST`]) and a [`KxArtifact::JoinPending`]; a refused one
//!   gets [`KxArtifact::JoinRefused`]. Approval is a context edit: once it lands,
//!   any member admits the account on its next ask.
//! - **Context edits** wait for the per-space in-flight gate like adds, and one
//!   whose commit lost its epoch is re-originated on the winner's context.
//! - **Space card.** A holder of an invite asks a contact for the space's name,
//!   description and size before joining, proving the invite over the space and
//!   its own endpoint id.

use super::*;
use harmony_account::invite::{InviteProof, InviteSecret};
use harmony_core_types::{
    Admission, AdmissionOp, ContextEdit, InviteEntry, InviteRefusal, SpaceCard,
};

/// A member logs a join request from the same account at most this often (the
/// joiner re-asks every [`super::invites::JOIN_WELCOME_WAIT`]).
pub(crate) const JOIN_REQUEST_REPOST: Duration = Duration::from_secs(60 * 60);

/// How long a space-card request waits for an answer.
pub(crate) const CARD_TIMEOUT: Duration = Duration::from_secs(15);

/// What a joiner sent with its KeyPackage.
#[derive(Clone, Debug, Default)]
pub(crate) struct JoinRequestInfo {
    pub(crate) proof: Option<InviteProof>,
    pub(crate) name: String,
    pub(crate) note: String,
}

/// The waiters of one space-card request.
pub(crate) struct CardRequest {
    /// The endpoints we asked; only their answers count.
    asked: HashSet<[u8; 32]>,
    waiters: Vec<oneshot::Sender<Result<SpaceCard, RunnerError>>>,
}

/// Invites v2 state.
#[derive(Default)]
pub(crate) struct AdmissionState {
    /// Per pending join: the ticket its KeyPackages present.
    pub(crate) tickets: HashMap<SpaceId, JoinTicket>,
    /// Per space: context edits waiting for the in-flight gate, oldest first.
    pub(crate) edits: HashMap<SpaceId, VecDeque<ContextEdit>>,
    /// When we last logged a join request for `(space, account)`.
    pub(crate) requested: HashMap<(SpaceId, IdentityId), Instant>,
    /// Open space-card requests.
    pub(crate) cards: HashMap<SpaceId, CardRequest>,
    /// Spaces whose queued edits changed since they were last written to disk.
    pub(crate) edits_dirty: HashSet<SpaceId>,
}

impl AdmissionState {
    /// Put an edit whose commit lost its epoch back at the front.
    pub(crate) fn requeue_edit(&mut self, space: &SpaceId, edit: ContextEdit) {
        self.edits
            .entry(space.clone())
            .or_default()
            .push_front(edit);
        self.edits_dirty.insert(space.clone());
    }

    /// The invite `key` of `space` that a queued (not yet committed)
    /// [`ContextEdit::CreateInvite`] adds, if any.
    pub(crate) fn queued_invite(
        &self,
        space: &SpaceId,
        key: &harmony_core_types::InviteKey,
    ) -> Option<&InviteEntry> {
        self.edits.get(space)?.iter().find_map(|edit| match edit {
            ContextEdit::CreateInvite(entry) if &entry.key == key => Some(entry),
            _ => None,
        })
    }

    /// The invite `key` of `space` that a queued (not yet committed)
    /// [`ContextEdit::CreateInvite`] adds, if any.
    pub(crate) fn queued_invite(
        &self,
        space: &SpaceId,
        key: &harmony_core_types::InviteKey,
    ) -> Option<&InviteEntry> {
        self.edits.get(space)?.iter().find_map(|edit| match edit {
            ContextEdit::CreateInvite(entry) if &entry.key == key => Some(entry),
            _ => None,
        })
    }

    /// Drop everything held for `space` (we left it).
    pub(crate) fn forget_space(&mut self, space: &SpaceId) {
        self.tickets.remove(space);
        self.edits.remove(space);
        self.edits_dirty.remove(space);
        self.requested.retain(|(s, _), _| s != space);
    }
}

/// The member count a card reports: distinct accounts (a person with two
/// devices counts once).
fn account_count(members: Vec<IdentityId>) -> u32 {
    let distinct: HashSet<IdentityId> = members.into_iter().collect();
    u32::try_from(distinct.len()).unwrap_or(u32::MAX)
}

/// A stored [`JoinTicket`]. One written before `followed` existed (v0.3.2 and
/// older) ends where it would start, and reads as not followed (postcard's
/// `false` is one zero byte), so a join pending across the update survives it.
pub(crate) fn decode_join_ticket(blob: &[u8]) -> Result<JoinTicket, postcard::Error> {
    postcard::from_bytes::<JoinTicket>(blob).or_else(|e| {
        let mut padded = blob.to_vec();
        padded.push(0);
        postcard::from_bytes::<JoinTicket>(&padded).map_err(|_| e)
    })
}

impl LoopState {
    // === Joiner ===

    /// Keep `ticket` for `space`'s pending join (durably). An empty ticket over
    /// an existing one keeps the existing one (a reconnect re-runs `join_space`).
    pub(crate) fn set_join_ticket<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
        ticket: JoinTicket,
    ) {
        if ticket == JoinTicket::default() && self.admission.tickets.contains_key(space) {
            return;
        }
        match postcard::to_allocvec(&ticket) {
            Ok(blob) => {
                if let Err(e) = engine.save_join_ticket(space, &blob) {
                    tracing::warn!(error = %e, space = ?space, "could not persist join ticket");
                }
            }
            Err(e) => tracing::warn!(error = %e, "could not encode join ticket"),
        }
        self.admission.tickets.insert(space.clone(), ticket);
    }

    /// Forget `space`'s join ticket (the join completed).
    pub(crate) fn drop_join_ticket<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
    ) {
        self.admission.tickets.remove(space);
        if let Err(e) = engine.save_join_ticket(space, &[]) {
            tracing::warn!(error = %e, space = ?space, "could not delete join ticket");
        }
    }

    /// At startup: load the ticket of every pending join.
    pub(crate) fn load_join_tickets<S: RunnerStore>(&mut self, engine: &Engine<S>) {
        for space in engine.joining_spaces() {
            match engine.join_ticket(&space) {
                Ok(Some(blob)) => match decode_join_ticket(&blob) {
                    Ok(ticket) => {
                        self.admission.tickets.insert(space, ticket);
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, space = ?space, "undecodable join ticket; ignored")
                    }
                },
                Ok(None) => {}
                Err(e) => tracing::warn!(error = %e, space = ?space, "could not load join ticket"),
            }
        }
    }

    /// The join request for `space` carrying `key_package`: the invite proof
    /// (over this exact KeyPackage) and our name and note, from the ticket.
    pub(crate) fn join_request_artifact(&self, space: SpaceId, bytes: Vec<u8>) -> KxArtifact {
        let ticket = self
            .admission
            .tickets
            .get(&space)
            .cloned()
            .unwrap_or_default();
        let invite = ticket
            .invite
            .map(|seed| InviteSecret::from_seed(seed).prove_join(&space, &bytes));
        KxArtifact::KeyPackage {
            space,
            bytes,
            invite,
            name: ticket.name,
            note: ticket.note,
        }
    }

    /// A contact refused our join. `Unknown` may be a contact that has not seen
    /// the invite yet, so the join goes on; any other reason ends it.
    pub(crate) fn on_join_refused<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        reason: InviteRefusal,
        sender: [u8; 32],
    ) {
        if !self.asked_for_join(&space, sender) {
            tracing::warn!(space = ?space, "join refusal from an endpoint we did not ask; ignored");
            return;
        }
        tracing::info!(space = ?space, reason = ?reason, "join request refused");
        // `Unknown` may just be a contact that has not seen the invite's commit
        // yet. Any other refusal ends the join only once every contact refused,
        // so one contact with a skewed clock (or a hostile one) cannot end it.
        if reason == InviteRefusal::Unknown {
            if let Some(retry) = self.membership.joins.get_mut(&space) {
                retry.on_not_known_yet(Instant::now());
            }
            let _ = self.events.send(EngineEvent::JoinRefused { space, reason });
            return;
        }
        let all_refused = self
            .membership
            .joins
            .get_mut(&space)
            .is_some_and(|retry| retry.on_refused(sender, Instant::now()));
        if all_refused {
            self.withdraw_depot_join(&space);
            self.membership.joins.remove(&space);
            self.membership.keypackage_dest.remove(&space);
            self.drop_join_ticket(engine, &space);
            let _ = self.events.send(EngineEvent::JoinRefused { space, reason });
        }
    }

    /// A contact holds our join for a member's approval.
    pub(crate) fn on_join_pending(&mut self, space: SpaceId, sender: [u8; 32]) {
        if !self.asked_for_join(&space, sender) {
            return;
        }
        let _ = self
            .events
            .send(EngineEvent::JoinAwaitingApproval { space });
    }

    /// Whether `sender` is one of the contacts of our pending join of `space`.
    fn asked_for_join(&self, space: &SpaceId, sender: [u8; 32]) -> bool {
        self.membership
            .joins
            .get(space)
            .is_some_and(|retry| retry.contacts.iter().any(|c| c.endpoint_pubkey == sender))
    }

    /// Ask `contacts` for `space`'s card, proving `invite`. The first answer
    /// from an endpoint we asked resolves every waiter.
    pub(crate) fn do_fetch_space_card(
        &mut self,
        space: SpaceId,
        invite: [u8; 32],
        contacts: Vec<PeerAddr>,
        reply: oneshot::Sender<Result<SpaceCard, RunnerError>>,
    ) {
        let contacts = super::invites::dedup_contacts(contacts);
        if contacts.is_empty() {
            let _ = reply.send(Err(RunnerError::NoInviter(space)));
            return;
        }
        let me = self.transport.local_peer_addr().endpoint_pubkey;
        let proof = InviteSecret::from_seed(invite).prove_card(&space, &me);
        let fresh = !self.admission.cards.contains_key(&space);
        let request = self
            .admission
            .cards
            .entry(space.clone())
            .or_insert_with(|| CardRequest {
                asked: HashSet::new(),
                waiters: Vec::new(),
            });
        request.waiters.push(reply);
        request
            .asked
            .extend(contacts.iter().map(|c| c.endpoint_pubkey));
        for contact in contacts {
            self.direct_send_reporting(
                contact,
                KxArtifact::CardRequest {
                    space: space.clone(),
                    proof: proof.clone(),
                },
                super::invites::OUTREACH_BACKOFF,
                None,
            );
        }
        if fresh {
            let internal = self.internal_tx.clone();
            self.tasks.spawn(async move {
                tokio::time::sleep(CARD_TIMEOUT).await;
                let _ = internal.send(Internal::CardTimeout(space)).await;
            });
        }
    }

    /// A card arrived: resolve the waiters if we asked `sender`.
    pub(crate) fn on_card_response(&mut self, space: SpaceId, card: SpaceCard, sender: [u8; 32]) {
        let asked = self
            .admission
            .cards
            .get(&space)
            .is_some_and(|r| r.asked.contains(&sender));
        if !asked {
            tracing::debug!(space = ?space, "unsolicited space card; dropped");
            return;
        }
        // Show nothing a member could not have set: the card passes the same
        // checks as the context it came from.
        if let Err(e) = card.meta.validate() {
            tracing::warn!(error = %e, space = ?space, "invalid space card; dropped");
            return;
        }
        if let Some(request) = self.admission.cards.remove(&space) {
            for waiter in request.waiters {
                let _ = waiter.send(Ok(card.clone()));
            }
        }
    }

    /// Nobody answered a card request in time.
    pub(crate) fn on_card_timeout(&mut self, space: &SpaceId) {
        if let Some(request) = self.admission.cards.remove(space) {
            for waiter in request.waiters {
                let _ = waiter.send(Err(RunnerError::NoAnswer(space.clone())));
            }
        }
    }

    // === Member ===

    /// Answer a card request: only to the endpoint that proved, over its own id,
    /// that it holds a live invite of `space`.
    pub(crate) fn on_card_request<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        proof: InviteProof,
        from: PeerAddr,
        sender: [u8; 32],
    ) {
        if from.endpoint_pubkey != sender || !proof.verify_card(&space, &sender) {
            tracing::debug!(space = ?space, "space card request with a bad proof; ignored");
            return;
        }
        let Some(context) = engine.space_context(&space) else {
            return;
        };
        // An invite of ours still queued behind another commit counts too: its
        // link is already out.
        let live = engine
            .invite_entry(&space, &proof.key)
            .or_else(|| self.admission.queued_invite(&space, &proof.key).cloned())
            .is_some_and(|entry| entry.check(now_ms()).is_ok());
        if !live {
            tracing::debug!(space = ?space, "space card request for a dead invite; ignored");
            return;
        }
        let card = SpaceCard {
            meta: context.meta,
            members: account_count(engine.members(&space)),
        };
        self.direct_send(from, KxArtifact::CardResponse { space, card });
    }

    /// [`Engine::admission`], plus the invites WE created whose context edit is
    /// still queued behind another commit: their link is already handed out,
    /// so a joiner pasting it at once is judged as if the invite had landed
    /// (the add itself waits for it, see [`Self::pump_invites`]). The flag says
    /// the answer rests on such a queued invite.
    pub(crate) fn admission_check<S: RunnerStore>(
        &self,
        engine: &Engine<S>,
        space: &SpaceId,
        key_package: &[u8],
        proof: Option<&InviteProof>,
    ) -> Result<(harmony_engine::AdmissionCheck, bool), harmony_engine::EngineError> {
        let now = now_ms();
        let mut check = engine.admission(space, key_package, proof, now)?;
        // `Unknown` with a proof means the proof verified (a bad one is
        // `BadProof`) but no committed or staged context lists its key.
        if check.admission != Admission::Refused(InviteRefusal::Unknown) {
            return Ok((check, false));
        }
        let (Some(proof), Some(mut context)) = (proof, engine.space_context(space)) else {
            return Ok((check, false));
        };
        let Some(entry) = self.admission.queued_invite(space, &proof.key) else {
            return Ok((check, false));
        };
        context.invites.push(entry.clone());
        check.admission = context.admission(&check.account, Some(&proof.key), now);
        Ok((check, true))
    }

    /// Decide on a join request. Returns `true` when the joiner is admitted
    /// (the caller queues the add); otherwise the joiner was answered.
    pub(crate) async fn admit_or_answer<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
        key_package: &[u8],
        reply: &PeerAddr,
        sender: [u8; 32],
        request: &JoinRequestInfo,
    ) -> bool {
        let check = match self.admission_check(engine, space, key_package, request.proof.as_ref()) {
            Ok((check, _)) => check,
            Err(e) => {
                tracing::warn!(error = %e, space = ?space, "could not check a join request");
                return false;
            }
        };
        // Answer only the endpoint that sent the request: the reply-to address
        // is self-reported.
        let answer_to = (reply.endpoint_pubkey == sender).then(|| reply.clone());
        match check.admission {
            Admission::Admit { .. } => true,
            Admission::NeedsApproval { invite } => {
                self.log_join_request(engine, space, check.account, invite, request)
                    .await;
                if let Some(dest) = answer_to {
                    self.direct_send(
                        dest,
                        KxArtifact::JoinPending {
                            space: space.clone(),
                        },
                    );
                }
                false
            }
            Admission::Refused(reason) => {
                tracing::info!(space = ?space, reason = ?reason, "join request refused");
                if let Some(dest) = answer_to {
                    self.direct_send(
                        dest,
                        KxArtifact::JoinRefused {
                            space: space.clone(),
                            reason,
                        },
                    );
                }
                false
            }
        }
    }

    /// Log a request to join (shown to members as a pending request), at most
    /// once per account per [`JOIN_REQUEST_REPOST`] from this member.
    pub(crate) async fn log_join_request<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
        account: IdentityId,
        invite: harmony_core_types::InviteKey,
        request: &JoinRequestInfo,
    ) {
        let key = (space.clone(), account.clone());
        let now = Instant::now();
        if self
            .admission
            .requested
            .get(&key)
            .is_some_and(|at| now.duration_since(*at) < JOIN_REQUEST_REPOST)
        {
            return;
        }
        let op = Content::Admission(AdmissionOp::Request {
            account,
            name: truncate_chars(&request.name, harmony_core_types::MAX_JOIN_NAME_CHARS),
            note: truncate_chars(&request.note, harmony_core_types::MAX_JOIN_NOTE_CHARS),
            invite,
        });
        match engine.send_op(space, op, None, now_ms()) {
            Ok(step) => {
                self.admission.requested.insert(key, now);
                self.drain(step).await;
            }
            Err(e) => {
                tracing::warn!(error = %e, space = ?space, "could not log a join request");
            }
        }
    }

    /// Mint an invite for `space` and queue the edit that adds it; returns the
    /// secret seed.
    pub(crate) async fn do_create_invite<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        options: InviteOptions,
    ) -> Result<[u8; 32], RunnerError> {
        let seed = super::membership::random_bytes()?;
        let now = now_ms();
        let entry = InviteEntry {
            key: InviteSecret::from_seed(seed).public(),
            creator: engine.identity().clone(),
            created_ms: now,
            expires_ms: options.valid_for_ms.map(|ms| now.saturating_add(ms)),
            max_uses: options.max_uses,
            uses: 0,
            approval: options.approval,
            label: options.label,
        };
        self.queue_context_edit(engine, space, ContextEdit::CreateInvite(entry))
            .await?;
        Ok(seed)
    }

    /// Check `edit` against `space`'s context now, then queue it and try to
    /// commit it at once.
    pub(crate) async fn queue_context_edit<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        edit: ContextEdit,
    ) -> Result<(), RunnerError> {
        let context = engine
            .space_context(&space)
            .ok_or_else(|| harmony_engine::EngineError::NoSpaceContext(space.clone()))?;
        // The engine applies the edit (it owns the roles slot's encoding) and
        // checks that OUR roles allow it, so a refusal reaches the caller now
        // instead of being dropped when the queued edit is committed.
        engine.check_context_edit(&context, &edit, now_ms())?;
        self.admission
            .edits
            .entry(space.clone())
            .or_default()
            .push_back(edit);
        // On disk before the caller hands anything out (an invite link): a
        // queued edit must survive a restart like a staged one does.
        self.admission.edits_dirty.insert(space.clone());
        self.persist_context_edits(engine, &space)?;
        self.pump_context_edits_for(engine, &space).await;
        Ok(())
    }

    /// Write `space`'s queued edits to disk if they changed (none: the row goes).
    fn persist_context_edits<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
    ) -> Result<(), RunnerError> {
        if !self.admission.edits_dirty.remove(space) {
            return Ok(());
        }
        let blob = match self.admission.edits.get(space) {
            Some(edits) if !edits.is_empty() => match postcard::to_allocvec(edits) {
                Ok(blob) => blob,
                Err(e) => {
                    self.admission.edits_dirty.insert(space.clone());
                    tracing::warn!(error = %e, space = ?space, "could not encode queued context edits");
                    return Ok(());
                }
            },
            _ => Vec::new(),
        };
        if let Err(e) = engine.save_context_edits(space, &blob) {
            self.admission.edits_dirty.insert(space.clone());
            return Err(e.into());
        }
        Ok(())
    }

    /// Write every space's queued edits that changed since they were last
    /// written (run after every loop handler, like the Welcome mailbox).
    pub(crate) fn flush_context_edits<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let dirty: Vec<SpaceId> = self.admission.edits_dirty.iter().cloned().collect();
        for space in dirty {
            if let Err(e) = self.persist_context_edits(engine, &space) {
                tracing::warn!(error = %e, space = ?space, "could not save queued context edits");
            }
        }
    }

    /// At startup: the context edits that were still queued when we stopped.
    pub(crate) fn load_context_edits<S: RunnerStore>(&mut self, engine: &Engine<S>) {
        let rows = match engine.queued_context_edits() {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!(error = %e, "could not load queued context edits");
                return;
            }
        };
        for (space, blob) in rows {
            match postcard::from_bytes::<VecDeque<ContextEdit>>(&blob) {
                Ok(edits) if !edits.is_empty() => {
                    self.admission.edits.insert(space, edits);
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(error = %e, space = ?space, "undecodable queued context edits; dropped")
                }
            }
        }
    }

    /// Commit the next queued context edit of every space whose gate is open.
    pub(crate) async fn pump_context_edits<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let mut spaces: Vec<SpaceId> = self.admission.edits.keys().cloned().collect();
        spaces.extend(self.admission.edits_dirty.iter().cloned());
        spaces.sort();
        spaces.dedup();
        for space in spaces {
            self.pump_context_edits_for(engine, &space).await;
        }
    }

    /// Commit `space`'s next queued edit unless a commit is in flight. An edit
    /// the context no longer accepts (another member's change got there first)
    /// is dropped with a warning.
    async fn pump_context_edits_for<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
    ) {
        self.pump_context_edits_inner(engine, space).await;
        // A staged edit is durable with its pending commit, so it leaves the
        // queue on disk now (a crash in between only replays it, and an
        // invite added twice is refused as no longer applying).
        if let Err(e) = self.persist_context_edits(engine, space) {
            tracing::warn!(error = %e, space = ?space, "could not save queued context edits");
        }
    }

    async fn pump_context_edits_inner<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
    ) {
        loop {
            if engine.has_pending_commit(space) {
                return;
            }
            let Some(edit) = self
                .admission
                .edits
                .get_mut(space)
                .and_then(VecDeque::pop_front)
            else {
                self.admission.edits.remove(space);
                return;
            };
            self.admission.edits_dirty.insert(space.clone());
            match engine.edit_space_context(space, &edit, now_ms()) {
                Ok(step) => {
                    self.drain(step).await;
                    return;
                }
                Err(harmony_engine::EngineError::CommitInFlight(_)) => {
                    self.admission.requeue_edit(space, edit);
                    return;
                }
                Err(e) => {
                    tracing::warn!(error = %e, space = ?space, "context edit no longer applies; dropped");
                }
            }
        }
    }
}

/// `text` cut to at most `max` characters.
fn truncate_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A join ticket stored by v0.3.2 (no `followed`) still loads after the
    /// update, as a join of the person's own.
    #[test]
    fn a_join_ticket_from_before_followed_still_loads() {
        #[derive(serde::Serialize)]
        struct Old {
            invite: Option<[u8; 32]>,
            name: String,
            note: String,
            relay: Option<harmony_core_types::DepotAccess>,
            topic_check: Option<[u8; 32]>,
        }
        let blob = postcard::to_allocvec(&Old {
            invite: Some([4; 32]),
            name: "sam".into(),
            note: "from the meetup".into(),
            relay: None,
            topic_check: Some([9; 32]),
        })
        .unwrap();
        let ticket = decode_join_ticket(&blob).unwrap();
        assert_eq!(ticket.invite, Some([4; 32]));
        assert_eq!(ticket.note, "from the meetup");
        assert_eq!(ticket.topic_check, Some([9; 32]));
        assert!(!ticket.followed);
        // A current ticket round-trips as it is.
        let followed = JoinTicket {
            followed: true,
            ..ticket
        };
        let again = decode_join_ticket(&postcard::to_allocvec(&followed).unwrap()).unwrap();
        assert_eq!(again, followed);
    }

    #[test]
    fn a_card_counts_accounts_not_devices() {
        let a = IdentityId([1; 32]);
        let b = IdentityId([2; 32]);
        assert_eq!(account_count(vec![a.clone(), b, a]), 2);
        assert_eq!(account_count(Vec::new()), 0);
    }

    #[test]
    fn join_text_is_cut_by_characters() {
        assert_eq!(truncate_chars("héllo", 2), "hé");
        assert_eq!(truncate_chars("hi", 10), "hi");
    }

    #[test]
    fn a_requeued_edit_goes_first_and_leaving_forgets_everything() {
        let mut state = AdmissionState::default();
        let space = SpaceId([3; 32]);
        let first = ContextEdit::Approve(IdentityId([1; 32]));
        let second = ContextEdit::Approve(IdentityId([2; 32]));
        state
            .edits
            .entry(space.clone())
            .or_default()
            .push_back(second.clone());
        state.requeue_edit(&space, first.clone());
        let queue: Vec<_> = state.edits[&space].iter().cloned().collect();
        assert_eq!(queue, vec![first, second]);
        state.tickets.insert(space.clone(), JoinTicket::default());
        state
            .requested
            .insert((space.clone(), IdentityId([1; 32])), Instant::now());
        state.forget_space(&space);
        assert!(state.edits.is_empty() && state.tickets.is_empty() && state.requested.is_empty());
    }
}
