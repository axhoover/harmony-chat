//! Space membership: create, join, Welcome, leave, invite admission, key-exchange routing over direct dials, and the learned-peer address book.

use super::*;

/// Space membership: invites, Welcome routing, topic keys and held joins.
pub(crate) struct MembershipState {
    /// Per-space: where to send the Welcome once our add-commit finalizes (the
    /// invitee's reply address, learned from their KeyPackage envelope). At most
    /// one entry per space — set when an add is issued, cleared when its Welcome
    /// routes — because invites are serialized one at a time (see
    /// [`LoopState::pending_invites`]).
    pub(crate) welcome_dest: HashMap<SpaceId, crate::WelcomeRoute>,
    /// Per DELETED space (DEFERRED.md #119), when this run first saw it deleted
    /// (wall-clock ms). It is forgotten once the relay retention has passed since
    /// the earlier of that and the deleter's own timestamp, so a deleter's clock
    /// that runs ahead cannot keep it around.
    pub(crate) deleted_seen: HashMap<SpaceId, u64>,
    /// Per-space gossip [`TopicKey`] (DEFERRED.md #105) for every space whose
    /// overlay we are subscribed to: exactly the key handed to
    /// [`IrohTransport::join_space`], so the key we give a newcomer in its
    /// Welcome is always the topic we are actually on. Set on create, rejoin and
    /// Welcome; cleared on leave. The durable copy lives in the store.
    pub(crate) topic_keys: HashMap<SpaceId, TopicKey>,
    /// Per-space join step from a Welcome, held until the just-subscribed
    /// overlay gets its first neighbour (see [`LoopState::on_welcome`]).
    pub(crate) held_joins: HashMap<SpaceId, EngineStep>,
    /// Per-space FIFO of join requests not yet issued. Drained one add at a time
    /// (a finalized commit frees the next), so two concurrent joiners never collide
    /// over the single per-space Welcome route. See [`LoopState::pump_invites`].
    pub(crate) pending_invites: HashMap<SpaceId, VecDeque<PendingInvite>>,
    /// Per-space: where to send the KeyPackage we are about to publish (the
    /// contact a pending join asks next, see [`super::invites::JoinRetry`]).
    pub(crate) keypackage_dest: HashMap<SpaceId, PeerAddr>,
    /// Per-space pending joins still waiting for a Welcome (DEFERRED.md #8).
    pub(crate) joins: HashMap<SpaceId, super::invites::JoinRetry>,
    /// Per-space Welcomes we issued and have not delivered yet (DEFERRED.md
    /// #8). Durable through the engine's mailbox pass-through.
    pub(crate) mailbox: HashMap<SpaceId, Vec<super::invites::MailboxEntry>>,
    /// When each mailbox entry is next delivered, by `(space, device)`.
    pub(crate) mailbox_schedule:
        HashMap<(SpaceId, harmony_core_types::SignatureKey), super::invites::MailboxSchedule>,
    /// Spaces whose mailbox changed in `drain` and is not written yet.
    pub(crate) mailbox_dirty: HashSet<SpaceId>,
}

/// Backoff delays BEFORE each retry of a key-exchange direct dial ([`LoopState::direct_send`]).
/// The first attempt fires immediately; on failure each entry is the wait before the next try,
/// so this `[1s, 2s, 4s, 8s]` schedule is FIVE attempts total (1 + 4 retries) over ≈ 15 s.
///
/// # Why retry a handshake dial at all
/// The KeyPackage/Welcome handshake is two detached direct dials (joiner→host, then host→joiner).
/// A freshly (re)joined peer can be transiently UNREACHABLE: under [`NetMode::Internet`] the
/// reply-to address carried in a [`KxEnvelope`] may be address-poor until iroh's EndpointId
/// discovery (mDNS/pkarr) + relay assignment converge for that endpoint. `connect` FUSES the
/// carried addr with discovery, so a short bounded retry lets the peer become reachable instead
/// of stranding the Welcome on a single timed-out dial — the failure mode where a host could
/// reverse-dial a joiner that was not yet discoverable and lose the convergence race. The
/// schedule is bounded so a permanently-gone peer is eventually given up on (logged once).
pub(crate) const DIRECT_SEND_BACKOFF: &[Duration] = &[
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
];

/// Mint a fresh 32-byte space gossip [`TopicKey`] (DEFERRED.md #105) from the
/// OS CSPRNG. The runner is the impure shell, so randomness lives here, never in
/// the engine or transport derivation.
pub(crate) fn generate_topic_key() -> Result<TopicKey, RunnerError> {
    Ok(TopicKey(random_bytes()?))
}

/// 32 bytes from the OS CSPRNG: a topic key, a space id or an invite seed.
pub(crate) fn random_bytes() -> Result<[u8; 32], RunnerError> {
    use rand_core::RngCore as _;
    let mut bytes = [0u8; 32];
    rand_core::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| RunnerError::Rng(e.to_string()))?;
    Ok(bytes)
}

/// Wrap a key-exchange `artifact` plus our reply-to `from` address into a postcard-encoded
/// [`KxEnvelope`] payload. Split out from [`LoopState::direct_send`] so the Fix-A reply-to
/// choice is unit-testable: the encoded envelope carries EXACTLY the `from` it is handed (the
/// fresh `local_peer_addr`), never the stale spawn-time snapshot.
pub(crate) fn encode_kx_envelope(
    from: PeerAddr,
    artifact: KxArtifact,
) -> Result<Vec<u8>, postcard::Error> {
    postcard::to_allocvec(&KxEnvelope { from, artifact })
}

/// Detached, bounded-retry driver for a key-exchange direct dial (Fix B). Calls `send` once
/// immediately, then once more after each delay in `backoff` until it succeeds or the schedule
/// is exhausted; on final failure it logs ONE warning. The loop itself never blocks — this runs
/// in a spawned task.
///
/// `send` is invoked with a FRESH clone of `payload` each attempt (a dial CONSUMES the
/// `Vec<u8>`) and returns the dial result. Generic over the send future so the runner's unit
/// tests can drive the exact retry behaviour against a fake (no network, no real transport); the
/// production caller passes [`IrohTransport::send_direct`].
///
/// Returns whether the payload was delivered (a caller that retries at a higher level,
/// such as a pending join or the Welcome mailbox, uses it to schedule its next try).
pub(crate) async fn retry_send_direct<F, Fut>(
    backoff: &[Duration],
    payload: Vec<u8>,
    mut send: F,
) -> bool
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Result<(), harmony_transport::TransportError>>,
{
    let mut attempt: usize = 0;
    loop {
        match send(payload.clone()).await {
            Ok(()) => return true,
            Err(e) => {
                if attempt >= backoff.len() {
                    tracing::warn!(
                        error = %e,
                        attempts = attempt + 1,
                        "failed to deliver direct artifact after retries; giving up"
                    );
                    return false;
                }
                tracing::debug!(
                    error = %e,
                    attempt = attempt + 1,
                    "direct dial failed; backing off before retry"
                );
                tokio::time::sleep(backoff[attempt]).await;
                attempt += 1;
            }
        }
    }
}

impl LoopState {
    pub(crate) async fn do_create<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        name: String,
        parent: Option<SpaceId>,
    ) -> Result<(), RunnerError> {
        // Mint the space's random gossip topic key (#105) and persist it BEFORE
        // the group state exists, so a crash can never revive a member without
        // its key. Creating over a space we already hold fails in the engine
        // (`AlreadyJoined`); restore whatever key was stored so that refusal
        // cannot clobber the existing space's topic.
        let topic_key = generate_topic_key()?;
        let prior = engine.topic_key(&space)?;
        engine.save_topic_key(&space, &topic_key.0)?;
        let step = match engine.create_space_in(&space, &name, parent.as_ref()) {
            Ok(step) => step,
            Err(e) => {
                let restored = match prior {
                    Some(prior) => engine.save_topic_key(&space, &prior),
                    None => engine.delete_topic_key(&space),
                };
                if let Err(restore) = restored {
                    tracing::warn!(error = %restore, space = ?space, "could not restore topic key after a failed create");
                }
                return Err(e.into());
            }
        };
        // Subscribe the overlay (we are the founder: no bootstrap peers) so we
        // can receive joiners' traffic and serve catch-up. On failure, roll the
        // just-created space back (this also deletes its key).
        if let Err(e) = self.transport.join_space(&space, &topic_key, &[]).await {
            if let Err(rollback) = engine.leave_space(&space) {
                tracing::warn!(error = %rollback, space = ?space, "could not roll back a channel whose overlay failed");
            }
            return Err(e.into());
        }
        self.membership.topic_keys.insert(space.clone(), topic_key);
        self.watch_connection(space.clone());
        self.drain(step).await;
        // The person's other devices follow (sync rule R12).
        self.record_joined(engine, &space);
        Ok(())
    }

    pub(crate) async fn do_join<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        bootstrap: Vec<PeerAddr>,
        ticket: JoinTicket,
    ) -> Result<(), RunnerError> {
        // Build the dial set: peers PERSISTED for this space (members learned in
        // prior sessions) ∪ the caller's bootstrap. This is what lets a reconnect —
        // including a FOUNDER, which has no inviter — actively re-dial known members
        // and re-form the mesh, instead of waiting to be rediscovered.
        for peer in self.load_persisted_peers(engine, &space) {
            self.remember_peer(&space, peer);
        }
        for peer in &bootstrap {
            self.remember_peer(&space, peer.clone());
        }
        let dial = self
            .sync
            .catch_up_peers
            .get(&space)
            .cloned()
            .unwrap_or_default();
        self.persist_peers(engine, &space);

        // Already a member (e.g. a restart revived us): re-subscribe the overlay
        // under the space's persisted topic key, then pull anything we missed
        // once connectivity exists. No key-package dance.
        if engine.epoch(&space).is_some() {
            let topic_key = engine
                .topic_key(&space)?
                .map(TopicKey)
                .ok_or_else(|| RunnerError::MissingTopicKey(space.clone()))?;
            self.transport.join_space(&space, &topic_key, &dial).await?;
            self.membership.topic_keys.insert(space.clone(), topic_key);
            self.watch_connection(space.clone());
            tracing::debug!(
                space = ?space,
                peers = dial.len(),
                "reconnect (already a member): re-subscribed overlay, scheduling catch-up"
            );
            self.schedule_catch_up(space);
            return Ok(());
        }

        // Fresh join: we do NOT know the space's topic key yet — it arrives with
        // our Welcome (#105) — so the overlay is subscribed in `on_welcome`, not
        // here. Key exchange rides the direct space and needs no overlay.
        //
        // The caller's bootstrap peers are the invite's contacts, inviter first.
        // The pending join asks ONE at a time (several members racing to add us
        // would collide), moving on when one is unreachable and retrying until a
        // Welcome arrives, also across restarts (DEFERRED.md #8). The ticket (the
        // invite secret and our note, #117) is kept with it.
        self.set_join_ticket(engine, &space, ticket);
        // With a relay link in the invite, the request also waits in the relay
        // folder, so a member can admit us while we are offline (docs/relay.md §8).
        self.start_depot_join(engine, &space);
        self.start_join(engine, space, bootstrap).await
    }

    /// Complete a fresh join from an inviter's Welcome + the space's gossip
    /// topic key (#105). Order is crash-safe: the key is persisted BEFORE the
    /// engine writes the group state, so a revived member always has it; a
    /// failed join deletes the key it just saved. The overlay is subscribed
    /// before the join step is drained, because that step broadcasts.
    pub(crate) async fn on_welcome<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        welcome: Vec<u8>,
        topic_key: TopicKey,
        state: Option<Vec<u8>>,
    ) {
        // A Welcome for a space we are already in is stale or bogus. Never let
        // it overwrite the topic key of a space we hold.
        if engine.epoch(&space).is_some() {
            tracing::warn!(space = ?space, "welcome for a channel we are already in; ignored");
            return;
        }
        // An invite carries a check on the real space's topic key: anyone who
        // saw our KeyPackage could welcome it into a group of its own, and that
        // Welcome is refused here (docs/relay.md §8).
        if let Some(check) = self
            .admission
            .tickets
            .get(&space)
            .and_then(|t| t.topic_check)
        {
            if harmony_depot::topic_check(&topic_key.0, &space.0) != check {
                tracing::warn!(space = ?space, "welcome for another group than the invited space; ignored");
                return;
            }
        }
        if let Err(e) = engine.save_topic_key(&space, &topic_key.0) {
            tracing::warn!(error = %e, space = ?space, "could not persist topic key; welcome not applied");
            return;
        }
        let step = match engine.join_from_welcome(&space, &welcome, now_ms()) {
            Ok(step) => step,
            Err(e) => {
                if let Err(del) = engine.delete_topic_key(&space) {
                    tracing::warn!(error = %del, space = ?space, "could not drop topic key of a failed join");
                }
                tracing::warn!(error = %e, space = ?space, "could not join from welcome");
                return;
            }
        };
        self.finish_join(engine, space, step, topic_key, state)
            .await;
    }

    /// Everything after the engine joined `space` from a Welcome (direct, or
    /// from the relay folder): apply the state bundle, subscribe the overlay,
    /// end the pending join, and hold the join step until the overlay connects.
    pub(crate) async fn finish_join<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        mut step: harmony_engine::EngineStep,
        topic_key: TopicKey,
        state: Option<Vec<u8>>,
    ) {
        // The admitter's state bundle: the space's channels, emoji and recent
        // history, which we could never decrypt (they predate our epoch). Its
        // messages are in the store before the held `SpaceJoined` drains, and the
        // app reloads history on that event, so the per-message events are dropped
        // here; the `HistoryShared` notice and any warning are kept.
        if let Some(bundle) = state {
            match engine.apply_state_bundle(&space, &bundle, now_ms()) {
                Ok(mut shared) => {
                    // Their files are wanted all the same (sync model rule R1).
                    self.note_wanted_files(&shared.events);
                    shared
                        .events
                        .retain(|e| !matches!(e, EngineEvent::MessageReceived(_)));
                    step.append(shared);
                }
                Err(e) => {
                    tracing::warn!(error = %e, space = ?space, "could not apply the history bundle");
                }
            }
        }
        let dial = self
            .sync
            .catch_up_peers
            .get(&space)
            .cloned()
            .unwrap_or_default();
        if let Err(e) = self.transport.join_space(&space, &topic_key, &dial).await {
            // We are a member (state persisted with its key); a restart re-subscribes.
            tracing::warn!(error = %e, space = ?space, "joined from welcome but could not subscribe the overlay");
        }
        self.membership.topic_keys.insert(space.clone(), topic_key);
        // A join of the person's own (not one following another of our devices)
        // is recorded for their other devices (sync rule R12).
        let followed = self
            .admission
            .tickets
            .get(&space)
            .is_some_and(|t| t.followed);
        // The pending join is done (DEFERRED.md #8), and its ticket (#117), and
        // its request in the relay folder (docs/relay.md §8).
        self.withdraw_depot_join(&space);
        // Start the space's relay link now, so even our first post goes there
        // (a space that has a relay may have nobody else online).
        self.sync_depot(engine, &space);
        self.membership.joins.remove(&space);
        self.drop_join_ticket(engine, &space);
        self.membership.keypackage_dest.remove(&space);
        self.watch_connection(space.clone());
        // The overlay was only subscribed just now (the key arrived with this
        // Welcome), so we have no gossip neighbour yet: anything broadcast —
        // ours or a member's — before the mesh forms is lost. HOLD the join step
        // (its `SpaceJoined` + inline catch-up) until the overlay connects or
        // `connectivity_timeout` passes, then drain it and pull history (see
        // `on_overlay_ready`). The engine is already a member and keeps
        // processing inbound frames meanwhile; `SpaceJoined` reloads history.
        self.membership.held_joins.insert(space.clone(), step);
        if !followed {
            self.record_joined(engine, &space);
        }
        let transport = Arc::clone(&self.transport);
        let internal = self.internal_tx.clone();
        let wait = self.sync.connectivity_timeout;
        self.tasks.spawn(async move {
            match tokio::time::timeout(wait, transport.wait_joined(&space)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, space = ?space, "overlay wait failed after welcome")
                }
                Err(_) => {
                    tracing::debug!(space = ?space, "no overlay neighbour yet after welcome; proceeding")
                }
            }
            let _ = internal.send(Internal::OverlayReady(space)).await;
        });
    }

    /// Release a join held by [`Self::on_welcome`] once its overlay connected (or
    /// the wait timed out): drain the held step, then pull missed history.
    pub(crate) async fn on_overlay_ready(&mut self, space: SpaceId) {
        let Some(step) = self.membership.held_joins.remove(&space) else {
            return; // left meanwhile
        };
        self.drain(step).await;
        // The inline catch-up request from `join_from_welcome` rides gossip and
        // may not reach an existing member; the scheduled one delivers
        // point-to-point. Both idempotent.
        self.schedule_catch_up(space);
    }

    /// Leave `space`: when `notify`, first broadcast our `Leave` (DEFERRED.md
    /// #35) so the other members remove this account; then drop ALL per-space
    /// routing state we hold for it, and have the engine purge its local state
    /// (which emits [`EngineEvent::SpaceLeft`]). The overlay goes down at once
    /// without a notice, or after [`crate::LEAVE_FLUSH_GRACE`] with one, so the
    /// `Leave` can reach a neighbour first. Frames that arrive meanwhile are for a
    /// space the engine no longer has and are dropped.
    pub(crate) async fn do_leave<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        notify: bool,
    ) -> Result<(), RunnerError> {
        let mut announced = false;
        if notify && engine.epoch(&space).is_some() {
            match engine.announce_leave(&space, now_ms()) {
                Ok(step) => {
                    self.drain(step).await;
                    announced = true;
                }
                // An owner must hand the space over first (nobody else may
                // remove an owner's devices): refuse, and stay in the space.
                Err(e @ harmony_engine::EngineError::OwnerMustTransfer) => {
                    return Err(RunnerError::Engine(e));
                }
                Err(e) => {
                    tracing::warn!(error = %e, space = ?space, "could not announce leave; leaving locally");
                }
            }
        }
        if announced {
            let internal = self.internal_tx.clone();
            let later = space.clone();
            tokio::spawn(async move {
                tokio::time::sleep(crate::LEAVE_FLUSH_GRACE).await;
                let _ = internal.send(Internal::OverlayLeave(later)).await;
            });
        } else {
            self.transport.leave_space(&space).await;
        }
        // Tear down any active call on this space (drop tracks, disconnect peers).
        self.do_end_call(engine, space.clone()).await;
        self.call.media_rekey_pending.remove(&space);
        // Drop the in-memory send-counter reservations for this space (all epochs).
        // The durable rows are now irrelevant — a re-join is a fresh group/epoch.
        self.call
            .media_reserved
            .retain(|(c, _epoch), _| c != &space);
        // Forget every per-space routing entry (catch-up peers, invite routing).
        self.sync.catch_up_peers.remove(&space);
        self.sync.overlay_redial.forget(&space);
        self.sync.catch_up_asks.forget_space(&space);
        self.deletion.forget_space(&space);
        self.membership.topic_keys.remove(&space);
        self.membership.held_joins.remove(&space);
        self.membership.welcome_dest.remove(&space);
        self.membership.keypackage_dest.remove(&space);
        self.membership.pending_invites.remove(&space);
        self.membership.joins.remove(&space);
        self.membership.mailbox.remove(&space);
        self.membership.mailbox_dirty.remove(&space);
        self.admission.forget_space(&space);
        self.membership
            .mailbox_schedule
            .retain(|(c, _), _| c != &space);
        // Purge the engine's local state for the space; emits ChannelLeft (the
        // engine also drops any messages still queued behind a pending commit).
        let step = engine.leave_space(&space)?;
        self.drain(step).await;
        // The person's other devices follow (sync rule R12). A leave that follows
        // one of theirs writes nothing: the entries say so already.
        self.record_left(engine, &space);
        Ok(())
    }

    /// Forget every deleted space whose time to relay its deletion is up
    /// (DEFERRED.md #119). Members who were offline get the deletion through
    /// catch-up, so a deleted space stays joined, hidden, for the relay's
    /// retention window, the longest any buffered frame is served anyway. It goes
    /// at once when nobody else is left to tell, or when we do not relay.
    pub(crate) async fn pump_deleted_spaces<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = now_ms();
        let mut due = Vec::new();
        for (space, deletion) in engine.deleted_spaces() {
            let seen = *self
                .membership
                .deleted_seen
                .entry(space.clone())
                .or_insert(now);
            let alone = engine
                .members(&space)
                .iter()
                .all(|member| member == engine.identity());
            let expired = match engine.relay_retention() {
                Some(retention) => now.saturating_sub(deletion.at_ms.min(seen)) >= retention,
                None => true,
            };
            if alone || expired {
                due.push(space);
            }
        }
        for space in due {
            self.membership.deleted_seen.remove(&space);
            if let Err(e) = self.do_leave(engine, space.clone(), false).await {
                tracing::warn!(error = %e, space = ?space, "could not forget a deleted space");
            }
        }
    }

    /// Insert `peer` into `space`'s learned set, deduped by endpoint key (the
    /// stable transport identity). If the endpoint is already known but its address
    /// changed (e.g. a peer reconnected on a new port), refresh to the latest.
    /// Returns whether the set changed.
    pub(crate) fn remember_peer(&mut self, space: &SpaceId, peer: PeerAddr) -> bool {
        let peers = self.sync.catch_up_peers.entry(space.clone()).or_default();
        match peers
            .iter_mut()
            .find(|p| p.endpoint_pubkey == peer.endpoint_pubkey)
        {
            Some(existing) if *existing == peer => false,
            Some(existing) => {
                *existing = peer;
                true
            }
            None => {
                peers.push(peer);
                true
            }
        }
    }

    /// Persist `space`'s learned-peer set durably (opaque postcard bytes via the
    /// engine's store) so a restart can re-dial them. Best-effort: logged, never fatal.
    pub(crate) fn persist_peers<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
    ) {
        let peers = match self.sync.catch_up_peers.get(space) {
            Some(peers) if !peers.is_empty() => peers,
            _ => return,
        };
        match postcard::to_allocvec(peers) {
            Ok(bytes) => {
                if let Err(e) = engine.save_space_peers(space, &bytes) {
                    tracing::warn!(error = %e, space = ?space, "could not persist learned peers");
                }
            }
            Err(e) => tracing::warn!(error = %e, "could not encode learned peers"),
        }
    }

    /// Load `space`'s persisted learned-peer set (empty on absence/corruption).
    pub(crate) fn load_persisted_peers<S: RunnerStore>(
        &self,
        engine: &Engine<S>,
        space: &SpaceId,
    ) -> Vec<PeerAddr> {
        match engine.space_peers(space) {
            Ok(Some(bytes)) => postcard::from_bytes(&bytes).unwrap_or_else(|e| {
                tracing::warn!(error = %e, space = ?space, "corrupt persisted peers; ignoring");
                Vec::new()
            }),
            Ok(None) => Vec::new(),
            Err(e) => {
                tracing::warn!(error = %e, space = ?space, "could not load persisted peers");
                Vec::new()
            }
        }
    }

    /// Record a peer address learned at runtime (from an inbound direct envelope's
    /// reply-to) and persist if it was new — so an inviter remembers each joiner and
    /// members remember rejoining peers, for the next reconnect.
    pub(crate) fn learn_peer<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
        peer: PeerAddr,
    ) {
        if self.remember_peer(space, peer) {
            self.persist_peers(engine, space);
        }
    }

    /// Spawn a detached task forwarding `space`'s live connectivity transitions to
    /// the event stream as [`EngineEvent::ConnectionChanged`] (the per-space
    /// online/offline indicator). Emits the initial state, then each change; ends
    /// when the watch closes (transport gone) or the consumer drops.
    pub(crate) fn watch_connection(&mut self, space: SpaceId) {
        let Some(mut status) = self.transport.connection_status(&space) else {
            return;
        };
        let events = self.events.clone();
        let internal = self.internal_tx.clone();
        self.tasks.spawn(async move {
            let mut last = *status.borrow_and_update();
            if events
                .send(EngineEvent::ConnectionChanged {
                    space: space.clone(),
                    connected: last,
                })
                .is_err()
            {
                return;
            }
            // If we are already connected, announce presence at once.
            if last {
                let _ = internal.send(Internal::ConnectivityUp(space.clone())).await;
            }
            while status.changed().await.is_ok() {
                let connected = *status.borrow_and_update();
                if connected != last {
                    last = connected;
                    if events
                        .send(EngineEvent::ConnectionChanged {
                            space: space.clone(),
                            connected,
                        })
                        .is_err()
                    {
                        break;
                    }
                    // Each fresh connect (re)announces our presence promptly.
                    if connected
                        && internal
                            .send(Internal::ConnectivityUp(space.clone()))
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
            }
        });
    }

    /// Handle a KeyPackage that arrived on the direct space: a newcomer wants
    /// into `space`. Two membership hazards are handled here:
    ///
    /// 1. RECONNECT, not a new join: if the named identity is ALREADY a member, a
    ///    re-add fails MLS's duplicate-signature-key check. Skip it — the peer
    ///    reattaches via gossip + catch-up, no key-exchange dance needed.
    /// 2. Concurrent invites: only ONE membership commit may be in flight per
    ///    space, so ENQUEUE the request and let [`Self::pump_invites`] issue adds
    ///    STRICTLY one at a time, recording each invitee's Welcome destination
    ///    atomically with its add so the single released Welcome always routes back
    ///    to the right newcomer.
    pub(crate) async fn on_key_package<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        key_package: Vec<u8>,
        reply: PeerAddr,
        sender: [u8; 32],
        request: super::admission::JoinRequestInfo,
    ) {
        // Read the would-be member's DEVICE (its credential verifies; the package's
        // own signature is re-checked by the real add in `Engine::add_member`).
        // Undecodable or invalid -> drop.
        let invitee = match engine.key_package_device(&key_package) {
            Ok(device) => device.device_key,
            Err(e) => {
                tracing::warn!(error = %e, space = ?space, "undecodable key package; ignoring join request");
                return;
            }
        };
        // BUG 1 (inviter side): a device already seated is RECONNECTING, not joining
        // new. Re-adding it errors, so skip the add entirely. (A NEW device of an
        // existing member is added: each device is its own leaf.)
        // A seated device whose account LEFT (DEFERRED.md #35) is a returning
        // device: its old leaf is still owed a removal, so queue it (the pump
        // holds it until that removal lands) instead of treating it as a reconnect.
        if engine.has_device(&space, &invitee) && !engine.is_departing(&space, &invitee) {
            // A device we seated but whose Welcome has not reached it yet asks
            // again (DEFERRED.md #8): resend it from the mailbox.
            if self.resend_welcome(
                engine,
                &space,
                invitee,
                crate::WelcomeRoute::Direct(reply),
                sender,
            ) {
                return;
            }
            tracing::info!(
                space = ?space,
                "key package from a seated device; skipping add (reconnect, not a new join)"
            );
            return;
        }
        // Invites v2 (DEFERRED.md #117): does the space's context let it in?
        // Refused or awaiting approval answers the joiner and stops here.
        if !self
            .admit_or_answer(engine, &space, &key_package, &reply, sender, &request)
            .await
        {
            return;
        }
        // BUG 2: serialize. Enqueue, then pump (issues the add now only if no
        // commit is already in flight for this space).
        // A joiner retries its request until it is seated (DEFERRED.md #8), so a
        // queued request from the same device is REPLACED by the newest one (its
        // current KeyPackage and reply address), never queued twice.
        let request = PendingInvite {
            invitee,
            key_package,
            route: crate::WelcomeRoute::Direct(reply),
            sender,
            proof: request.proof,
        };
        self.queue_admitted(engine, &space, request).await;
    }

    /// Queue an admitted joiner's add (replacing a queued request from the same
    /// device: a joiner retries until it is seated), then pump.
    pub(crate) async fn queue_admitted<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
        request: PendingInvite,
    ) {
        let queue = self
            .membership
            .pending_invites
            .entry(space.clone())
            .or_default();
        match queue.iter_mut().find(|q| q.invitee == request.invitee) {
            Some(queued) => *queued = request,
            None => queue.push_back(request),
        }
        self.pump_invites(engine, space).await;
    }

    /// Issue the next queued add for `space`, if any, AS LONG AS no membership
    /// commit is already in flight for it. The in-flight commit (whose Welcome is
    /// not yet released) is the gate that keeps exactly one outstanding Welcome per
    /// space, so its space->reply mapping is never ambiguous. Recording the
    /// destination and issuing the add happen together. Called after enqueuing a
    /// request and after every tick (a finalize clears the in-flight commit).
    pub(crate) async fn pump_invites<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
    ) {
        // A pending commit means an add is in flight with its Welcome not yet
        // released: hold the rest so we never overwrite a still-pending route.
        if engine.has_pending_commit(space) {
            return;
        }
        // Returning devices whose old leaf is not removed yet (DEFERRED.md #35):
        // set aside while the rest of the queue is served, then put back.
        let mut waiting: Vec<PendingInvite> = Vec::new();
        self.pump_invites_inner(engine, space, &mut waiting).await;
        if !waiting.is_empty() {
            let queue = self
                .membership
                .pending_invites
                .entry(space.clone())
                .or_default();
            queue.extend(waiting);
        }
    }

    /// The body of [`Self::pump_invites`]: issue at most one add, moving each
    /// returning device whose old leaf is still seated into `waiting`.
    async fn pump_invites_inner<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
        waiting: &mut Vec<PendingInvite>,
    ) {
        loop {
            let invite = match self
                .membership
                .pending_invites
                .get_mut(space)
                .and_then(VecDeque::pop_front)
            {
                Some(invite) => invite,
                None => {
                    // Queue drained: don't leave an empty deque lying around.
                    self.membership.pending_invites.remove(space);
                    return;
                }
            };
            // Re-check at issue time: a duplicate request, or an add via another
            // path, may have admitted this identity while it waited. Re-adding a
            // member fails the duplicate-key check, so skip it (BUG 1 backstop).
            if engine.has_device(space, &invite.invitee) {
                if engine.is_departing(space, &invite.invitee) {
                    waiting.push(invite);
                } else if !self.resend_welcome(
                    engine,
                    space,
                    invite.invitee,
                    invite.route,
                    invite.sender,
                ) {
                    // Seated, and no Welcome of ours is waiting for it (DEFERRED.md
                    // #8): a reconnect, or another member admitted it.
                    tracing::info!(space = ?space, "queued invitee already seated; skipping add");
                }
                continue;
            }
            // Re-check the invite at issue time (DEFERRED.md #117): it may have
            // been revoked, used up or expired while the request waited.
            // An invite of ours still queued behind another commit cannot be
            // used yet (the add counts its use): hold the joiner until it lands.
            let invite_key = match self.admission_check(
                engine,
                space,
                &invite.key_package,
                invite.proof.as_ref(),
            ) {
                Ok((_, true)) => {
                    waiting.push(invite);
                    continue;
                }
                Ok((check, false)) => match check.admission {
                    harmony_core_types::Admission::Admit { invite } => invite,
                    other => {
                        tracing::info!(space = ?space, admission = ?other, "queued joiner no longer admitted; dropping");
                        continue;
                    }
                },
                Err(e) => {
                    tracing::warn!(error = %e, space = ?space, "could not check a queued joiner; dropping");
                    continue;
                }
            };
            // Record where THIS add's Welcome goes, ATOMICALLY with issuing it. The
            // in-flight gate above guarantees we never clobber an entry whose
            // Welcome is still pending.
            self.membership
                .welcome_dest
                .insert(space.clone(), invite.route.clone());
            // The route rides the engine's durable pending-commit record too, so the
            // Welcome still finds the invitee if we restart before it finalizes.
            match engine.add_member_admitted(
                space,
                &invite.key_package,
                Some(invite.route.hint()),
                invite_key,
                now_ms(),
            ) {
                Ok(step) => {
                    self.drain(step).await;
                    return; // One add in flight; the rest wait for it to finalize.
                }
                Err(harmony_engine::EngineError::CommitInFlight(_)) => {
                    // Raced with another commit between the gate and here: put the
                    // request back at the front and wait for the next finalize.
                    self.membership.welcome_dest.remove(space);
                    if let Some(queue) = self.membership.pending_invites.get_mut(space) {
                        queue.push_front(invite);
                    }
                    return;
                }
                Err(harmony_engine::EngineError::CommitTooLarge {
                    space: too_large,
                    what,
                    len,
                    max,
                }) => {
                    // The space has outgrown what one add can carry: the engine rolled
                    // the commit back (no fork). Every other queued request would fail
                    // the same way, so drop them all and tell the person once.
                    self.membership.welcome_dest.remove(space);
                    let dropped = self
                        .membership
                        .pending_invites
                        .remove(space)
                        .map_or(0, |queue| queue.len());
                    tracing::warn!(space = ?space, what, len, max, dropped, "space too large to add a member; dropping join requests");
                    self.drain_events(vec![EngineEvent::MembershipChangeTooLarge {
                        space: too_large,
                        what,
                        len,
                        max,
                    }]);
                    return;
                }
                Err(e) => {
                    // Unroutable add (bad key package, or we are no longer a member
                    // here): drop it with a typed warning, leaving NO dangling
                    // Welcome entry, then try the next queued request.
                    self.membership.welcome_dest.remove(space);
                    tracing::warn!(error = %e, space = ?space, "could not add member from key package; dropping join request");
                    continue;
                }
            }
        }
    }

    /// Pump every space that has queued join requests. Called after a tick,
    /// whose finalize may have freed an in-flight add for one or more spaces.
    pub(crate) async fn pump_all_invites<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let spaces: Vec<SpaceId> = self.membership.pending_invites.keys().cloned().collect();
        for space in spaces {
            self.pump_invites(engine, &space).await;
        }
    }

    /// Route one [`KeyExchange`] artifact to its addressed peer. The destination
    /// comes from the runner's small routing context (the engine never names a
    /// recipient).
    pub(crate) fn deliver_key_exchange(&mut self, artifact: KeyExchange) {
        match artifact {
            KeyExchange::KeyPackage { space, bytes } => {
                match self.membership.keypackage_dest.remove(&space) {
                    // Report delivery to the pending join, which picks the next
                    // contact and when to ask (DEFERRED.md #8).
                    Some(dest) => {
                        let report_space = space.clone();
                        let artifact = self.join_request_artifact(space, bytes);
                        self.direct_send_reporting(
                            dest,
                            artifact,
                            super::invites::OUTREACH_BACKOFF,
                            Some(Box::new(move |delivered| Internal::JoinRequestSent {
                                space: report_space,
                                delivered,
                            })),
                        );
                    }
                    None => {
                        tracing::warn!(space = ?space, "no inviter recorded for key package; cannot route");
                    }
                }
            }
            KeyExchange::Welcome {
                space,
                bytes,
                route,
                state,
                invitee,
                newcomer_key,
            } => {
                let state = welcome_state_that_fits(&space, bytes.len(), state);
                let Some(dest) = self
                    .membership
                    .welcome_dest
                    .remove(&space)
                    .or_else(|| route.as_ref().and_then(crate::WelcomeRoute::from_hint))
                else {
                    tracing::warn!(space = ?space, "no invitee recorded for welcome; cannot route");
                    return;
                };
                // The newcomer needs the space's topic key to reach the overlay
                // (#105); hand out exactly the key we are subscribed under. A
                // relay Welcome carries it sealed (`newcomer_key`) instead.
                let topic_key = self.membership.topic_keys.get(&space).cloned();
                if topic_key.is_none() && matches!(dest, crate::WelcomeRoute::Direct(_)) {
                    tracing::error!(space = ?space, "no topic key for a channel we admitted into; welcome not sent");
                    return;
                }
                match (dest, invitee) {
                    // Keep it in the mailbox until delivered (DEFERRED.md #8).
                    (dest, Some(device)) => {
                        if matches!(dest, crate::WelcomeRoute::Relay { .. })
                            && newcomer_key.is_none()
                        {
                            // Never put the topic key in the relay folder in the
                            // clear: without a sealed copy the Welcome cannot go there.
                            tracing::warn!(space = ?space, "no sealed topic key; relay welcome not sent");
                            return;
                        }
                        self.post_welcome(
                            space,
                            device,
                            dest,
                            bytes,
                            topic_key,
                            state,
                            newcomer_key,
                        );
                    }
                    (crate::WelcomeRoute::Direct(dest), None) => {
                        if let Some(topic_key) = topic_key {
                            self.direct_send(
                                dest,
                                KxArtifact::Welcome {
                                    space,
                                    bytes,
                                    topic_key,
                                    state,
                                },
                            );
                        }
                    }
                    (crate::WelcomeRoute::Relay { .. }, None) => {
                        tracing::warn!(space = ?space, "relay welcome without an invitee; not sent");
                    }
                }
            }
        }
    }

    pub(crate) fn direct_send(&mut self, dest: PeerAddr, artifact: KxArtifact) {
        self.direct_send_reporting(dest, artifact, DIRECT_SEND_BACKOFF, None);
    }

    /// [`Self::direct_send`], then (when `report` is given) tell the loop whether
    /// the artifact was delivered: `report(delivered)` is sent on the internal
    /// channel once the bounded dial retries finish. A pending join and the
    /// Welcome mailbox (DEFERRED.md #8) schedule their next try from it.
    pub(crate) fn direct_send_reporting(
        &mut self,
        dest: PeerAddr,
        artifact: KxArtifact,
        backoff: &'static [Duration],
        report: Option<Box<dyn FnOnce(bool) -> Internal + Send>>,
    ) {
        // Fix A: read a live address now rather than reuse the address-poor spawn-time snapshot.
        let from = self.transport.local_peer_addr();
        self.local_addr = from.clone();
        let payload = match encode_kx_envelope(from, artifact) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "failed to encode direct envelope");
                if let Some(report) = report {
                    let _ = self.internal_tx.try_send(report(false));
                }
                return;
            }
        };
        let transport = Arc::clone(&self.transport);
        let internal = self.internal_tx.clone();
        self.tasks.spawn(async move {
            let attempts = retry_send_direct(backoff, payload, move |payload| {
                let transport = Arc::clone(&transport);
                let dest = dest.clone();
                async move { transport.send_direct(&dest, payload).await }
            });
            // A reported send is bounded as a whole: a dial to an endpoint that is
            // gone can hang until QUIC gives up, and the caller would rather move
            // on (a join to its next contact). An unreported send keeps the old,
            // unbounded behaviour.
            let delivered = if report.is_some() {
                tokio::time::timeout(super::invites::OUTREACH_TIMEOUT, attempts)
                    .await
                    .unwrap_or(false)
            } else {
                attempts.await
            };
            if let Some(report) = report {
                let _ = internal.send(report(delivered)).await;
            }
        });
    }
}

/// Room a Welcome's direct envelope needs besides the Welcome and the state bundle
/// (space id, topic key, framing).
const WELCOME_ENVELOPE_SLACK: usize = 64 * 1024;

/// The state bundle to send beside a Welcome of `welcome_len` bytes, or `None` when
/// the two would not fit in one direct message: the join must still go through, so
/// the newcomer then starts without the shared history.
pub(crate) fn welcome_state_that_fits(
    space: &harmony_core_types::SpaceId,
    welcome_len: usize,
    state: Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    let state = state?;
    let total = welcome_len
        .saturating_add(state.len())
        .saturating_add(WELCOME_ENVELOPE_SLACK);
    if total > harmony_transport::MAX_DIRECT_BYTES {
        tracing::warn!(space = ?space, welcome_len, state_len = state.len(),
            "welcome + history bundle exceed one direct message; sending the welcome alone");
        return None;
    }
    Some(state)
}

#[cfg(test)]
mod welcome_size_tests {
    use super::*;

    #[test]
    fn a_bundle_that_would_overflow_the_direct_cap_is_dropped() {
        let space = harmony_core_types::SpaceId::from_label("s");
        let max = harmony_transport::MAX_DIRECT_BYTES;
        assert_eq!(
            welcome_state_that_fits(&space, 1000, Some(vec![1; 10])),
            Some(vec![1; 10])
        );
        assert_eq!(
            welcome_state_that_fits(&space, max - WELCOME_ENVELOPE_SLACK - 10, Some(vec![1; 11])),
            None
        );
        assert_eq!(welcome_state_that_fits(&space, 10, None), None);
    }
}
