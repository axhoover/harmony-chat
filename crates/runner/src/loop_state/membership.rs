//! Channel membership: create, join, Welcome, leave, invite admission, key-exchange routing over direct dials, and the learned-peer address book.

use super::*;

/// Channel membership: invites, Welcome routing, topic keys and held joins.
pub(crate) struct MembershipState {
    /// Per-channel: where to send the Welcome once our add-commit finalizes (the
    /// invitee's reply address, learned from their KeyPackage envelope). At most
    /// one entry per channel — set when an add is issued, cleared when its Welcome
    /// routes — because invites are serialized one at a time (see
    /// [`LoopState::pending_invites`]).
    pub(crate) welcome_dest: HashMap<ChannelId, PeerAddr>,
    /// Per-channel gossip [`TopicKey`] (DEFERRED.md #105) for every channel whose
    /// overlay we are subscribed to: exactly the key handed to
    /// [`IrohTransport::join_channel`], so the key we give a newcomer in its
    /// Welcome is always the topic we are actually on. Set on create, rejoin and
    /// Welcome; cleared on leave. The durable copy lives in the store.
    pub(crate) topic_keys: HashMap<ChannelId, TopicKey>,
    /// Per-channel join step from a Welcome, held until the just-subscribed
    /// overlay gets its first neighbour (see [`LoopState::on_welcome`]).
    pub(crate) held_joins: HashMap<ChannelId, EngineStep>,
    /// Per-channel FIFO of join requests not yet issued. Drained one add at a time
    /// (a finalized commit frees the next), so two concurrent joiners never collide
    /// over the single per-channel Welcome route. See [`LoopState::pump_invites`].
    pub(crate) pending_invites: HashMap<ChannelId, VecDeque<PendingInvite>>,
    /// Per-channel: where to send the KeyPackage we are about to publish (the
    /// contact a pending join asks next, see [`super::invites::JoinRetry`]).
    pub(crate) keypackage_dest: HashMap<ChannelId, PeerAddr>,
    /// Per-channel pending joins still waiting for a Welcome (DEFERRED.md #8).
    pub(crate) joins: HashMap<ChannelId, super::invites::JoinRetry>,
    /// Per-channel Welcomes we issued and have not delivered yet (DEFERRED.md
    /// #8). Durable through the engine's mailbox pass-through.
    pub(crate) mailbox: HashMap<ChannelId, Vec<super::invites::MailboxEntry>>,
    /// When each mailbox entry is next delivered, by `(channel, device)`.
    pub(crate) mailbox_schedule: HashMap<(ChannelId, [u8; 32]), super::invites::MailboxSchedule>,
    /// Channels whose mailbox changed in `drain` and is not written yet.
    pub(crate) mailbox_dirty: HashSet<ChannelId>,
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

/// Mint a fresh 32-byte channel gossip [`TopicKey`] (DEFERRED.md #105) from the
/// OS CSPRNG. The runner is the impure shell, so randomness lives here, never in
/// the engine or transport derivation.
pub(crate) fn generate_topic_key() -> Result<TopicKey, RunnerError> {
    use rand_core::RngCore as _;
    let mut key = [0u8; 32];
    rand_core::OsRng
        .try_fill_bytes(&mut key)
        .map_err(|e| RunnerError::Rng(e.to_string()))?;
    Ok(TopicKey(key))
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
        channel: ChannelId,
    ) -> Result<(), RunnerError> {
        // Mint the channel's random gossip topic key (#105) and persist it BEFORE
        // the group state exists, so a crash can never revive a member without
        // its key. Creating over a channel we already hold fails in the engine
        // (`AlreadyJoined`); restore whatever key was stored so that refusal
        // cannot clobber the existing channel's topic.
        let topic_key = generate_topic_key()?;
        let prior = engine.topic_key(&channel)?;
        engine.save_topic_key(&channel, &topic_key.0)?;
        let step = match engine.create_channel(&channel) {
            Ok(step) => step,
            Err(e) => {
                let restored = match prior {
                    Some(prior) => engine.save_topic_key(&channel, &prior),
                    None => engine.delete_topic_key(&channel),
                };
                if let Err(restore) = restored {
                    tracing::warn!(error = %restore, channel = ?channel, "could not restore topic key after a failed create");
                }
                return Err(e.into());
            }
        };
        // Subscribe the overlay (we are the founder: no bootstrap peers) so we
        // can receive joiners' traffic and serve catch-up. On failure, roll the
        // just-created channel back (this also deletes its key).
        if let Err(e) = self.transport.join_channel(&channel, &topic_key, &[]).await {
            if let Err(rollback) = engine.leave_channel(&channel) {
                tracing::warn!(error = %rollback, channel = ?channel, "could not roll back a channel whose overlay failed");
            }
            return Err(e.into());
        }
        self.membership
            .topic_keys
            .insert(channel.clone(), topic_key);
        self.watch_connection(channel.clone());
        self.drain(step).await;
        Ok(())
    }

    pub(crate) async fn do_join<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
        bootstrap: Vec<PeerAddr>,
    ) -> Result<(), RunnerError> {
        // Build the dial set: peers PERSISTED for this channel (members learned in
        // prior sessions) ∪ the caller's bootstrap. This is what lets a reconnect —
        // including a FOUNDER, which has no inviter — actively re-dial known members
        // and re-form the mesh, instead of waiting to be rediscovered.
        for peer in self.load_persisted_peers(engine, &channel) {
            self.remember_peer(&channel, peer);
        }
        for peer in &bootstrap {
            self.remember_peer(&channel, peer.clone());
        }
        let dial = self
            .sync
            .catch_up_peers
            .get(&channel)
            .cloned()
            .unwrap_or_default();
        self.persist_peers(engine, &channel);

        // Already a member (e.g. a restart revived us): re-subscribe the overlay
        // under the channel's persisted topic key, then pull anything we missed
        // once connectivity exists. No key-package dance.
        if engine.epoch(&channel).is_some() {
            let topic_key = engine
                .topic_key(&channel)?
                .map(TopicKey)
                .ok_or_else(|| RunnerError::MissingTopicKey(channel.clone()))?;
            self.transport
                .join_channel(&channel, &topic_key, &dial)
                .await?;
            self.membership
                .topic_keys
                .insert(channel.clone(), topic_key);
            self.watch_connection(channel.clone());
            tracing::debug!(
                channel = ?channel,
                peers = dial.len(),
                "reconnect (already a member): re-subscribed overlay, scheduling catch-up"
            );
            self.schedule_catch_up(channel);
            return Ok(());
        }

        // Fresh join: we do NOT know the channel's topic key yet — it arrives with
        // our Welcome (#105) — so the overlay is subscribed in `on_welcome`, not
        // here. Key exchange rides the direct channel and needs no overlay.
        //
        // The caller's bootstrap peers are the invite's contacts, inviter first.
        // The pending join asks ONE at a time (several members racing to add us
        // would collide), moving on when one is unreachable and retrying until a
        // Welcome arrives, also across restarts (DEFERRED.md #8).
        self.start_join(engine, channel, bootstrap).await
    }

    /// Complete a fresh join from an inviter's Welcome + the channel's gossip
    /// topic key (#105). Order is crash-safe: the key is persisted BEFORE the
    /// engine writes the group state, so a revived member always has it; a
    /// failed join deletes the key it just saved. The overlay is subscribed
    /// before the join step is drained, because that step broadcasts.
    pub(crate) async fn on_welcome<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
        welcome: Vec<u8>,
        topic_key: TopicKey,
    ) {
        // A Welcome for a channel we are already in is stale or bogus. Never let
        // it overwrite the topic key of a channel we hold.
        if engine.epoch(&channel).is_some() {
            tracing::warn!(channel = ?channel, "welcome for a channel we are already in; ignored");
            return;
        }
        if let Err(e) = engine.save_topic_key(&channel, &topic_key.0) {
            tracing::warn!(error = %e, channel = ?channel, "could not persist topic key; welcome not applied");
            return;
        }
        let step = match engine.join_from_welcome(&channel, &welcome, now_ms()) {
            Ok(step) => step,
            Err(e) => {
                if let Err(del) = engine.delete_topic_key(&channel) {
                    tracing::warn!(error = %del, channel = ?channel, "could not drop topic key of a failed join");
                }
                tracing::warn!(error = %e, channel = ?channel, "could not join from welcome");
                return;
            }
        };
        let dial = self
            .sync
            .catch_up_peers
            .get(&channel)
            .cloned()
            .unwrap_or_default();
        if let Err(e) = self
            .transport
            .join_channel(&channel, &topic_key, &dial)
            .await
        {
            // We are a member (state persisted with its key); a restart re-subscribes.
            tracing::warn!(error = %e, channel = ?channel, "joined from welcome but could not subscribe the overlay");
        }
        self.membership
            .topic_keys
            .insert(channel.clone(), topic_key);
        // The pending join is done (DEFERRED.md #8).
        self.membership.joins.remove(&channel);
        self.membership.keypackage_dest.remove(&channel);
        self.watch_connection(channel.clone());
        // The overlay was only subscribed just now (the key arrived with this
        // Welcome), so we have no gossip neighbour yet: anything broadcast —
        // ours or a member's — before the mesh forms is lost. HOLD the join step
        // (its `ChannelJoined` + inline catch-up) until the overlay connects or
        // `connectivity_timeout` passes, then drain it and pull history (see
        // `on_overlay_ready`). The engine is already a member and keeps
        // processing inbound frames meanwhile; `ChannelJoined` reloads history.
        self.membership.held_joins.insert(channel.clone(), step);
        let transport = Arc::clone(&self.transport);
        let internal = self.internal_tx.clone();
        let wait = self.sync.connectivity_timeout;
        self.tasks.spawn(async move {
            match tokio::time::timeout(wait, transport.wait_joined(&channel)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, channel = ?channel, "overlay wait failed after welcome")
                }
                Err(_) => {
                    tracing::debug!(channel = ?channel, "no overlay neighbour yet after welcome; proceeding")
                }
            }
            let _ = internal.send(Internal::OverlayReady(channel)).await;
        });
    }

    /// Release a join held by [`Self::on_welcome`] once its overlay connected (or
    /// the wait timed out): drain the held step, then pull missed history.
    pub(crate) async fn on_overlay_ready(&mut self, channel: ChannelId) {
        let Some(step) = self.membership.held_joins.remove(&channel) else {
            return; // left meanwhile
        };
        self.drain(step).await;
        // The inline catch-up request from `join_from_welcome` rides gossip and
        // may not reach an existing member; the scheduled one delivers
        // point-to-point. Both idempotent.
        self.schedule_catch_up(channel);
    }

    /// Leave `channel`: when `notify`, first broadcast our `Leave` (DEFERRED.md
    /// #35) so the other members remove this account; then drop ALL per-channel
    /// routing state we hold for it, and have the engine purge its local state
    /// (which emits [`EngineEvent::ChannelLeft`]). The overlay goes down at once
    /// without a notice, or after [`crate::LEAVE_FLUSH_GRACE`] with one, so the
    /// `Leave` can reach a neighbour first. Frames that arrive meanwhile are for a
    /// channel the engine no longer has and are dropped.
    pub(crate) async fn do_leave<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
        notify: bool,
    ) -> Result<(), RunnerError> {
        let mut announced = false;
        if notify && engine.epoch(&channel).is_some() {
            match engine.announce_leave(&channel, now_ms()) {
                Ok(step) => {
                    self.drain(step).await;
                    announced = true;
                }
                Err(e) => {
                    tracing::warn!(error = %e, channel = ?channel, "could not announce leave; leaving locally");
                }
            }
        }
        if announced {
            let internal = self.internal_tx.clone();
            let later = channel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(crate::LEAVE_FLUSH_GRACE).await;
                let _ = internal.send(Internal::OverlayLeave(later)).await;
            });
        } else {
            self.transport.leave_channel(&channel).await;
        }
        // Tear down any active call on this channel (drop tracks, disconnect peers).
        self.do_end_call(engine, channel.clone()).await;
        self.call.media_rekey_pending.remove(&channel);
        // Drop the in-memory send-counter reservations for this channel (all epochs).
        // The durable rows are now irrelevant — a re-join is a fresh group/epoch.
        self.call
            .media_reserved
            .retain(|(c, _epoch), _| c != &channel);
        // Forget every per-channel routing entry (catch-up peers, invite routing).
        self.sync.catch_up_peers.remove(&channel);
        self.sync.catch_up_asks.forget_channel(&channel);
        self.membership.topic_keys.remove(&channel);
        self.membership.held_joins.remove(&channel);
        self.membership.welcome_dest.remove(&channel);
        self.membership.keypackage_dest.remove(&channel);
        self.membership.pending_invites.remove(&channel);
        self.membership.joins.remove(&channel);
        self.membership.mailbox.remove(&channel);
        self.membership.mailbox_dirty.remove(&channel);
        self.membership
            .mailbox_schedule
            .retain(|(c, _), _| c != &channel);
        // Purge the engine's local state for the channel; emits ChannelLeft (the
        // engine also drops any messages still queued behind a pending commit).
        let step = engine.leave_channel(&channel)?;
        self.drain(step).await;
        Ok(())
    }

    /// Insert `peer` into `channel`'s learned set, deduped by endpoint key (the
    /// stable transport identity). If the endpoint is already known but its address
    /// changed (e.g. a peer reconnected on a new port), refresh to the latest.
    /// Returns whether the set changed.
    pub(crate) fn remember_peer(&mut self, channel: &ChannelId, peer: PeerAddr) -> bool {
        let peers = self.sync.catch_up_peers.entry(channel.clone()).or_default();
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

    /// Persist `channel`'s learned-peer set durably (opaque postcard bytes via the
    /// engine's store) so a restart can re-dial them. Best-effort: logged, never fatal.
    pub(crate) fn persist_peers<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: &ChannelId,
    ) {
        let peers = match self.sync.catch_up_peers.get(channel) {
            Some(peers) if !peers.is_empty() => peers,
            _ => return,
        };
        match postcard::to_allocvec(peers) {
            Ok(bytes) => {
                if let Err(e) = engine.save_channel_peers(channel, &bytes) {
                    tracing::warn!(error = %e, channel = ?channel, "could not persist learned peers");
                }
            }
            Err(e) => tracing::warn!(error = %e, "could not encode learned peers"),
        }
    }

    /// Load `channel`'s persisted learned-peer set (empty on absence/corruption).
    pub(crate) fn load_persisted_peers<S: RunnerStore>(
        &self,
        engine: &Engine<S>,
        channel: &ChannelId,
    ) -> Vec<PeerAddr> {
        match engine.channel_peers(channel) {
            Ok(Some(bytes)) => postcard::from_bytes(&bytes).unwrap_or_else(|e| {
                tracing::warn!(error = %e, channel = ?channel, "corrupt persisted peers; ignoring");
                Vec::new()
            }),
            Ok(None) => Vec::new(),
            Err(e) => {
                tracing::warn!(error = %e, channel = ?channel, "could not load persisted peers");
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
        channel: &ChannelId,
        peer: PeerAddr,
    ) {
        if self.remember_peer(channel, peer) {
            self.persist_peers(engine, channel);
        }
    }

    /// Spawn a detached task forwarding `channel`'s live connectivity transitions to
    /// the event stream as [`EngineEvent::ConnectionChanged`] (the per-channel
    /// online/offline indicator). Emits the initial state, then each change; ends
    /// when the watch closes (transport gone) or the consumer drops.
    pub(crate) fn watch_connection(&mut self, channel: ChannelId) {
        let Some(mut status) = self.transport.connection_status(&channel) else {
            return;
        };
        let events = self.events.clone();
        let internal = self.internal_tx.clone();
        self.tasks.spawn(async move {
            let mut last = *status.borrow_and_update();
            if events
                .send(EngineEvent::ConnectionChanged {
                    channel: channel.clone(),
                    connected: last,
                })
                .is_err()
            {
                return;
            }
            // If we are already connected, announce presence at once.
            if last {
                let _ = internal
                    .send(Internal::ConnectivityUp(channel.clone()))
                    .await;
            }
            while status.changed().await.is_ok() {
                let connected = *status.borrow_and_update();
                if connected != last {
                    last = connected;
                    if events
                        .send(EngineEvent::ConnectionChanged {
                            channel: channel.clone(),
                            connected,
                        })
                        .is_err()
                    {
                        break;
                    }
                    // Each fresh connect (re)announces our presence promptly.
                    if connected
                        && internal
                            .send(Internal::ConnectivityUp(channel.clone()))
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
            }
        });
    }

    /// Handle a KeyPackage that arrived on the direct channel: a newcomer wants
    /// into `channel`. Two membership hazards are handled here:
    ///
    /// 1. RECONNECT, not a new join: if the named identity is ALREADY a member, a
    ///    re-add fails MLS's duplicate-signature-key check. Skip it — the peer
    ///    reattaches via gossip + catch-up, no key-exchange dance needed.
    /// 2. Concurrent invites: only ONE membership commit may be in flight per
    ///    channel, so ENQUEUE the request and let [`Self::pump_invites`] issue adds
    ///    STRICTLY one at a time, recording each invitee's Welcome destination
    ///    atomically with its add so the single released Welcome always routes back
    ///    to the right newcomer.
    pub(crate) async fn on_key_package<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: ChannelId,
        key_package: Vec<u8>,
        reply: PeerAddr,
        sender: [u8; 32],
    ) {
        // Read the would-be member's DEVICE (its credential verifies; the package's
        // own signature is re-checked by the real add in `Engine::add_member`).
        // Undecodable or invalid -> drop.
        let invitee = match engine.key_package_device(&key_package) {
            Ok(device) => device.device_key,
            Err(e) => {
                tracing::warn!(error = %e, channel = ?channel, "undecodable key package; ignoring join request");
                return;
            }
        };
        // BUG 1 (inviter side): a device already seated is RECONNECTING, not joining
        // new. Re-adding it errors, so skip the add entirely. (A NEW device of an
        // existing member is added: each device is its own leaf.)
        // A seated device whose account LEFT (DEFERRED.md #35) is a returning
        // device: its old leaf is still owed a removal, so queue it (the pump
        // holds it until that removal lands) instead of treating it as a reconnect.
        if engine.has_device(&channel, &invitee) && !engine.is_departing(&channel, &invitee) {
            // A device we seated but whose Welcome has not reached it yet asks
            // again (DEFERRED.md #8): resend it from the mailbox.
            if self.resend_welcome(engine, &channel, invitee, reply, sender) {
                return;
            }
            tracing::info!(
                channel = ?channel,
                "key package from a seated device; skipping add (reconnect, not a new join)"
            );
            return;
        }
        // BUG 2: serialize. Enqueue, then pump (issues the add now only if no
        // commit is already in flight for this channel).
        // A joiner retries its request until it is seated (DEFERRED.md #8), so a
        // queued request from the same device is REPLACED by the newest one (its
        // current KeyPackage and reply address), never queued twice.
        let queue = self
            .membership
            .pending_invites
            .entry(channel.clone())
            .or_default();
        let request = PendingInvite {
            invitee,
            key_package,
            reply,
            sender,
        };
        match queue.iter_mut().find(|q| q.invitee == request.invitee) {
            Some(queued) => *queued = request,
            None => queue.push_back(request),
        }
        self.pump_invites(engine, &channel).await;
    }

    /// Issue the next queued add for `channel`, if any, AS LONG AS no membership
    /// commit is already in flight for it. The in-flight commit (whose Welcome is
    /// not yet released) is the gate that keeps exactly one outstanding Welcome per
    /// channel, so its channel->reply mapping is never ambiguous. Recording the
    /// destination and issuing the add happen together. Called after enqueuing a
    /// request and after every tick (a finalize clears the in-flight commit).
    pub(crate) async fn pump_invites<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: &ChannelId,
    ) {
        // A pending commit means an add is in flight with its Welcome not yet
        // released: hold the rest so we never overwrite a still-pending route.
        if engine.has_pending_commit(channel) {
            return;
        }
        // Returning devices whose old leaf is not removed yet (DEFERRED.md #35):
        // set aside while the rest of the queue is served, then put back.
        let mut waiting: Vec<PendingInvite> = Vec::new();
        self.pump_invites_inner(engine, channel, &mut waiting).await;
        if !waiting.is_empty() {
            let queue = self
                .membership
                .pending_invites
                .entry(channel.clone())
                .or_default();
            queue.extend(waiting);
        }
    }

    /// The body of [`Self::pump_invites`]: issue at most one add, moving each
    /// returning device whose old leaf is still seated into `waiting`.
    async fn pump_invites_inner<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        channel: &ChannelId,
        waiting: &mut Vec<PendingInvite>,
    ) {
        loop {
            let invite = match self
                .membership
                .pending_invites
                .get_mut(channel)
                .and_then(VecDeque::pop_front)
            {
                Some(invite) => invite,
                None => {
                    // Queue drained: don't leave an empty deque lying around.
                    self.membership.pending_invites.remove(channel);
                    return;
                }
            };
            // Re-check at issue time: a duplicate request, or an add via another
            // path, may have admitted this identity while it waited. Re-adding a
            // member fails the duplicate-key check, so skip it (BUG 1 backstop).
            if engine.has_device(channel, &invite.invitee) {
                if engine.is_departing(channel, &invite.invitee) {
                    waiting.push(invite);
                } else if !self.resend_welcome(
                    engine,
                    channel,
                    invite.invitee,
                    invite.reply,
                    invite.sender,
                ) {
                    // Seated, and no Welcome of ours is waiting for it (DEFERRED.md
                    // #8): a reconnect, or another member admitted it.
                    tracing::info!(channel = ?channel, "queued invitee already seated; skipping add");
                }
                continue;
            }
            // Record where THIS add's Welcome goes, ATOMICALLY with issuing it. The
            // in-flight gate above guarantees we never clobber an entry whose
            // Welcome is still pending.
            self.membership
                .welcome_dest
                .insert(channel.clone(), invite.reply.clone());
            // The route rides the engine's durable pending-commit record too, so the
            // Welcome still finds the invitee if we restart before it finalizes.
            match engine.add_member_routed(
                channel,
                &invite.key_package,
                Some(crate::encode_peer(&invite.reply)),
                now_ms(),
            ) {
                Ok(step) => {
                    self.drain(step).await;
                    return; // One add in flight; the rest wait for it to finalize.
                }
                Err(harmony_engine::EngineError::CommitInFlight(_)) => {
                    // Raced with another commit between the gate and here: put the
                    // request back at the front and wait for the next finalize.
                    self.membership.welcome_dest.remove(channel);
                    if let Some(queue) = self.membership.pending_invites.get_mut(channel) {
                        queue.push_front(invite);
                    }
                    return;
                }
                Err(e) => {
                    // Unroutable add (bad key package, or we are no longer a member
                    // here): drop it with a typed warning, leaving NO dangling
                    // Welcome entry, then try the next queued request.
                    self.membership.welcome_dest.remove(channel);
                    tracing::warn!(error = %e, channel = ?channel, "could not add member from key package; dropping join request");
                    continue;
                }
            }
        }
    }

    /// Pump every channel that has queued join requests. Called after a tick,
    /// whose finalize may have freed an in-flight add for one or more channels.
    pub(crate) async fn pump_all_invites<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let channels: Vec<ChannelId> = self.membership.pending_invites.keys().cloned().collect();
        for channel in channels {
            self.pump_invites(engine, &channel).await;
        }
    }

    /// Route one [`KeyExchange`] artifact to its addressed peer. The destination
    /// comes from the runner's small routing context (the engine never names a
    /// recipient).
    pub(crate) fn deliver_key_exchange(&mut self, artifact: KeyExchange) {
        match artifact {
            KeyExchange::KeyPackage { channel, bytes } => {
                match self.membership.keypackage_dest.remove(&channel) {
                    // Report delivery to the pending join, which picks the next
                    // contact and when to ask (DEFERRED.md #8).
                    Some(dest) => {
                        let report_channel = channel.clone();
                        self.direct_send_reporting(
                            dest,
                            KxArtifact::KeyPackage { channel, bytes },
                            super::invites::OUTREACH_BACKOFF,
                            Some(Box::new(move |delivered| Internal::JoinRequestSent {
                                channel: report_channel,
                                delivered,
                            })),
                        );
                    }
                    None => {
                        tracing::warn!(channel = ?channel, "no inviter recorded for key package; cannot route");
                    }
                }
            }
            KeyExchange::Welcome {
                channel,
                bytes,
                route,
                invitee,
            } => match self
                .membership
                .welcome_dest
                .remove(&channel)
                .or_else(|| route.as_ref().and_then(crate::decode_peer))
            {
                // The newcomer needs the channel's topic key to reach the overlay
                // (#105); hand out exactly the key we are subscribed under.
                Some(dest) => match (self.membership.topic_keys.get(&channel).cloned(), invitee) {
                    // Keep it in the mailbox until delivered (DEFERRED.md #8).
                    (Some(topic_key), Some(device)) => {
                        self.post_welcome(channel, device, dest, bytes, topic_key);
                    }
                    (Some(topic_key), None) => self.direct_send(
                        dest,
                        KxArtifact::Welcome {
                            channel,
                            bytes,
                            topic_key,
                        },
                    ),
                    (None, _) => {
                        tracing::error!(channel = ?channel, "no topic key for a channel we admitted into; welcome not sent");
                    }
                },
                None => {
                    tracing::warn!(channel = ?channel, "no invitee recorded for welcome; cannot route");
                }
            },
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
