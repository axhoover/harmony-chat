//! Asking whether a space was deleted while we were away (logic review L10).
//!
//! A deleted space stays joined, hidden, on every member for the relay
//! retention, then each member forgets it (`pump_deleted_spaces`). A member
//! offline for longer finds nobody left who holds the space, so the deleting
//! commit never reaches it. Every member that applied the deletion keeps the
//! owner's signed notice for good (the engine's tombstone), so we ASK the peers
//! we remember for each space: right after start, then every
//! [`QUERY_INTERVAL_MS`]. A peer that keeps a tombstone answers with the notice;
//! one that does not (most of the time: the space is alive) says nothing.
//!
//! Level-triggered: the rule is "every space we hold has been asked about
//! recently", whatever carrier brought the space. We apply only an answer from
//! a peer we asked about that space, and the engine checks the notice itself
//! (the owner's signature, the space, a still-valid device), so the peer is
//! trusted with nothing but delivery.

use std::time::Instant;

use super::*;

/// How often (ms) we ask about each space.
pub(crate) const QUERY_INTERVAL_MS: u64 = 6 * 60 * 60 * 1000;

/// How long (ms) after we first see a space we first ask about it: long enough
/// for a restart's rejoin to have loaded the space's peers.
pub(crate) const FIRST_QUERY_DELAY_MS: u64 = 3_000;

/// The most peers asked about one space per round.
pub(crate) const MAX_QUERIED_PEERS: usize = 8;

/// How long an answer to our question is accepted.
pub(crate) const ANSWER_WINDOW: Duration = Duration::from_secs(10 * 60);

/// When each space is next due, and whom we asked.
#[derive(Debug, Default)]
pub(crate) struct DeletionQueries {
    /// Per space: when (our ms) to ask next.
    pub(crate) next_ms: HashMap<SpaceId, u64>,
    /// `(space, endpoint)` we asked, and when.
    pub(crate) asked: HashMap<(SpaceId, [u8; 32]), Instant>,
}

impl DeletionQueries {
    /// Whether `space` is due at `now_ms`, scheduling it (first sight: a short
    /// delay; after a round: the interval).
    pub(crate) fn due(&mut self, space: &SpaceId, now_ms: u64) -> bool {
        let next = *self
            .next_ms
            .entry(space.clone())
            .or_insert(now_ms.saturating_add(FIRST_QUERY_DELAY_MS));
        if now_ms < next {
            return false;
        }
        self.next_ms
            .insert(space.clone(), now_ms.saturating_add(QUERY_INTERVAL_MS));
        true
    }

    /// Record that we asked `endpoint` about `space`.
    pub(crate) fn record(&mut self, space: &SpaceId, endpoint: [u8; 32], now: Instant) {
        self.asked
            .retain(|_, at| now.saturating_duration_since(*at) < ANSWER_WINDOW);
        self.asked.insert((space.clone(), endpoint), now);
    }

    /// Whether an answer from `endpoint` about `space` is one we asked for.
    pub(crate) fn answers_ours(&self, space: &SpaceId, endpoint: [u8; 32], now: Instant) -> bool {
        self.asked
            .get(&(space.clone(), endpoint))
            .is_some_and(|at| now.saturating_duration_since(*at) < ANSWER_WINDOW)
    }

    /// Forget `space` (we left it).
    pub(crate) fn forget_space(&mut self, space: &SpaceId) {
        self.next_ms.remove(space);
        self.asked.retain(|(s, _), _| s != space);
    }
}

impl LoopState {
    /// Ask the remembered peers of every space that is due whether it was deleted.
    pub(crate) fn pump_deletion_queries<S: RunnerStore>(&mut self, engine: &Engine<S>) {
        let now = now_ms();
        let me = self.local_addr.endpoint_pubkey;
        for space in engine.active_spaces() {
            if !self.deletion.due(&space, now) {
                continue;
            }
            let proof = match engine.deletion_query_proof(&space, &me) {
                Ok(Some(proof)) => proof,
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!(error = %e, space = ?space, "could not prove a deletion query");
                    continue;
                }
            };
            let mut peers = self
                .sync
                .catch_up_peers
                .get(&space)
                .cloned()
                .unwrap_or_default();
            if peers.is_empty() {
                peers = self.load_persisted_peers(engine, &space);
            }
            for peer in peers.into_iter().take(MAX_QUERIED_PEERS) {
                if peer.endpoint_pubkey == me {
                    continue;
                }
                self.deletion
                    .record(&space, peer.endpoint_pubkey, Instant::now());
                self.direct_send(
                    peer,
                    KxArtifact::DeletionQuery {
                        space: space.clone(),
                        proof,
                    },
                );
            }
        }
        let held: std::collections::HashSet<SpaceId> = engine.active_spaces().into_iter().collect();
        self.deletion
            .next_ms
            .retain(|space, _| held.contains(space));
    }

    /// A member asked whether `space` was deleted: answer with our tombstone's
    /// notice, to the endpoint that asked, if its proof holds.
    pub(crate) fn on_deletion_query<S: RunnerStore>(
        &mut self,
        engine: &Engine<S>,
        space: SpaceId,
        proof: [u8; 32],
        from: PeerAddr,
        sender: [u8; 32],
    ) {
        // Reply only to the authenticated endpoint the proof is bound to.
        if from.endpoint_pubkey != sender {
            tracing::debug!(space = ?space, "deletion query whose reply-to is not its sender; dropped");
            return;
        }
        match engine.answer_deletion_query(&space, &sender, &proof) {
            Ok(Some(notice)) => {
                self.direct_send(from, KxArtifact::DeletionNotice { space, notice })
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(error = %e, space = ?space, "could not answer a deletion query")
            }
        }
    }

    /// A peer we asked handed us the owner's deletion notice for `space`.
    pub(crate) async fn on_deletion_notice<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        notice: Vec<u8>,
        sender: [u8; 32],
    ) {
        if !self.deletion.answers_ours(&space, sender, Instant::now()) {
            tracing::debug!(space = ?space, "unsolicited deletion notice; dropped");
            return;
        }
        match engine.apply_deletion_notice(&space, &notice) {
            Ok(step) => {
                let deleted = step
                    .events
                    .iter()
                    .any(|e| matches!(e, EngineEvent::SpaceDeleted { .. }));
                self.drain(step).await;
                // Unlike a member that applied the deleting commit, we hold no
                // frame of it to relay, so there is nothing to linger for:
                // forget the space now (the tombstone stays).
                if deleted {
                    if let Err(e) = self.do_leave(engine, space.clone(), false).await {
                        tracing::warn!(error = %e, space = ?space, "could not forget a deleted space");
                    }
                }
            }
            Err(e) => tracing::warn!(error = %e, space = ?space, "refused a deletion notice"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_space_is_asked_about_soon_after_it_is_seen_then_every_interval() {
        let mut q = DeletionQueries::default();
        let space = SpaceId([1; 32]);
        assert!(!q.due(&space, 1_000), "not at first sight");
        assert!(!q.due(&space, 1_000 + FIRST_QUERY_DELAY_MS - 1));
        assert!(q.due(&space, 1_000 + FIRST_QUERY_DELAY_MS));
        let after = 1_000 + FIRST_QUERY_DELAY_MS;
        assert!(!q.due(&space, after + 1));
        assert!(!q.due(&space, after + QUERY_INTERVAL_MS - 1));
        assert!(q.due(&space, after + QUERY_INTERVAL_MS));
    }

    #[test]
    fn only_an_answer_from_a_peer_we_asked_about_that_space_counts() {
        let mut q = DeletionQueries::default();
        let space = SpaceId([1; 32]);
        let now = Instant::now();
        q.record(&space, [7; 32], now);
        assert!(q.answers_ours(&space, [7; 32], now));
        assert!(!q.answers_ours(&space, [8; 32], now), "another peer");
        assert!(
            !q.answers_ours(&SpaceId([2; 32]), [7; 32], now),
            "another space"
        );
        assert!(
            !q.answers_ours(&space, [7; 32], now + ANSWER_WINDOW),
            "too late"
        );
        q.forget_space(&space);
        assert!(!q.answers_ours(&space, [7; 32], now));
    }
}
