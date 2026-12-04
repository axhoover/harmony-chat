//! Catch-up scheduling: connectivity-gated requests to bootstrap peers, broadcast or point-to-point.

use super::*;

/// Catch-up scheduling: who to ask, what we asked, and the retry budget.
pub(crate) struct SyncState {
    /// Per-channel: the bootstrap peers to request catch-up from point-to-point
    /// (see [`KxArtifact`]). Recorded on (re)join.
    pub(crate) catch_up_peers: HashMap<ChannelId, Vec<PeerAddr>>,
    /// The direct catch-up requests we sent, so a direct batch is applied only
    /// from a peer we asked (trust-model F1; see [`crate::catch_up`]).
    pub(crate) catch_up_asks: crate::catch_up::CatchUpAsks,
    pub(crate) connectivity_timeout: Duration,
    pub(crate) catch_up_attempts: u32,
    pub(crate) catch_up_interval: Duration,
}

impl LoopState {
    /// Schedule catch-up for `channel`, re-firing a few times so a transient drop
    /// does not strand a rejoining peer. Runs as a detached helper that pokes the
    /// loop over the internal channel; replays are idempotent.
    ///
    /// # Connectivity ordering
    /// When we have bootstrap peers, catch-up is delivered POINT-TO-POINT (see
    /// [`KxArtifact`]): it dials the bootstrap addresses directly and so does NOT
    /// depend on the gossip mesh — which is exactly why we do not wait on
    /// [`IrohTransport::wait_joined`] here (the rejoining peer's mesh may take a
    /// while to integrate, and blocking on it would defeat the purpose). When
    /// there are no bootstrap peers, catch-up falls back to a gossip BROADCAST, so
    /// we first wait for a neighbor (bounded by `connectivity_timeout`) — the
    /// ordering the milestone sketch calls for.
    pub(crate) fn schedule_catch_up(&mut self, channel: ChannelId) {
        let direct = self.sync.catch_up_peers.contains_key(&channel);
        let transport = Arc::clone(&self.transport);
        let internal = self.internal_tx.clone();
        let timeout = self.sync.connectivity_timeout;
        let attempts = self.sync.catch_up_attempts;
        let interval = self.sync.catch_up_interval;
        self.tasks.spawn(async move {
            if !direct {
                // Broadcast fallback: a gossip request needs a neighbor first.
                match tokio::time::timeout(timeout, transport.wait_joined(&channel)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, channel = ?channel, "wait_joined failed; skipping catch-up");
                        return;
                    }
                    Err(_) => {
                        tracing::warn!(channel = ?channel, "connectivity timed out before catch-up");
                        return;
                    }
                }
            }
            for attempt in 0..attempts {
                if attempt > 0 {
                    tokio::time::sleep(interval).await;
                }
                if internal.send(Internal::CatchUp(channel.clone())).await.is_err() {
                    break; // loop is gone
                }
            }
        });
    }

    /// Wrap `artifact` in an envelope (with our reply-to address) and send it to
    /// `dest` over the transport's direct channel. Spawned detached so a dial
    /// never stalls the loop, and RETRIED with a bounded backoff so a transiently
    /// unreachable peer is not stranded (see [`retry_send_direct`] / [`DIRECT_SEND_BACKOFF`]).
    ///
    /// The envelope's reply-to `from` is a FRESH [`IrohTransport::local_peer_addr`] read at
    /// send time, NOT the startup snapshot ([`Self::local_addr`]): by the time a KeyPackage /
    /// Welcome actually ships, discovery/relay have usually converged, so the carried reply-to
    /// is address-richer (direct addrs + relay_url) and the peer can dial us back. We also
    /// refresh the cached snapshot so any later use sees the better address.
    /// Send a relay-framed catch-up `request` for `channel` to `peer` over the
    /// direct channel, recording it so that peer's batch is accepted (see
    /// [`crate::catch_up::CatchUpAsks`]).
    pub(crate) fn send_catch_up_request(
        &mut self,
        channel: &ChannelId,
        peer: PeerAddr,
        request: Vec<u8>,
    ) {
        self.sync
            .catch_up_asks
            .record(channel, peer.endpoint_pubkey, Instant::now());
        self.direct_send(
            peer,
            KxArtifact::CatchUpRequest {
                channel: channel.clone(),
                frame: request,
            },
        );
    }
}
