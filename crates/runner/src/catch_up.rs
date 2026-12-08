//! Direct-space catch-up bookkeeping (trust-model F1): which peers we asked,
//! so only THEIR batches are applied, and the per-run relay instance.
//!
//! A catch-up batch is unauthenticated (its frames are MLS-authenticated, but
//! the batch's cursor fields are not), and anyone who knows a member's address
//! can open a direct connection to it. So a batch that arrives over the direct
//! space is applied only when its sender — the QUIC-authenticated remote
//! endpoint, never the self-reported reply-to address — is a peer we sent a
//! catch-up request for that space within [`CATCH_UP_REPLY_WINDOW`]. The gossip
//! overlay needs no such gate: since DEFERRED.md #105 only members hold the
//! topic key.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use harmony_core_types::SpaceId;
use harmony_engine::RelayInstance;

use crate::RunnerError;

/// How long after we send a peer a catch-up request we accept a batch from it.
/// Covers both sides' direct-send retry backoff (about 15 s each, see
/// `DIRECT_SEND_BACKOFF`) with room to spare. Each repeated request (the
/// scheduled attempts, a follow-up for the next window) restarts the window.
pub(crate) const CATCH_UP_REPLY_WINDOW: Duration = Duration::from_secs(60);

/// The catch-up requests we have sent over the direct space, keyed by space
/// and the 32-byte endpoint id we addressed.
#[derive(Debug, Default)]
pub(crate) struct CatchUpAsks {
    asked: HashMap<(SpaceId, [u8; 32]), Instant>,
}

impl CatchUpAsks {
    /// Record that we sent `peer` a catch-up request for `space` at `now`, and
    /// drop every record older than the reply window (so the map stays bounded
    /// by the peers asked within one window).
    pub(crate) fn record(&mut self, space: &SpaceId, peer: [u8; 32], now: Instant) {
        self.asked
            .retain(|_, at| now.saturating_duration_since(*at) <= CATCH_UP_REPLY_WINDOW);
        self.asked.insert((space.clone(), peer), now);
    }

    /// Whether a batch for `space` from the authenticated endpoint `sender`
    /// answers a request we sent it within the reply window.
    pub(crate) fn answers_ours(&self, space: &SpaceId, sender: [u8; 32], now: Instant) -> bool {
        self.asked
            .get(&(space.clone(), sender))
            .is_some_and(|at| now.saturating_duration_since(*at) <= CATCH_UP_REPLY_WINDOW)
    }

    /// Forget every request for `space` (we left it).
    pub(crate) fn forget_space(&mut self, space: &SpaceId) {
        self.asked.retain(|(ch, _), _| ch != space);
    }
}

/// Mint a fresh [`RelayInstance`] from the OS CSPRNG, for [`harmony_engine::Engine::new`].
///
/// Call it once per engine construction (every app start). Peers key their
/// catch-up cursors by it, so a restart MUST present a new one: reusing an old
/// one would make peers compare this run's fresh sequence numbers against their
/// cursors for the previous run and skip frames (trust-model F1).
pub fn fresh_relay_instance() -> Result<RelayInstance, RunnerError> {
    use rand_core::RngCore as _;
    let mut bytes = [0u8; 16];
    rand_core::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| RunnerError::Rng(e.to_string()))?;
    Ok(RelayInstance(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ch(name: &str) -> SpaceId {
        SpaceId(name.to_string())
    }

    #[test]
    fn only_a_peer_we_asked_on_that_space_within_the_window_is_accepted() {
        let t0 = Instant::now();
        let mut asks = CatchUpAsks::default();
        let asked = [1u8; 32];
        let stranger = [2u8; 32];
        assert!(
            !asks.answers_ours(&ch("general"), asked, t0),
            "nothing asked yet"
        );

        asks.record(&ch("general"), asked, t0);
        assert!(asks.answers_ours(&ch("general"), asked, t0));
        assert!(asks.answers_ours(&ch("general"), asked, t0 + CATCH_UP_REPLY_WINDOW));
        assert!(
            !asks.answers_ours(&ch("general"), stranger, t0),
            "an endpoint we never asked"
        );
        assert!(
            !asks.answers_ours(&ch("other"), asked, t0),
            "a peer we asked about a different channel"
        );
        assert!(
            !asks.answers_ours(
                &ch("general"),
                asked,
                t0 + CATCH_UP_REPLY_WINDOW + Duration::from_millis(1)
            ),
            "an answer after the window"
        );
    }

    #[test]
    fn a_repeated_request_restarts_the_window_and_stale_records_are_dropped() {
        let t0 = Instant::now();
        let mut asks = CatchUpAsks::default();
        let peer = [1u8; 32];
        let later = t0 + CATCH_UP_REPLY_WINDOW;
        asks.record(&ch("general"), peer, t0);
        asks.record(&ch("general"), peer, later);
        assert!(asks.answers_ours(&ch("general"), peer, later + CATCH_UP_REPLY_WINDOW));

        // Recording far later prunes everything stale.
        asks.record(&ch("x"), [3u8; 32], later + CATCH_UP_REPLY_WINDOW * 3);
        assert_eq!(asks.asked.len(), 1);
    }

    #[test]
    fn forgetting_a_space_drops_only_its_requests() {
        let t0 = Instant::now();
        let mut asks = CatchUpAsks::default();
        asks.record(&ch("a"), [1u8; 32], t0);
        asks.record(&ch("b"), [1u8; 32], t0);
        asks.forget_space(&ch("a"));
        assert!(!asks.answers_ours(&ch("a"), [1u8; 32], t0));
        assert!(asks.answers_ours(&ch("b"), [1u8; 32], t0));
    }

    /// The engine (sans-io, no transport dependency) sizes catch-up batches with
    /// its own constants; pin them to the transport caps the batches must cross.
    #[test]
    fn engine_catch_up_budgets_fit_the_transport_carriers() {
        use harmony_engine::{CATCH_UP_DIRECT_BUDGET, CATCH_UP_GOSSIP_BUDGET};
        use harmony_transport::{PeerAddr, MAX_DIRECT_BYTES, MAX_GOSSIP_PAYLOAD_BYTES};

        const { assert!(CATCH_UP_GOSSIP_BUDGET <= MAX_GOSSIP_PAYLOAD_BYTES) };

        // A full-budget direct batch inside the runner's envelope, with a
        // generously addressed reply-to and the longest space name.
        let from = PeerAddr {
            endpoint_pubkey: [0xFF; 32],
            direct_addrs: (0..64u16)
                .map(|i| {
                    std::net::SocketAddr::from((
                        [0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, i],
                        u16::MAX,
                    ))
                })
                .collect(),
            relay_url: Some(format!("https://{}.example/", "r".repeat(200))),
        };
        let envelope = crate::KxEnvelope {
            from,
            artifact: crate::KxArtifact::CatchUpBatch {
                space: SpaceId("\u{1D11E}".repeat(30)),
                frame: vec![0xAB; CATCH_UP_DIRECT_BUDGET],
            },
        };
        let encoded = postcard::to_allocvec(&envelope).expect("encode");
        assert!(
            encoded.len() <= MAX_DIRECT_BYTES,
            "{} > {MAX_DIRECT_BYTES}",
            encoded.len()
        );
    }

    /// The engine refuses commits and Welcomes over its own limits (sans-io, no
    /// transport dependency); pin those limits to the carriers they ride.
    #[test]
    fn engine_commit_limits_fit_the_transport_carriers() {
        use harmony_engine::{MAX_COMMIT_FRAME_BYTES, MAX_WELCOME_BYTES};
        use harmony_transport::{PeerAddr, MAX_DIRECT_BYTES, MAX_GOSSIP_PAYLOAD_BYTES};

        // A commit is broadcast as one gossip frame.
        const { assert!(MAX_COMMIT_FRAME_BYTES <= MAX_GOSSIP_PAYLOAD_BYTES) };

        // A full-size Welcome inside the runner's envelope, with a generously
        // addressed reply-to and the longest space name.
        let from = PeerAddr {
            endpoint_pubkey: [0xFF; 32],
            direct_addrs: (0..64u16)
                .map(|i| {
                    std::net::SocketAddr::from((
                        [0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, i],
                        u16::MAX,
                    ))
                })
                .collect(),
            relay_url: Some(format!("https://{}.example/", "r".repeat(200))),
        };
        let envelope = crate::KxEnvelope {
            from,
            artifact: crate::KxArtifact::Welcome {
                space: SpaceId("\u{1D11E}".repeat(30)),
                bytes: vec![0xAB; MAX_WELCOME_BYTES],
                topic_key: crate::TopicKey([0xCD; 32]),
                // A Welcome this large travels without the history bundle
                // (`welcome_state_that_fits` drops it).
                state: None,
            },
        };
        let encoded = postcard::to_allocvec(&envelope).expect("encode");
        assert!(
            encoded.len() <= MAX_DIRECT_BYTES,
            "{} > {MAX_DIRECT_BYTES}",
            encoded.len()
        );
    }

    #[test]
    fn fresh_relay_instances_differ() {
        let a = fresh_relay_instance().expect("rng");
        let b = fresh_relay_instance().expect("rng");
        assert_ne!(a, b);
    }
}
