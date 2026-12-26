//! Rejoin the parts of a space's overlay that a network break left apart.
//!
//! iroh-gossip looks for peers only when a topic has NO neighbour left. When a
//! network partition heals, two halves of a space that each kept a neighbour
//! never meet again: each sees the other's members as offline, no message, beat
//! or commit crosses, and the split heals only when someone restarts (found with
//! four instances, 2026-12-26).
//!
//! The rule is level-triggered: while some other member account of a space is not
//! heard online, ask the overlay to join a few remembered members of the space
//! that are not neighbours now (`IrohTransport::rejoin_space_peers`), then ask
//! for catch-up, which brings the other half's commits (R18 heals a split from
//! them) and messages. The first try waits [`REDIAL_FIRST_MS`] (presence takes
//! about a minute to fill after a start), each later one doubles the wait up to
//! [`REDIAL_MAX_MS`], every wait is jittered by ±25 %, and each try asks at most
//! [`REDIAL_PEERS_PER_TRY`] peers, taken in turn from the remembered list. So a
//! large space with members who are really offline costs a few dials every ten
//! minutes, and once everyone is heard again the wait starts over.

use harmony_transport::PeerAddr;

use super::*;

/// Wait (ms) before the first try once a member is not heard.
pub(crate) const REDIAL_FIRST_MS: u64 = 60_000;

/// Longest wait (ms) between two tries.
pub(crate) const REDIAL_MAX_MS: u64 = 10 * 60_000;

/// Remembered members asked per try.
pub(crate) const REDIAL_PEERS_PER_TRY: usize = 3;

/// One space's backoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Slot {
    /// When the next try is due (our clock, ms).
    next_ms: u64,
    /// The wait that set `next_ms`, before jitter.
    delay_ms: u64,
    /// Tries made so far (picks which remembered peers come next).
    tries: usize,
}

/// Per space: when to try rejoining the missing part of its overlay.
#[derive(Debug, Default)]
pub(crate) struct OverlayRedial {
    slots: HashMap<SpaceId, Slot>,
}

/// `delay` moved by `jitter` (any number, used mod 501) into 75 % to 125 %.
fn jittered(delay: u64, jitter: u64) -> u64 {
    delay.saturating_mul(750 + jitter % 501) / 1000
}

impl OverlayRedial {
    /// Whether `space` should try now, given whether some other member account
    /// is not heard online (`missing`). Returns the try's number (0 first) when
    /// it is due. With nobody missing the backoff starts over.
    pub(crate) fn due(
        &mut self,
        space: &SpaceId,
        missing: bool,
        now_ms: u64,
        jitter: u64,
    ) -> Option<usize> {
        if !missing {
            self.slots.remove(space);
            return None;
        }
        let slot = self.slots.entry(space.clone()).or_insert(Slot {
            next_ms: now_ms.saturating_add(jittered(REDIAL_FIRST_MS, jitter)),
            delay_ms: REDIAL_FIRST_MS,
            tries: 0,
        });
        if now_ms < slot.next_ms {
            return None;
        }
        let tries = slot.tries;
        slot.tries += 1;
        slot.delay_ms = slot.delay_ms.saturating_mul(2).min(REDIAL_MAX_MS);
        slot.next_ms = now_ms.saturating_add(jittered(slot.delay_ms, jitter));
        Some(tries)
    }

    /// Forget a space we left.
    pub(crate) fn forget(&mut self, space: &SpaceId) {
        self.slots.remove(space);
    }
}

/// The remembered peers to ask on try number `tries`: [`REDIAL_PEERS_PER_TRY`]
/// of them, in turn, so every remembered member is asked within a few tries.
pub(crate) fn peers_for_try(peers: &[PeerAddr], tries: usize) -> Vec<PeerAddr> {
    if peers.len() <= REDIAL_PEERS_PER_TRY {
        return peers.to_vec();
    }
    let start = tries.saturating_mul(REDIAL_PEERS_PER_TRY) % peers.len();
    peers
        .iter()
        .cycle()
        .skip(start)
        .take(REDIAL_PEERS_PER_TRY)
        .cloned()
        .collect()
}

/// Whether some other member account of `space` is not heard online: a device
/// of it is in the roster and its account is absent from presence or offline.
pub(crate) fn someone_missing(
    roster: &[(DeviceId, IdentityId)],
    presence: &[(IdentityId, bool)],
    me: &IdentityId,
) -> bool {
    roster.iter().any(|(_, account)| {
        account != me
            && !presence
                .iter()
                .any(|(heard, online)| heard == account && *online)
    })
}

impl LoopState {
    /// For each space with a member we do not hear, rejoin a few remembered
    /// members that are not neighbours and ask for catch-up, on the backoff above.
    pub(crate) async fn pump_overlay_redial<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        use rand_core::RngCore as _;
        let now = now_ms();
        let me = engine.identity().clone();
        for space in engine.active_spaces() {
            if engine.is_direct(&space) {
                continue;
            }
            let missing =
                someone_missing(&engine.peer_devices(&space), &engine.presence(&space), &me);
            let jitter = u64::from(rand_core::OsRng.next_u32());
            let Some(tries) = self.sync.overlay_redial.due(&space, missing, now, jitter) else {
                continue;
            };
            let peers = self
                .sync
                .catch_up_peers
                .get(&space)
                .map(|peers| peers_for_try(peers, tries))
                .unwrap_or_default();
            if peers.is_empty() {
                continue;
            }
            match self.transport.rejoin_space_peers(&space, &peers).await {
                Ok(0) => {}
                Ok(asked) => {
                    tracing::debug!(space = ?space, asked, tries, "asked the overlay to rejoin members we do not hear");
                    self.schedule_catch_up(space);
                }
                Err(e) => {
                    tracing::debug!(error = %e, space = ?space, "could not ask the overlay to rejoin");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn space() -> SpaceId {
        SpaceId::from_label("redial")
    }

    fn peer(byte: u8) -> PeerAddr {
        PeerAddr {
            endpoint_pubkey: [byte; 32],
            direct_addrs: Vec::new(),
            relay_url: None,
        }
    }

    #[test]
    fn a_member_not_heard_is_redialed_with_a_doubling_jittered_wait() {
        let mut redial = OverlayRedial::default();
        let s = space();
        // Missing from t = 0: the first try waits ~a minute, never at once.
        assert_eq!(redial.due(&s, true, 0, 250), None);
        assert_eq!(redial.due(&s, true, REDIAL_FIRST_MS - 1, 250), None);
        assert_eq!(redial.due(&s, true, REDIAL_FIRST_MS, 250), Some(0));
        // Then 2, 4, 8 minutes (jitter 250 = exactly 100 %), capped at 10.
        let mut t = REDIAL_FIRST_MS;
        for (n, wait) in [
            (1, 120_000),
            (2, 240_000),
            (3, 480_000),
            (4, 600_000),
            (5, 600_000),
        ] {
            assert_eq!(redial.due(&s, true, t + wait - 1, 250), None);
            t += wait;
            assert_eq!(redial.due(&s, true, t, 250), Some(n));
        }
    }

    #[test]
    fn hearing_everyone_starts_the_wait_over() {
        let mut redial = OverlayRedial::default();
        let s = space();
        redial.due(&s, true, 0, 250);
        assert_eq!(redial.due(&s, true, REDIAL_FIRST_MS, 250), Some(0));
        assert_eq!(redial.due(&s, false, REDIAL_FIRST_MS + 1, 250), None);
        // Missing again: a fresh first wait, try number 0 again.
        let t = REDIAL_FIRST_MS + 2;
        assert_eq!(redial.due(&s, true, t, 250), None);
        assert_eq!(redial.due(&s, true, t + REDIAL_FIRST_MS, 250), Some(0));
    }

    #[test]
    fn jitter_stays_within_a_quarter_of_the_wait() {
        for jitter in [0, 1, 250, 499, 500, 501, u64::from(u32::MAX)] {
            let wait = jittered(REDIAL_MAX_MS, jitter);
            assert!(
                (REDIAL_MAX_MS * 3 / 4..=REDIAL_MAX_MS * 5 / 4).contains(&wait),
                "{jitter} -> {wait}"
            );
        }
        assert_eq!(jittered(1000, 0), 750);
        assert_eq!(jittered(1000, 500), 1250);
    }

    #[test]
    fn every_remembered_peer_is_asked_in_turn() {
        let peers: Vec<PeerAddr> = (0..7).map(peer).collect();
        let mut seen = Vec::new();
        for tries in 0..3 {
            let picked = peers_for_try(&peers, tries);
            assert_eq!(picked.len(), REDIAL_PEERS_PER_TRY);
            seen.extend(picked.into_iter().map(|p| p.endpoint_pubkey[0]));
        }
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen, (0..7).collect::<Vec<u8>>());
        // A short list is asked whole.
        assert_eq!(peers_for_try(&peers[..2], 5).len(), 2);
    }

    #[test]
    fn only_another_account_not_heard_online_counts_as_missing() {
        let me = IdentityId([1; 32]);
        let bob = IdentityId([2; 32]);
        let device = |b: u8| DeviceId([b; 16]);
        let roster = vec![(device(10), me.clone()), (device(20), bob.clone())];
        assert!(someone_missing(&roster, &[], &me), "never heard");
        assert!(
            someone_missing(&roster, &[(bob.clone(), false)], &me),
            "offline"
        );
        assert!(!someone_missing(&roster, &[(bob.clone(), true)], &me));
        // Our own other device is not a reason to redial.
        assert!(!someone_missing(&roster[..1], &[], &me));
    }
}
