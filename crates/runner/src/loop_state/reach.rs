//! Where to dial each call member for media (protocol 29, `MediaReach`).
//!
//! A media connection used to be dialed only at the addresses we already had for
//! a space: peers we exchanged a direct message with and the space's current
//! gossip neighbours. The overlay keeps at most a handful of neighbours, so in a
//! larger space (or a small one whose overlay happens not to link two members)
//! two people could sit in the same call and never hear each other, and one
//! failed dial was never tried again.
//!
//! Now every device in a call says where to dial it (a `MediaReach` signal, on
//! joining and every [`REACH_BEAT_INTERVAL_MS`] while in the call). A call member
//! that holds no media connection to a device it has a beat from dials it
//! (at most once per [`REACH_REDIAL_MS`]), so a missing or dropped connection is
//! retried for as long as both stay in the call: a level-triggered rule ("every
//! call device we know an address for has a connection"), not a one-off dial when
//! the roster changes. The address is a hint only: the connection's attestation
//! still proves which device answered.

use harmony_core_types::{MediaReach, MAX_REACH_ADDRS};
use harmony_transport::PeerAddr;

use super::*;

/// How often (ms) a device in a call repeats where to dial it.
pub(crate) const REACH_BEAT_INTERVAL_MS: u64 = 10_000;

/// Least time (ms) between two dials of the same device from its beats: a peer
/// that cannot be reached is not hammered, and one that dropped is retried soon.
pub(crate) const REACH_REDIAL_MS: u64 = 10_000;

/// How long (ms) a device's address is kept after its newest beat: three missed
/// beats and some slack.
pub(crate) const REACH_TIMEOUT_MS: u64 = 3 * REACH_BEAT_INTERVAL_MS + 5_000;

/// One device's newest address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reach {
    pub(crate) addr: PeerAddr,
    /// The sender's stamp on the beat (reorder guard).
    pub(crate) sent_ms: u64,
    /// Our clock when it arrived (timeout).
    pub(crate) seen_ms: u64,
}

/// Every call device's address, and when we last dialed and beat.
#[derive(Debug, Default)]
pub(crate) struct ReachState {
    /// Per space, per device: its newest address.
    pub(crate) addrs: HashMap<SpaceId, HashMap<DeviceId, Reach>>,
    /// When we last dialed each device from its beat.
    pub(crate) dialed_ms: HashMap<DeviceId, u64>,
    /// When we last told each space where to dial us.
    pub(crate) beat_ms: HashMap<SpaceId, u64>,
}

impl ReachState {
    /// Record a beat; whether it was newer than what we held.
    pub(crate) fn apply(
        &mut self,
        space: &SpaceId,
        device: DeviceId,
        reach: &MediaReach,
        now: u64,
    ) -> bool {
        let entry = self.addrs.entry(space.clone()).or_default();
        if entry
            .get(&device)
            .is_some_and(|held| held.sent_ms >= reach.sent_ms)
        {
            return false;
        }
        entry.insert(
            device,
            Reach {
                addr: PeerAddr {
                    endpoint_pubkey: reach.endpoint,
                    direct_addrs: reach.direct_addrs.clone(),
                    relay_url: reach.relay_url.clone(),
                },
                sent_ms: reach.sent_ms,
                seen_ms: now,
            },
        );
        true
    }

    /// The address `device` gave on `space`, if still fresh.
    pub(crate) fn addr(&self, space: &SpaceId, device: &DeviceId, now: u64) -> Option<PeerAddr> {
        self.addrs
            .get(space)?
            .get(device)
            .filter(|r| now.saturating_sub(r.seen_ms) <= REACH_TIMEOUT_MS)
            .map(|r| r.addr.clone())
    }

    /// Whether a dial of `device` is due (none within [`REACH_REDIAL_MS`]); marks
    /// it dialed when it is.
    pub(crate) fn take_dial(&mut self, device: DeviceId, now: u64) -> bool {
        let due = self
            .dialed_ms
            .get(&device)
            .is_none_or(|at| now.saturating_sub(*at) >= REACH_REDIAL_MS);
        if due {
            self.dialed_ms.insert(device, now);
        }
        due
    }

    /// Forget addresses older than [`REACH_TIMEOUT_MS`], and everything of a space
    /// we are no longer in a call on.
    pub(crate) fn prune(&mut self, active: &HashSet<SpaceId>, now: u64) {
        self.addrs.retain(|space, devices| {
            devices.retain(|_, r| now.saturating_sub(r.seen_ms) <= REACH_TIMEOUT_MS);
            active.contains(space) && !devices.is_empty()
        });
        self.beat_ms.retain(|space, _| active.contains(space));
    }
}

/// Our [`MediaReach`] beat from our transport address, within its caps.
pub(crate) fn reach_beat(addr: PeerAddr, now: u64) -> MediaReach {
    let mut direct_addrs = addr.direct_addrs;
    direct_addrs.truncate(MAX_REACH_ADDRS);
    let relay_url = addr
        .relay_url
        .filter(|u| !u.is_empty() && u.len() <= harmony_core_types::MAX_REACH_RELAY_URL_BYTES);
    MediaReach {
        endpoint: addr.endpoint_pubkey,
        relay_url,
        direct_addrs,
        sent_ms: now,
    }
}

impl LoopState {
    /// Apply the media address beats in an engine step and dial each call device
    /// we hold no media connection to (called from `drain`; the beats never reach
    /// the app).
    pub(crate) fn note_media_reach(&mut self, events: &mut Vec<EngineEvent>) {
        let now = now_ms();
        let mut dial: Vec<(SpaceId, DeviceId)> = Vec::new();
        events.retain(|event| match event {
            EngineEvent::MediaReach {
                space,
                device,
                reach,
                ..
            } => {
                self.call.reach.apply(space, *device, reach, now);
                dial.push((space.clone(), *device));
                false
            }
            _ => true,
        });
        for (space, device) in dial {
            self.dial_reach_if_needed(&space, device, now);
        }
    }

    /// Dial `device` at the address it gave, if we are in a call on `space`, it
    /// is a member device there, we hold no media connection to it, and no dial
    /// of it is under way or recent.
    fn dial_reach_if_needed(&mut self, space: &SpaceId, device: DeviceId, now: u64) {
        if !self.call.media_spaces.contains(space) {
            return;
        }
        let is_member = self
            .call
            .media_peers
            .get(space)
            .is_some_and(|peers| peers.contains_key(&device));
        if !is_member || self.transport.has_media_connection(device) {
            return;
        }
        let Some(addr) = self.call.reach.addr(space, &device, now) else {
            return;
        };
        if !self.call.reach.take_dial(device, now) {
            return;
        }
        let transport = Arc::clone(&self.transport);
        self.tasks.spawn(async move {
            if let Err(e) = transport.connect_media(&addr, device).await {
                tracing::debug!(error = %e, "media dial at a call member's own address failed");
            }
        });
    }

    /// Tell each space we are in a call on where to dial us, at most every
    /// [`REACH_BEAT_INTERVAL_MS`] (at once after joining a call), and retry every
    /// call device we hold an address for but no connection to.
    pub(crate) async fn pump_media_reach<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = now_ms();
        self.call.reach.prune(&self.call.media_spaces, now);
        let due: Vec<SpaceId> = self
            .call
            .media_spaces
            .iter()
            .filter(|space| {
                self.call
                    .reach
                    .beat_ms
                    .get(*space)
                    .is_none_or(|at| now.saturating_sub(*at) >= REACH_BEAT_INTERVAL_MS)
            })
            .cloned()
            .collect();
        for space in due {
            self.call.reach.beat_ms.insert(space.clone(), now);
            let beat = reach_beat(self.transport.media_reach_addr(), now);
            match engine.send_media_reach(&space, beat) {
                Ok(step) => self.drain(step).await,
                Err(e) => tracing::warn!(error = %e, ?space, "media address beat failed"),
            }
        }
        let retry: Vec<(SpaceId, DeviceId)> = self
            .call
            .reach
            .addrs
            .iter()
            .flat_map(|(space, devices)| devices.keys().map(move |d| (space.clone(), *d)))
            .collect();
        for (space, device) in retry {
            self.dial_reach_if_needed(&space, device, now);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    fn reach(endpoint: u8, sent_ms: u64) -> MediaReach {
        MediaReach {
            endpoint: [endpoint; 32],
            relay_url: Some("https://relay.example/".into()),
            direct_addrs: Vec::new(),
            sent_ms,
        }
    }

    #[test]
    fn the_newest_beat_wins_and_an_old_one_is_ignored() {
        let space = SpaceId([1; 32]);
        let dev = DeviceId([2; 16]);
        let mut state = ReachState::default();
        assert!(state.apply(&space, dev, &reach(1, 10), 100));
        assert!(state.apply(&space, dev, &reach(2, 20), 110));
        assert!(!state.apply(&space, dev, &reach(3, 15), 120));
        assert_eq!(
            state.addr(&space, &dev, 130).unwrap().endpoint_pubkey,
            [2; 32]
        );
    }

    #[test]
    fn an_address_times_out_and_a_left_call_is_forgotten() {
        let space = SpaceId([1; 32]);
        let dev = DeviceId([2; 16]);
        let mut state = ReachState::default();
        state.apply(&space, dev, &reach(1, 10), 100);
        assert!(state.addr(&space, &dev, 100 + REACH_TIMEOUT_MS).is_some());
        assert!(state.addr(&space, &dev, 101 + REACH_TIMEOUT_MS).is_none());
        let mut active = HashSet::new();
        active.insert(space.clone());
        state.prune(&active, 200);
        assert!(state.addrs.contains_key(&space));
        state.prune(&HashSet::new(), 200);
        assert!(state.addrs.is_empty());
    }

    #[test]
    fn a_device_is_redialed_at_most_once_per_interval() {
        let dev = DeviceId([2; 16]);
        let mut state = ReachState::default();
        assert!(state.take_dial(dev, 1_000));
        assert!(!state.take_dial(dev, 1_000 + REACH_REDIAL_MS - 1));
        assert!(state.take_dial(dev, 1_000 + REACH_REDIAL_MS));
    }

    #[test]
    fn our_beat_keeps_within_its_caps() {
        let addr = PeerAddr {
            endpoint_pubkey: [4; 32],
            direct_addrs: vec!["127.0.0.1:1".parse().unwrap(); MAX_REACH_ADDRS + 3],
            relay_url: None,
        };
        let beat = reach_beat(addr, 9);
        assert!(beat.is_valid());
        assert_eq!(beat.direct_addrs.len(), MAX_REACH_ADDRS);
    }
}
