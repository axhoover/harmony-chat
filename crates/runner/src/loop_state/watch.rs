//! Who watches whose screen share, and how hard a share may push.
//!
//! - **Watching (our side).** The app tells us whose shares we watch per space
//!   ([`RunnerHandle::set_watching`]); we announce it with a [`WatchBeat`] at once and
//!   repeat it every [`WATCH_BEAT_INTERVAL_MS`] while the list is non-empty.
//! - **Audience (the sharer's side).** A share's frames go ONLY to the devices whose
//!   newest beat names our account ([`ShareAudience`]), minus members known to be in
//!   another voice room. A watcher whose beats stop is forgotten after
//!   [`WATCHER_TIMEOUT_MS`]. A new watcher asks the encoder for a keyframe, so its
//!   picture starts at once instead of at the next periodic IDR.
//! - **Adaptive quality.** Every second, each watcher's media link is classified as
//!   congested or clear from the QUIC connection's own loss and round-trip counters
//!   plus how many of our sends to it are still queued ([`LinkMonitor`]); a
//!   [`RateController`] steps the encoder's bitrate down a ladder when most watchers'
//!   links are congested and back up after a clear spell. A single watcher whose link
//!   backs up badly is PAUSED (skipped) until the next keyframe, so a slow viewer
//!   neither stalls nor degrades everyone else.
//!
//! [`WatchBeat`]: harmony_core_types::WatchBeat

use std::sync::atomic::AtomicU32;

use harmony_transport::MediaLinkStats;

use super::call::in_other_room;
use super::*;

/// How often (ms) we repeat our watching beat while we watch at least one share.
/// A sharer forgets a watcher after [`WATCHER_TIMEOUT_MS`] without one.
pub(crate) const WATCH_BEAT_INTERVAL_MS: u64 = 10_000;

/// How long (ms) a sharer keeps sending to a watcher after its newest beat: three
/// missed beats and a little slack, so one lost beat never blanks a viewer.
pub(crate) const WATCHER_TIMEOUT_MS: u64 = 3 * WATCH_BEAT_INTERVAL_MS + 5_000;

/// How often (ms) the sharer samples its watchers' links and may retune the bitrate.
pub(crate) const RATE_SAMPLE_INTERVAL_MS: u64 = 1_000;

/// Least time (ms) between two keyframes forced for new watchers: several viewers
/// arriving together cost one extra keyframe, not one each.
pub(crate) const FORCED_KEYFRAME_MIN_GAP: Duration = Duration::from_millis(1_000);

/// Media frames (voice and screen) still queued for one device before its link
/// counts as CONGESTED. A clear link drains each send almost at once.
pub(crate) const CONGESTED_BACKLOG: usize = 6;

/// Queued frames at which a watcher is PAUSED: it gets no more screen frames until
/// its queue drains to [`RESUME_BACKLOG`] and a keyframe comes round (a P-frame
/// without its predecessor is useless to it anyway).
pub(crate) const PAUSE_BACKLOG: usize = 24;

/// Queued frames at or below which a paused watcher resumes at the next keyframe.
pub(crate) const RESUME_BACKLOG: usize = 2;

/// Packet loss above this share (percent) in one sample marks a link congested.
pub(crate) const CONGESTED_LOSS_PERCENT: u64 = 5;

/// Fewest packets in a sample for its loss rate to count (a near-idle link's one
/// lost packet is noise).
pub(crate) const MIN_SAMPLE_PACKETS: u64 = 20;

/// Round-trip time this far (ms) above the link's best marks it congested: the
/// extra time is packets queueing at a bottleneck, the earliest sign of overload.
pub(crate) const CONGESTED_QUEUE_DELAY_MS: u64 = 250;

/// The bitrate ladder, in thousandths of the share's full bitrate. Resolution and
/// frame rate stay fixed (the viewer's player keeps one init segment); the encoder
/// trades detail instead.
pub(crate) const RATE_LADDER_PERMILLE: [u32; 5] = [1000, 700, 500, 350, 250];

/// The lowest bitrate (bits/s) the ladder goes to (or the full rate, if lower).
pub(crate) const MIN_SHARE_BITRATE_BPS: u32 = 400_000;

/// Least time (ms) between two steps down, so the encoder's new rate shows in the
/// next sample before we judge it.
pub(crate) const STEP_DOWN_HOLD_MS: u64 = 2_000;

/// How long (ms) the links must stay clear before the first step back up.
pub(crate) const STEP_UP_WAIT_MS: u64 = 10_000;

/// The longest the step-up wait grows to (ms) when stepping up keeps failing.
pub(crate) const STEP_UP_WAIT_MAX_MS: u64 = 60_000;

/// A step up that is followed by congestion within this long (ms) failed: the next
/// step-up wait doubles.
pub(crate) const STEP_UP_PROBE_MS: u64 = 8_000;

/// Controls the encode worker reads every frame: its stop flag, a keyframe request
/// and the target bitrate. Written by the loop, read by [`run_screen_worker`](super::screen::run_screen_worker).
#[derive(Debug)]
pub(crate) struct ShareControl {
    /// Set to make the worker exit (dropping the capture, which stops the stream).
    pub(crate) stop: AtomicBool,
    /// Set to ask for a keyframe on the next frame.
    pub(crate) keyframe: AtomicBool,
    /// The bitrate (bits/s) the encoder should run at.
    pub(crate) bitrate_bps: AtomicU32,
}

impl ShareControl {
    pub(crate) fn new(bitrate_bps: u32) -> Self {
        Self {
            stop: AtomicBool::new(false),
            keyframe: AtomicBool::new(false),
            bitrate_bps: AtomicU32::new(bitrate_bps),
        }
    }
}

/// Watching on both sides of a share: whose shares we watch, and who watches ours.
#[derive(Default)]
pub(crate) struct WatchState {
    /// Per space, the accounts whose screen share WE watch (sorted, deduplicated).
    pub(crate) watching: BTreeMap<SpaceId, Vec<IdentityId>>,
    /// Per space, when we last sent a watching beat (ms).
    pub(crate) last_beat_ms: BTreeMap<SpaceId, u64>,
    /// Per space, the devices watching OUR share (kept whether or not we are sharing
    /// right now, since a viewer's beat can overtake our own share announcement).
    pub(crate) audiences: BTreeMap<SpaceId, ShareAudience>,
    /// Per space we share on, the bitrate controller for that share.
    pub(crate) rates: BTreeMap<SpaceId, RateController>,
    /// `now_ms` of the last link sample.
    pub(crate) last_sample_ms: u64,
}

/// One device watching our share.
#[derive(Clone, Debug)]
pub(crate) struct Watcher {
    pub(crate) identity: IdentityId,
    /// Our clock (ms) when its newest beat arrived (drives the timeout).
    pub(crate) seen_ms: u64,
    /// Skipped until its queue drains and a keyframe comes round.
    pub(crate) paused: bool,
    /// Its link's congestion state across samples.
    pub(crate) link: LinkMonitor,
}

/// The devices watching our share on one space. PURE: no clock, no I/O.
#[derive(Clone, Debug, Default)]
pub(crate) struct ShareAudience {
    watchers: BTreeMap<DeviceId, Watcher>,
    /// The newest beat's `sent_ms` per device, kept after it stops watching too, so a
    /// late, older "watching" beat cannot undo a newer "stopped".
    newest_sent: BTreeMap<DeviceId, u64>,
}

impl ShareAudience {
    /// Apply one watching beat from `device` (of `identity`), sent at `sent_ms` and
    /// received at our `now_ms`. Returns `true` when the device is a NEW watcher (it
    /// needs a keyframe to start). An older beat than the newest seen is ignored.
    pub(crate) fn apply(
        &mut self,
        identity: &IdentityId,
        device: DeviceId,
        watching_us: bool,
        sent_ms: u64,
        now_ms: u64,
    ) -> bool {
        if self
            .newest_sent
            .get(&device)
            .is_some_and(|newest| sent_ms < *newest)
        {
            return false;
        }
        self.newest_sent.insert(device, sent_ms);
        if !watching_us {
            self.watchers.remove(&device);
            return false;
        }
        match self.watchers.get_mut(&device) {
            Some(watcher) => {
                watcher.seen_ms = now_ms;
                false
            }
            None => {
                self.watchers.insert(
                    device,
                    Watcher {
                        identity: identity.clone(),
                        seen_ms: now_ms,
                        paused: false,
                        link: LinkMonitor::default(),
                    },
                );
                true
            }
        }
    }

    /// Forget watchers silent for longer than [`WATCHER_TIMEOUT_MS`] and devices that
    /// are no longer media peers (`still_peer`).
    pub(crate) fn prune(&mut self, now_ms: u64, still_peer: impl Fn(&DeviceId) -> bool) {
        self.watchers.retain(|device, watcher| {
            still_peer(device) && now_ms.saturating_sub(watcher.seen_ms) <= WATCHER_TIMEOUT_MS
        });
        self.newest_sent.retain(|device, _| still_peer(device));
    }

    /// Pause a watcher whose queue has backed up past [`PAUSE_BACKLOG`]; on a
    /// `keyframe`, resume a paused one whose queue has drained to [`RESUME_BACKLOG`].
    pub(crate) fn update_pauses(&mut self, keyframe: bool, backlog: impl Fn(&DeviceId) -> usize) {
        for (device, watcher) in &mut self.watchers {
            let queued = backlog(device);
            if watcher.paused {
                if keyframe && queued <= RESUME_BACKLOG {
                    watcher.paused = false;
                }
            } else if queued >= PAUSE_BACKLOG {
                watcher.paused = true;
            }
        }
    }

    /// The devices this frame goes to: every watcher that is not paused, except
    /// those whose account `excluded` (members known to be in another voice room).
    pub(crate) fn recipients(&self, excluded: impl Fn(&IdentityId) -> bool) -> BTreeSet<DeviceId> {
        self.watchers
            .iter()
            .filter(|(_, w)| !w.paused && !excluded(&w.identity))
            .map(|(device, _)| *device)
            .collect()
    }

    /// The accounts watching (sorted, deduplicated), for the sharer's own tile.
    pub(crate) fn accounts(&self) -> Vec<IdentityId> {
        let set: BTreeSet<IdentityId> =
            self.watchers.values().map(|w| w.identity.clone()).collect();
        set.into_iter().collect()
    }

    /// The watching devices with their link monitors (for the per-second sample).
    pub(crate) fn watchers_mut(&mut self) -> impl Iterator<Item = (&DeviceId, &mut Watcher)> {
        self.watchers.iter_mut()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.watchers.is_empty()
    }
}

/// One watcher's link, judged once per sample. PURE.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct LinkMonitor {
    previous: Option<MediaLinkStats>,
    best_rtt: Option<Duration>,
}

impl LinkMonitor {
    /// Judge one sample: congested when packet loss since the last sample is over
    /// [`CONGESTED_LOSS_PERCENT`], the round trip has grown more than
    /// [`CONGESTED_QUEUE_DELAY_MS`] above the best seen, or `backlog` frames are
    /// still queued ([`CONGESTED_BACKLOG`]). `None` stats (no connection yet) judge
    /// by the backlog alone.
    pub(crate) fn sample(&mut self, stats: Option<MediaLinkStats>, backlog: usize) -> bool {
        let mut congested = backlog >= CONGESTED_BACKLOG;
        if let Some(stats) = stats {
            if let Some(previous) = self.previous {
                let sent = stats.sent_packets.saturating_sub(previous.sent_packets);
                let lost = stats.lost_packets.saturating_sub(previous.lost_packets);
                if sent >= MIN_SAMPLE_PACKETS
                    && lost.saturating_mul(100) > sent.saturating_mul(CONGESTED_LOSS_PERCENT)
                {
                    congested = true;
                }
            }
            if !stats.rtt.is_zero() {
                let best = self.best_rtt.map_or(stats.rtt, |best| best.min(stats.rtt));
                self.best_rtt = Some(best);
                if stats.rtt > best + Duration::from_millis(CONGESTED_QUEUE_DELAY_MS) {
                    congested = true;
                }
            }
            self.previous = Some(stats);
        }
        congested
    }
}

/// The share's bitrate: a ladder stepped down under congestion and back up after a
/// clear spell, with a growing wait after failed step-ups so it does not oscillate.
/// PURE: time enters as `now_ms`.
#[derive(Clone, Debug)]
pub(crate) struct RateController {
    full_bps: u32,
    level: usize,
    last_change_ms: Option<u64>,
    clear_since_ms: Option<u64>,
    last_up_ms: Option<u64>,
    up_wait_ms: u64,
}

impl RateController {
    /// A controller for a share whose full bitrate is `full_bps`, starting at full.
    pub(crate) fn new(full_bps: u32) -> Self {
        Self {
            full_bps,
            level: 0,
            last_change_ms: None,
            clear_since_ms: None,
            last_up_ms: None,
            up_wait_ms: STEP_UP_WAIT_MS,
        }
    }

    /// The bitrate (bits/s) at the current step.
    pub(crate) fn target_bps(&self) -> u32 {
        let permille = RATE_LADDER_PERMILLE
            .get(self.level)
            .copied()
            .unwrap_or(RATE_LADDER_PERMILLE[RATE_LADDER_PERMILLE.len() - 1]);
        let scaled = (u64::from(self.full_bps) * u64::from(permille) / 1000) as u32;
        scaled.max(MIN_SHARE_BITRATE_BPS.min(self.full_bps))
    }

    /// Feed one sample: `congested` of `watchers` links were congested. Returns the
    /// new bitrate when it changed. Steps DOWN when at least half the watchers are
    /// congested (a lone bad link among several is paused instead, see
    /// [`ShareAudience::update_pauses`]); steps UP once every link has been clear for
    /// the step-up wait. Nobody watching changes nothing.
    pub(crate) fn on_sample(
        &mut self,
        now_ms: u64,
        watchers: usize,
        congested: usize,
    ) -> Option<u32> {
        if watchers == 0 {
            return None;
        }
        let since_change = self
            .last_change_ms
            .map_or(u64::MAX, |at| now_ms.saturating_sub(at));
        if congested > 0 && congested.saturating_mul(2) >= watchers {
            self.clear_since_ms = None;
            // A step up that ran straight into congestion failed: wait longer next time.
            if self
                .last_up_ms
                .is_some_and(|up| now_ms.saturating_sub(up) <= STEP_UP_PROBE_MS)
            {
                self.up_wait_ms = self.up_wait_ms.saturating_mul(2).min(STEP_UP_WAIT_MAX_MS);
                self.last_up_ms = None;
            }
            if self.level + 1 < RATE_LADDER_PERMILLE.len() && since_change >= STEP_DOWN_HOLD_MS {
                self.level += 1;
                self.last_change_ms = Some(now_ms);
                return Some(self.target_bps());
            }
            return None;
        }
        if congested > 0 {
            // A minority is congested: hold where we are.
            self.clear_since_ms = None;
            return None;
        }
        // A step up that held through its probe window worked: relax the wait again.
        if self
            .last_up_ms
            .is_some_and(|up| now_ms.saturating_sub(up) > STEP_UP_PROBE_MS)
        {
            self.up_wait_ms = STEP_UP_WAIT_MS;
            self.last_up_ms = None;
        }
        let clear_since = *self.clear_since_ms.get_or_insert(now_ms);
        if self.level > 0
            && now_ms.saturating_sub(clear_since) >= self.up_wait_ms
            && since_change >= self.up_wait_ms
        {
            self.level -= 1;
            self.last_change_ms = Some(now_ms);
            self.last_up_ms = Some(now_ms);
            self.clear_since_ms = Some(now_ms);
            return Some(self.target_bps());
        }
        None
    }
}

impl LoopState {
    /// The app says whose screen shares we watch on `space` (empty = none). Announce
    /// a change at once; the periodic [`Self::pump_watching`] repeats it.
    pub(crate) async fn set_watching<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        mut sharers: Vec<IdentityId>,
    ) -> Result<(), RunnerError> {
        sharers.sort();
        sharers.dedup();
        if sharers.len() > harmony_core_types::MAX_WATCHED_SHARES {
            return Err(RunnerError::Engine(
                harmony_engine::EngineError::TooManyWatched(sharers.len()),
            ));
        }
        let previous = self.watch.watching.get(&space).cloned().unwrap_or_default();
        if previous == sharers {
            return Ok(());
        }
        if sharers.is_empty() {
            self.watch.watching.remove(&space);
        } else {
            self.watch.watching.insert(space.clone(), sharers.clone());
        }
        self.send_watch_beat(engine, &space, &sharers).await;
        Ok(())
    }

    /// Send one watching beat on `space` and note when.
    async fn send_watch_beat<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
        sharers: &[IdentityId],
    ) {
        let now = now_ms();
        self.watch.last_beat_ms.insert(space.clone(), now);
        match engine.send_watching(space, sharers, now) {
            Ok(step) => self.drain(step).await,
            Err(e) => tracing::warn!(error = %e, ?space, "watching beat failed"),
        }
    }

    /// Stop watching anything on `space` (we left its call or the space): tell the
    /// sharers at once so they stop sending, rather than after the timeout.
    pub(crate) async fn stop_watching<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
    ) {
        if self.watch.watching.remove(space).is_some() {
            self.send_watch_beat(engine, space, &[]).await;
        }
        self.watch.last_beat_ms.remove(space);
    }

    /// Repeat each non-empty watching beat that is due (from the tick).
    pub(crate) async fn pump_watching<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = now_ms();
        let due: Vec<(SpaceId, Vec<IdentityId>)> = self
            .watch
            .watching
            .iter()
            .filter(|(space, _)| {
                self.watch
                    .last_beat_ms
                    .get(*space)
                    .is_none_or(|at| now.saturating_sub(*at) >= WATCH_BEAT_INTERVAL_MS)
            })
            .map(|(space, sharers)| (space.clone(), sharers.clone()))
            .collect();
        for (space, sharers) in due {
            self.send_watch_beat(engine, &space, &sharers).await;
        }
    }

    /// Apply the watching beats in an engine step (called from `drain` before the
    /// events are forwarded; the beats themselves never reach the app).
    pub(crate) fn note_watch_beats(&mut self, events: &mut Vec<EngineEvent>) {
        let now = now_ms();
        let mut changed: BTreeSet<SpaceId> = BTreeSet::new();
        events.retain(|event| match event {
            EngineEvent::WatchBeat {
                space,
                identity,
                device,
                watching_us,
                sent_ms,
            } => {
                let audience = self.watch.audiences.entry(space.clone()).or_default();
                let before = audience.accounts();
                let fresh = audience.apply(identity, *device, *watching_us, *sent_ms, now);
                if audience.accounts() != before {
                    changed.insert(space.clone());
                }
                if fresh {
                    self.request_keyframe(space);
                }
                false
            }
            _ => true,
        });
        for space in changed {
            self.announce_watchers(&space);
        }
    }

    /// Ask the encoder of our share on `space` (if any) for a keyframe.
    fn request_keyframe(&self, space: &SpaceId) {
        if let Some(io) = self.screen.screen_io.get(space) {
            io.control.keyframe.store(true, Ordering::Relaxed);
        }
    }

    /// Tell the app who watches our share on `space` now.
    fn announce_watchers(&mut self, space: &SpaceId) {
        let watchers = self
            .watch
            .audiences
            .get(space)
            .map(ShareAudience::accounts)
            .unwrap_or_default();
        self.drain_events(vec![EngineEvent::ShareWatchers {
            space: space.clone(),
            watchers,
        }]);
    }

    /// The devices our next screen frame on `space` goes to: the fresh, unpaused
    /// watchers in our room. Updates the pauses first (a `keyframe` can resume one).
    pub(crate) fn screen_recipients(
        &mut self,
        space: &SpaceId,
        keyframe: bool,
    ) -> BTreeSet<DeviceId> {
        let backlog = self.call.send_backlog.clone();
        let mine = self.call.rooms.get(space).copied();
        let rooms = self.call.peer_rooms.get(space);
        let Some(audience) = self.watch.audiences.get_mut(space) else {
            return BTreeSet::new();
        };
        audience.update_pauses(keyframe, |device| backlog_of(&backlog, device));
        audience
            .recipients(|identity| mine.is_some_and(|mine| in_other_room(rooms, identity, mine)))
    }

    /// The devices our voice on `space` goes to: every media peer except members known
    /// to be in another voice room (they would drop it unheard). `None` (everyone)
    /// before we know our own room.
    pub(crate) fn voice_recipients(&self, space: &SpaceId) -> Option<BTreeSet<DeviceId>> {
        let mine = self.call.rooms.get(space).copied()?;
        let rooms = self.call.peer_rooms.get(space);
        let peers = self.call.media_peers.get(space)?;
        Some(
            peers
                .iter()
                .filter(|(_, owner)| !in_other_room(rooms, owner, mine))
                .map(|(device, _)| *device)
                .collect(),
        )
    }

    /// The once-a-second share upkeep (from the tick): forget silent or departed
    /// watchers, sample each watcher's link, and retune each share's bitrate.
    pub(crate) fn pump_share_audiences(&mut self) {
        let now = now_ms();
        // Prune and report changed audiences.
        let spaces: Vec<SpaceId> = self.watch.audiences.keys().cloned().collect();
        for space in spaces {
            let peers = self
                .call
                .media_peers
                .get(&space)
                .cloned()
                .unwrap_or_default();
            let Some(audience) = self.watch.audiences.get_mut(&space) else {
                continue;
            };
            let before = audience.accounts();
            audience.prune(now, |device| peers.contains_key(device));
            let after = audience.accounts();
            if audience.is_empty() && peers.is_empty() {
                self.watch.audiences.remove(&space);
            }
            if after != before {
                self.announce_watchers(&space);
            }
        }
        // Drop the controllers of shares that ended.
        let sharing: BTreeSet<SpaceId> = self.screen.screen_io.keys().cloned().collect();
        self.watch.rates.retain(|space, _| sharing.contains(space));
        if now.saturating_sub(self.watch.last_sample_ms) < RATE_SAMPLE_INTERVAL_MS {
            return;
        }
        self.watch.last_sample_ms = now;
        for space in sharing {
            let Some(io) = self.screen.screen_io.get(&space) else {
                continue;
            };
            let control = Arc::clone(&io.control);
            let mut watchers = 0usize;
            let mut congested = 0usize;
            if let Some(audience) = self.watch.audiences.get_mut(&space) {
                for (device, watcher) in audience.watchers_mut() {
                    watchers += 1;
                    let stats = self.transport.media_link_stats(device);
                    if watcher
                        .link
                        .sample(stats, backlog_of(&self.call.send_backlog, device))
                    {
                        congested += 1;
                    }
                }
            }
            let full = io.full_bitrate_bps;
            let rate = self
                .watch
                .rates
                .entry(space.clone())
                .or_insert_with(|| RateController::new(full));
            if let Some(bps) = rate.on_sample(now, watchers, congested) {
                tracing::info!(
                    ?space,
                    watchers,
                    congested,
                    bitrate_bps = bps,
                    "screen share bitrate retuned"
                );
                control.bitrate_bps.store(bps, Ordering::Relaxed);
            }
        }
    }

    /// Forget our share's audience bookkeeping on a space we left.
    pub(crate) fn forget_watch(&mut self, space: &SpaceId) {
        self.watch.audiences.remove(space);
        self.watch.rates.remove(space);
        self.watch.watching.remove(space);
        self.watch.last_beat_ms.remove(space);
    }
}

/// How many media frames to `device` are still queued.
pub(crate) fn backlog_of(
    backlog: &HashMap<DeviceId, Arc<AtomicUsize>>,
    device: &DeviceId,
) -> usize {
    backlog
        .get(device)
        .map_or(0, |count| count.load(Ordering::Relaxed))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn who(n: u8) -> IdentityId {
        IdentityId([n; 32])
    }
    fn dev(n: u8) -> DeviceId {
        DeviceId([n; 16])
    }

    /// A beat naming us adds a watcher (fresh once), a stop removes it, an OLDER beat
    /// cannot undo a newer one, and silence past the timeout forgets it.
    #[test]
    fn audience_follows_beats_in_send_order_and_times_out() {
        let mut a = ShareAudience::default();
        assert!(a.apply(&who(1), dev(1), true, 100, 1_000), "new watcher");
        assert!(
            !a.apply(&who(1), dev(1), true, 200, 2_000),
            "a repeat is not new"
        );
        assert_eq!(a.accounts(), vec![who(1)]);

        assert!(!a.apply(&who(1), dev(1), false, 300, 3_000));
        assert!(a.is_empty(), "stopped");
        assert!(
            !a.apply(&who(1), dev(1), true, 250, 3_100),
            "a late older beat is ignored"
        );
        assert!(a.is_empty());

        assert!(a.apply(&who(2), dev(2), true, 10, 5_000));
        a.prune(5_000 + WATCHER_TIMEOUT_MS, |_| true);
        assert_eq!(a.accounts(), vec![who(2)], "still within the timeout");
        a.prune(5_001 + WATCHER_TIMEOUT_MS, |_| true);
        assert!(a.is_empty(), "silent too long");

        assert!(a.apply(&who(3), dev(3), true, 10, 9_000));
        a.prune(9_000, |d| *d != dev(3));
        assert!(a.is_empty(), "no longer a media peer");
    }

    /// Recipients are the unpaused watchers outside other rooms; a backed-up watcher
    /// is paused and resumes only on a keyframe once drained.
    #[test]
    fn recipients_skip_other_rooms_and_paused_watchers() {
        let mut a = ShareAudience::default();
        a.apply(&who(1), dev(1), true, 1, 0);
        a.apply(&who(2), dev(2), true, 1, 0);
        a.apply(&who(3), dev(3), true, 1, 0);
        let all = |a: &ShareAudience| a.recipients(|id| *id == who(3));
        assert_eq!(all(&a), [dev(1), dev(2)].into_iter().collect());

        let mut queued = HashMap::from([(dev(2), PAUSE_BACKLOG)]);
        a.update_pauses(false, |d| queued.get(d).copied().unwrap_or(0));
        assert_eq!(all(&a), [dev(1)].into_iter().collect(), "dev 2 paused");

        queued.insert(dev(2), RESUME_BACKLOG);
        a.update_pauses(false, |d| queued.get(d).copied().unwrap_or(0));
        assert_eq!(
            all(&a),
            [dev(1)].into_iter().collect(),
            "waits for a keyframe"
        );
        a.update_pauses(true, |d| queued.get(d).copied().unwrap_or(0));
        assert_eq!(all(&a), [dev(1), dev(2)].into_iter().collect(), "resumed");
    }

    fn stats(rtt_ms: u64, sent: u64, lost: u64) -> Option<MediaLinkStats> {
        Some(MediaLinkStats {
            rtt: Duration::from_millis(rtt_ms),
            sent_packets: sent,
            lost_packets: lost,
        })
    }

    /// A link is congested on heavy loss, on a round trip well above its best, or on a
    /// backed-up send queue; light loss on few packets is noise.
    #[test]
    fn link_monitor_flags_loss_delay_and_backlog() {
        let mut link = LinkMonitor::default();
        assert!(
            !link.sample(stats(40, 1_000, 0), 0),
            "first sample: baseline"
        );
        assert!(!link.sample(stats(45, 2_000, 10), 0), "1% loss is fine");
        assert!(
            link.sample(stats(45, 3_000, 100), 0),
            "9% loss is congestion"
        );
        assert!(
            !link.sample(stats(60, 3_010, 105), 0),
            "too few packets to judge loss"
        );
        assert!(
            link.sample(stats(40 + CONGESTED_QUEUE_DELAY_MS + 1, 4_000, 105), 0),
            "queueing delay"
        );
        assert!(
            link.sample(stats(40, 5_000, 105), CONGESTED_BACKLOG),
            "backlog"
        );
        assert!(!link.sample(None, 0), "no connection, empty queue");
    }

    /// The ladder steps down under majority congestion (held apart), holds when only a
    /// minority is congested, and climbs back after a clear spell; a failed climb
    /// doubles the wait before the next one.
    #[test]
    fn rate_controller_steps_down_fast_and_up_slowly() {
        let full = 4_500_000;
        let mut rc = RateController::new(full);
        assert_eq!(rc.target_bps(), full);
        assert_eq!(rc.on_sample(0, 0, 0), None, "nobody watching");

        assert_eq!(rc.on_sample(1_000, 1, 1), Some(3_150_000));
        assert_eq!(rc.on_sample(2_000, 1, 1), None, "held apart");
        assert_eq!(rc.on_sample(3_000, 1, 1), Some(2_250_000));
        assert_eq!(rc.on_sample(4_000, 3, 1), None, "a minority holds");

        // Clear from 5 s: the first step up comes after STEP_UP_WAIT_MS.
        let mut t = 5_000;
        assert_eq!(rc.on_sample(t, 2, 0), None);
        t += STEP_UP_WAIT_MS - 1_000;
        assert_eq!(rc.on_sample(t, 2, 0), None);
        t += 1_000;
        assert_eq!(rc.on_sample(t, 2, 0), Some(3_150_000), "climbed one step");

        // The climb hits congestion at once: step back down, and the next climb
        // waits twice as long.
        t += 2_000;
        assert_eq!(rc.on_sample(t, 2, 2), Some(2_250_000));
        let clear_from = t + 1_000;
        assert_eq!(rc.on_sample(clear_from, 2, 0), None);
        assert_eq!(
            rc.on_sample(clear_from + STEP_UP_WAIT_MS, 2, 0),
            None,
            "wait doubled"
        );
        assert_eq!(
            rc.on_sample(clear_from + 2 * STEP_UP_WAIT_MS, 2, 0),
            Some(3_150_000)
        );
    }

    /// The ladder bottoms out at the floor and never goes below it.
    #[test]
    fn rate_controller_floor() {
        let mut rc = RateController::new(1_000_000);
        let mut t = 0;
        for _ in 0..10 {
            t += STEP_DOWN_HOLD_MS;
            rc.on_sample(t, 1, 1);
        }
        assert_eq!(rc.target_bps(), MIN_SHARE_BITRATE_BPS);
        let mut small = RateController::new(300_000);
        for _ in 0..10 {
            t += STEP_DOWN_HOLD_MS;
            small.on_sample(t, 1, 1);
        }
        assert_eq!(small.target_bps(), 300_000, "never above the full rate");
    }
}
