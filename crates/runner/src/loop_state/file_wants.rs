//! The download reconciler (docs/sync-model.md, F1 and rule R1).
//!
//! Which files this device downloads by itself is a PREDICATE over its own
//! state, not a reaction to how a message arrived: the want set is every file
//! that a live message references, that the download policy
//! ([`auto_downloads`], decision D6) allows, and that we do not hold. The
//! reconciler drives that set to empty, whatever carried the message (live
//! gossip, catch-up, the relay folder, a newcomer's state bundle, a linked
//! device's history, a direct-message route).
//!
//! Wants are collected two ways, so neither can be the only path:
//! - every step the loop drains ([`LoopState::note_wanted_files`]): every
//!   carrier's messages pass through `drain`;
//! - a full scan of the log ([`Engine::live_file_refs`]) at start and every
//!   [`FILE_RESCAN_INTERVAL`], which also covers history from before this run.
//!
//! Each wanted file is tried from a provider set, one at a time, with a growing
//! pause between tries (the pattern the space-icon fetcher already used): the
//! space relay's file buffer if it holds the file, else the learned peers of
//! every space that references it, in turn. Any member that holds the bytes can
//! serve them (blobs are content-addressed and verified by hash), so the author
//! being offline is no obstacle once anyone else has the file.

use super::*;

/// The largest image (or custom-emoji image) downloaded without a click, on any
/// network: a phone photo, not a poster-sized scan.
pub(crate) const AUTO_IMAGE_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// The largest other file downloaded without a click, on an unmetered network.
pub(crate) const AUTO_FILE_MAX_BYTES: u64 = 25 * 1024 * 1024;

/// How often the reconciler rescans the whole log for referenced files.
pub(crate) const FILE_RESCAN_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// How often the reconciler looks at its want set at all.
pub(crate) const FILE_PUMP_INTERVAL: Duration = Duration::from_secs(2);

/// The pause after a file's first try; doubled per try up to
/// [`FILE_RETRY_MAX`].
pub(crate) const FILE_RETRY_FIRST: Duration = Duration::from_secs(15);

/// The longest pause between two tries for one file.
pub(crate) const FILE_RETRY_MAX: Duration = Duration::from_secs(15 * 60);

/// At most this many downloads run at once (a linked phone that scans a long
/// history must not open a hundred fetches at the same moment).
pub(crate) const MAX_FILE_FETCHES_IN_FLIGHT: usize = 4;

/// Whether this device treats its network as metered. iOS is treated as metered
/// (cellular is common and the runner cannot tell Wi-Fi from cellular yet), so it
/// downloads only images by itself; every other platform is unmetered.
pub(crate) const METERED_NETWORK: bool = cfg!(target_os = "ios");

/// The download policy (decision D6, docs/sync-model.md): whether `file` is
/// downloaded without a click. A pure function of the file and the network,
/// never of the carrier that brought its message:
/// - images (attachments and custom-emoji images) up to [`AUTO_IMAGE_MAX_BYTES`],
///   on any network;
/// - any other file up to [`AUTO_FILE_MAX_BYTES`] on an unmetered network;
/// - everything else on click.
pub(crate) fn auto_downloads(file: &FileRef, metered: bool) -> bool {
    if file.is_image() {
        return file.size <= AUTO_IMAGE_MAX_BYTES;
    }
    !metered && file.size <= AUTO_FILE_MAX_BYTES
}

/// The pause after the `count`-th try (1-based). Pure.
pub(crate) fn file_retry_delay(count: u32) -> Duration {
    let doublings = count.saturating_sub(1).min(16);
    FILE_RETRY_FIRST
        .saturating_mul(1u32 << doublings)
        .min(FILE_RETRY_MAX)
}

/// One wanted file.
#[derive(Clone, Debug)]
pub(crate) struct Want {
    pub(crate) file: FileRef,
    /// The spaces whose live messages reference it (where to look for providers).
    pub(crate) spaces: BTreeSet<SpaceId>,
    /// The accounts whose messages reference it: the peers of every space they
    /// are in are providers too (a direct conversation has no peers of its own,
    /// its route spaces do).
    pub(crate) authors: BTreeSet<IdentityId>,
    /// Tries so far.
    pub(crate) count: u32,
    /// When the next try may start (`None`: now).
    pub(crate) next_at: Option<Instant>,
}

/// The reconciler's state.
#[derive(Default)]
pub(crate) struct FileWantState {
    pub(crate) wants: HashMap<[u8; 32], Want>,
    /// Hashes being fetched right now.
    pub(crate) in_flight: HashSet<[u8; 32]>,
    /// When the log was last scanned (`None`: never, scan on the next pump).
    pub(crate) last_scan: Option<Instant>,
    /// When the want set was last pumped.
    pub(crate) last_pump: Option<Instant>,
}

impl FileWantState {
    /// Add `file` (referenced from `space`) to the want set if the policy allows
    /// it. Idempotent.
    pub(crate) fn want(
        &mut self,
        space: &SpaceId,
        author: &IdentityId,
        file: &FileRef,
        metered: bool,
    ) {
        if !auto_downloads(file, metered) {
            return;
        }
        let want = self.wants.entry(file.hash).or_insert_with(|| Want {
            file: file.clone(),
            spaces: BTreeSet::new(),
            authors: BTreeSet::new(),
            count: 0,
            next_at: None,
        });
        want.spaces.insert(space.clone());
        want.authors.insert(author.clone());
    }

    /// The provider for the `count`-th try (0-based) of a file that `spaces`
    /// can serve: each learned peer of those spaces in turn (deduplicated, in the
    /// order given). Pure.
    pub(crate) fn provider<'a>(
        spaces: &[SpaceId],
        peers: &'a HashMap<SpaceId, Vec<PeerAddr>>,
        count: u32,
    ) -> Option<&'a PeerAddr> {
        let mut all: Vec<&PeerAddr> = Vec::new();
        for space in spaces {
            for peer in peers.get(space).into_iter().flatten() {
                if !all
                    .iter()
                    .any(|p| p.endpoint_pubkey == peer.endpoint_pubkey)
                {
                    all.push(peer);
                }
            }
        }
        if all.is_empty() {
            return None;
        }
        let index = usize::try_from(count).unwrap_or(0) % all.len();
        all.get(index).copied()
    }
}

impl LoopState {
    /// Collect the files the messages in `events` reference, whatever carried
    /// them. Called from `drain` for every step.
    pub(crate) fn note_wanted_files(&mut self, events: &[EngineEvent]) {
        for event in events {
            let message = match event {
                EngineEvent::MessageReceived(message) => message,
                // A space joined or history shared or caught up in bulk: rescan the
                // log on the next pump, so no path that skips the per-message
                // events (the app reloads history on these) can leave a file out.
                EngineEvent::SpaceJoined(_) | EngineEvent::HistoryShared { .. } => {
                    self.file_wants.last_scan = None;
                    self.file_wants.last_pump = None;
                    continue;
                }
                _ => continue,
            };
            // Only an op that passes the validation table is fetched (an oversize
            // or non-image custom emoji is never pulled).
            if message.content.validate().is_err() {
                continue;
            }
            for file in message.content.file_refs() {
                if !self.file_wants.wants.contains_key(&file.hash) {
                    // Something new to fetch: pump on the next tick, not in 2 s.
                    self.file_wants.last_pump = None;
                }
                self.file_wants
                    .want(&message.space, &message.author, file, METERED_NETWORK);
            }
        }
    }

    /// Drive the want set towards empty: rescan the log when due, drop what we
    /// hold, and start the next try of each due file, within
    /// [`MAX_FILE_FETCHES_IN_FLIGHT`]. Called from the loop's tick.
    pub(crate) async fn pump_file_wants<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = Instant::now();
        if self
            .file_wants
            .last_pump
            .is_some_and(|at| now.saturating_duration_since(at) < FILE_PUMP_INTERVAL)
        {
            return;
        }
        self.file_wants.last_pump = Some(now);
        let rescan = self
            .file_wants
            .last_scan
            .is_none_or(|at| now.saturating_duration_since(at) >= FILE_RESCAN_INTERVAL);
        if rescan {
            self.file_wants.last_scan = Some(now);
            self.rescan_file_wants(engine).await;
        }
        let due: Vec<[u8; 32]> = self
            .file_wants
            .wants
            .iter()
            .filter(|(hash, want)| {
                !self.file_wants.in_flight.contains(*hash)
                    && want.next_at.is_none_or(|at| now >= at)
            })
            .map(|(hash, _)| *hash)
            .collect();
        for hash in due {
            if self.file_wants.in_flight.len() >= MAX_FILE_FETCHES_IN_FLIGHT {
                break;
            }
            // Held already (our own send, a click-to-fetch, an earlier run): done.
            if engine.holds_file(&hash) || self.transport.has_blob(hash).await {
                self.file_wants.wants.remove(&hash);
                if !engine.holds_file(&hash) {
                    let step = engine.on_file_fetched(hash);
                    self.drain(step).await;
                }
                continue;
            }
            let Some(want) = self.file_wants.wants.get(&hash).cloned() else {
                continue;
            };
            let count = want.count.saturating_add(1);
            if let Some(w) = self.file_wants.wants.get_mut(&hash) {
                w.count = count;
                w.next_at = Some(now + file_retry_delay(count));
            }
            // The space relay's file buffer holds it: its media job fetches it
            // (the sender may never be online with us).
            if want
                .spaces
                .iter()
                .any(|space| self.depot_media_want(space, &want.file))
            {
                continue;
            }
            let candidates = provider_spaces(engine, &want);
            let provider =
                FileWantState::provider(&candidates, &self.sync.catch_up_peers, want.count)
                    .cloned();
            let Some(provider) = provider else {
                continue;
            };
            self.file_wants.in_flight.insert(hash);
            self.dispatch_file_effect(FileEffect::FetchFile {
                provider: encode_peer(&provider),
                file: want.file,
            });
        }
    }

    /// Rebuild the want set from the log: every file a live message of an active
    /// space references that we do not hold, the policy allowing. Reads the
    /// store's reference index first and decodes a space's history only when one
    /// of its files is missing, so a device that holds everything pays little.
    pub(crate) async fn rescan_file_wants<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let mut referenced: HashSet<[u8; 32]> = HashSet::new();
        for space in engine.active_spaces() {
            let mut missing = HashSet::new();
            for hash in engine.space_blob_hashes(&space) {
                referenced.insert(hash);
                if !engine.holds_file(&hash) && !self.transport.has_blob(hash).await {
                    missing.insert(hash);
                }
            }
            if missing.is_empty() {
                continue;
            }
            for (author, file) in engine.file_refs_in(&space, &missing) {
                self.file_wants
                    .want(&space, &author, &file, METERED_NETWORK);
            }
        }
        // A want no live message references any more (deleted, expired, the
        // space left) is dropped.
        self.file_wants
            .wants
            .retain(|hash, _| referenced.contains(hash));
    }

    /// A fetch for `hash` ended (`fetched` or not): free its slot, and forget it
    /// once we hold it.
    pub(crate) fn file_fetch_ended(&mut self, hash: [u8; 32], fetched: bool) {
        self.file_wants.in_flight.remove(&hash);
        if fetched {
            self.file_wants.wants.remove(&hash);
        }
    }
}

/// The spaces whose learned peers may serve `want`: the spaces that reference
/// it, then every space one of its authors is a member of.
fn provider_spaces<S: RunnerStore>(engine: &Engine<S>, want: &Want) -> Vec<SpaceId> {
    let mut spaces: Vec<SpaceId> = want.spaces.iter().cloned().collect();
    for space in engine.active_spaces() {
        if !spaces.contains(&space)
            && want
                .authors
                .iter()
                .any(|author| engine.is_member(&space, author))
        {
            spaces.push(space);
        }
    }
    spaces
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(mime: &str, size: u64) -> FileRef {
        FileRef {
            hash: [7; 32],
            size,
            name: "f".into(),
            mime: mime.into(),
        }
    }

    /// Decision D6: one policy, whatever carried the message.
    #[test]
    fn the_download_policy_depends_on_kind_size_and_network_only() {
        let photo = file("image/jpeg", 3 * 1024 * 1024);
        let big_image = file("image/png", AUTO_IMAGE_MAX_BYTES + 1);
        let small_pdf = file("application/pdf", 1024);
        let big_video = file("video/mp4", AUTO_FILE_MAX_BYTES + 1);
        for metered in [false, true] {
            assert!(auto_downloads(&photo, metered));
            assert!(auto_downloads(
                &file("image/webp", AUTO_IMAGE_MAX_BYTES),
                metered
            ));
            assert!(!auto_downloads(&big_image, metered));
            assert!(!auto_downloads(&big_video, metered));
        }
        assert!(auto_downloads(&small_pdf, false));
        assert!(auto_downloads(
            &file("video/mp4", AUTO_FILE_MAX_BYTES),
            false
        ));
        assert!(
            !auto_downloads(&small_pdf, true),
            "only images on a metered network"
        );
    }

    #[test]
    fn retries_back_off_from_the_first_pause_to_the_cap() {
        assert_eq!(file_retry_delay(1), FILE_RETRY_FIRST);
        assert_eq!(file_retry_delay(2), FILE_RETRY_FIRST * 2);
        assert_eq!(file_retry_delay(40), FILE_RETRY_MAX);
    }

    fn peer(n: u8) -> PeerAddr {
        PeerAddr {
            endpoint_pubkey: [n; 32],
            direct_addrs: Vec::new(),
            relay_url: None,
        }
    }

    /// Each try asks the next learned peer of any space that references the file,
    /// so one peer that lacks the bytes (or is asleep) does not end the download.
    #[test]
    fn tries_rotate_over_the_peers_of_every_referencing_space() {
        let a = SpaceId::from_label("a");
        let b = SpaceId::from_label("b");
        let mut peers = HashMap::new();
        peers.insert(a.clone(), vec![peer(1), peer(2)]);
        peers.insert(b.clone(), vec![peer(2), peer(3)]);
        let spaces = vec![a, b];
        let asked: Vec<u8> = (0..4)
            .filter_map(|n| FileWantState::provider(&spaces, &peers, n))
            .map(|p| p.endpoint_pubkey[0])
            .collect();
        // Three distinct peers, each in turn, then round again.
        assert_eq!(asked.len(), 4);
        let distinct: BTreeSet<u8> = asked.iter().copied().take(3).collect();
        assert_eq!(distinct.len(), 3);
        assert_eq!(asked.first(), asked.get(3));
        assert!(FileWantState::provider(&[], &peers, 0).is_none());
    }

    #[test]
    fn a_file_the_policy_refuses_is_never_wanted() {
        let mut state = FileWantState::default();
        let space = SpaceId::from_label("a");
        let who = IdentityId([1; 32]);
        state.want(
            &space,
            &who,
            &file("video/mp4", AUTO_FILE_MAX_BYTES + 1),
            false,
        );
        assert!(state.wants.is_empty());
        state.want(&space, &who, &file("image/jpeg", 10), true);
        assert_eq!(state.wants.len(), 1);
    }
}
