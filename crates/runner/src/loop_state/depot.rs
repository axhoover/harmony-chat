//! The relay service: each space's DEPOT (an always-on WebDAV folder, shown as
//! "Relay"; `harmony-depot`, `docs/relay.md`).
//!
//! Per space with a depot in its context, a [`DepotLink`] keeps an OUTBOX of our
//! own live frames, the read state ([`Reader`]) and the last listing. One JOB at a
//! time runs detached (never blocking the loop): prepare the folders once, upload
//! one file from the outbox, list, fetch what is new, write our ack, and now and
//! then prune. Its result comes back as [`Internal::DepotDone`]; the fetched frames
//! go to [`Engine::apply_depot_frames`] and everything the engine settles moves our
//! cursors.
//!
//! With a depot, delivery is confirmed by the UPLOAD (members may all be offline),
//! P2P catch-up is skipped while the depot is healthy (or always in Relay only
//! mode), and in Relay only mode messages are not gossiped at all.

use harmony_core_types::{DepotConfig, DepotMode};
use harmony_depot::{
    AckFile, BackendError, DepotBackend, DepotClient, DepotError, DepotKeys, Fetched, FrameFile,
    Listing, PrunePolicy, Reader, RunId, Tag, WebDavBackend, MAX_UPLOAD_BYTES,
};
use harmony_engine::{depot_frame_is_commit, DepotFrame, DepotStatus};
use std::collections::{BTreeMap, BTreeSet};

use super::*;

/// Poll interval in Relay only mode (the depot is the only path).
pub(crate) const DEPOT_POLL_ONLY: Duration = Duration::from_secs(5);
/// Poll interval with peers too (gossip delivers live; the depot covers gaps).
pub(crate) const DEPOT_POLL_WITH_PEERS: Duration = Duration::from_secs(20);
/// Longest wait between attempts while the depot is failing.
pub(crate) const DEPOT_MAX_BACKOFF: Duration = Duration::from_secs(300);
/// How long after the last success the depot still counts as healthy (so P2P
/// catch-up stays off).
pub(crate) const DEPOT_HEALTHY_FOR: Duration = Duration::from_secs(120);
/// Most of our own uploaded commits kept to hand back (D2); a commit is
/// settled within a few polls, so this only bounds a burst.
const MAX_OWN_COMMITS: usize = 16;
/// Most files fetched per job (the next job follows at once if there are more).
pub(crate) const DEPOT_FETCH_PER_JOB: usize = 64;
/// Shortest gap between two writes of our ack file.
pub(crate) const DEPOT_ACK_INTERVAL: Duration = Duration::from_secs(30);
/// How often a member prunes (first a little after the link starts).
pub(crate) const DEPOT_PRUNE_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
pub(crate) const DEPOT_FIRST_PRUNE: Duration = Duration::from_secs(120);
/// Every this many polls the listing is redone without the ETag shortcut.
pub(crate) const DEPOT_FULL_LIST_EVERY: u32 = 15;
/// Most expired files one prune opens to learn whether they hold a commit.
pub(crate) const DEPOT_INSPECT_PER_JOB: usize = 64;

use harmony_depot::CommitFiles;

/// A function that opens the backend a depot config names.
pub type DepotBackendFn =
    dyn Fn(&DepotConfig) -> Result<Arc<dyn DepotBackend>, BackendError> + Send + Sync;

/// Builds the backend for a depot config. The default is the WebDAV backend; tests
/// inject an in-memory one ([`crate::RunnerConfig::depot_backends`]).
#[derive(Clone)]
pub struct DepotBackends(pub Arc<DepotBackendFn>);

impl Default for DepotBackends {
    fn default() -> Self {
        Self(Arc::new(|config: &DepotConfig| {
            WebDavBackend::new(config).map(|b| Arc::new(b) as Arc<dyn DepotBackend>)
        }))
    }
}

impl std::fmt::Debug for DepotBackends {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DepotBackends(..)")
    }
}

/// Every space's depot link.
#[derive(Default)]
pub(crate) struct DepotState {
    pub(crate) backends: DepotBackends,
    pub(crate) links: HashMap<SpaceId, DepotLink>,
    /// Spaces whose context changed: re-read their depot config on the next pump.
    pub(crate) dirty: HashSet<SpaceId>,
    /// Bumped per new link, so a job's result for a replaced link is ignored.
    pub(crate) generation: u64,
    /// Pending joins that also wait in a relay folder (`depot_join`).
    pub(crate) joins: HashMap<SpaceId, super::depot_join::JoinerLink>,
    /// Spaces the engine was last told their folder sequences commits (D2).
    pub(crate) sequenced: HashSet<SpaceId>,
    /// Per space: the scan of its invites' join folders (`depot_join`).
    pub(crate) scans: HashMap<SpaceId, super::depot_join::MemberScan>,
}

/// A second writer of a link that names no device: envelopes go up under it.
struct AnonWriter {
    run: RunId,
    writer: Tag,
    next_seq: u64,
    outbox: VecDeque<(Vec<u8>, Option<Sent>)>,
    /// The file being uploaded (retried as is until it lands).
    upload: Option<AnonUpload>,
}

/// A message whose send outcome an envelope reports: the conversation it
/// belongs to (not the route space carrying it) and its id.
type Sent = (SpaceId, MessageId);

struct AnonUpload {
    seq: u64,
    file: FrameFile,
    origins: Vec<Sent>,
    reported_failed: bool,
}

impl AnonWriter {
    fn new() -> Result<Self, DepotError> {
        Ok(Self {
            run: RunId::random()?,
            writer: Tag(RunId::random()?.0),
            next_seq: 1,
            outbox: VecDeque::new(),
            upload: None,
        })
    }
}

/// One outbox entry: a live MLS frame (no tag), and the message it carries.
struct Queued {
    mls: Vec<u8>,
    origin: Option<MessageId>,
}

/// The file being uploaded (retried as is until it lands, so its `seq` never
/// carries two different contents).
struct Upload {
    seq: u64,
    file: FrameFile,
    origins: Vec<MessageId>,
    reported_failed: bool,
}

pub(crate) struct DepotLink {
    /// This link's own writer run, fresh per link (never shared between
    /// folders, so a lister cannot tie one folder's writers to another's).
    run: RunId,
    /// The ANONYMOUS writer for direct-message envelopes (docs/direct-messages.md
    /// §5): its own random run and writer tag, so the folder does not say which
    /// member's device uploaded an envelope.
    anon: AnonWriter,
    pub(crate) config: DepotConfig,
    pub(crate) client: DepotClient,
    device: Tag,
    reader: Reader,
    generation: u64,
    prepared: bool,
    restored: bool,
    outbox: VecDeque<Queued>,
    upload: Option<Upload>,
    next_seq: u64,
    listing: Listing,
    busy: bool,
    next_at: Instant,
    failures: u32,
    last_ok: Option<Instant>,
    polls: u32,
    acked: Vec<(RunId, u64)>,
    last_ack: Option<Instant>,
    next_prune: Instant,
    status: DepotStatus,
    /// Expired files pruning opened, and whether each holds a commit.
    commits: CommitFiles,
    /// The last upload was refused at the folder's size cap: prune at once.
    full: bool,
    /// The file buffer (`depot_media`).
    pub(crate) media: super::depot_media::MediaLink,
    /// The buffered files our last ack listed.
    acked_media: Vec<Tag>,
    /// Our own commits uploaded under this run (file seq, frame). A reader
    /// never fetches its own files, so while the folder sequences commits
    /// (docs/sync-model.md D2) they are handed back to the engine, with the
    /// stored time the listing gives, as candidates of their epoch.
    own_commits: Vec<(u64, Vec<u8>)>,
}

impl DepotLink {
    fn interval(&self) -> Duration {
        match self.config.mode {
            DepotMode::DepotOnly => DEPOT_POLL_ONLY,
            DepotMode::DepotAndPeers => DEPOT_POLL_WITH_PEERS,
        }
    }

    /// The last exchange failed (down, refused, full, or the link was replaced
    /// in Nextcloud): even Relay only falls back to peers until it works again,
    /// so a member who missed the change to a new link can still learn it.
    pub(crate) fn failing(&self) -> bool {
        matches!(self.status, DepotStatus::Failing { .. })
    }

    /// The folder passed its checks and our folders exist (the file buffer
    /// waits for this).
    pub(crate) fn ready(&self) -> bool {
        self.prepared
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// The upload slot held file `seq` and it landed: free the slot and return
    /// the messages it carried. Empty if the slot holds anything else (already
    /// confirmed, or replaced).
    fn take_upload(&mut self, seq: u64) -> Vec<MessageId> {
        if self.upload.as_ref().is_some_and(|u| u.seq == seq) {
            self.upload.take().map(|u| u.origins).unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    pub(crate) fn healthy(&self, now: Instant) -> bool {
        self.last_ok
            .is_some_and(|at| now.saturating_duration_since(at) <= DEPOT_HEALTHY_FOR)
            && self.failures == 0
    }

    /// Our ack: our cursors on everyone else, plus our own run up to what we
    /// uploaded.
    fn ack_cursors(&self, run: RunId) -> Vec<(RunId, u64)> {
        let mut cursors = self.reader.cursors();
        let uploaded = self.next_seq.saturating_sub(1);
        if uploaded > 0 {
            cursors.push((run, uploaded));
        }
        cursors
    }
}

/// `MessageSent` for each of our messages a relay upload carried.
fn sent_events(space: &SpaceId, sent: Vec<MessageId>) -> Vec<EngineEvent> {
    sent.into_iter()
        .map(|message| EngineEvent::MessageSent {
            space: space.clone(),
            message,
        })
        .collect()
}

/// What our ack file says: our read cursors and the buffered files we hold.
type AckContents = (Vec<(RunId, u64)>, Vec<Tag>);

/// What a job reports back.
pub(crate) struct DepotJobResult {
    space: SpaceId,
    generation: u64,
    prepared: bool,
    restored: Option<Vec<(RunId, u64)>>,
    uploaded: Option<u64>,
    anon_uploaded: Option<u64>,
    listing: Option<(Listing, Option<u64>)>,
    fetched: Vec<(RunId, u64, Fetched)>,
    acked: Option<AckContents>,
    pruned: bool,
    /// What pruning learned about expired files (replaces the link's map).
    commits: Option<CommitFiles>,
    /// The upload was refused at the size cap.
    full: bool,
    error: Option<String>,
}

/// Everything a job needs, cloned out of the link.
struct DepotJob {
    space: SpaceId,
    generation: u64,
    client: DepotClient,
    run: RunId,
    device: Tag,
    prepare: bool,
    restore: bool,
    upload: Option<(u64, FrameFile)>,
    /// The anonymous writer's upload (run, seq, file).
    anon_upload: Option<(RunId, u64, FrameFile)>,
    previous: Listing,
    reuse_listing: bool,
    reader: Reader,
    ack: Option<AckContents>,
    max_bytes: u64,
    /// Where to report an upload the moment it lands (as
    /// [`Internal::DepotUploaded`]), so a send is confirmed without waiting for
    /// the rest of the job (listing, fetching, the ack, pruning).
    report: mpsc::Sender<Internal>,
    /// Who must read a file before it goes, the space's limits, and what
    /// earlier prunes learned. Used when a prune is due, or at once when the
    /// folder is full.
    prune: (BTreeSet<Tag>, PrunePolicy, CommitFiles),
    prune_due: bool,
}

impl DepotJob {
    /// Tell the loop that file `seq` landed. The job's own result follows on the
    /// same channel, so the loop always sees this first.
    async fn report_upload(&self, seq: u64) {
        let _ = self
            .report
            .send(Internal::DepotUploaded {
                space: self.space.clone(),
                generation: self.generation,
                seq,
            })
            .await;
    }

    async fn run(self) -> DepotJobResult {
        let mut out = DepotJobResult {
            space: self.space.clone(),
            generation: self.generation,
            prepared: false,
            restored: None,
            uploaded: None,
            anon_uploaded: None,
            listing: None,
            fetched: Vec::new(),
            acked: None,
            pruned: false,
            commits: None,
            full: false,
            error: None,
        };
        if let Err(e) = self.steps(&mut out).await {
            out.error = Some(e.to_string());
        }
        out
    }

    async fn steps(&self, out: &mut DepotJobResult) -> Result<(), DepotError> {
        if self.prepare {
            // Refuses a folder that holds anything Harmony did not put there.
            self.client.prepare(&self.run).await?;
            out.prepared = true;
        }
        if self.restore {
            let own = self.client.read_own_ack(&self.device).await?;
            out.restored = Some(own.map(|a| a.cursors).unwrap_or_default());
        }
        // A full folder stops our writes, not our reading and pruning.
        let mut full = None;
        if let Some((seq, file)) = &self.upload {
            let used = self.previous.total_bytes();
            match self
                .client
                .upload(&self.run, *seq, file, used, self.max_bytes)
                .await
            {
                Ok(()) => {
                    out.uploaded = Some(*seq);
                    self.report_upload(*seq).await;
                }
                Err(e @ DepotError::FolderFull { .. }) => {
                    out.full = true;
                    full = Some(e);
                }
                Err(e) => return Err(e),
            }
        }
        if let (None, Some((run, seq, file))) = (&full, &self.anon_upload) {
            let used = self.previous.total_bytes();
            match self
                .client
                .upload(run, *seq, file, used, self.max_bytes)
                .await
            {
                Ok(()) => out.anon_uploaded = Some(*seq),
                Err(e @ DepotError::FolderFull { .. }) => {
                    out.full = true;
                    full = Some(e);
                }
                Err(e) => return Err(e),
            }
        }
        let (mut listing, server_now) =
            self.client.list(&self.previous, self.reuse_listing).await?;
        let mut reader = self.reader.clone();
        if let Some(restored) = &out.restored {
            reader.restore(restored);
        }
        for (run, seq) in reader.wanted(&listing, DEPOT_FETCH_PER_JOB) {
            let fetched = self.client.fetch(&run, seq).await?;
            out.fetched.push((run, seq, fetched));
        }
        if let Some((cursors, media)) = &self.ack {
            self.client
                .write_ack(&AckFile {
                    device: self.device,
                    cursors: cursors.clone(),
                    media: media.clone(),
                    updated_ms: now_ms(),
                })
                .await?;
            out.acked = Some((cursors.clone(), media.clone()));
        }
        if let (true, Some(server_now)) = (self.prune_due || full.is_some(), server_now) {
            let (roster, policy, known) = &self.prune;
            let (done, commits) = self
                .client
                .prune_folder(
                    &listing,
                    roster,
                    self.run,
                    server_now,
                    *policy,
                    known,
                    DEPOT_INSPECT_PER_JOB,
                    depot_frame_is_commit,
                )
                .await?;
            if !done.is_empty() {
                tracing::debug!(space = ?self.space, files = done.files.len(), "relay: pruned");
            }
            listing.forget(&done);
            out.commits = Some(commits);
            out.pruned = true;
            // The folder was full: try the upload again now that there may be room.
            if let (Some(_), Some((seq, file))) = (&full, &self.upload) {
                match self
                    .client
                    .upload(&self.run, *seq, file, listing.total_bytes(), self.max_bytes)
                    .await
                {
                    Ok(()) => {
                        out.uploaded = Some(*seq);
                        out.full = false;
                        full = None;
                        self.report_upload(*seq).await;
                    }
                    Err(e @ DepotError::FolderFull { .. }) => full = Some(e),
                    Err(e) => return Err(e),
                }
            }
        }
        out.listing = Some((listing, server_now));
        match full {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

impl LoopState {
    /// Bring `space`'s depot link in line with its context: start, replace or drop
    /// it. Frames still queued for a replaced link carry over to the new one.
    pub(crate) fn sync_depot<S: RunnerStore>(&mut self, engine: &Engine<S>, space: &SpaceId) {
        // A direct conversation borrows the relay of a space the two people
        // share, under its own key (docs/direct-messages.md §5).
        let wanted = if engine.is_direct(space) {
            engine.direct_relay(space)
        } else {
            engine.space_context(space).and_then(|c| c.depot)
        };
        let current = self.depot.links.get(space).map(|l| l.config.clone());
        if wanted == current {
            return;
        }
        let old = self.depot.links.remove(space);
        let Some(config) = wanted else {
            if let Some(old) = old {
                self.fail_queued(space, old.outbox.into_iter().map(|q| q.origin), old.upload);
                let anon = old
                    .anon
                    .outbox
                    .into_iter()
                    .filter_map(|(_, sent)| sent)
                    .chain(old.anon.upload.into_iter().flat_map(|u| u.origins));
                self.fail_envelopes(anon.collect());
            }
            self.set_depot_status(space, DepotStatus::Off);
            return;
        };
        let Ok(Some(topic_key)) = engine.topic_key(space) else {
            tracing::warn!(space = ?space, "relay: no topic key for this space; not starting");
            return;
        };
        let (run, anon) = match (RunId::random(), AnonWriter::new()) {
            (Ok(run), Ok(anon)) => (run, anon),
            (Err(e), _) | (_, Err(e)) => {
                tracing::warn!(error = %e, "relay: could not mint a run id");
                return;
            }
        };
        let backend = match (self.depot.backends.0)(&config) {
            Ok(backend) => backend,
            Err(e) => {
                self.set_depot_status(
                    space,
                    DepotStatus::Failing {
                        error: e.to_string(),
                    },
                );
                return;
            }
        };
        let keys = DepotKeys::derive(&topic_key);
        let device = keys.device_tag(&engine.device_id());
        self.depot.generation += 1;
        let now = Instant::now();
        let mut link = DepotLink {
            run,
            anon,
            config,
            client: DepotClient::new(backend, keys),
            device,
            reader: Reader::new(run, device),
            generation: self.depot.generation,
            prepared: false,
            restored: false,
            outbox: VecDeque::new(),
            upload: None,
            next_seq: 1,
            listing: Listing::default(),
            busy: false,
            next_at: now,
            failures: 0,
            last_ok: None,
            polls: 0,
            acked: Vec::new(),
            last_ack: None,
            next_prune: now + DEPOT_FIRST_PRUNE,
            status: DepotStatus::Connecting,
            commits: BTreeMap::new(),
            full: false,
            media: super::depot_media::MediaLink::new(now),
            acked_media: Vec::new(),
            own_commits: Vec::new(),
        };
        if let Some(old) = old {
            link.media.carry_over(old.media);
            // New folder or login: keep what is queued (under a fresh run).
            link.outbox = old.outbox;
            link.anon.outbox = old.anon.outbox;
            if let Some(upload) = old.anon.upload {
                // The first frame of the file reports what the file reported.
                let mut origins = upload.origins.into_iter();
                let mut frames: Vec<(Vec<u8>, Option<Sent>)> = upload
                    .file
                    .frames
                    .into_iter()
                    .map(|frame| (frame, None))
                    .collect();
                if let Some(first) = frames.first_mut() {
                    first.1 = origins.next();
                }
                self.fail_envelopes(origins.collect());
                for frame in frames.into_iter().rev() {
                    link.anon.outbox.push_front(frame);
                }
            }
            if let Some(upload) = old.upload {
                for (mls, origin) in upload.file.frames.into_iter().zip(
                    upload
                        .origins
                        .into_iter()
                        .map(Some)
                        .chain(std::iter::repeat(None)),
                ) {
                    link.outbox.push_front(Queued { mls, origin });
                }
            }
        }
        self.depot.links.insert(space.clone(), link);
        self.set_depot_status(space, DepotStatus::Connecting);
    }

    /// Start or refresh the links of every active space (at loop start).
    pub(crate) fn sync_all_depots<S: RunnerStore>(&mut self, engine: &Engine<S>) {
        for space in engine.active_spaces() {
            self.sync_depot(engine, &space);
        }
    }

    /// The health of `space`'s relay.
    pub(crate) fn depot_status(&self, space: &SpaceId) -> DepotStatus {
        self.depot
            .links
            .get(space)
            .map_or(DepotStatus::Off, |l| l.status.clone())
    }

    /// Try `config` for `space` (detached; replies with a sentence on failure).
    pub(crate) fn do_test_depot<S: RunnerStore>(
        &mut self,
        engine: &Engine<S>,
        space: SpaceId,
        config: DepotConfig,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    ) {
        let topic_key = match engine.topic_key(&space) {
            Ok(Some(key)) => key,
            _ => {
                let _ = reply.send(Err("you are not a member of this space".into()));
                return;
            }
        };
        let backend = match config
            .validate()
            .map_err(|e| e.to_string())
            .and_then(|()| (self.depot.backends.0)(&config).map_err(|e| e.to_string()))
        {
            Ok(backend) => backend,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        let client = DepotClient::new(backend, DepotKeys::derive(&topic_key));
        self.tasks.spawn(async move {
            let _ = reply.send(client.probe().await.map_err(|e| e.to_string()));
        });
    }

    /// Tell the engine, per space, whether its relay folder sequences commits
    /// (docs/sync-model.md D2): while the relay works. A relay that fails hands
    /// commits back to the peers' rule, so a member is never stuck behind it.
    pub(crate) fn sync_commit_sequencers<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = Instant::now();
        let on: HashSet<SpaceId> = self
            .depot
            .links
            .iter()
            .filter(|(_, link)| link.healthy(now))
            .map(|(space, _)| space.clone())
            .collect();
        for space in self.depot.sequenced.difference(&on) {
            engine.set_commit_sequencer(space, false);
        }
        for space in on.difference(&self.depot.sequenced) {
            engine.set_commit_sequencer(space, true);
        }
        self.depot.sequenced = on;
    }

    /// Drop `space`'s link (we left it).
    pub(crate) fn forget_depot(&mut self, space: &SpaceId) {
        self.depot.links.remove(space);
    }

    /// The depot mode of `space`, if it has a depot.
    /// Whether `space`'s depot is configured but currently failing.
    pub(crate) fn depot_failing(&self, space: &SpaceId) -> bool {
        self.depot.links.get(space).is_some_and(DepotLink::failing)
    }

    pub(crate) fn depot_mode(&self, space: &SpaceId) -> Option<DepotMode> {
        self.depot.links.get(space).map(|l| l.config.mode)
    }

    /// Whether P2P catch-up for `space` can be skipped: Relay only, or the depot
    /// answered recently. Pokes the depot to poll now instead.
    pub(crate) fn depot_covers_catch_up(&mut self, space: &SpaceId) -> bool {
        let now = Instant::now();
        match self.depot.links.get_mut(space) {
            Some(link) => {
                link.next_at = link.next_at.min(now);
                (link.config.mode == DepotMode::DepotOnly && !link.failing()) || link.healthy(now)
            }
            None => false,
        }
    }

    /// Queue a direct-message envelope (`TAG_DIRECT ‖ envelope`) for `space`'s
    /// depot, under the link's anonymous writer. Returns `false` when the space
    /// has no depot.
    /// `sent` names the message whose outcome the upload reports.
    pub(crate) fn depot_enqueue_envelope(
        &mut self,
        space: &SpaceId,
        frame: &[u8],
        sent: Option<Sent>,
    ) -> bool {
        let Some(link) = self.depot.links.get_mut(space) else {
            return false;
        };
        link.anon.outbox.push_back((frame.to_vec(), sent));
        link.next_at = Instant::now();
        true
    }

    /// Queue one of our live frames (`TAG_LIVE ‖ mls`) for `space`'s depot.
    /// Returns `false` when the space has no depot.
    pub(crate) fn depot_enqueue(
        &mut self,
        space: &SpaceId,
        mls: &[u8],
        origin: Option<MessageId>,
    ) -> bool {
        let Some(link) = self.depot.links.get_mut(space) else {
            return false;
        };
        link.outbox.push_back(Queued {
            mls: mls.to_vec(),
            origin,
        });
        link.next_at = Instant::now();
        true
    }

    fn fail_envelopes(&mut self, sent: Vec<Sent>) {
        let events = sent
            .into_iter()
            .map(|(space, message)| EngineEvent::MessageSendFailed {
                space,
                message,
                reason: "the space's relay was removed before this was delivered".into(),
            })
            .collect();
        self.drain_events(events);
    }

    fn fail_queued(
        &mut self,
        space: &SpaceId,
        origins: impl Iterator<Item = Option<MessageId>>,
        upload: Option<Upload>,
    ) {
        let mut events = Vec::new();
        for message in origins
            .flatten()
            .chain(upload.into_iter().flat_map(|u| u.origins))
        {
            events.push(EngineEvent::MessageSendFailed {
                space: space.clone(),
                message,
                reason: "the space's relay was removed before this was delivered".into(),
            });
        }
        self.drain_events(events);
    }

    fn set_depot_status(&mut self, space: &SpaceId, status: DepotStatus) {
        if let Some(link) = self.depot.links.get_mut(space) {
            if link.status == status {
                return;
            }
            link.status = status.clone();
        }
        self.drain_events(vec![EngineEvent::DepotStatusChanged {
            space: space.clone(),
            status,
        }]);
    }

    /// Who must hold a file of `space`'s relay before it goes: every device in
    /// the roster, and ours.
    pub(crate) fn depot_roster<S: RunnerStore>(
        &self,
        engine: &Engine<S>,
        space: &SpaceId,
    ) -> BTreeSet<Tag> {
        let Some(link) = self.depot.links.get(space) else {
            return BTreeSet::new();
        };
        let keys = link.client.keys();
        engine
            .peer_devices(space)
            .into_iter()
            .map(|(d, _)| keys.device_tag(&d))
            .chain(std::iter::once(link.device))
            .collect()
    }

    /// Start a job for every link that is due and idle. Called every tick.
    pub(crate) fn pump_depots<S: RunnerStore>(&mut self, engine: &Engine<S>) {
        for space in std::mem::take(&mut self.depot.dirty) {
            self.sync_depot(engine, &space);
        }
        let now = Instant::now();
        let spaces: Vec<SpaceId> = self
            .depot
            .links
            .iter()
            .filter(|(_, l)| !l.busy && l.next_at <= now)
            .map(|(s, _)| s.clone())
            .collect();
        for space in spaces {
            let roster = self.depot_roster(engine, &space);
            let Some(link) = self.depot.links.get_mut(&space) else {
                continue;
            };
            // Fill the upload slot from the outbox (a failed upload is retried as is).
            if link.upload.is_none() && !link.outbox.is_empty() {
                let mut frames = Vec::new();
                let mut origins = Vec::new();
                let mut bytes = 0usize;
                while let Some(next) = link.outbox.front() {
                    if !frames.is_empty() && bytes + next.mls.len() > MAX_UPLOAD_BYTES {
                        break;
                    }
                    let Some(q) = link.outbox.pop_front() else {
                        break;
                    };
                    bytes += q.mls.len();
                    if depot_frame_is_commit(&q.mls) {
                        link.own_commits.push((link.next_seq, q.mls.clone()));
                        if link.own_commits.len() > MAX_OWN_COMMITS {
                            link.own_commits.remove(0);
                        }
                    }
                    frames.push(q.mls);
                    origins.extend(q.origin);
                }
                link.upload = Some(Upload {
                    seq: link.next_seq,
                    file: FrameFile {
                        writer: link.device,
                        frames,
                    },
                    origins,
                    reported_failed: false,
                });
                link.next_seq += 1;
            }
            if link.anon.upload.is_none() && !link.anon.outbox.is_empty() {
                let mut frames = Vec::new();
                let mut origins = Vec::new();
                let mut bytes = 0usize;
                while let Some((next, _)) = link.anon.outbox.front() {
                    if !frames.is_empty() && bytes + next.len() > MAX_UPLOAD_BYTES {
                        break;
                    }
                    let Some((frame, sent)) = link.anon.outbox.pop_front() else {
                        break;
                    };
                    bytes += frame.len();
                    frames.push(frame);
                    origins.extend(sent);
                }
                link.anon.upload = Some(AnonUpload {
                    seq: link.anon.next_seq,
                    file: FrameFile {
                        writer: link.anon.writer,
                        frames,
                    },
                    origins,
                    reported_failed: false,
                });
                link.anon.next_seq += 1;
            }
            let run = link.run;
            let ack_cursors = link.ack_cursors(run);
            let ack_due = (ack_cursors != link.acked || link.media.held != link.acked_media)
                && link
                    .last_ack
                    .is_none_or(|at| now.saturating_duration_since(at) >= DEPOT_ACK_INTERVAL);
            let prune_due = now >= link.next_prune || link.full;
            let prune = (
                roster,
                PrunePolicy {
                    retention_ms: u64::from(link.config.retention_days) * 24 * 60 * 60 * 1000,
                    max_bytes: link.config.max_bytes(),
                },
                if prune_due {
                    link.commits.clone()
                } else {
                    CommitFiles::new()
                },
            );
            link.polls = link.polls.wrapping_add(1);
            link.busy = true;
            let job = DepotJob {
                space: space.clone(),
                generation: link.generation,
                client: link.client.clone(),
                run,
                device: link.device,
                prepare: !link.prepared,
                restore: !link.restored,
                upload: link.upload.as_ref().map(|u| (u.seq, u.file.clone())),
                anon_upload: link
                    .anon
                    .upload
                    .as_ref()
                    .map(|u| (link.anon.run, u.seq, u.file.clone())),
                previous: link.listing.clone(),
                reuse_listing: link.polls % DEPOT_FULL_LIST_EVERY != 0,
                reader: link.reader.clone(),
                ack: ack_due.then(|| (ack_cursors, link.media.held.clone())),
                max_bytes: link.config.max_bytes(),
                report: self.internal_tx.clone(),
                prune,
                prune_due,
            };
            let internal = self.internal_tx.clone();
            self.tasks.spawn(async move {
                let result = job.run().await;
                let _ = internal.send(Internal::DepotDone(Box::new(result))).await;
            });
        }
    }

    /// A running job's upload landed: confirm its sends now, before the job
    /// goes on to list, fetch, ack and prune (which can take a while on a slow
    /// server, and is not needed for the message to be delivered).
    pub(crate) fn on_depot_uploaded(&mut self, space: SpaceId, generation: u64, seq: u64) {
        let sent = match self.depot.links.get_mut(&space) {
            Some(link) if link.generation == generation => link.take_upload(seq),
            _ => return,
        };
        let events = sent_events(&space, sent);
        self.drain_events(events);
    }

    /// A job finished: apply what it fetched, move the cursors, report sends.
    pub(crate) async fn on_depot_done<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        result: Box<DepotJobResult>,
    ) {
        let space = result.space.clone();
        let now = Instant::now();
        let mut sent = Vec::new();
        let mut failed = Vec::new();
        let mut envelopes_sent: Vec<Sent> = Vec::new();
        let mut envelopes_failed: Vec<Sent> = Vec::new();
        {
            let Some(link) = self.depot.links.get_mut(&space) else {
                return;
            };
            if link.generation != result.generation {
                return; // the config changed meanwhile
            }
            link.busy = false;
            link.prepared |= result.prepared;
            if let Some(cursors) = &result.restored {
                link.reader.restore(cursors);
                link.restored = true;
                link.acked = link.reader.cursors();
            }
            if let Some(seq) = result.anon_uploaded {
                if link.anon.upload.as_ref().is_some_and(|u| u.seq == seq) {
                    if let Some(upload) = link.anon.upload.take() {
                        envelopes_sent = upload.origins;
                    }
                }
            } else if result.error.is_some() {
                if let Some(upload) = link.anon.upload.as_mut() {
                    if !upload.reported_failed {
                        upload.reported_failed = true;
                        envelopes_failed = upload.origins.clone();
                    }
                }
            }
            if let Some(seq) = result.uploaded {
                // Normally already confirmed by `on_depot_uploaded`.
                sent = link.take_upload(seq);
            } else if result.error.is_some() {
                if let Some(upload) = link.upload.as_mut() {
                    if !upload.reported_failed {
                        upload.reported_failed = true;
                        failed = upload.origins.clone();
                    }
                }
            }
            if let Some((acked, media)) = &result.acked {
                link.acked = acked.clone();
                link.acked_media = media.clone();
                link.last_ack = Some(now);
            }
            if result.pruned {
                link.next_prune = now + DEPOT_PRUNE_INTERVAL;
            }
            if let Some(commits) = result.commits.clone() {
                link.commits = commits;
            }
            link.full = result.full;
        }
        // Sends: with a depot, the upload is the delivery confirmation.
        let mut events = sent_events(&space, sent);
        let reason = if result.full {
            "the relay folder is full; it keeps trying as space frees up"
        } else {
            "couldn't reach the relay yet; it keeps trying"
        };
        events.extend(
            failed
                .into_iter()
                .map(|message| EngineEvent::MessageSendFailed {
                    space: space.clone(),
                    message,
                    reason: reason.into(),
                }),
        );
        // A conversation's envelope: its outcome belongs to the conversation.
        events.extend(
            envelopes_sent
                .into_iter()
                .map(|(space, message)| EngineEvent::MessageSent { space, message }),
        );
        events.extend(envelopes_failed.into_iter().map(|(space, message)| {
            EngineEvent::MessageSendFailed {
                space,
                message,
                reason: reason.into(),
            }
        }));
        self.drain_events(events);

        if let Some((listing, server_now)) = result.listing {
            let step = self.apply_depot_fetch(engine, &space, listing, server_now, result.fetched);
            if let Some(step) = step {
                self.drain(step).await;
            }
        }

        let status = match &result.error {
            None => DepotStatus::Ok,
            Some(error) => DepotStatus::Failing {
                error: error.clone(),
            },
        };
        if let Some(link) = self.depot.links.get_mut(&space) {
            match &result.error {
                None => {
                    link.failures = 0;
                    link.last_ok = Some(now);
                    // More to do at once: queued frames, or a full fetch page.
                    let more = !link.outbox.is_empty()
                        || link.upload.is_some()
                        || !link.reader.wanted(&link.listing, 1).is_empty();
                    // Frames held for a commit's window, or our own commit
                    // waiting for the folder's verdict (D2): look again soon.
                    let wait = if link.reader.has_held() || !link.own_commits.is_empty() {
                        link.interval().min(DEPOT_POLL_ONLY)
                    } else {
                        link.interval()
                    };
                    link.next_at = if more { now } else { now + wait };
                }
                Some(error) => {
                    link.failures = link.failures.saturating_add(1);
                    let backoff = link
                        .interval()
                        .min(DEPOT_POLL_ONLY)
                        .saturating_mul(1u32 << link.failures.min(6))
                        .min(DEPOT_MAX_BACKOFF);
                    link.next_at = now + backoff;
                    tracing::debug!(space = ?space, error = %error, "relay: exchange failed");
                }
            }
        }
        self.set_depot_status(&space, status);
    }

    /// Feed fetched files to the engine and move the cursors.
    fn apply_depot_fetch<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
        listing: Listing,
        server_now: Option<u64>,
        fetched: Vec<(RunId, u64, Fetched)>,
    ) -> Option<EngineStep> {
        let link = self.depot.links.get_mut(space)?;
        let local_now = now_ms();
        let server_now = server_now.unwrap_or(local_now);
        for (run, seq, file) in fetched {
            let stored = listing
                .runs
                .get(&run)
                .and_then(|r| r.files.get(&seq))
                .and_then(|f| f.modified_ms)
                .unwrap_or(server_now);
            match file {
                Fetched::File(file) => {
                    link.reader
                        .admit(run, seq, stored, Some(file.writer), Some(file.frames))
                }
                Fetched::Missing | Fetched::Unreadable => {
                    link.reader.admit(run, seq, stored, None, None)
                }
            }
        }
        let offered = link.reader.offer();
        // Our own commits, as the folder stored them, while it sequences (D2).
        let own: Vec<(u64, DepotFrame)> = if engine.commit_sequencer(space) {
            link.own_commits
                .iter()
                .filter_map(|(seq, mls)| {
                    let stored = listing.runs.get(&link.run)?.files.get(seq)?.modified_ms?;
                    Some((
                        *seq,
                        DepotFrame {
                            mls: mls.clone(),
                            stored_ms: stored,
                        },
                    ))
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut step: Option<EngineStep> = None;
        if !offered.is_empty() || !own.is_empty() {
            let mut frames: Vec<DepotFrame> = offered
                .iter()
                .map(|(_, mls, stored_ms)| DepotFrame {
                    mls: mls.to_vec(),
                    stored_ms: *stored_ms,
                })
                .collect();
            frames.extend(own.iter().map(|(_, f)| f.clone()));
            let keys: Vec<_> = offered.iter().map(|(k, _, _)| *k).collect();
            let offered_count = keys.len();
            match engine.apply_depot_frames(space, &frames, server_now, local_now) {
                Ok(applied) => {
                    let done_own: Vec<u64> = own
                        .iter()
                        .zip(applied.settled.iter().skip(offered_count))
                        .filter_map(|((seq, _), done)| done.then_some(*seq))
                        .collect();
                    link.own_commits.retain(|(seq, _)| !done_own.contains(seq));
                    let settled: Vec<_> = keys
                        .into_iter()
                        .zip(applied.settled)
                        .filter_map(|(k, done)| done.then_some(k))
                        .collect();
                    link.reader.settle(settled);
                    step = Some(applied.step);
                }
                Err(e) => {
                    tracing::warn!(error = %e, space = ?space, "relay: applying frames failed")
                }
            }
        }
        link.reader.advance(&listing);
        link.listing = listing;
        // A post with a file arrived through the relay: its sender may well be
        // offline, so look in the file buffer now rather than at the next poll.
        let has_file = step.as_ref().is_some_and(|step| {
            step.events.iter().any(|event| {
                matches!(event, EngineEvent::MessageReceived(m) if !m.content.file_refs().is_empty())
            })
        });
        if has_file {
            link.media.poke();
        }
        step
    }
}
