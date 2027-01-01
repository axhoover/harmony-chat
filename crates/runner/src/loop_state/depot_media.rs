//! Files through the relay (`docs/relay.md` §9, `harmony_depot::media`).
//!
//! Per space link, a [`MediaLink`] keeps a queue of OUR files to put in the
//! relay's file buffer and the buffer's last listing. One media JOB at a time
//! runs detached, apart from the message job (a 100 MB upload must never hold up
//! messages): list the buffer, upload one queued file (evicting the OLDEST files
//! when it does not fit the budget), work out which buffered files this device
//! holds (they go into our ack file, and a file every device holds is deleted),
//! download one buffered file a live message of the space references and we do
//! not hold yet, and now and then prune.
//!
//! A download is checked against the referencing message's `FileRef`: its size
//! bounds what is read and its BLAKE3 hash must match, so a former member who
//! still has the seal key cannot slip in other bytes. A file that fails the
//! check is deleted from the buffer and not tried again for a while; the
//! sender's direct (peer-to-peer) copy still works.

use harmony_depot::{
    make_room, media_chunk_count, media_chunk_len, media_stored_bytes, plan_media, DepotClient,
    DepotError, MediaListing, MediaManifest, MediaPolicy, Tag, MEDIA_CHUNK_BYTES,
};

use super::depot::DepotLink;
use super::*;

/// Media poll interval with peers too.
pub(crate) const MEDIA_POLL: Duration = Duration::from_secs(60);
/// Media poll interval in Relay only mode.
pub(crate) const MEDIA_POLL_ONLY: Duration = Duration::from_secs(20);
/// How often a member prunes the file buffer (and at once when an upload needs room).
pub(crate) const MEDIA_PRUNE_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// How long a buffered file that failed its check is left alone.
pub(crate) const MEDIA_BAD_RETRY: Duration = Duration::from_secs(60 * 60);
/// Longest wait between attempts while the buffer is failing.
pub(crate) const MEDIA_MAX_BACKOFF: Duration = Duration::from_secs(600);

/// One space's file buffer state.
pub(crate) struct MediaLink {
    /// Our files waiting to go up, oldest first.
    uploads: VecDeque<FileRef>,
    /// Files someone asked to open: downloaded before the rest.
    priority: BTreeSet<[u8; 32]>,
    /// The buffer as last listed.
    pub(crate) listing: MediaListing,
    /// The buffered files this device holds (for our ack), sorted.
    pub(crate) held: Vec<Tag>,
    /// Files that failed their check, and when.
    bad: HashMap<Tag, Instant>,
    busy: bool,
    next_at: Instant,
    next_prune: Instant,
    failures: u32,
}

impl MediaLink {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            uploads: VecDeque::new(),
            priority: BTreeSet::new(),
            listing: MediaListing::default(),
            held: Vec::new(),
            bad: HashMap::new(),
            busy: false,
            next_at: now,
            next_prune: now + super::depot::DEPOT_FIRST_PRUNE,
            failures: 0,
        }
    }

    /// Look at the buffer at the next tick.
    pub(crate) fn poke(&mut self) {
        self.next_at = self.next_at.min(Instant::now());
    }

    /// Carry what is queued over to a replaced link.
    pub(crate) fn carry_over(&mut self, old: MediaLink) {
        self.uploads = old.uploads;
        self.priority = old.priority;
    }
}

/// What a media job reports back.
pub(crate) struct MediaJobResult {
    space: SpaceId,
    generation: u64,
    /// The queued file at the front was dealt with (uploaded, already there,
    /// too big for the budget, or no longer held).
    upload_done: Option<[u8; 32]>,
    listing: Option<MediaListing>,
    held: Option<Vec<Tag>>,
    /// A download that failed its check (or could not finish), and whether the
    /// file is bad (tampered or damaged) rather than just gone.
    download_failed: Option<(Tag, [u8; 32], bool)>,
    /// Files we downloaded (sent to the loop as `FileFetched` already).
    downloaded: Vec<[u8; 32]>,
    pruned: bool,
    error: Option<String>,
}

/// Everything a media job needs, cloned out of the link.
struct MediaJob {
    space: SpaceId,
    generation: u64,
    client: DepotClient,
    transport: Arc<IrohTransport>,
    internal: mpsc::Sender<Internal>,
    upload: Option<FileRef>,
    /// Every file a live message of the space references: tag → hash.
    known: BTreeMap<Tag, [u8; 32]>,
    priority: BTreeSet<[u8; 32]>,
    bad: BTreeSet<Tag>,
    policy: MediaPolicy,
    /// Who must hold a file before it goes, when a prune is due.
    prune: Option<BTreeSet<Tag>>,
}

impl MediaJob {
    async fn run(self) -> MediaJobResult {
        let mut out = MediaJobResult {
            space: self.space.clone(),
            generation: self.generation,
            upload_done: None,
            listing: None,
            held: None,
            download_failed: None,
            downloaded: Vec::new(),
            pruned: false,
            error: None,
        };
        if let Err(e) = self.steps(&mut out).await {
            out.error = Some(e.to_string());
        }
        out
    }

    async fn steps(&self, out: &mut MediaJobResult) -> Result<(), DepotError> {
        let (mut listing, mut server_now) = self.client.list_media().await?;
        if let Some(file) = &self.upload {
            if self.upload_file(file, &mut listing).await? {
                // Changed: list again (sizes and times as the server has them).
                (listing, server_now) = self.client.list_media().await?;
            }
            out.upload_done = Some(file.hash);
        }
        // What we hold.
        let mut held = Vec::new();
        for (tag, entry) in &listing.files {
            if let Some(hash) = self.known.get(tag) {
                if entry.manifest.is_some() && self.transport.has_blob(*hash).await {
                    held.push(*tag);
                }
            }
        }
        // One download: a file someone asked for first, then the oldest.
        let mut wanted: Vec<(bool, u64, Tag, [u8; 32])> = listing
            .files
            .iter()
            .filter(|(tag, e)| {
                e.manifest.is_some() && !held.contains(tag) && !self.bad.contains(tag)
            })
            .filter_map(|(tag, entry)| {
                let hash = self.known.get(tag)?;
                Some((
                    !self.priority.contains(hash),
                    entry.stored_ms().unwrap_or(0),
                    *tag,
                    *hash,
                ))
            })
            .collect();
        wanted.sort();
        if let Some((_, _, tag, hash)) = wanted.first().copied() {
            let entry = listing.files.get(&tag).cloned().unwrap_or_default();
            match self.download(&tag, &entry, hash).await {
                Ok(()) => {
                    held.push(tag);
                    out.downloaded.push(hash);
                    let _ = self.internal.send(Internal::FileFetched { hash }).await;
                }
                Err(Download::Gone) => out.download_failed = Some((tag, hash, false)),
                Err(Download::Bad) => {
                    tracing::warn!(space = ?self.space, "relay: a buffered file failed its check; deleting it");
                    if let Some(entry) = listing.files.remove(&tag) {
                        self.client.delete_media(&tag, &entry).await?;
                    }
                    out.download_failed = Some((tag, hash, true));
                }
                Err(Download::Depot(e)) => return Err(e),
            }
        }
        held.sort();
        out.held = Some(held.clone());
        if let (Some(roster), Some(server_now)) = (&self.prune, server_now) {
            let acks = self.client.read_acks().await?;
            let plan = plan_media(
                &listing,
                &acks,
                roster,
                server_now,
                self.policy,
                &BTreeSet::new(),
            );
            if !plan.is_empty() {
                let done = self.client.prune_media(&listing, &plan).await?;
                tracing::debug!(space = ?self.space, files = done, "relay: pruned buffered files");
                listing.forget(&plan);
            }
            out.pruned = true;
        }
        out.listing = Some(listing);
        Ok(())
    }

    /// Put one of our files in the buffer, evicting the oldest files to fit.
    /// Chunks already there (an upload cut short) are not sent again. Returns
    /// whether anything changed.
    async fn upload_file(
        &self,
        file: &FileRef,
        listing: &mut MediaListing,
    ) -> Result<bool, DepotError> {
        let keys = self.client.keys();
        let tag = keys.media_tag(&file.hash);
        if listing
            .files
            .get(&tag)
            .is_some_and(|e| e.is_complete(file.size))
        {
            return Ok(false);
        }
        let keep: BTreeSet<Tag> = [tag].into();
        let need = media_stored_bytes(file.size).saturating_sub(
            listing
                .files
                .get(&tag)
                .map_or(0, harmony_depot::MediaEntry::bytes),
        );
        let Some(evict) = make_room(listing, need, self.policy.budget_bytes, &keep) else {
            tracing::debug!(space = ?self.space, "relay: a file does not fit the file buffer; peers only");
            return Ok(false);
        };
        let plan = harmony_depot::MediaPlan {
            evict,
            junk: Vec::new(),
        };
        self.client.prune_media(listing, &plan).await?;
        listing.forget(&plan);
        let present = listing.files.get(&tag).cloned().unwrap_or_default();
        for idx in 0..media_chunk_count(file.size) {
            let len = media_chunk_len(file.size, idx);
            let stored = len + harmony_depot::media::SEAL_OVERHEAD;
            if present
                .chunks
                .get(&idx)
                .is_some_and(|c| c.size == Some(stored))
            {
                continue;
            }
            let offset = idx * MEDIA_CHUNK_BYTES as u64;
            let bytes = match self.transport.read_blob_range(file.hash, offset, len).await {
                Ok(Some(bytes)) if bytes.len() as u64 == len => bytes,
                // We no longer hold it (expired, or never completed): nothing to send.
                Ok(_) => return Ok(true),
                Err(e) => return Err(DepotError::Codec(e.to_string())),
            };
            self.client.upload_media_chunk(&tag, idx, &bytes).await?;
        }
        self.client
            .upload_media_manifest(&MediaManifest {
                hash: file.hash,
                size: file.size,
            })
            .await?;
        Ok(true)
    }

    /// Download one buffered file into the blob store, chunk by chunk (never
    /// the whole file in memory), and keep it only if its hash is `hash`. The
    /// manifest's size only bounds the work (at most the largest file anyone
    /// may send); the hash decides.
    async fn download(
        &self,
        tag: &Tag,
        entry: &harmony_depot::MediaEntry,
        hash: [u8; 32],
    ) -> Result<(), Download> {
        let size = match self.client.fetch_media_manifest(tag).await {
            Ok(Some(m))
                if m.hash == hash && m.size > 0 && m.size <= harmony_core_types::MAX_FILE_BYTES =>
            {
                m.size
            }
            Ok(Some(_)) | Err(DepotError::Open) => return Err(Download::Bad),
            Ok(None) => return Err(Download::Gone),
            Err(e) => return Err(Download::Depot(e)),
        };
        // The manifest goes up last and is deleted first: a whole file has
        // every chunk.
        if !entry.is_complete(size) {
            return Err(Download::Bad);
        }
        let (tx, rx) = mpsc::channel::<Vec<u8>>(2);
        let import = self.transport.import_blob_stream(rx);
        let feed = async move {
            let mut received = 0u64;
            for idx in 0..media_chunk_count(size) {
                let chunk = match self.client.fetch_media_chunk(tag, idx).await {
                    Ok(Some(chunk)) => chunk,
                    Ok(None) => return Err(Download::Gone),
                    Err(DepotError::Open) => return Err(Download::Bad),
                    Err(e) => return Err(Download::Depot(e)),
                };
                if chunk.len() as u64 != media_chunk_len(size, idx) {
                    return Err(Download::Bad);
                }
                received += chunk.len() as u64;
                if tx.send(chunk).await.is_err() {
                    // The import stopped on our side: not the file's fault.
                    return Err(Download::Depot(DepotError::Codec(
                        "the local file store stopped the import".into(),
                    )));
                }
                let _ = self.internal.try_send(Internal::FileProgress {
                    hash,
                    received,
                    total: size,
                });
            }
            Ok(())
        };
        let (imported, fed) = tokio::join!(import, feed);
        fed?;
        match imported {
            Ok(got) if got == hash => {
                // Kept from this moment, not from when the loop hears of it (L21).
                self.transport.protect_blob(hash);
                Ok(())
            }
            // Bytes that are not the file: the blob stays unprotected and the
            // store's GC reclaims it.
            Ok(_) => Err(Download::Bad),
            Err(e) => Err(Download::Depot(DepotError::Codec(e.to_string()))),
        }
    }
}

enum Download {
    /// Deleted from the buffer meanwhile.
    Gone,
    /// Tampered with or damaged.
    Bad,
    Depot(DepotError),
}

impl LoopState {
    /// Queue one of our files for `space`'s file buffer, if its relay takes
    /// files of this size.
    pub(crate) fn depot_media_upload(&mut self, space: &SpaceId, file: &FileRef) {
        if let Some(link) = self.depot.links.get_mut(space) {
            if link.config.carries_file(file.size)
                && !link.media.uploads.iter().any(|f| f.hash == file.hash)
            {
                link.media.uploads.push_back(file.clone());
                link.media.next_at = Instant::now();
            }
        }
    }

    /// Someone asked to open `file`: if `space`'s buffer holds it, download it
    /// from there first and return `true`.
    pub(crate) fn depot_media_want(&mut self, space: &SpaceId, file: &FileRef) -> bool {
        let Some(link) = self.depot.links.get_mut(space) else {
            return false;
        };
        let tag = link.client.keys().media_tag(&file.hash);
        let buffered = link
            .media
            .listing
            .files
            .get(&tag)
            .is_some_and(|e| e.is_complete(file.size) && !link.media.bad.contains_key(&tag));
        if buffered {
            link.media.priority.insert(file.hash);
            link.media.next_at = Instant::now();
        }
        buffered
    }

    /// Start a media job for every link whose buffer is on, due and idle.
    pub(crate) fn pump_depot_media<S: RunnerStore>(&mut self, engine: &Engine<S>) {
        let now = Instant::now();
        let spaces: Vec<SpaceId> = self
            .depot
            .links
            .iter()
            .filter(|(_, l)| {
                l.config.media_mb > 0 && l.ready() && !l.media.busy && l.media.next_at <= now
            })
            .map(|(s, _)| s.clone())
            .collect();
        for space in spaces {
            let roster = self.depot_roster(engine, &space);
            let mut hashes = engine.space_blob_hashes(&space);
            // Members' profile pictures travel through the buffer too (R19): a
            // picture is wanted because a member's record names it.
            for hash in engine.member_avatar_hashes(&space) {
                if !hashes.contains(&hash) {
                    hashes.push(hash);
                }
            }
            let Some(link) = self.depot.links.get_mut(&space) else {
                continue;
            };
            link.media
                .bad
                .retain(|_, at| now.saturating_duration_since(*at) < MEDIA_BAD_RETRY);
            let keys = link.client.keys().clone();
            // Only a file a live message of the space references is ever
            // downloaded, and only kept if its bytes hash to that reference.
            let known: BTreeMap<Tag, [u8; 32]> = hashes
                .into_iter()
                .map(|hash| (keys.media_tag(&hash), hash))
                .collect();
            let prune_due = now >= link.media.next_prune;
            link.media.busy = true;
            let job = MediaJob {
                space: space.clone(),
                generation: link.generation(),
                client: link.client.clone(),
                transport: Arc::clone(&self.transport),
                internal: self.internal_tx.clone(),
                upload: link.media.uploads.front().cloned(),
                known,
                priority: link.media.priority.clone(),
                bad: link.media.bad.keys().copied().collect(),
                policy: MediaPolicy {
                    retention_ms: u64::from(link.config.retention_days) * 24 * 60 * 60 * 1000,
                    budget_bytes: link.config.media_bytes(),
                },
                prune: prune_due.then_some(roster),
            };
            let internal = self.internal_tx.clone();
            self.tasks.spawn(async move {
                let result = job.run().await;
                let _ = internal
                    .send(Internal::DepotMediaDone(Box::new(result)))
                    .await;
            });
        }
    }

    /// A media job finished.
    pub(crate) fn on_depot_media_done(&mut self, result: Box<MediaJobResult>) {
        let now = Instant::now();
        let mut failed = Vec::new();
        {
            let Some(link) = self.depot.links.get_mut(&result.space) else {
                return;
            };
            if link.generation() != result.generation {
                return;
            }
            let poll = media_interval(link);
            let media = &mut link.media;
            media.busy = false;
            if let Some(hash) = result.upload_done {
                if media.uploads.front().is_some_and(|f| f.hash == hash) {
                    media.uploads.pop_front();
                }
            }
            if let Some(listing) = result.listing {
                media.listing = listing;
            }
            if let Some(held) = result.held {
                media.held = held;
            }
            for hash in &result.downloaded {
                media.priority.remove(hash);
            }
            if let Some((tag, hash, bad)) = result.download_failed {
                // Left alone for a while either way (a file being deleted
                // must not be tried again at once).
                media.bad.insert(tag, now);
                if bad {
                    media.listing.files.remove(&tag);
                }
                // Someone was waiting for it: say so (the sender's direct copy
                // may still come).
                if media.priority.remove(&hash) {
                    failed.push(hash);
                }
            }
            if result.pruned {
                media.next_prune = now + MEDIA_PRUNE_INTERVAL;
            }
            match &result.error {
                None => {
                    media.failures = 0;
                    let more = !media.uploads.is_empty() || !result.downloaded.is_empty();
                    media.next_at = if more { now } else { now + poll };
                }
                Some(error) => {
                    media.failures = media.failures.saturating_add(1);
                    media.next_at = now
                        + poll
                            .saturating_mul(1u32 << media.failures.min(4))
                            .min(MEDIA_MAX_BACKOFF);
                    tracing::debug!(space = ?result.space, error = %error, "relay: file buffer exchange failed");
                    // A click must not hang on a buffer that is down.
                    failed.extend(std::mem::take(&mut media.priority));
                }
            }
        }
        for hash in failed {
            let internal = self.internal_tx.clone();
            self.tasks.spawn(async move {
                let _ = internal
                    .send(Internal::FileFetchFailed {
                        hash,
                        reason: "the relay could not provide this file; it comes from the sender when they are online".into(),
                    })
                    .await;
            });
        }
    }
}

fn media_interval(link: &DepotLink) -> Duration {
    match link.config.mode {
        harmony_core_types::DepotMode::DepotOnly => MEDIA_POLL_ONLY,
        harmony_core_types::DepotMode::DepotAndPeers => MEDIA_POLL,
    }
}
