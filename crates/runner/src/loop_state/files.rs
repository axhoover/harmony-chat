//! Files and custom emoji: sending, on-demand and automatic fetches with progress, and the blob GC keep-set.

use super::*;

/// The largest image a catch-up batch fetches without a click (see
/// [`LoopState::auto_fetch_files`]): a phone photo, not a poster-sized scan.
pub(crate) const CATCH_UP_AUTO_FETCH_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// How the messages handed to [`LoopState::auto_fetch_files`] arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arrival {
    /// Live, as it was sent: the sender is online now, so every file is pulled.
    Live,
    /// Replayed by catch-up after we were away: only images up to
    /// [`CATCH_UP_AUTO_FETCH_MAX_BYTES`] are pulled.
    CatchUp,
}

impl Arrival {
    /// Whether a file that arrived this way is fetched without a click.
    pub(crate) fn auto_fetches(self, file: &FileRef) -> bool {
        match self {
            Arrival::Live => true,
            Arrival::CatchUp => file.is_image() && file.size <= CATCH_UP_AUTO_FETCH_MAX_BYTES,
        }
    }
}

/// Rate-limits one fetch's progress reports (DEFERRED.md #24): the first report, the
/// final one (`received >= total`), and otherwise at most one per `interval`. Pure
/// apart from the caller-supplied `now`, so it is unit-tested deterministically.
pub(crate) struct ProgressThrottle {
    pub(crate) interval: Duration,
    pub(crate) last: Option<Instant>,
}

impl ProgressThrottle {
    pub(crate) fn new(interval: Duration) -> Self {
        Self {
            interval,
            last: None,
        }
    }

    /// Whether a report of `received` of `total` bytes at `now` should go out. Records
    /// `now` as the last report time when it returns `true`.
    pub(crate) fn should_report(&mut self, now: Instant, received: u64, total: u64) -> bool {
        let due = received >= total
            || self
                .last
                .is_none_or(|last| now.saturating_duration_since(last) >= self.interval);
        if due {
            self.last = Some(now);
        }
        due
    }
}

/// Fetch one file blob into the local store (DEFERRED.md #24), reporting throttled
/// progress as [`Internal::FileProgress`] and giving up when the transfer makes NO
/// progress for [`FILE_FETCH_TIMEOUT`] (a stall bound, not a total bound, so a large
/// file on a slow link still finishes). Returns the outcome to feed back to the loop.
/// Progress is sent with `try_send`: a report dropped on a full space only costs a
/// UI tick, never the fetch.
pub(crate) async fn fetch_file_with_progress(
    transport: &IrohTransport,
    addr: &PeerAddr,
    file: &FileRef,
    internal: &mpsc::Sender<Internal>,
) -> Internal {
    let hash = file.hash;
    let total = file.size;
    let start = Instant::now();
    let elapsed_ms =
        |at: Instant| u64::try_from(at.duration_since(start).as_millis()).unwrap_or(u64::MAX);
    // Milliseconds since `start` of the last progress report from the transport.
    let last_progress_ms = std::sync::atomic::AtomicU64::new(0);
    let mut throttle = ProgressThrottle::new(FILE_PROGRESS_INTERVAL);
    let fetch = transport.fetch_file(addr, hash, total, |received| {
        let now = Instant::now();
        last_progress_ms.store(elapsed_ms(now), Ordering::Relaxed);
        if throttle.should_report(now, received, total) {
            let _ = internal.try_send(Internal::FileProgress {
                hash,
                received,
                total,
            });
        }
    });
    let stall_ms = u64::try_from(FILE_FETCH_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
    let stalled = async {
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            tick.tick().await;
            let idle =
                elapsed_ms(Instant::now()).saturating_sub(last_progress_ms.load(Ordering::Relaxed));
            if idle >= stall_ms {
                return last_progress_ms.load(Ordering::Relaxed) == 0;
            }
        }
    };
    tokio::select! {
        result = fetch => match result {
            Ok(()) => Internal::FileFetched { hash },
            Err(e) => Internal::FileFetchFailed {
                hash,
                reason: e.to_string(),
            },
        },
        never_started = stalled => Internal::FileFetchFailed {
            hash,
            reason: if never_started {
                "timed out (sender may be offline)".to_string()
            } else {
                "the download stalled".to_string()
            },
        },
    }
}

impl LoopState {
    /// Upload a custom emoji (DEFERRED.md #90): validate the name and image BEFORE
    /// serving anything, serve (and pin) the image as a blob, then send the
    /// [`Content::Emoji`] add carrying only its [`FileRef`]. Blob work happens here (the
    /// impure shell); the engine only ever sees the metadata.
    pub(crate) async fn do_add_custom_emoji<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        name: String,
        file: RawFile,
    ) -> Result<(), RunnerError> {
        let mime = mime_for_name(&file.name);
        let size = file.bytes.len() as u64;
        // Validate name, type and size BEFORE serving, so an invalid emoji never
        // lands in the blob store. The real hash is filled in once served.
        let provisional = FileRef {
            hash: [0; 32],
            size,
            name: file.name.clone(),
            mime: mime.clone(),
        };
        harmony_core_types::validate_custom_emoji(&name, &provisional).map_err(|e| {
            RunnerError::Engine(harmony_engine::EngineError::InvalidContent(e.into()))
        })?;
        let hash = self.transport.serve_blob(file.bytes).await?;
        // Protect the just-served image before the next GC could sweep it (the
        // periodic full refresh drops it again if the send never lands).
        self.transport.protect_blob(hash);
        let image = FileRef {
            hash,
            size,
            name: file.name,
            mime,
        };
        let add = Content::Emoji(EmojiChange {
            name,
            image: image.clone(),
            op: ReactionOp::Add,
        });
        let step = engine
            .send_op(&space, add, None, now_ms())
            .map_err(RunnerError::Engine)?;
        self.drain(step).await;
        // Members who are offline get the image from the relay's file buffer.
        self.depot_media_upload(&space, &image);
        Ok(())
    }

    /// Serve a staged file as a (pinned, durable) blob, then send a post attaching
    /// only its [`FileRef`]. Blob work happens HERE (the impure
    /// shell); the engine only ever sees the metadata. The size cap is checked up
    /// front so we never serve an oversize blob.
    pub(crate) async fn do_send_file<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        channel: ChannelId,
        file: RawFile,
        lifetime_ms: Option<u64>,
    ) -> Result<(), RunnerError> {
        let size = file.bytes.len() as u64;
        if size == 0 || size > harmony_core_types::MAX_FILE_BYTES {
            return Err(RunnerError::File(format!(
                "file is {size} bytes (must be 1..={})",
                harmony_core_types::MAX_FILE_BYTES
            )));
        }
        let mime = mime_for_name(&file.name);
        // Serve (and pin) the bytes; the engine only ever sees the resulting ref.
        let hash = self.transport.serve_blob(file.bytes).await?;
        // Protect the just-served blob before the next GC could sweep it (the
        // periodic full refresh drops it again if the send never lands).
        self.transport.protect_blob(hash);
        let file_ref = FileRef {
            hash,
            size,
            name: file.name,
            mime,
        };
        let now = now_ms();
        let post = Content::Post(Post::file(file_ref.clone()).in_channel(channel));
        match engine.send_op(&space, post, lifetime_ms, now) {
            Ok(step) => {
                // A sent file announces our liveness too (defers the next beat).
                self.signals.last_self_msg_ms.insert(space.clone(), now);
                self.drain(step).await;
                // Members who are offline get it from the relay's file buffer
                // (docs/relay.md §9), if the space has one that takes its size.
                self.depot_media_upload(&space, &file_ref);
                Ok(())
            }
            Err(e) => Err(RunnerError::Engine(e)),
        }
    }

    /// Click-to-fetch the bytes of the file attached to `message`: from the space
    /// relay's file buffer if it holds them (`depot_media`, the sender may be
    /// offline), else resolve a provider from the message AUTHOR's shared-space
    /// membership (the author serves the blob) and ask the engine to emit the
    /// fetch. A no-op if the message is unknown, already held, or no provider is
    /// reachable.
    pub(crate) async fn do_fetch_file<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        message: MessageId,
    ) -> Result<(), RunnerError> {
        let Some(stored) = engine.message(&space, &message)? else {
            return Ok(());
        };
        // Buffered at the relay: take it from there (the sender may be offline).
        let files = stored.content.file_refs();
        if !files.is_empty() && files.iter().all(|file| self.depot_media_want(&space, file)) {
            return Ok(());
        }
        if let Some(peer) = self.resolve_provider(engine, &stored.author) {
            let step = engine.fetch_file_if_missing(&space, &message, encode_peer(&peer))?;
            self.drain(step).await;
        }
        Ok(())
    }

    /// For every file message just RECEIVED in `step` (`how` says by which path),
    /// fetch its bytes from a provider resolved from the author's shared-space
    /// membership, IF we do not already hold them. Mirrors [`Self::auto_fetch_avatars`].
    ///
    /// A message from ANOTHER DEVICE OF OUR OWN ACCOUNT counts like anyone else's:
    /// its author is our account, but this device has never held its bytes (a photo
    /// sent from the laptop must reach the phone). Our own sends need no filter: the
    /// engine marks their attachments held when it echoes them
    /// (`fetch_file_ref_if_missing` then emits nothing).
    ///
    /// Catch-up (history replayed after being away) only pulls IMAGES up to
    /// [`CATCH_UP_AUTO_FETCH_MAX_BYTES`], so a phone that was in the background
    /// still shows the photos it missed; an old video or a large file stays a
    /// click-to-download card. Dispatches only the blob-fetch effects; the bytes
    /// rejoin via the internal space and emit `FileAvailable`.
    pub(crate) fn auto_fetch_files<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        step: &EngineStep,
        how: Arrival,
    ) {
        // The event carries the logged FileRef, so no log lookup is needed. A
        // member's file, or the image of a custom emoji it added or reacted with.
        let files: Vec<(FileRef, IdentityId)> = step
            .events
            .iter()
            .filter_map(|event| match event {
                EngineEvent::MessageReceived(message) => Some(message),
                _ => None,
            })
            // Attachments, or a custom-emoji image (#90) from the space's emoji set
            // or a reaction. Only an op that passes the validation table is fetched
            // (an oversize or non-image emoji is never pulled).
            .filter(|message| message.content.validate().is_ok())
            .flat_map(|message| {
                message
                    .content
                    .file_refs()
                    .into_iter()
                    .map(|file| (file.clone(), message.author.clone()))
            })
            .filter(|(file, _)| how.auto_fetches(file))
            .collect();
        for (file, author) in files {
            if let Some(peer) = self.resolve_provider(engine, &author) {
                let step = engine.fetch_file_ref_if_missing(file, encode_peer(&peer));
                for effect in step.effects {
                    if let Effect::File(effect) = effect {
                        self.dispatch_file_effect(effect);
                    }
                }
            }
        }
    }

    /// Dispatch one [`FileEffect`] to the transport: fetch the file bytes from the
    /// provider as a detached task, feeding the verified result (or failure) back via
    /// the internal space. Mirrors the avatar [`FileEffect::FetchFile`] path.
    pub(crate) fn dispatch_file_effect(&mut self, effect: FileEffect) {
        match effect {
            FileEffect::FetchFile { provider, file } => {
                let Some(addr) = decode_peer(&provider) else {
                    tracing::warn!("undecodable peer hint for file fetch; skipped");
                    return;
                };
                let transport = Arc::clone(&self.transport);
                let internal = self.internal_tx.clone();
                self.tasks.spawn(async move {
                    let outcome =
                        fetch_file_with_progress(&transport, &addr, &file, &internal).await;
                    let _ = internal.send(outcome).await;
                });
            }
        }
    }

    /// Recompute and publish the blob GC keep-set (every file hash referenced by a
    /// live message + every avatar hash) to the transport, so the durable store's GC
    /// protects exactly those and reclaims the rest. Cheap call; the SCAN is in
    /// `Engine::referenced_blob_hashes`, so callers throttle the periodic case.
    pub(crate) fn refresh_protected_blobs<S: RunnerStore>(&mut self, engine: &Engine<S>) {
        let mut keep = engine.referenced_blob_hashes();
        // A space icon we just served is named by no context until its commit
        // lands (a settle window, or longer behind another commit in flight).
        keep.extend(self.recent_own_icons(Instant::now()));
        self.transport.set_protected_blobs(keep);
    }
}
