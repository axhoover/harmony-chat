//! The async event loop: `LoopState` (everything the loop owns besides the engine
//! and its input streams), the `select!` driver (`run_loop`), the input handlers, and
//! the one `drain` every engine step passes through. The runner's command surface,
//! config, and view-models live in `lib.rs`; this module is the impure machine they
//! drive.
//!
//! The loop's work is split into SERVICES (core-architecture §7.3), one file each,
//! each owning its state in its own struct on `LoopState`:
//! - [`membership`] (`MembershipState`): create, join, Welcome, leave, invite
//!   admission, key-exchange routing, the learned-peer address book.
//! - [`sync`] (`SyncState`): catch-up scheduling and point-to-point requests.
//! - [`signals`] (`SignalState`): presence/version/status heartbeats, goodbye, typing.
//! - [`call`] (`CallState`): voice calls, media connections, mixing, VAD, ping, and
//!   the SFrame nonce-safety counter reserve.
//! - [`screen`] (`ScreenState`): screen-share workers and their segments.
//! - `profiles` and `files`: profile view-models, avatar and file fetches, the blob
//!   GC keep-set (their little state stays on `LoopState`).
//! - [`file_wants`] (`FileWantState`): the download reconciler, which fetches
//!   every file a live message references that the policy allows, whatever
//!   carried the message (sync model rule R1).
//! - [`space_icons`] (`SpaceIconState`): setting a space's picture and fetching
//!   the pictures other members set.
//!
//! The handlers here (`on_command`, `on_inbound`, `on_direct`, `on_internal`,
//! `on_tick`) route each input to these services; small commands are handled inline.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use harmony_core_types::{
    AvatarRef, CallEvent, ChannelId, Content, DeviceId, EmojiChange, FileRef, IdentityId,
    MessageId, Post, ProfileRecord, ReactionOp, SignatureKey, SpaceId,
};
use harmony_engine::{
    Effect, Engine, EngineEvent, EngineStep, FileEffect, KeyExchange, Outbound, OutboundMedia,
    ProfileEffect, TrackId, TrackKind,
};
use harmony_media_io::{
    mix_gained, OpusVoiceCodec, VoiceCodec, VoiceProcessing, VoiceProcessor, FRAME_MS,
    FRAME_SAMPLES,
};
use harmony_screen::{EncodeConfig, EncodedSegment, ScreenCapture, ScreenEncoder, ShareSourceId};
use harmony_transport::{
    DirectFrame, IncomingFrame, IrohTransport, MediaInbound, PeerAddr, Transport,
};

use crate::*;

pub(crate) mod admission;
pub(crate) mod avatars;
pub(crate) mod call;
pub(crate) mod deletion_query;
pub(crate) mod depot;
pub(crate) mod depot_join;
pub(crate) mod depot_media;
pub(crate) mod direct;
pub(crate) mod file_wants;
mod files;
pub(crate) mod invites;
pub(crate) mod linked_spaces;
pub(crate) mod membership;
pub(crate) mod overlay_redial;
pub(crate) mod private_follow;
mod profiles;
pub(crate) mod reach;
pub(crate) mod read_marks;
pub(crate) mod screen;
pub(crate) mod settings;
pub(crate) mod signals;
pub(crate) mod space_icons;
pub(crate) mod sync;
pub(crate) mod watch;
pub(crate) use screen::*;
pub(crate) use signals::*;

/// Upper bound on the clean-quit goodbye broadcast in the shutdown path. Together
/// with [`TASKS_SHUTDOWN_TIMEOUT`] and the transport's own bounded teardown, this
/// keeps a shutdown from ever hanging on an unresponsive peer.
const GOODBYE_TIMEOUT: Duration = Duration::from_secs(2);

/// Upper bound on aborting and reaping the detached helper tasks on shutdown.
const TASKS_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Everything the loop owns besides the engine and its input streams.
pub(crate) struct LoopState {
    pub(crate) transport: Arc<IrohTransport>,
    /// The lossless STATE stream to the app (unbounded: a slow GUI never makes the
    /// loop drop a chat message or block on a send).
    pub(crate) events: mpsc::UnboundedSender<EngineEvent>,
    /// The lossy MEDIA stream to the app (speaking, ping, screen and raw media
    /// frames), under the per-kind drop policy in [`crate::media_stream`].
    pub(crate) media_events: crate::media_stream::MediaSender,
    pub(crate) internal_tx: mpsc::Sender<Internal>,
    /// Detached helper tasks (connectivity-gated catch-up waiters, direct sends).
    /// Owned here so shutdown can abort them — no leaks.
    pub(crate) tasks: JoinSet<()>,
    pub(crate) send_ack_timeout: Duration,
    pub(crate) local_addr: PeerAddr,
    /// Where our OWN normalized avatar bytes are persisted for cross-restart
    /// re-serve (see [`Self::reserve_own_avatar`]). `None` disables the shim.
    pub(crate) avatar_dir: Option<std::path::PathBuf>,
    /// `now_ms` of the last blob GC keep-set push to the transport (throttle anchor).
    pub(crate) last_protect_refresh_ms: u64,
    /// Space membership: invites, Welcome routing, topic keys and held joins.
    pub(crate) membership: membership::MembershipState,
    /// Private channels following their parent's membership (L9).
    pub(crate) follow: private_follow::FollowState,
    /// The person's spaces following them to every device (sync rule R12).
    pub(crate) linked: linked_spaces::LinkedState,
    /// What the person read, shared with their other devices (sync rule R17).
    pub(crate) read_marks: read_marks::ReadMarkState,
    /// The person's settings shared with their other devices (rule R17).
    pub(crate) settings: settings::SettingsState,
    /// Asking whether a space was deleted while we were away (logic review L10).
    pub(crate) deletion: deletion_query::DeletionQueries,
    /// Invites v2 (DEFERRED.md #117): join tickets, queued context edits,
    /// logged join requests and space-card requests.
    pub(crate) admission: admission::AdmissionState,
    /// Catch-up scheduling: who to ask, what we asked, and the retry budget.
    pub(crate) sync: sync::SyncState,
    /// Signal-lane beat throttles and our own manual status.
    pub(crate) signals: signals::SignalState,
    /// Voice calls: active spaces, media peers, the nonce-safety counter reserve, audio I/O, the mixer and VAD, and call stats.
    pub(crate) call: call::CallState,
    /// Screen share: the capture backend, per-share workers and the next share's quality.
    pub(crate) screen: screen::ScreenState,
    /// Who watches whose screen share, and each share's adaptive bitrate.
    pub(crate) watch: watch::WatchState,
    /// Each space's relay (depot): outbox, read state, jobs (`docs/relay.md`).
    pub(crate) depot: depot::DepotState,
    /// Space icons: our fetch tries for the pictures we do not hold yet.
    pub(crate) space_icons: space_icons::SpaceIconState,
    /// Profile pictures (ours from another device too) we do not hold yet (R19).
    pub(crate) avatars: avatars::AvatarWantState,
    /// The download reconciler: files we want and our tries at them.
    pub(crate) file_wants: file_wants::FileWantState,
    /// Direct conversations: which spaces are conversations, and their effects
    /// waiting to be routed through shared spaces (`docs/direct-messages.md`).
    pub(crate) direct: direct::DirectState,
}

/// Real wall clock as milliseconds since the Unix epoch — the impure time source
/// fed INTO every engine call so the engine itself stays deterministic.
pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// === Active-speaker detection (milestone call-ui) ===
//
// A pure, debounced voice-activity decision over the PRE-gain decoded energy of each
// remote sender's frame, run once per mix tick in `on_mix_tick`. It surfaces "who is
// talking" without flooding the UI: state flips to SPEAKING the instant energy crosses
// the threshold, and back to SILENT only after a hold window of continuous sub-threshold
// audio — so it does not flicker in the gaps between words.

/// Sleep until `deadline`, or park forever if `None`. The media-poll branch of the
/// `select!` uses this so it fires exactly when a media-active space next needs
/// `tick` servicing (a due voice frame / loss / GC; see
/// [`LoopState::next_media_deadline`]) and otherwise never wakes the loop.
pub(crate) async fn sleep_until_opt(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending::<()>().await,
    }
}

/// The one tokio task. Owns the engine by value; `select!`s over every input and
/// routes each to a handler that ends in [`LoopState::drain`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_loop<S: RunnerStore>(
    mut engine: Engine<S>,
    mut state: LoopState,
    mut commands: mpsc::Receiver<Command>,
    mut inbound: mpsc::Receiver<IncomingFrame>,
    mut direct: mpsc::Receiver<DirectFrame>,
    mut media: mpsc::Receiver<MediaInbound>,
    mut internal: mpsc::Receiver<Internal>,
    mut screen_rx: mpsc::Receiver<ScreenSegmentMsg>,
    tick_interval: Duration,
) {
    let mut ticker = tokio::time::interval(tick_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Periodic presence sweep, on its own interval. The first tick fires
    // immediately (tokio's default), announcing us online on any already-active
    // space as soon as the loop runs (e.g. spaces revived after a restart).
    let mut presence_ticker = tokio::time::interval(PRESENCE_CHECK_INTERVAL);
    presence_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // The voice capture cadence: one 20 ms frame per tick (milestone
    // runner-media-loop). It runs unconditionally but [`LoopState::on_capture_tick`]
    // returns immediately when no media call has an audio backend, so a no-backend
    // runner (the app today, all existing tests) does no per-tick work.
    let mut capture_ticker = tokio::time::interval(Duration::from_millis(FRAME_MS as u64));
    capture_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // The voice MIX-PUMP cadence: one mixed playout frame per 20 ms tick (milestone
    // media-mixer). A fixed, regular clock — decoupled from media-core's irregular
    // per-sender release timing — pops one staged frame per remote sender, mixes them,
    // and plays ONE combined frame. Runs unconditionally but [`LoopState::on_mix_tick`]
    // returns immediately when no call has an audio backend (`media_io` empty), so a
    // no-backend runner pays nothing. Separate from `capture_ticker` so capture and
    // playout pace independently.
    let mut mix_ticker = tokio::time::interval(Duration::from_millis(FRAME_MS as u64));
    mix_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Screen-share capture+encode no longer runs on this loop (milestone screen-hwencode):
    // each share owns a worker thread that paces itself at SCREEN_SHARE_FPS and sends finished
    // segments over `screen_rx`. The loop's only screen work is the engine-touching
    // [`LoopState::on_screen_segment`], driven by the receiver arm below — so a slow 1080p
    // encode can never stall voice/timers, and a runner with no active share pays nothing.

    // Restore our own profile to the in-memory transport state a restart wiped:
    // re-publish the persisted record to the profile responder (so peers can pull it
    // before any edit) and re-serve its avatar bytes from disk. BEFORE serving any
    // request. Read the engine synchronously so the await holds no `&Engine` borrow.
    let own_profile = engine.own_profile().zip(engine.own_profile_answer());
    state.restore_own_profile(own_profile).await;
    // Publish the initial blob GC keep-set BEFORE the store's first GC run (one
    // interval out), so revived files/avatars are protected from the first sweep.
    state.refresh_protected_blobs(&engine);

    // ACTIVE nonce-safety (CLAUDE.md): every space revived from the persisted store
    // resumed at a possibly-already-used MLS epoch, whose `base_key` is unchanged. The
    // DEFAULT fix is now DURABLE COUNTER RESERVE-AHEAD: resume the SFrame send counter
    // from the persisted reservation (>= every counter ever used) so media may be sent
    // INSTANTLY with no epoch advance. The forced epoch advance is kept ONLY as the
    // FALLBACK for a space whose reservation is unrestorable (a legacy DB, or no media
    // ever sent at this epoch). See [`LoopState::restore_media_counters`].
    state.restore_media_counters(&mut engine);

    // Offline invites (DEFERRED.md #8): resume joins still waiting for a Welcome
    // and Welcomes not delivered yet.
    state.load_direct(&engine);
    state.resume_membership(&mut engine);
    // A space whose stored group no longer seats us (removed while we were
    // stopping): leave it quietly and tell the app, as if the removal were live.
    let removed = engine.removed_spaces();
    if !removed.is_empty() {
        let mut step = EngineStep::default();
        step.events.extend(
            removed
                .into_iter()
                .map(|space| EngineEvent::RemovedFromSpace { space, by: None }),
        );
        state.drain(step).await;
    }
    // Relays (docs/relay.md): start a link for every space whose context names one.
    state.sync_all_depots(&engine);

    loop {
        // The earliest instant any media-active space next needs servicing (a due
        // voice frame, a due loss, or a GC). Recomputed each iteration; `None` (no
        // call) parks the branch on `pending()`. This drives `tick` precisely from
        // `media_poll_timeout` between the coarse periodic ticks.
        let media_deadline = state.next_media_deadline(&engine);
        tokio::select! {
            command = commands.recv() => match command {
                None => break, // every handle dropped
                Some(Command::Shutdown) => break,
                Some(command) => state.on_command(&mut engine, command).await,
            },
            // `Some(..)` guard: a `None` (closed) stream simply disables this
            // branch rather than looping hot; the command space drives exit.
            Some(frame) = inbound.recv() => state.on_inbound(&mut engine, frame).await,
            Some(blob) = direct.recv() => state.on_direct(&mut engine, blob).await,
            Some(inbound_media) = media.recv() => state.on_media_inbound(&mut engine, inbound_media).await,
            Some(work) = internal.recv() => state.on_internal(&mut engine, work).await,
            _ = ticker.tick() => state.on_tick(&mut engine).await,
            _ = presence_ticker.tick() => state.on_presence_tick(&mut engine).await,
            _ = capture_ticker.tick() => state.on_capture_tick(&mut engine).await,
            _ = mix_ticker.tick() => state.on_mix_tick(),
            // Encoded screen segments arriving from per-share worker threads (off-loop
            // capture+encode). A `None` (all senders dropped — only on shutdown) disables
            // this branch rather than looping hot.
            Some(msg) = screen_rx.recv() => state.on_screen_segment(&mut engine, msg).await,
            _ = sleep_until_opt(media_deadline) => state.on_media_tick(&mut engine).await,
        }
        // Frames of direct conversations the handler produced ride shared spaces.
        state.route_parked_direct(&mut engine).await;
        // A Welcome issued by the handler above is made durable before the next
        // event (see `LoopState::flush_mailbox`).
        state.flush_mailbox(&mut engine);
        // Likewise a context edit the handler queued again (its commit lost):
        // its invite link may be out, so it is on disk before the next event.
        state.flush_context_edits(&mut engine);
    }

    // What the person changed here in the last few seconds (a setting, what they
    // read, a space joined or left) still waits for its write throttle: write it
    // now, or the next launch reports an older entry over it (sync rule R17).
    state.flush_personal_now(&mut engine).await;
    // Leave our calls first, as the person would: quitting logged no leave, so
    // every member's log kept us in the call, and after any restart the call
    // list showed us there (GUI test 2026-12-26). Bounded like the goodbye.
    let in_calls: Vec<SpaceId> = state.call.media_spaces.iter().cloned().collect();
    let left_calls = !in_calls.is_empty();
    if tokio::time::timeout(GOODBYE_TIMEOUT, async {
        for space in in_calls {
            state.end_call(&mut engine, space, true).await;
        }
    })
    .await
    .is_err()
    {
        tracing::warn!(timeout = ?GOODBYE_TIMEOUT, "leaving calls timed out on shutdown");
    }
    // Best-effort goodbye: tell every space we are going offline BEFORE we tear
    // the transport down, so peers flip our dot immediately instead of waiting for
    // the staleness sweep.
    // BOUNDED: a gossip send queue backed up behind a stalled peer must not keep us
    // from exiting; the goodbye is only a hint (peers fall back to the staleness sweep).
    if tokio::time::timeout(GOODBYE_TIMEOUT, state.broadcast_goodbye(&mut engine))
        .await
        .is_err()
    {
        tracing::warn!(timeout = ?GOODBYE_TIMEOUT, "goodbye broadcast timed out on shutdown");
    }
    // A logged call leave is only queued for gossip: tearing the transport down at
    // once dropped it on a busy machine (CI, Windows), so the members kept us in the
    // call until we came back. Hold the overlay up for the same grace a space leave
    // gets; the goodbye above rides it too.
    if left_calls {
        tokio::time::sleep(crate::LEAVE_FLUSH_GRACE).await;
    }
    // CLEAN SHUTDOWN nonce-safety: persist the EXACT current send counter per active
    // space so a graceful restart resumes with ZERO wasted counters (only a CRASH
    // burns the reserved tail). The exact counter is still `>=` every used value (it is
    // the next-to-emit), so it is a safe reservation.
    state.persist_media_counters_on_shutdown(&mut engine);
    // Clean teardown: abort detached helpers, then close the transport.
    // Bounded too: `JoinSet::shutdown` aborts every helper and then awaits each one,
    // so a helper parked in non-cancellable work would otherwise hold the exit. Past
    // the deadline the set is dropped, which aborts whatever is left.
    if tokio::time::timeout(TASKS_SHUTDOWN_TIMEOUT, state.tasks.shutdown())
        .await
        .is_err()
    {
        tracing::warn!(timeout = ?TASKS_SHUTDOWN_TIMEOUT, "helper tasks did not stop in time");
    }
    // The transport bounds its own teardown (router, then endpoint close).
    state.transport.shutdown().await;
}

impl LoopState {
    // === Input handlers (each ends in `drain`) ===

    async fn on_command<S: RunnerStore>(&mut self, engine: &mut Engine<S>, command: Command) {
        match command {
            Command::CreateSpace {
                space,
                name,
                parent,
                reply,
            } => {
                let _ = reply.send(self.do_create(engine, space, name, parent).await);
            }
            Command::JoinSpace {
                space,
                bootstrap,
                ticket,
                reply,
            } => {
                let _ = reply.send(self.do_join(engine, space, bootstrap, ticket).await);
            }
            Command::EditSpaceContext { space, edit, reply } => {
                let _ = reply.send(self.queue_context_edit(engine, space, edit).await);
            }
            Command::SetSpaceIcon {
                space,
                image,
                reply,
            } => {
                let _ = reply.send(self.do_set_space_icon(engine, space, image).await);
            }
            Command::DeleteSpace { space, reply } => {
                // Signed now, once: a re-originated edit keeps the same notice.
                let result = match engine.deletion_edit(&space, now_ms()) {
                    Ok(edit) => self.queue_context_edit(engine, space, edit).await,
                    Err(e) => Err(e.into()),
                };
                let _ = reply.send(result);
            }
            Command::CreateInvite {
                space,
                options,
                reply,
            } => {
                let _ = reply.send(self.do_create_invite(engine, space, options).await);
            }
            Command::SpaceContext { space, reply } => {
                let _ = reply.send(engine.space_context(&space));
            }
            Command::InviteCheck { space, reply } => {
                let check = engine
                    .topic_key(&space)
                    .ok()
                    .flatten()
                    .map(|key| harmony_depot::topic_check(&key, &space.0));
                let _ = reply.send(check);
            }
            Command::TestDepot {
                space,
                config,
                reply,
            } => self.do_test_depot(engine, space, config, reply),
            Command::DepotStatus { space, reply } => {
                let _ = reply.send(self.depot_status(&space));
            }
            Command::FetchSpaceCard {
                space,
                invite,
                contacts,
                reply,
            } => self.do_fetch_space_card(space, invite, contacts, reply),
            Command::LeaveSpace { space, reply } => {
                let _ = reply.send(self.do_leave(engine, space, true).await);
            }
            Command::SendOp {
                space,
                content,
                lifetime_ms,
                reply,
            } => {
                let now = now_ms();
                let result = match engine.send_op(&space, content, lifetime_ms, now) {
                    Ok(step) => {
                        // Any op announces our liveness, so it defers the next
                        // periodic heartbeat on this space (and re-arms typing).
                        self.signals.last_self_msg_ms.insert(space.clone(), now);
                        // The op's id, from its local echo (the step's first event).
                        let id = step.events.iter().find_map(|event| match event {
                            EngineEvent::MessageReceived(message) => Some(message.id.clone()),
                            _ => None,
                        });
                        self.drain(step).await;
                        Ok(id)
                    }
                    Err(e) => Err(RunnerError::Engine(e)),
                };
                let _ = reply.send(result);
            }
            Command::Typing { space, channel } => {
                let now = now_ms();
                if should_send_typing(
                    self.signals.last_typing_ms.get(&space).copied(),
                    self.signals.last_self_msg_ms.get(&space).copied(),
                    now,
                    crate::TYPING_BEAT_INTERVAL_MS,
                ) {
                    match engine.send_typing(&space, channel, now) {
                        Ok(step) => {
                            self.signals.last_typing_ms.insert(space, now);
                            self.drain(step).await;
                        }
                        Err(e) => tracing::debug!("typing beat failed: {e}"),
                    }
                }
            }
            Command::AddCustomEmoji {
                space,
                name,
                file,
                reply,
            } => {
                let _ = reply.send(self.do_add_custom_emoji(engine, space, name, file).await);
            }
            Command::SendFile {
                space,
                channel,
                file,
                lifetime_ms,
                reply,
            } => {
                let _ = reply.send(
                    self.do_send_file(engine, space, channel, file, lifetime_ms)
                        .await,
                );
            }
            Command::SendPostWithFiles {
                space,
                post,
                files,
                lifetime_ms,
                reply,
            } => {
                let _ = reply.send(
                    self.do_send_post_with_files(engine, space, *post, files, lifetime_ms)
                        .await,
                );
            }
            Command::FetchFile {
                space,
                message,
                reply,
            } => {
                let _ = reply.send(self.do_fetch_file(engine, space, message).await);
            }
            Command::FileBytes { hash, reply } => {
                let _ = reply.send(self.transport.read_blob(hash).await);
            }
            Command::HasFile { hash, reply } => {
                let _ = reply.send(self.transport.has_blob(hash).await);
            }
            Command::AddMember {
                space,
                key_package,
                reply,
            } => {
                let result = match engine.add_member(&space, &key_package, now_ms()) {
                    Ok(step) => {
                        self.drain(step).await;
                        Ok(())
                    }
                    Err(e) => Err(RunnerError::Engine(e)),
                };
                let _ = reply.send(result);
            }
            Command::RemoveMember {
                space,
                identity,
                reply,
            } => {
                let result = match engine.remove_member(&space, &identity, now_ms()) {
                    Ok(step) => {
                        self.drain(step).await;
                        Ok(())
                    }
                    Err(e) => Err(RunnerError::Engine(e)),
                };
                let _ = reply.send(result);
            }
            Command::SelfUpdate { space, reply } => {
                let result = match engine.self_update(&space, now_ms()) {
                    Ok(step) => {
                        self.drain(step).await;
                        Ok(())
                    }
                    Err(e) => Err(RunnerError::Engine(e)),
                };
                let _ = reply.send(result);
            }
            Command::StartCall {
                space,
                channel,
                reply,
            } => {
                let _ = reply.send(self.do_start_call(engine, space, channel).await);
            }
            Command::EndCall { space, reply } => {
                self.do_end_call(engine, space).await;
                let _ = reply.send(Ok(()));
            }
            Command::SendMedia {
                space,
                track,
                payload,
                keyframe,
                reply,
            } => {
                let result = self
                    .do_send_media(engine, space, track, payload, keyframe)
                    .await;
                let _ = reply.send(result);
            }
            Command::StartScreenShare {
                space,
                source,
                reply,
            } => {
                let result = self.do_start_screen_share(engine, space.clone(), source);
                if result.is_ok() {
                    self.announce_screen_share(engine, &space, true).await;
                }
                let _ = reply.send(result);
            }
            Command::StopScreenShare { space, reply } => {
                self.do_stop_screen_share(engine, space).await;
                let _ = reply.send(());
            }
            Command::StartSelfTest { reply } => {
                self.do_start_self_test();
                let _ = reply.send(());
            }
            Command::StopSelfTest { reply } => {
                if self.call.self_test.take().is_some() {
                    tracing::info!("audio self-test stopped");
                }
                let _ = reply.send(());
            }
            Command::CallStats { space, reply } => {
                let _ = reply.send(self.call.call_stats.get(&space).copied());
            }
            Command::History { space, reply } => {
                // Filter out already-expired messages for display: the engine's
                // durable sweep is throttled, so a message past its lifetime may
                // still be in the log between sweeps — never show it.
                let now = now_ms();
                let history = engine.history(&space).map(|msgs| {
                    msgs.into_iter()
                        .filter(|m| !m.is_expired(now))
                        .collect::<Vec<_>>()
                });
                let _ = reply.send(history.map_err(RunnerError::Engine));
            }
            Command::HistoryPage {
                space,
                channel,
                before,
                limit,
                reply,
            } => {
                let now = now_ms();
                let page = engine
                    .history_page(
                        &space,
                        &channel,
                        before.as_ref().map(|(l, id)| (*l, id)),
                        limit,
                    )
                    .map(|mut page| {
                        page.messages.retain(|m| !m.is_expired(now));
                        page
                    });
                let _ = reply.send(page.map_err(RunnerError::Engine));
            }
            Command::SpaceMeta { space, reply } => {
                let now = now_ms();
                let meta = engine.space_meta(&space).map(|mut msgs| {
                    msgs.retain(|m| !m.is_expired(now));
                    msgs
                });
                let _ = reply.send(meta.map_err(RunnerError::Engine));
            }
            Command::ChannelLinesAfter {
                space,
                channel,
                after,
                limit,
                reply,
            } => {
                let now = now_ms();
                let lines = engine
                    .channel_lines_after(&space, &channel, after, limit)
                    .map(|mut msgs| {
                        msgs.retain(|m| !m.is_expired(now));
                        msgs
                    });
                let _ = reply.send(lines.map_err(RunnerError::Engine));
            }
            Command::SetPersonal { entry } => self.on_set_personal(entry),
            Command::AccountHead { identity, reply } => {
                let head = engine
                    .account_of(&identity)
                    .and_then(|a| a.log().head_hash().ok());
                let _ = reply.send(head);
            }
            Command::MarkRead { space, channel } => {
                self.on_mark_read(engine, space, channel);
            }
            Command::SeedReadMark {
                space,
                channel,
                logical,
            } => {
                if let Err(e) = engine.seed_read_mark(&space, &channel, logical) {
                    tracing::warn!(error = %e, ?space, "could not seed a read mark");
                }
            }
            Command::UnreadLines {
                space,
                channel,
                limit,
                reply,
            } => {
                let now = now_ms();
                let lines = engine
                    .unread_lines(&space, &channel, limit)
                    .map(|mut msgs| {
                        msgs.retain(|m| !m.is_expired(now));
                        msgs
                    });
                let _ = reply.send(lines.map_err(RunnerError::Engine));
            }
            Command::Epoch { space, reply } => {
                let _ = reply.send(engine.epoch(&space));
            }
            Command::Direct(command) => self.on_direct_command(engine, command).await,
            Command::Spaces { reply } => {
                // Conversations are listed apart (`RunnerHandle::direct_conversations`).
                let spaces = engine
                    .active_spaces()
                    .into_iter()
                    .filter(|s| !engine.is_direct(s))
                    .collect();
                let _ = reply.send(spaces);
            }
            Command::JoiningSpaces { reply } => {
                let _ = reply.send(engine.joining_spaces());
            }
            Command::InviteContacts { space, reply } => {
                let _ = reply.send(self.invite_contacts(&space));
            }
            Command::Members { space, reply } => {
                let _ = reply.send(engine.members(&space));
            }
            Command::Presence { space, reply } => {
                let _ = reply.send(engine.presence(&space));
            }
            Command::RoleTable { space, reply } => {
                let _ = reply.send(engine.role_table(&space));
            }
            Command::SetTtl { ttl_ms, reply } => {
                engine.set_ttl_ms(ttl_ms);
                let _ = reply.send(());
            }
            Command::SetWatching {
                space,
                sharers,
                reply,
            } => {
                let _ = reply.send(self.set_watching(engine, space, sharers).await);
            }
            Command::SetScreenQuality { quality, reply } => {
                // Applies to the NEXT share (the encoder/capture are built at start). A
                // local knob — no wire/engine effect.
                self.screen.screen_quality = quality;
                let _ = reply.send(());
            }
            Command::SetVoiceProcessing { settings, reply } => {
                self.set_voice_processing(settings);
                let _ = reply.send(());
            }
            Command::SetVolume {
                identity,
                gain,
                reply,
            } => {
                // Local playback preference only; clamp out negatives. Unity is the
                // implicit default, so store unity as an absence to keep the map small.
                let gain = gain.max(0.0);
                if (gain - DEFAULT_VOLUME).abs() < f32::EPSILON {
                    self.call.volumes.remove(&identity);
                } else {
                    self.call.volumes.insert(identity, gain);
                }
                let _ = reply.send(());
            }
            Command::SetDeafened { deafened, reply } => {
                self.call.deafened = deafened;
                let _ = reply.send(());
            }
            Command::SetForeground { foreground, reply } => {
                self.set_foreground(engine, foreground).await;
                let _ = reply.send(());
            }
            Command::SetStatus {
                state,
                custom,
                reply,
            } => {
                // The engine validates the custom message (an over-cap value changes
                // nothing) and carries a valid one on every beat; announce it now.
                let result = match engine.set_status(state, &custom) {
                    Ok(()) => {
                        self.broadcast_status(engine).await;
                        Ok(())
                    }
                    Err(e) => Err(RunnerError::Engine(e)),
                };
                let _ = reply.send(result);
            }
            Command::SetProfile {
                display_name,
                color,
                status,
                avatar,
                reply,
            } => {
                let result = self
                    .do_set_profile(engine, display_name, color, status, avatar)
                    .await;
                let _ = reply.send(result);
            }
            Command::RefreshProfile {
                identity,
                peer,
                reply,
            } => {
                let step = engine.refresh_profile(&identity, encode_peer(&peer));
                self.drain(step).await;
                let _ = reply.send(Ok(()));
            }
            Command::ReadBlob { hash, reply } => {
                let _ = reply.send(self.transport.read_blob(hash).await);
            }
            Command::ReadBlobRange {
                hash,
                offset,
                len,
                reply,
            } => {
                // Collapse a read error to None (handler 404s), mirroring ReadBlob.
                let _ = reply.send(
                    self.transport
                        .read_blob_range(hash, offset, len)
                        .await
                        .ok()
                        .flatten(),
                );
            }
            Command::Profile { identity, reply } => {
                let _ = reply.send(engine.profile(&identity));
            }
            Command::Profiles { reply } => {
                let _ = reply.send(engine.profiles());
            }
            Command::ProfileView { identity, reply } => {
                let record = engine.profile(&identity);
                let _ = reply.send(self.build_view(record).await);
            }
            Command::ProfileViews { reply } => {
                let records = engine.profiles();
                let mut views = Vec::with_capacity(records.len());
                for record in records {
                    if let Some(view) = self.build_view(Some(record)).await {
                        views.push(view);
                    }
                }
                let _ = reply.send(views);
            }
            Command::OpenPeerProfile { identity, reply } => {
                let opened = self.do_open_peer_profile(engine, identity).await;
                let _ = reply.send(opened);
            }
            Command::Resend {
                space,
                message,
                reply,
            } => {
                let _ = reply.send(self.do_resend(engine, space, message).await);
            }
            Command::Delete {
                space,
                message,
                reply,
            } => {
                let _ = reply.send(self.do_delete(engine, space, message).await);
            }
            Command::CertifyDevice {
                device_key,
                label,
                reply,
            } => {
                let _ = reply.send(self.do_certify_device(engine, device_key, &label).await);
            }
            Command::RevokeDevice { device_key, reply } => {
                let result = match engine.revoke_device(device_key, now_ms()) {
                    Ok(step) => {
                        self.drain(step).await;
                        Ok(())
                    }
                    Err(e) => Err(RunnerError::Engine(e)),
                };
                let _ = reply.send(result);
            }
            Command::Devices { reply } => {
                let keystore = engine.keystore();
                let _ = reply.send(crate::OwnDevices {
                    this_device: keystore.device_key(),
                    holds_root: keystore.holds_root(),
                    devices: keystore.account().live_devices(),
                });
            }
            // Exit is handled by the select loop; never dispatched here.
            Command::Shutdown => {}
        }
    }

    async fn on_inbound<S: RunnerStore>(&mut self, engine: &mut Engine<S>, frame: IncomingFrame) {
        // The transport sender is an untrusted endpoint id, never the author; the
        // engine ignores this hint (authorship comes from MLS). We pass it
        // through unchanged so the contract is explicit.
        let hint = IdentityId(frame.sender);
        match engine.handle_inbound(&frame.space, &hint, &frame.bytes, now_ms()) {
            Ok(step) => {
                // A peer that just came online (via a beat OR a fresh message) should
                // learn us back: reply with our own beat (debounced).
                self.reply_to_new_presence(engine, &step).await;
                self.drain(step).await;
            }
            Err(e) => {
                tracing::warn!(error = %e, space = ?frame.space, "skipped a bad inbound frame");
            }
        }
    }

    async fn on_direct<S: RunnerStore>(&mut self, engine: &mut Engine<S>, blob: DirectFrame) {
        // `blob.sender` is the QUIC-authenticated remote endpoint id (a transport
        // key, not a messaging identity); `from` inside the envelope is only what
        // the sender claims as its reply-to address.
        let envelope: KxEnvelope = match postcard::from_bytes(&blob.payload) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(error = %e, "undecodable direct envelope; skipped");
                return;
            }
        };
        let KxEnvelope { from, artifact } = envelope;
        match artifact {
            KxArtifact::KeyPackage {
                space,
                bytes,
                invite,
                name,
                note,
            } => {
                // Only for a space we are in: a stranger's address is not worth
                // remembering, and there is nobody to admit it into.
                if engine.epoch(&space).is_none() {
                    tracing::debug!(space = ?space, "join request for a space we are not in; ignored");
                    return;
                }
                // Remember the newcomer's address so we can re-dial it on a later
                // reconnect (this is how a founder learns its members).
                self.learn_peer(engine, &space, from.clone());
                // A newcomer wants in. Dedup reconnects and serialize concurrent
                // invites before issuing any add (see `on_key_package`).
                let request = admission::JoinRequestInfo {
                    proof: invite,
                    name,
                    note,
                };
                self.on_key_package(engine, space, bytes, from, blob.sender, request)
                    .await;
            }
            KxArtifact::JoinRefused { space, reason } => {
                self.on_join_refused(engine, space, reason, blob.sender);
            }
            KxArtifact::JoinPending { space } => {
                self.on_join_pending(space, blob.sender);
            }
            KxArtifact::CardRequest { space, proof } => {
                self.on_card_request(engine, space, proof, from, blob.sender);
            }
            KxArtifact::CardResponse { space, card } => {
                self.on_card_response(space, card, blob.sender);
            }
            KxArtifact::Welcome {
                space,
                bytes,
                topic_key,
                state,
            } => {
                self.learn_peer(engine, &space, from);
                self.on_welcome(engine, space, bytes, topic_key, state)
                    .await;
            }
            KxArtifact::CatchUpRequest { space, frame } => {
                // Answer ONLY to the endpoint that authenticated this connection:
                // the reply-to address is self-reported, and replying to a
                // different one would let anyone aim our history batches at a
                // third party.
                if from.endpoint_pubkey != blob.sender {
                    tracing::warn!(space = ?space, "catch-up request whose reply-to is not its sender; dropped");
                    return;
                }
                // A (re)joining peer is pulling history from us — remember its
                // (possibly new) address so we can re-dial it later.
                self.learn_peer(engine, &space, from.clone());
                // Send the batch STRAIGHT BACK to it (not via broadcast), so the
                // answer does not depend on the mesh. Nothing to send sends nothing.
                match engine.answer_catch_up(&space, &frame) {
                    Ok(Some(batch)) => {
                        self.direct_send(
                            from,
                            KxArtifact::CatchUpBatch {
                                space,
                                frame: batch,
                            },
                        );
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, space = ?space, "could not answer catch-up request");
                    }
                }
            }
            KxArtifact::DeletionQuery { space, proof } => {
                self.on_deletion_query(engine, space, proof, from, blob.sender);
            }
            KxArtifact::DeletionNotice { space, notice } => {
                self.on_deletion_notice(engine, space, notice, blob.sender)
                    .await;
            }
            KxArtifact::CatchUpBatch { space, frame } => {
                // Apply only an answer to a request we sent THIS authenticated
                // endpoint for THIS space (trust-model F1): anyone with our
                // address can open a direct connection, and a batch's cursor
                // fields are unauthenticated.
                if !self
                    .sync
                    .catch_up_asks
                    .answers_ours(&space, blob.sender, Instant::now())
                {
                    tracing::warn!(space = ?space, "unsolicited catch-up batch; dropped");
                    return;
                }
                if from.endpoint_pubkey != blob.sender {
                    tracing::warn!(space = ?space, "catch-up batch whose reply-to is not its sender; dropped");
                    return;
                }
                // The answer to our catch-up came from a member — remember it.
                self.learn_peer(engine, &space, from.clone());
                tracing::debug!(
                    space = ?space,
                    bytes = frame.len(),
                    "catch-up: received batch"
                );
                match engine.apply_catch_up(&space, &frame, now_ms()) {
                    Ok(applied) => {
                        self.drain(applied.step).await;
                        // The responder has more: pull the next window from it.
                        if let Some(request) = applied.follow_up {
                            self.send_catch_up_request(&space, from, request);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, space = ?space, "could not apply catch-up batch");
                    }
                }
            }
        }
    }

    async fn on_internal<S: RunnerStore>(&mut self, engine: &mut Engine<S>, work: Internal) {
        match work {
            Internal::CatchUp(space) => match engine.request_catch_up(&space) {
                Ok(step) => {
                    let peers = self
                        .sync
                        .catch_up_peers
                        .get(&space)
                        .cloned()
                        .unwrap_or_default();
                    if peers.is_empty() {
                        // No recorded bootstrap (e.g. a founder): fall back to the
                        // broadcast path.
                        self.drain(step).await;
                    } else {
                        // Deliver the request point-to-point to each bootstrap
                        // peer; each answers directly. The request's only effect is
                        // the outbound frame(s); there are no events to surface.
                        tracing::debug!(
                            space = ?space,
                            peers = peers.len(),
                            "catch-up: sending request point-to-point"
                        );
                        for out in step.outbound() {
                            for peer in &peers {
                                self.send_catch_up_request(
                                    &out.space,
                                    peer.clone(),
                                    out.frame.clone(),
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, space = ?space, "catch-up request failed");
                }
            },
            Internal::OverlayReady(space) => self.on_overlay_ready(space).await,
            Internal::DepotDone(result) => self.on_depot_done(engine, result).await,
            Internal::DepotUploaded {
                space,
                generation,
                seq,
            } => self.on_depot_uploaded(space, generation, seq),
            Internal::DepotMediaDone(result) => self.on_depot_media_done(result),
            Internal::DepotJoinPolled(poll) => self.on_depot_join_polled(engine, *poll).await,
            Internal::DepotJoinScanned(result) => self.on_depot_join_scanned(engine, *result).await,
            Internal::DepotJoinClaimed(result) => self.on_depot_join_claimed(engine, *result).await,
            Internal::SendOutcome {
                space,
                message,
                ok,
                reason,
            } => {
                let event = if ok {
                    // Reached a live overlay.
                    EngineEvent::MessageSent { space, message }
                } else {
                    // Surfaced as failed; a resend re-encrypts from the log (the
                    // message is still there) at the current epoch.
                    tracing::debug!(space = ?space, "send failed to reach a live overlay");
                    EngineEvent::MessageSendFailed {
                        space,
                        message,
                        reason: reason.unwrap_or_default(),
                    }
                };
                self.drain_events(vec![event]);
            }
            Internal::ProfilePulled { provider, bytes } => {
                match engine.on_profile_record_received(&bytes, provider) {
                    Ok(step) => self.drain(step).await,
                    Err(e) => {
                        tracing::warn!(error = %e, "could not ingest pulled profile record")
                    }
                }
            }
            Internal::AvatarFetched { hash, bytes } => {
                let step = engine.on_avatar_fetched(hash, &bytes);
                self.drain(step).await;
                // The freshly-fetched avatar is referenced (a cached profile); keep it.
                // Just this hash: a full recompute decodes the whole message log.
                self.transport.protect_blob(hash);
            }
            Internal::AvatarFetchFailed { hash, reason } => {
                let step = engine.on_avatar_fetch_failed(hash, reason);
                self.drain(step).await;
            }
            Internal::FileProgress {
                hash,
                received,
                total,
            } => {
                self.drain_events(vec![EngineEvent::FileProgress {
                    hash,
                    received,
                    total,
                }]);
            }
            Internal::FileFetched { hash } => {
                // Protect the freshly-fetched file before the next GC could sweep it.
                // Just this hash: a full recompute decodes the whole message log.
                self.transport.protect_blob(hash);
                self.space_icon_fetched(hash);
                self.avatar_fetched(engine, hash).await;
                self.file_fetch_ended(hash, true);
                let step = engine.on_file_fetched(hash);
                self.drain(step).await;
            }
            Internal::FileFetchFailed { hash, reason } => {
                self.file_fetch_ended(hash, false);
                self.avatar_fetch_failed(hash, &reason);
                let step = engine.on_file_fetch_failed(hash, reason);
                self.drain(step).await;
            }
            Internal::ProfileRefreshFailed { identity, reason } => {
                // Most members do not hold a given record: ask the next peer, and
                // only when none could does the card say "couldn't refresh" (the
                // cached view stays).
                if self.profile_pull_failed(engine, &identity, &reason) {
                    self.drain_events(vec![EngineEvent::ProfileRefreshFailed { identity, reason }]);
                }
            }
            Internal::OverlayLeave(space) => {
                // Rejoined (or joining again) during the grace: keep the overlay.
                let rejoined = engine.epoch(&space).is_some()
                    || self.membership.joins.contains_key(&space)
                    || self.membership.held_joins.contains_key(&space);
                if !rejoined {
                    self.transport.leave_space(&space).await;
                }
            }
            Internal::JoinRequestSent { space, delivered } => {
                self.on_join_request_sent(&space, delivered);
            }
            Internal::MailboxDelivered {
                space,
                device,
                delivered,
            } => self.on_mailbox_delivered(engine, &space, device, delivered),
            Internal::CardTimeout(space) => self.on_card_timeout(&space),
            Internal::SpaceDeleted(space) => {
                self.do_end_call(engine, space.clone()).await;
                self.admission.forget_space(&space);
                self.membership.pending_invites.remove(&space);
            }
            Internal::LeaveQuietly(space) => {
                if let Err(e) = self.do_leave(engine, space.clone(), false).await {
                    tracing::warn!(error = %e, space = ?space, "could not leave quietly");
                }
            }
            Internal::ConnectivityUp(space) => {
                // We just (re)connected to this space's overlay: announce our state
                // right away rather than waiting for the periodic sweep.
                self.beat_space(engine, &space, true).await;
                // If a call is active here, the media connection(s) may have dropped
                // with the overlay — re-dial + re-attest every current other member.
                // `connect_media` replaces a live connection, so this is safe to repeat.
                // It is TRANSPORT-only (no MLS commit), so it NEVER advances the epoch:
                // reconnect must not trigger the post-restart nonce-safety re-key (that
                // is a process-RESTART concern, DEFERRED.md).
                if self.call.media_spaces.contains(&space) {
                    let members: Vec<(DeviceId, IdentityId)> = engine.peer_devices(&space);
                    self.media_connect_members(&space, members.iter().map(|(d, _)| *d));
                    self.call
                        .media_peers
                        .insert(space.clone(), members.into_iter().collect());
                }
            }
        }
    }

    async fn on_tick<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        // Reap finished helper tasks without blocking (keeps the JoinSet small).
        while self.tasks.try_join_next().is_some() {}
        match engine.tick(now_ms()) {
            Ok(step) => self.drain(step).await,
            Err(e) => tracing::warn!(error = %e, "tick failed"),
        }
        // A finalized membership commit (above) frees the next queued add per
        // space — issue it now so serialized joiners drain one tick at a time.
        self.pump_all_invites(engine).await;
        // Context edits (DEFERRED.md #117) wait for the same in-flight gate.
        self.pump_context_edits(engine).await;
        // Deleted spaces (DEFERRED.md #119): forget each once it has relayed its
        // deletion long enough.
        self.pump_deleted_spaces(engine).await;
        self.pump_deletion_queries(engine);
        // Private channels follow their parent's membership (L9).
        self.pump_private_follow(engine).await;
        // The person's spaces follow them to every device of the account (R12).
        self.pump_linked_spaces(engine).await;
        // What the person read follows them to every device too (R17).
        self.pump_read_marks(engine).await;
        self.pump_settings(engine).await;
        // Calls: say where to dial us, and dial call members we cannot reach yet.
        self.pump_media_reach(engine).await;
        // Overlay halves a network break left apart: rejoin them (backoff, jitter).
        self.pump_overlay_redial(engine).await;
        // Offline invites (DEFERRED.md #8): ask the next contact of each pending
        // join that is due, and redeliver each due undelivered Welcome.
        self.pump_joins(engine).await;
        self.pump_mailbox(engine);
        // Relays: which spaces' folders sequence commits (D2), then start a due
        // exchange with each space's depot (detached).
        self.sync_commit_sequencers(engine);
        self.pump_depots(engine);
        self.pump_depot_media(engine);
        // Space icons other members set that we do not hold yet.
        if let Some(wanted) = self.space_icons_due(engine) {
            self.pump_space_icons(wanted).await;
        }
        // Profile pictures of cached profiles, ours included, not held (R19).
        if let Some(wanted) = self.avatars_due(engine) {
            self.pump_avatars(engine, wanted).await;
        }
        // Files a live message references that we do not hold (rule R1).
        self.pump_file_wants(engine).await;
        // Joins through the relay folder (docs/relay.md §8): a pending join looks
        // for its Welcome; members answer requests left there.
        self.pump_depot_joins(engine);
        self.pump_depot_join_scans(engine);
        // Keep each active call's media connections in step with its live roster: dial
        // a newly-added member, `disconnect_media` a departed one (a membership change
        // surfaces as an event but carries no identity, so we diff the roster here).
        let follow_ups = self.sync_all_media_connections(engine);
        self.follow_up_calls(engine, follow_ups).await;
        // Screen-share audiences: repeat our watching beats, forget silent watchers,
        // and retune each share's bitrate to its watchers' links.
        self.pump_watching(engine).await;
        self.pump_share_audiences();
        // Periodically refresh the blob GC keep-set so an expired file (just swept
        // above) drops out and its bytes are reclaimed on the store's next GC.
        let now = now_ms();
        if now.saturating_sub(self.last_protect_refresh_ms) >= PROTECT_REFRESH_INTERVAL_MS {
            self.last_protect_refresh_ms = now;
            self.refresh_protected_blobs(engine);
        }
        // Call-stats heartbeat (~every 2 s while any call is active): a one-line INFO
        // per active call so the manual bring-up can watch sent/recv climb both ways.
        if !self.call.call_stats.is_empty()
            && now.saturating_sub(self.call.last_stats_log_ms) >= CALL_STATS_LOG_INTERVAL_MS
        {
            self.call.last_stats_log_ms = now;
            for (space, stats) in &self.call.call_stats {
                tracing::info!(
                    ?space,
                    frames_sent = stats.frames_sent,
                    frames_recv = stats.frames_recv,
                    bytes_sent = stats.bytes_sent,
                    bytes_recv = stats.bytes_recv,
                    decode_errors = stats.decode_errors,
                    "call stats"
                );
            }
        }
        // Call-ping poll (~every 2 s while any call is active): read each participant's
        // existing media-connection RTT and surface it to the call UI. No-op with no
        // active call. FREE — it reads an estimate iroh already maintains (no traffic,
        // no new protocol); message-plane-only members have no media connection, so
        // they are never pinged.
        if !self.call.media_spaces.is_empty()
            && now.saturating_sub(self.call.last_rtt_poll_ms) >= RTT_POLL_INTERVAL_MS
        {
            self.call.last_rtt_poll_ms = now;
            self.poll_media_rtt();
        }
    }

    // === Command helpers ===

    // === Profile view-model (the GUI boundary) ===

    // === Own-avatar re-serve shim (stopgap pending FsStore, DEFERRED.md) ===

    // === Media plane: call lifecycle, dispatch, inbound, nonce-safety ===

    // === Learned-peer address book (durable reconnect bootstrap) ===

    // === Invite admission (BUG 1 dedup + BUG 2 serialization) ===

    // === The one shared drain: events, then every effect in order ===

    /// Dispatch every arm of an [`EngineStep`]: events to the stream, outbound
    /// frames to the overlay verbatim, key-exchange artifacts to their addressed
    /// peer. This is the SINGLE place effects leave the engine.
    async fn drain(&mut self, step: EngineStep) {
        // A behind-detection signal means we missed a commit and are stranded on a
        // stale epoch. Pull the gap over the reliable DIRECT space (the same
        // carrier as reconnect catch-up) rather than gossip — a stranded peer's
        // broadcasts may not reach established members. The engine already
        // rate-limits BehindDetected, so this does not spam; `schedule_catch_up` is
        // idempotent (replays apply in seq order, the missed commit before the app
        // frames encrypted to it).
        self.direct.note_events(&step.events);
        // Every carrier's messages pass here: collect the files they reference.
        self.note_wanted_files(&step.events);
        self.note_profile_updates(&step.events);
        for event in &step.events {
            match event {
                // A conversation has no overlay to catch up on: what it missed
                // comes back through the shared spaces' own catch-up.
                EngineEvent::BehindDetected { space, .. }
                    if !self.direct.spaces.contains(space) =>
                {
                    self.schedule_catch_up(space.clone());
                }
                // Someone else's commit changed the roster: owe the space a beat so
                // a newcomer whose arrival beat we missed still learns we are here.
                EngineEvent::MembershipChanged { space } => {
                    self.signals.owed_beat_ms.insert(space.clone(), now_ms());
                    // Which shared space's relay a conversation borrows may change.
                    self.depot.dirty.extend(self.direct.spaces.iter().cloned());
                }
                EngineEvent::DirectChanged(summary) => {
                    self.depot.dirty.insert(summary.conversation.clone());
                }
                // A context change may add, change or remove the space's relay.
                // It may also carry a new icon to fetch.
                EngineEvent::SpaceContextChanged { space, .. } => {
                    self.depot.dirty.insert(space.clone());
                    self.depot.dirty.extend(self.direct.spaces.iter().cloned());
                    self.space_icon_changed();
                }
                // A person's own entry landed: follow it soon (R12).
                EngineEvent::MessageReceived(message)
                    if matches!(message.content, Content::Personal(_)) =>
                {
                    self.linked.last_run_ms = 0;
                }
                EngineEvent::SpaceLeft(space) => {
                    self.forget_watch(space);
                    self.forget_depot(space);
                    self.forget_depot_joins(space);
                }
                // Leaving is per account: follow another device's leave (after this
                // step's effects, from the loop, which owns the engine).
                // A context edit whose commit lost its epoch is re-originated on
                // the winner's context (DEFERRED.md #117).
                EngineEvent::CommitRejected {
                    space,
                    intent: harmony_engine::CommitIntent::UpdateContext { edit },
                } => self.admission.requeue_edit(space, edit.clone()),
                // A deleted space (DEFERRED.md #119): hang up and stop sharing
                // there now; the space itself lingers, hidden, to relay.
                EngineEvent::SpaceDeleted { space, .. }
                    if self
                        .internal_tx
                        .try_send(Internal::SpaceDeleted(space.clone()))
                        .is_err() =>
                {
                    tracing::warn!(space = ?space, "could not queue a deleted space's hang-up");
                }
                EngineEvent::AccountLeftSpace(space)
                | EngineEvent::RemovedFromSpace { space, .. }
                    if self
                        .internal_tx
                        .try_send(Internal::LeaveQuietly(space.clone()))
                        .is_err() =>
                {
                    tracing::warn!(space = ?space, "could not queue a quiet leave");
                }
                _ => {}
            }
        }
        // Media-plane playback: decode inbound voice
        // frames into the call's audio sink BEFORE the events are forwarded. The events
        // are still forwarded afterward (a future "who's talking" indicator uses them).
        // A no-op when no call has an audio backend.
        // Voice rooms: learn who is in which channel's call from the logged call ops,
        // then drop media from members of ANOTHER room before anything plays or shows.
        let mut step = step;
        // Watching beats steer our screen share's audience; they never reach the app.
        self.note_watch_beats(&mut step.events);
        // Media address beats tell us where to dial call members; never forwarded.
        self.note_media_reach(&mut step.events);
        self.note_call_ops(&step.events);
        self.drop_other_rooms(&mut step.events);
        self.play_media_events(&step.events);
        // Translate inbound SCREEN-track frames into the GUI-facing `ScreenFrame` event
        // (the heavy fMP4 bytes move ONCE — into ScreenFrame — instead of being cloned
        // into both a raw `MediaFrame` and this). Voice frames + everything else pass
        // through unchanged. The engine never interprets these bytes (milestone screen-share).
        let forward = map_screen_frames(step.events);
        self.drain_events(forward);

        // Every side effect, in the order the engine produced it.
        for effect in step.effects {
            if self.direct.names_conversation(&effect) {
                self.direct.parked.push(effect);
                continue;
            }
            match effect {
                Effect::Broadcast(out) => self.broadcast(out).await,
                Effect::KeyExchange(artifact) => self.deliver_key_exchange(artifact),
                Effect::Profile(effect) => self.dispatch_profile_effect(effect),
                Effect::File(effect) => self.dispatch_file_effect(effect),
                // Media plane: fan the datagram out over the attested carrier.
                Effect::Media(out) => self.dispatch_media(out),
            }
        }
    }

    /// Broadcast one relay-framed frame on its space overlay, verbatim, and (for
    /// one of our own messages) start confirming that it reached a live overlay.
    async fn broadcast(&mut self, out: Outbound) {
        let space = out.space;
        let origin = out.origin;
        // Relays (docs/relay.md): every live frame of ours also goes to the space's
        // depot, whose upload then confirms the send (other members may all be
        // offline). In Relay only mode messages and catch-up skip gossip while the
        // relay works; while it fails they fall back to peers.
        let mut origin = origin;
        if let Some(mode) = self.depot_mode(&space) {
            let relay_only =
                mode == harmony_core_types::DepotMode::DepotOnly && !self.depot_failing(&space);
            match out.frame.split_first() {
                Some((&harmony_engine::TAG_LIVE, mls)) => {
                    self.depot_enqueue(&space, mls, origin.take());
                    if relay_only {
                        return;
                    }
                }
                Some((&harmony_engine::TAG_RELAY, _)) if relay_only => return,
                // A direct conversation's envelope (docs/direct-messages.md) is
                // kept in the folder too, whole, so the other person gets it
                // with nobody else online, under a writer that names no device.
                // The upload confirms its send, like a space frame's.
                Some((&harmony_engine::TAG_DIRECT, _)) => {
                    let sent = match (&out.conversation, origin.as_ref()) {
                        (Some(conversation), Some(message)) => {
                            Some((conversation.clone(), message.clone()))
                        }
                        _ => None,
                    };
                    if self.depot_enqueue_envelope(&space, &out.frame, sent) {
                        origin = None;
                    }
                }
                _ => {}
            }
        }
        let result = self.transport.broadcast(&space, out.frame).await;
        if let Err(e) = &result {
            tracing::warn!(error = %e, space = ?space, "broadcast failed");
        }
        // Confirm the send asynchronously (did it reach a live overlay?) so the
        // UI can show sent vs. failed without blocking the loop.
        if let Some(message) = origin {
            self.confirm_send(space, out.conversation, message, result.is_ok());
        }
    }

    /// Spawn a detached waiter that decides a send's outcome and reports it back
    /// over the internal space. Success = the broadcast went out AND the space
    /// has a gossip neighbor within `send_ack_timeout` (someone could receive it);
    /// failure = the broadcast errored, or no neighbor surfaced in time (the
    /// severed-after-reconnect case). This is NOT a per-message delivery ack —
    /// gossip is best-effort — only "did it reach a live overlay".
    /// A conversation's frame rides `space` (a shared space) but its outcome is
    /// reported for `conversation`.
    fn confirm_send(
        &mut self,
        space: SpaceId,
        conversation: Option<SpaceId>,
        message: MessageId,
        broadcast_ok: bool,
    ) {
        let transport = Arc::clone(&self.transport);
        let internal = self.internal_tx.clone();
        let timeout = self.send_ack_timeout;
        self.tasks.spawn(async move {
            let (ok, reason) = if !broadcast_ok {
                (false, Some("broadcast failed".to_string()))
            } else {
                match tokio::time::timeout(timeout, transport.wait_joined(&space)).await {
                    Ok(Ok(())) => (true, None),
                    Ok(Err(_)) => (false, Some("channel not joined".to_string())),
                    Err(_) => (
                        false,
                        Some("no connected peer within the send window".to_string()),
                    ),
                }
            };
            let _ = internal
                .send(Internal::SendOutcome {
                    space: conversation.unwrap_or(space),
                    message,
                    ok,
                    reason,
                })
                .await;
        });
    }

    /// Re-send a failed message by asking the engine to RE-ENCRYPT it at the
    /// space's current epoch (not replay stale bytes — an epoch change since the
    /// original send would have made those undecryptable). The resulting outbound
    /// is broadcast + re-confirmed via [`Self::drain`]. A no-op if the message is no
    /// longer in the log.
    async fn do_certify_device<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        device_key: SignatureKey,
        label: &str,
    ) -> Result<crate::DeviceGrant, RunnerError> {
        let step = engine.certify_device(device_key, label, now_ms())?;
        self.drain(step).await;
        let keystore = engine.keystore();
        let record = keystore
            .account()
            .to_record()
            .to_bytes()
            .map_err(|e| RunnerError::Engine(e.into()))?;
        Ok(crate::DeviceGrant {
            record,
            root: keystore.grant_root(),
            username: keystore.username().to_string(),
        })
    }

    async fn do_resend<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        message: MessageId,
    ) -> Result<(), RunnerError> {
        match engine.resend(&space, &message, now_ms()) {
            Ok(step) => {
                self.drain(step).await;
                Ok(())
            }
            Err(e) => Err(RunnerError::Engine(e)),
        }
    }

    /// Discard a (failed) message: remove it from the durable log via the engine
    /// (which emits [`EngineEvent::MessageDeleted`] and drops it from any pending
    /// send queue).
    async fn do_delete<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        message: MessageId,
    ) -> Result<(), RunnerError> {
        match engine.delete_message(&space, &message) {
            Ok(step) => {
                self.drain(step).await;
                Ok(())
            }
            Err(e) => Err(RunnerError::Engine(e)),
        }
    }

    /// Forward events to the app: media events to the lossy media stream, every
    /// other event to the lossless state stream. Never blocks the protocol loop; a
    /// closed state stream (no consumer) is ignored.
    fn drain_events(&mut self, events: Vec<EngineEvent>) {
        for event in events {
            if crate::media_stream::is_media_event(&event) {
                self.media_events.send(event);
            } else {
                let _ = self.events.send(event);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::call::*;
    use super::files::*;
    use super::membership::*;
    use super::*;

    /// #24: the first report always goes out, later ones at most once per interval,
    /// and the final (complete) report is never throttled.
    #[test]
    fn progress_throttle_rate_limits_but_always_reports_first_and_last() {
        let t0 = Instant::now();
        let mut throttle = ProgressThrottle::new(Duration::from_millis(250));
        assert!(throttle.should_report(t0, 10, 1_000), "first report");
        assert!(!throttle.should_report(t0 + Duration::from_millis(100), 20, 1_000));
        assert!(!throttle.should_report(t0 + Duration::from_millis(249), 30, 1_000));
        assert!(throttle.should_report(t0 + Duration::from_millis(250), 40, 1_000));
        // The interval restarts from the last report that went out.
        assert!(!throttle.should_report(t0 + Duration::from_millis(400), 50, 1_000));
        assert!(
            throttle.should_report(t0 + Duration::from_millis(401), 1_000, 1_000),
            "the final report is never throttled"
        );
    }

    /// Voice rooms: a member's newest call op (by `(logical, id)`, whatever the
    /// arrival order) says which room they are in, and only a member KNOWN to be in
    /// another room is filtered out.
    #[test]
    fn rooms_follow_the_newest_call_op_and_filter_only_known_strangers() {
        use harmony_core_types::{CallEvent, SendTime};
        let who = |n: u8| IdentityId([n; 32]);
        let room = |n: u8| ChannelId([n; 32]);
        let op = |tag: u8, author: u8, logical: u64, event: CallEvent| Message {
            id: MessageId([tag; 32]),
            space: SpaceId([1; 32]),
            author: who(author),
            time: SendTime {
                logical,
                wall_clock_ms: 0,
            },
            content: Content::Call(event),
            lifetime_ms: None,
        };
        let ops = [
            op(1, 1, 1, CallEvent::Join(room(6))),
            op(2, 2, 2, CallEvent::Join(room(7))),
            op(3, 3, 3, CallEvent::Join(room(7))),
            op(4, 3, 5, CallEvent::Leave(room(7))),
            // Invalid (#general is a text channel): ignored.
            op(5, 1, 9, CallEvent::Join(ChannelId::GENERAL)),
            // Not a call op: ignored.
            Message {
                content: Content::Leave,
                ..op(6, 2, 10, CallEvent::Join(room(6)))
            },
        ];
        let fold = |ops: &[Message]| {
            let mut rooms = HashMap::new();
            for op in ops {
                note_call_op(&mut rooms, op);
            }
            rooms
        };
        let rooms = fold(&ops);
        let mut reversed = ops.to_vec();
        reversed.reverse();
        assert_eq!(rooms, fold(&reversed), "arrival order must not matter");
        assert_eq!(rooms.get(&who(1)).map(|r| r.1), Some(Some(room(6))));
        assert_eq!(rooms.get(&who(2)).map(|r| r.1), Some(Some(room(7))));
        assert_eq!(rooms.get(&who(3)).map(|r| r.1), Some(None));
        // In room 7: the room-6 member is filtered, the roommate is not; someone
        // who left, or whom we know nothing about, is let through.
        assert!(in_other_room(Some(&rooms), &who(1), room(7)));
        assert!(!in_other_room(Some(&rooms), &who(2), room(7)));
        assert!(!in_other_room(Some(&rooms), &who(3), room(7)));
        assert!(!in_other_room(Some(&rooms), &who(9), room(7)));
        assert!(!in_other_room(None, &who(1), room(7)));
        assert!(in_other_room(Some(&rooms), &who(2), room(6)));
    }

    /// One room per account: when the newest call op of OUR account joins another
    /// room than the one this device is in, another of our devices took the call
    /// there and this one must hang up. Our own join, a leave, or an older op from
    /// the other device (catch-up) must not.
    #[test]
    fn a_newer_join_elsewhere_by_our_account_takes_the_call_over() {
        use harmony_core_types::{CallEvent, SendTime};
        let me = IdentityId([1; 32]);
        let room = |n: u8| ChannelId([n; 32]);
        let op = |tag: u8, logical: u64, event: CallEvent| Message {
            id: MessageId([tag; 32]),
            space: SpaceId([1; 32]),
            author: me.clone(),
            time: SendTime {
                logical,
                wall_clock_ms: 0,
            },
            content: Content::Call(event),
            lifetime_ms: None,
        };
        let mut rooms = HashMap::new();
        // This device joined room 7.
        note_call_op(&mut rooms, &op(1, 10, CallEvent::Join(room(7))));
        assert!(!in_other_room(Some(&rooms), &me, room(7)));
        // An OLDER join elsewhere by our other device arrives late: nothing happens.
        note_call_op(&mut rooms, &op(2, 5, CallEvent::Join(room(8))));
        assert!(!in_other_room(Some(&rooms), &me, room(7)));
        // A NEWER one: the call moved to that device.
        note_call_op(&mut rooms, &op(3, 11, CallEvent::Join(room(8))));
        assert!(in_other_room(Some(&rooms), &me, room(7)));
        // The leave this device then logs settles it (and the other device, in room
        // 8, sees no reason to hang up).
        note_call_op(&mut rooms, &op(4, 12, CallEvent::Leave(room(7))));
        assert!(!in_other_room(Some(&rooms), &me, room(7)));
        assert!(!in_other_room(Some(&rooms), &me, room(8)));
    }

    /// People in a call announce their room again only for a new ACCOUNT.
    #[test]
    fn only_a_new_account_triggers_a_room_announcement() {
        let me = IdentityId([1; 32]);
        let dev = |n: u8| DeviceId([n; 16]);
        let who = |n: u8| IdentityId([n; 32]);
        let previous = BTreeMap::from([(dev(2), who(2))]);
        assert!(!new_account_joined(&previous, &previous, &me));
        // Another device of a known member, or of ours: no.
        let more = BTreeMap::from([(dev(2), who(2)), (dev(3), who(2)), (dev(4), me.clone())]);
        assert!(!new_account_joined(&previous, &more, &me));
        // A new member: yes. A departure: no.
        let grown = BTreeMap::from([(dev(2), who(2)), (dev(5), who(5))]);
        assert!(new_account_joined(&previous, &grown, &me));
        assert!(!new_account_joined(&grown, &previous, &me));
    }

    /// `frame_rms` is 0 for silence/empty and tracks amplitude for a constant signal.
    #[test]
    fn frame_rms_matches_amplitude() {
        assert_eq!(frame_rms(&[]), 0.0);
        assert_eq!(frame_rms(&[0i16; 960]), 0.0);
        // A constant |x| = 1000 frame has RMS exactly 1000.
        let flat = [1000i16; 960];
        assert!((frame_rms(&flat) - 1000.0).abs() < 1.0);
        // Below vs. above the speaking threshold.
        assert!(frame_rms(&[100i16; 960]) < SPEAKING_RMS_THRESHOLD);
        assert!(frame_rms(&[2000i16; 960]) > SPEAKING_RMS_THRESHOLD);
    }

    /// The debounced VAD: it flips to SPEAKING the moment energy crosses the threshold,
    /// holds through brief sub-threshold gaps, and flips back to SILENT only after the
    /// hold window of continuous quiet — emitting `changed` ONLY on the two flips.
    #[test]
    fn speaking_next_debounces_with_a_hold_window() {
        let loud = SPEAKING_RMS_THRESHOLD + 100.0;
        let quiet = SPEAKING_RMS_THRESHOLD - 100.0;
        let mut st = VadState::default();
        let mut now = 1_000u64;

        // Silent input keeps it silent — no flip.
        let (next, changed) = speaking_next(st, quiet, now);
        assert!(!next.speaking && !changed, "stays silent on quiet");
        st = next;

        // First loud frame flips it to speaking (the only flip on the way up).
        now += 20;
        let (next, changed) = speaking_next(st, loud, now);
        assert!(next.speaking && changed, "flips to speaking on loud");
        st = next;

        // Continued loud audio holds speaking, no further flips.
        for _ in 0..5 {
            now += 20;
            let (next, changed) = speaking_next(st, loud, now);
            assert!(next.speaking && !changed, "holds speaking, no repeat event");
            st = next;
        }

        // A brief quiet gap WITHIN the hold window does NOT drop it (no flicker).
        let loud_anchor = st.last_loud_ms;
        now = loud_anchor + SPEAKING_HOLD_MS - 20;
        let (next, changed) = speaking_next(st, quiet, now);
        assert!(
            next.speaking && !changed,
            "brief sub-threshold gap is held, not flipped"
        );
        st = next;

        // Once the silence persists past the hold window, it flips back to silent (once).
        now = loud_anchor + SPEAKING_HOLD_MS + 1;
        let (next, changed) = speaking_next(st, quiet, now);
        assert!(!next.speaking && changed, "flips to silent after the hold");
        st = next;

        // And then stays silent without re-emitting.
        now += 20;
        let (next, changed) = speaking_next(st, quiet, now);
        assert!(!next.speaking && !changed, "stays silent, no repeat event");
    }

    /// The startup nonce-safety decision (milestone media-nonce-persist): a restored
    /// reservation resumes the counter INSTANTLY; its ABSENCE falls back to the forced
    /// epoch-advance gate (the [`RunnerError::MediaRekeying`] path). A missing
    /// reservation must NEVER risk a reuse — it only costs the slow path.
    #[test]
    fn media_restore_action_resumes_or_falls_back_to_the_rekey_gate() {
        // A durable reservation -> resume exactly at it, no epoch advance.
        assert_eq!(
            media_restore_action(Some(4096)),
            MediaRestore::ResumeAt(4096)
        );
        assert_eq!(media_restore_action(Some(0)), MediaRestore::ResumeAt(0));
        // No reservation (legacy DB / never sent this epoch) -> the epoch-advance fallback.
        assert_eq!(media_restore_action(None), MediaRestore::GateRekey);
    }

    /// Media dial candidates: learned peers first, then gossip neighbours not
    /// already among them (deduped by endpoint key).
    #[test]
    fn media_candidates_add_unknown_gossip_neighbours_after_learned_peers() {
        use crate::loop_state::call::with_neighbors;
        let peer = |k: u8, port: u16| PeerAddr {
            endpoint_pubkey: [k; 32],
            direct_addrs: vec![std::net::SocketAddr::from(([127, 0, 0, 1], port))],
            relay_url: None,
        };
        let out = with_neighbors(vec![peer(1, 1)], vec![peer(1, 9), peer(2, 2)]);
        assert_eq!(out, vec![peer(1, 1), peer(2, 2)]);
        assert_eq!(
            with_neighbors(Vec::new(), vec![peer(3, 3)]),
            vec![peer(3, 3)]
        );
    }

    /// A roster change owes the space one beat (after a short delay), so a
    /// newcomer whose arrival beat we missed still learns we are online.
    #[test]
    fn a_beat_is_owed_after_the_roster_grows_until_one_answers_it() {
        use crate::loop_state::signals::{owed_beat_due, MEMBER_ADDED_BEAT_DELAY_MS as D};
        // Not yet: the newcomer may still be joining.
        assert!(!owed_beat_due(1_000, None, 1_000 + D - 1));
        // Due once the delay has passed and we have not beaten since.
        assert!(owed_beat_due(1_000, None, 1_000 + D));
        assert!(owed_beat_due(1_000, Some(900), 1_000 + D));
        // A beat sent before the newcomer could hear it does not count...
        assert!(owed_beat_due(1_000, Some(1_000 + D - 1), 1_000 + D + 10));
        // ...one sent after the delay does.
        assert!(!owed_beat_due(1_000, Some(1_000 + D), 1_000 + D + 10));
    }

    /// The typing-beat throttle: first keystroke beats, repeats wait for the
    /// interval, and a sent message re-arms it.
    #[test]
    fn should_send_typing_throttles_but_rearms_after_a_message() {
        // First keystroke on a space always beats.
        assert!(should_send_typing(None, None, 1_000, 4_000));
        // Within the interval: no beat.
        assert!(!should_send_typing(Some(1_000), None, 4_999, 4_000));
        assert!(!should_send_typing(Some(1_000), Some(500), 4_999, 4_000));
        // At the interval: beat again.
        assert!(should_send_typing(Some(1_000), None, 5_000, 4_000));
        // We sent a message after the last beat: the next keystroke beats at once.
        assert!(should_send_typing(Some(1_000), Some(2_000), 2_100, 4_000));
        // A backwards clock never panics and simply waits.
        assert!(!should_send_typing(Some(9_000), None, 1_000, 4_000));
    }

    /// The OFF-THREAD screen encode pipeline (milestone screen-hwencode): driving
    /// [`run_screen_worker`] with a synthetic capture + a real [`ScreenEncoder`] (no display
    /// or device), the worker emits [`ScreenSegmentMsg`]s tagged with the sharing space +
    /// its generation, the stream opens on a keyframe with the periodic-IDR / P-frame cadence,
    /// and the stop signal makes the thread exit so it joins cleanly. Proves the worker plumbing
    /// without a display; the keyframe cadence holds regardless of which encoder backend the
    /// platform selects (software openh264, or VideoToolbox on the macOS runner).
    #[test]
    #[allow(clippy::expect_used)]
    fn screen_worker_emits_segments_and_stops_cleanly() {
        let (w, h) = (160u32, 120u32);
        let fps = 12u32;
        let cfg = EncodeConfig {
            fps,
            bitrate_bps: 2_500_000,
        };
        let period = cfg.idr_interval() as usize; // 24
        let generation = 7u64;
        let space = SpaceId::from_label("screen-worker-test");

        let capture: Box<dyn ScreenCapture + Send> =
            Box::new(harmony_screen::SyntheticScreenCapture::new(w, h).expect("capture"));
        let encoder = ScreenEncoder::new(w, h, cfg).expect("encoder");

        // A large buffer so the worker never blocks here; the worker `fps` arg is PACING only
        // (set high to run the test fast) — the IDR cadence comes from the encoder's config.
        let (tx, mut rx) = mpsc::channel::<ScreenSegmentMsg>(512);
        let control = Arc::new(watch::ShareControl::new(cfg.bitrate_bps));
        let worker_control = Arc::clone(&control);
        let worker_space = space.clone();
        let handle = std::thread::spawn(move || {
            run_screen_worker(
                worker_space,
                generation,
                capture,
                encoder,
                1000,
                tx,
                worker_control,
            )
        });

        // Collect two GOPs' worth of segments. `blocking_recv` works outside a tokio runtime.
        let want = period * 2 + 1;
        let mut flags = Vec::with_capacity(want);
        for _ in 0..want {
            let msg = rx.blocking_recv().expect("a segment");
            assert_eq!(
                msg.space, space,
                "segment is tagged with the sharing channel"
            );
            assert_eq!(
                msg.generation, generation,
                "segment carries the worker generation"
            );
            let segment = msg.segment.expect("a frame, not an end marker");
            assert!(!segment.bytes.is_empty(), "a segment has bytes");
            flags.push(segment.keyframe);
        }

        // Stop + join: drain so a worker parked on a full send could proceed (not needed with
        // the large buffer here), then the stop flag makes it exit promptly.
        control.stop.store(true, Ordering::Relaxed);
        while rx.try_recv().is_ok() {}
        handle.join().expect("worker thread joined cleanly");

        // The stream opens on a keyframe, with P-frames between IDRs and a periodic IDR at
        // ≈ 2*fps — the same contract the encoder tests assert, now end-to-end through the worker.
        assert!(
            flags[0],
            "the worker's first segment is a keyframe: {flags:?}"
        );
        assert!(
            flags[1..period].iter().any(|k| !k),
            "P-frames appear between IDRs: {flags:?}"
        );
        let kf_idx: Vec<usize> = flags
            .iter()
            .enumerate()
            .filter(|(_, k)| **k)
            .map(|(i, _)| i)
            .collect();
        assert!(kf_idx.len() >= 2, "an IDR recurs periodically: {kf_idx:?}");
        assert!(
            (period - 2..=period + 2).contains(&kf_idx[1]),
            "IDR period ≈ 2*fps: {kf_idx:?}"
        );
    }

    /// The worker follows its controls: a keyframe request lands on the next frame even
    /// mid-GOP, and a new target bitrate is applied without breaking the stream.
    #[test]
    #[allow(clippy::expect_used)]
    fn screen_worker_forces_keyframes_and_follows_the_bitrate() {
        let (w, h) = (64u32, 48u32);
        let cfg = EncodeConfig {
            fps: 12,
            bitrate_bps: 500_000,
        };
        let capture: Box<dyn ScreenCapture + Send> =
            Box::new(harmony_screen::SyntheticScreenCapture::new(w, h).expect("capture"));
        let encoder = ScreenEncoder::new(w, h, cfg).expect("encoder");
        let (tx, mut rx) = mpsc::channel::<ScreenSegmentMsg>(1);
        let control = Arc::new(watch::ShareControl::new(cfg.bitrate_bps));
        let worker_control = Arc::clone(&control);
        let handle = std::thread::spawn(move || {
            run_screen_worker(
                SpaceId::from_label("screen-controls"),
                1,
                capture,
                encoder,
                1000,
                tx,
                worker_control,
            )
        });
        let mut next = || {
            rx.blocking_recv()
                .and_then(|msg| msg.segment)
                .expect("a segment")
                .keyframe
        };
        assert!(next(), "opens on a keyframe");
        for _ in 0..3 {
            next();
        }
        // The channel holds one segment, so at most two frames are already encoded.
        control.keyframe.store(true, Ordering::Relaxed);
        let forced = (0..4).any(|_| next());
        assert!(
            forced,
            "a requested keyframe comes long before the 24-frame GOP ends"
        );
        control.bitrate_bps.store(200_000, Ordering::Relaxed);
        for _ in 0..4 {
            next();
        }
        control.stop.store(true, Ordering::Relaxed);
        drop(rx);
        handle.join().expect("worker exits");
    }

    /// A capture that yields `frames` synthetic frames and then reports it ENDED (the shared
    /// window closed).
    struct EndingCapture {
        inner: harmony_screen::SyntheticScreenCapture,
        left: usize,
    }

    impl ScreenCapture for EndingCapture {
        fn next_frame(&mut self) -> Option<harmony_screen::RawFrame> {
            self.left = self.left.checked_sub(1)?;
            self.inner.next_frame()
        }
        fn dimensions(&self) -> (u32, u32) {
            self.inner.dimensions()
        }
        fn ended(&self) -> bool {
            self.left == 0
        }
    }

    /// When the capture source ends by itself, the worker sends the frames it had, then ONE
    /// end marker (`segment: None`) with its generation, and exits on its own (no stop flag).
    #[test]
    #[allow(clippy::expect_used)]
    fn screen_worker_reports_an_ended_source_and_exits() {
        let (w, h) = (64u32, 48u32);
        let cfg = EncodeConfig {
            fps: 12,
            bitrate_bps: 500_000,
        };
        let capture: Box<dyn ScreenCapture + Send> = Box::new(EndingCapture {
            inner: harmony_screen::SyntheticScreenCapture::new(w, h).expect("capture"),
            left: 3,
        });
        let encoder = ScreenEncoder::new(w, h, cfg).expect("encoder");
        let (tx, mut rx) = mpsc::channel::<ScreenSegmentMsg>(16);
        let control = Arc::new(watch::ShareControl::new(cfg.bitrate_bps));
        let space = SpaceId::from_label("screen-ends");
        let worker_space = space.clone();
        let handle = std::thread::spawn(move || {
            run_screen_worker(worker_space, 9, capture, encoder, 1000, tx, control)
        });
        handle
            .join()
            .expect("worker exits by itself once the source ends");
        let mut frames = 0;
        let mut ends = 0;
        while let Ok(msg) = rx.try_recv() {
            assert_eq!(msg.space, space);
            assert_eq!(msg.generation, 9);
            match msg.segment {
                Some(_) => {
                    assert_eq!(ends, 0, "no frame after the end marker");
                    frames += 1;
                }
                None => ends += 1,
            }
        }
        assert_eq!(ends, 1, "exactly one end marker");
        assert!(frames >= 1, "the frames before the end were still sent");
    }

    /// A capture that delivers `frames` frames and then nothing (a still screen, or a game
    /// in exclusive full screen that Windows cannot capture), without ending.
    struct StillCapture {
        inner: harmony_screen::SyntheticScreenCapture,
        left: usize,
    }

    impl ScreenCapture for StillCapture {
        fn next_frame(&mut self) -> Option<harmony_screen::RawFrame> {
            self.left = self.left.checked_sub(1)?;
            self.inner.next_frame()
        }
        fn dimensions(&self) -> (u32, u32) {
            self.inner.dimensions()
        }
        fn ended(&self) -> bool {
            false
        }
    }

    /// Alex's share of a full-screen game (2026-12-29) went to "loading" and then a black,
    /// frozen tile: while the capture delivers nothing new, no frame left at all, so
    /// watchers timed the share out (2 s). The worker must keep sending the last picture.
    #[test]
    #[allow(clippy::expect_used)]
    fn screen_share_keeps_sending_the_last_frame_while_the_screen_is_still() {
        let (w, h) = (64u32, 48u32);
        let cfg = EncodeConfig {
            fps: 12,
            bitrate_bps: 500_000,
        };
        let capture: Box<dyn ScreenCapture + Send> = Box::new(StillCapture {
            inner: harmony_screen::SyntheticScreenCapture::new(w, h).expect("capture"),
            left: 1,
        });
        let encoder = ScreenEncoder::new(w, h, cfg).expect("encoder");
        let (tx, mut rx) = mpsc::channel::<ScreenSegmentMsg>(16);
        let control = Arc::new(watch::ShareControl::new(cfg.bitrate_bps));
        let worker_control = Arc::clone(&control);
        let started = std::time::Instant::now();
        let handle = std::thread::spawn(move || {
            run_screen_worker(
                SpaceId::from_label("screen-still"),
                1,
                capture,
                encoder,
                100,
                tx,
                worker_control,
            )
        });
        let first = rx
            .blocking_recv()
            .and_then(|m| m.segment)
            .expect("first frame");
        assert!(first.keyframe);
        let second = rx
            .blocking_recv()
            .and_then(|m| m.segment)
            .expect("a repeat");
        let waited = started.elapsed();
        assert!(!second.bytes.is_empty());
        assert!(
            waited >= screen::SCREEN_REPEAT_AFTER && waited < screen::SCREEN_REPEAT_AFTER * 2,
            "the last frame is sent again after about {:?}, not {waited:?}",
            screen::SCREEN_REPEAT_AFTER
        );
        control.stop.store(true, Ordering::Relaxed);
        drop(rx);
        handle.join().expect("worker exits");
    }

    use std::cell::Cell;
    use std::net::{Ipv4Addr, SocketAddr};

    /// A zero-delay backoff with the SAME number of retries as production, so the retry COUNT is
    /// exercised but the test never actually sleeps (deterministic + fast under --test-threads=1).
    const TEST_BACKOFF: &[Duration] = &[Duration::ZERO; 4];

    /// Fix B — the bounded retry SUCCEEDS once the dial does: a fake send that fails the first
    /// `fail_first` attempts then succeeds drives `retry_send_direct` to exactly `fail_first + 1`
    /// calls and returns (no panic, no hang). Proves a transiently-unreachable peer is reached on
    /// a later attempt instead of being stranded on the first timed-out dial.
    #[tokio::test]
    async fn retry_send_direct_succeeds_after_transient_failures() {
        for fail_first in 0..=TEST_BACKOFF.len() {
            let calls = Cell::new(0usize);
            retry_send_direct(TEST_BACKOFF, b"payload".to_vec(), |payload| {
                // The driver must hand each attempt the SAME bytes (a dial consumes the Vec).
                assert_eq!(payload, b"payload");
                let n = calls.get() + 1;
                calls.set(n);
                async move {
                    if n <= fail_first {
                        Err(harmony_transport::TransportError::NotStarted)
                    } else {
                        Ok(())
                    }
                }
            })
            .await;
            assert_eq!(
                calls.get(),
                fail_first + 1,
                "stops dialing the instant a retry succeeds (failed {fail_first} first)"
            );
        }
    }

    /// Fix B — the retry is BOUNDED: a fake send that ALWAYS fails is attempted exactly
    /// `1 + backoff.len()` times (the immediate try plus one per backoff entry) and then gives
    /// up (returns) rather than looping forever.
    #[tokio::test]
    async fn retry_send_direct_gives_up_after_the_bounded_schedule() {
        let calls = Cell::new(0usize);
        retry_send_direct(TEST_BACKOFF, Vec::new(), |_payload| {
            calls.set(calls.get() + 1);
            async { Err(harmony_transport::TransportError::NotStarted) }
        })
        .await;
        assert_eq!(
            calls.get(),
            1 + TEST_BACKOFF.len(),
            "an always-failing dial is attempted 1 + backoff.len() times, then gives up"
        );
    }

    /// #105: minted topic keys are fresh per space (two founders of "general"
    /// never share a topic), and the Welcome envelope carries the key to the joiner
    /// byte-for-byte.
    #[test]
    #[allow(clippy::expect_used)]
    fn topic_keys_are_fresh_and_ride_the_welcome() {
        let a = generate_topic_key().expect("rng");
        let b = generate_topic_key().expect("rng");
        assert_ne!(a, b, "each created channel gets its own random topic key");
        assert_ne!(a.0, [0u8; 32], "the key is filled, not left zeroed");

        let from = PeerAddr {
            endpoint_pubkey: [7u8; 32],
            direct_addrs: vec![],
            relay_url: None,
        };
        let payload = encode_kx_envelope(
            from,
            KxArtifact::Welcome {
                space: SpaceId::from_label("general"),
                bytes: vec![9, 9],
                topic_key: a.clone(),
                state: Some(vec![3; 8]),
            },
        )
        .expect("encode");
        let env: KxEnvelope = postcard::from_bytes(&payload).expect("decode");
        match env.artifact {
            KxArtifact::Welcome { topic_key, .. } => assert_eq!(topic_key, a),
            other => panic!("expected a Welcome, got {other:?}"),
        }
        // The key never reaches a log through `Debug`.
        assert_eq!(format!("{a:?}"), "TopicKey(<redacted>)");
    }

    /// The PRODUCTION schedule is the documented five-attempt / ≈15 s shape, so a real stranded
    /// Welcome is retried (not dropped) without holding a dial open unboundedly.
    #[test]
    fn direct_send_backoff_is_five_attempts_over_about_fifteen_seconds() {
        assert_eq!(
            DIRECT_SEND_BACKOFF.len(),
            4,
            "1 immediate + 4 retries = 5 attempts"
        );
        let total: Duration = DIRECT_SEND_BACKOFF.iter().copied().sum();
        assert_eq!(
            total,
            Duration::from_secs(15),
            "≈15 s of cumulative backoff"
        );
    }

    /// Fix A — the reply-to envelope carries EXACTLY the address it is handed (the fresh
    /// `local_peer_addr` read at send time), not whatever stale snapshot `direct_send` holds.
    /// Encoding the SAME artifact under a poor vs. a rich address yields envelopes that decode
    /// back to the respective `from`, so the round-trip proves the carried reply-to tracks the
    /// CURRENT address (the whole point of Fix A).
    #[test]
    #[allow(clippy::expect_used)]
    fn encode_kx_envelope_carries_the_given_reply_to_address() {
        let space = SpaceId::from_label("kx-from-test");
        let artifact = || KxArtifact::Welcome {
            space: space.clone(),
            bytes: vec![1, 2, 3, 4],
            topic_key: TopicKey([5u8; 32]),
            state: None,
        };

        // The address-poor spawn-time snapshot: no direct addrs, no relay.
        let poor = PeerAddr {
            endpoint_pubkey: [7u8; 32],
            direct_addrs: vec![],
            relay_url: None,
        };
        // The address-rich live address discovery/relay convergence later yields.
        let rich = PeerAddr {
            endpoint_pubkey: [7u8; 32],
            direct_addrs: vec![SocketAddr::from((Ipv4Addr::new(192, 168, 1, 9), 4321))],
            relay_url: Some("https://relay.example/".to_string()),
        };

        let poor_payload = encode_kx_envelope(poor.clone(), artifact()).expect("encode poor");
        let rich_payload = encode_kx_envelope(rich.clone(), artifact()).expect("encode rich");

        let poor_env: KxEnvelope = postcard::from_bytes(&poor_payload).expect("decode poor");
        let rich_env: KxEnvelope = postcard::from_bytes(&rich_payload).expect("decode rich");

        // Each envelope reflects the address it was built with — NOT some shared snapshot.
        assert_eq!(
            poor_env.from, poor,
            "envelope carries the address it was handed"
        );
        assert_eq!(
            rich_env.from, rich,
            "a fresher address yields a richer reply-to"
        );
        // And the rich reply-to is the one a peer can actually dial back (direct addr + relay).
        assert!(!rich_env.from.direct_addrs.is_empty() && rich_env.from.relay_url.is_some());
        assert!(poor_env.from.direct_addrs.is_empty() && poor_env.from.relay_url.is_none());
    }
}
