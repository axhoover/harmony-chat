//! Joins through a space's relay folder (docs/relay.md §8), so a newcomer and a
//! member need not be online at the same time.
//!
//! - **Joiner.** An invite link that carries the relay link
//!   ([`crate::JoinTicket::relay`]) makes the pending join ALSO leave its request in
//!   the invite's join folder (`harmony_depot::join`), next to the usual direct asks
//!   to the invite's contacts. It polls the folder for a Welcome and joins from it
//!   with [`Engine::join_from_sealed_welcome`] (the topic key is sealed under the
//!   Welcome's epoch). A status a member left (waiting for approval, refused) is
//!   shown but never ends the join: anyone holding the invite could have written it.
//! - **Member.** Every member with a working relay scans the join folders of the
//!   space's live invites. A request goes through the SAME checks as a direct one
//!   ([`Engine::admission`] now and again when the add is issued, then the add
//!   commit every member authorizes). Before admitting, a member CLAIMS the request
//!   and checks a few seconds later that its claim is the one that stuck, so two
//!   members polling at once do not both add the joiner (the single-concurrent-
//!   commit invariant, DEFERRED.md #5; a race that slips past is the ordinary
//!   two-commit conflict the resolver settles). The Welcome goes into the folder
//!   from the durable Welcome mailbox ([`crate::WelcomeRoute::Relay`]) and is kept
//!   there for the mailbox's lifetime, rewritten whenever a scan finds the request
//!   still unanswered.

use std::collections::{BTreeSet, HashMap, HashSet};

use harmony_account::invite::{InviteProof, InviteSecret};
use harmony_core_types::{Admission, DepotAccess, DepotMode, InviteKey};
use harmony_depot::join::{CLAIM_TTL_MS, MAX_REQUESTS_PER_SCAN};
use harmony_depot::{
    JoinClaim, JoinClient, JoinKeys, JoinRequestFile, JoinScan, JoinStatus, JoinWelcome, Tag,
};

use super::*;

/// How often a joiner looks for its Welcome during its first [`JOINER_FAST_FOR`].
pub(crate) const JOINER_POLL_FAST: Duration = Duration::from_secs(15);
/// ... and after that.
pub(crate) const JOINER_POLL_SLOW: Duration = Duration::from_secs(60);
pub(crate) const JOINER_FAST_FOR: Duration = Duration::from_secs(10 * 60);
/// How often a joiner rewrites its request (a member may have tidied it away;
/// rewriting also keeps it fresh for [`harmony_depot::join::JOIN_FILE_TTL_MS`]).
pub(crate) const JOINER_REPOST: Duration = Duration::from_secs(60 * 60);
/// Longest wait between tries while the relay fails.
pub(crate) const JOIN_MAX_BACKOFF: Duration = Duration::from_secs(300);
/// How often a member scans its space's join folders: in Relay only mode, and
/// with peers too.
pub(crate) const MEMBER_SCAN_ONLY: Duration = Duration::from_secs(30);
pub(crate) const MEMBER_SCAN_WITH_PEERS: Duration = Duration::from_secs(60);
/// Most invites whose folders one scan reads (the newest live ones).
pub(crate) const MAX_SCANNED_INVITES: usize = 8;
/// How long a member waits after claiming a request before checking that its
/// claim is the one that stuck.
pub(crate) const CLAIM_SETTLE: Duration = Duration::from_secs(5);

/// A pending join that also waits in the relay folder.
pub(crate) struct JoinerLink {
    client: JoinClient,
    generation: u64,
    /// Our request's id, once written.
    request: Option<Tag>,
    posted: Option<Instant>,
    busy: bool,
    next_at: Instant,
    failures: u32,
    started: Instant,
    last_status: Option<JoinStatus>,
}

/// One space's scanning of its invites' join folders.
#[derive(Default)]
pub(crate) struct MemberScan {
    busy: bool,
    next_at: Option<Instant>,
    failures: u32,
    /// The requests read so far, by `(invite, id)`, with the version read.
    cache: HashMap<(InviteKey, Tag), (Option<u64>, JoinRequestFile)>,
    /// Requests we are claiming right now.
    claiming: HashSet<(InviteKey, Tag)>,
}

/// What one joiner poll found.
pub(crate) struct JoinerPoll {
    space: SpaceId,
    generation: u64,
    outcome: Result<JoinerFound, String>,
}

struct JoinerFound {
    request: Tag,
    posted: bool,
    welcome: Option<JoinWelcome>,
    status: Option<JoinStatus>,
}

/// What one member scan found.
pub(crate) struct MemberScanResult {
    space: SpaceId,
    outcome: Result<Vec<(InviteKey, JoinScan)>, String>,
}

/// The outcome of a claim.
pub(crate) struct ClaimResult {
    space: SpaceId,
    invite: InviteKey,
    request: Tag,
    held: Result<bool, String>,
}

/// One invite's folder to scan: its client and the request versions we hold.
type ScanJob = (InviteKey, JoinClient, BTreeSet<(Tag, Option<u64>)>);

fn backoff(failures: u32) -> Duration {
    let secs = 5u64.saturating_mul(1u64 << failures.min(6));
    Duration::from_secs(secs).min(JOIN_MAX_BACKOFF)
}

impl LoopState {
    // === Joiner ===

    /// Start waiting in the relay folder for `space`'s pending join, if its
    /// ticket carries a relay link and the invite's secret. Idempotent.
    pub(crate) fn start_depot_join<S: RunnerStore>(&mut self, engine: &Engine<S>, space: &SpaceId) {
        if self.depot.joins.contains_key(space) || engine.epoch(space).is_some() {
            return;
        }
        let Some(ticket) = self.admission.tickets.get(space) else {
            return;
        };
        // Without the invite's topic check a Welcome from the folder could never
        // be accepted, so there is no point waiting there.
        let (Some(relay), Some(seed), Some(_)) =
            (ticket.relay.clone(), ticket.invite, ticket.topic_check)
        else {
            return;
        };
        let Some(client) = self.join_client(space, &relay, InviteSecret::from_seed(seed).public())
        else {
            return;
        };
        self.depot.generation += 1;
        let now = Instant::now();
        self.depot.joins.insert(
            space.clone(),
            JoinerLink {
                client,
                generation: self.depot.generation,
                request: None,
                posted: None,
                busy: false,
                next_at: now,
                failures: 0,
                started: now,
                last_status: None,
            },
        );
        tracing::info!(space = ?space, "join request will also wait in the relay folder");
    }

    /// A join client for `invite`'s folder of `space` at `access` (validated:
    /// an invite link is untrusted input).
    fn join_client(
        &self,
        space: &SpaceId,
        access: &DepotAccess,
        invite: InviteKey,
    ) -> Option<JoinClient> {
        if let Err(e) = access.validate() {
            tracing::warn!(error = %e, space = ?space, "the invite's relay link is not usable");
            return None;
        }
        match (self.depot.backends.0)(&access.to_config()) {
            Ok(backend) => Some(JoinClient::new(
                backend,
                JoinKeys::derive(&space.0, &invite.0),
            )),
            Err(e) => {
                tracing::warn!(error = %e, space = ?space, "could not open the invite's relay");
                None
            }
        }
    }

    /// Stop waiting in the relay folder for `space` and delete our request
    /// there (we are in, we left, or the join ended).
    pub(crate) fn withdraw_depot_join(&mut self, space: &SpaceId) {
        let Some(link) = self.depot.joins.remove(space) else {
            return;
        };
        let Some(request) = link.request else {
            return;
        };
        let client = link.client;
        let space = space.clone();
        self.tasks.spawn(async move {
            if let Err(e) = client.withdraw(&request).await {
                tracing::debug!(error = %e, space = ?space, "could not delete our join request from the relay");
            }
        });
    }

    /// Poll the relay folder for every pending join that is due (detached).
    pub(crate) fn pump_depot_joins<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = Instant::now();
        let spaces: Vec<SpaceId> = self.depot.joins.keys().cloned().collect();
        for space in spaces {
            if engine.epoch(&space).is_some() {
                // Joined another way (a direct Welcome) meanwhile.
                self.withdraw_depot_join(&space);
                continue;
            }
            let due = self
                .depot
                .joins
                .get(&space)
                .is_some_and(|l| !l.busy && now >= l.next_at);
            if !due {
                continue;
            }
            // The SAME KeyPackage the direct asks carry (the engine re-emits it
            // while the join is pending), so whichever path admits us, the
            // Welcome opens.
            let key_package = match engine.publish_key_package(&space) {
                Ok(step) => step.key_exchange().iter().find_map(|k| match k {
                    harmony_engine::KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
                    harmony_engine::KeyExchange::Welcome { .. } => None,
                }),
                Err(e) => {
                    tracing::warn!(error = %e, space = ?space, "relay join: no key package");
                    None
                }
            };
            let Some(key_package) = key_package else {
                self.depot.joins.remove(&space);
                continue;
            };
            let ticket = self
                .admission
                .tickets
                .get(&space)
                .cloned()
                .unwrap_or_default();
            let proof = ticket
                .invite
                .map(|seed| InviteSecret::from_seed(seed).prove_join(&space, &key_package))
                .and_then(|proof| postcard::to_allocvec(&proof).ok())
                .unwrap_or_default();
            let file = JoinRequestFile {
                key_package,
                proof,
                name: ticket.name,
                note: ticket.note,
            };
            let Some(link) = self.depot.joins.get_mut(&space) else {
                continue;
            };
            link.busy = true;
            let repost = link.request.is_none()
                || link
                    .posted
                    .is_none_or(|at| now.saturating_duration_since(at) >= JOINER_REPOST);
            let client = link.client.clone();
            let generation = link.generation;
            let known = link.request;
            let internal = self.internal_tx.clone();
            self.tasks.spawn(async move {
                let outcome = async {
                    let (request, posted) = match known {
                        Some(id) if !repost => (id, false),
                        _ => (client.post_request(&file).await?, true),
                    };
                    let welcome = client.read_welcome(&request).await?;
                    let status = match welcome {
                        Some(_) => None,
                        None => client.read_status(&request).await?,
                    };
                    Ok::<_, harmony_depot::DepotError>(JoinerFound {
                        request,
                        posted,
                        welcome,
                        status,
                    })
                }
                .await
                .map_err(|e| e.to_string());
                let _ = internal
                    .send(Internal::DepotJoinPolled(Box::new(JoinerPoll {
                        space,
                        generation,
                        outcome,
                    })))
                    .await;
            });
        }
    }

    /// A joiner poll finished.
    pub(crate) async fn on_depot_join_polled<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        poll: JoinerPoll,
    ) {
        let JoinerPoll {
            space,
            generation,
            outcome,
        } = poll;
        let now = Instant::now();
        let Some(link) = self.depot.joins.get_mut(&space) else {
            return;
        };
        if link.generation != generation {
            return;
        }
        link.busy = false;
        let found = match outcome {
            Ok(found) => found,
            Err(e) => {
                link.failures = link.failures.saturating_add(1);
                link.next_at = now + backoff(link.failures);
                tracing::debug!(error = %e, space = ?space, "relay join: poll failed");
                return;
            }
        };
        link.failures = 0;
        link.request = Some(found.request);
        if found.posted {
            link.posted = Some(now);
        }
        let interval = if now.saturating_duration_since(link.started) < JOINER_FAST_FOR {
            JOINER_POLL_FAST
        } else {
            JOINER_POLL_SLOW
        };
        link.next_at = now + interval;
        if let Some(welcome) = found.welcome {
            self.on_relay_welcome(engine, space, welcome).await;
            return;
        }
        // A status is a hint (any invite holder could write one): show it, never
        // end the join on it.
        if found.status != link.last_status {
            link.last_status = found.status;
            match found.status {
                Some(JoinStatus::Pending) => {
                    let _ = self
                        .events
                        .send(EngineEvent::JoinAwaitingApproval { space });
                }
                Some(JoinStatus::Refused(reason)) => {
                    let _ = self.events.send(EngineEvent::JoinRefused { space, reason });
                }
                None => {}
            }
        }
    }

    /// A Welcome waited for us in the relay folder: join from it.
    async fn on_relay_welcome<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        welcome: JoinWelcome,
    ) {
        if engine.epoch(&space).is_some() {
            self.withdraw_depot_join(&space);
            return;
        }
        // Anyone holding the invite can write a Welcome here, and a KeyPackage can
        // be welcomed into any group: only a topic key that matches the invite's
        // check proves the Welcome is from the real space.
        let Some(check) = self
            .admission
            .tickets
            .get(&space)
            .and_then(|t| t.topic_check)
        else {
            tracing::warn!(space = ?space, "relay welcome but the invite has no topic check; ignored");
            return;
        };
        let space_bytes = space.0;
        let accept = move |key: &[u8; 32]| harmony_depot::topic_check(key, &space_bytes) == check;
        // The topic key opens only from the joined group (it is sealed under the
        // Welcome's epoch), and the engine saves it before the group state.
        let (step, key) = match engine.join_from_sealed_welcome(
            &space,
            &welcome.welcome,
            &welcome.newcomer_key,
            &accept,
            now_ms(),
        ) {
            Ok(joined) => joined,
            Err(e) => {
                // Not for our KeyPackage, damaged, or forged: the join goes on.
                tracing::warn!(error = %e, space = ?space, "could not join from the relay's welcome");
                return;
            }
        };
        tracing::info!(space = ?space, "joined through the relay folder");
        self.finish_join(engine, space, step, TopicKey(key), welcome.state)
            .await;
    }

    // === Member ===

    /// Scan the join folders of every space whose relay works and that has live
    /// invites (detached).
    pub(crate) fn pump_depot_join_scans<S: RunnerStore>(&mut self, engine: &Engine<S>) {
        let now = Instant::now();
        let spaces: Vec<SpaceId> = self.depot.links.keys().cloned().collect();
        self.depot.scans.retain(|space, _| spaces.contains(space));
        for space in spaces {
            let Some(link) = self.depot.links.get(&space) else {
                continue;
            };
            // Joins wait for a relay that works; its own status shows the failure.
            if link.failing() {
                continue;
            }
            let interval = match link.config.mode {
                DepotMode::DepotOnly => MEMBER_SCAN_ONLY,
                DepotMode::DepotAndPeers => MEMBER_SCAN_WITH_PEERS,
            };
            let backend = link.client.backend();
            let scan = self.depot.scans.entry(space.clone()).or_default();
            if scan.busy || scan.next_at.is_some_and(|at| now < at) {
                continue;
            }
            scan.next_at = Some(now + interval);
            let Some(context) = engine.space_context(&space) else {
                continue;
            };
            let wall = now_ms();
            let mut live: Vec<InviteKey> = context
                .invites
                .iter()
                .rev()
                .filter(|entry| entry.check(wall).is_ok())
                .map(|entry| entry.key)
                .take(MAX_SCANNED_INVITES)
                .collect();
            live.sort();
            if live.is_empty() {
                continue;
            }
            scan.busy = true;
            let jobs: Vec<ScanJob> = live
                .into_iter()
                .map(|invite| {
                    let known = scan
                        .cache
                        .iter()
                        .filter(|((i, _), _)| *i == invite)
                        .map(|((_, id), (modified, _))| (*id, *modified))
                        .collect();
                    let client = JoinClient::new(
                        Arc::clone(&backend),
                        JoinKeys::derive(&space.0, &invite.0),
                    );
                    (invite, client, known)
                })
                .collect();
            let internal = self.internal_tx.clone();
            self.tasks.spawn(async move {
                let outcome = async {
                    let mut out = Vec::new();
                    for (invite, client, known) in jobs {
                        let scan = client.scan(&known).await?;
                        if let Err(e) = client.tidy(&scan).await {
                            tracing::debug!(error = %e, "relay join: tidy failed");
                        }
                        out.push((invite, scan));
                    }
                    Ok::<_, harmony_depot::DepotError>(out)
                }
                .await
                .map_err(|e| e.to_string());
                let _ = internal
                    .send(Internal::DepotJoinScanned(Box::new(MemberScanResult {
                        space,
                        outcome,
                    })))
                    .await;
            });
        }
    }

    /// A member scan finished: answer every request it found.
    pub(crate) async fn on_depot_join_scanned<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        result: MemberScanResult,
    ) {
        let MemberScanResult { space, outcome } = result;
        let Some(scan) = self.depot.scans.get_mut(&space) else {
            return;
        };
        scan.busy = false;
        let found = match outcome {
            Ok(found) => {
                scan.failures = 0;
                found
            }
            Err(e) => {
                scan.failures = scan.failures.saturating_add(1);
                scan.next_at = Some(Instant::now() + backoff(scan.failures));
                tracing::debug!(error = %e, space = ?space, "relay join: scan failed");
                return;
            }
        };
        // Forget cached requests that are gone from the folder.
        let present: HashSet<(InviteKey, Tag)> = found
            .iter()
            .flat_map(|(invite, scan)| scan.requests.iter().map(|r| (*invite, r.id)))
            .collect();
        scan.cache.retain(|key, _| present.contains(key));
        let mut handled = 0usize;
        for (invite, folder) in found {
            for request in folder.requests {
                if handled >= MAX_REQUESTS_PER_SCAN {
                    break;
                }
                let key = (invite, request.id);
                let Some(scan) = self.depot.scans.get_mut(&space) else {
                    return;
                };
                if let Some(file) = request.request.clone() {
                    scan.cache.insert(key, (request.modified_ms, file));
                }
                if request.unreadable {
                    scan.cache.remove(&key);
                    continue;
                }
                let Some((_, file)) = scan.cache.get(&key).cloned() else {
                    continue;
                };
                if scan.claiming.contains(&key) {
                    continue;
                }
                handled += 1;
                self.answer_relay_request(engine, &space, invite, &request, file)
                    .await;
            }
        }
    }

    /// Answer one request from a join folder, through the same checks as a
    /// direct request.
    async fn answer_relay_request<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
        invite: InviteKey,
        scanned: &harmony_depot::ScannedRequest,
        file: JoinRequestFile,
    ) {
        let route = crate::WelcomeRoute::Relay {
            invite,
            request: scanned.id,
        };
        let device = match engine.key_package_device(&file.key_package) {
            Ok(device) => device.device_key,
            Err(e) => {
                tracing::debug!(error = %e, space = ?space, "relay join: undecodable key package");
                return;
            }
        };
        // Seated already: our Welcome may still be owed (rewrite it), or another
        // member admitted it (its Welcome is on its way).
        if engine.has_device(space, &device) && !engine.is_departing(space, &device) {
            if !scanned.answered {
                self.resend_welcome(engine, space, device, route, [0; 32]);
            }
            return;
        }
        if scanned.answered {
            return;
        }
        // Someone is admitting it now (a claim younger than its lifetime, or one
        // whose age the server did not tell).
        if let Some(age) = scanned.claim {
            if age.is_none_or(|a| a < CLAIM_TTL_MS) {
                return;
            }
        }
        let proof: Option<InviteProof> = postcard::from_bytes(&file.proof).ok();
        let check = match self.admission_check(engine, space, &file.key_package, proof.as_ref()) {
            // An invite of ours still queued behind another commit: leave the
            // request (no refusal status) and judge it once the invite landed.
            Ok((_, true)) => return,
            Ok((check, false)) => check,
            Err(e) => {
                tracing::warn!(error = %e, space = ?space, "relay join: could not check a request");
                return;
            }
        };
        match check.admission {
            Admission::Admit { .. } => self.claim_relay_request(space, invite, scanned.id),
            Admission::NeedsApproval { invite: key } => {
                // One member logs the request: the first to leave a Pending status.
                if scanned.status != Some(JoinStatus::Pending) {
                    let info = super::admission::JoinRequestInfo {
                        proof,
                        name: file.name.clone(),
                        note: file.note.clone(),
                    };
                    self.log_join_request(engine, space, check.account, key, &info)
                        .await;
                    self.post_relay_status(space, invite, scanned.id, JoinStatus::Pending);
                }
            }
            Admission::Refused(reason) => {
                if scanned.status != Some(JoinStatus::Refused(reason)) {
                    self.post_relay_status(space, invite, scanned.id, JoinStatus::Refused(reason));
                }
            }
        }
    }

    /// A join client for `invite`'s folder of `space`, over the space's relay.
    fn member_join_client(&self, space: &SpaceId, invite: InviteKey) -> Option<JoinClient> {
        let backend = self.depot.links.get(space)?.client.backend();
        Some(JoinClient::new(
            backend,
            JoinKeys::derive(&space.0, &invite.0),
        ))
    }

    fn post_relay_status(
        &mut self,
        space: &SpaceId,
        invite: InviteKey,
        id: Tag,
        status: JoinStatus,
    ) {
        let Some(client) = self.member_join_client(space, invite) else {
            return;
        };
        let space = space.clone();
        self.tasks.spawn(async move {
            if let Err(e) = client.post_status(&id, status).await {
                tracing::debug!(error = %e, space = ?space, "relay join: could not leave a status");
            }
        });
    }

    /// Claim a request, then check after [`CLAIM_SETTLE`] that ours stuck.
    fn claim_relay_request(&mut self, space: &SpaceId, invite: InviteKey, id: Tag) {
        let Some(client) = self.member_join_client(space, invite) else {
            return;
        };
        if let Some(scan) = self.depot.scans.get_mut(space) {
            scan.claiming.insert((invite, id));
        }
        let internal = self.internal_tx.clone();
        let space = space.clone();
        self.tasks.spawn(async move {
            let held = async {
                let claim: JoinClaim = client.claim(&id).await?;
                tokio::time::sleep(CLAIM_SETTLE).await;
                client.claim_holds(&id, &claim).await
            }
            .await
            .map_err(|e| e.to_string());
            let _ = internal
                .send(Internal::DepotJoinClaimed(Box::new(ClaimResult {
                    space,
                    invite,
                    request: id,
                    held,
                })))
                .await;
        });
    }

    /// A claim settled: if ours stuck, queue the add.
    pub(crate) async fn on_depot_join_claimed<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        result: ClaimResult,
    ) {
        let ClaimResult {
            space,
            invite,
            request,
            held,
        } = result;
        let Some(scan) = self.depot.scans.get_mut(&space) else {
            return;
        };
        scan.claiming.remove(&(invite, request));
        match held {
            Ok(true) => {}
            Ok(false) => {
                tracing::debug!(space = ?space, "relay join: another member claimed the request");
                return;
            }
            Err(e) => {
                tracing::debug!(error = %e, space = ?space, "relay join: claim failed");
                return;
            }
        }
        let Some((_, file)) = scan.cache.get(&(invite, request)).cloned() else {
            return;
        };
        let Ok(device) = engine.key_package_device(&file.key_package) else {
            return;
        };
        tracing::info!(space = ?space, "admitting a joiner from the relay folder");
        // The add is re-checked when issued (`pump_invites`): the invite may have
        // been revoked meanwhile, or the joiner seated by someone else.
        let pending = PendingInvite {
            invitee: device.device_key,
            key_package: file.key_package,
            route: crate::WelcomeRoute::Relay { invite, request },
            sender: [0; 32],
            proof: postcard::from_bytes(&file.proof).ok(),
        };
        self.queue_admitted(engine, &space, pending).await;
    }

    /// Write a mailbox Welcome into the relay folder (detached); the outcome
    /// comes back as [`Internal::MailboxDelivered`].
    pub(crate) fn depot_post_welcome(
        &mut self,
        space: &SpaceId,
        device: harmony_core_types::SignatureKey,
        invite: InviteKey,
        request: Tag,
        welcome: Option<JoinWelcome>,
    ) {
        let internal = self.internal_tx.clone();
        let report = |delivered| Internal::MailboxDelivered {
            space: space.clone(),
            device: device.clone(),
            delivered,
        };
        let (Some(welcome), Some(client)) = (welcome, self.member_join_client(space, invite))
        else {
            let _ = internal.try_send(report(false));
            return;
        };
        let done = report(true);
        let failed = report(false);
        let space = space.clone();
        self.tasks.spawn(async move {
            let outcome = client.post_welcome(&request, &welcome).await;
            if let Err(e) = &outcome {
                tracing::debug!(error = %e, space = ?space, "relay join: could not write the welcome");
            }
            let _ = internal
                .send(if outcome.is_ok() { done } else { failed })
                .await;
        });
    }

    /// Forget `space`'s relay joins (we left it).
    pub(crate) fn forget_depot_joins(&mut self, space: &SpaceId) {
        self.withdraw_depot_join(space);
        self.depot.scans.remove(space);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_is_capped() {
        assert_eq!(backoff(0), Duration::from_secs(5));
        assert_eq!(backoff(1), Duration::from_secs(10));
        assert!(backoff(3) > backoff(2));
        assert_eq!(backoff(40), JOIN_MAX_BACKOFF);
    }
}
