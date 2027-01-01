//! Offline invites (DEFERRED.md #8): joins that keep trying until any listed
//! member is reachable, and Welcomes that keep trying until the joiner is.
//!
//! - **Several contacts per invite.** An invite lists the inviter and a few other
//!   members ([`LoopState::invite_contacts`]). Any member admits a joiner on its
//!   own, so whichever contact answers first can complete the join.
//! - **Durable pending join (joiner).** The engine persists the KeyPackage and its
//!   private keys; the contacts are the space's learned peers, also persisted.
//!   [`JoinRetry`] sends the SAME KeyPackage to one contact at a time, moving on
//!   when a contact cannot be reached, waiting for a Welcome when one could, and
//!   backing off after a full round of unreachable contacts. It resumes after a
//!   restart ([`LoopState::resume_membership`]) and ends when a Welcome lands or
//!   the user leaves the space.
//! - **Welcome mailbox (admitter).** A Welcome we issue is kept, durably, until
//!   it is delivered or [`MAILBOX_TTL_MS`] passes, and redelivered every
//!   [`MAILBOX_RETRY_INTERVAL`] and at once when the same joiner endpoint asks
//!   again. A join therefore completes as soon as the joiner and some listed
//!   member are online at the same time, in either order and across restarts.

use super::*;
use serde::{Deserialize, Serialize};

/// At most this many contacts go into one invite link: the inviter plus three
/// other members, so the link stays short enough to paste.
pub(crate) const MAX_INVITE_CONTACTS: usize = 4;

/// Direct addresses kept per non-inviter contact in an invite. Discovery resolves
/// an endpoint id to its current addresses anyway; these only speed up the dial.
pub(crate) const CONTACT_ADDRS: usize = 2;

/// Dial retries for ONE join request or mailbox delivery. Short, because both
/// retry at a higher level: a join moves on to its next contact, a mailbox entry
/// tries again later.
pub(crate) const OUTREACH_BACKOFF: &[Duration] = &[Duration::from_secs(1)];

/// The most one join request or mailbox delivery may take, dial retries
/// included, before it counts as undelivered.
pub(crate) const OUTREACH_TIMEOUT: Duration = Duration::from_secs(15);

/// After a contact ACCEPTED our KeyPackage, how long to wait for its Welcome
/// before asking again. It covers the admitter's 30 s settle window plus the
/// Welcome dial's own retries; a second ask also makes an admitter that already
/// seated us resend from its mailbox.
pub(crate) const JOIN_WELCOME_WAIT: Duration = Duration::from_secs(90);

/// After a contact answered that it does not know our invite YET (its copy of
/// the space has not got the invite's commit: the inviter's settle window, or a
/// member that was offline), ask again this soon instead of waiting out
/// [`JOIN_WELCOME_WAIT`], which is for a contact that ACCEPTED us.
pub(crate) const JOIN_UNKNOWN_RETRY: Duration = Duration::from_secs(20);

/// Backoff after each full round of unreachable contacts, capped at the last
/// entry: nobody listed is online, so keep trying, but rarely.
pub(crate) const JOIN_RETRY_BACKOFF: &[Duration] = &[
    Duration::from_secs(30),
    Duration::from_secs(60),
    Duration::from_secs(120),
    Duration::from_secs(300),
];

/// How often an undelivered Welcome is redelivered.
pub(crate) const MAILBOX_RETRY_INTERVAL: Duration = Duration::from_secs(120);

/// How long an undelivered Welcome is kept (7 days).
pub(crate) const MAILBOX_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// One space's pending join: who to ask next, and when. Pure scheduling state;
/// the loop does the sending.
#[derive(Clone, Debug)]
pub(crate) struct JoinRetry {
    /// The members to ask, inviter first. Never empty.
    pub(crate) contacts: Vec<PeerAddr>,
    /// Index into `contacts` of the next one to ask.
    pub(crate) next: usize,
    /// Consecutive contacts that could not be reached.
    pub(crate) unreachable: u32,
    /// A request is on its way (its outcome not reported yet).
    pub(crate) in_flight: bool,
    /// When the next request may go out.
    pub(crate) due: Instant,
    /// Contacts that refused our invite (expired, used up, bad proof). The join
    /// ends only once EVERY contact has refused, so one skewed or hostile
    /// contact cannot end it.
    pub(crate) refused: std::collections::BTreeSet<[u8; 32]>,
    /// The contact asked last answered that it does not know the invite yet,
    /// maybe before its request's outcome was reported.
    pub(crate) not_known: bool,
}

impl JoinRetry {
    /// A join to start now with `contacts` (deduplicated by endpoint, order
    /// kept), or `None` if there is nobody to ask.
    pub(crate) fn new(contacts: Vec<PeerAddr>, now: Instant) -> Option<Self> {
        let contacts = dedup_contacts(contacts);
        (!contacts.is_empty()).then_some(Self {
            contacts,
            next: 0,
            unreachable: 0,
            in_flight: false,
            due: now,
            refused: std::collections::BTreeSet::new(),
            not_known: false,
        })
    }

    /// The contact to ask now, if a request is due and none is in flight; marks
    /// it in flight.
    pub(crate) fn take_due(&mut self, now: Instant) -> Option<PeerAddr> {
        if self.in_flight || now < self.due {
            return None;
        }
        let contact = self.contacts.get(self.next % self.contacts.len())?.clone();
        self.in_flight = true;
        Some(contact)
    }

    /// The request's outcome: move to the next contact, and wait for a Welcome
    /// if it was delivered, at once if it was not, or with backoff once a whole
    /// round of contacts was unreachable.
    pub(crate) fn on_sent(&mut self, delivered: bool, now: Instant) {
        self.in_flight = false;
        self.next = (self.next + 1) % self.contacts.len();
        if delivered {
            self.unreachable = 0;
            self.due = now
                + if std::mem::take(&mut self.not_known) {
                    JOIN_UNKNOWN_RETRY
                } else {
                    JOIN_WELCOME_WAIT
                };
            return;
        }
        self.unreachable = self.unreachable.saturating_add(1);
        let round = self.contacts.len() as u32;
        self.due = if self.unreachable.is_multiple_of(round) {
            let rounds = (self.unreachable / round) as usize;
            let step = JOIN_RETRY_BACKOFF
                .get(rounds.saturating_sub(1))
                .or(JOIN_RETRY_BACKOFF.last())
                .copied()
                .unwrap_or(JOIN_WELCOME_WAIT);
            now + step
        } else {
            now
        };
    }

    /// Contact `sender` refused our invite. Returns whether every contact has
    /// now refused (the join should end); otherwise the next contact is asked
    /// at once.
    pub(crate) fn on_refused(&mut self, sender: [u8; 32], now: Instant) -> bool {
        self.refused.insert(sender);
        let all = self
            .contacts
            .iter()
            .all(|c| self.refused.contains(&c.endpoint_pubkey));
        if !all {
            self.due = now;
        }
        all
    }

    /// Contact `sender` does not know our invite yet: no Welcome is coming from
    /// it, so ask again (the next contact, or the same one once it caught up)
    /// after [`JOIN_UNKNOWN_RETRY`] rather than the full Welcome wait.
    pub(crate) fn on_not_known_yet(&mut self, now: Instant) {
        if self.in_flight {
            // The answer beat the report of its own request's delivery.
            self.not_known = true;
        } else {
            self.due = self.due.min(now + JOIN_UNKNOWN_RETRY);
        }
    }

    /// Put `contacts` (a re-pasted invite) at the front and ask again now.
    pub(crate) fn prefer(&mut self, contacts: Vec<PeerAddr>, now: Instant) {
        let mut merged = contacts;
        merged.append(&mut self.contacts);
        self.contacts = dedup_contacts(merged);
        self.next = 0;
        self.unreachable = 0;
        self.due = now;
        self.refused.clear();
    }
}

/// `contacts` with later duplicates of an endpoint removed, order kept.
pub(crate) fn dedup_contacts(contacts: Vec<PeerAddr>) -> Vec<PeerAddr> {
    let mut seen = HashSet::new();
    contacts
        .into_iter()
        .filter(|c| seen.insert(c.endpoint_pubkey))
        .collect()
}

/// The contacts for an invite: `me` first, then up to
/// [`MAX_INVITE_CONTACTS`]` - 1` of `learned` (the space's address book, most
/// recently learned last), newest first, never `me` again, each trimmed to
/// [`CONTACT_ADDRS`] direct addresses.
pub(crate) fn pick_invite_contacts(me: PeerAddr, learned: &[PeerAddr]) -> Vec<PeerAddr> {
    let mut out = vec![me];
    for peer in learned.iter().rev() {
        if out.len() >= MAX_INVITE_CONTACTS {
            break;
        }
        if out
            .iter()
            .any(|c| c.endpoint_pubkey == peer.endpoint_pubkey)
        {
            continue;
        }
        let mut peer = peer.clone();
        peer.direct_addrs.truncate(CONTACT_ADDRS);
        out.push(peer);
    }
    out
}

/// One undelivered Welcome (durable, per space).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MailboxEntry {
    /// The device the Welcome seats.
    pub(crate) device: SignatureKey,
    /// The Welcome bytes.
    pub(crate) welcome: Vec<u8>,
    /// The space's gossip topic key, sent beside a DIRECT Welcome (#105). A
    /// relay Welcome carries `newcomer_key` instead (and may have no plain key).
    pub(crate) topic_key: Option<[u8; 32]>,
    /// The sealed state bundle sent beside the Welcome (space state + recent
    /// history; sealed to the Welcome's epoch, so it stays valid with it).
    pub(crate) state: Option<Vec<u8>>,
    /// Where to deliver it: the joiner's latest reply address (only an ask from
    /// this same endpoint can change it), or its request in the relay folder.
    pub(crate) dest: crate::WelcomeRoute,
    /// The topic key sealed under the Welcome's epoch: what goes into the relay
    /// folder instead of `topic_key` (docs/relay.md §8).
    pub(crate) newcomer_key: Option<Vec<u8>>,
    /// Wall-clock ms after which the entry is dropped.
    pub(crate) expires_ms: u64,
}

/// In-memory delivery schedule of one mailbox entry.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MailboxSchedule {
    pub(crate) in_flight: bool,
    pub(crate) due: Instant,
}

impl LoopState {
    /// At startup: resume every join still waiting for a Welcome (asking the
    /// space's persisted contacts) and every undelivered Welcome.
    pub(crate) fn resume_membership<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = Instant::now();
        self.load_join_tickets(engine);
        self.load_context_edits(engine);
        for space in engine.joining_spaces() {
            // A direct conversation's join rides envelopes (the engine re-sends
            // it), not invite contacts or a join folder.
            if engine.is_direct(&space) {
                continue;
            }
            self.start_depot_join(engine, &space);
            let contacts = self.load_persisted_peers(engine, &space);
            for peer in &contacts {
                self.remember_peer(&space, peer.clone());
            }
            match JoinRetry::new(contacts, now) {
                Some(retry) => {
                    self.membership.joins.insert(space, retry);
                }
                None => {
                    tracing::warn!(space = ?space, "pending join has no contacts; waiting for a new invite");
                }
            }
        }
        match engine.welcome_mailboxes() {
            Ok(rows) => {
                for (space, blob) in rows {
                    match postcard::from_bytes::<Vec<MailboxEntry>>(&blob) {
                        Ok(entries) => {
                            for entry in &entries {
                                self.membership.mailbox_schedule.insert(
                                    (space.clone(), entry.device.clone()),
                                    MailboxSchedule {
                                        in_flight: false,
                                        due: now,
                                    },
                                );
                            }
                            self.membership.mailbox.insert(space, entries);
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, space = ?space, "undecodable welcome mailbox; dropped");
                        }
                    }
                }
            }
            Err(e) => tracing::warn!(error = %e, "could not load welcome mailboxes"),
        }
    }

    /// Start (or refresh, for a re-pasted invite) the pending join of `space`
    /// with `contacts`, and ask the first one now.
    pub(crate) async fn start_join<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: SpaceId,
        contacts: Vec<PeerAddr>,
    ) -> Result<(), RunnerError> {
        let now = Instant::now();
        match self.membership.joins.get_mut(&space) {
            Some(retry) => retry.prefer(contacts, now),
            None => {
                let retry = JoinRetry::new(contacts, now)
                    .ok_or_else(|| RunnerError::NoInviter(space.clone()))?;
                self.membership.joins.insert(space.clone(), retry);
            }
        }
        self.pump_joins(engine).await;
        Ok(())
    }

    /// Send every pending join request that is due: our KeyPackage to the next
    /// contact. Called on every tick.
    pub(crate) async fn pump_joins<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = Instant::now();
        let spaces: Vec<SpaceId> = self.membership.joins.keys().cloned().collect();
        for space in spaces {
            // Joined meanwhile (a Welcome from a contact we asked earlier).
            if engine.epoch(&space).is_some() {
                self.membership.joins.remove(&space);
                continue;
            }
            let Some(contact) = self
                .membership
                .joins
                .get_mut(&space)
                .and_then(|retry| retry.take_due(now))
            else {
                continue;
            };
            self.membership
                .keypackage_dest
                .insert(space.clone(), contact);
            match engine.publish_key_package(&space) {
                Ok(step) => self.drain(step).await,
                Err(e) => {
                    tracing::warn!(error = %e, space = ?space, "could not publish key package; join stopped");
                    self.membership.keypackage_dest.remove(&space);
                    self.membership.joins.remove(&space);
                }
            }
        }
    }

    /// The outcome of one join request (see [`JoinRetry::on_sent`]).
    pub(crate) fn on_join_request_sent(&mut self, space: &SpaceId, delivered: bool) {
        if let Some(retry) = self.membership.joins.get_mut(space) {
            retry.on_sent(delivered, Instant::now());
            if !delivered {
                tracing::debug!(space = ?space, "join contact unreachable; trying the next");
            }
        }
    }

    /// Keep a Welcome we just issued for `device` in the mailbox and deliver it.
    /// Called from `drain`, which has no engine, so the mailbox is only marked
    /// dirty here; [`Self::flush_mailbox`] writes it right after the handler.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn post_welcome(
        &mut self,
        space: SpaceId,
        device: SignatureKey,
        dest: crate::WelcomeRoute,
        welcome: Vec<u8>,
        topic_key: Option<TopicKey>,
        state: Option<Vec<u8>>,
        newcomer_key: Option<Vec<u8>>,
    ) {
        let entry = MailboxEntry {
            device: device.clone(),
            welcome,
            topic_key: topic_key.map(|k| k.0),
            state,
            dest,
            newcomer_key,
            expires_ms: now_ms().saturating_add(MAILBOX_TTL_MS),
        };
        let entries = self.membership.mailbox.entry(space.clone()).or_default();
        entries.retain(|e| e.device != device);
        entries.push(entry);
        self.membership.mailbox_dirty.insert(space.clone());
        self.deliver_mailbox_entry(&space, device, true);
    }

    /// Write every mailbox [`Self::post_welcome`] changed. The run loop calls it
    /// after every handler, so a Welcome is durable before the next event.
    pub(crate) fn flush_mailbox<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        if self.membership.mailbox_dirty.is_empty() {
            return;
        }
        let dirty = std::mem::take(&mut self.membership.mailbox_dirty);
        for space in dirty {
            self.persist_mailbox(engine, &space);
        }
    }

    /// A seated device asked to join again: if its Welcome is still in our
    /// mailbox, deliver it again now. Returns whether a Welcome was found.
    ///
    /// - A DIRECT ask redirects a direct entry only when it comes from the SAME
    ///   endpoint the Welcome was addressed to, so a replayed KeyPackage cannot
    ///   pull the Welcome or the topic key (sent in the clear to the endpoint)
    ///   elsewhere. It never redirects a relay entry to a direct address.
    /// - A RELAY ask may move any entry into the relay folder: there the topic
    ///   key goes sealed and the Welcome opens only with the KeyPackage's private
    ///   keys, so nothing leaks whoever asked.
    pub(crate) fn resend_welcome<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
        device: SignatureKey,
        route: crate::WelcomeRoute,
        sender: [u8; 32],
    ) -> bool {
        let Some(entry) = self
            .membership
            .mailbox
            .get_mut(space)
            .and_then(|entries| entries.iter_mut().find(|e| e.device == device))
        else {
            return false;
        };
        let changed = match (&entry.dest, route) {
            (crate::WelcomeRoute::Direct(dest), crate::WelcomeRoute::Direct(reply)) => {
                if reply.endpoint_pubkey != sender || dest.endpoint_pubkey != sender {
                    tracing::warn!(space = ?space, "welcome re-request from another endpoint; ignored");
                    return true;
                }
                let changed = *dest != reply;
                entry.dest = crate::WelcomeRoute::Direct(reply);
                changed
            }
            (_, relay @ crate::WelcomeRoute::Relay { .. }) => {
                if entry.newcomer_key.is_none() {
                    tracing::warn!(space = ?space, "welcome has no sealed topic key; not moved to the relay");
                    return true;
                }
                let changed = entry.dest != relay;
                entry.dest = relay;
                changed
            }
            (crate::WelcomeRoute::Relay { .. }, crate::WelcomeRoute::Direct(_)) => false,
        };
        if changed {
            self.persist_mailbox(engine, space);
        }
        // A new address is worth a try even while a delivery to the old one is
        // still retrying (the joiner restarted on another port, for example).
        self.deliver_mailbox_entry(space, device, changed);
        true
    }

    /// Redeliver every due mailbox entry; drop expired ones and ones whose device
    /// is no longer seated (it left, or was removed). Called on every tick.
    pub(crate) fn pump_mailbox<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now_wall = now_ms();
        let now = Instant::now();
        let spaces: Vec<SpaceId> = self.membership.mailbox.keys().cloned().collect();
        for space in spaces {
            let mut changed = false;
            if let Some(entries) = self.membership.mailbox.get_mut(&space) {
                let before = entries.len();
                entries.retain(|e| e.expires_ms > now_wall && engine.has_device(&space, &e.device));
                changed = entries.len() != before;
            }
            if changed {
                self.persist_mailbox(engine, &space);
            }
            let due: Vec<SignatureKey> = self
                .membership
                .mailbox
                .get(&space)
                .map(|entries| {
                    entries
                        .iter()
                        .map(|e| e.device.clone())
                        .filter(|device| {
                            self.membership
                                .mailbox_schedule
                                .get(&(space.clone(), device.clone()))
                                .is_none_or(|s| !s.in_flight && now >= s.due)
                        })
                        .collect()
                })
                .unwrap_or_default();
            for device in due {
                self.deliver_mailbox_entry(&space, device, false);
            }
        }
        // Forget schedules of entries that are gone.
        let mailbox = &self.membership.mailbox;
        self.membership
            .mailbox_schedule
            .retain(|(space, device), _| {
                mailbox
                    .get(space)
                    .is_some_and(|entries| entries.iter().any(|e| &e.device == device))
            });
    }

    /// The outcome of one mailbox delivery: a delivered Welcome is done; an
    /// undelivered one is tried again after [`MAILBOX_RETRY_INTERVAL`].
    pub(crate) fn on_mailbox_delivered<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        space: &SpaceId,
        device: SignatureKey,
        delivered: bool,
    ) {
        // A Welcome written into the relay folder stays in the mailbox until it
        // expires: a scan that finds the request still unanswered (the file was
        // deleted) writes it again (docs/relay.md §8).
        let in_relay = self.membership.mailbox.get(space).is_some_and(|entries| {
            entries
                .iter()
                .any(|e| e.device == device && matches!(e.dest, crate::WelcomeRoute::Relay { .. }))
        });
        if delivered && in_relay {
            if let Some(schedule) = self
                .membership
                .mailbox_schedule
                .get_mut(&(space.clone(), device))
            {
                schedule.in_flight = false;
                schedule.due = Instant::now() + Duration::from_millis(MAILBOX_TTL_MS);
            }
        } else if delivered {
            if let Some(entries) = self.membership.mailbox.get_mut(space) {
                entries.retain(|e| e.device != device);
            }
            self.membership
                .mailbox_schedule
                .remove(&(space.clone(), device));
            self.persist_mailbox(engine, space);
        } else if let Some(schedule) = self
            .membership
            .mailbox_schedule
            .get_mut(&(space.clone(), device))
        {
            schedule.in_flight = false;
            schedule.due = Instant::now() + MAILBOX_RETRY_INTERVAL;
        }
    }

    /// Our contacts for an invite to `space` (see [`pick_invite_contacts`]).
    pub(crate) fn invite_contacts(&mut self, space: &SpaceId) -> Vec<PeerAddr> {
        let me = self.transport.local_peer_addr();
        let learned = self
            .sync
            .catch_up_peers
            .get(space)
            .cloned()
            .unwrap_or_default();
        pick_invite_contacts(me, &learned)
    }

    /// Send one mailbox entry now, unless a delivery is already in flight and
    /// `force` is not set.
    fn deliver_mailbox_entry(&mut self, space: &SpaceId, device: SignatureKey, force: bool) {
        let key = (space.clone(), device.clone());
        let schedule = self
            .membership
            .mailbox_schedule
            .entry(key)
            .or_insert(MailboxSchedule {
                in_flight: false,
                due: Instant::now(),
            });
        if schedule.in_flight && !force {
            return;
        }
        let Some(entry) = self
            .membership
            .mailbox
            .get(space)
            .and_then(|entries| entries.iter().find(|e| e.device == device))
            .cloned()
        else {
            return;
        };
        schedule.in_flight = true;
        let report_space = space.clone();
        match (entry.dest, entry.topic_key) {
            (crate::WelcomeRoute::Direct(dest), Some(topic_key)) => self.direct_send_reporting(
                dest,
                KxArtifact::Welcome {
                    space: space.clone(),
                    bytes: entry.welcome,
                    topic_key: TopicKey(topic_key),
                    state: entry.state,
                },
                OUTREACH_BACKOFF,
                Some(Box::new(move |delivered| Internal::MailboxDelivered {
                    space: report_space,
                    device,
                    delivered,
                })),
            ),
            (crate::WelcomeRoute::Direct(_), None) => {
                tracing::warn!(space = ?space, "mailbox welcome without a topic key; not sent");
                let _ = self.internal_tx.try_send(Internal::MailboxDelivered {
                    space: report_space,
                    device,
                    delivered: false,
                });
            }
            (crate::WelcomeRoute::Relay { invite, request }, _) => {
                let welcome = entry
                    .newcomer_key
                    .map(|newcomer_key| harmony_depot::JoinWelcome {
                        welcome: entry.welcome,
                        newcomer_key,
                        state: entry.state,
                    });
                self.depot_post_welcome(space, device, invite, request, welcome);
            }
        }
    }

    /// Write `space`'s mailbox (an empty one deletes the row).
    fn persist_mailbox<S: RunnerStore>(&mut self, engine: &mut Engine<S>, space: &SpaceId) {
        let entries = self
            .membership
            .mailbox
            .get(space)
            .cloned()
            .unwrap_or_default();
        if entries.is_empty() {
            self.membership.mailbox.remove(space);
        }
        let blob = if entries.is_empty() {
            Ok(Vec::new())
        } else {
            postcard::to_allocvec(&entries)
        };
        match blob {
            Ok(blob) => {
                if let Err(e) = engine.save_welcome_mailbox(space, &blob) {
                    tracing::warn!(error = %e, space = ?space, "could not persist welcome mailbox");
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, space = ?space, "could not encode welcome mailbox")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    fn peer(tag: u8, addrs: usize) -> PeerAddr {
        PeerAddr {
            endpoint_pubkey: [tag; 32],
            direct_addrs: (0..addrs)
                .map(|i| SocketAddr::new(Ipv4Addr::new(10, 0, 0, tag).into(), 4000 + i as u16))
                .collect(),
            relay_url: None,
        }
    }

    #[test]
    fn a_join_needs_someone_to_ask_and_dedups_contacts() {
        let now = Instant::now();
        assert!(JoinRetry::new(Vec::new(), now).is_none());
        let retry = JoinRetry::new(vec![peer(1, 1), peer(2, 1), peer(1, 3)], now).unwrap();
        assert_eq!(retry.contacts.len(), 2);
        assert_eq!(retry.contacts[0], peer(1, 1), "first occurrence kept");
    }

    #[test]
    fn unreachable_contacts_rotate_at_once_then_back_off_per_round() {
        let t0 = Instant::now();
        let mut retry = JoinRetry::new(vec![peer(1, 1), peer(2, 1)], t0).unwrap();
        assert_eq!(retry.take_due(t0), Some(peer(1, 1)));
        assert_eq!(retry.take_due(t0), None, "one request in flight at a time");
        retry.on_sent(false, t0);
        // The next contact is asked at once.
        assert_eq!(retry.take_due(t0), Some(peer(2, 1)));
        retry.on_sent(false, t0);
        // A whole round failed: back off.
        assert_eq!(retry.take_due(t0), None);
        let later = t0 + JOIN_RETRY_BACKOFF[0];
        assert_eq!(retry.take_due(later), Some(peer(1, 1)));
        retry.on_sent(false, later);
        assert_eq!(retry.take_due(later), Some(peer(2, 1)));
        retry.on_sent(false, later);
        // The second round backs off longer; the backoff is capped.
        assert_eq!(retry.take_due(later + JOIN_RETRY_BACKOFF[0]), None);
        assert!(retry.take_due(later + JOIN_RETRY_BACKOFF[1]).is_some());
        for _ in 0..20 {
            retry.on_sent(false, later);
        }
        let cap = *JOIN_RETRY_BACKOFF.last().unwrap();
        assert!(retry.due <= later + cap);
    }

    #[test]
    fn a_delivered_request_waits_for_the_welcome_then_asks_the_next_contact() {
        let t0 = Instant::now();
        let mut retry = JoinRetry::new(vec![peer(1, 1), peer(2, 1)], t0).unwrap();
        assert_eq!(retry.take_due(t0), Some(peer(1, 1)));
        retry.on_sent(true, t0);
        assert_eq!(retry.take_due(t0 + JOIN_WELCOME_WAIT / 2), None);
        assert_eq!(retry.take_due(t0 + JOIN_WELCOME_WAIT), Some(peer(2, 1)));
    }

    #[test]
    fn a_contact_that_does_not_know_the_invite_yet_is_asked_again_soon() {
        let now = Instant::now();
        let mut retry = JoinRetry::new(vec![peer(1, 1)], now).expect("retry");
        assert!(retry.take_due(now).is_some());
        retry.on_sent(true, now);
        assert_eq!(retry.due, now + JOIN_WELCOME_WAIT);
        retry.on_not_known_yet(now);
        assert_eq!(retry.due, now + JOIN_UNKNOWN_RETRY);
        assert!(
            retry.take_due(now + JOIN_UNKNOWN_RETRY).is_some(),
            "asked again"
        );
        // An answer that beats the report of its request's delivery still
        // shortens the wait that report sets.
        let later = now + JOIN_UNKNOWN_RETRY;
        retry.on_not_known_yet(later);
        assert!(retry.in_flight);
        retry.on_sent(true, later);
        assert_eq!(retry.due, later + JOIN_UNKNOWN_RETRY);
        // The next accepted request waits for its Welcome as before.
        assert!(retry.take_due(later + JOIN_UNKNOWN_RETRY).is_some());
        retry.on_sent(true, later);
        assert_eq!(retry.due, later + JOIN_WELCOME_WAIT);
    }

    #[test]
    fn a_join_ends_only_when_every_contact_refused() {
        let now = Instant::now();
        let mut retry = JoinRetry::new(vec![peer(1, 1), peer(2, 1)], now).expect("join");
        retry.due = now + JOIN_WELCOME_WAIT;
        assert!(!retry.on_refused(peer(1, 1).endpoint_pubkey, now));
        assert_eq!(retry.due, now, "the next contact is asked at once");
        assert!(!retry.on_refused(peer(1, 1).endpoint_pubkey, now));
        assert!(retry.on_refused(peer(2, 1).endpoint_pubkey, now));
        retry.prefer(vec![peer(3, 1)], now);
        assert!(retry.refused.is_empty());
    }

    #[test]
    fn a_repasted_invite_goes_first_and_asks_now() {
        let t0 = Instant::now();
        let mut retry = JoinRetry::new(vec![peer(1, 1)], t0).unwrap();
        retry.take_due(t0);
        retry.on_sent(true, t0);
        retry.prefer(vec![peer(3, 1), peer(1, 1)], t0);
        assert_eq!(retry.contacts, vec![peer(3, 1), peer(1, 1)]);
        retry.in_flight = false;
        assert_eq!(retry.take_due(t0), Some(peer(3, 1)));
    }

    #[test]
    fn invite_contacts_are_me_then_the_newest_members_trimmed() {
        let me = peer(9, 5);
        let learned = vec![peer(1, 5), peer(2, 5), peer(9, 1), peer(3, 5), peer(4, 5)];
        let contacts = pick_invite_contacts(me.clone(), &learned);
        assert_eq!(contacts.len(), MAX_INVITE_CONTACTS);
        assert_eq!(contacts[0], me, "the inviter first, untrimmed");
        let tags: Vec<u8> = contacts[1..].iter().map(|c| c.endpoint_pubkey[0]).collect();
        assert_eq!(tags, vec![4, 3, 2], "newest first, never me twice");
        assert!(contacts[1..]
            .iter()
            .all(|c| c.direct_addrs.len() == CONTACT_ADDRS));
    }
}
