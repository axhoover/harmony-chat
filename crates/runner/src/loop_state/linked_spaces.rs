//! A person's spaces follow them to every device of their account (sync rule
//! R12, docs/sync-model.md).
//!
//! Linking copies the account's spaces once; a space created, joined or left
//! afterwards on one device used to stay on that device. Now each device writes
//! what the PERSON did into the account's own note to self, as a logged
//! [`Content::Personal`] entry keyed by the space
//! ([`PersonalKey::Space`]): joined (with contacts to ask and the space's topic
//! check) or left. The note to self is an MLS group of the account's devices
//! only, so nothing in an entry reaches anyone else, and the engine refuses an
//! entry anywhere else. Every device folds the entries
//! ([`harmony_model::fold_personal`]: per space, the newest entry by
//! [`harmony_model::PersonalOrderKey`], the author's wall clock first, wins) and closes the gap, level-triggered:
//! - an entry says joined and this device is neither in the space nor joining
//!   it: start a join with no invite (a new device of a member account needs
//!   none), asking the entry's contacts; the join is FOLLOWED
//!   ([`JoinTicket::followed`]), so its completion records nothing;
//! - an entry says left and this device is in the space or joining it: leave
//!   quietly (the device that left already told the space).
//!
//! What records an entry: founding a space, a join that completes and was not
//! followed, and every leave (`do_leave`: the person's own, a removal, a ban, a
//! forgotten deleted space, a private channel following its parent). A device
//! never records "joined" just because it is in a space, so a stale device
//! cannot bring back a space the person left elsewhere. A write waits in
//! [`LinkedState::pending`] until the note to self is usable, and the reconciler
//! does not act on a space with a write waiting. A device alone in its account
//! writes nothing (linking hands a new device the space list), so a person with
//! one device never gets a note to self from this.

use super::*;
use harmony_core_types::{
    PersonalEntry, PersonalKey, PersonalValue, SpaceFollow, MAX_FOLLOW_NAME_CHARS,
    MAX_PRIVATE_CONTACTS, MAX_PRIVATE_CONTACT_BYTES,
};
use harmony_engine::DirectStatus;
use harmony_model::PersonalState;

/// How often the note to self is compared with this device's spaces.
pub(crate) const LINKED_INTERVAL_MS: u64 = 15_000;

/// How long to wait before trying a waiting write again.
pub(crate) const FLUSH_RETRY_MS: u64 = 2_000;

/// How long to wait before trying again a followed join that could not start.
pub(crate) const FOLLOW_JOIN_RETRY_MS: u64 = 10 * 60_000;

/// What this service remembers between runs. In memory: a restart loses the
/// writes still waiting, which only matters while no note to self is usable.
#[derive(Debug, Default)]
pub(crate) struct LinkedState {
    pub(crate) last_run_ms: u64,
    /// When the waiting writes may be tried again.
    pub(crate) flush_at: u64,
    /// Entries to write into the note to self, by space (the newest wins).
    pub(crate) pending: BTreeMap<SpaceId, SpaceFollow>,
    /// When a followed join that could not start may be tried again.
    pub(crate) retry_at: HashMap<SpaceId, u64>,
    /// We asked to create the note to self (once per run).
    pub(crate) note_asked: bool,
}

/// This device's relation to one space an entry names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Here {
    /// In the space, or joining it.
    pub(crate) present: bool,
    /// Leave it alone: a conversation, or a write about it is waiting.
    pub(crate) skip: bool,
    /// A followed join may start now.
    pub(crate) join_due: bool,
}

/// What to do about one space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LinkedAction {
    Join {
        space: SpaceId,
        contacts: Vec<PeerAddr>,
        topic_check: Option<[u8; 32]>,
    },
    Leave {
        space: SpaceId,
    },
}

/// The gap between what the person's entries say and this device (PURE).
pub(crate) fn plan(state: &PersonalState, here: impl Fn(&SpaceId) -> Here) -> Vec<LinkedAction> {
    let mut actions = Vec::new();
    for (space, follow) in state.joined_spaces() {
        let here = here(&space);
        if here.skip || here.present || !here.join_due {
            continue;
        }
        actions.push(LinkedAction::Join {
            space,
            contacts: decode_contacts(&follow.contacts),
            topic_check: follow.topic_check,
        });
    }
    for space in state.left_spaces() {
        let here = here(&space);
        if !here.skip && here.present {
            actions.push(LinkedAction::Leave { space });
        }
    }
    actions
}

/// Contacts as the opaque bytes an entry carries (the private-channel link
/// encoding): at most [`MAX_PRIVATE_CONTACTS`], skipping any that would not fit.
pub(crate) fn encode_contacts(contacts: &[PeerAddr]) -> Vec<Vec<u8>> {
    contacts
        .iter()
        .filter_map(|addr| postcard::to_allocvec(addr).ok())
        .filter(|bytes| !bytes.is_empty() && bytes.len() <= MAX_PRIVATE_CONTACT_BYTES)
        .take(MAX_PRIVATE_CONTACTS)
        .collect()
}

/// The contacts of an entry that this build can read.
pub(crate) fn decode_contacts(contacts: &[Vec<u8>]) -> Vec<PeerAddr> {
    contacts
        .iter()
        .filter_map(|bytes| postcard::from_bytes::<PeerAddr>(bytes).ok())
        .collect()
}

/// A space name cut to what an entry may hold.
fn entry_name(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_control())
        .take(MAX_FOLLOW_NAME_CHARS)
        .collect()
}

/// Whether writing `follow` changes what the entries say now.
fn changes(state: &PersonalState, space: &SpaceId, follow: &SpaceFollow) -> bool {
    match state.space(space) {
        Some(current) => current.joined != follow.joined,
        // Nothing said yet: a leave of a space never recorded says nothing new.
        None => follow.joined,
    }
}

impl LoopState {
    /// Every note to self of our account this device holds (normally one; two
    /// devices that each made one before seeing the other's are both read).
    pub(crate) fn notes_to_self<S: RunnerStore>(engine: &Engine<S>) -> Vec<(SpaceId, bool)> {
        let me = engine.identity().clone();
        let mut notes: Vec<(SpaceId, bool)> = engine
            .direct_conversations()
            .into_iter()
            .filter(|s| s.peer == me)
            .map(|s| (s.conversation, matches!(s.status, DirectStatus::Active)))
            .collect();
        notes.sort_by_key(|(id, _)| id.0);
        notes
    }

    /// The person's entries, folded over every note to self we hold.
    pub(crate) fn personal_state<S: RunnerStore>(&self, engine: &Engine<S>) -> PersonalState {
        let me = engine.identity().clone();
        let mut ops = Vec::new();
        for (notes, _) in Self::notes_to_self(engine) {
            match engine.space_meta(&notes) {
                Ok(meta) => ops.extend(meta),
                Err(e) => tracing::warn!(error = %e, "could not read the note to self"),
            }
        }
        harmony_model::fold_personal(&ops, &me)
    }

    /// Record that the person is now in `space` (founded it, or a join of theirs
    /// completed). Conversations are not spaces a person follows.
    pub(crate) fn record_joined<S: RunnerStore>(&mut self, engine: &Engine<S>, space: &SpaceId) {
        if engine.is_direct(space) {
            return;
        }
        let name = engine
            .space_context(space)
            .map(|c| entry_name(&c.meta.name))
            .unwrap_or_default();
        let topic_check = engine
            .topic_key(space)
            .ok()
            .flatten()
            .map(|key| harmony_depot::topic_check(&key, &space.0));
        let contacts = encode_contacts(&self.invite_contacts(space));
        self.linked.pending.insert(
            space.clone(),
            SpaceFollow {
                joined: true,
                name,
                contacts,
                topic_check,
            },
        );
        self.linked.flush_at = 0;
    }

    /// Record that the person is no longer in `space`.
    pub(crate) fn record_left<S: RunnerStore>(&mut self, engine: &Engine<S>, space: &SpaceId) {
        if engine.is_direct(space) {
            return;
        }
        self.linked.pending.insert(
            space.clone(),
            SpaceFollow {
                joined: false,
                name: String::new(),
                contacts: Vec::new(),
                topic_check: None,
            },
        );
        self.linked.flush_at = 0;
    }

    /// Write the waiting entries (at once, then every [`FLUSH_RETRY_MS`] while
    /// one cannot go yet), and follow the person's entries at most every
    /// [`LINKED_INTERVAL_MS`] (at once after an entry lands).
    pub(crate) async fn pump_linked_spaces<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = now_ms();
        if !self.linked.pending.is_empty() && now >= self.linked.flush_at {
            self.flush_personal(engine, now).await;
            if !self.linked.pending.is_empty() {
                self.linked.flush_at = now.saturating_add(FLUSH_RETRY_MS);
            }
        }
        if self.linked.last_run_ms != 0
            && now.saturating_sub(self.linked.last_run_ms) < LINKED_INTERVAL_MS
        {
            return;
        }
        self.linked.last_run_ms = now.max(1);

        let state = self.personal_state(engine);
        // What the person read on their other devices (R17).
        self.merge_read_marks(engine, &state);
        // The person's settings, for the app to apply (R17).
        self.report_settings(engine, &state);
        tracing::debug!(
            entries = state.entries.len(),
            "following the person's spaces"
        );
        let joining: HashSet<SpaceId> = engine.joining_spaces().into_iter().collect();
        let actions = plan(&state, |space| Here {
            present: engine.epoch(space).is_some()
                || joining.contains(space)
                || self.membership.joins.contains_key(space)
                || self.membership.held_joins.contains_key(space),
            skip: engine.is_direct(space) || self.linked.pending.contains_key(space),
            join_due: self.linked.retry_at.get(space).is_none_or(|&at| now >= at),
        });
        for action in actions {
            match action {
                LinkedAction::Join {
                    space,
                    contacts,
                    topic_check,
                } => {
                    tracing::info!(?space, "joining a space another of our devices is in");
                    let ticket = JoinTicket {
                        topic_check,
                        followed: true,
                        ..Default::default()
                    };
                    let started = !contacts.is_empty()
                        && self
                            .do_join(engine, space.clone(), contacts, ticket)
                            .await
                            .inspect_err(
                                |e| tracing::warn!(error = %e, ?space, "could not follow a space"),
                            )
                            .is_ok();
                    if started {
                        self.linked.retry_at.remove(&space);
                    } else {
                        self.linked
                            .retry_at
                            .insert(space, now.saturating_add(FOLLOW_JOIN_RETRY_MS));
                    }
                }
                LinkedAction::Leave { space } => {
                    tracing::info!(?space, "leaving a space another of our devices left");
                    if let Err(e) = self.do_leave(engine, space.clone(), false).await {
                        tracing::warn!(error = %e, ?space, "could not follow a leave");
                    }
                }
            }
        }
    }

    /// Start the account's note to self if this device holds none (once per
    /// run). Every writer of the person's entries (spaces, settings, read marks)
    /// calls it when it has something to write and no note to self is usable.
    pub(crate) async fn start_note_to_self<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        if !Self::notes_to_self(engine).is_empty() || self.linked.note_asked {
            return;
        }
        self.linked.note_asked = true;
        let me = engine.identity().clone();
        if let Err(e) = self.do_start_direct(engine, &me).await {
            tracing::warn!(error = %e, "could not start the note to self");
        }
    }

    /// Write everything the person changed here that still waits for its
    /// throttle (spaces, settings, read marks) into the note to self NOW: before
    /// the app quits or leaves the screen. What is written is in our own log (so
    /// the next launch does not report an older entry over it) and goes out with
    /// the note to self's next delivery.
    pub(crate) async fn flush_personal_now<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = now_ms();
        if !self.linked.pending.is_empty() {
            self.flush_personal(engine, now).await;
        }
        if !self.settings.pending.is_empty() {
            self.flush_settings(engine, now).await;
        }
        if !self.read_marks.pending.is_empty() {
            self.flush_read_marks(engine, now).await;
        }
    }

    /// Write each waiting entry into the note to self (the first one, by id, of
    /// those that are set up), creating the note to self if we have none.
    async fn flush_personal<S: RunnerStore>(&mut self, engine: &mut Engine<S>, now: u64) {
        if self.linked.pending.is_empty() {
            return;
        }
        let notes = Self::notes_to_self(engine);
        // A device alone in its account has nobody to tell (a device linked later
        // gets the space list with the link), so it starts no note to self for this.
        if notes.is_empty() && engine.keystore().account().live_devices().len() < 2 {
            self.linked.pending.clear();
            return;
        }
        let Some(target) = notes
            .iter()
            .find(|(_, active)| *active)
            .map(|(id, _)| id.clone())
        else {
            self.start_note_to_self(engine).await;
            return;
        };
        let state = self.personal_state(engine);
        let pending = std::mem::take(&mut self.linked.pending);
        for (space, follow) in pending {
            if !changes(&state, &space, &follow) {
                continue;
            }
            let entry = PersonalEntry {
                key: PersonalKey::Space(space.clone()),
                value: Some(PersonalValue::Space(follow.clone())),
            };
            match engine.send_op(&target, Content::Personal(entry), None, now) {
                Ok(step) => {
                    tracing::debug!(
                        ?space,
                        joined = follow.joined,
                        "recorded a space in the note to self"
                    );
                    self.drain(step).await;
                }
                Err(e) => {
                    tracing::warn!(error = %e, ?space, "could not record a space in the note to self");
                    self.linked.pending.insert(space, follow);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harmony_core_types::{Message, MessageId, SendTime};

    fn space(n: u8) -> SpaceId {
        SpaceId([n; 32])
    }

    fn entry(
        me: &IdentityId,
        n: u8,
        logical: u64,
        joined: bool,
        contacts: Vec<Vec<u8>>,
    ) -> Message {
        Message {
            id: MessageId([logical as u8; 32]),
            space: space(99),
            author: me.clone(),
            time: SendTime {
                logical,
                wall_clock_ms: logical,
            },
            content: Content::Personal(PersonalEntry {
                key: PersonalKey::Space(space(n)),
                value: Some(PersonalValue::Space(SpaceFollow {
                    joined,
                    name: "club".into(),
                    contacts,
                    topic_check: Some([7; 32]),
                })),
            }),
            lifetime_ms: None,
        }
    }

    fn addr() -> PeerAddr {
        PeerAddr {
            endpoint_pubkey: [3; 32],
            relay_url: None,
            direct_addrs: vec!["127.0.0.1:4000".parse().unwrap()],
        }
    }

    const AWAY: Here = Here {
        present: false,
        skip: false,
        join_due: true,
    };

    #[test]
    fn a_joined_space_is_joined_here_and_a_left_one_is_left() {
        let me = IdentityId([1; 32]);
        let contacts = encode_contacts(&[addr()]);
        let ops = vec![
            entry(&me, 1, 1, true, contacts.clone()),
            entry(&me, 2, 2, true, contacts.clone()),
            entry(&me, 2, 3, false, Vec::new()),
        ];
        let state = harmony_model::fold_personal(&ops, &me);
        let here = |s: &SpaceId| Here {
            present: *s == space(2),
            ..AWAY
        };
        assert_eq!(
            plan(&state, here),
            vec![
                LinkedAction::Join {
                    space: space(1),
                    contacts: vec![addr()],
                    topic_check: Some([7; 32]),
                },
                LinkedAction::Leave { space: space(2) },
            ]
        );
        // Nothing to do once this device matches the entries.
        let settled = |s: &SpaceId| Here {
            present: *s == space(1),
            ..AWAY
        };
        assert!(plan(&state, settled).is_empty());
    }

    #[test]
    fn a_space_with_a_write_waiting_or_a_join_not_due_is_left_alone() {
        let me = IdentityId([1; 32]);
        let ops = vec![
            entry(&me, 1, 1, true, encode_contacts(&[addr()])),
            entry(&me, 2, 2, false, Vec::new()),
        ];
        let state = harmony_model::fold_personal(&ops, &me);
        // We just rejoined space 2 here: the write saying so is waiting.
        let waiting = |s: &SpaceId| Here {
            present: *s == space(2),
            skip: *s == space(2),
            join_due: false,
        };
        assert!(plan(&state, waiting).is_empty());
    }

    #[test]
    fn someone_elses_entries_are_ignored() {
        let me = IdentityId([1; 32]);
        let other = IdentityId([2; 32]);
        let ops = vec![entry(&other, 1, 1, true, encode_contacts(&[addr()]))];
        let state = harmony_model::fold_personal(&ops, &me);
        assert!(plan(&state, |_| AWAY).is_empty());
    }

    #[test]
    fn only_a_new_value_is_written() {
        let me = IdentityId([1; 32]);
        let state = harmony_model::fold_personal(&[entry(&me, 1, 1, true, Vec::new())], &me);
        let follow = |joined| SpaceFollow {
            joined,
            name: String::new(),
            contacts: Vec::new(),
            topic_check: None,
        };
        assert!(!changes(&state, &space(1), &follow(true)));
        assert!(changes(&state, &space(1), &follow(false)));
        // A leave of a space never recorded says nothing new; a join does.
        assert!(!changes(&state, &space(2), &follow(false)));
        assert!(changes(&state, &space(2), &follow(true)));
    }

    #[test]
    fn contacts_round_trip_and_are_capped() {
        let many = vec![addr(); 5];
        let encoded = encode_contacts(&many);
        assert_eq!(encoded.len(), MAX_PRIVATE_CONTACTS);
        assert_eq!(
            decode_contacts(&encoded),
            vec![addr(); MAX_PRIVATE_CONTACTS]
        );
        assert_eq!(entry_name("a\u{7}b"), "ab");
        assert_eq!(
            entry_name(&"x".repeat(150)).chars().count(),
            MAX_FOLLOW_NAME_CHARS
        );
    }
}
