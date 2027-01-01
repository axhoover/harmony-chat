//! History for new members: the STATE BUNDLE.
//!
//! A newcomer joins at the epoch its add-commit created and can decrypt nothing
//! sent before it, so without help it would see only `#general` and an empty feed.
//! When an add finalizes, the admitter builds a bundle of
//!
//! - every live SPACE-STATE op ([`Content::is_space_state`]: channels, custom
//!   emoji, pins), however old, with every pinned post, and
//! - the newest [`NEWCOMER_HISTORY_OPS`] other ops (posts, edits, deletes,
//!   reactions), within a byte budget, but NEVER a call op (see below),
//!
//! each as `(author, WireMessage)`, seals it to the new epoch
//! (`SpaceGroup::seal_bundle`: the epoch's exporter key plus the admitting
//! device's signature), and sends it beside the Welcome. The newcomer opens it,
//! recomputes every id from the wire bytes (so an entry can only ever claim the id
//! its bytes hash to), and appends whatever it does not hold yet.
//!
//! TRUST: the newcomer learns which member vouched for the bundle, but the ops in
//! it carry no signature of their original authors, so that member could invent
//! history. The newcomer already trusts it for the Welcome; the app labels the
//! history as shared by it. Ops sent after the join arrive under MLS as usual.
//!
//! CALL OPS NEVER TRAVEL IN A BUNDLE, in either direction ([`travels_in_bundle`]):
//! the builder leaves them out and the receiver drops any it finds. The runner
//! decides whose voice to play from the logged call ops (voice rooms), so every
//! call op in the store must have arrived under MLS from its author; otherwise
//! the vouching member could forge "X joined another room" and silence X for
//! the newcomer. Members who are in a call when someone joins announce their
//! room again, so the newcomer still learns of a running call.
//!
//! ```text
//! body = BUNDLE_VERSION ‖ postcard(StateBundle { entries: [BundleEntry { author, wire }] })
//! ```

use super::*;

/// The leading byte of every state-bundle body.
const BUNDLE_VERSION: u8 = 1;
/// How many of the newest NON-state ops travel to a newcomer (state ops always do).
pub const NEWCOMER_HISTORY_OPS: usize = 500;
/// The byte budget for the encoded entries, leaving room for the envelope.
const BUNDLE_BUDGET: usize = harmony_crypto::MAX_BUNDLE_BODY - 16 * 1024;
/// The most entries a received bundle may hold; bounds a hostile bundle's cost.
const MAX_BUNDLE_ENTRIES: usize = 20_000;

/// One op in a bundle: the author the admitter vouches for, and the op's wire form.
#[derive(Serialize, Deserialize)]
struct BundleEntry {
    author: IdentityId,
    wire: WireMessage,
}

#[derive(Serialize, Deserialize)]
struct StateBundle {
    entries: Vec<BundleEntry>,
}

/// Whether an op may ride a state bundle at all (see the module docs): everything
/// but call ops, whose only trusted source is the MLS-authenticated live stream.
fn travels_in_bundle(content: &Content) -> bool {
    !matches!(content, Content::Call(_))
}

/// Whether an op is STATE for a bundle: the space's state, and in a person's own
/// note to self their own entries (R12), which a device that joins it later must
/// get however old they are. Only the account's own devices sit in a note to self,
/// so only they seal its bundles; anywhere else a personal entry never travels.
fn bundle_state(content: &Content) -> bool {
    content.is_space_state() || matches!(content, Content::Personal(_))
}

fn entry_for(message: &Message) -> Result<BundleEntry, EngineError> {
    let (content_kind, content_body) = encode_content(&message.content)?;
    Ok(BundleEntry {
        author: message.author.clone(),
        wire: WireMessage {
            time: message.time,
            lifetime_ms: message.lifetime_ms,
            content_kind,
            content_body,
        },
    })
}

impl<S: EngineStore> Engine<S> {
    /// The plaintext bundle body for a newcomer to `space` (see the module docs).
    pub(super) fn state_bundle_body(
        &self,
        space: &SpaceId,
        now_ms: u64,
    ) -> Result<Vec<u8>, EngineError> {
        let history = self.store.history(space)?;
        let live: Vec<&Message> = history
            .iter()
            .filter(|m| !m.is_expired(now_ms) && travels_in_bundle(&m.content))
            // A personal entry only in its author's own note to self (R12).
            .filter(|m| {
                !matches!(m.content, Content::Personal(_))
                    || self.permitted(space, &m.author, &m.content)
            })
            .collect();
        // Of a person's own entries only each key's newest travels: the fold
        // keeps nothing else of the newest-wins keys, and for a read mark (merged by
        // union) an older one only adds what the newest may lack, which then reads as
        // unread, never the reverse. So years of read marks never push the person's
        // spaces out of the budget (R17). "Newest" is the fold's own order
        // (`harmony_model::PersonalOrderKey`: the author's wall clock first).
        let mut newest_personal: HashMap<
            &harmony_core_types::PersonalKey,
            harmony_model::PersonalOrderKey,
        > = HashMap::new();
        for m in &live {
            if let Content::Personal(entry) = &m.content {
                let key = harmony_model::personal_order_key(m);
                let slot = newest_personal.entry(&entry.key).or_insert(key);
                if key > *slot {
                    *slot = key;
                }
            }
        }
        let live: Vec<&Message> = live
            .into_iter()
            .filter(|m| match &m.content {
                Content::Personal(entry) => {
                    newest_personal.get(&entry.key) == Some(&harmony_model::personal_order_key(m))
                }
                _ => true,
            })
            .collect();
        let mut entries = Vec::new();
        let mut used = 0usize;
        // A member switched history sharing off (`PolicyChange::ShareHistory(false)`,
        // sticky; needs Manage space): the newcomer gets the space's state only.
        let share_history = !live.iter().any(|m| {
            matches!(
                m.content,
                Content::Policy(PolicyChange::ShareHistory(false))
            ) && m.content.validate().is_ok()
        });
        // State first: a newcomer must see every channel and emoji however old.
        for message in live.iter().filter(|m| bundle_state(&m.content)) {
            let entry = entry_for(message)?;
            let size = postcard_body(&entry)?.len();
            if used + size > BUNDLE_BUDGET {
                break;
            }
            used += size;
            entries.push(entry);
        }
        // A pinned post must reach the newcomer however old it is, or its pin
        // folds onto nothing.
        let pinned: HashSet<&MessageId> = live
            .iter()
            .filter_map(|m| match &m.content {
                Content::Pin(change) => Some(&change.target),
                _ => None,
            })
            .collect();
        let mut sent: HashSet<&MessageId> = HashSet::new();
        let history: &[&Message] = if share_history { &live } else { &[] };
        for message in history.iter().filter(|m| pinned.contains(&m.id)) {
            let entry = entry_for(message)?;
            let size = postcard_body(&entry)?.len();
            if used + size > BUNDLE_BUDGET {
                break;
            }
            used += size;
            sent.insert(&message.id);
            entries.push(entry);
        }
        // Then the newest conversation, newest first, while it fits.
        for message in history
            .iter()
            .rev()
            .filter(|m| !bundle_state(&m.content) && !sent.contains(&m.id))
            .take(NEWCOMER_HISTORY_OPS)
        {
            let entry = entry_for(message)?;
            let size = postcard_body(&entry)?.len();
            if used + size > BUNDLE_BUDGET {
                break;
            }
            used += size;
            entries.push(entry);
        }
        let mut out = vec![BUNDLE_VERSION];
        out.extend_from_slice(&postcard_body(&StateBundle { entries })?);
        Ok(out)
    }

    /// Build and seal the state bundle for a Welcome we are about to release.
    /// Best-effort: a failure costs the newcomer its history, never the join, so it
    /// surfaces as a `Warning` and returns `None`.
    pub(super) fn sealed_state_bundle(
        &mut self,
        space: &SpaceId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Option<Vec<u8>> {
        let sealed = self.state_bundle_body(space, now_ms).and_then(|body| {
            match self.spaces.get_mut(space) {
                Some(SpaceEntry::Active(a)) => Ok(a.group.seal_bundle(&self.signer, &body)?),
                _ => Err(EngineError::NotJoined(space.clone())),
            }
        });
        match sealed {
            Ok(frame) => Some(frame),
            Err(e) => {
                step.events.push(EngineEvent::Warning(format!(
                    "could not build the history bundle for a newcomer to {space:?}: {e}"
                )));
                None
            }
        }
    }

    /// `space`'s topic key sealed under the current epoch's newcomer exporter, for
    /// a Welcome that may travel through the relay folder. `None` (with a
    /// [`EngineEvent::Warning`] on a failure) when there is no key to seal.
    pub(super) fn sealed_newcomer_key(
        &mut self,
        space: &SpaceId,
        step: &mut EngineStep,
    ) -> Option<Vec<u8>> {
        let key = match self.store.load_topic_key(space) {
            Ok(Some(key)) => key,
            Ok(None) => return None,
            Err(e) => {
                step.events.push(EngineEvent::Warning(format!(
                    "could not read the topic key of {space:?} for a newcomer: {e}"
                )));
                return None;
            }
        };
        let sealed = match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a.group.seal_newcomer_secret(&key),
            _ => return None,
        };
        match sealed {
            Ok(sealed) => Some(sealed),
            Err(e) => {
                step.events.push(EngineEvent::Warning(format!(
                    "could not seal the topic key for a newcomer to {space:?}: {e}"
                )));
                None
            }
        }
    }

    /// Apply a state bundle an admitting member sent beside our Welcome to `space`.
    ///
    /// Every op it holds that we lack is appended (ids recomputed from the wire
    /// bytes) and surfaces as a [`EngineEvent::MessageReceived`], followed by one
    /// [`EngineEvent::HistoryShared`] naming the member that vouched for it. A
    /// bundle that does not open (another epoch, a forged or tampered frame, a
    /// revoked device) is dropped with an [`EngineEvent::Dropped`]; it is never an
    /// error, because the join itself already succeeded.
    pub fn apply_state_bundle(
        &mut self,
        space: &SpaceId,
        frame: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.batched(|engine| engine.apply_state_bundle_unbatched(space, frame, now_ms))
    }

    fn apply_state_bundle_unbatched(
        &mut self,
        space: &SpaceId,
        frame: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        let opened = match self.spaces.get_mut(space) {
            Some(SpaceEntry::Active(a)) => a.group.open_bundle(frame),
            _ => return Err(EngineError::NotJoined(space.clone())),
        };
        let drop = |step: &mut EngineStep, reason: String| {
            step.events.push(EngineEvent::Dropped {
                space: space.clone(),
                reason,
            });
        };
        let opened = match opened {
            Ok(opened) => opened,
            Err(e) => {
                drop(&mut step, format!("history bundle: {e}"));
                return Ok(step);
            }
        };
        let from = opened.device.identity.clone();
        if !self.device_is_valid(&from, &opened.device.device_key) {
            drop(
                &mut step,
                format!("history bundle from a revoked device of {from:?}"),
            );
            return Ok(step);
        }
        // Direct conversations: who may vouch for what (`direct_bundle_rule`).
        let Some(skip_own) = self.direct_bundle_rule(space, &from) else {
            drop(
                &mut step,
                "history bundle for our linked device from the other party".into(),
            );
            return Ok(step);
        };
        let bundle: StateBundle = match opened.body.split_first() {
            Some((&BUNDLE_VERSION, rest)) => match postcard::from_bytes(rest) {
                Ok(bundle) => bundle,
                Err(e) => {
                    drop(&mut step, format!("history bundle does not decode: {e}"));
                    return Ok(step);
                }
            },
            _ => {
                drop(&mut step, "history bundle of an unknown version".into());
                return Ok(step);
            }
        };
        if bundle.entries.len() > MAX_BUNDLE_ENTRIES {
            drop(&mut step, "history bundle holds too many entries".into());
            return Ok(step);
        }
        let me = self.me.clone();
        let mut messages: Vec<Message> = bundle
            .entries
            .into_iter()
            .filter(|entry| !(skip_own && entry.author == me))
            .map(|entry| {
                let wire = entry.wire;
                let id = message_id_raw(
                    &entry.author,
                    space,
                    wire.time.logical,
                    wire.content_kind,
                    &wire.content_body,
                );
                Message {
                    id,
                    space: space.clone(),
                    author: entry.author,
                    time: wire.time,
                    content: decode_content(wire.content_kind, wire.content_body),
                    lifetime_ms: wire.lifetime_ms,
                }
            })
            .collect();
        // Apply in display order so events (and erasures) read naturally; the
        // outcome does not depend on it.
        messages.sort_by(|a, b| (a.time.logical, &a.id.0).cmp(&(b.time.logical, &b.id.0)));
        messages.dedup_by(|a, b| a.id == b.id);
        let mut count = 0usize;
        let cap = self.current_logical_cap(space);
        for message in messages {
            // Stamped past the cap of the epoch the bundle is sealed in (every op
            // in it is older, so its own cap was no higher): skipped, and never
            // observed (F8, L1).
            if message.time.logical > cap {
                continue;
            }
            self.observe_clock(space, message.time.logical);
            if message.is_expired(now_ms)
                || !travels_in_bundle(&message.content)
                // A personal entry only in its author's own note to self (R12).
                || (matches!(message.content, Content::Personal(_))
                    && !self.permitted(space, &message.author, &message.content))
                || self.store.get(space, &message.id)?.is_some()
                || self.already_deleted(space, &message)?
            {
                continue;
            }
            self.store.append(message.clone())?;
            let erase = match &message.content {
                Content::Delete { target } => self
                    .store
                    .get(space, target)?
                    .filter(|t| t.author == message.author && t.content.is_chat_line()),
                _ => None,
            };
            step.events.push(EngineEvent::MessageReceived(message));
            if let Some(target) = erase {
                self.erase_deleted(space, &target, &mut step)?;
            }
            count += 1;
        }
        step.events.push(EngineEvent::HistoryShared {
            space: space.clone(),
            from,
            count,
        });
        Ok(step)
    }

    /// TEST-ONLY: seal a bundle holding exactly `ops` (author, time and content as
    /// given; ids are recomputed by the receiver), as a member that invents history
    /// would. Lets the in-crate tests feed a newcomer ops an honest build never sends.
    #[cfg(test)]
    pub(crate) fn seal_forged_bundle(
        &mut self,
        space: &SpaceId,
        ops: &[Message],
    ) -> Result<Vec<u8>, EngineError> {
        let entries = ops.iter().map(entry_for).collect::<Result<Vec<_>, _>>()?;
        let mut body = vec![BUNDLE_VERSION];
        body.extend_from_slice(&postcard_body(&StateBundle { entries })?);
        match self.spaces.get_mut(space) {
            Some(SpaceEntry::Active(a)) => Ok(a.group.seal_bundle(&self.signer, &body)?),
            _ => Err(EngineError::NotJoined(space.clone())),
        }
    }
}

impl<S: EngineStore> Engine<S> {
    /// Test-only: the contents a newcomer to `space` would get in its state
    /// bundle now, in bundle order. `#[doc(hidden)]`; production never calls it.
    #[doc(hidden)]
    pub fn state_bundle_contents_for_test(
        &self,
        space: &SpaceId,
        now_ms: u64,
    ) -> Result<Vec<Content>, EngineError> {
        let body = self.state_bundle_body(space, now_ms)?;
        let bundle: StateBundle = decode_body(body.get(1..).unwrap_or_default())?;
        Ok(bundle
            .entries
            .into_iter()
            .map(|e| decode_content(e.wire.content_kind, e.wire.content_body))
            .collect())
    }
}
