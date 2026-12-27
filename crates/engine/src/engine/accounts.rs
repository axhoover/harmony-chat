//! Identity v2 on the engine: the cache of other accounts (logs, device certs,
//! revocations), the account-record announce, the receive-time device check, and
//! removal of revoked devices' leaves. See `docs/identity.md` §3–§5.
//!
//! Where account state comes from:
//! - every leaf credential in a roster (learned on each epoch change, so a
//!   rotation or a newly certified device is picked up from MLS itself);
//! - [`AppPayload::Account`] records members broadcast (the only way a
//!   REVOCATION travels, since a revoked device's own leaf still carries a valid
//!   cert).
//!
//! Our OWN account lives in the keystore; records about it are merged there.

use super::*;

/// What our profile responder answers a pull with: the signed profile plus our
/// account record, so a puller who shares no space with us (and so has not
/// learned our account from a roster) can still verify the device signature.
#[derive(Serialize, Deserialize)]
struct ProfileAnswer {
    profile: ProfileRecord,
    /// `AccountRecord::to_bytes()` of the profile's account.
    account: Vec<u8>,
}

/// Largest account record we broadcast inline: any record the account crate
/// accepts. A record rides one gossip frame; with hybrid keys a one-device record
/// is already ~7.8 KB (far over the 3 KiB chat-content cap), and the largest
/// legal one (~213 KB) still fits the 256 KiB gossip cap with its MLS envelope
/// (DEFERRED.md #107 / #110).
const MAX_ACCOUNT_ANNOUNCE_BYTES: usize = harmony_account::MAX_RECORD_BYTES;

/// Cap on [`Engine::admitted_credentials`] (cleared when full: it only saves
/// work). Far above any roster, so a large space never empties it mid-walk.
const MAX_ADMITTED_CREDENTIALS: usize = 1 << 20;

/// The key of one admitted leaf credential in [`Engine::admitted_credentials`]:
/// a domain-separated BLAKE3 of the leaf's device key and its exact credential
/// bytes (the key is fixed-length, `SIGNATURE_KEY_LEN`, so the concatenation
/// is unambiguous).
fn admitted_digest(device_key: &SignatureKey, credential: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"harmony-admitted-credential:v1");
    hasher.update(device_key.as_bytes());
    hasher.update(credential);
    *hasher.finalize().as_bytes()
}

impl<S: EngineStore> Engine<S> {
    /// The cached state of another account, or `None` if we have not met it.
    /// Our own account is [`Keystore::account`] (via [`Engine::keystore`]).
    pub fn account_of(&self, identity: &IdentityId) -> Option<&AccountState> {
        if identity == &self.me {
            Some(self.keystore.account())
        } else {
            self.accounts.get(identity)
        }
    }

    /// Whether the device `device_key` of `identity` is currently valid: certified
    /// under the account's current root and not revoked. An account we hold no
    /// state for counts as valid, because MLS only seats a leaf whose credential
    /// verified on its own and we have learned of no revocation.
    pub fn device_is_valid(&self, identity: &IdentityId, device_key: &SignatureKey) -> bool {
        match self.account_of(identity) {
            Some(state) => state.status(device_key) == DeviceStatus::Valid,
            None => true,
        }
    }

    /// Certify another device of our account (the linking flow) and announce the
    /// updated record on every space. Requires this device to hold the root.
    pub fn certify_device(
        &mut self,
        device_key: SignatureKey,
        label: &str,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.keystore.certify_device(device_key, label)?;
        self.announce_own_account(now_ms)
    }

    /// Revoke another device of our account and announce it on every space.
    /// Peers drop that device's frames once they see the record, and the
    /// designated member removes its leaves (see [`Self::remove_revoked_leaves`]).
    pub fn revoke_device(
        &mut self,
        device_key: SignatureKey,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.keystore.revoke_device(&device_key)?;
        let mut step = self.announce_own_account(now_ms)?;
        step.events.push(EngineEvent::AccountChanged {
            identity: self.me.clone(),
            rotated: false,
            revoked: vec![device_key],
        });
        // Start removing at once where we are the designated member.
        for space in self.active_spaces() {
            self.remove_revoked_leaves(&space, now_ms, &mut step)?;
        }
        Ok(step)
    }

    /// Our pull answer (profile + account record), or `None` before we have set
    /// a profile. The runner publishes it on start-up; changes re-emit it as
    /// [`ProfileEffect::PublishOwnProfileRecord`].
    pub fn own_profile_answer(&self) -> Option<Vec<u8>> {
        self.encode_profile_answer(self.own_profile()?).ok()
    }

    /// Encode `profile` as a pull answer carrying OUR account record. Production
    /// passes our own profile ([`Self::own_profile_answer`]); tests use it to hand
    /// another engine a hand-built record.
    pub fn encode_profile_answer(&self, profile: ProfileRecord) -> Result<Vec<u8>, EngineError> {
        let account = self.keystore.account().to_record().to_bytes()?;
        postcard::to_allocvec(&ProfileAnswer { profile, account })
            .map_err(|e| EngineError::Serialization(e.to_string()))
    }

    /// Decode a pulled [`ProfileAnswer`], merging its account record first (only
    /// when it is the profile's own account) so the profile can verify. Returns
    /// the profile, or `None` (with a warning) when the answer is undecodable.
    pub(super) fn ingest_profile_answer(
        &mut self,
        bytes: &[u8],
        step: &mut EngineStep,
    ) -> Result<Option<ProfileRecord>, EngineError> {
        let answer: ProfileAnswer = match postcard::from_bytes(bytes) {
            Ok(answer) => answer,
            Err(e) => {
                step.events.push(EngineEvent::Warning(format!(
                    "undecodable profile record pulled from a peer: {e}"
                )));
                return Ok(None);
            }
        };
        match AccountRecord::from_bytes(&answer.account) {
            Ok(record) if record.log.identity() == answer.profile.identity => {
                if let Err(reason) = self.merge_account_record(&record, step)? {
                    step.events.push(EngineEvent::Warning(format!(
                        "pulled account record rejected: {reason}"
                    )));
                }
            }
            _ => step.events.push(EngineEvent::Warning(
                "pulled profile came without a usable account record".to_string(),
            )),
        }
        Ok(Some(answer.profile))
    }

    /// Broadcast our account record on every active space (deduped per space),
    /// and re-publish our pull answer so it carries the new record.
    fn announce_own_account(&mut self, now_ms: u64) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        if let Some(answer) = self.own_profile_answer() {
            step.push(ProfileEffect::PublishOwnProfileRecord {
                identity: self.me.clone(),
                answer,
            });
        }
        for space in self.active_spaces() {
            self.maybe_announce_account(&space, now_ms, &mut step)?;
        }
        Ok(step)
    }

    /// Learn the accounts of every leaf seated in `space` from their credentials:
    /// each carries its account's log and the device's cert, so merging them picks
    /// up rotations and newly certified devices. Credentials that no longer admit
    /// (a cert retired by a rotation we know of, or a revoked device) teach nothing
    /// new and are skipped.
    pub(super) fn sync_roster_accounts(
        &mut self,
        space: &SpaceId,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let credentials = match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a.group.device_credential_bytes(),
            _ => return Ok(()),
        };
        for (device_key, bytes) in credentials {
            // A credential this run already admitted teaches nothing on a second
            // look (see `admitted_credentials`), and a roster is almost entirely
            // those: skip it before decoding or verifying anything.
            let digest = admitted_digest(&device_key, &bytes);
            if self.admitted_credentials.contains(&digest) {
                continue;
            }
            let Ok(credential) = DeviceCredential::from_bytes(&bytes) else {
                continue;
            };
            let identity = credential.log.identity();
            if identity == self.me {
                let record = AccountRecord {
                    log: credential.log,
                    devices: vec![credential.cert],
                    revocations: Vec::new(),
                };
                if let Ok(out) = self.keystore.merge_account(&record) {
                    self.after_own_merge(out, step);
                }
                continue;
            }
            let outcome = match self.accounts.get_mut(&identity) {
                Some(state) => match state.admit(&credential, device_key.as_bytes()) {
                    Ok((_, out)) => Some((out, false)),
                    Err(_) => None,
                },
                None => match AccountState::admit_new(&credential, device_key.as_bytes()) {
                    Ok((state, _)) => {
                        self.accounts.insert(identity.clone(), state);
                        Some((MergeOutcome::default(), true))
                    }
                    Err(_) => None,
                },
            };
            if let Some((out, new)) = outcome {
                self.after_peer_merge(&identity, out, new, step)?;
                if self.admitted_credentials.len() >= MAX_ADMITTED_CREDENTIALS {
                    self.admitted_credentials.clear();
                }
                self.admitted_credentials.insert(digest);
            }
        }
        Ok(())
    }

    /// Handle an [`AppPayload::Account`] record received on `space`. The record
    /// is self-authenticating (every statement is root-signed), so any member may
    /// relay it; we accept only accounts with a device seated in this space,
    /// which bounds the cache to people we actually share a space with.
    pub(super) fn handle_account_announce(
        &mut self,
        space: &SpaceId,
        bytes: &[u8],
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let record = match AccountRecord::from_bytes(bytes) {
            Ok(record) => record,
            Err(e) => {
                step.events.push(EngineEvent::Dropped {
                    space: space.clone(),
                    reason: format!("undecodable account record: {e}"),
                });
                return Ok(());
            }
        };
        let identity = record.log.identity();
        if !self.is_member(space, &identity) {
            step.events.push(EngineEvent::Dropped {
                space: space.clone(),
                reason: format!("account record for non-member {identity:?}"),
            });
            return Ok(());
        }
        if let Err(reason) = self.merge_account_record(&record, step)? {
            step.events.push(EngineEvent::Dropped {
                space: space.clone(),
                reason,
            });
        }
        Ok(())
    }

    /// Merge a decoded account record into our state (the keystore for our own
    /// account, the cache otherwise). `Ok(Err(reason))` when the record does not
    /// verify or does not merge; storage failures are real errors.
    fn merge_account_record(
        &mut self,
        record: &AccountRecord,
        step: &mut EngineStep,
    ) -> Result<Result<(), String>, EngineError> {
        let identity = record.log.identity();
        if identity == self.me {
            return Ok(match self.keystore.merge_account(record) {
                Ok(out) => {
                    self.after_own_merge(out, step);
                    Ok(())
                }
                Err(e) => Err(format!("our own account record did not merge: {e}")),
            });
        }
        let merged = match self.accounts.get_mut(&identity) {
            Some(state) => state.merge(record).map(|out| (out, false)),
            None => AccountState::from_record(record).map(|state| {
                self.accounts.insert(identity.clone(), state);
                (MergeOutcome::default(), true)
            }),
        };
        match merged {
            Ok((out, new)) => {
                self.after_peer_merge(&identity, out, new, step)?;
                Ok(Ok(()))
            }
            Err(e) => Ok(Err(format!(
                "account record for {identity:?} rejected: {e}"
            ))),
        }
    }

    /// Persist another account's state after a merge that changed it (or that
    /// created it: `new`), and surface what changed. Meeting an account for the
    /// first time is not itself an event.
    fn after_peer_merge(
        &mut self,
        identity: &IdentityId,
        out: MergeOutcome,
        new: bool,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        if !new && !out.changed() {
            return Ok(());
        }
        if let Some(state) = self.accounts.get(identity) {
            let bytes = state.to_record().to_bytes()?;
            self.store.put_account(identity, &bytes)?;
        }
        if out.forked {
            step.events.push(EngineEvent::AccountForked {
                identity: identity.clone(),
            });
        }
        if out.rotated || !out.removed.is_empty() || !out.added.is_empty() {
            step.events.push(EngineEvent::AccountChanged {
                identity: identity.clone(),
                rotated: out.rotated,
                revoked: out.removed,
            });
        }
        Ok(())
    }

    /// Surface a change to OUR account learned from a peer (the keystore already
    /// persisted it). If it signed this device out, say so once.
    fn after_own_merge(&mut self, out: MergeOutcome, step: &mut EngineStep) {
        if !out.changed() {
            return;
        }
        if out.forked {
            step.events.push(EngineEvent::AccountForked {
                identity: self.me.clone(),
            });
        }
        step.events.push(EngineEvent::AccountChanged {
            identity: self.me.clone(),
            rotated: out.rotated,
            revoked: out.removed,
        });
        if self.keystore.is_signed_out() {
            step.events.push(EngineEvent::DeviceSignedOut);
        }
    }

    /// Broadcast our account record to `space`, deduped: skip when this exact
    /// record already reached everyone currently in the roster. Buffered for
    /// catch-up like a profile announce. A no-op for an inactive space, a
    /// signed-out device, or a record too large for one frame (warned).
    pub(super) fn maybe_announce_account(
        &mut self,
        space: &SpaceId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        if self.keystore.is_signed_out() {
            return Ok(());
        }
        // Per DEVICE: a member account's new device has not heard us yet.
        let roster: HashSet<DeviceId> = match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a
                .group
                .devices()
                .into_iter()
                .map(|(_, d)| d.device_id)
                .collect(),
            _ => return Ok(()),
        };
        let bytes = self.keystore.account().to_record().to_bytes()?;
        if bytes.len() > MAX_ACCOUNT_ANNOUNCE_BYTES {
            step.events.push(EngineEvent::Warning(format!(
                "account record is {} bytes, over the {MAX_ACCOUNT_ANNOUNCE_BYTES}-byte \
                 inline limit; not announced",
                bytes.len()
            )));
            return Ok(());
        }
        let hash = *blake3::hash(&bytes).as_bytes();
        if let Some((sent, reached)) = self.account_announced.get(space) {
            if *sent == hash && roster.is_subset(reached) {
                return Ok(());
            }
        }
        let plaintext = encode_payload(&AppPayload::Account(AccountAnnounce { record: bytes }))?;
        let mls = match self.spaces.get_mut(space) {
            Some(SpaceEntry::Active(a)) => a.group.encrypt_app(&self.signer, &plaintext)?,
            _ => return Ok(()),
        };
        self.relay
            .observe(space, now_ms, app_frame_tag(&mls, None), mls.clone());
        // `encrypt_app` advanced our sender ratchet: persist it (as for chat).
        self.persist_group(space)?;
        step.push(Outbound::broadcast(space.clone(), frame_live(&mls)));
        self.account_announced.insert(space.clone(), (hash, roster));
        Ok(())
    }

    /// Remove the leaves of devices that are no longer valid for their account
    /// (revoked, or retired by a recovery rotation) or whose account LEFT the
    /// space (DEFERRED.md #35) from `space`, if WE are the
    /// designated member and no commit is in flight. Until a leaf is removed its
    /// device still receives the group's keys, so this is what actually cuts a
    /// stolen device off; dropping its frames only stops it from speaking.
    ///
    /// Exactly one member acts, so removal does not create competing commits
    /// (the single-concurrent-commit invariant, DEFERRED.md #5): the lowest-leaf
    /// valid device of the first affected account, or, if that account has no
    /// valid device here, the lowest-leaf valid device of the space. Members
    /// with the same view pick the same one; if it is offline, removal waits
    /// for it (documented liveness gap).
    pub(super) fn remove_revoked_leaves(
        &mut self,
        space: &SpaceId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // Never stage a removal at an epoch we know is stale: it could not win.
        if self.is_behind(space) {
            return Ok(());
        }
        let devices = match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) if !commit_blocked(a) => a.group.devices(),
            _ => return Ok(()),
        };
        // A device whose account LEFT (DEFERRED.md #35) is removed exactly like a
        // revoked one, by the same single designated member.
        let departing = self.departing_devices(space);
        let mut invalid: Vec<(u32, VerifiedDevice)> = Vec::new();
        let mut valid: Vec<(u32, VerifiedDevice)> = Vec::new();
        for (leaf, device) in devices {
            if !departing.contains(&device.device_key)
                && self.device_is_valid(&device.identity, &device.device_key)
            {
                valid.push((leaf, device));
            } else {
                invalid.push((leaf, device));
            }
        }
        if invalid.is_empty() {
            return Ok(());
        }
        // Every member refuses a removal its committer may not make
        // (`authorize_commit`: one's own account's leaves, or a lower-ranked
        // account's with the kick permission), so the designee is chosen among
        // those who MAY: for the first affected account anyone can act on, the
        // lowest-leaf valid device of that account, else the lowest-leaf valid
        // device allowed to remove it. An account nobody here may remove (an owner
        // who left without handing the space over) keeps its leaves.
        let table = self.role_table(space);
        let mut affected: Vec<&IdentityId> = invalid.iter().map(|(_, d)| &d.identity).collect();
        affected.sort();
        affected.dedup();
        let designee = affected.iter().find_map(|account| {
            valid
                .iter()
                .filter(|(_, d)| &d.identity == *account)
                .min_by_key(|(leaf, _)| *leaf)
                .or_else(|| {
                    valid
                        .iter()
                        .filter(|(_, d)| table.may_remove(&d.identity, account))
                        .min_by_key(|(leaf, _)| *leaf)
                })
                .map(|(_, d)| &d.device_key)
        });
        if designee != Some(&self.device_key) {
            return Ok(());
        }
        // We remove what WE may remove; anything else waits for its own designee.
        let keys: Vec<SignatureKey> = invalid
            .iter()
            .filter(|(_, d)| table.may_remove(&self.me, &d.identity))
            .map(|(_, d)| d.device_key.clone())
            .collect();
        if keys.is_empty() {
            return Ok(());
        }
        // An account that loses its last leaf here loses its roles too (L3).
        let context = match self.removal_context_for_devices(space, &keys) {
            Ok(context) => context,
            // A context from a newer build: we may not rewrite it, so an updated
            // member makes this removal (it stays a courtesy until then).
            Err(EngineError::ContextNeedsUpdate(_)) => return Ok(()),
            Err(e) => return Err(e),
        };
        let commit = {
            let active = match self.spaces.get_mut(space) {
                Some(SpaceEntry::Active(a)) => a,
                _ => return Ok(()),
            };
            let commit =
                active
                    .group
                    .remove_devices_updating(&self.signer, &keys, context.as_deref())?;
            // Automatic, so an oversized removal does not fail whatever step
            // triggered it; it is retried on the next epoch change. It is still
            // surfaced loudly: the devices left seated can decrypt new traffic.
            match check_commit_size(space, active, &self.config, &commit, None) {
                Ok(()) => {}
                Err(EngineError::CommitTooLarge { len, max, .. }) => {
                    step.events.push(EngineEvent::RevokedDevicesNotRemoved {
                        space: space.clone(),
                        devices: keys.len(),
                        len,
                        max,
                    });
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
            active.pending = Some(PendingCommit {
                commit_bytes: commit.clone(),
                intent: CommitIntent::RemoveDevices {
                    device_keys: keys.clone(),
                },
                issued_at_ms: now_ms,
                welcome: None,
                welcome_route: None,
                revived: false,
            });
            commit
        };
        self.persist_staged(space)?;
        step.push(Outbound::broadcast(space.clone(), frame_live(&commit)));
        self.emit_sync_if_changed(space, step);
        Ok(())
    }
}
