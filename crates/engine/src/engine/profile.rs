//! Signed profiles and avatars: publishing our record, accepting others', and the
//! avatar fetch effects.

use super::*;

impl<S: EngineStore> Engine<S> {
    /// Set (and propagate) our own display profile, optionally with an avatar.
    ///
    /// Bumps our profile version (last-writer-wins), validates the fields (caps,
    /// `#rrggbb` colour, avatar size cap) and signs the canonical record with our
    /// long-term identity key via [`Keystore::sign_profile`]; on any violation it
    /// returns [`EngineError::InvalidProfile`] and changes nothing. On success it
    /// persists the record, emits [`EngineEvent::ProfileUpdated`] for ourselves,
    /// emits [`ProfileEffect::PublishOwnProfileRecord`] so the runner makes the
    /// record answerable to direct profile pulls, and announces it to every space
    /// we are an active member of.
    ///
    /// `avatar` is an [`AvatarRef`] the runner has ALREADY served as a blob (its
    /// bytes are local and offered); the engine records the hash as locally
    /// available so it never tries to fetch its own avatar.
    pub fn set_profile(
        &mut self,
        display_name: &str,
        color: &str,
        status: &str,
        avatar: Option<AvatarRef>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let version = self.own_profile().map(|p| p.version).unwrap_or(0) + 1;
        // Validate + sign in one place; an invalid record is never constructed.
        let record = self
            .keystore
            .sign_profile(display_name, color, status, avatar, version, now_ms)
            .map_err(|e| EngineError::InvalidProfile(e.to_string()))?;
        self.store.upsert_profile(record.clone())?;
        if let Some(a) = &record.avatar {
            self.available_avatars.insert(a.hash);
            self.avatar_owners.insert(a.hash, self.me.clone());
        }

        let mut step = EngineStep::default();
        step.events.push(profile_updated_event(&record));
        // Make the record answerable to direct profile pulls (record ONLY — never
        // avatar bytes; see the CORE INVARIANT).
        if let Some(answer) = self.own_profile_answer() {
            step.push(ProfileEffect::PublishOwnProfileRecord {
                identity: self.me.clone(),
                answer,
            });
        }
        // Announce to every active space. The dedup mark re-broadcasts on later
        // membership growth, so new joiners still learn us (see `maybe_announce`).
        let spaces: Vec<SpaceId> = self
            .spaces
            .iter()
            .filter_map(|(id, entry)| match entry {
                SpaceEntry::Active(_) => Some(id.clone()),
                SpaceEntry::Joining(_) => None,
            })
            .collect();
        for space in spaces {
            self.maybe_announce(&space, now_ms, &mut step)?;
        }
        Ok(step)
    }

    /// Verify and (last-writer-wins) accept an inbound [`ProfileRecord`] decoded
    /// from an [`AppPayload::Profile`] app frame on `space`. `sender` is the
    /// MLS-authenticated originator. Every rejection is a typed event, never a
    /// panic and never a partial cache update:
    /// - identity != sender (a member announcing someone else's profile) -> drop;
    /// - bad detached signature -> drop;
    /// - malformed colour -> drop;
    /// - not strictly newer than the cached version (stale / reordered) -> warn.
    ///
    /// On acceptance the cache is updated and [`EngineEvent::ProfileUpdated`] fires.
    pub(super) fn handle_profile_record(
        &mut self,
        space: &SpaceId,
        record: ProfileRecord,
        sender: &IdentityId,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // (a) A member may announce only their OWN profile.
        if &record.identity != sender {
            step.events.push(EngineEvent::Dropped {
                space: space.clone(),
                reason: format!(
                    "profile identity {:?} != MLS-authenticated sender {:?}",
                    record.identity, sender
                ),
            });
            return Ok(());
        }
        // (b) Verify signature + fields, then last-writer-wins. On the MLS rail we
        // cache the record (including its AvatarRef) but do NOT fetch avatar bytes:
        // bytes are pulled only via the explicit refresh path, which carries a
        // provider to fetch from (see `on_profile_record_received`).
        match self.evaluate_record(&record) {
            ProfileVerdict::Reject(reason) => {
                step.events.push(EngineEvent::Dropped {
                    space: space.clone(),
                    reason: format!("profile for {:?} rejected: {reason}", record.identity),
                });
            }
            ProfileVerdict::Stale => {
                step.events.push(EngineEvent::Warning(format!(
                    "ignored a stale profile for {:?} (version {})",
                    record.identity, record.version
                )));
            }
            ProfileVerdict::Accept => self.commit_record(record, step)?,
        }
        Ok(())
    }

    // === Out-of-space profile pull + avatar fetch ===

    /// Verify + validate + last-writer-wins check for an inbound record WITHOUT
    /// mutating state. Pure CPU: domain-separated signature (binds to the record's
    /// own identity, [`verify_profile`]), then field/colour/avatar-size caps
    /// ([`ProfileRecord::validate`]), then the strictly-newer-version rule.
    pub(super) fn evaluate_record(&self, record: &ProfileRecord) -> ProfileVerdict {
        // Identity v2: a profile is signed by one of the account's devices, so it
        // verifies against that account's state (our own lives in the keystore).
        let account = if record.identity == self.me {
            Some(self.keystore.account())
        } else {
            self.accounts.get(&record.identity)
        };
        let Some(account) = account else {
            return ProfileVerdict::Reject("unknown account".to_string());
        };
        if verify_profile(record, account).is_err() {
            return ProfileVerdict::Reject(
                "signature did not verify under a live device".to_string(),
            );
        }
        if let Err(e) = record.validate() {
            return ProfileVerdict::Reject(e.to_string());
        }
        // Records are totally ordered by (version, content hash) and the greatest
        // wins, so two devices of one account that both wrote version N converge
        // on the same record whatever order they arrive in (docs/sync-model.md, F6).
        let newer = match self.profile(&record.identity) {
            Some(cached) => profile_order_key(record) > profile_order_key(&cached),
            None => record.version > 0,
        };
        if !newer {
            return ProfileVerdict::Stale;
        }
        ProfileVerdict::Accept
    }

    /// Commit an accepted record: durable last-writer-wins upsert, remember any
    /// avatar owner (so a later fetch can resolve it), and surface
    /// [`EngineEvent::ProfileUpdated`].
    pub(super) fn commit_record(
        &mut self,
        record: ProfileRecord,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        if let Some(a) = &record.avatar {
            self.avatar_owners.insert(a.hash, record.identity.clone());
        }
        self.store.upsert_profile(record.clone())?;
        step.events.push(profile_updated_event(&record));
        Ok(())
    }

    /// Intent: pull `identity`'s latest profile record directly from `peer`, out of
    /// band from any space. Emits [`ProfileEffect::RequestProfileRecord`]; the
    /// runner performs the pull and feeds the answer to
    /// [`Self::on_profile_record_received`]. Pure: no state change here.
    pub fn refresh_profile(&mut self, identity: &IdentityId, peer: PeerHint) -> EngineStep {
        let mut step = EngineStep::default();
        step.push(ProfileEffect::RequestProfileRecord {
            identity: identity.clone(),
            peer,
        });
        step
    }

    /// Intent: if we hold a profile for `identity` whose avatar BYTES we do not yet
    /// have locally, emit a [`ProfileEffect::FetchAvatar`] to pull them from `peer`.
    /// Pure: no state change.
    ///
    /// Unlike [`Self::on_profile_record_received`] (which fetches only on a strictly
    /// newer record), this is independent of record freshness — it covers the common
    /// case where we ALREADY cached the [`AvatarRef`] (e.g. via the in-space
    /// announce rail, which deliberately does not fetch bytes) but never pulled the
    /// image. The host calls it on a profile open (pull-on-click) and when a record
    /// referencing an unheld avatar is accepted, so the bytes actually arrive.
    pub fn fetch_avatar_if_missing(&mut self, identity: &IdentityId, peer: PeerHint) -> EngineStep {
        let mut step = EngineStep::default();
        if let Some(avatar) = self.profile(identity).and_then(|p| p.avatar) {
            if !self.available_avatars.contains(&avatar.hash) {
                step.push(ProfileEffect::FetchAvatar {
                    provider: peer,
                    avatar,
                });
            }
        }
        step
    }

    /// Ingest opaque postcard bytes of a [`ProfileRecord`] pulled from `provider`.
    /// Decodes, verifies (the signature binds to the record's OWN identity — no
    /// space/sender context needed), validates fields/colour and the avatar size
    /// cap, and last-writer-wins upserts. A silently-invalid or stale record is
    /// dropped with a diagnostic [`EngineEvent::Warning`] and NO state change. On a
    /// fresh accept, if the record references an avatar whose bytes we do not already
    /// hold, emits [`ProfileEffect::FetchAvatar`] to pull them from the SAME provider.
    pub fn on_profile_record_received(
        &mut self,
        bytes: &[u8],
        provider: PeerHint,
    ) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        let record = match self.ingest_profile_answer(bytes, &mut step)? {
            Some(record) => record,
            None => return Ok(step),
        };
        match self.evaluate_record(&record) {
            ProfileVerdict::Reject(reason) => {
                step.events.push(EngineEvent::Warning(format!(
                    "rejected a pulled profile for {:?}: {reason}",
                    record.identity
                )));
            }
            ProfileVerdict::Stale => {
                step.events.push(EngineEvent::Warning(format!(
                    "ignored a stale pulled profile for {:?} (version {})",
                    record.identity, record.version
                )));
            }
            ProfileVerdict::Accept => {
                // `avatar` is Copy; capture it before `record` is moved into commit.
                let avatar = record.avatar;
                self.commit_record(record, &mut step)?;
                if let Some(avatar) = avatar {
                    if !self.available_avatars.contains(&avatar.hash) {
                        step.push(ProfileEffect::FetchAvatar { provider, avatar });
                    }
                }
            }
        }
        Ok(step)
    }

    /// Ingest avatar bytes a fetch produced for `hash`. Re-validates BLAKE3(bytes)
    /// == `hash` and, when we know the referencing record, that the length matches
    /// its [`AvatarRef::size`]. On success marks the avatar locally available and
    /// emits [`EngineEvent::AvatarUpdated`]; on any mismatch drops the bytes with a
    /// diagnostic [`EngineEvent::Warning`] and changes nothing. Never panics.
    pub fn on_avatar_fetched(&mut self, hash: [u8; 32], bytes: &[u8]) -> EngineStep {
        let mut step = EngineStep::default();
        if blake3::hash(bytes).as_bytes() != &hash {
            step.events.push(EngineEvent::Warning(
                "fetched avatar bytes failed hash verification; discarded".to_string(),
            ));
            return step;
        }
        let owner = self.avatar_owners.get(&hash).cloned();
        // If we know the referencing record, the declared size must match too.
        if let Some(identity) = &owner {
            if let Some(size) = self
                .profile(identity)
                .and_then(|p| p.avatar)
                .filter(|a| a.hash == hash)
                .map(|a| a.size)
            {
                if bytes.len() as u64 != u64::from(size) {
                    step.events.push(EngineEvent::Warning(
                        "fetched avatar length does not match the referenced size; discarded"
                            .to_string(),
                    ));
                    return step;
                }
            }
        }
        self.available_avatars.insert(hash);
        if let Some(identity) = owner {
            step.events
                .push(EngineEvent::AvatarUpdated { identity, hash });
        }
        step
    }

    /// Every profile picture this device should hold: the avatar of each cached
    /// profile, OUR OWN included (it may have been set on another of our devices,
    /// whose bytes this device has never seen). The host's avatar reconciler
    /// drives this set to "held" whatever carried the record (sync model rule
    /// R19): a record is cached once, so a fetch hung off its arrival is lost for
    /// good when that one try fails.
    pub fn avatar_wants(&self) -> Vec<(IdentityId, AvatarRef)> {
        self.profiles()
            .into_iter()
            .filter_map(|record| {
                let avatar = record.avatar?;
                // A cached record passed `validate` on accept; check again so a
                // ref over the cap is never fetched.
                (avatar.size <= harmony_core_types::MAX_AVATAR_BYTES)
                    .then_some((record.identity, avatar))
            })
            .collect()
    }

    /// The avatar hashes of every account seated in `space` (from the profiles
    /// we hold). The relay's file buffer treats them as referenced by the space,
    /// so a member's picture can travel through the space's relay like a file.
    pub fn member_avatar_hashes(&self, space: &SpaceId) -> Vec<[u8; 32]> {
        self.avatar_wants()
            .into_iter()
            .filter(|(identity, _)| self.is_member(space, identity))
            .map(|(_, avatar)| avatar.hash)
            .collect()
    }

    /// The bytes of avatar `hash` are now in the host's blob store (fetched and
    /// verified by hash there). Marks it available and emits
    /// [`EngineEvent::AvatarUpdated`] for every account whose cached record
    /// names it, our own included, so the UI swaps initials for the picture.
    pub fn on_avatar_stored(&mut self, hash: [u8; 32]) -> EngineStep {
        let mut step = EngineStep::default();
        self.available_avatars.insert(hash);
        for (identity, avatar) in self.avatar_wants() {
            if avatar.hash == hash {
                self.avatar_owners.insert(hash, identity.clone());
                step.events
                    .push(EngineEvent::AvatarUpdated { identity, hash });
            }
        }
        step
    }

    /// A blob fetch for an avatar failed (provider unreachable, unknown hash, length
    /// mismatch at the transport). Surfaces a diagnostic; no state change. The host
    /// MAY retry via [`Self::refresh_profile`]; the engine never auto-retries.
    pub fn on_avatar_fetch_failed(&mut self, hash: [u8; 32], reason: String) -> EngineStep {
        let _ = hash;
        let mut step = EngineStep::default();
        step.events.push(EngineEvent::Warning(format!(
            "avatar fetch failed: {reason}"
        )));
        step
    }

    /// Broadcast our own profile to `space`, deduped via the per-space
    /// [`AnnounceMark`]: skip if we already announced this exact version to a
    /// membership that already contained everyone currently present (no new member
    /// to inform). A no-op until we have set a profile, or for a space we are not
    /// an active member of.
    ///
    /// The announce is BOTH broadcast live AND buffered for store-and-forward
    /// (`relay.observe`), exactly like a chat frame: a peer who is already meshed
    /// gets it live, and a peer catching up may pull it from the buffer. Buffering
    /// is BEST-EFFORT and shares chat's retention rules — the implicit-ack GC can
    /// prune a sole originator's frame before a brand-new joiner pulls it (the
    /// documented "lurker gap"), so the durable cross-restart guarantee is the
    /// persisted [`ProfileStore`], not this buffer. The dedup mark guarantees each
    /// (version, new-membership) is announced at most once.
    pub(super) fn maybe_announce(
        &mut self,
        space: &SpaceId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // Our account record first, so a new member can verify the profile below
        // even when it was signed on another of our devices.
        self.maybe_announce_account(space, now_ms, step)?;
        let record = match self.own_profile() {
            Some(record) => record,
            None => return Ok(()), // nothing to announce yet
        };
        // Per DEVICE: a member account's new device has not heard us yet.
        let roster: HashSet<DeviceId> = match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a
                .group
                .devices()
                .into_iter()
                .map(|(_, d)| d.device_id)
                .collect(),
            _ => return Ok(()), // not an active member: nothing to announce on
        };
        if let Some(mark) = self.announced.get(space) {
            // Same version AND no member here we have not already announced to.
            if mark.version == record.version && roster.is_subset(&mark.roster) {
                return Ok(());
            }
        }
        let plaintext = encode_payload(&AppPayload::Profile(record.clone()))?;
        let mls = {
            let active = match self.spaces.get_mut(space) {
                Some(SpaceEntry::Active(a)) => a,
                _ => return Ok(()),
            };
            active.group.encrypt_app(&self.signer, &plaintext)?
        };
        // Buffer for catch-up (reliable joiner delivery) and broadcast live.
        self.relay
            .observe(space, now_ms, app_frame_tag(&mls, None), mls.clone());
        // A profile announce is an app frame too: `encrypt_app` advanced the sender
        // ratchet, so persist it or a restart rewinds it (same rule as `send_op`).
        self.persist_group(space)?;
        step.push(Outbound::broadcast(space.clone(), frame_live(&mls)));
        self.announced.insert(
            space.clone(),
            AnnounceMark {
                version: record.version,
                roster,
            },
        );
        Ok(())
    }
}

/// Build a [`EngineEvent::ProfileUpdated`] from an accepted record.
/// The total order on profile records of one account: version first, then the
/// BLAKE3 hash of the signed content, so a tie between two devices' edits is
/// broken the same way on every peer (docs/sync-model.md, F6).
pub(super) fn profile_order_key(record: &ProfileRecord) -> (u64, [u8; 32]) {
    (
        record.version,
        *blake3::hash(&record.signing_bytes()).as_bytes(),
    )
}

pub(super) fn profile_updated_event(record: &ProfileRecord) -> EngineEvent {
    EngineEvent::ProfileUpdated {
        identity: record.identity.clone(),
        display_name: record.display_name.clone(),
        color: record.color.clone(),
        status: record.status.clone(),
    }
}

/// Outcome of [`Engine::evaluate_record`], decided before any state mutation: a
/// fresh valid record to commit, a valid-but-not-newer record to ignore, or an
/// invalid record to drop with the given reason.
pub(super) enum ProfileVerdict {
    Accept,
    Stale,
    Reject(String),
}
