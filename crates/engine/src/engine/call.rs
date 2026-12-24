//! The media lane: per-epoch call keys, local tracks, SFrame send/receive and the
//! durable send-counter hooks.

use super::*;

impl<S: EngineStore> Engine<S> {
    /// In-crate read surface onto a space's call-key state: the engine-owned SFrame
    /// protector (persistent send-CTR + the per-epoch `base_key` cache, reached
    /// through the per-space [`MediaEngine`]), our local KID, and the per-member
    /// expected-KID map at the space's current MLS epoch — or `None` if `space`
    /// is not active.
    ///
    /// The PUBLIC media surface ([`Engine::send_media`] / [`Engine::handle_media_inbound`])
    /// is what production uses; this accessor stays `pub(crate)` for the deterministic
    /// in-crate tests that assert the binding / window / round-trip at the protector
    /// level (hence `#[allow(dead_code)]`). Returning a borrow of the engine-owned
    /// provider (not an `Arc`/owned copy) keeps `BaseKeyProvider::base_key`'s
    /// `-> Option<&[u8]>` signature clean (DEFERRED.md, resolved engine-side).
    #[allow(dead_code)]
    pub(crate) fn call_keys(
        &self,
        space: &SpaceId,
    ) -> Option<(
        &SframeProtector<MlsBaseKeyProvider>,
        Kid,
        &BTreeMap<DeviceId, Kid>,
    )> {
        match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => Some((
                a.call_keys.media.protector(),
                a.call_keys.media.local_kid(),
                &a.call_keys.peer_kids,
            )),
            _ => None,
        }
    }

    /// TEST-ONLY: arm/disarm forced call-key derivation failure on `space`, so the
    /// deterministic media-lane tests can manufacture a lagged media epoch (a real
    /// OpenMLS group never fails to export, so the staleness guard is otherwise
    /// untestable). A no-op for an inactive space.
    #[cfg(test)]
    pub(crate) fn test_fail_call_key_derivation(&mut self, space: &SpaceId, fail: bool) {
        if let Some(SpaceEntry::Active(a)) = self.spaces.get_mut(space) {
            a.call_keys.fail_derivation = fail;
        }
    }

    // === Media plane (the second, parallel plane — see CLAUDE.md "Two-plane model") ===
    //
    // These wire `media-core`'s per-space `MediaEngine` (fed by the call-key
    // protector) into the engine. Everything is OPAQUE bytes + injected `now_ms`: NO
    // transport, NO codec, NO capture here. The runner's `Effect::Media` dispatch is
    // intentionally UNCONSUMED until the datagram carrier lands (DEFERRED.md).

    /// Register a local media `track` (and, per `media-core`'s call-global namespace,
    /// its wire [`TrackKind`]) on `space`. A peer can only RECEIVE a track kind it
    /// has itself registered, so every participant registers the agreed layout. A
    /// passthrough to the per-space [`MediaEngine`]; [`EngineError::NotJoined`] for a
    /// space we are not an active member of.
    pub fn add_local_track(
        &mut self,
        space: &SpaceId,
        track: TrackId,
        kind: TrackKind,
    ) -> Result<(), EngineError> {
        match self.spaces.get_mut(space) {
            Some(SpaceEntry::Active(a)) => {
                a.call_keys.media.add_local_track(track, kind);
                Ok(())
            }
            _ => Err(EngineError::NotJoined(space.clone())),
        }
    }

    /// Stop sending a local `track` on `space` (the monotonic `frame_seq` is
    /// retained so a later re-add never reuses sequence numbers). [`EngineError::NotJoined`]
    /// if inactive.
    pub fn remove_local_track(
        &mut self,
        space: &SpaceId,
        track: TrackId,
    ) -> Result<(), EngineError> {
        match self.spaces.get_mut(space) {
            Some(SpaceEntry::Active(a)) => {
                a.call_keys.media.remove_local_track(track);
                Ok(())
            }
            _ => Err(EngineError::NotJoined(space.clone())),
        }
    }

    /// Send one encoded media `payload` on `track` of `space`: SFrame-`protect` the
    /// whole frame at the current call epoch, fragment it under the MTU, and return an
    /// [`EngineStep`] whose `media` lane carries one [`OutboundMedia`] per fragment
    /// (the SAME ciphertext fanned out to every other member — SFrame is symmetric
    /// within the epoch). `keyframe` marks an independently-decodable frame.
    ///
    /// STALENESS GUARD (DEFERRED.md): media MUST NOT be encrypted under a
    /// superseded epoch. If the per-space [`MediaEngine`]'s epoch lags the MLS
    /// `current_epoch` (a prior best-effort [`Self::refresh_call_keys`] warned and
    /// lagged), we attempt ONE fresh derivation; if it still lags we return
    /// [`EngineError::MediaKeysStale`] and emit NOTHING (never panic, never send on
    /// stale keys). [`EngineError::NotJoined`] for an inactive space; a
    /// [`MediaCoreError`] (e.g. an empty roster, or an over-MTU config) bubbles as
    /// [`EngineError::MediaCore`].
    pub fn send_media(
        &mut self,
        space: &SpaceId,
        track: TrackId,
        payload: &[u8],
        keyframe: bool,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.send_media_to(space, track, payload, keyframe, now_ms, None)
    }

    /// [`Self::send_media`] to an AUDIENCE of devices: `Some(set)` sends the frame
    /// only to the roster devices in `set` (a screen share goes only to the members
    /// watching it; voice only to the members of our voice room), `None` to every
    /// other member. The frame still takes the track's next sequence number, so a
    /// device left out sees a gap (voice conceals it; a screen viewer waits for the
    /// next keyframe). An audience with nobody of the roster in it emits nothing and
    /// spends no SFrame counter. Same staleness guard and errors as [`Self::send_media`].
    pub fn send_media_to(
        &mut self,
        space: &SpaceId,
        track: TrackId,
        payload: &[u8],
        keyframe: bool,
        now_ms: u64,
        audience: Option<&BTreeSet<DeviceId>>,
    ) -> Result<EngineStep, EngineError> {
        // Is the media epoch behind the MLS epoch? (Read first; the borrow of
        // `self.spaces` is released before the best-effort refresh below.)
        let lagging = match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a.call_keys.media.epoch() != a.group.current_epoch(),
            _ => return Err(EngineError::NotJoined(space.clone())),
        };
        let mut step = EngineStep::default();
        if lagging {
            // Cheap: re-derive at the current epoch (best-effort; may heal the lag).
            self.refresh_call_keys(space, &mut step);
        }
        let active = match self.spaces.get_mut(space) {
            Some(SpaceEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(space.clone())),
        };
        if active.call_keys.media.epoch() != active.group.current_epoch() {
            // Still stale after the refresh attempt: refuse to encrypt on the
            // superseded epoch and emit nothing (the step, incl. any refresh warning,
            // is discarded with the error).
            return Err(EngineError::MediaKeysStale(space.clone()));
        }
        active
            .call_keys
            .media
            .send_frame_to(track, payload, keyframe, now_ms, audience)?;
        drain_media(space, &mut active.call_keys, &mut step);
        Ok(step)
    }

    /// Feed one authenticated inbound media `datagram` from `sender` on `space` into
    /// the per-space [`MediaEngine`]: reassemble, and (when a frame completes)
    /// `unprotect` and deliver it. `sender` is the transport-AUTHENTICATED device —
    /// the protector enforces that the datagram's SFrame KID matches the KID expected
    /// for that device's leaf (the RFC 9605 §7.2 binding), so a forged / wrong-KID / non-roster
    /// / malformed datagram yields NO [`EngineEvent::MediaFrame`] and a soft
    /// [`EngineEvent::Warning`] — never an abort. Completed frames surface as
    /// [`EngineEvent::MediaFrame`] (screen: immediately; voice: once its jitter
    /// playout instant arrives, possibly only on a later [`Self::tick`]); voice gaps
    /// surface as [`EngineEvent::MediaLoss`]. [`EngineError::NotJoined`] for an
    /// inactive space.
    pub fn handle_media_inbound(
        &mut self,
        space: &SpaceId,
        sender: DeviceId,
        datagram: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        let active = match self.spaces.get_mut(space) {
            Some(SpaceEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(space.clone())),
        };
        if let Err(e) = active
            .call_keys
            .media
            .handle_inbound(sender, datagram, now_ms)
        {
            // Drop the frame, keep the engine usable (the binding/AEAD doing its job,
            // a malformed datagram, or an unknown peer). A LIVENESS event, not fatal.
            step.events.push(EngineEvent::Warning(format!(
                "dropped an inbound media datagram on channel {space:?}: {e}"
            )));
            return Ok(step);
        }
        drain_media(space, &mut active.call_keys, &mut step);
        Ok(step)
    }

    /// The next `now_ms` at which [`Self::tick`] would do media work on `space`
    /// (release a due voice frame, declare a due voice loss, or GC a stale partial),
    /// or `None` if nothing is pending / the space is inactive. The runner consults
    /// this to schedule its next `tick` precisely (the carrier milestone).
    pub fn media_poll_timeout(&self, space: &SpaceId) -> Option<u64> {
        match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a.call_keys.media.poll_timeout(),
            _ => None,
        }
    }

    /// The current SFrame SEND-counter coordinates for `space`: `(epoch, local_kid,
    /// next_ctr)`, or `None` if the space is inactive. `epoch`/`local_kid` are the
    /// pair the next [`Self::send_media`] will protect under (the media engine's
    /// current epoch + our re-stamped local KID); `next_ctr` is the counter that send
    /// would emit.
    ///
    /// The runner reads this to drive DURABLE reserve-ahead persistence of the send
    /// counter (CLAUDE.md NONCE-SAFETY, ACTIVE half): persisting a high-water `>=`
    /// `next_ctr` BEFORE the counter is used means a restart can resume past every
    /// used value, so the AES-CTR counter never restarts at 0 under a reused
    /// `base_key`. No SFrame/OpenMLS type crosses here — [`Kid`] is the shared
    /// media-core type.
    pub fn media_send_ctr(&self, space: &SpaceId) -> Option<(u64, Kid, u64)> {
        match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => {
                let epoch = a.call_keys.media.epoch();
                let local_kid = a.call_keys.media.local_kid();
                let ctr = a.call_keys.media.protector().current_ctr(epoch, local_kid);
                Some((epoch, local_kid, ctr))
            }
            _ => None,
        }
    }

    /// Resume the SFrame send counter for `space` at a durably-restored reservation
    /// `ctr`, monotonically (the protector's [`seed_ctr`](harmony_media_sframe::SframeProtector::seed_ctr)
    /// never moves it BACKWARD). Applied ONLY when `(epoch, kid)` matches the space's
    /// CURRENT epoch + local KID: a reservation for a SUPERSEDED epoch is irrelevant —
    /// a fresh epoch already has a fresh `base_key` and is CTR-0-safe — so a stale
    /// restore is ignored rather than risking a wrong-epoch seed. A no-op for an
    /// inactive space.
    pub fn seed_media_send_ctr(&mut self, space: &SpaceId, epoch: u64, kid: Kid, ctr: u64) {
        if let Some(SpaceEntry::Active(a)) = self.spaces.get(space) {
            if a.call_keys.media.epoch() == epoch && a.call_keys.media.local_kid() == kid {
                a.call_keys.media.protector().seed_ctr(epoch, kid, ctr);
            }
        }
    }

    /// (Re)derive `space`'s SFrame call keys for the current MLS epoch (see
    /// [`derive_call_keys`]). BEST-EFFORT: a derivation failure is surfaced as an
    /// [`EngineEvent::Warning`] and otherwise ignored — the message plane is the
    /// source of truth and its state is already committed by the time this runs, so a
    /// dormant-call-key hiccup must never abort `handle_inbound` / `tick` / a space
    /// op. A no-op for a non-active space. Disjoint field borrows let us read
    /// `a.group` while mutating `a.call_keys`.
    pub(super) fn refresh_call_keys(&mut self, space: &SpaceId, step: &mut EngineStep) {
        let me = self.device;
        if let Some(SpaceEntry::Active(a)) = self.spaces.get_mut(space) {
            if let Err(e) = derive_call_keys(&a.group, &mut a.call_keys, &me) {
                step.events.push(EngineEvent::Warning(format!(
                    "SFrame call-key derivation failed for channel {space:?}: {e}"
                )));
            }
        }
    }
}

/// Drain a per-space [`MediaEngine`]'s outputs into `step`: outbound datagrams onto
/// the `media` lane, and surfaced frames/losses onto `events` (stamped with
/// `space`). Called after every `send_frame` / `handle_inbound` / `handle_timeout`.
pub(super) fn drain_media(space: &SpaceId, call_keys: &mut CallKeys, step: &mut EngineStep) {
    while let Some(out) = call_keys.media.poll_outbound() {
        step.push(out);
    }
    while let Some(ev) = call_keys.media.poll_event() {
        if let Some(event) = media_event_to_engine(space, &call_keys.device_owner, ev) {
            step.events.push(event);
        }
    }
}

/// Stamp a `media-core` [`MediaEvent`] (per-`(sender, track)`) with its `space` to
/// build the engine-level [`EngineEvent`], naming the sending device's account.
/// Pure mapping — opaque bytes + Id types only. `None` for a device no longer in
/// the roster (a straggler released after it left), which nobody should render.
pub(super) fn media_event_to_engine(
    space: &SpaceId,
    owners: &BTreeMap<DeviceId, IdentityId>,
    ev: MediaEvent,
) -> Option<EngineEvent> {
    let sender_of = |device: &DeviceId| owners.get(device).cloned();
    Some(match ev {
        MediaEvent::Frame {
            sender,
            track,
            frame_seq,
            keyframe,
            payload,
        } => EngineEvent::MediaFrame {
            space: space.clone(),
            sender: sender_of(&sender)?,
            device: sender,
            track,
            frame_seq,
            keyframe,
            payload,
        },
        MediaEvent::Loss {
            sender,
            track,
            missing_seq,
        } => EngineEvent::MediaLoss {
            space: space.clone(),
            sender: sender_of(&sender)?,
            device: sender,
            track,
            missing_seq,
        },
    })
}
