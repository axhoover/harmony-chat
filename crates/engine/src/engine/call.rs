//! The media lane: per-epoch call keys, local tracks, SFrame send/receive and the
//! durable send-counter hooks.

use super::*;

impl<S: EngineStore> Engine<S> {
    /// In-crate read surface onto a channel's call-key state: the engine-owned SFrame
    /// protector (persistent send-CTR + the per-epoch `base_key` cache, reached
    /// through the per-channel [`MediaEngine`]), our local KID, and the per-member
    /// expected-KID map at the channel's current MLS epoch — or `None` if `channel`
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
        channel: &ChannelId,
    ) -> Option<(
        &SframeProtector<MlsBaseKeyProvider>,
        Kid,
        &BTreeMap<DeviceId, Kid>,
    )> {
        match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => Some((
                a.call_keys.media.protector(),
                a.call_keys.media.local_kid(),
                &a.call_keys.peer_kids,
            )),
            _ => None,
        }
    }

    /// TEST-ONLY: arm/disarm forced call-key derivation failure on `channel`, so the
    /// deterministic media-lane tests can manufacture a lagged media epoch (a real
    /// OpenMLS group never fails to export, so the staleness guard is otherwise
    /// untestable). A no-op for an inactive channel.
    #[cfg(test)]
    pub(crate) fn test_fail_call_key_derivation(&mut self, channel: &ChannelId, fail: bool) {
        if let Some(ChannelEntry::Active(a)) = self.channels.get_mut(channel) {
            a.call_keys.fail_derivation = fail;
        }
    }

    // === Media plane (the second, parallel plane — see CLAUDE.md "Two-plane model") ===
    //
    // These wire `media-core`'s per-channel `MediaEngine` (fed by the call-key
    // protector) into the engine. Everything is OPAQUE bytes + injected `now_ms`: NO
    // transport, NO codec, NO capture here. The runner's `EngineStep.media` lane is
    // intentionally UNCONSUMED until the datagram carrier lands (DEFERRED.md).

    /// Register a local media `track` (and, per `media-core`'s call-global namespace,
    /// its wire [`TrackKind`]) on `channel`. A peer can only RECEIVE a track kind it
    /// has itself registered, so every participant registers the agreed layout. A
    /// passthrough to the per-channel [`MediaEngine`]; [`EngineError::NotJoined`] for a
    /// channel we are not an active member of.
    pub fn add_local_track(
        &mut self,
        channel: &ChannelId,
        track: TrackId,
        kind: TrackKind,
    ) -> Result<(), EngineError> {
        match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => {
                a.call_keys.media.add_local_track(track, kind);
                Ok(())
            }
            _ => Err(EngineError::NotJoined(channel.clone())),
        }
    }

    /// Stop sending a local `track` on `channel` (the monotonic `frame_seq` is
    /// retained so a later re-add never reuses sequence numbers). [`EngineError::NotJoined`]
    /// if inactive.
    pub fn remove_local_track(
        &mut self,
        channel: &ChannelId,
        track: TrackId,
    ) -> Result<(), EngineError> {
        match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => {
                a.call_keys.media.remove_local_track(track);
                Ok(())
            }
            _ => Err(EngineError::NotJoined(channel.clone())),
        }
    }

    /// Send one encoded media `payload` on `track` of `channel`: SFrame-`protect` the
    /// whole frame at the current call epoch, fragment it under the MTU, and return an
    /// [`EngineStep`] whose `media` lane carries one [`OutboundMedia`] per fragment
    /// (the SAME ciphertext fanned out to every other member — SFrame is symmetric
    /// within the epoch). `keyframe` marks an independently-decodable frame.
    ///
    /// STALENESS GUARD (DEFERRED.md): media MUST NOT be encrypted under a
    /// superseded epoch. If the per-channel [`MediaEngine`]'s epoch lags the MLS
    /// `current_epoch` (a prior best-effort [`Self::refresh_call_keys`] warned and
    /// lagged), we attempt ONE fresh derivation; if it still lags we return
    /// [`EngineError::MediaKeysStale`] and emit NOTHING (never panic, never send on
    /// stale keys). [`EngineError::NotJoined`] for an inactive channel; a
    /// [`MediaCoreError`] (e.g. an empty roster, or an over-MTU config) bubbles as
    /// [`EngineError::MediaCore`].
    pub fn send_media(
        &mut self,
        channel: &ChannelId,
        track: TrackId,
        payload: &[u8],
        keyframe: bool,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        // Is the media epoch behind the MLS epoch? (Read first; the borrow of
        // `self.channels` is released before the best-effort refresh below.)
        let lagging = match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => a.call_keys.media.epoch() != a.group.current_epoch(),
            _ => return Err(EngineError::NotJoined(channel.clone())),
        };
        let mut step = EngineStep::default();
        if lagging {
            // Cheap: re-derive at the current epoch (best-effort; may heal the lag).
            self.refresh_call_keys(channel, &mut step);
        }
        let active = match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(channel.clone())),
        };
        if active.call_keys.media.epoch() != active.group.current_epoch() {
            // Still stale after the refresh attempt: refuse to encrypt on the
            // superseded epoch and emit nothing (the step, incl. any refresh warning,
            // is discarded with the error).
            return Err(EngineError::MediaKeysStale(channel.clone()));
        }
        active
            .call_keys
            .media
            .send_frame(track, payload, keyframe, now_ms)?;
        drain_media(channel, &mut active.call_keys, &mut step);
        Ok(step)
    }

    /// Feed one authenticated inbound media `datagram` from `sender` on `channel` into
    /// the per-channel [`MediaEngine`]: reassemble, and (when a frame completes)
    /// `unprotect` and deliver it. `sender` is the transport-AUTHENTICATED device —
    /// the protector enforces that the datagram's SFrame KID matches the KID expected
    /// for that device's leaf (the RFC 9605 §7.2 binding), so a forged / wrong-KID / non-roster
    /// / malformed datagram yields NO [`EngineEvent::MediaFrame`] and a soft
    /// [`EngineEvent::Warning`] — never an abort. Completed frames surface as
    /// [`EngineEvent::MediaFrame`] (screen: immediately; voice: once its jitter
    /// playout instant arrives, possibly only on a later [`Self::tick`]); voice gaps
    /// surface as [`EngineEvent::MediaLoss`]. [`EngineError::NotJoined`] for an
    /// inactive channel.
    pub fn handle_media_inbound(
        &mut self,
        channel: &ChannelId,
        sender: DeviceId,
        datagram: &[u8],
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        let active = match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(channel.clone())),
        };
        if let Err(e) = active
            .call_keys
            .media
            .handle_inbound(sender, datagram, now_ms)
        {
            // Drop the frame, keep the engine usable (the binding/AEAD doing its job,
            // a malformed datagram, or an unknown peer). A LIVENESS event, not fatal.
            step.events.push(EngineEvent::Warning(format!(
                "dropped an inbound media datagram on channel {channel:?}: {e}"
            )));
            return Ok(step);
        }
        drain_media(channel, &mut active.call_keys, &mut step);
        Ok(step)
    }

    /// The next `now_ms` at which [`Self::tick`] would do media work on `channel`
    /// (release a due voice frame, declare a due voice loss, or GC a stale partial),
    /// or `None` if nothing is pending / the channel is inactive. The runner consults
    /// this to schedule its next `tick` precisely (the carrier milestone).
    pub fn media_poll_timeout(&self, channel: &ChannelId) -> Option<u64> {
        match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => a.call_keys.media.poll_timeout(),
            _ => None,
        }
    }

    /// The current SFrame SEND-counter coordinates for `channel`: `(epoch, local_kid,
    /// next_ctr)`, or `None` if the channel is inactive. `epoch`/`local_kid` are the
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
    pub fn media_send_ctr(&self, channel: &ChannelId) -> Option<(u64, Kid, u64)> {
        match self.channels.get(channel) {
            Some(ChannelEntry::Active(a)) => {
                let epoch = a.call_keys.media.epoch();
                let local_kid = a.call_keys.media.local_kid();
                let ctr = a.call_keys.media.protector().current_ctr(epoch, local_kid);
                Some((epoch, local_kid, ctr))
            }
            _ => None,
        }
    }

    /// Resume the SFrame send counter for `channel` at a durably-restored reservation
    /// `ctr`, monotonically (the protector's [`seed_ctr`](harmony_media_sframe::SframeProtector::seed_ctr)
    /// never moves it BACKWARD). Applied ONLY when `(epoch, kid)` matches the channel's
    /// CURRENT epoch + local KID: a reservation for a SUPERSEDED epoch is irrelevant —
    /// a fresh epoch already has a fresh `base_key` and is CTR-0-safe — so a stale
    /// restore is ignored rather than risking a wrong-epoch seed. A no-op for an
    /// inactive channel.
    pub fn seed_media_send_ctr(&mut self, channel: &ChannelId, epoch: u64, kid: Kid, ctr: u64) {
        if let Some(ChannelEntry::Active(a)) = self.channels.get(channel) {
            if a.call_keys.media.epoch() == epoch && a.call_keys.media.local_kid() == kid {
                a.call_keys.media.protector().seed_ctr(epoch, kid, ctr);
            }
        }
    }

    /// (Re)derive `channel`'s SFrame call keys for the current MLS epoch (see
    /// [`derive_call_keys`]). BEST-EFFORT: a derivation failure is surfaced as an
    /// [`EngineEvent::Warning`] and otherwise ignored — the message plane is the
    /// source of truth and its state is already committed by the time this runs, so a
    /// dormant-call-key hiccup must never abort `handle_inbound` / `tick` / a channel
    /// op. A no-op for a non-active channel. Disjoint field borrows let us read
    /// `a.group` while mutating `a.call_keys`.
    pub(super) fn refresh_call_keys(&mut self, channel: &ChannelId, step: &mut EngineStep) {
        let me = self.device;
        if let Some(ChannelEntry::Active(a)) = self.channels.get_mut(channel) {
            if let Err(e) = derive_call_keys(&a.group, &mut a.call_keys, &me) {
                step.events.push(EngineEvent::Warning(format!(
                    "SFrame call-key derivation failed for channel {channel:?}: {e}"
                )));
            }
        }
    }
}

/// Drain a per-channel [`MediaEngine`]'s outputs into `step`: outbound datagrams onto
/// the `media` lane, and surfaced frames/losses onto `events` (stamped with
/// `channel`). Called after every `send_frame` / `handle_inbound` / `handle_timeout`.
pub(super) fn drain_media(channel: &ChannelId, call_keys: &mut CallKeys, step: &mut EngineStep) {
    while let Some(out) = call_keys.media.poll_outbound() {
        step.media.push(out);
    }
    while let Some(ev) = call_keys.media.poll_event() {
        if let Some(event) = media_event_to_engine(channel, &call_keys.device_owner, ev) {
            step.events.push(event);
        }
    }
}

/// Stamp a `media-core` [`MediaEvent`] (per-`(sender, track)`) with its `channel` to
/// build the engine-level [`EngineEvent`], naming the sending device's account.
/// Pure mapping — opaque bytes + Id types only. `None` for a device no longer in
/// the roster (a straggler released after it left), which nobody should render.
pub(super) fn media_event_to_engine(
    channel: &ChannelId,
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
            channel: channel.clone(),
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
            channel: channel.clone(),
            sender: sender_of(&sender)?,
            device: sender,
            track,
            missing_seq,
        },
    })
}
