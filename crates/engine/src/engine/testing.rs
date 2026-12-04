//! Test-only helpers that craft frames a well-behaved peer would never send.

use super::*;

impl<S: EngineStore> Engine<S> {
    /// Test-only: encrypt an arbitrary [`AppPayload`] into a live [`Outbound`] on
    /// `channel`, bypassing [`Self::send_text`] / [`Self::set_profile`]. This is
    /// the ONLY way a test can mint a frame that is MLS-authenticated as us yet
    /// carries a crafted (e.g. forged) payload — exactly what the receive-side
    /// verification is meant to reject. It is `#[doc(hidden)]` and exists purely
    /// for the deterministic test harness; production code never calls it.
    #[doc(hidden)]
    pub fn encrypt_payload_for_test(
        &mut self,
        channel: &ChannelId,
        payload: &AppPayload,
    ) -> Result<Outbound, EngineError> {
        let plaintext = encode_payload(payload)?;
        self.encrypt_plaintext_for_test(channel, &plaintext)
    }

    /// Test-only: the content-addressed [`MessageId`] the engine derives for a
    /// message, so a test can craft a frame whose id passes the receive-side
    /// recompute and exercise the checks behind it. `#[doc(hidden)]`; production
    /// code never calls it.
    #[doc(hidden)]
    pub fn message_id_for_test(
        author: &IdentityId,
        channel: &ChannelId,
        logical: u64,
        content: &Content,
    ) -> Result<MessageId, EngineError> {
        message_id(author, channel, logical, content)
    }

    /// Test-only: mint a live frame carrying a V2 [`AppEnvelope`] with an
    /// ARBITRARY wire `kind`, MLS-authenticated as us. The ONLY way a test can
    /// forge an UNKNOWN-kind frame to exercise the receiver's graceful skip — the
    /// envelope type and the `APP_PAYLOAD_V2` framing are private to this module.
    /// `#[doc(hidden)]`; production code never calls it.
    #[doc(hidden)]
    pub fn encrypt_unknown_kind_for_test(
        &mut self,
        channel: &ChannelId,
        kind: u32,
        body: Vec<u8>,
    ) -> Result<Outbound, EngineError> {
        let frame = postcard::to_allocvec(&AppEnvelope { kind, body })
            .map_err(|e| EngineError::Serialization(e.to_string()))?;
        let mut plaintext = Vec::with_capacity(1 + frame.len());
        plaintext.push(APP_PAYLOAD_V2);
        plaintext.extend_from_slice(&frame);
        self.encrypt_plaintext_for_test(channel, &plaintext)
    }

    /// Test-only: mint a live frame on the FRAMED chat-extension path
    /// (`KIND_CHAT_EXT`; Compat-M2) with a synthetic `content_kind` + `content_body`,
    /// MLS-authenticated as us. The ONLY way a test can forge a framed unknown-content
    /// frame to exercise the receiver's [`Content::Unknown`] placeholder (the framed
    /// wire form is private to this module). `header`'s id/channel/author/time/lifetime
    /// ride the wire verbatim (its `content` is IGNORED — the framed body replaces it),
    /// so a test can assert the header round-trips intact. The frame is encrypted on
    /// `header.channel`. `#[doc(hidden)]`; production never calls it.
    #[doc(hidden)]
    pub fn encrypt_framed_content_for_test(
        &mut self,
        header: &Message,
        content_kind: u32,
        content_body: Vec<u8>,
    ) -> Result<Outbound, EngineError> {
        let wire = WireMessage {
            id: header.id.clone(),
            channel: header.channel.clone(),
            author: header.author.clone(),
            time: header.time,
            lifetime_ms: header.lifetime_ms,
            content_kind,
            content_body,
        };
        let body =
            postcard::to_allocvec(&wire).map_err(|e| EngineError::Serialization(e.to_string()))?;
        let frame = postcard::to_allocvec(&AppEnvelope {
            kind: KIND_CHAT_EXT,
            body,
        })
        .map_err(|e| EngineError::Serialization(e.to_string()))?;
        let mut plaintext = Vec::with_capacity(1 + frame.len());
        plaintext.push(APP_PAYLOAD_V2);
        plaintext.extend_from_slice(&frame);
        self.encrypt_plaintext_for_test(&header.channel, &plaintext)
    }

    /// Test-only (`#[doc(hidden)]`): produce the RAW MLS bytes of a Commit that seats
    /// an impersonating leaf (credential != signature key) WITHOUT advancing our own
    /// epoch — a spoofed commit a modified client would broadcast. An honest peer
    /// processing it rejects it with [`CryptoError::LeafIdentityMismatch`], which the
    /// receive path now classifies as a graceful drop (Item C). Returns the bare MLS
    /// frame bytes (no relay framing) so a test can wrap it as a live frame
    /// ([`frame_live`]) or place it in a catch-up batch. Production never calls it.
    #[doc(hidden)]
    pub fn spoofed_commit_for_test(&mut self, channel: &ChannelId) -> Result<Vec<u8>, EngineError> {
        let active = match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(channel.clone())),
        };
        let victim = self.credential.clone();
        Ok(active
            .group
            .spoofed_add_commit_for_test(&self.signer, &victim)?)
    }

    /// Test-only (`#[doc(hidden)]`): mint a live app frame MLS-authenticated as us on
    /// `channel`, then OVERWRITE its cleartext framing epoch with `forged_epoch` — the
    /// shape of the engine-1 attack (an injected, never-real cleartext epoch carried on
    /// the REAL, public group id, so it passes the group-id sanity filter). The rewrite
    /// breaks the frame's MLS authentication, so `process_incoming` would reject the
    /// body; only the unauthenticated [`frame_meta`] peek reads the forged epoch — the
    /// value the bounded look-ahead must IGNORE once it exceeds
    /// `current + EPOCH_BEHIND_LOOKAHEAD`. Returns RAW MLS bytes (no relay framing) so a
    /// test can wrap them with `frame_live`. Production never calls it.
    #[doc(hidden)]
    pub fn forge_frame_epoch_for_test(
        &mut self,
        channel: &ChannelId,
        forged_epoch: u64,
    ) -> Result<Vec<u8>, EngineError> {
        let active = match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(channel.clone())),
        };
        let mut mls = active.group.encrypt_app(&self.signer, b"forge")?;
        let meta = frame_meta(&mls).map_err(EngineError::Crypto)?;
        // The cleartext framing encodes the group id immediately followed by the 8-byte
        // big-endian epoch (RFC 9420 §6). Locate [group_id ‖ current_epoch] and overwrite
        // the trailing 8 epoch bytes IN PLACE (length-preserving, so it re-deserializes
        // and `frame_meta` then reports `forged_epoch`).
        let mut needle = meta.group_id.clone();
        needle.extend_from_slice(&meta.epoch.to_be_bytes());
        let pos = mls
            .windows(needle.len())
            .position(|w| w == needle.as_slice())
            .ok_or_else(|| {
                EngineError::Serialization("could not locate the framing epoch to forge".into())
            })?;
        let epoch_at = pos + meta.group_id.len();
        mls[epoch_at..epoch_at + 8].copy_from_slice(&forged_epoch.to_be_bytes());
        Ok(mls)
    }

    /// Shared test-only helper: MLS-encrypt raw app-frame `plaintext` as us into a
    /// live broadcast [`Outbound`] on `channel`.
    pub(super) fn encrypt_plaintext_for_test(
        &mut self,
        channel: &ChannelId,
        plaintext: &[u8],
    ) -> Result<Outbound, EngineError> {
        let active = match self.channels.get_mut(channel) {
            Some(ChannelEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(channel.clone())),
        };
        let mls = active.group.encrypt_app(&self.signer, plaintext)?;
        Ok(Outbound::broadcast(channel.clone(), frame_live(&mls)))
    }

    // === Receive path ===
}
