//! Test-only helpers that craft frames a well-behaved peer would never send.

use super::*;

impl<S: EngineStore> Engine<S> {
    /// Test-only: encrypt an arbitrary [`AppPayload`] into a live [`Outbound`] on
    /// `space`, bypassing [`Self::send_op`] / [`Self::set_profile`]. This is
    /// the ONLY way a test can mint a frame that is MLS-authenticated as us yet
    /// carries a crafted (e.g. forged) payload — exactly what the receive-side
    /// verification is meant to reject. It is `#[doc(hidden)]` and exists purely
    /// for the deterministic test harness; production code never calls it.
    #[doc(hidden)]
    pub fn encrypt_payload_for_test(
        &mut self,
        space: &SpaceId,
        payload: &AppPayload,
    ) -> Result<Outbound, EngineError> {
        let plaintext = encode_payload(payload)?;
        self.encrypt_plaintext_for_test(space, &plaintext)
    }

    /// Test-only: seal an arbitrary [`Signal`] on `space`'s signal lane as us,
    /// bypassing the send-side validation (e.g. an over-cap status), so a test can
    /// exercise the receive-side checks. `#[doc(hidden)]`; production never calls it.
    #[doc(hidden)]
    pub fn seal_signal_for_test(
        &mut self,
        space: &SpaceId,
        signal: &Signal,
    ) -> Result<Outbound, EngineError> {
        let body = encode_signal(signal)?;
        let active = match self.spaces.get_mut(space) {
            Some(SpaceEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(space.clone())),
        };
        let frame = active.group.seal_signal(&self.signer, &body)?;
        Ok(Outbound::broadcast(space.clone(), frame_signal(&frame)))
    }

    /// Test-only: the content-addressed [`MessageId`] the engine derives for a
    /// message, so a test can predict the id a receiver will compute. `#[doc(hidden)]`; production
    /// code never calls it.
    #[doc(hidden)]
    pub fn message_id_for_test(
        author: &IdentityId,
        space: &SpaceId,
        logical: u64,
        content: &Content,
    ) -> Result<MessageId, EngineError> {
        message_id(author, space, logical, content)
    }

    /// Test-only: mint a live frame carrying an [`AppEnvelope`] with an ARBITRARY
    /// wire `kind`, MLS-authenticated as us, to exercise the receiver's skip of an
    /// unknown kind. `#[doc(hidden)]`; production code never calls it.
    #[doc(hidden)]
    pub fn encrypt_unknown_kind_for_test(
        &mut self,
        space: &SpaceId,
        kind: u32,
        body: Vec<u8>,
    ) -> Result<Outbound, EngineError> {
        let plaintext = encode_envelope(kind, body)?;
        self.encrypt_plaintext_for_test(space, &plaintext)
    }

    /// Test-only: mint a live NUMBERED op frame carrying `message` as our op
    /// `seq` with the link `prev` (rule R16), with any time and link a modified
    /// client could choose. `#[doc(hidden)]`; production never calls it.
    #[doc(hidden)]
    pub fn encrypt_linked_op_for_test(
        &mut self,
        message: &Message,
        seq: u64,
        prev: Option<[u8; 32]>,
    ) -> Result<Outbound, EngineError> {
        let plaintext = encode_numbered(
            &AppPayload::Chat(message.clone()),
            Some(OpNumber { seq, prev }),
        )?;
        self.encrypt_plaintext_for_test(&message.space, &plaintext)
    }

    /// Test-only: the chain value an op's successor carries (rule R16).
    /// `#[doc(hidden)]`; production never calls it.
    #[doc(hidden)]
    pub fn op_chain_for_test(id: &MessageId, seq: u64, prev: Option<&[u8; 32]>) -> [u8; 32] {
        op_chain(id, seq, prev)
    }

    /// Test-only: `message`'s wire bytes, as a [`RepairOp`] carries them.
    /// `#[doc(hidden)]`; production never calls it.
    #[doc(hidden)]
    pub fn wire_bytes_for_test(message: &Message) -> Result<Vec<u8>, EngineError> {
        encode_wire(message)
    }

    /// Test-only: mint a live chat frame with a synthetic `content_kind` and
    /// `content_body`, MLS-authenticated as us, to exercise the receiver's
    /// [`Content::Unknown`] placeholder. Only `header`'s space, time and lifetime
    /// are used (the wire carries no id, author or space). `#[doc(hidden)]`;
    /// production never calls it.
    #[doc(hidden)]
    pub fn encrypt_framed_content_for_test(
        &mut self,
        header: &Message,
        content_kind: u32,
        content_body: Vec<u8>,
    ) -> Result<Outbound, EngineError> {
        let wire = WireMessage {
            time: header.time,
            lifetime_ms: header.lifetime_ms,
            content_kind,
            content_body,
        };
        let plaintext = encode_envelope(KIND_CHAT, postcard_body(&wire)?)?;
        self.encrypt_plaintext_for_test(&header.space, &plaintext)
    }

    /// Test-only (`#[doc(hidden)]`): produce the RAW MLS bytes of a Commit that seats
    /// an impersonating leaf (credential != signature key) WITHOUT advancing our own
    /// epoch — a spoofed commit a modified client would broadcast. An honest peer
    /// processing it rejects it with [`CryptoError::LeafIdentityMismatch`], which the
    /// receive path now classifies as a graceful drop (Item C). Returns the bare MLS
    /// frame bytes (no relay framing) so a test can wrap it as a live frame
    /// ([`frame_live`]) or place it in a catch-up batch. Production never calls it.
    #[doc(hidden)]
    pub fn spoofed_commit_for_test(&mut self, space: &SpaceId) -> Result<Vec<u8>, EngineError> {
        let active = match self.spaces.get_mut(space) {
            Some(SpaceEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(space.clone())),
        };
        let victim = self.credential.clone();
        Ok(active
            .group
            .spoofed_add_commit_for_test(&self.signer, &victim)?)
    }

    /// Test-only (`#[doc(hidden)]`): mint a live app frame MLS-authenticated as us on
    /// `space`, then OVERWRITE its cleartext framing epoch with `forged_epoch` — the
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
        space: &SpaceId,
        forged_epoch: u64,
    ) -> Result<Vec<u8>, EngineError> {
        let active = match self.spaces.get_mut(space) {
            Some(SpaceEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(space.clone())),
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

    /// Test-only (`#[doc(hidden)]`): how many roster credentials this run has
    /// admitted and now skips on later roster walks. Production never calls it.
    #[doc(hidden)]
    pub fn admitted_credentials_for_test(&self) -> usize {
        self.admitted_credentials.len()
    }

    /// Test-only (`#[doc(hidden)]`): lower the commit-frame limit after setup, so
    /// a test can build a space with normal limits and then make the NEXT commit
    /// oversized. Production never calls it.
    #[doc(hidden)]
    pub fn set_max_commit_frame_bytes_for_test(&mut self, max: usize) {
        self.config.max_commit_frame_bytes = max;
    }

    /// Shared test-only helper: MLS-encrypt raw app-frame `plaintext` as us into a
    /// live broadcast [`Outbound`] on `space`.
    pub(super) fn encrypt_plaintext_for_test(
        &mut self,
        space: &SpaceId,
        plaintext: &[u8],
    ) -> Result<Outbound, EngineError> {
        let active = match self.spaces.get_mut(space) {
            Some(SpaceEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(space.clone())),
        };
        let mls = active.group.encrypt_app(&self.signer, plaintext)?;
        Ok(Outbound::broadcast(space.clone(), frame_live(&mls)))
    }

    // === Receive path ===
}
