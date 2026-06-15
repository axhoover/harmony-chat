//! Group message encryption.
//!
//! A channel == an MLS group (RFC 9420), implemented with [OpenMLS]. This crate
//! wraps group lifecycle (create / join / add / remove), application-message
//! encrypt/decrypt, and handshake (Commit / Welcome) handling behind a small
//! interface so the rest of the app never touches raw MLS types. Everything
//! that crosses the boundary is opaque, TLS-serialized bytes.
//!
//! KNOWN HARD PROBLEM (see CLAUDE.md / README): MLS requires every member to
//! apply Commits in the SAME order. With no central Delivery Service, concurrent
//! Commits collide and must be resolved. Resolution lives in `harmony-relay`
//! and `harmony-ordering`; THIS crate only DETECTS and SURFACES collisions
//! ([`CryptoError::CommitConflict`]) rather than silently papering over them.
//!
//! # Scope of this milestone
//! - In-memory only: uses [`OpenMlsRustCrypto`]'s in-memory storage provider.
//!   TODO(store): `harmony-store` will supply a persistent provider later.
//! - No commit-conflict *resolution*. We detect conflicts and keep group state
//!   intact for the resolution layer; we never guess a winner.
//! - The signer is CALLER-PROVIDED (a [`SignatureKeyPair`]) so this crate is
//!   testable in isolation (tests generate ephemeral signers).
//!   TODO(identity/engine): the real signer comes from `harmony-identity`; the
//!   identity <-> MLS-signature-key binding model is decided at the engine
//!   layer. Here we bind membership to the harmony identity by putting the
//!   [`IdentityId`] bytes directly in the MLS BasicCredential.
//!
//! [OpenMLS]: https://book.openmls.tech

use harmony_core_types::{ChannelId, IdentityId};
use openmls::group::MlsGroupStateError;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::{
    BasicCredential, Ciphersuite, CredentialWithKey, GroupId, KeyPackage, LeafNodeIndex,
    LeafNodeParameters, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn,
    MlsMessageIn, MlsMessageOut, OpenMlsProvider, ProcessMessageError, ProcessedMessageContent,
    ProtocolMessage, ProtocolVersion, StagedWelcome, ValidationError, Welcome,
    PURE_PLAINTEXT_WIRE_FORMAT_POLICY,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use thiserror::Error;

/// The mandatory-to-implement ciphersuite. Ed25519 signatures match our
/// long-term identity key type (see `harmony-identity` / `core-types`).
const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// Errors surfaced at the crypto boundary.
///
/// Note the two ways a concurrent-commit collision is detected, both mapped to
/// [`CryptoError::CommitConflict`] (never silently dropped):
/// 1. We received a Commit for the wrong/old epoch (a commit that lost the race
///    and is now stale) -> OpenMLS [`ValidationError::WrongEpoch`].
/// 2. A foreign Commit arrived while our OWN commit is still pending; applying
///    it would strand our in-flight commit. We refuse to merge and surface the
///    conflict, leaving state intact for the resolution layer.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// We are not (or no longer) a member of this channel, or the target of an
    /// operation is not a member.
    #[error("not a member of channel {0:?}")]
    NotAMember(ChannelId),
    /// A concurrent Commit was detected. The resolution layer
    /// (`harmony-relay` + `harmony-ordering`) must pick a winner and re-apply
    /// the loser; this crate leaves local group state intact and untouched.
    #[error("commit conflict: concurrent commit detected; resolution required")]
    CommitConflict,
    /// An application message could not be decrypted (bad ciphertext, missing
    /// epoch secrets, ...). Distinct from a commit conflict.
    #[error("decryption failed")]
    DecryptFailed,
    /// Any other OpenMLS error, wrapped as a string so raw MLS types never
    /// leak across the boundary.
    #[error("mls error: {0}")]
    Mls(String),
}

impl CryptoError {
    fn mls(e: impl core::fmt::Display) -> Self {
        CryptoError::Mls(e.to_string())
    }
}

/// The result of feeding one inbound frame to [`ChannelGroup::process_incoming`].
#[derive(Debug)]
pub enum Incoming {
    /// A decrypted application payload, ready to hand to the engine.
    Application(Vec<u8>),
    /// A handshake (Commit) was applied and group membership/state changed.
    MembershipChanged,
    /// A conflict was detected.
    ///
    /// Reserved for the richer resolution-layer API. In this milestone
    /// `process_incoming` surfaces conflicts as the typed
    /// [`CryptoError::CommitConflict`] error (see the type docs), so this
    /// variant is not currently produced. It is kept to pin the public shape
    /// the relay/ordering layer will consume once it can hand back the staged,
    /// unmerged commit instead of an error.
    Conflict,
}

/// Local key material for a member who has not yet joined a channel.
///
/// In MLS a client publishes a KeyPackage *before* any group exists for it, and
/// the KeyPackage's private keys are stored in the provider that must later
/// process the Welcome. So "publish a key package" and "join from a welcome"
/// live here rather than on [`ChannelGroup`] (which represents an *active*
/// membership). [`PendingMember::join_from_welcome`] consumes this and yields a
/// live [`ChannelGroup`] backed by the same provider.
pub struct PendingMember {
    channel: ChannelId,
    provider: OpenMlsRustCrypto,
}

impl PendingMember {
    /// Create local key material for joining `channel`.
    pub fn new(channel: &ChannelId) -> Self {
        Self {
            channel: channel.clone(),
            provider: OpenMlsRustCrypto::default(),
        }
    }

    /// Generate and publish a KeyPackage so others can add us to the channel.
    ///
    /// Returns opaque serialized bytes (a TLS-serialized `MlsMessage`). The
    /// corresponding private keys are retained in this `PendingMember`'s
    /// provider for a later [`Self::join_from_welcome`].
    pub fn publish_key_package(
        &self,
        signer: &SignatureKeyPair,
        identity: &IdentityId,
    ) -> Result<Vec<u8>, CryptoError> {
        let bundle = KeyPackage::builder()
            .build(
                CIPHERSUITE,
                &self.provider,
                signer,
                credential_with_key(signer, identity),
            )
            .map_err(CryptoError::mls)?;
        // Wrap in an `MlsMessage` so it deserializes symmetrically with the
        // other frames crossing the boundary.
        MlsMessageOut::from(bundle.key_package().clone())
            .tls_serialize_detached()
            .map_err(CryptoError::mls)
    }

    /// Join the channel from a Welcome produced by [`ChannelGroup::add_member`].
    ///
    /// Consumes `self`; the resulting [`ChannelGroup`] reuses this member's
    /// provider (which holds the KeyPackage private keys needed to decrypt the
    /// Welcome).
    pub fn join_from_welcome(self, welcome_bytes: &[u8]) -> Result<ChannelGroup, CryptoError> {
        let welcome: Welcome = match MlsMessageIn::tls_deserialize_exact(welcome_bytes)
            .map_err(CryptoError::mls)?
            .extract()
        {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(CryptoError::Mls("expected a Welcome message".into())),
        };
        let staged = StagedWelcome::new_from_welcome(
            &self.provider,
            &join_config(),
            welcome,
            // Ratchet tree travels inside the Welcome (use_ratchet_tree_extension).
            None,
        )
        .map_err(CryptoError::mls)?;
        let group = staged
            .into_group(&self.provider)
            .map_err(CryptoError::mls)?;
        Ok(ChannelGroup {
            channel: self.channel,
            group,
            provider: self.provider,
        })
    }
}

/// A single MLS group corresponding to one public channel: an active membership.
pub struct ChannelGroup {
    channel: ChannelId,
    group: MlsGroup,
    provider: OpenMlsRustCrypto,
}

impl ChannelGroup {
    /// Create a brand-new channel (MLS group) with us as the sole member.
    ///
    /// The group id is derived from the [`ChannelId`] so every peer that talks
    /// about the same channel agrees on the same MLS group id.
    pub fn create(
        channel: &ChannelId,
        signer: &SignatureKeyPair,
        identity: &IdentityId,
    ) -> Result<Self, CryptoError> {
        let provider = OpenMlsRustCrypto::default();
        let group = MlsGroup::new_with_group_id(
            &provider,
            signer,
            &create_config(),
            GroupId::from_slice(channel.0.as_bytes()),
            credential_with_key(signer, identity),
        )
        .map_err(CryptoError::mls)?;
        Ok(Self {
            channel: channel.clone(),
            group,
            provider,
        })
    }

    /// The channel this group serves.
    pub fn channel(&self) -> &ChannelId {
        &self.channel
    }

    /// Current MLS epoch. Tests and the ordering layer use this to confirm two
    /// members are in lock-step.
    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    /// Add a member from their published KeyPackage bytes.
    ///
    /// Stages and immediately merges the Commit locally (we are authoritative
    /// for the change we just made), so the returned Welcome and our state are
    /// at the same new epoch. Returns `(commit_bytes, welcome_bytes)` to
    /// broadcast: the Commit to existing members, the Welcome to the new member.
    ///
    /// TODO(resolution): a fuller design stages-then-merges *after* the ordering
    /// layer confirms this commit won its epoch. Auto-merging here is a
    /// milestone simplification; conflicts are still detected on the receiving
    /// side.
    pub fn add_member(
        &mut self,
        signer: &SignatureKeyPair,
        key_package_bytes: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        let key_package = match MlsMessageIn::tls_deserialize_exact(key_package_bytes)
            .map_err(CryptoError::mls)?
            .extract()
        {
            MlsMessageBodyIn::KeyPackage(kp) => kp
                .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(CryptoError::mls)?,
            _ => return Err(CryptoError::Mls("expected a KeyPackage message".into())),
        };

        let (commit, welcome, _group_info) = self
            .group
            .add_members(&self.provider, signer, core::slice::from_ref(&key_package))
            .map_err(CryptoError::mls)?;
        self.group
            .merge_pending_commit(&self.provider)
            .map_err(CryptoError::mls)?;

        let commit_bytes = commit.tls_serialize_detached().map_err(CryptoError::mls)?;
        let welcome_bytes = welcome.tls_serialize_detached().map_err(CryptoError::mls)?;
        Ok((commit_bytes, welcome_bytes))
    }

    /// Remove a member identified by their harmony [`IdentityId`].
    ///
    /// Stages and immediately merges the Commit locally (see [`Self::add_member`]
    /// for the auto-merge note). Returns the Commit bytes to broadcast.
    pub fn remove_member(
        &mut self,
        signer: &SignatureKeyPair,
        identity: &IdentityId,
    ) -> Result<Vec<u8>, CryptoError> {
        let index = self
            .leaf_index_of(identity)
            .ok_or_else(|| CryptoError::NotAMember(self.channel.clone()))?;
        let (commit, _welcome, _group_info) = self
            .group
            .remove_members(&self.provider, signer, &[index])
            .map_err(CryptoError::mls)?;
        self.group
            .merge_pending_commit(&self.provider)
            .map_err(CryptoError::mls)?;
        commit.tls_serialize_detached().map_err(CryptoError::mls)
    }

    /// Rotate our own leaf key (a self-update Commit).
    ///
    /// Unlike add/remove, this stages a *pending* commit and does NOT merge it:
    /// a self-update is the canonical way concurrent commits collide, and the
    /// committer should only apply it once the ordering layer confirms it won
    /// the epoch (via [`Self::merge_pending`]). Returns the Commit to broadcast.
    pub fn self_update(&mut self, signer: &SignatureKeyPair) -> Result<Vec<u8>, CryptoError> {
        let bundle = self
            .group
            .self_update(&self.provider, signer, LeafNodeParameters::default())
            .map_err(CryptoError::mls)?;
        bundle
            .into_commit()
            .tls_serialize_detached()
            .map_err(CryptoError::mls)
    }

    /// Apply our own pending Commit (the committer-side counterpart to
    /// [`Self::process_incoming`]). Call this once the ordering layer confirms
    /// our staged self-update won its epoch. No-op if nothing is pending.
    pub fn merge_pending(&mut self) -> Result<(), CryptoError> {
        self.group
            .merge_pending_commit(&self.provider)
            .map_err(CryptoError::mls)
    }

    /// Encrypt application bytes for the whole channel. Returns an opaque frame.
    pub fn encrypt_app(
        &mut self,
        signer: &SignatureKeyPair,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.group
            .create_message(&self.provider, signer, plaintext)
            .map_err(CryptoError::mls)?
            .tls_serialize_detached()
            .map_err(CryptoError::mls)
    }

    /// Process one inbound frame: an application message or a handshake Commit.
    ///
    /// Succeeds (applying a Commit, or returning a decrypted payload) only if we
    /// are a member and our state can absorb it. Otherwise returns a typed
    /// error for the relay/ordering layer:
    /// - wrong/old-epoch Commit (a stale commit that lost a race), or a Commit
    ///   that arrives while our own commit is pending -> [`CryptoError::CommitConflict`].
    /// - we were evicted -> [`CryptoError::NotAMember`].
    /// - app ciphertext we cannot decrypt -> [`CryptoError::DecryptFailed`].
    pub fn process_incoming(&mut self, frame: &[u8]) -> Result<Incoming, CryptoError> {
        let message = MlsMessageIn::tls_deserialize_exact(frame).map_err(CryptoError::mls)?;
        let protocol: ProtocolMessage = message
            .try_into_protocol_message()
            .map_err(CryptoError::mls)?;

        // If our own commit is still in flight, a foreign commit at the same
        // epoch is a concurrent collision: applying it would strand our pending
        // commit. Detect it before we mutate anything.
        let had_pending = self.group.pending_commit().is_some();

        let processed = match self.group.process_message(&self.provider, protocol) {
            Ok(processed) => processed,
            Err(e) => return Err(classify_process_error(e, &self.channel)),
        };

        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                Ok(Incoming::Application(app.into_bytes()))
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                if had_pending {
                    // Our own pending commit would be made stale by merging
                    // this one. Surface the conflict; leave state intact so the
                    // resolution layer can pick a winner.
                    return Err(CryptoError::CommitConflict);
                }
                self.group
                    .merge_staged_commit(&self.provider, *staged)
                    .map_err(CryptoError::mls)?;
                Ok(Incoming::MembershipChanged)
            }
            // We only ever emit full Commits in this milestone; a bare proposal
            // is unexpected. Don't guess -- surface it.
            ProcessedMessageContent::ProposalMessage(_)
            | ProcessedMessageContent::ExternalJoinProposalMessage(_) => Err(CryptoError::Mls(
                "unexpected standalone proposal (propose-and-commit is the ordering layer's job)"
                    .into(),
            )),
        }
    }

    /// Serialize this group's *entire* provider storage as one opaque snapshot
    /// blob, for durable persistence by `harmony-store`.
    ///
    /// PERSISTENCE PATH (A) — see `harmony-store` and CLAUDE.md. The pinned
    /// `openmls_rust_crypto` provider keeps all MLS state (ratchet tree, epoch
    /// secrets, own leaf index, group config, ...) in an in-memory
    /// `MemoryStorage` whose backing `values: RwLock<HashMap<Vec<u8>, Vec<u8>>>`
    /// map is public. We snapshot that map verbatim. `harmony-store` stores the
    /// resulting bytes durably and atomically and NEVER inspects them — it must
    /// not depend on openmls — so the (de)serialization of the snapshot lives
    /// here, in the crate that owns the provider.
    ///
    /// The encoding is a self-describing, length-prefixed key/value dump (no
    /// extra serde dependency): `count:u64` then `count` records of
    /// `klen:u64 ‖ key ‖ vlen:u64 ‖ value`, all little-endian. Round-trips with
    /// [`ChannelGroup::load_state`].
    pub fn save_state(&self) -> Result<Vec<u8>, CryptoError> {
        let values = self
            .provider
            .storage()
            .values
            .read()
            .map_err(|_| CryptoError::Mls("provider storage lock poisoned".into()))?;
        Ok(encode_kv(&values))
    }

    /// Reconstruct a [`ChannelGroup`] from a snapshot produced by
    /// [`ChannelGroup::save_state`].
    ///
    /// Revives a fresh provider's storage from the blob, then re-loads the
    /// `MlsGroup` by its (channel-derived) group id. After this the group can
    /// decrypt messages encrypted *before* the snapshot was taken — that is the
    /// whole point of persistence. `channel` must be the same channel the
    /// snapshot was taken for (the MLS group id is derived from it).
    ///
    /// Returns [`CryptoError::NotAMember`] if the snapshot does not actually
    /// contain a loadable group for `channel` (e.g. truncated or unrelated
    /// bytes); deserialization framing errors surface as [`CryptoError::Mls`].
    pub fn load_state(channel: &ChannelId, bytes: &[u8]) -> Result<Self, CryptoError> {
        let provider = OpenMlsRustCrypto::default();
        let decoded = decode_kv(bytes)?;
        {
            let mut values = provider
                .storage()
                .values
                .write()
                .map_err(|_| CryptoError::Mls("provider storage lock poisoned".into()))?;
            *values = decoded;
        }
        let group_id = GroupId::from_slice(channel.0.as_bytes());
        let group = MlsGroup::load(provider.storage(), &group_id)
            .map_err(CryptoError::mls)?
            .ok_or_else(|| CryptoError::NotAMember(channel.clone()))?;
        Ok(Self {
            channel: channel.clone(),
            group,
            provider,
        })
    }

    /// Find a member's leaf index by their harmony identity (the BasicCredential
    /// identity bytes ARE the [`IdentityId`]).
    fn leaf_index_of(&self, identity: &IdentityId) -> Option<LeafNodeIndex> {
        self.group.members().find_map(|m| {
            if m.credential.serialized_content() == identity.0 {
                Some(m.index)
            } else {
                None
            }
        })
    }
}

/// Map an OpenMLS processing error onto a typed [`CryptoError`].
///
/// The conflict mapping is the important one: a Commit for an epoch we have
/// already moved past is a stale commit that lost a concurrent race, so it maps
/// to [`CryptoError::CommitConflict`] rather than being dropped.
fn classify_process_error<S: core::fmt::Display>(
    e: ProcessMessageError<S>,
    channel: &ChannelId,
) -> CryptoError {
    match e {
        // A handshake message whose epoch != our epoch: under our plaintext
        // handshake policy this is the signature of a concurrent commit that
        // already lost (we advanced past it, or it targets an epoch we never
        // reached).
        ProcessMessageError::ValidationError(ValidationError::WrongEpoch) => {
            CryptoError::CommitConflict
        }
        // We were removed from the group, or otherwise can't operate on it.
        ProcessMessageError::GroupStateError(MlsGroupStateError::UseAfterEviction) => {
            CryptoError::NotAMember(channel.clone())
        }
        // Application ciphertext we cannot open (corrupt, or epoch secrets gone).
        ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(_))
        | ProcessMessageError::ValidationError(ValidationError::NoPastEpochData) => {
            CryptoError::DecryptFailed
        }
        other => CryptoError::mls(other),
    }
}

/// Encode the provider's storage map as the length-prefixed snapshot blob
/// described on [`ChannelGroup::save_state`].
fn encode_kv(map: &std::collections::HashMap<Vec<u8>, Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(map.len() as u64).to_le_bytes());
    for (k, v) in map {
        out.extend_from_slice(&(k.len() as u64).to_le_bytes());
        out.extend_from_slice(k);
        out.extend_from_slice(&(v.len() as u64).to_le_bytes());
        out.extend_from_slice(v);
    }
    out
}

/// Inverse of [`encode_kv`]. Framing errors (truncated input, lengths that run
/// past the buffer) are typed, never a panic.
fn decode_kv(bytes: &[u8]) -> Result<std::collections::HashMap<Vec<u8>, Vec<u8>>, CryptoError> {
    let mut cur = bytes;
    let count = read_u64(&mut cur)?;
    let mut map = std::collections::HashMap::new();
    for _ in 0..count {
        let klen = read_u64(&mut cur)? as usize;
        let key = read_bytes(&mut cur, klen)?;
        let vlen = read_u64(&mut cur)? as usize;
        let value = read_bytes(&mut cur, vlen)?;
        map.insert(key, value);
    }
    Ok(map)
}

fn read_u64(cur: &mut &[u8]) -> Result<u64, CryptoError> {
    if cur.len() < 8 {
        return Err(CryptoError::Mls("truncated group-state snapshot".into()));
    }
    let (head, tail) = cur.split_at(8);
    let mut buf = [0u8; 8];
    buf.copy_from_slice(head);
    *cur = tail;
    Ok(u64::from_le_bytes(buf))
}

fn read_bytes(cur: &mut &[u8], len: usize) -> Result<Vec<u8>, CryptoError> {
    if cur.len() < len {
        return Err(CryptoError::Mls("truncated group-state snapshot".into()));
    }
    let (head, tail) = cur.split_at(len);
    *cur = tail;
    Ok(head.to_vec())
}

/// Build the `CredentialWithKey` that binds an [`IdentityId`] to a signer's
/// public key. The credential identity bytes ARE the harmony identity.
fn credential_with_key(signer: &SignatureKeyPair, identity: &IdentityId) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(identity.0.to_vec()).into(),
        signature_key: signer.public().into(),
    }
}

/// Group-creation config. Handshake messages are sent as plaintext
/// (`PURE_PLAINTEXT`) so the ordering layer can read Commit epochs and detect
/// concurrent commits; application messages are always encrypted regardless.
/// `use_ratchet_tree_extension` lets joiners reconstruct the tree from the
/// Welcome alone (no out-of-band transfer).
///
/// TODO(privacy): production may prefer encrypted handshakes once the ordering
/// layer carries epoch metadata out of band.
fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build()
}

/// Join config, matching [`create_config`].
fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build()
}

#[cfg(test)]
mod tests;
