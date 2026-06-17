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
//! rather than silently papering over them. A same-epoch foreign Commit that
//! collides with our own pending Commit surfaces as [`Incoming::Conflict`]
//! (carrying the foreign wire bytes for the resolver); a stale / wrong-epoch
//! Commit with nothing of ours pending surfaces as [`CryptoError::CommitConflict`].
//! Either way we keep group state intact and never guess a winner.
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
    BasicCredential, Ciphersuite, ContentType, Credential, CredentialWithKey, GroupId, KeyPackage,
    LeafNodeIndex, LeafNodeParameters, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig,
    MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, OpenMlsProvider, ProcessMessageError,
    ProcessedMessageContent, ProtocolMessage, ProtocolVersion, SignatureScheme, StagedWelcome,
    ValidationError, Welcome, PURE_PLAINTEXT_WIRE_FORMAT_POLICY,
};
pub use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use thiserror::Error;
use zeroize::Zeroizing;

/// The mandatory-to-implement ciphersuite. Ed25519 signatures match our
/// long-term identity key type (see `harmony-identity` / `core-types`).
const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// Errors surfaced at the crypto boundary.
///
/// A same-epoch collision against our OWN pending Commit is NOT an error: it is
/// returned as [`Incoming::Conflict`] (with the foreign wire bytes) so the
/// resolver can tie-break. [`CryptoError::CommitConflict`] is reserved for the
/// remaining stale case below — a Commit for the wrong/old epoch with nothing of
/// ours pending to contend it (e.g. a replay, or a Commit for an epoch we have
/// already moved past) -> OpenMLS [`ValidationError::WrongEpoch`]. Never silently
/// dropped.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// We are not (or no longer) a member of this channel, or the target of an
    /// operation is not a member.
    #[error("not a member of channel {0:?}")]
    NotAMember(ChannelId),
    /// A stale / wrong-epoch Commit with no local pending Commit to contend it
    /// (a replay, or a Commit for an epoch we already passed). A *live*
    /// same-epoch collision against our own pending Commit is NOT this error —
    /// it is [`Incoming::Conflict`]. This crate leaves local group state intact
    /// and untouched either way.
    #[error("commit conflict: stale or wrong-epoch commit; resolution required")]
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
///
/// Every variant carries the MLS-**authenticated** originator's [`IdentityId`]
/// (the `sender` / `committer`): the harmony identity in the signer's
/// BasicCredential, verified by MLS during processing. This is NOT the transport
/// neighbor that relayed the frame — it is the cryptographic author. The engine
/// uses it to (a) set the store-and-forward `observe` origin to the true
/// originator and (b) reject an application [`harmony_core_types::Message`] whose
/// self-declared `author` does not match the authenticated `sender`.
#[derive(Debug)]
pub enum Incoming {
    /// A decrypted application payload, ready to hand to the engine, plus the
    /// MLS-authenticated `sender` that produced it.
    Application {
        plaintext: Vec<u8>,
        /// The authenticated originator (BasicCredential identity == IdentityId).
        sender: IdentityId,
    },
    /// A handshake (Commit) was applied and group membership/state changed, plus
    /// the MLS-authenticated `committer` whose Commit was applied.
    MembershipChanged {
        /// The authenticated committer (BasicCredential identity == IdentityId).
        committer: IdentityId,
    },
    /// A foreign Commit arrived for the SAME epoch while our OWN Commit is still
    /// pending: a concurrent-commit collision. We do NOT apply the foreign
    /// Commit (state is left intact at the base epoch) and instead hand the
    /// resolution layer (`harmony-relay`) the foreign Commit's exact wire bytes
    /// so it can run the tie-break and decide which Commit wins.
    ///
    /// `foreign_commit` is the verbatim inbound frame, suitable to feed straight
    /// into [`crate::ChannelGroup::process_incoming`] again once our pending
    /// commit has been discarded (if the resolver decides the foreign Commit
    /// won). It is byte-identical on every peer, so every peer hashes the same
    /// bytes and converges on the same winner. `committer` is the authenticated
    /// author of that foreign Commit.
    ///
    /// Distinct from [`CryptoError::CommitConflict`], which is reserved for a
    /// *stale* / wrong-epoch Commit (one with NO local pending commit to contend
    /// with — e.g. a replay, or a commit for an epoch we already moved past).
    Conflict {
        foreign_commit: Vec<u8>,
        /// The authenticated committer of the foreign (competing) Commit.
        committer: IdentityId,
    },
}

/// Cleartext framing metadata read from an inbound MLS frame WITHOUT decrypting
/// it or touching group state.
///
/// Every MLS message — application ([`PrivateMessage`]) and handshake
/// ([`PublicMessage`]) alike — carries its sender epoch and content type in the
/// CLEARTEXT framing header (RFC 9420 §6: `group_id`, `epoch`, `content_type`
/// precede the ciphertext). [`frame_meta`] deserializes just that header. The
/// engine uses it to tell a "we are BEHIND" frame (epoch ahead of ours -> trigger
/// catch-up) from a genuinely STALE one (epoch behind ours -> drop) BEFORE it
/// commits to a full [`ChannelGroup::process_incoming`], so a peer stranded on an
/// old epoch can recover instead of silently dropping every undecryptable frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameMeta {
    /// The frame's sender epoch (the group epoch it was produced at). For a commit
    /// this is the epoch it advances FROM (apply it at this epoch -> epoch + 1).
    pub epoch: u64,
    /// Whether this frame is a handshake Commit (advances the epoch) rather than
    /// an application message or a bare proposal.
    pub is_commit: bool,
}

/// Read an inbound frame's [`FrameMeta`] (epoch + commit-ness) from its cleartext
/// framing header, without decrypting the payload or mutating any group state.
///
/// Returns an error for bytes that are not a deserializable channel
/// [`ProtocolMessage`] (e.g. a Welcome / KeyPackage, which never ride a channel
/// broadcast). The caller treats that as "cannot pre-classify" and falls back to
/// the full [`ChannelGroup::process_incoming`].
pub fn frame_meta(frame: &[u8]) -> Result<FrameMeta, CryptoError> {
    let message = MlsMessageIn::tls_deserialize_exact(frame).map_err(CryptoError::mls)?;
    let protocol: ProtocolMessage = message
        .try_into_protocol_message()
        .map_err(CryptoError::mls)?;
    Ok(FrameMeta {
        epoch: protocol.epoch().as_u64(),
        is_commit: matches!(protocol.content_type(), ContentType::Commit),
    })
}

/// Build the MLS signer for this crate's ciphersuite from a long-term Ed25519
/// key exported by `harmony-identity`.
///
/// This closes the identity <-> MLS-signature binding seam: `seed` is the 32-byte
/// Ed25519 private seed (from `Keystore::export_signing_seed`) and `identity` is
/// the matching public key (`Keystore::identity`), which is also the credential
/// identity. The signature scheme is pinned to [`CIPHERSUITE`]'s Ed25519 so the
/// signer can never disagree with the group ciphersuite; centralizing it here
/// keeps the MLS constant in the crate that owns the ciphersuite, so the engine
/// never hardcodes one. The resulting [`SignatureKeyPair`] is what every
/// [`ChannelGroup`] / [`PendingMember`] method signs with.
pub fn signer_from_identity(seed: &[u8; 32], identity: &IdentityId) -> SignatureKeyPair {
    // ED25519 is the signature scheme of `CIPHERSUITE`
    // (MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519); they must stay in lock-step.
    SignatureKeyPair::from_raw(SignatureScheme::ED25519, seed.to_vec(), identity.0.to_vec())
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

    // === Media-plane key bridge (RFC 9420 §8.5 exporter + membership indices) ===
    //
    // These additive accessors expose the MLS exporter and membership layout as
    // OPAQUE values so `harmony-media-keys` can derive the SFrame `base_key`
    // (RFC 9605 §5.2) and the §5.2 KID structure WITHOUT any OpenMLS type
    // crossing the crate boundary. This crate stays SFrame-agnostic: it knows
    // nothing of SFrame labels, KIDs, or cipher suites — the caller owns the
    // meaning of `label`/`context`/`length`.

    /// The RFC 9420 §8.5 MLS exporter for the CURRENT epoch.
    ///
    /// `label`/`context`/`length` are passed straight through to OpenMLS's
    /// [`MlsGroup::export_secret`]; their meaning is the caller's (e.g.
    /// `harmony-media-keys` passes the SFrame "SFrame 1.0 Base Key" label). The
    /// pinned openmls-0.8.1 method takes the crypto provider, a `&str` label, a
    /// `&[u8]` context, and a `usize` key length and returns `Vec<u8>`; we accept
    /// a `&[u8]` label (rejecting non-UTF-8 rather than panicking) and return the
    /// bytes wrapped in [`Zeroizing`] so exported key material is wiped on drop.
    ///
    /// Errors: a non-UTF-8 `label`, a `length` OpenMLS rejects as too long, or a
    /// group that is no longer active all surface as a typed [`CryptoError`].
    pub fn export_secret(
        &self,
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let label = core::str::from_utf8(label)
            .map_err(|_| CryptoError::Mls("export_secret label is not valid UTF-8".into()))?;
        let secret = self
            .group
            .export_secret(self.provider.crypto(), label, context, length)
            .map_err(CryptoError::mls)?;
        Ok(Zeroizing::new(secret))
    }

    /// The full MLS epoch as a `u64` (same value as [`Self::epoch`]; named to
    /// match the media-plane bridge's `current_epoch` vocabulary).
    pub fn current_epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    /// Our own leaf index in the ratchet tree, as a plain `u32` (no MLS type).
    /// Combined with [`Self::current_epoch`] and [`Self::group_size`] this is the
    /// input to the RFC 9605 §5.2 SFrame KID structure.
    pub fn own_leaf_index(&self) -> u32 {
        self.group.own_leaf_index().u32()
    }

    /// The leaf index of `id` (its BasicCredential is in the ratchet tree), as a
    /// plain `u32`, or `None` if `id` is not a current member.
    pub fn leaf_index_of(&self, id: &IdentityId) -> Option<u32> {
        self.leaf_node_index_of(id).map(|i| i.u32())
    }

    /// The number of current members (always `>= 1` for a group we belong to).
    /// The §5.2 KID structure sizes its sender-index field from this.
    pub fn group_size(&self) -> u32 {
        self.group.members().count() as u32
    }

    /// Whether `identity` is currently a member of this group (its BasicCredential
    /// appears in the ratchet tree). The credential identity bytes ARE the
    /// [`IdentityId`] (see [`Self::leaf_index_of`]).
    ///
    /// The engine uses this to tell a RECONNECTING member apart from a NEW joiner:
    /// re-adding an existing member fails MLS's duplicate-signature-key check, so
    /// the add must be skipped for one that is already present.
    pub fn is_member(&self, identity: &IdentityId) -> bool {
        self.leaf_node_index_of(identity).is_some()
    }

    /// The current roster: the harmony [`IdentityId`] of every active member, read
    /// from the ratchet tree. Returned as plain identities (no MLS types) so a
    /// non-crypto layer — e.g. `harmony-relay`'s roster-keyed commit retention —
    /// can consume it without depending on OpenMLS. A member whose credential is
    /// not one of ours (not 32 bytes) is skipped rather than panicking.
    pub fn members(&self) -> Vec<IdentityId> {
        self.group
            .members()
            .filter_map(|m| identity_from_credential(&m.credential).ok())
            .collect()
    }

    /// Add a member from their published KeyPackage bytes.
    ///
    /// Like [`Self::self_update`], this stages a *pending* Commit and does NOT
    /// merge it: a membership Commit advances the epoch and therefore races
    /// against every other Commit in the same epoch. The committer applies it
    /// only once the resolution layer confirms it won its epoch (via
    /// [`Self::merge_pending`]); if it loses, [`Self::discard_pending_commit`]
    /// rolls it back. Returns `(commit_bytes, welcome_bytes)` to broadcast: the
    /// Commit to existing members, the Welcome to the new member.
    ///
    /// The returned Welcome already describes the post-Commit (new) epoch, so it
    /// stays valid whether or not we later merge — send it to the new member
    /// only after this Commit has won and been merged.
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

        let commit_bytes = commit.tls_serialize_detached().map_err(CryptoError::mls)?;
        let welcome_bytes = welcome.tls_serialize_detached().map_err(CryptoError::mls)?;
        Ok((commit_bytes, welcome_bytes))
    }

    /// Remove a member identified by their harmony [`IdentityId`].
    ///
    /// Like [`Self::add_member`], this stages a *pending* Commit and does NOT
    /// merge it — a removal advances the epoch and races against concurrent
    /// Commits. Apply it with [`Self::merge_pending`] once it has won, or roll
    /// it back with [`Self::discard_pending_commit`] if it lost. Returns the
    /// Commit bytes to broadcast.
    pub fn remove_member(
        &mut self,
        signer: &SignatureKeyPair,
        identity: &IdentityId,
    ) -> Result<Vec<u8>, CryptoError> {
        let index = self
            .leaf_node_index_of(identity)
            .ok_or_else(|| CryptoError::NotAMember(self.channel.clone()))?;
        let (commit, _welcome, _group_info) = self
            .group
            .remove_members(&self.provider, signer, &[index])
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
    /// [`Self::process_incoming`]). Call this once the resolution layer confirms
    /// our staged Commit — a `self_update`, `add_member`, or `remove_member` —
    /// won its epoch. No-op if nothing is pending.
    pub fn merge_pending(&mut self) -> Result<(), CryptoError> {
        self.group
            .merge_pending_commit(&self.provider)
            .map_err(CryptoError::mls)
    }

    /// Whether we currently hold a staged-but-unmerged local Commit.
    ///
    /// The resolution layer uses this to know whether a local Commit is in
    /// flight for the contested epoch (and therefore whether an inbound foreign
    /// Commit is a concurrent collision vs. a clean apply).
    pub fn has_pending_commit(&self) -> bool {
        self.group.pending_commit().is_some()
    }

    /// Discard our staged local Commit, returning the group to its base-epoch
    /// (E) state with no pending Commit.
    ///
    /// This is the rollback half of conflict resolution: when the resolution
    /// layer determines our pending Commit LOST its epoch, it discards the
    /// Commit (this call) and then applies the winning foreign Commit via
    /// [`Self::process_incoming`]. It rolls back the failed *Commit*, never the
    /// caller's *intent* — re-originating the intent on the new epoch is the
    /// caller's decision (see `harmony-relay`). No-op if nothing is pending.
    pub fn discard_pending_commit(&mut self) -> Result<(), CryptoError> {
        self.group
            .clear_pending_commit(self.provider.storage())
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
    /// are a member and our state can absorb it. The two outcomes the resolution
    /// layer cares about:
    /// - a foreign Commit for the SAME epoch arrives while our OWN Commit is
    ///   pending: a concurrent collision. We leave state intact and return
    ///   [`Incoming::Conflict`] carrying the foreign Commit's wire bytes (NOT an
    ///   error) so the resolver can run its tie-break.
    /// - a wrong/old-epoch Commit with NO local pending Commit (a stale replay,
    ///   or a Commit for an epoch we already passed) -> the typed
    ///   [`CryptoError::CommitConflict`] error.
    ///
    /// Other typed errors:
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

        // The MLS-authenticated originator: the BasicCredential identity bytes ARE
        // the harmony IdentityId (see `credential_with_key`). Extract it before
        // `into_content` consumes the processed message, so every outcome can
        // carry the verified author/committer up to the engine.
        let originator = identity_from_credential(processed.credential())?;

        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => Ok(Incoming::Application {
                plaintext: app.into_bytes(),
                sender: originator,
            }),
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                if had_pending {
                    // Our own pending commit would be made stale by merging this
                    // one: a same-epoch concurrent collision. Don't merge; leave
                    // state intact at the base epoch and hand the resolution
                    // layer the foreign commit's exact wire bytes so it can run
                    // the tie-break. (We drop `staged` unmerged.)
                    let _ = staged;
                    return Ok(Incoming::Conflict {
                        foreign_commit: frame.to_vec(),
                        committer: originator,
                    });
                }
                self.group
                    .merge_staged_commit(&self.provider, *staged)
                    .map_err(CryptoError::mls)?;
                Ok(Incoming::MembershipChanged {
                    committer: originator,
                })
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

    /// Find a member's MLS leaf index by their harmony identity (the
    /// BasicCredential identity bytes ARE the [`IdentityId`]). Returns the raw
    /// OpenMLS [`LeafNodeIndex`] for internal use; the public, MLS-type-free
    /// `u32` accessor is [`Self::leaf_index_of`].
    fn leaf_node_index_of(&self, identity: &IdentityId) -> Option<LeafNodeIndex> {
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
        // Application ciphertext we cannot open (corrupt, or epoch secrets gone),
        // or our OWN application frame replayed back to us during catch-up (its
        // single-use decryption key was consumed when we sent it — RFC 9420's
        // deletion schedule). All are a benign skip, never fatal: the frame is
        // already in our own log, and catch-up replay must stay idempotent so a
        // behind peer that re-pulls from seq 0 can recover.
        ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(_))
        | ProcessMessageError::ValidationError(ValidationError::NoPastEpochData)
        | ProcessMessageError::ValidationError(ValidationError::CannotDecryptOwnMessage) => {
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

/// Read the harmony [`IdentityId`] a published KeyPackage was built for, WITHOUT
/// verifying the package's signature.
///
/// The credential identity bytes ARE the [`IdentityId`] (see
/// [`credential_with_key`]). This is deliberately an UNVERIFIED read used only to
/// make a routing/membership decision (is this would-be member already in the
/// group?). The real [`ChannelGroup::add_member`] re-deserializes and VALIDATES
/// the key package before it touches any group state, so a forged credential here
/// can at worst make us SKIP an add — never admit an unverified member.
pub fn identity_in_key_package(key_package_bytes: &[u8]) -> Result<IdentityId, CryptoError> {
    let key_package = match MlsMessageIn::tls_deserialize_exact(key_package_bytes)
        .map_err(CryptoError::mls)?
        .extract()
    {
        MlsMessageBodyIn::KeyPackage(kp) => kp,
        _ => return Err(CryptoError::Mls("expected a KeyPackage message".into())),
    };
    let credential = key_package.unverified_credential();
    identity_from_credential(&credential.credential)
}

/// Recover an [`IdentityId`] from an MLS-authenticated [`Credential`].
///
/// The inverse of [`credential_with_key`]: we always issue BasicCredentials whose
/// serialized content is exactly the 32 [`IdentityId`] bytes, so a processed
/// message's credential deserializes straight back to the author's harmony
/// identity. A credential whose content is not 32 bytes is not one of ours (or is
/// malformed) and surfaces as a typed [`CryptoError`] rather than a panic.
fn identity_from_credential(credential: &Credential) -> Result<IdentityId, CryptoError> {
    let bytes: [u8; 32] = credential
        .serialized_content()
        .try_into()
        .map_err(|_| CryptoError::Mls("credential identity is not 32 bytes".into()))?;
    Ok(IdentityId(bytes))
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
