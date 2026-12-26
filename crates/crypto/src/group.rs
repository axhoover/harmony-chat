//! The active-membership types: a [`PendingMember`] (pre-join key material) and a
//! [`SpaceGroup`] (one live MLS group == one space), plus the inbound-frame
//! classification ([`Incoming`] / [`FrameMeta`]).

use harmony_core_types::{IdentityId, SignatureKey, SpaceId};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::OpenMlsRand as _;
use openmls::prelude::{
    ContentType, GroupId, KeyPackage, LeafNodeIndex, LeafNodeParameters, MlsGroup,
    MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, MlsMessageOut,
    OpenMlsProvider, ProcessedMessage, ProcessedMessageContent, ProtocolMessage, ProtocolVersion,
    Sender, StagedCommit, StagedWelcome, Welcome, PURE_PLAINTEXT_WIRE_FORMAT_POLICY,
};
use zeroize::Zeroizing;

use crate::error::{classify_process_error, CryptoError};
use crate::provider::{DeviceSigner, HarmonyProvider};
use crate::signal::SignalCache;
use crate::wire::{credential_with_key, verify_leaf_binding};
use crate::CIPHERSUITE;
use harmony_account::{DeviceCredential, VerifiedDevice};
use openmls::prelude::{
    Capabilities, Extension, ExtensionType, Extensions, GroupContext,
    RequiredCapabilitiesExtension, UnknownExtension,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Mutex;

/// The result of feeding one inbound frame to [`SpaceGroup::process_incoming`].
///
/// Every variant carries the MLS-**authenticated** originator's account
/// [`IdentityId`] (the `sender` / `committer`): the account named by the signing
/// leaf's verified device credential (identity v2: one account, one leaf per
/// device). This is NOT the transport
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
        /// The authenticated originator's account.
        sender: IdentityId,
        /// The authenticated originator's DEVICE key (its leaf signature key). The
        /// engine checks it against its account cache (revocation).
        sender_device: SignatureKey,
        /// The epoch the message was sent in: our current epoch, or the one just
        /// before it while we still keep its keys (docs/sync-model.md D1). The
        /// engine judges the op by that epoch's roles.
        epoch: u64,
    },
    /// A handshake (Commit) was applied and group membership/state changed, plus
    /// the MLS-authenticated `committer` whose Commit was applied.
    MembershipChanged {
        /// The authenticated committer's account.
        committer: IdentityId,
        /// The committing device's signature key (its leaf in the epoch the
        /// commit was made in).
        committer_device: SignatureKey,
    },
    /// A foreign Commit arrived for the SAME epoch while our OWN Commit is still
    /// pending: a concurrent-commit collision. We do NOT apply the foreign Commit
    /// (state is left intact at the base epoch) and instead hand the resolution
    /// layer (`harmony-relay`) the foreign Commit's exact wire bytes so it can run
    /// the tie-break and decide which Commit wins.
    ///
    /// `foreign_commit` is the verbatim inbound frame, suitable to feed straight
    /// back into [`SpaceGroup::process_incoming`] once our pending commit has
    /// been discarded (if the resolver decides the foreign Commit won). It is
    /// byte-identical on every peer, so every peer converges on the same winner.
    ///
    /// Distinct from [`CryptoError::CommitConflict`], which is reserved for a
    /// *stale* / wrong-epoch Commit (one with NO local pending commit to contend).
    Conflict {
        foreign_commit: Vec<u8>,
        /// The authenticated committer of the foreign (competing) Commit.
        committer: IdentityId,
    },
}

/// Cleartext framing metadata read from an inbound MLS frame WITHOUT decrypting
/// it or touching group state.
///
/// Every MLS message carries its sender epoch and content type in the CLEARTEXT
/// framing header (RFC 9420 §6). [`frame_meta`] deserializes just that header. The
/// engine uses it to tell a "we are BEHIND" frame (epoch ahead of ours -> trigger
/// catch-up) from a genuinely STALE one (epoch behind ours -> drop) BEFORE it
/// commits to a full [`SpaceGroup::process_incoming`], so a peer stranded on an
/// old epoch can recover instead of silently dropping every undecryptable frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameMeta {
    /// The frame's sender epoch (the group epoch it was produced at). For a commit
    /// this is the epoch it advances FROM (apply it at this epoch -> epoch + 1).
    pub epoch: u64,
    /// Whether this frame is a handshake Commit (advances the epoch) rather than
    /// an application message or a bare proposal.
    pub is_commit: bool,
    /// The frame's MLS group id, read from the cleartext framing header (RFC 9420
    /// §6) WITHOUT authenticating it. The engine gates epoch trust on this equalling
    /// the space's own group id ([`SpaceGroup::group_id`]): a frame for a
    /// different — or entirely fabricated — group (e.g. an injected `epoch = u64::MAX`
    /// from a non-member) MUST NOT affect "am I behind?" / catch-up. SECURITY (engine-1).
    pub group_id: Vec<u8>,
}

/// Read an inbound frame's [`FrameMeta`] (epoch + commit-ness) from its cleartext
/// framing header, without decrypting the payload or mutating any group state.
///
/// Returns an error for bytes that are not a deserializable space
/// [`ProtocolMessage`] (e.g. a Welcome / KeyPackage, which never ride a space
/// broadcast). The caller treats that as "cannot pre-classify" and falls back to
/// the full [`SpaceGroup::process_incoming`].
pub fn frame_meta(frame: &[u8]) -> Result<FrameMeta, CryptoError> {
    let message = MlsMessageIn::tls_deserialize_exact(frame).map_err(CryptoError::mls)?;
    let protocol: ProtocolMessage = message
        .try_into_protocol_message()
        .map_err(CryptoError::mls)?;
    Ok(FrameMeta {
        epoch: protocol.epoch().as_u64(),
        is_commit: matches!(protocol.content_type(), ContentType::Commit),
        group_id: protocol.group_id().as_slice().to_vec(),
    })
}

/// Local key material for a member who has not yet joined a space.
///
/// In MLS a client publishes a KeyPackage *before* any group exists for it, and
/// the KeyPackage's private keys are stored in the provider that must later
/// process the Welcome. So "publish a key package" and "join from a welcome" live
/// here rather than on [`SpaceGroup`] (which represents an *active* membership).
/// [`PendingMember::join_from_welcome`] consumes this and yields a live
/// [`SpaceGroup`] backed by the same provider.
pub struct PendingMember {
    space: SpaceId,
    provider: HarmonyProvider,
}

impl PendingMember {
    /// Create local key material for joining `space`.
    pub fn new(space: &SpaceId) -> Self {
        Self {
            space: space.clone(),
            provider: HarmonyProvider::default(),
        }
    }

    /// Generate and publish a KeyPackage so others can add us to the space.
    ///
    /// Returns opaque serialized bytes (a TLS-serialized `MlsMessage`). The
    /// corresponding private keys are retained in this `PendingMember`'s provider
    /// for a later [`Self::join_from_welcome`].
    pub fn publish_key_package(
        &self,
        signer: &DeviceSigner,
        credential: &DeviceCredential,
    ) -> Result<Vec<u8>, CryptoError> {
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(leaf_capabilities())
            .build(
                CIPHERSUITE,
                &self.provider,
                signer,
                credential_with_key(signer, credential)?,
            )
            .map_err(CryptoError::mls)?;
        // Wrap in an `MlsMessage` so it deserializes symmetrically with the
        // other frames crossing the boundary.
        MlsMessageOut::from(bundle.key_package().clone())
            .tls_serialize_detached()
            .map_err(CryptoError::mls)
    }

    /// TEST-ONLY: a KeyPackage whose credential is `victim`'s but whose
    /// signature key is `attacker` (bypasses [`credential_with_key`]'s check).
    #[doc(hidden)]
    pub fn spoofed_key_package(
        &self,
        attacker: &DeviceSigner,
        victim: &DeviceCredential,
    ) -> Result<Vec<u8>, CryptoError> {
        let bytes = victim
            .to_bytes()
            .map_err(|e| CryptoError::InvalidCredential(e.to_string()))?;
        let cwk = openmls::prelude::CredentialWithKey {
            credential: openmls::prelude::BasicCredential::new(bytes).into(),
            signature_key: attacker.public().as_bytes().into(),
        };
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(leaf_capabilities())
            .build(CIPHERSUITE, &self.provider, attacker, cwk)
            .map_err(CryptoError::mls)?;
        MlsMessageOut::from(bundle.key_package().clone())
            .tls_serialize_detached()
            .map_err(CryptoError::mls)
    }

    /// Snapshot this pending member's key material (the KeyPackage private keys)
    /// so a join can survive a restart (DEFERRED.md #8), as one opaque blob
    /// (`state::encode_kv`); the blob holds PRIVATE keys and must be stored like
    /// group state.
    pub fn save_state(&self) -> Result<Vec<u8>, CryptoError> {
        let values = self
            .provider
            .storage()
            .values
            .read()
            .map_err(|_| CryptoError::Mls("provider storage lock poisoned".into()))?;
        Ok(crate::state::encode_kv(&values))
    }

    /// Rebuild a pending member for `space` from [`Self::save_state`], so the
    /// Welcome for a KeyPackage published before a restart still decrypts.
    pub fn load_state(space: &SpaceId, bytes: &[u8]) -> Result<Self, CryptoError> {
        let provider = crate::provider::HarmonyProvider::default();
        let decoded = crate::state::decode_kv(bytes)?;
        {
            let mut values = provider
                .storage()
                .values
                .write()
                .map_err(|_| CryptoError::Mls("provider storage lock poisoned".into()))?;
            *values = decoded;
        }
        Ok(Self {
            space: space.clone(),
            provider,
        })
    }

    /// Join the space from a Welcome produced by [`SpaceGroup::add_member`].
    ///
    /// Consumes `self`; the resulting [`SpaceGroup`] reuses this member's
    /// provider (which holds the KeyPackage private keys needed to decrypt the
    /// Welcome).
    pub fn join_from_welcome(self, welcome_bytes: &[u8]) -> Result<SpaceGroup, CryptoError> {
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
        // SECURITY (#1): the Welcome's ratchet tree is supplied by the (untrusted)
        // inviter. OpenMLS verified each leaf's signature but never interprets its
        // credential, so a malicious inviter could seed a leaf that impersonates
        // another account. Refuse to join a roster that contains any leaf whose
        // device credential is invalid or does not certify its signature key.
        for member in group.members() {
            verify_leaf_binding(&member.credential, &member.signature_key)?;
        }
        Ok(SpaceGroup::from_parts(self.space, group, self.provider))
    }
}

/// A single MLS group corresponding to one public space: an active membership.
pub struct SpaceGroup {
    space: SpaceId,
    group: MlsGroup,
    pub(crate) provider: HarmonyProvider,
    /// The signal lane's per-epoch keys and rosters (`signal.rs`), in memory only.
    pub(crate) signals: SignalCache,
    /// Credential bytes -> verified device, so the per-message sender check does
    /// not re-verify the account log and cert signatures every time. Only ever
    /// holds credentials that passed [`verify_leaf_binding`] against the exact
    /// signature key in the key; bounded by [`MAX_VERIFIED_CACHE`].
    verified: Mutex<VerifiedCache>,
    /// The verified roster ([`Self::devices`]) and its accounts ([`Self::members`])
    /// as of one epoch. A roster changes only when a commit is merged, which
    /// always advances the epoch, so the epoch is the whole cache key. Saves
    /// re-walking and re-hashing every leaf on the per-second tick and every
    /// announce, which cost about 0.2 ms per call at 512 members.
    roster: Mutex<Option<RosterCache>>,
    /// The provider's storage entries as they were last persisted, so a save
    /// writes only what changed (`state.rs`). `None` when unknown (a group not
    /// yet saved, or after [`Self::forget_persisted`]): the next save is a full
    /// write.
    pub(crate) persisted: Option<HashMap<Vec<u8>, Vec<u8>>>,
    /// The group as it was in the epoch before the current one, kept IN MEMORY
    /// only so an application message sent in that epoch still decrypts after
    /// the commit (docs/sync-model.md D1). Never persisted (a restart drops it),
    /// and dropped by [`Self::forget_past_epochs`].
    previous: Option<Box<PreviousEpoch>>,
    /// Checked before a foreign commit that changes the space context is merged
    /// ([`Self::set_context_guard`]).
    context_guard: Option<ContextGuard>,
}

/// The host's rule for EVERY foreign commit, run before it is merged (and before
/// it may enter a conflict tie-break). `Err(reason)` refuses the commit, which is
/// then never merged. Every member runs the same rule on the same agreed state
/// (the group as of the commit's epoch plus the commit itself), so they all accept
/// or all refuse.
pub type ContextGuard = fn(&CommitChange<'_>) -> Result<(), String>;

/// What a foreign commit would do, for the [`ContextGuard`]: its change to the
/// space context and to the membership. Everything here is derived from the
/// commit and the agreed group state, never from local knowledge.
#[derive(Debug)]
pub struct CommitChange<'a> {
    /// The space context before the commit (encoded bytes; `None`: none).
    pub old_context: Option<&'a [u8]>,
    /// The space context the commit installs.
    pub new_context: Option<&'a [u8]>,
    /// The account of the device that made the commit.
    pub committer: &'a IdentityId,
    /// One entry per leaf the commit adds.
    pub added: &'a [AddedLeaf],
    /// The account of each leaf the commit removes.
    pub removed: &'a [IdentityId],
    /// Every account that holds a leaf once the commit is merged (each once).
    pub seated: &'a [IdentityId],
}

/// A leaf a commit adds ([`CommitChange::added`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddedLeaf {
    /// The account its verified device credential names.
    pub account: IdentityId,
    /// Whether that account already had a leaf before the commit (a new device
    /// of a member, as opposed to a new member).
    pub already_member: bool,
}

/// `signature key -> credential bytes ->` the device they verified as. Nested so
/// a lookup borrows both byte strings (no allocation on the hit path, which runs
/// once per leaf on every roster walk).
#[derive(Default)]
struct VerifiedCache {
    by_key: HashMap<Vec<u8>, HashMap<Vec<u8>, VerifiedDevice>>,
    len: usize,
}

impl VerifiedCache {
    fn get(&self, credential: &[u8], signature_key: &[u8]) -> Option<&VerifiedDevice> {
        self.by_key.get(signature_key)?.get(credential)
    }

    fn insert(&mut self, credential: &[u8], signature_key: &[u8], device: VerifiedDevice) {
        if self.len >= MAX_VERIFIED_CACHE {
            self.by_key.clear();
            self.len = 0;
        }
        let previous = self
            .by_key
            .entry(signature_key.to_vec())
            .or_default()
            .insert(credential.to_vec(), device);
        if previous.is_none() {
            self.len += 1;
        }
    }

    /// Keep only the `(signature key, credential)` pairs in `live`, the current
    /// roster's leaves. Called once per epoch so a long-lived space with churn
    /// does not hold every credential it ever saw (each is several KB with
    /// post-quantum keys). A pruned entry only costs a re-verification if it
    /// shows up again (a KeyPackage, a previous-epoch frame).
    fn retain_live(&mut self, live: &HashMap<&[u8], HashSet<&[u8]>>) {
        self.by_key
            .retain(|key, by_cred| match live.get(key.as_slice()) {
                Some(creds) => {
                    by_cred.retain(|cred, _| creds.contains(cred.as_slice()));
                    !by_cred.is_empty()
                }
                None => false,
            });
        self.len = self.by_key.values().map(HashMap::len).sum();
    }
}

/// [`SpaceGroup::roster`]: the verified roster of one epoch.
///
/// Keyed by the epoch NUMBER alone, which is complete only because the tree
/// never changes without the epoch advancing and a finalized epoch is never
/// rolled back (CLAUDE.md, "Deferred boundary"). If multi-commit healing
/// (DEFERRED.md #6) ever replaces an epoch E+1 with a different E+1, key this
/// by the epoch authenticator or tree hash instead.
struct RosterCache {
    epoch: u64,
    devices: Vec<(u32, VerifiedDevice)>,
    /// The device id of each entry of `devices`, in the same order.
    device_ids: Vec<harmony_core_types::DeviceId>,
    members: Vec<IdentityId>,
}

/// Cap on the verified-credential cache (cleared when full; it only saves work).
/// It must stay well above the largest roster we expect: a roster with more
/// leaves than this would empty the cache on every walk and re-verify every
/// credential's signatures each time.
const MAX_VERIFIED_CACHE: usize = 65_536;

impl SpaceGroup {
    /// Create a brand-new space (MLS group) with us as the sole member.
    ///
    /// The group id is derived from the [`SpaceId`] so every peer that talks
    /// about the same space agrees on the same MLS group id.
    ///
    /// `context` is the space context's encoded bytes, stored in the group context
    /// ([`SPACE_CONTEXT_EXTENSION`]) from epoch 0.
    pub fn create(
        space: &SpaceId,
        signer: &DeviceSigner,
        credential: &DeviceCredential,
        context: &[u8],
    ) -> Result<Self, CryptoError> {
        let provider = HarmonyProvider::default();
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .capabilities(leaf_capabilities())
            .with_group_context_extensions(context_extensions(context)?)
            .build();
        let group = MlsGroup::new_with_group_id(
            &provider,
            signer,
            &config,
            GroupId::from_slice(&space.0),
            credential_with_key(signer, credential)?,
        )
        .map_err(CryptoError::mls)?;
        Ok(Self::from_parts(space.clone(), group, provider))
    }

    pub(crate) fn from_parts(space: SpaceId, group: MlsGroup, provider: HarmonyProvider) -> Self {
        Self {
            space,
            group,
            provider,
            signals: SignalCache::default(),
            verified: Mutex::new(VerifiedCache::default()),
            roster: Mutex::new(None),
            persisted: None,
            previous: None,
            context_guard: None,
        }
    }

    /// [`verify_leaf_binding`] through the cache.
    fn verify_leaf(
        &self,
        credential: &openmls::prelude::Credential,
        signature_key: &[u8],
    ) -> Result<VerifiedDevice, CryptoError> {
        let bytes = credential.serialized_content();
        if let Ok(cache) = self.verified.lock() {
            if let Some(hit) = cache.get(bytes, signature_key) {
                return Ok(hit.clone());
            }
        }
        let device = verify_leaf_binding(credential, signature_key)?;
        if let Ok(mut cache) = self.verified.lock() {
            cache.insert(bytes, signature_key, device.clone());
        }
        Ok(device)
    }

    /// How many verified credentials the cache holds (tests only).
    #[cfg(test)]
    pub(crate) fn verified_cache_len(&self) -> usize {
        self.verified.lock().map(|c| c.len).unwrap_or(0)
    }

    /// The space this group serves.
    pub fn space(&self) -> &SpaceId {
        &self.space
    }

    /// Current MLS epoch. Tests and the ordering layer use this to confirm two
    /// members are in lock-step.
    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    /// The epoch authenticator (RFC 9420 §8.7): a secret every member of THIS
    /// epoch derives alike, and members of a forked group with the same epoch
    /// number do not. For a fork check that compares devices (the simulator);
    /// never send it anywhere.
    pub fn epoch_authenticator(&self) -> Vec<u8> {
        self.group.epoch_authenticator().as_slice().to_vec()
    }

    /// This space's MLS group id as raw bytes (RFC 9420 §6). The engine compares an
    /// inbound frame's cleartext group id ([`FrameMeta::group_id`]) against this to
    /// reject a frame aimed at a different (or fabricated) group BEFORE trusting its
    /// cleartext epoch — closing the unauthenticated-epoch poisoning gap (engine-1).
    pub fn group_id(&self) -> &[u8] {
        self.group.group_id().as_slice()
    }

    /// The underlying OpenMLS group, for this crate's other modules only.
    pub(crate) fn mls(&self) -> &MlsGroup {
        &self.group
    }

    /// TEST-ONLY (`#[doc(hidden)]`): produce a Commit that SEATS a leaf whose
    /// BasicCredential identity != its leaf signature key — an impersonating leaf the
    /// add-time #1 binding gate would normally refuse — WITHOUT advancing our own
    /// epoch. Simulates a modified/malicious client that bypassed its own gate and
    /// broadcasts the spoofed commit; an honest peer processing it MUST reject it with
    /// [`CryptoError::LeafIdentityMismatch`] (see [`verify_staged_commit_bindings`]).
    /// We stage the add to capture the broadcastable commit bytes, then immediately
    /// CLEAR the pending commit so OUR state stays at the base epoch. Mirrors the
    /// `#[doc(hidden)]` test-helper convention used by `harmony-engine`; production
    /// code never calls it.
    #[doc(hidden)]
    pub fn spoofed_add_commit_for_test(
        &mut self,
        signer: &DeviceSigner,
        victim: &DeviceCredential,
    ) -> Result<Vec<u8>, CryptoError> {
        // A fresh attacker key signs a leaf whose credential is the VICTIM's
        // (valid) device credential: a well-formed but impersonating leaf.
        let seed: [u8; 32] = self
            .provider
            .rand()
            .random_array()
            .map_err(|e| CryptoError::Mls(format!("attacker seed: {e:?}")))?;
        let attacker = DeviceSigner::from_seed(&seed);
        let kp_spoof = PendingMember::new(&self.space).spoofed_key_package(&attacker, victim)?;
        let key_package = match MlsMessageIn::tls_deserialize_exact(&kp_spoof)
            .map_err(CryptoError::mls)?
            .extract()
        {
            MlsMessageBodyIn::KeyPackage(kp) => kp
                .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(CryptoError::mls)?,
            _ => return Err(CryptoError::Mls("expected a KeyPackage message".into())),
        };
        let (commit, _welcome, _group_info) = self
            .group
            .add_members(&self.provider, signer, core::slice::from_ref(&key_package))
            .map_err(CryptoError::mls)?;
        // Leave our own state UNCHANGED: discard the staged commit so we remain at the
        // base epoch and only emit the spoofed commit bytes for a peer to reject.
        self.group
            .clear_pending_commit(self.provider.storage())
            .map_err(CryptoError::mls)?;
        commit.tls_serialize_detached().map_err(CryptoError::mls)
    }

    // === Media-plane key bridge (RFC 9420 §8.5 exporter + membership indices) ===
    //
    // These additive accessors expose the MLS exporter and membership layout as
    // OPAQUE values so `harmony-media-keys` can derive the SFrame `base_key`
    // (RFC 9605 §5.2) and the §5.2 KID structure WITHOUT any OpenMLS type crossing
    // the crate boundary. This crate stays SFrame-agnostic: it knows nothing of
    // SFrame labels, KIDs, or cipher suites — the caller owns the meaning of
    // `label`/`context`/`length`.

    /// The RFC 9420 §8.5 MLS exporter for the CURRENT epoch.
    ///
    /// `label`/`context`/`length` are passed straight through to OpenMLS's
    /// `MlsGroup::export_secret`; their meaning is the caller's (e.g.
    /// `harmony-media-keys` passes the SFrame "SFrame 1.0 Base Key" label). We
    /// accept a `&[u8]` label (rejecting non-UTF-8 rather than panicking) and
    /// return the bytes wrapped in [`Zeroizing`] so exported key material is wiped
    /// on drop. A non-UTF-8 `label`, a `length` OpenMLS rejects, or an inactive
    /// group all surface as a typed [`CryptoError`].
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

    /// The leaf index of a DEVICE (by its device key), as a plain `u32`, or
    /// `None` if that device has no leaf in this group.
    pub fn leaf_index_of_device(&self, device_key: &SignatureKey) -> Option<u32> {
        self.devices()
            .into_iter()
            .find(|(_, d)| &d.device_key == device_key)
            .map(|(i, _)| i)
    }

    /// The verified device at `leaf_index`, if that leaf exists and its
    /// credential verifies. The pure "leaf -> (device key, account)" lookup the
    /// engine (and the planned signal lane) use; no credential type leaves.
    pub fn leaf_device(&self, leaf_index: u32) -> Option<VerifiedDevice> {
        let member = self.group.member_at(LeafNodeIndex::new(leaf_index))?;
        self.verify_leaf(&member.credential, &member.signature_key)
            .ok()
    }

    /// The number of current leaves (devices; always `>= 1` for a group we
    /// belong to). The §5.2 KID structure sizes its sender-index field from this.
    pub fn group_size(&self) -> u32 {
        u32::try_from(self.group.members().count()).unwrap_or(u32::MAX)
    }

    /// Whether this device still has a leaf here. `false` once we merged a commit
    /// that removed us (a kick, a ban, a revocation): the group can then neither
    /// send nor read anything new.
    pub fn is_active(&self) -> bool {
        self.group.is_active()
    }

    /// Whether ANY device of `identity` has a leaf in this group.
    ///
    /// The engine uses this to tell a RECONNECTING member apart from a NEW joiner.
    pub fn is_member(&self, identity: &IdentityId) -> bool {
        self.devices().iter().any(|(_, d)| &d.identity == identity)
    }

    /// Whether this exact device has a leaf in this group (re-adding it would
    /// fail MLS's duplicate-signature-key check).
    pub fn has_device(&self, device_key: &SignatureKey) -> bool {
        self.leaf_index_of_device(device_key).is_some()
    }

    /// The current roster as ACCOUNTS: each member once, however many devices
    /// it has here. Plain identities (no MLS types).
    pub fn members(&self) -> Vec<IdentityId> {
        self.with_roster(|roster| roster.members.clone())
    }

    /// Every leaf with a valid device credential, as `(leaf_index, device)`.
    /// SECURITY (#1): a leaf that fails the binding is never surfaced; the
    /// seat-time gates already guarantee none exists.
    pub fn devices(&self) -> Vec<(u32, VerifiedDevice)> {
        self.with_roster(|roster| roster.devices.clone())
    }

    /// The id of every device in [`Self::devices`], in the same order
    /// (`harmony_account::device_id` of its key), without copying the devices.
    pub fn device_ids(&self) -> Vec<harmony_core_types::DeviceId> {
        self.with_roster(|roster| roster.device_ids.clone())
    }

    /// Run `f` over this epoch's verified roster, walking the tree only when the
    /// cached roster is of another epoch (or absent).
    fn with_roster<T>(&self, f: impl FnOnce(&RosterCache) -> T) -> T {
        let epoch = self.epoch();
        let mut slot = match self.roster.lock() {
            Ok(slot) => slot,
            // A poisoned lock only loses the cache: build a fresh roster.
            Err(_) => return f(&self.walk_roster(epoch)),
        };
        if slot.as_ref().is_none_or(|cached| cached.epoch != epoch) {
            *slot = Some(self.walk_roster(epoch));
        }
        match slot.as_ref() {
            Some(roster) => f(roster),
            None => f(&self.walk_roster(epoch)),
        }
    }

    /// Walk the ratchet tree into a verified roster (uncached).
    fn walk_roster(&self, epoch: u64) -> RosterCache {
        let leaves: Vec<_> = self.group.members().collect();
        let devices: Vec<(u32, VerifiedDevice)> = leaves
            .iter()
            .filter_map(|m| {
                self.verify_leaf(&m.credential, &m.signature_key)
                    .ok()
                    .map(|d| (m.index.u32(), d))
            })
            .collect();
        // A new epoch: drop verified credentials no leaf carries any more.
        let mut live: HashMap<&[u8], HashSet<&[u8]>> = HashMap::new();
        for m in &leaves {
            live.entry(m.signature_key.as_slice())
                .or_default()
                .insert(m.credential.serialized_content());
        }
        if let Ok(mut cache) = self.verified.lock() {
            cache.retain_live(&live);
        }
        let members = devices
            .iter()
            .map(|(_, d)| d.identity.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let device_ids = devices
            .iter()
            .map(|(_, d)| harmony_account::device_id(&d.device_key))
            .collect();
        RosterCache {
            epoch,
            devices,
            device_ids,
            members,
        }
    }

    /// Every leaf's full device credential (account log + cert), for leaves whose
    /// binding verifies, as `(device_key, credential)`. The engine merges these
    /// into its account cache, which is how a peer learns another account's
    /// rotations and newly certified devices from the roster itself.
    pub fn device_credentials(&self) -> Vec<(SignatureKey, DeviceCredential)> {
        self.group
            .members()
            .filter_map(|m| {
                let device = self.verify_leaf(&m.credential, &m.signature_key).ok()?;
                let cred = DeviceCredential::from_bytes(m.credential.serialized_content()).ok()?;
                Some((device.device_key, cred))
            })
            .collect()
    }

    /// Every leaf's device credential as its RAW bytes, for leaves whose binding
    /// verifies, as `(device_key, credential bytes)`. The cheap form of
    /// [`Self::device_credentials`]: a caller that remembers which credentials it
    /// has already merged can skip those without decoding them again.
    pub fn device_credential_bytes(&self) -> Vec<(SignatureKey, Vec<u8>)> {
        self.group
            .members()
            .filter_map(|m| {
                let device = self.verify_leaf(&m.credential, &m.signature_key).ok()?;
                Some((
                    device.device_key,
                    m.credential.serialized_content().to_vec(),
                ))
            })
            .collect()
    }

    /// The devices of each account, for UI ("Alice (2 devices)").
    pub fn devices_by_account(&self) -> BTreeMap<IdentityId, Vec<VerifiedDevice>> {
        let mut out: BTreeMap<IdentityId, Vec<VerifiedDevice>> = BTreeMap::new();
        for (_, d) in self.devices() {
            out.entry(d.identity.clone()).or_default().push(d);
        }
        out
    }

    /// Add a member from their published KeyPackage bytes.
    ///
    /// Like [`Self::self_update`], this stages a *pending* Commit and does NOT
    /// merge it: a membership Commit advances the epoch and therefore races against
    /// every other Commit in the same epoch. The committer applies it only once the
    /// resolution layer confirms it won its epoch (via [`Self::merge_pending`]); if
    /// it loses, [`Self::discard_pending_commit`] rolls it back. Returns
    /// `(commit_bytes, welcome_bytes)` to broadcast: the Commit to existing members,
    /// the Welcome to the new member.
    ///
    /// The returned Welcome already describes the post-Commit (new) epoch, so it
    /// stays valid whether or not we later merge — send it to the new member only
    /// after this Commit has won and been merged.
    pub fn add_member(
        &mut self,
        signer: &DeviceSigner,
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

        // SECURITY (#1): refuse to add a leaf whose device credential is invalid or
        // does not certify its signature key. OpenMLS's `validate` checked the
        // KeyPackage signature against its OWN signature key but never interprets
        // the credential, so an unchecked add could seat a leaf that impersonates
        // another account.
        let joining = key_package.leaf_node();
        verify_leaf_binding(joining.credential(), joining.signature_key().as_slice())?;

        let (commit, welcome, _group_info) = self
            .group
            .add_members(&self.provider, signer, core::slice::from_ref(&key_package))
            .map_err(CryptoError::mls)?;

        let commit_bytes = commit.tls_serialize_detached().map_err(CryptoError::mls)?;
        let welcome_bytes = welcome.tls_serialize_detached().map_err(CryptoError::mls)?;
        Ok((commit_bytes, welcome_bytes))
    }

    /// Like [`Self::add_member`], and in the SAME commit set the space context to
    /// `context` (a GroupContextExtensions proposal beside the Add), so a change
    /// that belongs to the admission (an invite's use counter) lands atomically
    /// with it. `None` is exactly [`Self::add_member`].
    pub fn add_member_with_context(
        &mut self,
        signer: &DeviceSigner,
        key_package_bytes: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        let Some(context) = context else {
            return self.add_member(signer, key_package_bytes);
        };
        let key_package = match MlsMessageIn::tls_deserialize_exact(key_package_bytes)
            .map_err(CryptoError::mls)?
            .extract()
        {
            MlsMessageBodyIn::KeyPackage(kp) => kp
                .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(CryptoError::mls)?,
            _ => return Err(CryptoError::Mls("expected a KeyPackage message".into())),
        };
        let joining = key_package.leaf_node();
        verify_leaf_binding(joining.credential(), joining.signature_key().as_slice())?;
        let extensions = self.extensions_with_context(context)?;
        let bundle = self
            .group
            .commit_builder()
            .propose_adds(Some(key_package))
            .propose_group_context_extensions(extensions)
            .map_err(CryptoError::mls)?
            .load_psks(self.provider.storage())
            .map_err(CryptoError::mls)?
            .build(self.provider.rand(), self.provider.crypto(), signer, |_| {
                true
            })
            .map_err(CryptoError::mls)?
            .stage_commit(&self.provider)
            .map_err(CryptoError::mls)?;
        let (commit, welcome, _group_info) = bundle.into_contents();
        let welcome =
            welcome.ok_or_else(|| CryptoError::Mls("an add commit produced no Welcome".into()))?;
        let welcome = MlsMessageOut::from_welcome(welcome, ProtocolVersion::Mls10);
        Ok((
            commit.tls_serialize_detached().map_err(CryptoError::mls)?,
            welcome.tls_serialize_detached().map_err(CryptoError::mls)?,
        ))
    }

    /// Install the rule a foreign context change must pass ([`ContextGuard`]).
    /// Not persisted: the host sets it whenever it creates or loads a group.
    pub fn set_context_guard(&mut self, guard: ContextGuard) {
        self.context_guard = Some(guard);
    }

    /// The space context's encoded bytes in the CURRENT epoch's group context, or
    /// `None` if the group carries none.
    pub fn space_context(&self) -> Option<&[u8]> {
        self.group
            .extensions()
            .unknown(SPACE_CONTEXT_EXTENSION)
            .map(|u| u.0.as_slice())
    }

    /// The space context our own PENDING commit would install, if one is staged
    /// and carries a context (`None` otherwise). Lets an admitter accept a joiner
    /// whose invite is in a context change it has staged but not finalized yet.
    pub fn pending_space_context(&self) -> Option<&[u8]> {
        self.group
            .pending_commit()
            .and_then(|staged| {
                staged
                    .group_context()
                    .extensions()
                    .unknown(SPACE_CONTEXT_EXTENSION)
            })
            .map(|u| u.0.as_slice())
    }

    /// Stage a commit that sets the space context to `context` (a
    /// GroupContextExtensions commit). Like every other commit it is PENDING:
    /// apply it with [`Self::merge_pending`] once it won its epoch, or roll it back
    /// with [`Self::discard_pending_commit`]. Returns the Commit bytes.
    pub fn update_space_context(
        &mut self,
        signer: &DeviceSigner,
        context: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.update_space_context_removing(signer, context, &[])
    }

    /// [`Self::update_space_context`] that also REMOVES every leaf of each account
    /// in `accounts`, in the SAME commit (a ban: the context change and the
    /// removal land atomically, so no epoch has the account banned yet seated).
    /// Accounts with no leaf are skipped.
    pub fn update_space_context_removing(
        &mut self,
        signer: &DeviceSigner,
        context: &[u8],
        accounts: &[IdentityId],
    ) -> Result<Vec<u8>, CryptoError> {
        let extensions = self.extensions_with_context(context)?;
        let leaves: Vec<LeafNodeIndex> = self
            .devices()
            .into_iter()
            .filter(|(_, d)| accounts.contains(&d.identity))
            .map(|(i, _)| LeafNodeIndex::new(i))
            .collect();
        let bundle = self
            .group
            .commit_builder()
            .propose_removals(leaves)
            .propose_group_context_extensions(extensions)
            .map_err(CryptoError::mls)?
            .load_psks(self.provider.storage())
            .map_err(CryptoError::mls)?
            .build(self.provider.rand(), self.provider.crypto(), signer, |_| {
                true
            })
            .map_err(CryptoError::mls)?
            .stage_commit(&self.provider)
            .map_err(CryptoError::mls)?;
        bundle
            .into_commit()
            .tls_serialize_detached()
            .map_err(CryptoError::mls)
    }

    /// The current group-context extensions with the space context replaced by
    /// `context` (every other extension kept).
    fn extensions_with_context(
        &self,
        context: &[u8],
    ) -> Result<Extensions<GroupContext>, CryptoError> {
        let mut extensions = self.group.extensions().clone();
        for extension in context_extensions(context)?.iter() {
            extensions
                .add_or_replace(extension.clone())
                .map_err(CryptoError::mls)?;
        }
        Ok(extensions)
    }

    /// Remove an ACCOUNT: every leaf of `identity` in ONE commit.
    ///
    /// Like [`Self::add_member`], this stages a *pending* Commit and does NOT merge
    /// it — a removal advances the epoch and races against concurrent Commits.
    /// Apply it with [`Self::merge_pending`] once it has won, or roll it back with
    /// [`Self::discard_pending_commit`] if it lost. Returns the Commit bytes.
    pub fn remove_member(
        &mut self,
        signer: &DeviceSigner,
        identity: &IdentityId,
    ) -> Result<Vec<u8>, CryptoError> {
        let leaves: Vec<LeafNodeIndex> = self
            .devices()
            .into_iter()
            .filter(|(_, d)| &d.identity == identity)
            .map(|(i, _)| LeafNodeIndex::new(i))
            .collect();
        self.remove_leaves(signer, &leaves)
    }

    /// [`Self::remove_devices`] that also installs `context` as the new space
    /// context in the SAME commit when it is `Some` (an account that leaves for
    /// good loses its roles atomically with its last leaf).
    pub fn remove_devices_updating(
        &mut self,
        signer: &DeviceSigner,
        device_keys: &[SignatureKey],
        context: Option<&[u8]>,
    ) -> Result<Vec<u8>, CryptoError> {
        let Some(context) = context else {
            return self.remove_devices(signer, device_keys);
        };
        let leaves: Vec<LeafNodeIndex> = self
            .devices()
            .into_iter()
            .filter(|(_, d)| device_keys.contains(&d.device_key))
            .map(|(i, _)| LeafNodeIndex::new(i))
            .collect();
        if leaves.is_empty() {
            return Err(CryptoError::NotAMember(self.space.clone()));
        }
        let extensions = self.extensions_with_context(context)?;
        let bundle = self
            .group
            .commit_builder()
            .propose_removals(leaves)
            .propose_group_context_extensions(extensions)
            .map_err(CryptoError::mls)?
            .load_psks(self.provider.storage())
            .map_err(CryptoError::mls)?
            .build(self.provider.rand(), self.provider.crypto(), signer, |_| {
                true
            })
            .map_err(CryptoError::mls)?
            .stage_commit(&self.provider)
            .map_err(CryptoError::mls)?;
        bundle
            .into_commit()
            .tls_serialize_detached()
            .map_err(CryptoError::mls)
    }

    /// Remove DEVICES by key (a revoked or retired device), in ONE commit.
    /// Unknown keys are skipped; nothing to remove is [`CryptoError::NotAMember`].
    pub fn remove_devices(
        &mut self,
        signer: &DeviceSigner,
        device_keys: &[SignatureKey],
    ) -> Result<Vec<u8>, CryptoError> {
        let leaves: Vec<LeafNodeIndex> = self
            .devices()
            .into_iter()
            .filter(|(_, d)| device_keys.contains(&d.device_key))
            .map(|(i, _)| LeafNodeIndex::new(i))
            .collect();
        self.remove_leaves(signer, &leaves)
    }

    fn remove_leaves(
        &mut self,
        signer: &DeviceSigner,
        leaves: &[LeafNodeIndex],
    ) -> Result<Vec<u8>, CryptoError> {
        if leaves.is_empty() {
            return Err(CryptoError::NotAMember(self.space.clone()));
        }
        let (commit, _welcome, _group_info) = self
            .group
            .remove_members(&self.provider, signer, leaves)
            .map_err(CryptoError::mls)?;
        commit.tls_serialize_detached().map_err(CryptoError::mls)
    }

    /// Rotate our own leaf key (a self-update Commit).
    ///
    /// Unlike add/remove, this stages a *pending* commit and does NOT merge it: a
    /// self-update is the canonical way concurrent commits collide, and the
    /// committer should only apply it once the ordering layer confirms it won the
    /// epoch (via [`Self::merge_pending`]). Returns the Commit to broadcast.
    pub fn self_update(&mut self, signer: &DeviceSigner) -> Result<Vec<u8>, CryptoError> {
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
    /// our staged Commit — a `self_update`, `add_member`, or `remove_member` — won
    /// its epoch. No-op if nothing is pending.
    pub fn merge_pending(&mut self) -> Result<(), CryptoError> {
        if self.group.pending_commit().is_some() {
            self.remember_previous_epoch();
        }
        self.remember_signal_epoch();
        self.group
            .merge_pending_commit(&self.provider)
            .map_err(CryptoError::mls)
    }

    /// Keep a copy of the group as it is now (the epoch about to end), so an
    /// application message of this epoch still opens after the merge. Only the
    /// storage entries are copied here; the group is revived from them the first
    /// time such a message arrives ([`PreviousEpoch::group`]), since reviving it
    /// costs about as much as the commit itself and most epochs never need it.
    /// The space context is read now, from the group that is still current.
    fn remember_previous_epoch(&mut self) {
        let values = match self.provider.storage().values.read() {
            Ok(values) => values.clone(),
            Err(_) => {
                self.previous = None;
                return;
            }
        };
        self.previous = Some(Box::new(PreviousEpoch {
            epoch: self.group.epoch().as_u64(),
            context: self
                .group
                .extensions()
                .unknown(SPACE_CONTEXT_EXTENSION)
                .map(|u| u.0.clone()),
            roster: roster_keys(&self.group),
            members: self.members(),
            values,
            revived: None,
        }));
    }

    /// Open an application message of the previous epoch with the copy kept by
    /// [`Self::remember_previous_epoch`]. The sender is bound to its leaf IN THAT
    /// EPOCH (OpenMLS verified the signature under it; we re-check that its
    /// credential certifies its key), the same rule every member applies to the
    /// op whichever side of the commit it arrives on. A device the commit removed
    /// can therefore still be read for [`PAST_EPOCH_KEEP_MS`]; the engine drops
    /// the op if the account is banned in the current context.
    fn process_previous_epoch(
        &mut self,
        protocol: ProtocolMessage,
    ) -> Result<Incoming, CryptoError> {
        let Some(previous) = self.previous.as_mut() else {
            return Err(CryptoError::DecryptFailed);
        };
        let Some((group, provider)) = previous.group(self.group.group_id()) else {
            // The copy does not revive (it always should): it is of no use.
            self.previous = None;
            return Err(CryptoError::DecryptFailed);
        };
        let processed = group
            .process_message(provider, protocol)
            .map_err(|e| classify_process_error(e, &self.space))?;
        let epoch = processed.epoch().as_u64();
        let Sender::Member(index) = processed.sender() else {
            return Err(CryptoError::LeafIdentityMismatch);
        };
        let member = group
            .member_at(*index)
            .ok_or(CryptoError::LeafIdentityMismatch)?;
        if member.credential.serialized_content() != processed.credential().serialized_content() {
            return Err(CryptoError::LeafIdentityMismatch);
        }
        let app = match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => app,
            ProcessedMessageContent::OwnPrivateMessage => return Err(CryptoError::DecryptFailed),
            _ => return Err(CryptoError::LeafIdentityMismatch),
        };
        let device = self.verify_leaf(&member.credential, &member.signature_key)?;
        Ok(Incoming::Application {
            plaintext: app.into_bytes(),
            sender: device.identity.clone(),
            sender_device: device.device_key.clone(),
            epoch,
        })
    }

    /// Drop the previous epoch's keys (docs/sync-model.md D1), so a message of
    /// an earlier epoch no longer decrypts. The engine calls it once the current
    /// epoch is [`PAST_EPOCH_KEEP_MS`] old.
    pub fn forget_past_epochs(&mut self) {
        self.previous = None;
    }

    /// The previous epoch and its space context, while its keys are kept: an op
    /// of that epoch is judged by that context's roles (docs/sync-model.md D1).
    pub fn previous_space_context(&self) -> Option<(u64, Option<&[u8]>)> {
        self.previous
            .as_ref()
            .map(|p| (p.epoch, p.context.as_deref()))
    }

    /// The accounts seated in the kept previous epoch (D1), so the caller can
    /// tell whom the last commit removed. `None` when no previous epoch is kept.
    pub fn previous_members(&self) -> Option<BTreeSet<IdentityId>> {
        let previous = self.previous.as_ref()?;
        Some(previous.members.iter().cloned().collect())
    }

    /// Whether the commit that started this epoch changed who is in the group
    /// (any leaf added or removed: the set of leaf signature keys differs) or
    /// the space context (roles, bans, invites, settings). `None` when the
    /// previous epoch is not kept. A commit that changed neither (a self-update)
    /// is the only kind docs/sync-model.md R18 may roll back.
    pub fn last_commit_changed_roster_or_context(&self) -> Option<bool> {
        let previous = self.previous.as_ref()?;
        let context = self
            .group
            .extensions()
            .unknown(SPACE_CONTEXT_EXTENSION)
            .map(|u| u.0.as_slice());
        Some(previous.roster != roster_keys(&self.group) || previous.context.as_deref() != context)
    }

    /// The kept previous epoch (D1), for [`Self::previous_state_entries`].
    pub(crate) fn previous_epoch(&self) -> Option<&PreviousEpoch> {
        self.previous.as_deref()
    }

    /// Whether the previous epoch's keys are still kept.
    pub fn holds_past_epoch(&self) -> bool {
        self.previous.is_some()
    }

    /// Whether we currently hold a staged-but-unmerged local Commit.
    ///
    /// The resolution layer uses this to know whether a local Commit is in flight
    /// for the contested epoch (and therefore whether an inbound foreign Commit is
    /// a concurrent collision vs. a clean apply).
    pub fn has_pending_commit(&self) -> bool {
        self.group.pending_commit().is_some()
    }

    /// Discard our staged local Commit, returning the group to its base-epoch (E)
    /// state with no pending Commit.
    ///
    /// This is the rollback half of conflict resolution: when the resolution layer
    /// determines our pending Commit LOST its epoch, it discards the Commit (this
    /// call) and then applies the winning foreign Commit via
    /// [`Self::process_incoming`]. It rolls back the failed *Commit*, never the
    /// caller's *intent*. No-op if nothing is pending.
    pub fn discard_pending_commit(&mut self) -> Result<(), CryptoError> {
        self.group
            .clear_pending_commit(self.provider.storage())
            .map_err(CryptoError::mls)
    }

    /// Encrypt application bytes for the whole space. Returns an opaque frame.
    pub fn encrypt_app(
        &mut self,
        signer: &DeviceSigner,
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
    /// - a wrong/old-epoch Commit with NO local pending Commit (a stale replay, or
    ///   a Commit for an epoch we already passed) -> [`CryptoError::CommitConflict`].
    ///
    /// Other typed errors: we were evicted -> [`CryptoError::NotAMember`]; app
    /// ciphertext we cannot decrypt -> [`CryptoError::DecryptFailed`].
    pub fn process_incoming(&mut self, frame: &[u8]) -> Result<Incoming, CryptoError> {
        let message = MlsMessageIn::tls_deserialize_exact(frame).map_err(CryptoError::mls)?;
        let protocol: ProtocolMessage = message
            .try_into_protocol_message()
            .map_err(CryptoError::mls)?;

        // If our own commit is still in flight, a foreign commit at the same epoch
        // is a concurrent collision: applying it would strand our pending commit.
        // Detect it before we mutate anything.
        let had_pending = self.group.pending_commit().is_some();

        // An application message of the epoch before ours, while we keep it
        // (docs/sync-model.md D1): open it with that epoch's group.
        if protocol.content_type() == ContentType::Application
            && protocol.epoch().as_u64() < self.group.epoch().as_u64()
            && self
                .previous
                .as_ref()
                .is_some_and(|p| p.epoch == protocol.epoch().as_u64())
        {
            return self.process_previous_epoch(protocol);
        }

        let processed = match self.group.process_message(&self.provider, protocol) {
            Ok(processed) => processed,
            Err(e) => return Err(classify_process_error(e, &self.space)),
        };

        // Our OWN frames, fanned back to us (live echo or catch-up replay). OpenMLS
        // >= 0.9 surfaces these as `Ok` variants rather than errors; harmony keeps
        // its 0.8-era contract, where they are typed errors that never touch state:
        // - an own PrivateMessage cannot be decrypted by its author (the own sender
        //   ratchet is encryption-only) -> the benign `DecryptFailed` skip;
        // - an own Commit is NEVER merged here. OpenMLS reports one that matches our
        //   pending commit as `OwnPendingCommit` (after verifying its signature and
        //   confirmation tag), and would otherwise STAGE an own path-less Commit
        //   replayed after we discarded it. Both become `CryptoError::OwnCommit`;
        //   the engine decides (by exact byte match against what it holds staged)
        //   whether that means "the network applied our commit" (DEFERRED.md #6c).
        match processed.content() {
            ProcessedMessageContent::OwnPrivateMessage => return Err(CryptoError::DecryptFailed),
            ProcessedMessageContent::OwnPendingCommit => return Err(CryptoError::OwnCommit),
            ProcessedMessageContent::StagedCommitMessage(_) if matches!(processed.sender(), Sender::Member(i) if *i == self.group.own_leaf_index()) =>
            {
                return Err(CryptoError::OwnCommit);
            }
            _ => {}
        }

        // The MLS-authenticated originator: the account and device named by the
        // signing leaf's verified device credential. Extract it before
        // `into_content` consumes the processed message. SECURITY (#1):
        // `verified_sender` re-checks the binding on the authenticated sender's
        // leaf (defense-in-depth atop the add/commit/join gates).
        let device = self.verified_sender(&processed)?;
        let originator = device.identity.clone();
        let epoch = processed.epoch().as_u64();

        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => Ok(Incoming::Application {
                plaintext: app.into_bytes(),
                sender: originator,
                sender_device: device.device_key.clone(),
                epoch,
            }),
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                // SECURITY (#1): before adopting a foreign commit, enforce the
                // leaf-identity binding on every leaf it would SEAT or ROTATE (added
                // members, update proposals, and the committer's update-path leaf).
                // We check BEFORE merging, so a commit that would seat an
                // impersonating leaf is REJECTED outright and our state is never
                // advanced onto a spoofed-identity epoch.
                verify_staged_commit_bindings(&staged)?;
                // RFC 9420 §5.3.1: a commit that REPLACES a credential must leave
                // a valid successor, by the application's rule. Harmony's rule is
                // that a leaf never changes account, so a member cannot turn its
                // own leaf into another account's (which would seat an account no
                // add admitted, past the guard), and only the proposal types
                // harmony itself sends may ride a commit.
                self.verify_commit_shape(&staged, &originator)?;
                // A commit that changes the space context must pass the host's
                // guard (the engine's authorization rule) BEFORE we adopt it.
                let new_context = staged
                    .group_context()
                    .extensions()
                    .unknown(SPACE_CONTEXT_EXTENSION)
                    .map(|u| u.0.as_slice());
                // The guard also sees whom the commit adds and removes, so a
                // modified client cannot seat or evict a leaf the space's rules
                // do not allow (it is consulted for EVERY foreign commit).
                if let Some(guard) = self.context_guard {
                    let mut added = Vec::new();
                    for add in staged.add_proposals() {
                        let leaf = add.add_proposal().key_package().leaf_node();
                        let account = self
                            .verify_leaf(leaf.credential(), leaf.signature_key().as_slice())?
                            .identity;
                        let already_member = self.is_member(&account);
                        added.push(AddedLeaf {
                            account,
                            already_member,
                        });
                    }
                    let mut removed = Vec::new();
                    let mut removed_leaves = BTreeSet::new();
                    for remove in staged.remove_proposals() {
                        removed_leaves.insert(remove.remove_proposal().removed().u32());
                        let member = self
                            .group
                            .member_at(remove.remove_proposal().removed())
                            .ok_or(CryptoError::LeafIdentityMismatch)?;
                        removed.push(
                            self.verify_leaf(&member.credential, &member.signature_key)?
                                .identity,
                        );
                    }
                    let seated: Vec<IdentityId> = self
                        .devices()
                        .into_iter()
                        .filter(|(leaf, _)| !removed_leaves.contains(leaf))
                        .map(|(_, device)| device.identity)
                        .chain(added.iter().map(|leaf| leaf.account.clone()))
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    guard(&CommitChange {
                        old_context: self.space_context(),
                        new_context,
                        committer: &originator,
                        added: &added,
                        removed: &removed,
                        seated: &seated,
                    })
                    .map_err(CryptoError::ContextRefused)?;
                }
                // Both checks run BEFORE the conflict hand-off below: a competitor
                // that harmony would refuse must never enter the tie-break. If it
                // did, a refused commit with the lower hash would make us discard
                // our own valid commit and then fail to apply the "winner", leaving
                // us a commit behind every passive peer (which skips refused
                // candidates in `resolve_passive_settle`) with no way to recover.
                if had_pending {
                    // Our own pending commit would be made stale by merging this
                    // one: a same-epoch concurrent collision. Don't merge; leave
                    // state intact at the base epoch and hand the resolution layer
                    // the foreign commit's exact wire bytes. (We drop `staged`.)
                    let _ = staged;
                    return Ok(Incoming::Conflict {
                        foreign_commit: frame.to_vec(),
                        committer: originator,
                    });
                }
                self.remember_previous_epoch();
                self.remember_signal_epoch();
                self.group
                    .merge_staged_commit(&self.provider, *staged)
                    .map_err(CryptoError::mls)?;
                Ok(Incoming::MembershipChanged {
                    committer: originator,
                    committer_device: device.device_key.clone(),
                })
            }
            // We only ever emit full Commits; a bare proposal is unexpected. Don't
            // guess -- surface it.
            // Handled (returned) above, before the author identity was derived.
            ProcessedMessageContent::OwnPrivateMessage
            | ProcessedMessageContent::OwnPendingCommit => Err(CryptoError::OwnCommit),
            ProcessedMessageContent::ProposalMessage(_)
            | ProcessedMessageContent::ExternalJoinProposalMessage(_) => Err(CryptoError::Mls(
                "unexpected standalone proposal (propose-and-commit is the ordering layer's job)"
                    .into(),
            )),
        }
    }

    /// Refuse a foreign commit whose update path moves the committer's leaf to
    /// another account, or that carries a proposal type harmony never sends
    /// (Update, PreSharedKey, ReInit, ExternalInit, ...: a ReInit alone would end
    /// the group for everyone). Called before the guard and the tie-break.
    fn verify_commit_shape(
        &self,
        staged: &StagedCommit,
        committer: &IdentityId,
    ) -> Result<(), CryptoError> {
        if let Some(leaf) = staged.update_path_leaf_node() {
            let device = self.verify_leaf(leaf.credential(), leaf.signature_key().as_slice())?;
            if &device.identity != committer {
                return Err(CryptoError::LeafIdentityMismatch);
            }
        }
        // A context change may rewrite only the space context: every other
        // group-context extension (the required capabilities that make a joiner
        // understand the space context) stays exactly as it was.
        let others = |extensions: &Extensions<GroupContext>| -> Vec<Extension> {
            extensions
                .iter()
                .filter(|e| e.extension_type() != ExtensionType::Unknown(SPACE_CONTEXT_EXTENSION))
                .cloned()
                .collect()
        };
        if others(staged.group_context().extensions()) != others(self.group.extensions()) {
            return Err(CryptoError::ContextRefused(
                "a commit may change only the space context extension".into(),
            ));
        }
        for queued in staged.queued_proposals() {
            let allowed = matches!(
                queued.proposal(),
                openmls::prelude::Proposal::Add(_)
                    | openmls::prelude::Proposal::Remove(_)
                    | openmls::prelude::Proposal::GroupContextExtensions(_)
            );
            if !allowed {
                // A typed refusal the engine drops gracefully (never aborting a
                // catch-up batch), like any other commit the rules refuse.
                return Err(CryptoError::ContextRefused(format!(
                    "a commit may not carry a {:?} proposal",
                    queued.proposal().proposal_type()
                )));
            }
        }
        Ok(())
    }

    /// Derive the MLS-authenticated sender's verified device (account + device
    /// key) AND re-verify the binding on its leaf (SECURITY #1, defense-in-depth
    /// at the point of use).
    ///
    /// The author/committer is read from the authenticated leaf credential, which
    /// is only sound if that credential certifies the key that signed. When the
    /// frame is at our CURRENT epoch we check it directly against the sender's
    /// live leaf. Anything else (a past-epoch straggler, a non-member sender) is
    /// refused: `max_past_epochs` is 0 and we never use external joins, so an
    /// honest frame never takes that path.
    fn verified_sender(&self, processed: &ProcessedMessage) -> Result<VerifiedDevice, CryptoError> {
        if processed.epoch().as_u64() == self.group.epoch().as_u64() {
            if let Sender::Member(index) = processed.sender() {
                let member = self
                    .group
                    .member_at(*index)
                    .ok_or(CryptoError::LeafIdentityMismatch)?;
                if member.credential.serialized_content()
                    != processed.credential().serialized_content()
                {
                    return Err(CryptoError::LeafIdentityMismatch);
                }
                return self.verify_leaf(&member.credential, &member.signature_key);
            }
        }
        // Not a member-sent frame at our current epoch: there is no live leaf to
        // bind the signer to, so refuse rather than trust a carried credential.
        Err(CryptoError::LeafIdentityMismatch)
    }
}

/// Enforce the leaf binding (SECURITY #1) on every leaf a staged commit
/// would SEAT or ROTATE, BEFORE it is merged: the committer's update-path leaf, every
/// added member's KeyPackage leaf, and every update-proposal leaf. These are exactly
/// the leaves a commit can introduce or change (a Remove seats no leaf; an external
/// join's new leaf rides the update path). Returns
/// [`CryptoError::LeafIdentityMismatch`] for the first offending leaf so the caller
/// rejects the commit and never merges it.
fn verify_staged_commit_bindings(staged: &StagedCommit) -> Result<(), CryptoError> {
    if let Some(leaf) = staged.update_path_leaf_node() {
        verify_leaf_binding(leaf.credential(), leaf.signature_key().as_slice())?;
    }
    for add in staged.add_proposals() {
        let leaf = add.add_proposal().key_package().leaf_node();
        verify_leaf_binding(leaf.credential(), leaf.signature_key().as_slice())?;
    }
    for update in staged.update_proposals() {
        let leaf = update.update_proposal().leaf_node();
        verify_leaf_binding(leaf.credential(), leaf.signature_key().as_slice())?;
    }
    Ok(())
}

#[cfg(test)]
impl SpaceGroup {
    /// TEST-ONLY: stage a self-update whose update path REPLACES our leaf's
    /// credential with `credential` (signed by `new_signer`), as a modified client
    /// could, and return the commit bytes. Our own state keeps the commit pending.
    pub(crate) fn credential_swap_commit_for_test(
        &mut self,
        old_signer: &DeviceSigner,
        new_signer: &DeviceSigner,
        credential: &DeviceCredential,
    ) -> Result<Vec<u8>, CryptoError> {
        let bundle = self
            .group
            .self_update_with_new_signer(
                &self.provider,
                old_signer,
                openmls::prelude::NewSignerBundle {
                    signer: new_signer,
                    credential_with_key: credential_with_key(new_signer, credential)?,
                },
                LeafNodeParameters::default(),
            )
            .map_err(CryptoError::mls)?;
        bundle
            .into_messages()
            .0
            .tls_serialize_detached()
            .map_err(CryptoError::mls)
    }

    /// TEST-ONLY: add a member and merge the commit WITHOUT the #1 leaf-identity
    /// binding gate, simulating a MODIFIED/malicious client that seats a leaf whose
    /// credential != signature_key (an impersonating leaf). Mirrors
    /// [`Self::add_member`] minus the binding check, then merges as the uncontested
    /// committer, returning the broadcastable commit bytes so a test can show an
    /// honest peer REJECTING it via [`verify_staged_commit_bindings`].
    pub(crate) fn add_member_unchecked_for_test(
        &mut self,
        signer: &DeviceSigner,
        key_package_bytes: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let key_package = match MlsMessageIn::tls_deserialize_exact(key_package_bytes)
            .map_err(CryptoError::mls)?
            .extract()
        {
            MlsMessageBodyIn::KeyPackage(kp) => kp
                .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(CryptoError::mls)?,
            _ => return Err(CryptoError::Mls("expected a KeyPackage message".into())),
        };
        let (commit, _welcome, _group_info) = self
            .group
            .add_members(&self.provider, signer, core::slice::from_ref(&key_package))
            .map_err(CryptoError::mls)?;
        self.group
            .merge_pending_commit(&self.provider)
            .map_err(CryptoError::mls)?;
        commit.tls_serialize_detached().map_err(CryptoError::mls)
    }
}

// Group creation (`SpaceGroup::create`) sends handshakes as plaintext
// (`PURE_PLAINTEXT`) so the ordering layer can read Commit epochs and detect
// concurrent commits; application messages are always encrypted regardless.
// `use_ratchet_tree_extension` lets joiners rebuild the tree from the Welcome alone.
// TODO(privacy): production may prefer encrypted handshakes once the ordering layer
// carries epoch metadata out of band. Note this makes the space context (above)
// visible to every holder of the space's gossip topic key, like the roster.

/// The MLS extension type that carries a space's CONTEXT in its group context: the
/// encoded `SpaceContext` (metadata, invite keys, approvals), opaque to this crate.
/// Every member agrees on it per epoch, it changes only by commit, and a joiner
/// receives it inside its Welcome. An application-private value (RFC 9420 §17.3).
pub const SPACE_CONTEXT_EXTENSION: u16 = 0xF0A1;

/// How long the previous epoch's keys stay after the epoch changed, in
/// milliseconds of the device's own clock (docs/sync-model.md D1). One past
/// epoch, in memory only, covers the common race: a message and the next
/// commit crossing on the network.
pub const PAST_EPOCH_KEEP_MS: u64 = 10 * 60 * 1000;

/// The group as it was in the epoch before the current one (D1).
pub(crate) struct PreviousEpoch {
    pub(crate) epoch: u64,
    /// That epoch's space context extension, if it had one.
    context: Option<Vec<u8>>,
    /// [`roster_keys`] of that epoch.
    roster: BTreeSet<Vec<u8>>,
    /// The accounts seated in that epoch (verified, as the roster saw them).
    members: Vec<IdentityId>,
    /// The OpenMLS storage entries as that epoch ended.
    values: HashMap<Vec<u8>, Vec<u8>>,
    /// The group revived from `values`, once a message of that epoch needed it
    /// (from then on it is the copy that advances, as messages are read).
    revived: Option<(MlsGroup, HarmonyProvider)>,
}

impl PreviousEpoch {
    /// The group of that epoch, revived from the kept entries on first use.
    /// `None` if they do not revive.
    fn group(&mut self, group_id: &GroupId) -> Option<(&mut MlsGroup, &HarmonyProvider)> {
        if self.revived.is_none() {
            let provider = HarmonyProvider::default();
            {
                let mut storage = provider.storage().values.write().ok()?;
                *storage = std::mem::take(&mut self.values);
            }
            let group = MlsGroup::load(provider.storage(), group_id).ok()??;
            self.revived = Some((group, provider));
        }
        self.revived.as_mut().map(|(g, p)| (g, &*p))
    }

    /// The OpenMLS storage entries of that epoch as they are now (the kept
    /// copy, or the revived group's if a message needed it), in key order.
    pub(crate) fn state_entries(&self) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut entries: Vec<(Vec<u8>, Vec<u8>)> = match &self.revived {
            Some((_, provider)) => {
                let values = provider.storage().values.read().ok()?;
                values.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
            }
            None => self
                .values
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        };
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        Some(entries)
    }
}

/// The set of a group's leaf signature keys: two epochs' rosters differ
/// exactly when these do.
fn roster_keys(group: &MlsGroup) -> BTreeSet<Vec<u8>> {
    group.members().map(|m| m.signature_key).collect()
}

/// The leaf capabilities every device advertises: the defaults plus
/// [`SPACE_CONTEXT_EXTENSION`], which a group-context extension requires of
/// every member (RFC 9420 §12.1.7).
fn leaf_capabilities() -> Capabilities {
    Capabilities::builder()
        .extensions(vec![ExtensionType::Unknown(SPACE_CONTEXT_EXTENSION)])
        .build()
}

/// A group-context extension set holding `context`, plus the required-capabilities
/// extension that names [`SPACE_CONTEXT_EXTENSION`] (OpenMLS refuses a group-context
/// extension no required capability lists, and the requirement keeps a device
/// that cannot carry the context out of the group).
fn context_extensions(context: &[u8]) -> Result<Extensions<GroupContext>, CryptoError> {
    Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[ExtensionType::Unknown(SPACE_CONTEXT_EXTENSION)],
            &[],
            &[],
        )),
        Extension::Unknown(SPACE_CONTEXT_EXTENSION, UnknownExtension(context.to_vec())),
    ])
    .map_err(CryptoError::mls)
}

/// Join config, matching [`create_config`].
fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build()
}

#[cfg(test)]
mod verified_cache_tests {
    use super::*;

    fn device(n: u8) -> VerifiedDevice {
        let device_key =
            SignatureKey::from_bytes(&[n; harmony_core_types::SIGNATURE_KEY_LEN]).unwrap();
        VerifiedDevice {
            identity: IdentityId([n; 32]),
            device_id: harmony_account::device_id(&device_key),
            device_key,
            root_seq: 0,
            label: String::new(),
        }
    }

    #[test]
    fn a_hit_needs_both_the_credential_and_the_signature_key() {
        let mut cache = VerifiedCache::default();
        cache.insert(b"cred-a", b"key-1", device(1));
        assert_eq!(cache.get(b"cred-a", b"key-1"), Some(&device(1)));
        // The same credential under another key (an impersonating leaf), or
        // another credential under the same key, was never verified.
        assert_eq!(cache.get(b"cred-a", b"key-2"), None);
        assert_eq!(cache.get(b"cred-b", b"key-1"), None);
    }

    #[test]
    fn len_counts_entries_once_and_a_full_cache_starts_over() {
        let mut cache = VerifiedCache::default();
        cache.insert(b"cred-a", b"key-1", device(1));
        cache.insert(b"cred-a", b"key-1", device(1));
        cache.insert(b"cred-b", b"key-1", device(2));
        assert_eq!(cache.len, 2);

        cache.len = MAX_VERIFIED_CACHE;
        cache.insert(b"cred-c", b"key-3", device(3));
        assert_eq!(cache.len, 1);
        assert_eq!(cache.get(b"cred-a", b"key-1"), None);
        assert_eq!(cache.get(b"cred-c", b"key-3"), Some(&device(3)));
    }

    #[test]
    fn retain_live_keeps_only_the_current_pairs() {
        let mut cache = VerifiedCache::default();
        cache.insert(b"cred-a", b"key-1", device(1));
        cache.insert(b"cred-b", b"key-1", device(2));
        cache.insert(b"cred-c", b"key-2", device(3));
        let mut live: HashMap<&[u8], HashSet<&[u8]>> = HashMap::new();
        live.entry(b"key-1".as_slice())
            .or_default()
            .insert(b"cred-b".as_slice());
        // A live credential under another key is not a live pair.
        live.entry(b"key-3".as_slice())
            .or_default()
            .insert(b"cred-c".as_slice());
        cache.retain_live(&live);
        assert_eq!(cache.len, 1);
        assert_eq!(cache.get(b"cred-b", b"key-1"), Some(&device(2)));
        assert_eq!(cache.get(b"cred-a", b"key-1"), None);
        assert_eq!(cache.get(b"cred-c", b"key-2"), None);
    }

    #[test]
    fn the_cap_is_far_above_a_large_roster() {
        // A roster with more leaves than the cap would empty the cache on every
        // walk; keep the cap well past any space size the rest of the design
        // could carry.
        const { assert!(MAX_VERIFIED_CACHE >= 50_000) };
    }
}
