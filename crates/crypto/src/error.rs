//! The crypto-boundary error type + the OpenMLS-error classifier.

use harmony_core_types::SpaceId;
use openmls::group::MlsGroupStateError;
use openmls::prelude::{ProcessMessageError, StageCommitError, ValidationError};
use thiserror::Error;

/// Errors surfaced at the crypto boundary.
///
/// A same-epoch collision against our OWN pending Commit is NOT an error: it is
/// returned as [`Incoming::Conflict`](crate::Incoming::Conflict) (with the foreign
/// wire bytes) so the resolver can tie-break. [`CryptoError::CommitConflict`] is
/// reserved for the remaining stale case — a Commit for the wrong/old epoch with
/// nothing of ours pending to contend it (e.g. a replay, or a Commit for an epoch we
/// already moved past) -> OpenMLS [`ValidationError::WrongEpoch`]. Never silently
/// dropped.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// We are not (or no longer) a member of this space, or the target of an
    /// operation is not a member.
    #[error("not a member of channel {0:?}")]
    NotAMember(SpaceId),
    /// A foreign commit changed the space context in a way the host's
    /// [`crate::ContextGuard`] refused; it was not merged.
    #[error("space context change refused: {0}")]
    ContextRefused(String),
    /// A stale / wrong-epoch Commit with no local pending Commit to contend it
    /// (a replay, or a Commit for an epoch we already passed). A *live*
    /// same-epoch collision against our own pending Commit is NOT this error —
    /// it is [`Incoming::Conflict`](crate::Incoming::Conflict). This crate leaves
    /// local group state intact and untouched either way.
    #[error("commit conflict: stale or wrong-epoch commit; resolution required")]
    CommitConflict,
    /// An application message could not be decrypted (bad ciphertext, missing
    /// epoch secrets, ...). Distinct from a commit conflict.
    #[error("decryption failed")]
    DecryptFailed,
    /// SECURITY (#1): a group leaf VIOLATES harmony's identity binding — its
    /// BasicCredential identity is not equal to its leaf signature key.
    ///
    /// harmony attributes every authenticated message/commit to the `IdentityId`
    /// read from the signer's BasicCredential bytes. That is only sound if a leaf's
    /// credential equals its signature key — which is what an honest client builds,
    /// but which OpenMLS does NOT enforce (it verifies a leaf's signature against
    /// the leaf's OWN signature key and checks only the credential's
    /// type/capabilities, never credential == signature_key). Without this check a
    /// modified client could be admitted with `credential = victim_identity` but
    /// `signature_key = attacker_key`, self-sign a valid leaf, and have every peer
    /// attribute its traffic to the victim (in-group impersonation of any identity).
    /// We REJECT any such leaf on receipt — on add, when a commit would seat/rotate
    /// it, and when joining a group from a Welcome — so this error means an
    /// impersonating leaf was detected and refused. See `wire::verify_leaf_binding`.
    #[error("leaf credential's device key does not match its signature key")]
    LeafIdentityMismatch,
    /// A leaf's credential is not a valid device credential (undecodable, bad
    /// account log, or a device certificate that does not verify / is retired).
    #[error("invalid leaf credential: {0}")]
    InvalidCredential(String),
    /// A Commit authored by OUR OWN leaf arrived for our current epoch while we no
    /// longer hold it staged (OpenMLS cannot process a member's own Commit: only the
    /// author's staged copy can be merged). It reaches us only via a replay (catch-up
    /// or a relayed echo) of a Commit we issued before losing its staged state, so it
    /// is a benign skip, never fatal, and the caller decides what it implies. Group
    /// state is untouched.
    #[error("commit was authored by this member and is no longer staged locally")]
    OwnCommit,
    /// Any other OpenMLS error, wrapped as a string so raw MLS types never
    /// leak across the boundary.
    #[error("mls error: {0}")]
    Mls(String),
    /// A signal-lane frame for an epoch we hold no signal key for (ahead of us, or
    /// older than the previous epoch). Benign: signals repeat, so callers ignore it.
    #[error("no signal key for epoch {0}")]
    SignalEpochUnknown(u64),
    /// A signal-lane frame that failed authentication or the sender rules (see
    /// `SpaceGroup::open_signal`).
    #[error("signal rejected: {0}")]
    SignalRejected(String),
    /// A direct seal that is malformed, fails authentication, or breaks the sender
    /// rules (see `SpaceGroup::open_direct`).
    #[error("direct seal rejected: {0}")]
    DirectRejected(String),
    /// A direct seal none of whose wraps opens with our leaf key: sealed to other
    /// devices, or to a key of ours a commit has since replaced. Benign.
    #[error("direct seal is not for this device")]
    DirectNotForUs,
}

impl CryptoError {
    pub(crate) fn mls(e: impl core::fmt::Display) -> Self {
        CryptoError::Mls(e.to_string())
    }
}

/// Map an OpenMLS processing error onto a typed [`CryptoError`].
///
/// The conflict mapping is the important one: a Commit for an epoch we have
/// already moved past is a stale commit that lost a concurrent race, so it maps
/// to [`CryptoError::CommitConflict`] rather than being dropped.
pub(crate) fn classify_process_error<S: core::fmt::Display>(
    e: ProcessMessageError<S>,
    space: &SpaceId,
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
            CryptoError::NotAMember(space.clone())
        }
        // Application ciphertext we cannot open (corrupt, or epoch secrets gone).
        // A benign skip, never fatal, so catch-up replay stays idempotent and a
        // behind peer that re-pulls from seq 0 can recover. (Our OWN application
        // frame replayed back is an `Ok(OwnPrivateMessage)` in OpenMLS 0.9 and is
        // mapped to the same skip in `SpaceGroup::process_incoming`.)
        ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(_))
        | ProcessMessageError::ValidationError(ValidationError::NoPastEpochData) => {
            CryptoError::DecryptFailed
        }
        // Our own Commit (it carries an UpdatePath) replayed back after we no longer
        // hold it staged: OpenMLS verified it as ours but cannot stage a path it
        // encrypted to the others. Same typed skip as before (DEFERRED.md #6c).
        ProcessMessageError::InvalidCommit(StageCommitError::OwnCommitMismatch) => {
            CryptoError::OwnCommit
        }
        other => CryptoError::mls(other),
    }
}
