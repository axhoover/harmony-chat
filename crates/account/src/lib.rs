//! The account model of identity v2 (`docs/identity.md`): pure, sans-io, no
//! secret storage.
//!
//! * An **account** is an [`AccountLog`]: an inception event and zero or more
//!   rotations. `IdentityId` is the hash of the inception. Each event commits to
//!   the NEXT root key (pre-rotation), which exists only as the recovery phrase,
//!   so the current root alone cannot rotate the account.
//! * A **device** has its own hybrid Ed25519 + ML-DSA-44 key (`harmony-sig`),
//!   certified by the current root in a
//!   [`DeviceCert`]. Its [`DeviceCredential`] (log + cert) is self-contained and
//!   is what an MLS leaf and a media attestation carry.
//! * A [`DeviceRevocation`] removes a device for good; a rotation retires every
//!   device certified under an earlier root.
//! * Peers cache an [`AccountState`] per account and merge every
//!   [`AccountRecord`] / credential they see into it. Merging is a pure function
//!   of the statements seen, so it converges in any delivery order.
//!
//! Secrets (root seeds, device seeds, the recovery phrase) live in
//! `harmony-identity`; this crate only takes a `&SigningKey` to sign with.

mod deletion;
mod device;
mod error;
pub mod invite;
mod keys;
mod log;
mod record;
mod recovery;
mod verify;

pub use crate::deletion::{DeletionNotice, MAX_DELETION_NOTICE_BYTES};
pub use crate::device::{
    CertBody, DeviceCert, DeviceCredential, DeviceRevocation, RevocationBody, VerifiedDevice,
};
pub use crate::error::AccountError;
pub use crate::keys::{device_id, RootKey};
pub use crate::log::{AccountLog, ForkChoice, Inception, Rotation, RotationBody};
pub use crate::record::{AccountRecord, AccountState, DeviceStatus, MergeOutcome};
pub use crate::recovery::RecoverySeed;
pub use crate::verify::{safety_code, SAFETY_CODE_GROUPS};
pub use harmony_sig;

/// Most live devices one account may have.
pub const MAX_LIVE_DEVICES: usize = 16;
/// Most revocations one account record may carry (recovery clears them all).
/// A hybrid-signed revocation is ~2.6 KB, so this bounds the record (see
/// [`MAX_RECORD_BYTES`]).
pub const MAX_REVOCATIONS: usize = 32;
/// Most rotations (recoveries) one account log may carry. Each is ~3.9 KB and
/// rides in every device credential, so the cap is kept low; a recovery is a
/// rare, deliberate act.
pub const MAX_ROTATIONS: usize = 16;
/// Device label cap, in bytes.
pub const MAX_LABEL_BYTES: usize = 64;
/// Encoded credential cap. A credential is ~7.8 KB with no rotation (hybrid
/// keys and signatures, DEFERRED.md #107) and ~70 KB at [`MAX_ROTATIONS`].
pub const MAX_CREDENTIAL_BYTES: usize = 80 * 1024;
/// Encoded account record cap: a full record ([`MAX_ROTATIONS`] rotations,
/// [`MAX_LIVE_DEVICES`] certificates, [`MAX_REVOCATIONS`] revocations, all with
/// maximal labels) is ~213 KB, and a record must still fit one gossip frame
/// (256 KiB) inside its MLS envelope.
pub const MAX_RECORD_BYTES: usize = 224 * 1024;

#[cfg(test)]
mod tests;
