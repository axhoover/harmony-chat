//! The account model of identity v2 (`docs/identity.md`): pure, sans-io, no
//! secret storage.
//!
//! * An **account** is an [`AccountLog`]: an inception event and zero or more
//!   rotations. `IdentityId` is the hash of the inception. Each event commits to
//!   the NEXT root key (pre-rotation), which exists only as the recovery phrase,
//!   so the current root alone cannot rotate the account.
//! * A **device** has its own Ed25519 key, certified by the current root in a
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

mod device;
mod error;
mod keys;
mod log;
mod record;
mod recovery;
mod verify;

pub use crate::device::{
    CertBody, DeviceCert, DeviceCredential, DeviceRevocation, RevocationBody, VerifiedDevice,
};
pub use crate::error::AccountError;
pub use crate::keys::{device_id, RootKey};
pub use crate::log::{AccountLog, ForkChoice, Inception, Rotation, RotationBody};
pub use crate::record::{AccountRecord, AccountState, DeviceStatus, MergeOutcome};
pub use crate::recovery::RecoverySeed;
pub use crate::verify::{safety_code, SAFETY_CODE_GROUPS};
pub use ed25519_dalek;

/// Most live devices one account may have.
pub const MAX_LIVE_DEVICES: usize = 16;
/// Most revocations one account record may carry (recovery clears them all).
pub const MAX_REVOCATIONS: usize = 256;
/// Most rotations (recoveries) one account log may carry.
pub const MAX_ROTATIONS: usize = 64;
/// Device label cap, in bytes.
pub const MAX_LABEL_BYTES: usize = 64;
/// Encoded credential cap. Ed25519 credentials are ~300 B; the cap leaves room
/// for ML-DSA roots (#107) and a long rotation chain.
pub const MAX_CREDENTIAL_BYTES: usize = 64 * 1024;
/// Encoded account record cap.
pub const MAX_RECORD_BYTES: usize = 128 * 1024;

#[cfg(test)]
mod tests;
