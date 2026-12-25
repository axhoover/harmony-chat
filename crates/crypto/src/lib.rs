//! Group message encryption.
//!
//! A space == an MLS group (RFC 9420), implemented with [OpenMLS]. This crate
//! wraps group lifecycle (create / join / add / remove), application-message
//! encrypt/decrypt, and handshake (Commit / Welcome) handling behind a small
//! interface so the rest of the app never touches raw MLS types. Everything that
//! crosses the boundary is opaque, TLS-serialized bytes.
//!
//! KNOWN HARD PROBLEM (see CLAUDE.md / README): MLS requires every member to
//! apply Commits in the SAME order. With no central Delivery Service, concurrent
//! Commits collide and must be resolved. Resolution lives in `harmony-relay` and
//! `harmony-ordering`; THIS crate only DETECTS and SURFACES collisions rather than
//! silently papering over them. A same-epoch foreign Commit that collides with our
//! own pending Commit surfaces as [`Incoming::Conflict`] (carrying the foreign wire
//! bytes for the resolver); a stale / wrong-epoch Commit with nothing of ours
//! pending surfaces as [`CryptoError::CommitConflict`]. Either way we keep group
//! state intact and never guess a winner.
//!
//! The signer is CALLER-PROVIDED (a [`DeviceSigner`], built from the device key's
//! seed via [`signer_from_device`]) so this crate is testable in isolation.
//! Membership is bound to the harmony account by putting the device's
//! self-contained `DeviceCredential` in the MLS BasicCredential.
//!
//! Every MLS signature is a HYBRID Ed25519 + ML-DSA-44 signature
//! ([`mod@provider`]): OpenMLS has no hybrid scheme, so the suite's ML-DSA-44 code
//! point is verified by `harmony-sig` through [`HarmonyProvider`].
//!
//! Modules: [`mod@error`] (the boundary error + OpenMLS-error classifier),
//! [`mod@wire`] (identity/credential helpers), [`mod@group`] (the live
//! [`SpaceGroup`] + [`PendingMember`] + inbound-frame classification),
//! [`mod@state`] (persisting a group as per-entry changes), [`mod@signal`] (the
//! per-epoch signal lane for ephemeral state).
//!
//! [OpenMLS]: https://book.openmls.tech

use openmls::prelude::Ciphersuite;

mod bundle;
mod direct;
mod error;
mod group;
mod newcomer;
mod provider;
mod signal;
mod state;
mod wire;

pub use bundle::{OpenedBundle, BUNDLE_EXPORTER_LABEL, MAX_BUNDLE_BODY};
pub use direct::{open_carried_body, OpenedDirect, MAX_DIRECT_PAYLOAD, MAX_DIRECT_RECIPIENTS};
pub use error::CryptoError;
pub use group::{
    frame_meta, AddedLeaf, CommitChange, ContextGuard, FrameMeta, Incoming, PendingMember,
    SpaceGroup, PAST_EPOCH_KEEP_MS, SPACE_CONTEXT_EXTENSION,
};
pub use harmony_account::{DeviceCredential, VerifiedDevice};
pub use newcomer::{NEWCOMER_EXPORTER_LABEL, NEWCOMER_SEALED_LEN};
pub use provider::{DeviceSigner, HarmonyProvider, HybridCrypto};
pub use signal::{OpenedSignal, CARRIER_EXPORTER_LABEL, MAX_SIGNAL_BODY, SIGNAL_EXPORTER_LABEL};
pub use state::{StateDelta, StateEntries};
pub use wire::{device_in_key_package, signer_from_device};

/// The one ciphersuite every space uses:
/// `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44`
/// (draft-ietf-mls-pq-ciphersuites; OpenMLS's provisional code point `0x0052`).
///
/// - **KEM: X-Wing** (ML-KEM-768 + X25519, KEM id `0x647a`), so every KeyPackage,
///   UpdatePath and Welcome stays confidential unless BOTH ML-KEM-768 and X25519
///   are broken: the harvest-now, decrypt-later defence.
/// - **Signatures: hybrid Ed25519 + ML-DSA-44.** The suite names ML-DSA-44;
///   harmony's provider verifies that code point as the `harmony-sig` hybrid
///   ([`mod@provider`]), so a forgery needs BOTH Ed25519 and ML-DSA-44 broken.
/// - AEAD ChaCha20-Poly1305 (256-bit key), KDF HKDF-SHA-384.
///
/// See `docs/post-quantum.md`. Shared by group creation and the signer, so it
/// lives in the crate that owns the MLS constant.
pub(crate) const CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

#[cfg(test)]
mod tests;
