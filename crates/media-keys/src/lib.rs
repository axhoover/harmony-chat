//! `harmony-media-keys` — the bridge from the MLS group key schedule (message
//! plane) to the SFrame media key store (media plane).
//!
//! This is the ONLY crate that touches BOTH `harmony-crypto` (which owns OpenMLS)
//! and `harmony-media-sframe` (which owns the SFrame AEAD). It keeps each side
//! ignorant of the other:
//! - `harmony-crypto` exposes only a GENERIC MLS exporter (RFC 9420 §8.5) and
//!   membership indices as opaque values — it names no SFrame label, KID, or suite.
//! - `harmony-media-sframe` consumes an opaque `base_key` behind
//!   [`BaseKeyProvider`] — it never depends on OpenMLS.
//! - The single SFrame-specific string ([`SFRAME_BASE_KEY_LABEL`]) and the §5.2 KID
//!   structure live HERE.
//!
//! # What it provides
//! - [`EpochExporter`] + [`MlsEpochExporter`]: the injectable exporter seam over a
//!   live [`harmony_crypto::ChannelGroup`].
//! - [`derive_base_key`]: RFC 9605 §5.2 `base_key = MLS-Exporter("SFrame 1.0 Base
//!   Key", "", AEAD.Nk)`.
//! - The §5.2 KID codec: [`s_bits_for`], [`encode_kid`], [`decode_kid`], [`mls_kid`].
//! - [`MlsBaseKeyProvider`]: a cached, one-`base_key`-per-epoch [`BaseKeyProvider`]
//!   with a nonce-safety insert guard and §5.2 reorder-window eviction.
//!
//! # Nonce-safety invariant (CTR reset ⇒ fresh key per epoch)
//! `harmony-media-sframe`'s encryptor resets its CTR to `0` for each `(epoch, kid)`.
//! That is safe ONLY because each fresh MLS epoch yields a fresh exporter secret ⇒
//! a fresh `base_key` ⇒ a fresh `sframe_key`, so `CTR = 0` never recurs under a key
//! that has already used it (GCM nonce reuse is catastrophic for authenticity —
//! Böck et al., WOOT 2016, <https://eprint.iacr.org/2016/475>). THIS crate enforces
//! the PASSIVE half: [`MlsBaseKeyProvider::insert_epoch`] refuses to redefine an
//! epoch's `base_key`. The ACTIVE half — forcing an MLS epoch advance on any process
//! restart / reconnect / state reload BEFORE sending media — is a RUNNER
//! responsibility (see DEFERRED.md), not implemented here.
//!
//! # Discipline
//! `#![forbid(unsafe_code)]` + the panic-family denies; no async, no network. Secret
//! material is [`zeroize::Zeroizing`] end to end.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod error;
mod exporter;
mod kid;
mod provider;

#[cfg(test)]
mod tests;

pub use error::{ExportError, MediaKeysError};
pub use exporter::{derive_base_key, EpochExporter, MlsEpochExporter, SFRAME_BASE_KEY_LABEL};
pub use kid::{decode_kid, encode_kid, mls_kid, s_bits_for};
pub use provider::MlsBaseKeyProvider;

// Re-exported so downstream code can name the bridged surface without depending on
// `harmony-media-sframe` / `harmony-media-core` directly.
pub use harmony_media_core::{FrameProtector, Kid};
pub use harmony_media_sframe::{BaseKeyProvider, CipherSuite, SframeProtector};
