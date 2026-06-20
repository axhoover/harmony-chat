//! `harmony-media-sframe` — a PURE, hand-rolled implementation of SFrame
//! (RFC 9605) over RustCrypto primitives, plus a [`SframeProtector`] that drops
//! into `harmony-media-core` as a real [`FrameProtector`].
//!
//! This is the real crypto the media plane's `FakeProtector` stands in for. It is
//! the ONLY media-plane crate that does cryptography; `harmony-media-core` is
//! UNCHANGED and stays sans-io. The split mirrors the message plane: `media-core`
//! frames/routes opaque ciphertext, and the AEAD is injected behind a trait.
//!
//! # Discipline
//! - `#![forbid(unsafe_code)]` + the panic-family denies (no `unwrap`/`expect`/
//!   `panic!`/indexing).
//! - No network, no real clock, no randomness on the core path: AES-CTR starts at
//!   counter 0 and is fully deterministic. The encryptor owns the per-`(epoch, kid)`
//!   CTR (RFC 9605 §4.4.1) behind a `Mutex`; the decryptor takes the CTR from the
//!   header.
//! - Key material (`base_key`, derived `sframe_key`/`sframe_salt`) is zeroized on
//!   drop via [`zeroize`].
//!
//! # What's implemented
//! - All five RFC 9605 §4.5 cipher suites ([`CipherSuite`]); the protector default
//!   is `AES_128_GCM_SHA256_128` (0x0004).
//! - The RFC §4.4.2 HKDF key schedule, §4.4.3 nonce, §4.3 header codec, and both
//!   the GCM AEAD and the §4.5.1 AES-CTR+HMAC synthetic AEAD.
//! - Validated byte-for-byte against the RFC's Appendix C test vectors (see
//!   `src/test_vectors.rs`).
//!
//! # Design decisions (see CLAUDE.md)
//! - **Empty metadata / AAD.** The [`FrameProtector`] path passes empty SFrame
//!   `metadata`, so the AEAD AAD is exactly the SFrame header bytes.
//! - **Sender↔KID binding.** SFrame has no per-sender authentication (RFC §7.2);
//!   the transport authenticates the sender, so [`SframeProtector::unprotect`]
//!   requires the header's KID to equal the roster's expected `sender_kid` BEFORE
//!   any key use — blocking member A from stamping member B's KID.
//! - **`base_key` is injected** behind [`BaseKeyProvider`]; populating it from the
//!   MLS exporter secret is a later milestone (DEFERRED.md).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod aead;
mod error;
mod header;
mod protector;
mod replay;
mod schedule;
mod sframe;
mod suite;

#[cfg(test)]
mod test_vectors;
#[cfg(test)]
mod tests;

pub use error::SframeError;
pub use header::{decode_header, encode_header};
pub use protector::{BaseKeyProvider, InMemoryBaseKeys, SframeProtector};
pub use sframe::{sframe_decrypt, sframe_encrypt, SframeOpen};
pub use suite::CipherSuite;

// Re-exported from `harmony-media-core` so downstream code can name the integration
// surface without depending on media-core directly.
pub use harmony_media_core::{FrameProtector, Kid, ProtectError};
