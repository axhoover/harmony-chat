//! The crypto seam — the ONLY crypto in this milestone, and it is injected.
//!
//! `media-core` never does real cryptography. It frames and routes already-AEAD
//! ciphertext produced by a [`FrameProtector`], whose real implementation (SFrame,
//! RFC 9605, keyed from the MLS exporter secret) is a later milestone. Here it is a
//! trait so the engine can be exercised end-to-end against a deterministic fake.
//!
//! # What is and is not authenticated
//! `protect` runs over the WHOLE encoded media frame BEFORE fragmentation; only that
//! AEAD output is authenticated. The 12-byte fragmentation header ([`crate::wire`])
//! is NOT covered by it, so any tampering with a fragment makes reassembly produce
//! ciphertext that fails `unprotect` and the frame is dropped. Header-level tampering
//! by a relaying peer is therefore a LIVENESS attack only — already out of the
//! project threat model (suppression/reordering == liveness). The transport (iroh
//! QUIC) encrypts the header hop-by-hop on the wire. See CLAUDE.md / DEFERRED.md.

use crate::{error::ProtectError, Kid};

/// Authenticated encryption of a whole media frame, keyed by `(epoch, kid)`.
///
/// `kid` is the SFrame key id. On send it is the local sender's key id; on receive
/// it is the *sender's* key id (looked up from the roster). The real KID ↔
/// `(sender, epoch)` mapping is deferred — this milestone treats `kid` as opaque.
pub trait FrameProtector {
    /// AEAD-seal `plaintext` for `(epoch, kid)`. Returns the ciphertext (which the
    /// caller then fragments). Implementations must be deterministic given their
    /// key state so the engine stays testable.
    fn protect(&self, epoch: u64, kid: Kid, plaintext: &[u8]) -> Result<Vec<u8>, ProtectError>;

    /// AEAD-open `ciphertext` produced by `sender_kid` at `epoch`. Returns the
    /// recovered plaintext, or [`ProtectError`] on any authentication failure.
    fn unprotect(
        &self,
        epoch: u64,
        sender_kid: Kid,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, ProtectError>;
}
