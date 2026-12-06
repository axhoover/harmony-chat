//! `harmony-attestation` — a PURE, sans-io protocol binding a transport
//! `EndpointId` to a DEVICE of an account (identity v2, `docs/identity.md` §5.2).
//!
//! # The threat this closes
//! SFrame has no per-sender authentication (RFC 9605 §7.2). The media plane's
//! `unprotect` binding check therefore TRUSTS the `sender: IdentityId` handed to
//! `handle_media_inbound`. The only value the transport authenticates is the
//! connection's `EndpointId` — and that is a SEPARATE Ed25519 key from the
//! messaging `IdentityId` (the iroh endpoint key vs. the MLS credential). Nothing
//! binds the two, so a forged `sender` would defeat the media binding. This
//! protocol produces an AUTHENTICATED `EndpointId <-> IdentityId` binding that the
//! media plane consumes via [`VerifiedBindings`].
//!
//! # The construction (challenge-response with channel binding)
//! The prover signs, with its DEVICE key, the domain-separated message
//!
//! ```text
//! M = ATTEST_DOMAIN || endpoint_id (32) || challenge (32)
//! ```
//!
//! over its OWN transport `endpoint_id` and a fresh, verifier-chosen `challenge`.
//! The [`Attestation`] artifact carries `{ credential, signature }` — the
//! device's self-contained `DeviceCredential` (account log + root-signed device
//! cert) — NOT the endpoint or challenge. The verifier reconstructs `M` from its connection's
//! authenticated `remote_id()` and its own challenge and checks the signature with
//! [`verify`] (hybrid Ed25519 `verify_strict` AND ML-DSA-44, `harmony-sig`). This yields:
//! - **channel binding** — the endpoint id is the connection's authenticated
//!   `remote_id()`, so a peer cannot claim an identity for a connection whose
//!   transport key it does not control;
//! - **freshness / replay resistance** — the verifier-chosen challenge means a
//!   replayed attestation under a stale challenge fails;
//! - **possession** — the signature must verify under the credential's device
//!   key, and the credential must chain to the claimed account. Revocation is
//!   the caller's check (`AccountState::admit`), since a credential is
//!   self-contained but not fresh.
//!
//! # Cross-protocol domain separation
//! The device key is ALSO the MLS leaf signature key, so attestation messages are
//! domain-separated from MLS's signed-content space. [`ATTEST_DOMAIN`] contains no
//! occurrence of MLS's `"MLS 1.0 "` label prefix (verified against openmls 0.8.1),
//! and an attestation message is a raw, length-framing-free concatenation; an MLS
//! `SignContent` serialization can never equal a valid attestation message. See
//! [`message`] and the `cross_protocol_*` tests.
//!
//! # What lives where (and what is now LIVE)
//! This crate is PURE: no transport/iroh, no network, no clock, no real RNG on the
//! core path; `EndpointId` is an opaque `[u8; 32]`. The real [`AttestationSigner`]
//! is `harmony-identity`'s keystore impl (it can sign ONLY a domain-tagged
//! attestation — no general "sign arbitrary bytes" surface is added). The real
//! [`ChallengeSource`] and the wiring are the impure shell's job, and that wiring
//! is now LIVE on the MEDIA plane: `transport`'s `MediaProtocol` / `connect_media`
//! run the [`AttestationHandshake`] on each media connection over `MEDIA_ALPN`,
//! populate a live [`VerifiedBindings`], and the media receive path enforces the
//! RFC 9605 §7.2 sender↔KID binding against it — so attestation is the SOLE
//! sender-auth for every call. (A separate direct/datagram message-plane rail
//! remains deferred; see DEFERRED.md.)
//!
//! # Caveat
//! This is a standard challenge-response / channel-binding construction, but it is
//! bespoke and UNAUDITED — review before any real use.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod artifact;
mod bindings;
mod error;
mod handshake;
mod message;
mod seam;
mod verify;

#[cfg(test)]
mod tests;

pub use artifact::{Attestation, MAX_ARTIFACT_BYTES};
pub use bindings::{AttestedPeer, VerifiedBindings};
pub use error::AttestError;
pub use handshake::{AttestationHandshake, HandshakeOut};
/// The verified device an attestation proves (re-exported so callers need not
/// depend on `harmony-account` directly).
pub use harmony_account::VerifiedDevice;
pub use message::{encode_message, ATTEST_DOMAIN, CHALLENGE_LEN, ENDPOINT_ID_LEN, MESSAGE_LEN};
pub use seam::{AttestationSigner, ChallengeSource};
pub use verify::verify;
