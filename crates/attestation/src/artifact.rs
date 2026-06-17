//! The opaque attestation artifact that crosses connection boundaries.

use serde::{Deserialize, Serialize};

use crate::error::AttestError;

/// A prover's attestation: its claimed identity plus a signature over the
/// domain-separated message (see [`crate::message::encode_message`]).
///
/// Note what is ABSENT: the `endpoint_id` and the `challenge` are NOT carried.
/// The verifier supplies its connection's authenticated `remote_id()` as the
/// endpoint id and its own fresh challenge when checking, then reconstructs the
/// signed message itself. This is what makes the binding sound: the prover cannot
/// substitute a convenient endpoint/challenge after the fact, and a captured
/// artifact replayed against a different connection or a fresh challenge fails.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation {
    /// The claimed long-term identity: the Ed25519 verifying-key bytes that must
    /// verify [`signature`](Self::signature).
    pub identity_id: [u8; 32],
    /// Detached Ed25519 signature over `ATTEST_DOMAIN || endpoint_id || challenge`.
    #[serde(with = "sig64")]
    pub signature: [u8; 64],
}

impl Attestation {
    /// Serialize to opaque postcard bytes for transport across a connection.
    ///
    /// Serialization of this fixed-shape struct does not fail in practice; an
    /// (unexpected) failure maps to [`AttestError::MalformedArtifact`] rather than
    /// panicking, honoring the no-`unwrap`/`panic` rule.
    pub fn to_bytes(&self) -> Result<Vec<u8>, AttestError> {
        postcard::to_allocvec(self).map_err(|_| AttestError::MalformedArtifact)
    }

    /// Decode an attestation from opaque postcard bytes received over a
    /// connection. Malformed/truncated input -> [`AttestError::MalformedArtifact`]
    /// (never a panic).
    pub fn from_bytes(bytes: &[u8]) -> Result<Attestation, AttestError> {
        postcard::from_bytes(bytes).map_err(|_| AttestError::MalformedArtifact)
    }
}

/// Serde glue for the 64-byte detached signature. `serde` only derives array
/// impls up to length 32, so a `[u8; 64]` field needs a hand-written codec. We
/// (de)serialize it as a byte string, which postcard encodes compactly as a
/// length-prefixed blob and round-trips exactly; a sequence form is also accepted
/// on the way in. Mirrors `harmony-core-types`' `sig64`.
mod sig64 {
    use core::fmt;
    use serde::de::{self, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(sig: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(sig)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        struct Sig64Visitor;

        impl<'de> Visitor<'de> for Sig64Visitor {
            type Value = [u8; 64];

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 64-byte Ed25519 signature")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<[u8; 64], E> {
                v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
            }

            fn visit_borrowed_bytes<E: de::Error>(self, v: &'de [u8]) -> Result<[u8; 64], E> {
                self.visit_bytes(v)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<[u8; 64], A::Error> {
                let mut bytes = [0u8; 64];
                for (i, slot) in bytes.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &self))?;
                }
                Ok(bytes)
            }
        }

        d.deserialize_bytes(Sig64Visitor)
    }
}
