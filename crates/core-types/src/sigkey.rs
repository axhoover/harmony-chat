//! The public half of a harmony signing key: the HYBRID Ed25519 + ML-DSA-44
//! key every device and account root signs with (`harmony-sig`, DEFERRED.md
//! #107, `docs/post-quantum.md`).
//!
//! This crate only carries the bytes (no crypto dependency): a [`SignatureKey`]
//! is `Ed25519 public key (32 B) ‖ ML-DSA-44 public key (1 312 B)`, and a
//! signature under it is `Ed25519 signature (64 B) ‖ ML-DSA-44 signature
//! (2 420 B)`. Signing and verification live in `harmony-sig`, which checks at
//! compile time that these lengths match its algorithms.

use core::fmt;

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::hex_short;

/// Length of the Ed25519 component of a [`SignatureKey`] (RFC 8032).
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// Length of the ML-DSA-44 component of a [`SignatureKey`] (FIPS 204, Table 2).
pub const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;
/// Length of an encoded [`SignatureKey`].
pub const SIGNATURE_KEY_LEN: usize = ED25519_PUBLIC_KEY_LEN + ML_DSA_44_PUBLIC_KEY_LEN;
/// Length of the Ed25519 component of a hybrid signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// Length of the ML-DSA-44 component of a hybrid signature (FIPS 204, Table 2).
pub const ML_DSA_44_SIGNATURE_LEN: usize = 2420;
/// Length of a hybrid signature made by the key a [`SignatureKey`] names.
pub const SIGNATURE_LEN: usize = ED25519_SIGNATURE_LEN + ML_DSA_44_SIGNATURE_LEN;

/// A hybrid Ed25519 + ML-DSA-44 public signature key, exactly
/// [`SIGNATURE_KEY_LEN`] bytes. The length is the only invariant this type
/// enforces; whether the bytes are a usable key is `harmony-sig`'s call at
/// verification time (a malformed key simply never verifies).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureKey(Box<[u8]>);

impl SignatureKey {
    /// Wrap `bytes`, or `None` if they are not exactly [`SIGNATURE_KEY_LEN`] long.
    pub fn from_bytes(bytes: &[u8]) -> Option<SignatureKey> {
        (bytes.len() == SIGNATURE_KEY_LEN).then(|| SignatureKey(bytes.into()))
    }

    /// Wrap an exactly-sized array (infallible).
    pub fn from_array(bytes: &[u8; SIGNATURE_KEY_LEN]) -> SignatureKey {
        SignatureKey(bytes.as_slice().into())
    }

    /// The encoded key (`Ed25519 ‖ ML-DSA-44`).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for SignatureKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SignatureKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignatureKey({})", hex_short(&self.0))
    }
}

impl Serialize for SignatureKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for SignatureKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<SignatureKey, D::Error> {
        struct KeyVisitor;

        impl<'de> Visitor<'de> for KeyVisitor {
            type Value = SignatureKey;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a {SIGNATURE_KEY_LEN}-byte hybrid signature key")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<SignatureKey, E> {
                SignatureKey::from_bytes(v).ok_or_else(|| E::invalid_length(v.len(), &self))
            }

            fn visit_borrowed_bytes<E: de::Error>(self, v: &'de [u8]) -> Result<SignatureKey, E> {
                self.visit_bytes(v)
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<SignatureKey, E> {
                self.visit_bytes(&v)
            }

            // Self-describing formats (the JSON keystore) encode bytes as a sequence.
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<SignatureKey, A::Error> {
                let mut bytes = Vec::with_capacity(SIGNATURE_KEY_LEN);
                while let Some(b) = seq.next_element::<u8>()? {
                    if bytes.len() == SIGNATURE_KEY_LEN {
                        return Err(de::Error::invalid_length(bytes.len() + 1, &self));
                    }
                    bytes.push(b);
                }
                SignatureKey::from_bytes(&bytes)
                    .ok_or_else(|| de::Error::invalid_length(bytes.len(), &self))
            }
        }

        d.deserialize_bytes(KeyVisitor)
    }
}
