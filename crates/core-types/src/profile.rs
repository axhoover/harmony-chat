//! Signed, self-verifying profile records, avatar references, and field caps.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::IdentityId;

/// Allowed output encodings for a normalized avatar image. The runner re-encodes
/// every uploaded image to one of these before serving it as a blob; upper layers
/// treat the choice opaquely.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum AvatarMime {
    Png,
    Webp,
}

impl AvatarMime {
    /// Stable 1-byte tag used inside [`ProfileRecord::signing_bytes`]. These values
    /// are part of the signing input and MUST NEVER be renumbered.
    pub fn signing_tag(self) -> u8 {
        match self {
            AvatarMime::Png => 0,
            AvatarMime::Webp => 1,
        }
    }

    /// The IANA media type string (for display / content-type hints).
    pub fn media_type(self) -> &'static str {
        match self {
            AvatarMime::Png => "image/png",
            AvatarMime::Webp => "image/webp",
        }
    }
}

/// A content-addressed reference to an avatar image. This is the ONLY avatar
/// artifact that ever propagates (in a [`ProfileRecord`], gossip, store-and-forward,
/// or the ALPN profile response): it names the bytes without carrying them. The
/// bytes themselves move only via an explicit, on-demand blob fetch keyed by
/// [`hash`](Self::hash). Putting avatar bytes onto any propagation path is a bug.
///
/// `hash` is the BLAKE3 of the NORMALIZED avatar bytes; `size` is their exact
/// length in bytes (a fetch MUST reject a mismatch before buffering); `mime` is
/// the normalized encoding.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AvatarRef {
    /// BLAKE3 hash of the normalized avatar bytes — the content address.
    pub hash: [u8; 32],
    /// Exact byte length of the normalized avatar bytes.
    pub size: u32,
    /// Encoding of the normalized bytes.
    pub mime: AvatarMime,
}

/// `display_name` upper bound, counted in Unicode scalar values (`chars().count()`).
pub const DISPLAY_NAME_MAX_SCALARS: usize = 64;
/// `display_name` upper bound in UTF-8 bytes (bounds wire/signing-input size; the
/// scalar cap is the real product limit).
pub const DISPLAY_NAME_MAX_BYTES: usize = 256;
/// `status` upper bound, counted in Unicode scalar values.
pub const STATUS_MAX_SCALARS: usize = 140;
/// `status` upper bound in UTF-8 bytes.
pub const STATUS_MAX_BYTES: usize = 560;
/// Hard cap on a normalized avatar's byte length. An [`AvatarRef`] whose `size`
/// exceeds this is rejected at ingest, BEFORE any blob fetch (defense against
/// decompression / oversize abuse).
pub const MAX_AVATAR_BYTES: u32 = 256 * 1024;
/// Target square dimension (px) the runner downscales avatars to before encoding.
pub const AVATAR_TARGET_DIM: u32 = 256;

/// Typed reasons a profile's fields fail validation, its colour is malformed, its
/// avatar is oversized, or its signature does not verify. Pure and panic-free; no
/// path here ever constructs an invalid [`ProfileRecord`].
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ProfileError {
    #[error("display name must be 1..=64 Unicode scalar values")]
    DisplayNameLength,
    #[error("display name exceeds 256 UTF-8 bytes")]
    DisplayNameBytes,
    #[error("display name is empty after trimming surrounding whitespace")]
    DisplayNameEmpty,
    #[error("status exceeds 140 Unicode scalar values")]
    StatusLength,
    #[error("status exceeds 560 UTF-8 bytes")]
    StatusBytes,
    #[error("a profile field contains a control character")]
    ControlChar,
    #[error("colour is not a #rrggbb hex string")]
    InvalidColor,
    #[error("avatar exceeds the 256 KiB cap")]
    AvatarTooLarge,
    #[error("profile signature did not verify")]
    BadSignature,
    #[error("profile identity is not a valid Ed25519 verifying key")]
    BadVerifyingKey,
}

/// Validate the two free-text profile fields against the documented caps. Counts
/// are by Unicode scalar value; the byte ceilings only bound wire/signing size.
/// Interior control characters are rejected in both fields. Pure; the first
/// violation wins. See [`DISPLAY_NAME_MAX_SCALARS`] etc. for the caps.
pub fn validate_profile_fields(display_name: &str, status: &str) -> Result<(), ProfileError> {
    if display_name.trim().is_empty() {
        return Err(ProfileError::DisplayNameEmpty);
    }
    let name_scalars = display_name.chars().count();
    if name_scalars == 0 || name_scalars > DISPLAY_NAME_MAX_SCALARS {
        return Err(ProfileError::DisplayNameLength);
    }
    if display_name.len() > DISPLAY_NAME_MAX_BYTES {
        return Err(ProfileError::DisplayNameBytes);
    }
    if display_name.chars().any(char::is_control) {
        return Err(ProfileError::ControlChar);
    }
    if status.chars().count() > STATUS_MAX_SCALARS {
        return Err(ProfileError::StatusLength);
    }
    if status.len() > STATUS_MAX_BYTES {
        return Err(ProfileError::StatusBytes);
    }
    if status.chars().any(char::is_control) {
        return Err(ProfileError::ControlChar);
    }
    Ok(())
}

/// Whether `color` is a `#rrggbb` hex string (the canonical accent-colour form).
pub fn is_valid_hex_color(color: &str) -> bool {
    let bytes = color.as_bytes();
    bytes.len() == 7 && bytes[0] == b'#' && bytes[1..].iter().all(u8::is_ascii_hexdigit)
}

/// A signed, self-verifying announcement of one identity's display profile.
///
/// A member announces their OWN profile (the [`identity`](Self::identity) MUST equal
/// the MLS-authenticated sender of the frame that carried it), the record is signed
/// with that identity's long-term Ed25519 key over a canonical encoding of every
/// field except the signature, and verification needs only the public [`IdentityId`]
/// — so a record is verifiable out of band, not just inside the channel it arrived
/// on. Newer records supersede older ones by [`version`](Self::version)
/// (author-incremented, last-writer-wins).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRecord {
    /// Whose profile this is. MUST equal the MLS-authenticated sender; the public
    /// key that verifies [`signature`](Self::signature).
    pub identity: IdentityId,
    /// Author-incremented sequence number. Last-writer-wins: a record is accepted
    /// only if its version is strictly greater than the cached one.
    pub version: u64,
    /// Human display name.
    pub display_name: String,
    /// Accent colour as `#rrggbb` hex. Validated at the engine/UI boundary.
    pub color: String,
    /// Short free-text status (may be empty).
    pub status: String,
    /// Wall-clock millis the author stamped; a DISPLAY tiebreak only, never an
    /// ordering authority (versions order records).
    pub updated_ms: u64,
    /// Reference to the author's avatar image, if any. Carries the content hash /
    /// size / mime — NEVER the bytes (see [`AvatarRef`]). `None` means no avatar.
    pub avatar: Option<AvatarRef>,
    /// Detached Ed25519 signature over [`Self::signing_bytes`].
    #[serde(with = "sig64")]
    pub signature: [u8; 64],
}

impl ProfileRecord {
    /// The canonical, deterministic bytes that are signed and verified: every
    /// field EXCEPT the signature, length-prefixed so no two distinct records can
    /// ever collide on the same byte string. Every peer encodes these identically,
    /// so a record signed on one machine verifies on every other and out of band.
    ///
    /// # Cross-protocol domain separation (DEFERRED.md #25)
    /// The SAME long-term Ed25519 key signs THREE things — a profile record (these
    /// bytes), an attestation challenge, and MLS `SignContent` — so a profile
    /// signature must never be confusable with an MLS or attestation signature made
    /// by the same key. Separation is anchored at OFFSET 0 by the fixed ASCII prefix
    /// `b"harmony-profile-record:v1"`, which makes the three signing spaces disjoint:
    /// - **vs MLS (RFC 9420 §5.1.2):** MLS signs `tls_serialize(SignContent { label,
    ///   content })` where `label = "MLS 1.0 " + Label` (openmls 0.8.1
    ///   `LABEL_PREFIX = "MLS 1.0 "`, the same constant the attestation crate's
    ///   `ATTEST_DOMAIN` doc cites). Every MLS-signed byte string therefore begins
    ///   with a short TLS/QUIC varint length prefix (`<= 0x3F` for openmls's short
    ///   labels) immediately followed by the literal `"MLS 1.0 "`. This output begins
    ///   with `0x68` (`'h'`) and the raw string `"harmony-profile-record:v1"` — no
    ///   length prefix, no `"MLS 1.0 "` — so no MLS `SignContent` serialization can
    ///   ever equal it (their first bytes already differ: `0x68 > 0x3F`).
    /// - **vs attestation:** the attestation domain is `b"harmony-endpoint-attestation
    ///   -v1"` (also a raw concatenation at offset 0); it is a distinct ASCII string
    ///   and neither domain is a prefix of the other.
    ///
    /// This is the PROOF half of #25. The hand-rolled prefix is retained rather than
    /// migrated to a more explicit scheme because changing this signing input would
    /// invalidate every existing signature across versions (a cross-version break) —
    /// so any such migration is deferred to the next `ProfileRecord` version bump,
    /// where the format breaks anyway. The `profile_signing_domain_separation` test
    /// pins the load-bearing prefixes.
    pub fn signing_bytes(&self) -> Vec<u8> {
        // Domain separator first, then fixed-width numerics and length-prefixed
        // strings. Mirrors the engine's content-addressing discipline.
        let mut out = Vec::with_capacity(64 + self.display_name.len() + self.color.len());
        out.extend_from_slice(b"harmony-profile-record:v1");
        out.extend_from_slice(&self.identity.0);
        out.extend_from_slice(&self.version.to_le_bytes());
        push_str(&mut out, &self.display_name);
        push_str(&mut out, &self.color);
        push_str(&mut out, &self.status);
        out.extend_from_slice(&self.updated_ms.to_le_bytes());
        // The avatar is appended ONLY when present, with a 1-byte present-marker
        // then its fixed-width fields. A record with `avatar: None` therefore
        // produces byte-identical signing input to a record that predates avatars,
        // so its existing signature stays valid (no format break). The marker plus
        // the length-delimited fields above make every distinct record map to a
        // distinct byte string (no `None`/`Some` collision).
        if let Some(avatar) = &self.avatar {
            out.push(1);
            out.extend_from_slice(&avatar.hash);
            out.extend_from_slice(&avatar.size.to_le_bytes());
            out.push(avatar.mime.signing_tag());
        }
        out
    }

    /// Validate every author-controlled field against the documented caps: the
    /// free-text fields ([`validate_profile_fields`]), the `#rrggbb` colour, and
    /// the avatar size cap ([`MAX_AVATAR_BYTES`]). Pure; does NOT check the
    /// signature (see `harmony-identity::verify_profile`).
    pub fn validate(&self) -> Result<(), ProfileError> {
        validate_profile_fields(&self.display_name, &self.status)?;
        if !is_valid_hex_color(&self.color) {
            return Err(ProfileError::InvalidColor);
        }
        if let Some(avatar) = &self.avatar {
            if avatar.size > MAX_AVATAR_BYTES {
                return Err(ProfileError::AvatarTooLarge);
            }
        }
        Ok(())
    }
}

/// Append a length-prefixed (`u64` LE length, then UTF-8 bytes) string to `out`,
/// so concatenated strings are unambiguous in the canonical signing encoding.
fn push_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Serde glue for the 64-byte detached signature. `serde` only derives array impls
/// up to length 32, so a `[u8; 64]` field needs a hand-written codec. We
/// (de)serialize it as a byte string, which postcard (our wire/disk format) encodes
/// compactly as a length-prefixed blob and round-trips exactly; a sequence form
/// (e.g. JSON arrays) is also accepted on the way in.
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
