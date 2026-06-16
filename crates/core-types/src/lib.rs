//! Core domain types shared across the workspace.
//!
//! These are deliberately transport- and crypto-agnostic: they describe *what*
//! a message / channel / identity is, not how it is encrypted or moved. Keep
//! heavy dependencies (iroh, OpenMLS, ...) OUT of this crate.

use serde::{Deserialize, Serialize};

/// A stable public messaging identity: the bytes of a user's long-term Ed25519
/// signing key.
///
/// NOTE: distinct from the passkey used to unlock the local keystore. The
/// passkey only gates access to this key; it is not the key itself. See
/// `harmony-identity`.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IdentityId(pub [u8; 32]);

impl core::fmt::Debug for IdentityId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "IdentityId({})", hex_short(&self.0))
    }
}

/// A public channel everyone can join. Maps 1:1 to an MLS group (see CLAUDE.md).
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct ChannelId(pub String);

/// User-controlled display profile.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserProfile {
    pub identity: IdentityId,
    pub username: String,
    /// RGB hex, e.g. "#7C3AED". Validated at the engine/UI boundary.
    pub color: String,
}

/// A logical send time. We do NOT trust wall-clock ordering across peers:
/// `logical` (a Lamport timestamp from `harmony-ordering`) is the authority,
/// `wall_clock_ms` is for display only.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SendTime {
    pub logical: u64,
    pub wall_clock_ms: u64,
}

/// Application-level message content, before encryption.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Content {
    Text(String),
    // Roadmap: Markdown, custom Emoji, FileRef(blob hash), ... see README.
}

/// A message as it lives in the local log, after decryption.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Message {
    pub id: MessageId,
    pub channel: ChannelId,
    pub author: IdentityId,
    pub time: SendTime,
    pub content: Content,
}

/// Content-addressed message id (e.g. BLAKE3 of the canonical encoding).
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MessageId(pub [u8; 32]);

impl core::fmt::Debug for MessageId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MessageId({})", hex_short(&self.0))
    }
}

/// What an MLS *application* frame carries, once decrypted.
///
/// # The signed-record rail
/// Historically an app frame encrypted exactly a serialized [`Message`]. This
/// enum generalizes that: an app frame now carries one `AppPayload`, of which
/// chat is the first variant and self-verifying signed records (a
/// [`ProfileRecord`] today; emoji / status / claims later) are the rest. The
/// encrypted-and-framed wire form is owned by `harmony-engine` (which versions it
/// with a leading format byte so new variants can be added without breaking old
/// peers); this type is just the in-memory shape that gets (de)serialized.
///
/// The decrypted [`MessageLog`] storage stays [`Message`] — only chat is logged;
/// a [`ProfileRecord`] updates the profile cache instead.
///
/// [`MessageLog`]: ../harmony_store/trait.MessageLog.html
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum AppPayload {
    /// A chat message (the existing path): logged and surfaced to the UI.
    Chat(Message),
    /// A self-verifying profile announcement (last-writer-wins, signed by the
    /// announcing identity). Updates the profile cache; never logged as chat.
    Profile(ProfileRecord),
}

/// A signed, self-verifying announcement of one identity's display profile.
///
/// This is the first record type on the general signed-record rail: a member
/// announces their OWN profile (the [`identity`](Self::identity) MUST equal the
/// MLS-authenticated sender of the frame that carried it), the record is signed
/// with that identity's long-term Ed25519 key over a canonical encoding of every
/// field except the signature, and verification needs only the public
/// [`IdentityId`] — so a record is verifiable out of band, not just inside the
/// channel it arrived on. Newer records supersede older ones by
/// [`version`](Self::version) (author-incremented, last-writer-wins).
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
    /// Detached Ed25519 signature over [`Self::signing_bytes`].
    #[serde(with = "sig64")]
    pub signature: [u8; 64],
}

impl ProfileRecord {
    /// The canonical, deterministic bytes that are signed and verified: every
    /// field EXCEPT the signature, length-prefixed so no two distinct records can
    /// ever collide on the same byte string. Every peer encodes these identically,
    /// so a record signed on one machine verifies on every other and out of band.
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
        out
    }
}

/// Append a length-prefixed (`u64` LE length, then UTF-8 bytes) string to `out`,
/// so concatenated strings are unambiguous in the canonical signing encoding.
fn push_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Serde glue for the 64-byte detached signature. `serde` only derives array
/// impls up to length 32, so a `[u8; 64]` field needs a hand-written codec. We
/// (de)serialize it as a byte string, which postcard (our wire/disk format)
/// encodes compactly as a length-prefixed blob and round-trips exactly; a
/// sequence form (e.g. JSON arrays) is also accepted on the way in.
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

fn hex_short(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(9);
    for b in bytes.iter().take(4) {
        s.push_str(&format!("{b:02x}"));
    }
    s.push('\u{2026}'); // ellipsis
    s
}
