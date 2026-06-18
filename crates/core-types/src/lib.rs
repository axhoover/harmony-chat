//! Core domain types shared across the workspace.
//!
//! These are deliberately transport- and crypto-agnostic: they describe *what*
//! a message / channel / identity is, not how it is encrypted or moved. Keep
//! heavy dependencies (iroh, OpenMLS, ...) OUT of this crate.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A stable public messaging identity: the bytes of a user's long-term Ed25519
/// signing key.
///
/// NOTE: distinct from the passkey used to unlock the local keystore. The
/// passkey only gates access to this key; it is not the key itself. See
/// `harmony-identity`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IdentityId(pub [u8; 32]);

impl core::fmt::Debug for IdentityId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "IdentityId({})", hex_short(&self.0))
    }
}

/// A public channel everyone can join. Maps 1:1 to an MLS group (see CLAUDE.md).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct ChannelId(pub String);

/// Maximum channel-name length, counted in Unicode scalar values (`chars()`), as
/// enforced by the UI when creating a channel. Keeps names readable in the rail
/// and the topbar; existing longer names (created before this cap) still load.
pub const MAX_CHANNEL_NAME_CHARS: usize = 30;

impl ChannelId {
    /// Validate a would-be channel name for creation: non-empty after trimming and
    /// at most [`MAX_CHANNEL_NAME_CHARS`] scalar values. Returns the trimmed name on
    /// success, or a human-readable reason. Length is by scalar (`chars().count()`),
    /// matching how the cap is described to the user.
    pub fn validate_name(name: &str) -> Result<String, String> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err("Enter a channel name".to_string());
        }
        let len = trimmed.chars().count();
        if len > MAX_CHANNEL_NAME_CHARS {
            return Err(format!(
                "Channel name is too long ({len}/{MAX_CHANNEL_NAME_CHARS} characters)"
            ));
        }
        Ok(trimmed.to_string())
    }
}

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
///
/// `Call` rides the SAME ordered, encrypted message rail as chat so call presence
/// propagates (online + store-and-forward) without a separate plane: each peer folds
/// the [`CallEvent`] stream to derive who is in a channel's call and to render the
/// grey "started a call" / "Call ended" status lines.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Content {
    Text(String),
    /// A file attachment: only this METADATA ([`FileRef`]) travels on the wire (and
    /// is logged); the bytes move out of band via an explicit, on-demand blob fetch
    /// keyed by [`FileRef::hash`] — exactly like an avatar (see [`AvatarRef`]).
    File(FileRef),
    /// A voice-call presence signal (the author joined or left the channel's call).
    /// MUST stay the LAST variant: the postcard variant index is part of the
    /// content-addressed [`MessageId`] and of stored rows, so `Text`=0 / `File`=1
    /// can never be renumbered.
    Call(CallEvent),
}

/// A voice-call presence transition, carried in a [`Content::Call`] message. The
/// author is the [`Message`] author, so "X started a call" needs no extra field.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum CallEvent {
    /// The author joined (or opened) the channel's call.
    Join,
    /// The author left the channel's call.
    Leave,
}

/// Maximum file size we will serve or fetch, in bytes (150 MiB). A guard against
/// oversize abuse; the propagation cost is unaffected because only the [`FileRef`]
/// metadata is ever broadcast. Fits a `u32`, so transport length checks are exact.
/// (Inline preview is gated separately and much smaller — large files download
/// rather than render; see the app's render threshold.)
pub const MAX_FILE_BYTES: u64 = 150 * 1024 * 1024;
/// Maximum file-name length in UTF-8 bytes (display + download hint only).
pub const MAX_FILE_NAME_BYTES: usize = 255;
/// Maximum declared MIME-type length in UTF-8 bytes.
pub const MAX_MIME_BYTES: usize = 127;

/// A content-addressed reference to a file attachment — the ONLY file artifact that
/// propagates (inside a [`Content::File`] chat message). It names the bytes without
/// carrying them; the bytes move only via an explicit blob fetch keyed by
/// [`hash`](Self::hash). Putting file bytes onto any propagation path is a bug, the
/// same invariant as [`AvatarRef`].
///
/// `hash` is the BLAKE3 of the file bytes (matches iroh-blobs' content hash);
/// `size` is their exact length (a fetch rejects a mismatch); `name` is the original
/// filename (display + download); `mime` is the IANA media type for rendering
/// (`image/*` and `video/*` render inline), or empty if unknown.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct FileRef {
    pub hash: [u8; 32],
    pub size: u64,
    pub name: String,
    pub mime: String,
}

impl FileRef {
    /// Whether this file should render as an inline image (`image/*`).
    pub fn is_image(&self) -> bool {
        self.mime.starts_with("image/")
    }

    /// Whether this file should render as an inline video (`video/*`).
    pub fn is_video(&self) -> bool {
        self.mime.starts_with("video/")
    }

    /// Validate the author-controlled fields against the documented caps. Pure and
    /// panic-free; the first violation wins. The size cap is the real abuse guard;
    /// the name/mime ceilings only bound wire/log size and reject control chars.
    pub fn validate(&self) -> Result<(), FileError> {
        if self.size == 0 {
            return Err(FileError::Empty);
        }
        if self.size > MAX_FILE_BYTES {
            return Err(FileError::TooLarge);
        }
        if self.name.trim().is_empty() {
            return Err(FileError::NameEmpty);
        }
        if self.name.len() > MAX_FILE_NAME_BYTES {
            return Err(FileError::NameTooLong);
        }
        if self.mime.len() > MAX_MIME_BYTES {
            return Err(FileError::MimeTooLong);
        }
        if self.name.chars().any(char::is_control) || self.mime.chars().any(char::is_control) {
            return Err(FileError::ControlChar);
        }
        Ok(())
    }
}

/// Typed reasons a [`FileRef`] fails validation. Pure; never panics.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum FileError {
    #[error("file is empty")]
    Empty,
    #[error("file exceeds the maximum upload size")]
    TooLarge,
    #[error("file name is empty")]
    NameEmpty,
    #[error("file name exceeds 255 UTF-8 bytes")]
    NameTooLong,
    #[error("mime type exceeds 127 UTF-8 bytes")]
    MimeTooLong,
    #[error("file name or mime contains a control character")]
    ControlChar,
}

/// A message as it lives in the local log, after decryption.
///
/// `lifetime_ms` is the author-chosen auto-deletion window (disappearing
/// messages): `None` means keep forever, `Some(ms)` means every peer deletes this
/// message once `ms` have elapsed since [`SendTime::wall_clock_ms`]. It is NOT part
/// of the content-addressed [`MessageId`] (which hashes only author/channel/logical
/// /content), so a message's identity does not depend on its lifetime; only its
/// author can send it (author == MLS sender), so no one else can re-stamp it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Message {
    pub id: MessageId,
    pub channel: ChannelId,
    pub author: IdentityId,
    pub time: SendTime,
    pub content: Content,
    /// Auto-deletion window in ms since [`SendTime::wall_clock_ms`]; `None` = keep
    /// forever. MUST stay the LAST field so its postcard encoding only appends to
    /// the pre-lifetime layout (see the store's legacy-decode migration).
    pub lifetime_ms: Option<u64>,
}

impl Message {
    /// The wall-clock ms at which this message auto-deletes, or `None` if it is
    /// kept forever. Saturating so a huge lifetime never overflows.
    pub fn expires_at(&self) -> Option<u64> {
        self.lifetime_ms
            .map(|ms| self.time.wall_clock_ms.saturating_add(ms))
    }

    /// Whether this message's auto-deletion window has elapsed by `now_ms`. A
    /// `None` (forever) lifetime never expires. Expiry is evaluated against each
    /// peer's own clock using the author's stamp + lifetime; clock skew shifts it
    /// by the skew, negligible at the hour/day/year granularity this feature uses.
    pub fn is_expired(&self, now_ms: u64) -> bool {
        matches!(self.expires_at(), Some(at) if now_ms >= at)
    }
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
    /// An ephemeral presence heartbeat (see [`PresenceBeat`]). Drives the
    /// per-member online/offline indicator. NEVER logged and NEVER buffered for
    /// store-and-forward — presence is meaningless once stale.
    Presence(PresenceBeat),
}

/// An ephemeral presence heartbeat one member broadcasts on a channel: "I am
/// online" (sent periodically) or "I am going offline" (a best-effort goodbye on
/// a clean quit/logout). It rides the MLS app rail like chat, so it is
/// authenticated to its sender (no separate identity↔transport mapping needed)
/// and confidential to the channel membership — but, unlike chat, it is NEVER
/// written to the message log and NEVER observed by the store-and-forward relay.
///
/// Liveness is also inferred from ABSENCE: a member whose last beat is older than
/// the receiver's freshness window is treated as offline even without a goodbye.
///
/// NOTE (cost): because this rides the MLS application ratchet, every beat
/// consumes one of the sender's application generations. A peer offline long
/// enough to miss very many of a chatty sender's beats may exceed OpenMLS's
/// forward-ratchet window when later catching up that sender's chat. Beats are
/// infrequent, so the bound is large; an unsigned out-of-band presence rail would
/// avoid it entirely (see DEFERRED.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresenceBeat {
    /// Whether the sender is online. `false` is the best-effort goodbye.
    pub online: bool,
    /// The sender's wall-clock millis when it emitted the beat. A presence-ONLY
    /// ordering tiebreak (so a late-arriving older beat cannot override a newer
    /// state); never a message-ordering authority.
    pub sent_ms: u64,
}

// === Avatar references & profile field caps (milestone 1A) ===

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
    /// signature (see [`crate`]-level signing / `harmony-identity::verify_profile`).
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_name_validation() {
        // Trims and accepts a normal name.
        assert_eq!(
            ChannelId::validate_name("  general  "),
            Ok("general".into())
        );
        // Empty (or whitespace-only) is rejected.
        assert!(ChannelId::validate_name("   ").is_err());
        // Exactly at the cap is allowed; one over is not.
        let at_cap: String = "a".repeat(MAX_CHANNEL_NAME_CHARS);
        assert_eq!(ChannelId::validate_name(&at_cap), Ok(at_cap.clone()));
        let over: String = "a".repeat(MAX_CHANNEL_NAME_CHARS + 1);
        assert!(ChannelId::validate_name(&over).is_err());
        // The cap counts scalar values, not bytes: 30 multi-byte chars is fine.
        let multibyte: String = "é".repeat(MAX_CHANNEL_NAME_CHARS);
        assert!(ChannelId::validate_name(&multibyte).is_ok());
    }

    fn record() -> ProfileRecord {
        ProfileRecord {
            identity: IdentityId([0u8; 32]),
            version: 1,
            display_name: "a".to_string(),
            color: "#000000".to_string(),
            status: String::new(),
            updated_ms: 0,
            avatar: None,
            signature: [0u8; 64],
        }
    }

    // === Acceptance test #1: postcard round-trip + stable signing input ===

    #[test]
    fn profile_record_postcard_round_trips() {
        let mut rec = record();
        rec.display_name = "Ada Lovelace".to_string();
        rec.status = "computing".to_string();
        rec.avatar = Some(AvatarRef {
            hash: [9u8; 32],
            size: 1234,
            mime: AvatarMime::Webp,
        });
        rec.signature = [3u8; 64];
        let bytes = postcard::to_allocvec(&rec).expect("serialize");
        let back: ProfileRecord = postcard::from_bytes(&bytes).expect("deserialize");
        assert_eq!(rec, back);
    }

    /// Golden: the signing input is re-derived INDEPENDENTLY here (not by calling
    /// the production builder), pinning the exact byte layout. Changing the format
    /// must change this test.
    #[test]
    fn signing_input_is_a_stable_golden() {
        let rec = record();
        let mut expected = Vec::new();
        expected.extend_from_slice(b"harmony-profile-record:v1");
        expected.extend_from_slice(&[0u8; 32]); // identity
        expected.extend_from_slice(&1u64.to_le_bytes()); // version
        expected.extend_from_slice(&1u64.to_le_bytes()); // display_name len
        expected.push(b'a');
        expected.extend_from_slice(&7u64.to_le_bytes()); // color len
        expected.extend_from_slice(b"#000000");
        expected.extend_from_slice(&0u64.to_le_bytes()); // status len
        expected.extend_from_slice(&0u64.to_le_bytes()); // updated_ms
                                                         // avatar: None -> nothing appended.
        assert_eq!(rec.signing_bytes(), expected);
    }

    /// A `None` avatar appends nothing (so pre-avatar signatures stay valid); a
    /// `Some` avatar appends a marker + its fixed-width fields, and the two differ.
    #[test]
    fn avatar_extends_signing_input_only_when_present() {
        let none = record();
        let none_bytes = none.signing_bytes();

        let mut some = record();
        some.avatar = Some(AvatarRef {
            hash: [7u8; 32],
            size: 42,
            mime: AvatarMime::Png,
        });
        let mut expected = none_bytes.clone();
        expected.push(1);
        expected.extend_from_slice(&[7u8; 32]);
        expected.extend_from_slice(&42u32.to_le_bytes());
        expected.push(AvatarMime::Png.signing_tag());
        assert_eq!(some.signing_bytes(), expected);
        assert_ne!(some.signing_bytes(), none_bytes);
    }

    #[test]
    fn signing_input_changes_with_every_signable_field() {
        let base = record().signing_bytes();
        let mut id = record();
        id.identity = IdentityId([1u8; 32]);
        let mut ver = record();
        ver.version = 2;
        let mut name = record();
        name.display_name = "b".to_string();
        let mut color = record();
        color.color = "#ffffff".to_string();
        let mut status = record();
        status.status = "x".to_string();
        let mut ts = record();
        ts.updated_ms = 1;
        for changed in [id, ver, name, color, status, ts] {
            assert_ne!(changed.signing_bytes(), base);
        }
        // The signature itself is NOT part of the signing input.
        let mut sig = record();
        sig.signature = [1u8; 64];
        assert_eq!(sig.signing_bytes(), base);
    }

    // === Acceptance test #2: profile field bounds ===

    #[test]
    fn display_name_scalar_bounds() {
        assert!(validate_profile_fields(&"x".repeat(64), "").is_ok());
        assert_eq!(
            validate_profile_fields(&"x".repeat(65), ""),
            Err(ProfileError::DisplayNameLength)
        );
    }

    #[test]
    fn display_name_multibyte_within_caps_ok() {
        // 64 two-byte scalars = 128 UTF-8 bytes: within both the 64-scalar and the
        // 256-byte caps.
        let name = "é".repeat(64);
        assert_eq!(name.chars().count(), 64);
        assert!(name.len() <= DISPLAY_NAME_MAX_BYTES);
        assert!(validate_profile_fields(&name, "").is_ok());
    }

    #[test]
    fn display_name_empty_or_whitespace_rejected() {
        assert_eq!(
            validate_profile_fields("", ""),
            Err(ProfileError::DisplayNameEmpty)
        );
        assert_eq!(
            validate_profile_fields("   ", ""),
            Err(ProfileError::DisplayNameEmpty)
        );
    }

    #[test]
    fn status_scalar_bounds() {
        assert!(validate_profile_fields("ok", "").is_ok());
        assert!(validate_profile_fields("ok", &"s".repeat(140)).is_ok());
        assert_eq!(
            validate_profile_fields("ok", &"s".repeat(141)),
            Err(ProfileError::StatusLength)
        );
    }

    #[test]
    fn control_chars_rejected_in_both_fields() {
        assert_eq!(
            validate_profile_fields("a\u{0}b", ""),
            Err(ProfileError::ControlChar)
        );
        assert_eq!(
            validate_profile_fields("ok", "line\nbreak"),
            Err(ProfileError::ControlChar)
        );
    }

    #[test]
    fn record_validate_checks_color_and_avatar_cap() {
        let mut rec = record();
        rec.color = "red".to_string();
        assert_eq!(rec.validate(), Err(ProfileError::InvalidColor));

        let mut rec = record();
        rec.avatar = Some(AvatarRef {
            hash: [0u8; 32],
            size: MAX_AVATAR_BYTES + 1,
            mime: AvatarMime::Png,
        });
        assert_eq!(rec.validate(), Err(ProfileError::AvatarTooLarge));

        let mut rec = record();
        rec.avatar = Some(AvatarRef {
            hash: [0u8; 32],
            size: MAX_AVATAR_BYTES,
            mime: AvatarMime::Png,
        });
        assert!(rec.validate().is_ok());
    }

    // === File attachments (feature 4) ===

    fn file_ref() -> FileRef {
        FileRef {
            hash: [3u8; 32],
            size: 1_024,
            name: "photo.png".to_string(),
            mime: "image/png".to_string(),
        }
    }

    #[test]
    fn file_ref_validates_and_round_trips() {
        let f = file_ref();
        assert!(f.validate().is_ok());
        assert!(f.is_image());
        assert!(!f.is_video());
        let bytes = postcard::to_allocvec(&f).expect("serialize");
        let back: FileRef = postcard::from_bytes(&bytes).expect("deserialize");
        assert_eq!(f, back);

        // File content round-trips through postcard (the wire encoding of a message).
        let content = Content::File(f.clone());
        let cbytes = postcard::to_allocvec(&content).expect("serialize content");
        assert!(matches!(
            postcard::from_bytes::<Content>(&cbytes),
            Ok(Content::File(g)) if g == f
        ));
    }

    /// The `Content` variant ORDER is load-bearing: the postcard variant index is
    /// part of the content-addressed `MessageId` and of stored rows, so `Text`=0 /
    /// `File`=1 / `Call`=2 must never be renumbered. This pins them.
    #[test]
    fn content_variant_indices_are_stable() {
        assert_eq!(
            postcard::to_allocvec(&Content::Text(String::new())).unwrap()[0],
            0
        );
        assert_eq!(
            postcard::to_allocvec(&Content::File(file_ref())).unwrap()[0],
            1
        );
        assert_eq!(
            postcard::to_allocvec(&Content::Call(CallEvent::Join)).unwrap()[0],
            2
        );
    }

    /// A call event round-trips through postcard (its wire encoding inside a message),
    /// and `Join`/`Leave` are distinct.
    #[test]
    fn call_event_round_trips() {
        for kind in [CallEvent::Join, CallEvent::Leave] {
            let content = Content::Call(kind);
            let bytes = postcard::to_allocvec(&content).expect("serialize");
            assert!(matches!(
                postcard::from_bytes::<Content>(&bytes),
                Ok(Content::Call(k)) if k == kind
            ));
        }
        assert_ne!(CallEvent::Join, CallEvent::Leave);
    }

    #[test]
    fn file_ref_rejects_invalid_fields() {
        let mut f = file_ref();
        f.size = 0;
        assert_eq!(f.validate(), Err(FileError::Empty));

        let mut f = file_ref();
        f.size = MAX_FILE_BYTES + 1;
        assert_eq!(f.validate(), Err(FileError::TooLarge));

        let mut f = file_ref();
        f.name = "  ".to_string();
        assert_eq!(f.validate(), Err(FileError::NameEmpty));

        let mut f = file_ref();
        f.name = "bad\nname.png".to_string();
        assert_eq!(f.validate(), Err(FileError::ControlChar));

        // A video mime is detected for rendering.
        let mut f = file_ref();
        f.mime = "video/mp4".to_string();
        assert!(f.is_video());
        assert!(!f.is_image());
    }
}
