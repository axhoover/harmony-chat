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

fn hex_short(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(9);
    for b in bytes.iter().take(4) {
        s.push_str(&format!("{b:02x}"));
    }
    s.push('\u{2026}'); // ellipsis
    s
}
