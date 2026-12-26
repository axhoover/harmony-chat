//! Core domain types shared across the workspace.
//!
//! These are deliberately transport- and crypto-agnostic: they describe *what*
//! a message / space / identity is, not how it is encrypted or moved. Keep
//! heavy dependencies (iroh, OpenMLS, ...) OUT of this crate.
//!
//! Types are grouped by domain into submodules and re-exported flat, so callers
//! keep using `harmony_core_types::{IdentityId, Message, ProfileRecord, ...}`.

mod delivery;
mod depot;
mod domain;
mod file;
mod identity;
mod message;
mod profile;
mod read_mark;
mod roles;
mod sigkey;
mod space;
mod space_context;

pub use delivery::*;
pub use depot::*;
pub use domain::*;
pub use file::*;
pub use identity::*;
pub use message::*;
pub use profile::*;
pub use read_mark::*;
pub use roles::*;
pub use sigkey::*;
pub use space::*;
pub use space_context::*;

/// Format the first 4 bytes of a hash/id as hex + an ellipsis, for `Debug`.
pub(crate) fn hex_short(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(9);
    for b in bytes.iter().take(4) {
        s.push_str(&format!("{b:02x}"));
    }
    s.push('\u{2026}'); // ellipsis
    s
}

/// Lowercase hex helpers (no dependency).
pub(crate) mod hex {
    /// `bytes` as lowercase hex.
    pub(crate) fn encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    /// 64 hex digits (either case) as 32 bytes; `None` on any other input.
    pub(crate) fn decode32(s: &str) -> Option<[u8; 32]> {
        let s = s.as_bytes();
        if s.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, &[hi, lo]) in s.as_chunks::<2>().0.iter().enumerate() {
            let hi = (hi as char).to_digit(16)?;
            let lo = (lo as char).to_digit(16)?;
            out[i] = (hi * 16 + lo) as u8;
        }
        Some(out)
    }
}

#[cfg(test)]
mod roles_tests;
#[cfg(test)]
mod tests;
