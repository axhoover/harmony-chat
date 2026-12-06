//! Core domain types shared across the workspace.
//!
//! These are deliberately transport- and crypto-agnostic: they describe *what*
//! a message / channel / identity is, not how it is encrypted or moved. Keep
//! heavy dependencies (iroh, OpenMLS, ...) OUT of this crate.
//!
//! Types are grouped by domain into submodules and re-exported flat, so callers
//! keep using `harmony_core_types::{IdentityId, Message, ProfileRecord, ...}`.

mod channel;
mod file;
mod identity;
mod message;
mod profile;
mod sigkey;

pub use channel::*;
pub use file::*;
pub use identity::*;
pub use message::*;
pub use profile::*;
pub use sigkey::*;

/// Format the first 4 bytes of a hash/id as hex + an ellipsis, for `Debug`.
pub(crate) fn hex_short(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(9);
    for b in bytes.iter().take(4) {
        s.push_str(&format!("{b:02x}"));
    }
    s.push('\u{2026}'); // ellipsis
    s
}

#[cfg(test)]
mod tests;
