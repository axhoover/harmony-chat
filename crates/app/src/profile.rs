//! Pure, deterministic identity → display helpers.
//!
//! # Honest scoping (see CLAUDE.md, "Profiles/colors")
//! A [`Message`] carries `author: IdentityId` and nothing else — there is NO
//! profile propagation yet. So the LOCAL user's name + colour come from
//! [`crate::settings::Settings`], while REMOTE users are rendered with a short
//! identity-derived label and a colour DERIVED from their [`IdentityId`]. That
//! colour is stable per person and looks good immediately, with no broadcast.
//! Broadcasting your chosen name/colour to others is DEFERRED (TODO).
//!
//! Everything here is a pure function of the identity bytes — no I/O, no state —
//! so it is unit-tested below with no GUI.
//!
//! [`Message`]: harmony_core_types::Message

use base64::Engine as _;
use harmony_core_types::{AvatarMime, IdentityId};

/// Build the `data:{mime};base64,{b64}` URI an `<img>` renders an avatar from. Pure
/// and total: a view component feeds this `(mime, bytes)` from a held
/// `AvatarImage`. We render avatars as a self-contained data URI (NOT a fetched
/// url) so the webview never makes a network request and the bytes stay the
/// endpoint of the explicit blob fetch — they are never re-propagated.
pub fn avatar_data_uri(mime: AvatarMime, bytes: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    format!("data:{};base64,{}", mime.media_type(), b64)
}

/// Build a `data:{mime};base64,{b64}` URI an `<img>`/`<video>` renders a file
/// attachment from. Same self-contained, no-network rationale as
/// [`avatar_data_uri`]: the bytes are the endpoint of an explicit blob fetch and
/// are never re-propagated. `mime` empty falls back to a generic binary type.
pub fn file_data_uri(mime: &str, bytes: &[u8]) -> String {
    let mime = if mime.is_empty() {
        "application/octet-stream"
    } else {
        mime
    };
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    format!("data:{mime};base64,{b64}")
}

/// A human-readable byte size (e.g. `820 B`, `12.3 KB`, `4.1 MB`) for a file card.
pub fn human_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// A short, human-distinguishable label for a remote identity: the first three
/// bytes of its [`IdentityId`] as hex (e.g. `"3af0a1"`). Stable per person.
pub fn short_label(id: &IdentityId) -> String {
    let mut s = String::with_capacity(6);
    for b in id.0.iter().take(3) {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Full lowercase-hex of an [`IdentityId`] (64 chars) — the STABLE key for
/// per-identity persisted preferences (e.g. the call-ui per-user volume map). Pure;
/// the inverse of [`identity_from_hex`].
pub fn identity_hex(id: &IdentityId) -> String {
    let mut s = String::with_capacity(64);
    for b in id.0 {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Parse a 64-char lowercase/uppercase hex string back into an [`IdentityId`].
/// `None` for any string that is not exactly 32 bytes of valid hex (e.g. a
/// hand-edited settings file), so a bad key is simply ignored rather than panicking.
pub fn identity_from_hex(hex: &str) -> Option<IdentityId> {
    if hex.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (i, slot) in bytes.iter_mut().enumerate() {
        let pair = hex.get(i * 2..i * 2 + 2)?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(IdentityId(bytes))
}

/// The single avatar/initial glyph to show in a message header circle. Uses the
/// first alphanumeric character of `display_name` (uppercased) when there is one,
/// otherwise the first hex digit of the identity — so the circle is never blank.
pub fn avatar_initial(display_name: &str, id: &IdentityId) -> char {
    display_name
        .chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or_else(|| short_label(id).chars().next().unwrap_or('?'))
}

/// A deterministic, good-looking colour for an identity, as a `#rrggbb` string.
///
/// The whole 32-byte identity is folded into a hash (FNV-1a, 64-bit), whose low
/// bits choose a hue. Saturation and lightness are FIXED at values that read
/// well on both the dark and light palettes, so every distinct identity gets a
/// stable, vivid-but-legible colour and the same identity always maps to the
/// same colour on every peer.
pub fn color_for_identity(id: &IdentityId) -> String {
    let hue = (fnv1a_64(&id.0) % 360) as f64;
    // Tuned once: saturated enough to be distinct, light enough to sit on the
    // dark surface and dark enough to read on the light one.
    let (r, g, b) = hsl_to_rgb(hue, 0.62, 0.60);
    format!("#{r:02x}{g:02x}{b:02x}")
}

/// FNV-1a over the identity bytes. A tiny, dependency-free hash — we only need a
/// well-spread bucket for the hue, not a cryptographic digest.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// HSL (h in degrees [0,360), s/l in [0,1]) to 8-bit RGB.
fn hsl_to_rgb(h: f64, s: f64, l: f64) -> (u8, u8, u8) {
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let h_prime = h / 60.0;
    let x = c * (1.0 - (h_prime % 2.0 - 1.0).abs());
    let (r1, g1, b1) = match h_prime as u32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let m = l - c / 2.0;
    let to_byte = |v: f64| ((v + m) * 255.0).round().clamp(0.0, 255.0) as u8;
    (to_byte(r1), to_byte(g1), to_byte(b1))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A well-distributed pseudo-random identity per seed (a stand-in for the
    /// random Ed25519 pubkeys real identities are — xorshift so test bytes are
    /// not artificially correlated).
    fn id(seed: u64) -> IdentityId {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
        let mut bytes = [0u8; 32];
        for b in bytes.iter_mut() {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            *b = (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
        IdentityId(bytes)
    }

    #[test]
    fn color_is_deterministic_and_well_formed() {
        let a = id(7);
        assert_eq!(color_for_identity(&a), color_for_identity(&a));
        let hex = color_for_identity(&a);
        assert_eq!(hex.len(), 7);
        assert!(hex.starts_with('#'));
        assert!(hex[1..].chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn colors_spread_across_identities() {
        // Distinct identities should mostly map to distinct colours (no clumping
        // onto one hue). Allow a few collisions out of 64 buckets-of-360.
        let colors: std::collections::HashSet<_> =
            (0u64..64).map(|s| color_for_identity(&id(s))).collect();
        assert!(
            colors.len() >= 55,
            "expected a good spread of colours, got {} distinct",
            colors.len()
        );
    }

    #[test]
    fn short_label_is_six_hex_chars() {
        let label = short_label(&IdentityId([0xab; 32]));
        assert_eq!(label, "ababab");
    }

    #[test]
    fn identity_hex_round_trips() {
        let id = IdentityId([0xab; 32]);
        let hex = identity_hex(&id);
        assert_eq!(hex.len(), 64);
        assert_eq!(identity_from_hex(&hex), Some(id));
        // Malformed keys parse to None (never panic): wrong length, non-hex.
        assert_eq!(identity_from_hex("abc"), None);
        assert_eq!(identity_from_hex(&"zz".repeat(32)), None);
    }

    #[test]
    fn avatar_initial_prefers_name_then_identity() {
        let i = IdentityId([0xab; 32]);
        assert_eq!(avatar_initial("alice", &i), 'A');
        assert_eq!(avatar_initial("  ⟂bob", &i), 'B');
        // No usable name char -> first hex digit of the identity label.
        assert_eq!(avatar_initial("", &i), 'a');
    }

    /// Acceptance #5: the data-URI helper produces the exact `data:{mime};base64,…`
    /// string for known bytes (golden). `[0,1,2]` base64-encodes to `AAEC`.
    #[test]
    fn avatar_data_uri_is_a_stable_golden() {
        assert_eq!(
            avatar_data_uri(AvatarMime::Png, &[0, 1, 2]),
            "data:image/png;base64,AAEC"
        );
        assert_eq!(
            avatar_data_uri(AvatarMime::Webp, &[0, 1, 2]),
            "data:image/webp;base64,AAEC"
        );
        // Empty bytes still yield a well-formed (payload-less) data URI.
        assert_eq!(
            avatar_data_uri(AvatarMime::Png, &[]),
            "data:image/png;base64,"
        );
    }
}
