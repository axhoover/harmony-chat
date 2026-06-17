//! The RFC 9605 §5.2 SFrame KID structure — a PURE integer codec (no MLS needed):
//!
//! ```text
//! KID = (context << (S + E)) + (sender_index << E) + (epoch mod (1 << E))
//! ```
//!
//! where `E` (`e_bits`) is the epoch reorder-window width (an app constant) and
//! `S` (`s_bits`) is the smallest member-index width for the group size. `context`
//! defaults to `0` (per-track KID context allocation is deferred — see DEFERRED.md).
//! All functions are total and panic-free: field-width violations surface as
//! [`MediaKeysError::KidFieldOverflow`], shifts are guarded, and `0`-valued fields
//! contribute `0` regardless of shift amount (so a zero field never trips an
//! out-of-range shift).
//!
//! NOTE on deviation from the handoff sketch: the fallible builders return
//! `Result` rather than bare integers so a bad group size / overflowing field is a
//! typed error, never a panic (CLAUDE.md: no `panic!` in non-test code). The handoff
//! itself requires these error cases (acceptance tests 2 & 3), so `Result` is the
//! only panic-free way to satisfy them.

use harmony_media_core::Kid;

use crate::error::MediaKeysError;

/// A mask with the low `bits` set (`0` for `bits == 0`, all ones for `bits >= 64`).
/// `1u64 << bits` is only evaluated for `bits < 64`, so this never overflows.
fn low_mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// `value << shift`, but a `0` value yields `0` for ANY shift (sidestepping the
/// "shift >= 64" out-of-range case for empty fields), and a non-zero value whose
/// shift would drop it off the top is [`MediaKeysError::KidFieldOverflow`].
fn checked_field_shl(value: u64, shift: u32) -> Result<u64, MediaKeysError> {
    if value == 0 {
        return Ok(0);
    }
    value
        .checked_shl(shift)
        .ok_or(MediaKeysError::KidFieldOverflow)
}

/// `S` — the smallest member-index width such that `group_size <= (1 << S)`.
///
/// `1 -> 0`, `2 -> 1`, `3 -> 2`, `4 -> 2`, `64 -> 6`, `65 -> 7`. A `group_size` of
/// `0` is [`MediaKeysError::BadGroupSize`].
pub fn s_bits_for(group_size: u32) -> Result<u32, MediaKeysError> {
    if group_size == 0 {
        return Err(MediaKeysError::BadGroupSize);
    }
    let mut s = 0u32;
    // `group_size <= u32::MAX`, so `s` never exceeds 32 and `1u64 << s` is safe.
    while (1u64 << s) < group_size as u64 {
        s += 1;
    }
    Ok(s)
}

/// Encode the §5.2 KID from its fields. Returns [`MediaKeysError::KidFieldOverflow`]
/// if `sender_index` does not fit in `s_bits`, if `context` does not fit in the
/// remaining `64 - s_bits - e_bits` bits, or if the field widths themselves exceed
/// 64 bits. Only `epoch mod (1 << e_bits)` (the low `E` bits) is folded in.
pub fn encode_kid(
    context: u64,
    sender_index: u32,
    epoch: u64,
    s_bits: u32,
    e_bits: u32,
) -> Result<u64, MediaKeysError> {
    let total = s_bits
        .checked_add(e_bits)
        .ok_or(MediaKeysError::KidFieldOverflow)?;
    if total > 64 {
        return Err(MediaKeysError::KidFieldOverflow);
    }
    // sender_index must fit in S bits.
    if u64::from(sender_index) > low_mask(s_bits) {
        return Err(MediaKeysError::KidFieldOverflow);
    }
    // context must fit in the remaining (64 - S - E) bits.
    let context_bits = 64 - total;
    if context > low_mask(context_bits) {
        return Err(MediaKeysError::KidFieldOverflow);
    }

    let epoch_low = epoch & low_mask(e_bits);
    let sender_part = checked_field_shl(u64::from(sender_index), e_bits)?;
    let context_part = checked_field_shl(context, total)?;
    Ok(context_part | sender_part | epoch_low)
}

/// Decode a §5.2 KID into `(context, sender_index, epoch_low)`. Total and
/// panic-free: shifts are guarded (a shift `>= 64` yields `0`). Only the LOW `E`
/// bits of the epoch are recoverable here (`epoch_low`); resolving the full epoch
/// is the provider's job (it matches `epoch_low` against its cached window).
pub fn decode_kid(kid: u64, s_bits: u32, e_bits: u32) -> (u64, u32, u64) {
    let epoch_low = kid & low_mask(e_bits);
    let sender_index = (kid.checked_shr(e_bits).unwrap_or(0) & low_mask(s_bits)) as u32;
    let context = kid.checked_shr(e_bits.saturating_add(s_bits)).unwrap_or(0);
    (context, sender_index, epoch_low)
}

/// Build the [`Kid`] for a member, tying its MLS leaf index / epoch to the §5.2
/// codec. `s_bits` is sized from `group_size`; `context` is typically `0`. Returns
/// the same typed errors as [`s_bits_for`] / [`encode_kid`].
pub fn mls_kid(
    sender_index: u32,
    epoch: u64,
    context: u64,
    group_size: u32,
    e_bits: u32,
) -> Result<Kid, MediaKeysError> {
    let s_bits = s_bits_for(group_size)?;
    Ok(Kid(encode_kid(
        context,
        sender_index,
        epoch,
        s_bits,
        e_bits,
    )?))
}

/// The low `E` bits of a KID — i.e. `epoch mod (1 << e_bits)`, the only epoch
/// information a bare KID carries. Independent of `S`/`context` because those
/// fields sit ABOVE the low `E` bits. Used by the provider to resolve a KID to a
/// cached epoch when the explicit epoch is not directly present.
pub(crate) fn epoch_low_of(kid: u64, e_bits: u32) -> u64 {
    kid & low_mask(e_bits)
}

/// The §5.2 reorder window width (`1 << e_bits`), saturating to `usize::MAX` if
/// `e_bits >= 64` (an unbounded window — no count-based eviction).
pub(crate) fn window_size(e_bits: u32) -> usize {
    1usize.checked_shl(e_bits).unwrap_or(usize::MAX)
}
