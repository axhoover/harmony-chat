//! Bounds-checked big/little-endian reads and writes. Every parser in this crate goes
//! through these, so malformed input is a [`ScrubError`], never a panic.

use crate::ScrubError;

/// `data[start..start + len]`, or `Truncated`.
pub(crate) fn slice(data: &[u8], start: usize, len: usize) -> Result<&[u8], ScrubError> {
    let end = start.checked_add(len).ok_or(ScrubError::Truncated)?;
    data.get(start..end).ok_or(ScrubError::Truncated)
}

/// Mutable `data[start..start + len]`, or `Truncated`.
pub(crate) fn slice_mut(
    data: &mut [u8],
    start: usize,
    len: usize,
) -> Result<&mut [u8], ScrubError> {
    let end = start.checked_add(len).ok_or(ScrubError::Truncated)?;
    data.get_mut(start..end).ok_or(ScrubError::Truncated)
}

pub(crate) fn u8_at(data: &[u8], pos: usize) -> Result<u8, ScrubError> {
    data.get(pos).copied().ok_or(ScrubError::Truncated)
}

pub(crate) fn be_u16(data: &[u8], pos: usize) -> Result<u16, ScrubError> {
    let s = slice(data, pos, 2)?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

pub(crate) fn be_u32(data: &[u8], pos: usize) -> Result<u32, ScrubError> {
    let s = slice(data, pos, 4)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

pub(crate) fn be_u64(data: &[u8], pos: usize) -> Result<u64, ScrubError> {
    let s = slice(data, pos, 8)?;
    let mut b = [0u8; 8];
    b.copy_from_slice(s);
    Ok(u64::from_be_bytes(b))
}

pub(crate) fn le_u32(data: &[u8], pos: usize) -> Result<u32, ScrubError> {
    let s = slice(data, pos, 4)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// A big-endian unsigned integer of `width` bytes (0, 4 or 8 in ISO BMFF `iloc`; any
/// width up to 8 is accepted). A width of 0 reads as 0.
pub(crate) fn be_uint(data: &[u8], pos: usize, width: usize) -> Result<u64, ScrubError> {
    if width > 8 {
        return Err(ScrubError::Malformed("integer wider than 8 bytes"));
    }
    let s = slice(data, pos, width)?;
    Ok(s.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
}

/// `usize` from a `u64`, or `Truncated` (an offset past anything we could hold).
pub(crate) fn to_usize(v: u64) -> Result<usize, ScrubError> {
    usize::try_from(v).map_err(|_| ScrubError::Truncated)
}
