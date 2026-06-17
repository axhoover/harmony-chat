//! The SFrame header codec (RFC 9605 §4.3).
//!
//! ```text
//!  0 1 2 3 4 5 6 7
//! +-+-+-+-+-+-+-+-+------------+------------+
//! |X|  K  |Y|  C  |   KID...   |   CTR...   |
//! +-+-+-+-+-+-+-+-+------------+------------+
//! ```
//!
//! `X`/`Y` are the extended-KID/extended-CTR flags. If a value is in `0..=7` it
//! rides in the 3-bit `K`/`C` field with its flag clear; otherwise the flag is set,
//! the field holds `byte_len - 1`, and the value is appended big-endian (minimum
//! bytes) after the config byte — KID first, then CTR. Decoding never panics and
//! never indexes out of bounds (checked `.get`, fold-based big-endian).

use crate::error::SframeError;

/// Encode an SFrame header for `(kid, ctr)`. Matches the RFC §4.3 / Appendix C.1
/// byte vectors exactly.
pub fn encode_header(kid: u64, ctr: u64) -> Vec<u8> {
    let mut config: u8 = 0;
    let mut tail: Vec<u8> = Vec::new();

    if kid < 8 {
        // X = 0, K = kid.
        config |= (kid as u8) << 4;
    } else {
        // X = 1, K = len(kid_bytes) - 1, kid bytes appended first.
        config |= 0x80;
        let kb = min_be_bytes(kid);
        config |= (((kb.len() - 1) as u8) & 0x07) << 4;
        tail.extend_from_slice(&kb);
    }

    if ctr < 8 {
        // Y = 0, C = ctr.
        config |= ctr as u8;
    } else {
        // Y = 1, C = len(ctr_bytes) - 1, ctr bytes appended after kid bytes.
        config |= 0x08;
        let cb = min_be_bytes(ctr);
        config |= ((cb.len() - 1) as u8) & 0x07;
        tail.extend_from_slice(&cb);
    }

    let mut out = Vec::with_capacity(1 + tail.len());
    out.push(config);
    out.extend_from_slice(&tail);
    out
}

/// Decode an SFrame header from the front of `b`. Returns `(kid, ctr, header_len)`
/// where `header_len` is the number of bytes consumed (the ciphertext follows).
pub fn decode_header(b: &[u8]) -> Result<(u64, u64, usize), SframeError> {
    let config = *b.first().ok_or(SframeError::ShortInput)?;
    let x_extended = config & 0x80 != 0;
    let k = (config >> 4) & 0x07;
    let y_extended = config & 0x08 != 0;
    let c = config & 0x07;

    let mut off: usize = 1;

    let kid = if x_extended {
        let len = usize::from(k) + 1;
        let end = off.checked_add(len).ok_or(SframeError::ShortInput)?;
        let bytes = b.get(off..end).ok_or(SframeError::ShortInput)?;
        off = end;
        be_to_u64(bytes)
    } else {
        u64::from(k)
    };

    let ctr = if y_extended {
        let len = usize::from(c) + 1;
        let end = off.checked_add(len).ok_or(SframeError::ShortInput)?;
        let bytes = b.get(off..end).ok_or(SframeError::ShortInput)?;
        off = end;
        be_to_u64(bytes)
    } else {
        u64::from(c)
    };

    Ok((kid, ctr, off))
}

/// Minimum-length big-endian encoding of `v` (at least one byte; one byte for 0).
fn min_be_bytes(v: u64) -> Vec<u8> {
    let all = v.to_be_bytes();
    // Index of the first non-zero byte; for v == 0 there is none, so keep the last
    // byte (a single 0x00). `position(..).unwrap_or(7)` never panics.
    let first = all.iter().position(|&b| b != 0).unwrap_or(7);
    all.iter().skip(first).copied().collect()
}

/// Fold up to eight big-endian bytes into a `u64` (the length is `<= 8` because the
/// 3-bit length field encodes `len - 1`).
fn be_to_u64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |acc, &x| (acc << 8) | u64::from(x))
}
