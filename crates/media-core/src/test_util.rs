//! A deterministic, AEAD-SHAPED fake [`FrameProtector`] for tests. It is NOT real
//! crypto — it exists only to exercise the engine's protect/unprotect seam end to
//! end, including the authentication-FAILURE path, with byte-for-byte reproducible
//! output. NEVER enable `feature = "test-util"` in a production build.
//!
//! Shape: ciphertext = plaintext XOR keystream(epoch, kid) followed by a short
//! deterministic tag over (epoch, kid, plaintext). `unprotect` XORs back, recomputes
//! the tag, and returns [`ProtectError::AeadFailed`] on mismatch — so a wrong epoch
//! or wrong kid yields a tag mismatch, exactly like a real AEAD would reject it.

use crate::{FrameProtector, Kid, ProtectError};

/// Bytes of the trailing authentication tag.
const TAG_LEN: usize = 4;

/// A zero-config deterministic fake AEAD. All state is derived from `(epoch, kid)`,
/// so any two `FakeProtector`s agree.
#[derive(Clone, Copy, Debug, Default)]
pub struct FakeProtector;

impl FakeProtector {
    pub fn new() -> Self {
        Self
    }
}

impl FrameProtector for FakeProtector {
    fn protect(&self, epoch: u64, kid: Kid, plaintext: &[u8]) -> Result<Vec<u8>, ProtectError> {
        let mut out: Vec<u8> = plaintext
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ keystream_byte(epoch, kid, i))
            .collect();
        out.extend_from_slice(&tag(epoch, kid, plaintext));
        Ok(out)
    }

    fn unprotect(
        &self,
        epoch: u64,
        sender_kid: Kid,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, ProtectError> {
        let split = ciphertext
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(ProtectError::AeadFailed)?;
        let (body, carried_tag) = ciphertext.split_at(split);
        let plaintext: Vec<u8> = body
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ keystream_byte(epoch, sender_kid, i))
            .collect();
        if carried_tag != tag(epoch, sender_kid, &plaintext) {
            return Err(ProtectError::AeadFailed);
        }
        Ok(plaintext)
    }
}

/// A deterministic per-position keystream byte over `(epoch, kid, position)`.
fn keystream_byte(epoch: u64, kid: Kid, position: usize) -> u8 {
    let mix = epoch.wrapping_mul(0xA24B_AED4_963E_E407)
        ^ kid.0.wrapping_mul(0x9FB2_1C65_1E98_DF25)
        ^ (position as u64).wrapping_mul(0xD6E8_FEB8_6659_FD93);
    (mix.rotate_left((position % 64) as u32) & 0xFF) as u8
}

/// A deterministic 4-byte tag binding `(epoch, kid, plaintext)`.
fn tag(epoch: u64, kid: Kid, plaintext: &[u8]) -> [u8; TAG_LEN] {
    let mut acc: u64 = 0x9E37_79B9_7F4A_7C15 ^ epoch ^ kid.0.rotate_left(17);
    for (i, b) in plaintext.iter().enumerate() {
        acc = acc.rotate_left(5)
            ^ u64::from(*b)
                .wrapping_mul(0x0000_0100_0000_01B3)
                .wrapping_add(i as u64);
    }
    let [a, b, c, d, ..] = acc.to_le_bytes();
    [a, b, c, d]
}
