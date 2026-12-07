//! The safety code two people compare to verify each other (interface redesign R11).
//!
//! An [`IdentityId`] is the hash of an account's inception, which commits to the
//! account's first root key and the digest of the next one (pre-rotation). Every MLS
//! leaf and attestation is bound to it by a verified [`crate::DeviceCredential`].
//! So two people who confirm, out of band, that they see the same pair of
//! `IdentityId`s know that the "Ana" in their space is the account Ana actually
//! holds, not an impostor who picked the same display name. Rotations, new devices
//! and revocations do not change the code; a FORK of the account (someone else holds
//! the recovery phrase) is surfaced separately and should make people verify again.
//!
//! The code is symmetric: both sides sort the two ids, so they derive the same
//! digits. It is 12 groups of 5 decimal digits (Signal's safety-number shape), each
//! group a 40-bit slice of a BLAKE3 XOF reduced mod 10^5 (bias below 10^-7 per
//! group), so the whole code carries about 199 bits.
//!
//! The derivation is deliberately SLOW, like Signal's 5,200 SHA-512 iterations.
//! People reading 60 digits aloud skim, so the realistic attack is an impostor who
//! grinds account inceptions (the `next` commitment is 32 free bytes, so a try is
//! cheap) until the first few groups match. [`SAFETY_CODE_ROUNDS`] chained keyed
//! BLAKE3 calls add 16 bits of work to every such partial match while costing a
//! few milliseconds per code shown:
//!
//! ```text
//! ids    = lo ‖ hi                                  (sorted, 64 bytes)
//! k_0    = BLAKE3-derive-key(CONTEXT, ids)
//! k_i+1  = BLAKE3-keyed(k_i, ids)                   for i < ROUNDS
//! digits = BLAKE3-keyed-XOF(k_ROUNDS, "safety code output" ‖ ids)[..60]
//! ```

use harmony_core_types::IdentityId;

/// BLAKE3 derive-key context. Changing it (or [`SAFETY_CODE_ROUNDS`]) changes
/// every code: bump the version.
const CONTEXT: &str = "harmony-chat 2026-12-07 verify-a-person safety code v2";

/// Label hashed before the ids in the output step, so the output is never the
/// same computation as a round (whose input is the 64 id bytes alone).
const OUTPUT_LABEL: &[u8] = b"safety code output";

/// How many chained BLAKE3 rounds the derivation runs (2^16): the work an
/// impostor pays per try, on top of making the account.
pub const SAFETY_CODE_ROUNDS: u32 = 1 << 16;

/// How many 5-digit groups a code has.
pub const SAFETY_CODE_GROUPS: usize = 12;

/// The safety code `a` and `b` compare, as [`SAFETY_CODE_GROUPS`] groups of five
/// digits. Symmetric: `safety_code(a, b) == safety_code(b, a)`.
pub fn safety_code(a: &IdentityId, b: &IdentityId) -> [String; SAFETY_CODE_GROUPS] {
    let (lo, hi) = if a.0 <= b.0 { (a, b) } else { (b, a) };
    let mut ids = [0u8; 64];
    ids[..32].copy_from_slice(&lo.0);
    ids[32..].copy_from_slice(&hi.0);
    let mut key = blake3::derive_key(CONTEXT, &ids);
    for _ in 0..SAFETY_CODE_ROUNDS {
        key = *blake3::keyed_hash(&key, &ids).as_bytes();
    }
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(OUTPUT_LABEL);
    hasher.update(&ids);
    let mut bytes = [0u8; SAFETY_CODE_GROUPS * 5];
    hasher.finalize_xof().fill(&mut bytes);
    core::array::from_fn(|i| {
        let mut value: u64 = 0;
        for byte in &bytes[i * 5..i * 5 + 5] {
            value = (value << 8) | u64::from(*byte);
        }
        format!("{:05}", value % 100_000)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_is_symmetric_and_shaped() {
        let a = IdentityId([1; 32]);
        let b = IdentityId([2; 32]);
        let code = safety_code(&a, &b);
        assert_eq!(code, safety_code(&b, &a));
        assert!(code
            .iter()
            .all(|g| g.len() == 5 && g.bytes().all(|c| c.is_ascii_digit())));
    }

    #[test]
    fn code_differs_per_pair() {
        let a = IdentityId([1; 32]);
        let b = IdentityId([2; 32]);
        let c = IdentityId([3; 32]);
        assert_ne!(safety_code(&a, &b), safety_code(&a, &c));
        assert_ne!(safety_code(&a, &b), safety_code(&b, &c));
    }

    /// A fixed vector, so a change to the derivation (which would make two builds
    /// disagree) is caught. Cross-checked with the Python `blake3` package
    /// (ids = 32 x 0x00 then 32 x 0xff; the steps in the module docs; each 5-byte
    /// big-endian slice of the 60-byte output mod 10^5).
    #[test]
    fn code_is_stable() {
        let code = safety_code(&IdentityId([0; 32]), &IdentityId([0xff; 32]));
        assert_eq!(
            code.join(" "),
            "36119 84233 47399 55988 07990 41849 89311 34382 52581 12252 75839 13823"
        );
    }
}
