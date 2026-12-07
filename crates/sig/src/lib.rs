//! harmony's one signature scheme: a HYBRID of Ed25519 (RFC 8032) and
//! ML-DSA-44 (FIPS 204), secure as long as EITHER component is unforgeable.
//!
//! Every device key and every account root key is a [`SigningKey`] from this
//! crate, so profile records, device certificates and revocations, account-log
//! events, media attestations, signal-lane beats and (through `harmony-crypto`'s
//! provider) every MLS signature resist a quantum forger as long as ML-DSA holds,
//! and a classical one as long as Ed25519 holds (DEFERRED.md #107,
//! `docs/post-quantum.md` §3).
//!
//! # Construction
//!
//! ```text
//! seed            32 bytes (the only secret anyone stores)
//! sk_ed           = Ed25519 seed   BLAKE3-derive_key(CTX_ED25519_SEED, seed)
//! xi              = ML-DSA-44 seed BLAKE3-derive_key(CTX_ML_DSA_SEED,  seed)   (FIPS 204 KeyGen_internal)
//! public key      = pk_ed (32) ‖ pk_ml (1 312)                                   = SignatureKey
//! M'              = HYBRID_LABEL ‖ 0x00 ‖ M
//! signature       = Ed25519.Sign(sk_ed, M') (64) ‖ ML-DSA-44.Sign(sk_ml, M', ctx = HYBRID_LABEL) (2 420)
//! verify          = Ed25519.verify_strict(pk_ed, M', σ_ed) AND ML-DSA-44.Verify(pk_ml, M', σ_ml, ctx = HYBRID_LABEL)
//! ```
//!
//! - **AND-composition.** Both components must verify. A forger must break both
//!   Ed25519 and ML-DSA-44 (a "concatenation" hybrid, the same shape as the
//!   composite ML-DSA signatures of draft-ietf-lamps-pq-composite-sigs).
//! - **Non-separability.** Both components sign `M'`, which starts with
//!   [`HYBRID_LABEL`], and ML-DSA also takes it as its FIPS 204 context string,
//!   so a component stripped out of a hybrid signature is not a valid signature
//!   on `M` under that component alone (and these keys are never used alone).
//! - **Deterministic.** Ed25519 is deterministic and ML-DSA uses FIPS 204's
//!   deterministic variant (`rnd = 0^32`), so a signature is a pure function of
//!   (seed, message). The account log relies on this: `RecoverySeed` rebuilds the
//!   exact same log, byte for byte, from the recovery phrase.
//! - **Strong unforgeability.** `verify_strict` rejects malleable Ed25519
//!   encodings and ML-DSA is SUF-CMA, so a valid signature cannot be re-encoded
//!   into a different valid one; account-log event hashes cover signatures.
//! - **One seed.** Storage stays 32 bytes per key; the two component seeds are
//!   independent BLAKE3 derivations of it.
//!
//! The crate is pure: no I/O, no clock, no RNG (the caller supplies the seed).

#![forbid(unsafe_code)]

use core::fmt;
use core::mem::size_of;

use ed25519_dalek::Signer as _;
use harmony_core_types::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, ML_DSA_44_PUBLIC_KEY_LEN,
    ML_DSA_44_SIGNATURE_LEN,
};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44};
use zeroize::Zeroizing;

pub use harmony_core_types::{SignatureKey, SIGNATURE_KEY_LEN, SIGNATURE_LEN};

/// Length of the secret seed every [`SigningKey`] is derived from.
pub const SEED_LEN: usize = 32;

/// The label both components sign under (prefix of `M'`, and ML-DSA's context).
pub const HYBRID_LABEL: &[u8] = b"harmony-sig:ed25519+ml-dsa-44:v1";

// BLAKE3 `derive_key` contexts ("[application] [date] [purpose]"); one use each.
const CTX_ED25519_SEED: &str = "harmony-chat 2026-12-06 hybrid signing key ed25519 seed v1";
const CTX_ML_DSA_SEED: &str = "harmony-chat 2026-12-06 hybrid signing key ml-dsa-44 seed v1";

// The byte lengths `harmony-core-types` publishes must be the algorithms' own.
const _: () = assert!(ed25519_dalek::PUBLIC_KEY_LENGTH == ED25519_PUBLIC_KEY_LEN);
const _: () = assert!(ed25519_dalek::SIGNATURE_LENGTH == ED25519_SIGNATURE_LEN);
const _: () = assert!(size_of::<EncodedVerifyingKey<MlDsa44>>() == ML_DSA_44_PUBLIC_KEY_LEN);
const _: () = assert!(size_of::<EncodedSignature<MlDsa44>>() == ML_DSA_44_SIGNATURE_LEN);
const _: () = assert!(SIGNATURE_KEY_LEN == ED25519_PUBLIC_KEY_LEN + ML_DSA_44_PUBLIC_KEY_LEN);
const _: () = assert!(SIGNATURE_LEN == ED25519_SIGNATURE_LEN + ML_DSA_44_SIGNATURE_LEN);
const _: () = assert!(HYBRID_LABEL.len() <= 255); // FIPS 204 context-string limit

/// Why a signature did not verify or could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SigError {
    /// The public key is the wrong length or its Ed25519 half is not a point.
    #[error("malformed hybrid public key")]
    BadKey,
    /// The signature is the wrong length, malformed, or does not verify.
    #[error("hybrid signature does not verify")]
    BadSignature,
    /// ML-DSA's rejection sampling gave up (probability far below 2^-100).
    #[error("ML-DSA signing failed")]
    Signing,
}

/// A hybrid signing key. Zeroized on drop (both component keys and the seed).
#[derive(Clone)]
pub struct SigningKey {
    seed: Zeroizing<[u8; SEED_LEN]>,
    ed: ed25519_dalek::SigningKey,
    ml: Box<ExpandedSigningKey<MlDsa44>>,
    public: SignatureKey,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Derive the key pair from a 32-byte secret seed (deterministic).
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> SigningKey {
        let ed_seed = Zeroizing::new(blake3::derive_key(CTX_ED25519_SEED, seed));
        let ed = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
        let xi = Zeroizing::new(blake3::derive_key(CTX_ML_DSA_SEED, seed));
        let ml = Box::new(ExpandedSigningKey::<MlDsa44>::from_seed(&(*xi).into()));

        let mut public = [0u8; SIGNATURE_KEY_LEN];
        let (ed_half, ml_half) = public.split_at_mut(ED25519_PUBLIC_KEY_LEN);
        ed_half.copy_from_slice(ed.verifying_key().as_bytes());
        ml_half.copy_from_slice(ml.verifying_key().encode().as_slice());
        SigningKey {
            seed: Zeroizing::new(*seed),
            ed,
            ml,
            public: SignatureKey::from_array(&public),
        }
    }

    /// The secret seed this key derives from (for sealed storage only).
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The public key.
    pub fn public(&self) -> &SignatureKey {
        &self.public
    }

    /// Sign `msg` (any length). Deterministic. Callers put their own domain
    /// prefix at the start of `msg`; the hybrid label is added here.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SigError> {
        let m = labeled(msg);
        let ed = self.ed.sign(&m);
        let ml = self
            .ml
            .sign_deterministic(&m, HYBRID_LABEL)
            .map_err(|_| SigError::Signing)?;
        let mut out = Vec::with_capacity(SIGNATURE_LEN);
        out.extend_from_slice(&ed.to_bytes());
        out.extend_from_slice(ml.encode().as_slice());
        Ok(out)
    }
}

/// Verify a hybrid signature: BOTH components must verify over `msg`.
pub fn verify(key: &SignatureKey, msg: &[u8], sig: &[u8]) -> Result<(), SigError> {
    if sig.len() != SIGNATURE_LEN {
        return Err(SigError::BadSignature);
    }
    let (ed_pk, ml_pk) = key.as_bytes().split_at(ED25519_PUBLIC_KEY_LEN);
    let (ed_sig, ml_sig) = sig.split_at(ED25519_SIGNATURE_LEN);
    let m = labeled(msg);

    let ed_pk: &[u8; ED25519_PUBLIC_KEY_LEN] = ed_pk.try_into().map_err(|_| SigError::BadKey)?;
    let ed_vk = ed25519_dalek::VerifyingKey::from_bytes(ed_pk).map_err(|_| SigError::BadKey)?;
    let ed_sig =
        ed25519_dalek::Signature::from_slice(ed_sig).map_err(|_| SigError::BadSignature)?;
    ed_vk
        .verify_strict(&m, &ed_sig)
        .map_err(|_| SigError::BadSignature)?;

    let ml_pk: &EncodedVerifyingKey<MlDsa44> = ml_pk.try_into().map_err(|_| SigError::BadKey)?;
    let ml_sig: &EncodedSignature<MlDsa44> =
        ml_sig.try_into().map_err(|_| SigError::BadSignature)?;
    let ml_vk = ml_dsa::VerifyingKey::<MlDsa44>::decode(ml_pk);
    let ml_sig = ml_dsa::Signature::<MlDsa44>::decode(ml_sig).ok_or(SigError::BadSignature)?;
    if !ml_vk.verify_with_context(&m, HYBRID_LABEL, &ml_sig) {
        return Err(SigError::BadSignature);
    }
    Ok(())
}

/// [`verify`] for a key that arrives as raw bytes (e.g. an MLS leaf's
/// signature key): a key of the wrong length is [`SigError::BadKey`].
pub fn verify_raw(key: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), SigError> {
    let key = SignatureKey::from_bytes(key).ok_or(SigError::BadKey)?;
    verify(&key, msg, sig)
}

/// `HYBRID_LABEL ‖ 0x00 ‖ msg`.
fn labeled(msg: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(HYBRID_LABEL.len() + 1 + msg.len());
    m.extend_from_slice(HYBRID_LABEL);
    m.push(0);
    m.extend_from_slice(msg);
    m
}

#[cfg(test)]
mod tests;
