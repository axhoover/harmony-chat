//! The AEAD layer: AES-GCM directly (suites 0x0004/0x0005) and the RFC 9605 §4.5.1
//! synthetic AES-CTR + HMAC AEAD (suites 0x0001–0x0003).
//!
//! Both take a 12-byte `nonce` and the already-assembled `aad` (the SFrame header,
//! possibly with metadata). Output is `ciphertext ++ tag`. Decryption is
//! constant-time with respect to the tag check (RFC §4.4.4): the tag is compared
//! with [`subtle::ConstantTimeEq`] and the plaintext is only recovered after the
//! check passes.

use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce as GcmNonce};
use ctr::cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::{error::SframeError, suite::AeadKind, CipherSuite};

/// AES-128 in big-endian 128-bit counter mode (the SRTP-style full-block counter
/// SFrame §4.5.1 specifies).
type Aes128Ctr = Ctr128BE<Aes128>;
type HmacSha256 = Hmac<Sha256>;

/// `AEAD.Encrypt(key, nonce, aad, pt) -> ct ++ tag`.
pub(crate) fn aead_encrypt(
    suite: CipherSuite,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>, SframeError> {
    match suite.aead_kind() {
        AeadKind::Gcm => gcm_encrypt(suite, key, nonce, aad, pt),
        AeadKind::CtrHmac => ctr_hmac_encrypt(suite, key, nonce, aad, pt),
    }
}

/// `AEAD.Decrypt(key, nonce, aad, ct) -> pt`, or [`SframeError::AuthFailure`].
pub(crate) fn aead_decrypt(
    suite: CipherSuite,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, SframeError> {
    match suite.aead_kind() {
        AeadKind::Gcm => gcm_decrypt(suite, key, nonce, aad, ct),
        AeadKind::CtrHmac => ctr_hmac_decrypt(suite, key, nonce, aad, ct),
    }
}

// --- AES-GCM (suites 0x0004, 0x0005) ---

fn gcm_encrypt(
    suite: CipherSuite,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>, SframeError> {
    if nonce.len() != suite.nn() {
        return Err(SframeError::Cipher);
    }
    let n = GcmNonce::from_slice(nonce);
    let payload = Payload { msg: pt, aad };
    match suite {
        CipherSuite::Aes128GcmSha256Tag128 => {
            let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| SframeError::Cipher)?;
            cipher.encrypt(n, payload).map_err(|_| SframeError::Cipher)
        }
        CipherSuite::Aes256GcmSha512Tag128 => {
            let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| SframeError::Cipher)?;
            cipher.encrypt(n, payload).map_err(|_| SframeError::Cipher)
        }
        _ => Err(SframeError::Cipher),
    }
}

fn gcm_decrypt(
    suite: CipherSuite,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, SframeError> {
    if nonce.len() != suite.nn() {
        return Err(SframeError::Cipher);
    }
    let n = GcmNonce::from_slice(nonce);
    let payload = Payload { msg: ct, aad };
    match suite {
        CipherSuite::Aes128GcmSha256Tag128 => {
            let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| SframeError::Cipher)?;
            cipher
                .decrypt(n, payload)
                .map_err(|_| SframeError::AuthFailure)
        }
        CipherSuite::Aes256GcmSha512Tag128 => {
            let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| SframeError::Cipher)?;
            cipher
                .decrypt(n, payload)
                .map_err(|_| SframeError::AuthFailure)
        }
        _ => Err(SframeError::Cipher),
    }
}

// --- synthetic AES-CTR + HMAC AEAD (suites 0x0001–0x0003), RFC §4.5.1 ---

fn ctr_hmac_encrypt(
    suite: CipherSuite,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>, SframeError> {
    let (enc_key, auth_key) = split_subkeys(suite, key)?;
    let iv = ctr_initial_counter(nonce)?;

    let mut out = pt.to_vec();
    let mut cipher = Aes128Ctr::new_from_slices(enc_key, &iv).map_err(|_| SframeError::Cipher)?;
    cipher.apply_keystream(&mut out);

    let tag = compute_tag(suite, auth_key, nonce, aad, &out)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

fn ctr_hmac_decrypt(
    suite: CipherSuite,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, SframeError> {
    let nt = suite.nt();
    let split = ct.len().checked_sub(nt).ok_or(SframeError::AuthFailure)?;
    let (inner_ct, received_tag) = ct.split_at(split);

    let (enc_key, auth_key) = split_subkeys(suite, key)?;

    // Authenticate BEFORE decrypting; compare in constant time (RFC §4.4.4).
    let candidate = compute_tag(suite, auth_key, nonce, aad, inner_ct)?;
    if candidate.as_slice().ct_eq(received_tag).unwrap_u8() != 1 {
        return Err(SframeError::AuthFailure);
    }

    let iv = ctr_initial_counter(nonce)?;
    let mut out = inner_ct.to_vec();
    let mut cipher = Aes128Ctr::new_from_slices(enc_key, &iv).map_err(|_| SframeError::Cipher)?;
    cipher.apply_keystream(&mut out);
    Ok(out)
}

/// `enc_key = sframe_key[..Nka]`, `auth_key = sframe_key[Nka..]`.
fn split_subkeys(suite: CipherSuite, key: &[u8]) -> Result<(&[u8], &[u8]), SframeError> {
    let nka = suite.nka();
    let enc_key = key.get(..nka).ok_or(SframeError::Cipher)?;
    let auth_key = key.get(nka..).ok_or(SframeError::Cipher)?;
    Ok((enc_key, auth_key))
}

/// `initial_counter = nonce (12 bytes) ++ 0x00000000` — the 16-byte AES-CTR block.
fn ctr_initial_counter(nonce: &[u8]) -> Result<[u8; 16], SframeError> {
    if nonce.len() != 12 {
        return Err(SframeError::Cipher);
    }
    let mut iv = [0u8; 16];
    for (slot, b) in iv.iter_mut().zip(nonce.iter()) {
        *slot = *b;
    }
    Ok(iv)
}

/// `tag = truncate(HMAC(auth_key, be(len aad,8) ++ be(len ct,8) ++ be(Nt,8) ++
/// nonce ++ aad ++ ct), Nt)`.
fn compute_tag(
    suite: CipherSuite,
    auth_key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, SframeError> {
    let nt = suite.nt();
    let mut mac = <HmacSha256 as Mac>::new_from_slice(auth_key).map_err(|_| SframeError::Cipher)?;
    mac.update(&(aad.len() as u64).to_be_bytes());
    mac.update(&(ct.len() as u64).to_be_bytes());
    mac.update(&(nt as u64).to_be_bytes());
    mac.update(nonce);
    mac.update(aad);
    mac.update(ct);
    let full = mac.finalize().into_bytes();
    let truncated = full.get(..nt).ok_or(SframeError::Cipher)?;
    Ok(truncated.to_vec())
}
