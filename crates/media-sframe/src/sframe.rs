//! Stateless SFrame encrypt/decrypt (RFC 9605 §4.4.3 / §4.4.4), explicit in KID and
//! CTR — these map 1:1 onto the Appendix C.3 vectors.
//!
//! Encrypt: derive `(key, salt)` → `nonce = salt XOR be(ctr, Nn)` → `header =
//! encode_header(kid, ctr)` → `aad = header ++ metadata` → `AEAD.Encrypt` → return
//! `header ++ ciphertext`. Decrypt reverses it, taking the KID/CTR from the header.

use zeroize::Zeroizing;

use crate::{
    aead::{aead_decrypt, aead_encrypt},
    error::SframeError,
    header::{decode_header, encode_header},
    schedule::derive_key_salt,
    CipherSuite,
};

/// The result of [`sframe_decrypt`]: the authenticated KID/CTR plus the plaintext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SframeOpen {
    pub kid: u64,
    pub ctr: u64,
    pub plaintext: Vec<u8>,
}

/// Encrypt `plaintext` under `(suite, base_key, kid, ctr)` with the given
/// `metadata`. Returns `header ++ ciphertext` (the full SFrame ciphertext).
pub fn sframe_encrypt(
    suite: CipherSuite,
    base_key: &[u8],
    kid: u64,
    ctr: u64,
    metadata: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, SframeError> {
    let (key, salt) = derive_key_salt(suite, base_key, kid)?;
    let nonce = build_nonce(&salt, ctr, suite.nn());

    let header = encode_header(kid, ctr);
    let mut aad = header.clone();
    aad.extend_from_slice(metadata);

    let ciphertext = aead_encrypt(suite, key.as_slice(), &nonce, &aad, plaintext)?;

    let mut out = header;
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt a full SFrame ciphertext (`header ++ ciphertext`) under `(suite,
/// base_key)` with the given `metadata`. The KID/CTR come from the header.
pub fn sframe_decrypt(
    suite: CipherSuite,
    base_key: &[u8],
    metadata: &[u8],
    sframe_ciphertext: &[u8],
) -> Result<SframeOpen, SframeError> {
    let (kid, ctr, header_len) = decode_header(sframe_ciphertext)?;
    let header = sframe_ciphertext
        .get(..header_len)
        .ok_or(SframeError::ShortInput)?;
    let body = sframe_ciphertext
        .get(header_len..)
        .ok_or(SframeError::ShortInput)?;

    let (key, salt) = derive_key_salt(suite, base_key, kid)?;
    let nonce = build_nonce(&salt, ctr, suite.nn());

    // The AAD is the exact header bytes as they appeared on the wire, then metadata.
    let mut aad = header.to_vec();
    aad.extend_from_slice(metadata);

    let plaintext = aead_decrypt(suite, key.as_slice(), &nonce, &aad, body)?;
    Ok(SframeOpen {
        kid,
        ctr,
        plaintext,
    })
}

/// `nonce = sframe_salt XOR big_endian(ctr, Nn)` (RFC §4.4.3). `ctr` is a `u64`, so
/// the high `Nn - 8` bytes of the big-endian counter are zero.
fn build_nonce(salt: &Zeroizing<Vec<u8>>, ctr: u64, nn: usize) -> Vec<u8> {
    let mut ctr_be = vec![0u8; nn.saturating_sub(8)];
    ctr_be.extend_from_slice(&ctr.to_be_bytes());
    salt.iter().zip(ctr_be.iter()).map(|(s, c)| s ^ c).collect()
}
