//! Envelope encryption: the only place that touches AEAD, KDFs, and the
//! Ed25519 key bytes.
//!
//! Layout (see CLAUDE.md hard-problem #2 and the crate docs):
//! ```text
//!   privkey  --sealed under--> DEK         (XChaCha20-Poly1305, AAD = ctx)
//!   DEK      --wrapped under--> KEK_factor  (one blob per unlock factor)
//!   KEK_pw   = Argon2id(password, salt_pw, params)
//!   KEK_pk   = HKDF-SHA256(prf_output, info="harmony-identity passkey kek")
//! ```
//! Wrong-key AEAD failures are reported as `None`/typed auth errors so the
//! caller can attribute them to the factor without leaking anything.

use crate::error::IdentityError;
use crate::format::{
    Factor, FactorId, FactorKind, FactorParams, KeystoreFile, PkParams, PwParams, SealedBox,
};
use crate::prf::{PrfEvaluator, PrfOutput};
use crate::secret::{Dek, Kek};
use crate::{
    ARGON_M_COST, ARGON_P_COST, ARGON_T_COST, KEY_LEN, PRF_SALT_LEN, PW_SALT_LEN, XNONCE_LEN,
};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use zeroize::Zeroizing;

/// HKDF `info` string binding the passkey KEK to this application + purpose.
const PASSKEY_KEK_INFO: &[u8] = b"harmony-identity passkey kek";

// Domain-separation prefixes for AAD, so a blob sealed for one purpose can never
// be opened in another context even if keys somehow collided.
const AAD_DOMAIN_PRIVKEY: &[u8] = b"harmony-identity:privkey";
const AAD_DOMAIN_WRAPPED_DEK: &[u8] = b"harmony-identity:wrapped-dek";

// --- low-level AEAD --------------------------------------------------------

/// Seal `plaintext` under `key` with a fresh random XChaCha20 nonce, binding
/// `aad`. Encryption failure means a misuse (oversized input) -> `Crypto`.
fn seal(key: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> Result<SealedBox, IdentityError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| IdentityError::Crypto)?;
    let mut nonce = [0u8; XNONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| IdentityError::Crypto)?;
    Ok(SealedBox { nonce, ciphertext })
}

/// Open a sealed box. `None` on any AEAD failure (wrong key OR tampering) — the
/// caller decides whether that means `BadPassword`, `PasskeyRejected`, or
/// `Corrupt`. The recovered plaintext is zeroized on drop.
fn open(key: &[u8; KEY_LEN], sealed: &SealedBox, aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).ok()?;
    cipher
        .decrypt(
            XNonce::from_slice(&sealed.nonce),
            Payload {
                msg: &sealed.ciphertext,
                aad,
            },
        )
        .ok()
        .map(Zeroizing::new)
}

// --- AAD construction ------------------------------------------------------

/// AAD for the private key sealed under the DEK: format version + identity
/// public key (as required by the spec).
fn privkey_aad(version: u32, pubkey: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN_PRIVKEY.len() + 4 + 32);
    aad.extend_from_slice(AAD_DOMAIN_PRIVKEY);
    aad.extend_from_slice(&version.to_le_bytes());
    aad.extend_from_slice(pubkey);
    aad
}

/// AAD for a wrapped DEK: also binds the factor id + kind, so a wrapped-DEK blob
/// cannot be lifted from one factor (or another keystore) into another.
fn wrapped_dek_aad(version: u32, pubkey: &[u8; 32], id: &FactorId, kind: FactorKind) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN_WRAPPED_DEK.len() + 4 + 32 + 16 + 1);
    aad.extend_from_slice(AAD_DOMAIN_WRAPPED_DEK);
    aad.extend_from_slice(&version.to_le_bytes());
    aad.extend_from_slice(pubkey);
    aad.extend_from_slice(id.as_bytes());
    aad.push(match kind {
        FactorKind::Password => 0,
        FactorKind::Passkey => 1,
    });
    aad
}

// --- KEK derivation --------------------------------------------------------

fn derive_pw_kek(password: &str, params: &PwParams) -> Result<Kek, IdentityError> {
    let argon_params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|_| IdentityError::Crypto)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut kek = Kek::zeroed();
    argon
        .hash_password_into(password.as_bytes(), &params.salt, kek.bytes_mut())
        .map_err(|_| IdentityError::Crypto)?;
    Ok(kek)
}

fn derive_pk_kek(prf: &PrfOutput) -> Result<Kek, IdentityError> {
    // The PRF output is already high-entropy, so HKDF runs without a salt; the
    // `info` string is the only domain separation needed.
    let hk = Hkdf::<Sha256>::new(None, prf.bytes());
    let mut kek = Kek::zeroed();
    hk.expand(PASSKEY_KEK_INFO, kek.bytes_mut())
        .map_err(|_| IdentityError::Crypto)?;
    Ok(kek)
}

fn fresh_pw_params() -> PwParams {
    let mut salt = [0u8; PW_SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    PwParams {
        salt,
        m_cost: ARGON_M_COST,
        t_cost: ARGON_T_COST,
        p_cost: ARGON_P_COST,
    }
}

// --- factor builders -------------------------------------------------------

/// Build a password factor: fresh salt + Argon2id KEK wrapping `dek`. `id` is
/// supplied by the caller so a rotated factor can keep a stable id.
pub(crate) fn build_password_factor(
    version: u32,
    pubkey: &[u8; 32],
    dek: &Dek,
    password: &str,
    id: FactorId,
) -> Result<Factor, IdentityError> {
    let params = fresh_pw_params();
    let kek = derive_pw_kek(password, &params)?;
    let aad = wrapped_dek_aad(version, pubkey, &id, FactorKind::Password);
    let wrapped_dek = seal(kek.bytes(), dek.bytes(), &aad)?;
    Ok(Factor {
        id,
        params: FactorParams::Password(params),
        wrapped_dek,
    })
}

/// Build a passkey factor: fresh per-credential salt, evaluate the PRF, derive
/// the KEK, wrap `dek`. A rejected assertion propagates as `PasskeyRejected`.
pub(crate) fn build_passkey_factor(
    version: u32,
    pubkey: &[u8; 32],
    dek: &Dek,
    prf: &impl PrfEvaluator,
    id: FactorId,
) -> Result<Factor, IdentityError> {
    let mut salt_pk = [0u8; PRF_SALT_LEN];
    OsRng.fill_bytes(&mut salt_pk);
    let prf_out = prf.evaluate(&salt_pk)?;
    let kek = derive_pk_kek(&prf_out)?;
    let aad = wrapped_dek_aad(version, pubkey, &id, FactorKind::Passkey);
    let wrapped_dek = seal(kek.bytes(), dek.bytes(), &aad)?;
    Ok(Factor {
        id,
        params: FactorParams::Passkey(PkParams { salt_pk }),
        wrapped_dek,
    })
}

// --- private key seal / recover --------------------------------------------

/// Seal the Ed25519 private key (32-byte seed) under the DEK.
pub(crate) fn seal_privkey(
    version: u32,
    signing_key: &SigningKey,
    dek: &Dek,
) -> Result<SealedBox, IdentityError> {
    let pubkey = signing_key.verifying_key().to_bytes();
    let aad = privkey_aad(version, &pubkey);
    let seed = Zeroizing::new(signing_key.to_bytes());
    seal(dek.bytes(), seed.as_slice(), &aad)
}

/// Recover the signing key from the DEK. `Corrupt` if the blob does not open
/// (the DEK was already correctly unwrapped, so failure means tampering) or if
/// the recovered key disagrees with the stored public identity.
pub(crate) fn recover_signing_key(
    file: &KeystoreFile,
    dek: &Dek,
) -> Result<SigningKey, IdentityError> {
    let aad = privkey_aad(file.format_version, &file.identity_pubkey);
    let plaintext = open(dek.bytes(), &file.wrapped_privkey, &aad).ok_or(IdentityError::Corrupt)?;
    if plaintext.len() != 32 {
        return Err(IdentityError::Corrupt);
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&plaintext);
    let signing_key = SigningKey::from_bytes(&seed);
    if signing_key.verifying_key().to_bytes() != file.identity_pubkey {
        return Err(IdentityError::Corrupt);
    }
    Ok(signing_key)
}

// --- unlock ----------------------------------------------------------------

/// Try every password factor; the first whose KEK opens its wrapped DEK wins.
/// No match -> `BadPassword` (nothing released).
pub(crate) fn unlock_password(file: &KeystoreFile, password: &str) -> Result<Dek, IdentityError> {
    for factor in &file.factors {
        if let FactorParams::Password(params) = &factor.params {
            let kek = derive_pw_kek(password, params)?;
            let aad = wrapped_dek_aad(
                file.format_version,
                &file.identity_pubkey,
                &factor.id,
                FactorKind::Password,
            );
            if let Some(bytes) = open(kek.bytes(), &factor.wrapped_dek, &aad) {
                return Dek::from_slice(&bytes);
            }
        }
    }
    Err(IdentityError::BadPassword)
}

/// Try passkey factors using the supplied evaluator. A rejected assertion is an
/// immediate auth failure; a wrong PRF output simply fails to open. Exhausting
/// the factors -> `PasskeyRejected` (nothing released).
pub(crate) fn unlock_passkey(
    file: &KeystoreFile,
    prf: &impl PrfEvaluator,
) -> Result<Dek, IdentityError> {
    for factor in &file.factors {
        if let FactorParams::Passkey(params) = &factor.params {
            let prf_out = prf.evaluate(&params.salt_pk)?;
            let kek = derive_pk_kek(&prf_out)?;
            let aad = wrapped_dek_aad(
                file.format_version,
                &file.identity_pubkey,
                &factor.id,
                FactorKind::Passkey,
            );
            if let Some(bytes) = open(kek.bytes(), &factor.wrapped_dek, &aad) {
                return Dek::from_slice(&bytes);
            }
        }
    }
    Err(IdentityError::PasskeyRejected)
}

/// Index of the password factor that `password` unlocks (used by password
/// rotation to target the right factor). `BadPassword` if none match.
pub(crate) fn find_password_factor(
    file: &KeystoreFile,
    password: &str,
) -> Result<usize, IdentityError> {
    for (i, factor) in file.factors.iter().enumerate() {
        if let FactorParams::Password(params) = &factor.params {
            let kek = derive_pw_kek(password, params)?;
            let aad = wrapped_dek_aad(
                file.format_version,
                &file.identity_pubkey,
                &factor.id,
                FactorKind::Password,
            );
            if open(kek.bytes(), &factor.wrapped_dek, &aad).is_some() {
                return Ok(i);
            }
        }
    }
    Err(IdentityError::BadPassword)
}
