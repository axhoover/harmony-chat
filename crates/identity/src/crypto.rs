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
const AAD_DOMAIN_DEVICE_KEY: &[u8] = b"harmony-identity:device-key";
const AAD_DOMAIN_ROOT_KEY: &[u8] = b"harmony-identity:root-key";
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
fn secret_aad(domain: &[u8], version: u32, binding: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(domain.len() + 4 + binding.len() + extra.len());
    aad.extend_from_slice(domain);
    aad.extend_from_slice(&version.to_le_bytes());
    aad.extend_from_slice(binding);
    aad.extend_from_slice(extra);
    aad
}

fn wrapped_dek_aad(version: u32, binding: &[u8], id: &FactorId, kind: FactorKind) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN_WRAPPED_DEK.len() + 4 + binding.len() + 16 + 1);
    aad.extend_from_slice(AAD_DOMAIN_WRAPPED_DEK);
    aad.extend_from_slice(&version.to_le_bytes());
    aad.extend_from_slice(binding);
    aad.extend_from_slice(id.as_bytes());
    aad.push(match kind {
        FactorKind::Password => 0,
        FactorKind::Passkey => 1,
        FactorKind::Keychain => 2,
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
    binding: &[u8],
    dek: &Dek,
    password: &str,
    id: FactorId,
) -> Result<Factor, IdentityError> {
    let params = fresh_pw_params();
    let kek = derive_pw_kek(password, &params)?;
    let aad = wrapped_dek_aad(version, binding, &id, FactorKind::Password);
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
    binding: &[u8],
    dek: &Dek,
    prf: &impl PrfEvaluator,
    id: FactorId,
) -> Result<Factor, IdentityError> {
    let mut salt_pk = [0u8; PRF_SALT_LEN];
    OsRng.fill_bytes(&mut salt_pk);
    let prf_out = prf.evaluate(&salt_pk)?;
    let kek = derive_pk_kek(&prf_out)?;
    let aad = wrapped_dek_aad(version, binding, &id, FactorKind::Passkey);
    let wrapped_dek = seal(kek.bytes(), dek.bytes(), &aad)?;
    Ok(Factor {
        id,
        params: FactorParams::Passkey(PkParams { salt_pk }),
        wrapped_dek,
    })
}

// --- private key seal / recover --------------------------------------------

/// Seal the Ed25519 private key (32-byte seed) under the DEK.
/// Seal the device signing seed under the DEK, bound to this keystore.
pub(crate) fn seal_device_key(
    version: u32,
    binding: &[u8],
    device_key: &SigningKey,
    dek: &Dek,
) -> Result<SealedBox, IdentityError> {
    let aad = secret_aad(AAD_DOMAIN_DEVICE_KEY, version, binding, &[]);
    let seed = Zeroizing::new(device_key.to_bytes());
    seal(dek.bytes(), seed.as_slice(), &aad)
}

/// Open the device signing seed and check it matches the cleartext device key.
pub(crate) fn open_device_key(file: &KeystoreFile, dek: &Dek) -> Result<SigningKey, IdentityError> {
    let aad = secret_aad(
        AAD_DOMAIN_DEVICE_KEY,
        file.format_version,
        &file.binding(),
        &[],
    );
    let key = open_seed(dek, &file.wrapped_device_key, &aad)?;
    if key.verifying_key().to_bytes() != file.device_pubkey {
        return Err(IdentityError::Corrupt);
    }
    Ok(key)
}

/// Seal the root signing seed `R_seq` under the DEK. `seq` is bound into the
/// AAD so a root sealed for one sequence cannot be passed off as another.
pub(crate) fn seal_root_key(
    version: u32,
    binding: &[u8],
    seq: u32,
    root: &SigningKey,
    dek: &Dek,
) -> Result<SealedBox, IdentityError> {
    let aad = secret_aad(AAD_DOMAIN_ROOT_KEY, version, binding, &seq.to_le_bytes());
    let seed = Zeroizing::new(root.to_bytes());
    seal(dek.bytes(), seed.as_slice(), &aad)
}

/// Open the root signing seed sealed for `seq`.
pub(crate) fn open_root_key(
    file: &KeystoreFile,
    sealed: &SealedBox,
    seq: u32,
    dek: &Dek,
) -> Result<SigningKey, IdentityError> {
    let aad = secret_aad(
        AAD_DOMAIN_ROOT_KEY,
        file.format_version,
        &file.binding(),
        &seq.to_le_bytes(),
    );
    open_seed(dek, sealed, &aad)
}

fn open_seed(dek: &Dek, sealed: &SealedBox, aad: &[u8]) -> Result<SigningKey, IdentityError> {
    let plaintext = open(dek.bytes(), sealed, aad).ok_or(IdentityError::Corrupt)?;
    if plaintext.len() != KEY_LEN {
        return Err(IdentityError::Corrupt);
    }
    let mut seed = Zeroizing::new([0u8; KEY_LEN]);
    seed.copy_from_slice(&plaintext);
    Ok(SigningKey::from_bytes(&seed))
}

/// Wrap the DEK under a caller-supplied raw 256-bit KEK (the OS-keychain
/// factor: the KEK is random and lives in the platform secret store).
pub(crate) fn build_keychain_factor(
    version: u32,
    binding: &[u8],
    dek: &Dek,
    kek: &Kek,
    id: FactorId,
) -> Result<Factor, IdentityError> {
    let aad = wrapped_dek_aad(version, binding, &id, FactorKind::Keychain);
    let wrapped_dek = seal(kek.bytes(), dek.bytes(), &aad)?;
    Ok(Factor {
        id,
        params: FactorParams::Keychain,
        wrapped_dek,
    })
}

/// Unlock with the keychain factor `id` and its KEK.
pub(crate) fn unlock_keychain(
    file: &KeystoreFile,
    id: FactorId,
    kek: &Kek,
) -> Result<Dek, IdentityError> {
    let factor = file
        .factors
        .iter()
        .find(|f| f.id == id && matches!(f.params, FactorParams::Keychain))
        .ok_or(IdentityError::NoSuchFactor)?;
    let aad = wrapped_dek_aad(
        file.format_version,
        &file.binding(),
        &id,
        FactorKind::Keychain,
    );
    let bytes =
        open(kek.bytes(), &factor.wrapped_dek, &aad).ok_or(IdentityError::KeychainRejected)?;
    Dek::from_slice(&bytes)
}

pub(crate) fn unlock_password(file: &KeystoreFile, password: &str) -> Result<Dek, IdentityError> {
    for factor in &file.factors {
        if let FactorParams::Password(params) = &factor.params {
            let kek = derive_pw_kek(password, params)?;
            let aad = wrapped_dek_aad(
                file.format_version,
                &file.binding(),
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
                &file.binding(),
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
                &file.binding(),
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
