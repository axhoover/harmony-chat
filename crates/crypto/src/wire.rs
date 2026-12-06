//! Boundary codecs: the device-credential↔MLS-credential helpers. Nothing here
//! mutates a live group.

use harmony_account::{AccountError, DeviceCredential, VerifiedDevice};
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::{
    BasicCredential, Credential, CredentialWithKey, MlsMessageBodyIn, MlsMessageIn, SignatureScheme,
};
use openmls_basic_credential::SignatureKeyPair;

use crate::error::CryptoError;

/// Build the MLS signer for this crate's ciphersuite from a DEVICE's Ed25519
/// key exported by `harmony-identity` (`Keystore::export_device_seed`).
///
/// `device_key` is the matching public key: the leaf signature key that the
/// device's credential certifies. The signature scheme is pinned to the crate's
/// `CIPHERSUITE` Ed25519 so the signer can never disagree with the group.
pub fn signer_from_device(seed: &[u8; 32], device_key: &[u8; 32]) -> SignatureKeyPair {
    // ED25519 is the signature scheme of CIPHERSUITE
    // (MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519); they must stay in lock-step.
    SignatureKeyPair::from_raw(SignatureScheme::ED25519, seed.to_vec(), device_key.to_vec())
}

/// Read the DEVICE a published KeyPackage was built for, checking its
/// credential (account log + device cert, bound to the leaf signature key) but
/// NOT the KeyPackage signature.
///
/// Used only for routing/membership decisions (is this device already in the
/// group?). `ChannelGroup::add_member` re-deserializes and VALIDATES the key
/// package before touching any group state, so a forged package here can at
/// worst make us SKIP an add, never admit an unverified member.
pub fn device_in_key_package(key_package_bytes: &[u8]) -> Result<VerifiedDevice, CryptoError> {
    let key_package = match MlsMessageIn::tls_deserialize_exact(key_package_bytes)
        .map_err(CryptoError::mls)?
        .extract()
    {
        MlsMessageBodyIn::KeyPackage(kp) => kp,
        _ => return Err(CryptoError::Mls("expected a KeyPackage message".into())),
    };
    let credential = key_package.unverified_credential();
    verify_leaf_binding(&credential.credential, credential.signature_key.as_slice())
}

/// Enforce harmony's leaf binding (identity v2): a leaf's BasicCredential MUST
/// be a valid `DeviceCredential` — an account log and a device certificate
/// signed by that account's current root — whose certified device key EQUALS the
/// leaf's signature key. Returns the verified device (account + device key).
///
/// THIS IS THE SINGLE SOURCE OF TRUTH for the binding and the check that closes
/// the in-group impersonation gap OpenMLS leaves open (SECURITY #1). OpenMLS
/// verifies a leaf's signature against the leaf's OWN `signature_key` and checks
/// only the credential's TYPE; it never interprets the credential. Because
/// harmony attributes a leaf's traffic to the credential's account, a leaf whose
/// credential names a victim's account but whose signature key is the
/// attacker's would self-sign validly yet be attributed to the victim. Callers
/// MUST run this on every leaf the group would ever trust (on add, when a commit
/// seats/rotates a leaf, and when joining from a Welcome).
///
/// Does NOT check revocation (the credential is self-contained, not fresh): the
/// engine runs each device through its cached account state as well.
///
/// Errors: [`CryptoError::LeafIdentityMismatch`] if the certified key is not the
/// leaf's signature key; [`CryptoError::InvalidCredential`] for anything else
/// (undecodable credential, bad log, bad or retired cert). Never panics.
pub(crate) fn verify_leaf_binding(
    credential: &Credential,
    signature_key: &[u8],
) -> Result<VerifiedDevice, CryptoError> {
    let cred = DeviceCredential::from_bytes(credential.serialized_content())
        .map_err(|e| CryptoError::InvalidCredential(e.to_string()))?;
    cred.verify(signature_key).map_err(|e| match e {
        AccountError::DeviceKeyMismatch => CryptoError::LeafIdentityMismatch,
        other => CryptoError::InvalidCredential(other.to_string()),
    })
}

/// Build the `CredentialWithKey` for this device's leaves: the credential bytes
/// are its encoded `DeviceCredential`, the signature key its device key.
pub(crate) fn credential_with_key(
    signer: &SignatureKeyPair,
    credential: &DeviceCredential,
) -> Result<CredentialWithKey, CryptoError> {
    if credential.cert.body.device_key.as_slice() != signer.public() {
        return Err(CryptoError::LeafIdentityMismatch);
    }
    let bytes = credential
        .to_bytes()
        .map_err(|e| CryptoError::InvalidCredential(e.to_string()))?;
    Ok(CredentialWithKey {
        credential: BasicCredential::new(bytes).into(),
        signature_key: signer.public().into(),
    })
}
