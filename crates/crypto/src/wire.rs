//! Boundary codecs: the identity↔MLS-credential helpers and the opaque
//! group-state snapshot encoding. Nothing here mutates a live group.

use std::collections::HashMap;

use harmony_core_types::IdentityId;
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::{
    BasicCredential, Credential, CredentialWithKey, MlsMessageBodyIn, MlsMessageIn, SignatureScheme,
};
use openmls_basic_credential::SignatureKeyPair;

use crate::error::CryptoError;

/// Build the MLS signer for this crate's ciphersuite from a long-term Ed25519
/// key exported by `harmony-identity`.
///
/// This closes the identity <-> MLS-signature binding seam: `seed` is the 32-byte
/// Ed25519 private seed (from `Keystore::export_signing_seed`) and `identity` is
/// the matching public key (also the credential identity). The signature scheme is
/// pinned to the crate's `CIPHERSUITE` Ed25519 so the signer can never disagree
/// with the group ciphersuite.
pub fn signer_from_identity(seed: &[u8; 32], identity: &IdentityId) -> SignatureKeyPair {
    // ED25519 is the signature scheme of CIPHERSUITE
    // (MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519); they must stay in lock-step.
    SignatureKeyPair::from_raw(SignatureScheme::ED25519, seed.to_vec(), identity.0.to_vec())
}

/// Read the harmony [`IdentityId`] a published KeyPackage was built for, WITHOUT
/// verifying the package's signature.
///
/// The credential identity bytes ARE the [`IdentityId`] (see [`credential_with_key`]).
/// This is deliberately an UNVERIFIED read used only to make a routing/membership
/// decision (is this would-be member already in the group?). The real
/// `ChannelGroup::add_member` re-deserializes and VALIDATES the key package before it
/// touches any group state, so a forged credential here can at worst make us SKIP an
/// add — never admit an unverified member.
pub fn identity_in_key_package(key_package_bytes: &[u8]) -> Result<IdentityId, CryptoError> {
    let key_package = match MlsMessageIn::tls_deserialize_exact(key_package_bytes)
        .map_err(CryptoError::mls)?
        .extract()
    {
        MlsMessageBodyIn::KeyPackage(kp) => kp,
        _ => return Err(CryptoError::Mls("expected a KeyPackage message".into())),
    };
    let credential = key_package.unverified_credential();
    identity_from_credential(&credential.credential)
}

/// Recover an [`IdentityId`] from an MLS-authenticated [`Credential`].
///
/// The inverse of [`credential_with_key`]: we always issue BasicCredentials whose
/// serialized content is exactly the 32 [`IdentityId`] bytes, so a processed
/// message's credential deserializes straight back to the author's harmony
/// identity. A credential whose content is not 32 bytes is not one of ours (or is
/// malformed) and surfaces as a typed [`CryptoError`] rather than a panic.
pub(crate) fn identity_from_credential(credential: &Credential) -> Result<IdentityId, CryptoError> {
    let bytes: [u8; 32] = credential
        .serialized_content()
        .try_into()
        .map_err(|_| CryptoError::Mls("credential identity is not 32 bytes".into()))?;
    Ok(IdentityId(bytes))
}

/// Enforce harmony's leaf-identity binding: a leaf's BasicCredential identity MUST
/// equal its leaf signature key. Both are the 32-byte Ed25519 identity public key.
///
/// THIS IS THE SINGLE SOURCE OF TRUTH for the binding and the one check that closes
/// the in-group impersonation gap OpenMLS leaves open (SECURITY #1). OpenMLS verifies
/// a leaf's signature against the leaf's OWN `signature_key` and validates only the
/// credential's TYPE/capabilities — it never checks that the credential bytes equal
/// the signature key. Because harmony derives the author [`IdentityId`] from the
/// credential bytes ([`identity_from_credential`]), a leaf with `credential = victim`
/// but `signature_key = attacker` would self-sign validly yet be attributed to the
/// victim. Callers MUST run this on every leaf the group would ever trust (on add,
/// when a commit seats/rotates a leaf, and when joining from a Welcome); once they
/// do, `credential == signature_key == IdentityId` for every trusted leaf, so
/// [`identity_from_credential`] is sound.
///
/// Returns [`CryptoError::LeafIdentityMismatch`] on a mismatch, and a typed
/// [`CryptoError::Mls`] for a credential whose content is not 32 bytes (a credential
/// that is not one of ours). Never panics.
pub(crate) fn verify_leaf_binding(
    credential: &Credential,
    signature_key: &[u8],
) -> Result<(), CryptoError> {
    let credential_identity: [u8; 32] = credential
        .serialized_content()
        .try_into()
        .map_err(|_| CryptoError::Mls("credential identity is not 32 bytes".into()))?;
    if credential_identity.as_slice() != signature_key {
        return Err(CryptoError::LeafIdentityMismatch);
    }
    Ok(())
}

/// Build the `CredentialWithKey` that binds an [`IdentityId`] to a signer's
/// public key. The credential identity bytes ARE the harmony identity.
pub(crate) fn credential_with_key(
    signer: &SignatureKeyPair,
    identity: &IdentityId,
) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(identity.0.to_vec()).into(),
        signature_key: signer.public().into(),
    }
}

// === Group-state snapshot codec (PERSISTENCE PATH (A); see ChannelGroup) ===
//
// The pinned `openmls_rust_crypto` provider keeps all MLS state in an in-memory
// `MemoryStorage` whose backing `values: RwLock<HashMap<Vec<u8>, Vec<u8>>>` map is
// public. `ChannelGroup::save_state`/`load_state` snapshot that map verbatim;
// `harmony-store` stores the bytes durably and NEVER inspects them, so the
// (de)serialization lives here. Encoding: `count:u64` then `count` records of
// `klen:u64 ‖ key ‖ vlen:u64 ‖ value`, all little-endian.

/// Encode the provider's storage map as the length-prefixed snapshot blob.
pub(crate) fn encode_kv(map: &HashMap<Vec<u8>, Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(map.len() as u64).to_le_bytes());
    for (k, v) in map {
        out.extend_from_slice(&(k.len() as u64).to_le_bytes());
        out.extend_from_slice(k);
        out.extend_from_slice(&(v.len() as u64).to_le_bytes());
        out.extend_from_slice(v);
    }
    out
}

/// Inverse of [`encode_kv`]. Framing errors (truncated input, lengths that run
/// past the buffer) are typed, never a panic.
pub(crate) fn decode_kv(bytes: &[u8]) -> Result<HashMap<Vec<u8>, Vec<u8>>, CryptoError> {
    let mut cur = bytes;
    let count = read_u64(&mut cur)?;
    let mut map = HashMap::new();
    for _ in 0..count {
        let klen = read_u64(&mut cur)? as usize;
        let key = read_bytes(&mut cur, klen)?;
        let vlen = read_u64(&mut cur)? as usize;
        let value = read_bytes(&mut cur, vlen)?;
        map.insert(key, value);
    }
    Ok(map)
}

fn read_u64(cur: &mut &[u8]) -> Result<u64, CryptoError> {
    if cur.len() < 8 {
        return Err(CryptoError::Mls("truncated group-state snapshot".into()));
    }
    let (head, tail) = cur.split_at(8);
    let mut buf = [0u8; 8];
    buf.copy_from_slice(head);
    *cur = tail;
    Ok(u64::from_le_bytes(buf))
}

fn read_bytes(cur: &mut &[u8], len: usize) -> Result<Vec<u8>, CryptoError> {
    if cur.len() < len {
        return Err(CryptoError::Mls("truncated group-state snapshot".into()));
    }
    let (head, tail) = cur.split_at(len);
    *cur = tail;
    Ok(head.to_vec())
}
