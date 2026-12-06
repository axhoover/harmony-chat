//! The OpenMLS provider every channel uses, and the device signer.
//!
//! OpenMLS has no hybrid signature scheme, so harmony runs the draft PQ suite
//! `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44` (X-Wing KEM, ML-DSA-44
//! signature scheme code point) and gives the ML-DSA-44 code point harmony's own
//! meaning: a HYBRID Ed25519 + ML-DSA-44 signature (`harmony-sig`). Concretely:
//!
//! - [`DeviceSigner`] is the only MLS signer; it signs with `harmony_sig`.
//! - [`HybridCrypto`] wraps OpenMLS's RustCrypto backend and delegates every
//!   primitive EXCEPT signatures: `verify_signature` for the suite's scheme runs
//!   `harmony_sig::verify` (both components must verify), and every other
//!   scheme, and the backend's own `sign` / `signature_key_gen`, are refused.
//!
//! So every MLS signature (KeyPackages, leaf nodes, commits, application
//! messages, GroupInfo in a Welcome) is hybrid. This is a LOCAL reinterpretation
//! of a code point: a stock MLS client would read our leaf keys as malformed
//! ML-DSA-44 keys and never interoperate. harmony has no such peers; if the IETF
//! assigns a hybrid signature code point, this moves to it (DEFERRED.md #107).

use openmls::prelude::tls_codec::SecretVLBytes;
use openmls::prelude::{Ciphersuite, OpenMlsCrypto, OpenMlsProvider, SignatureScheme};
use openmls_rust_crypto::{MemoryStorage, RustCrypto};
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::types::{
    AeadType, CryptoError as MlsCryptoError, ExporterSecret, HashType, HpkeCiphertext, HpkeConfig,
    HpkeKeyPair, KemOutput,
};

use harmony_core_types::SignatureKey;
use harmony_sig::SigningKey;

use crate::CIPHERSUITE;

/// The MLS signature scheme code point of [`CIPHERSUITE`]; under harmony's
/// provider it means hybrid Ed25519 + ML-DSA-44 (module docs).
pub(crate) const SIGNATURE_SCHEME: SignatureScheme = SignatureScheme::MLDSA44;

const _: () = assert!(matches!(
    CIPHERSUITE,
    Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44
));

/// A device's MLS signer: its hybrid signing key. Built from the seed the
/// keystore exports (`signer_from_device`).
#[derive(Clone, Debug)]
pub struct DeviceSigner {
    key: SigningKey,
}

impl DeviceSigner {
    /// The signer for the device whose 32-byte signing seed this is.
    pub fn from_seed(seed: &[u8; harmony_sig::SEED_LEN]) -> DeviceSigner {
        DeviceSigner {
            key: SigningKey::from_seed(seed),
        }
    }

    /// The device's public key (its leaf signature key).
    pub fn public(&self) -> &SignatureKey {
        self.key.public()
    }

    /// Sign `msg` with the device key (no MLS framing). Crate-internal: the
    /// signal lane adds its own domain.
    pub(crate) fn sign_raw(&self, msg: &[u8]) -> Result<Vec<u8>, harmony_sig::SigError> {
        self.key.sign(msg)
    }
}

impl Signer for DeviceSigner {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.key
            .sign(payload)
            .map_err(|_| SignerError::SigningError)
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SIGNATURE_SCHEME
    }
}

/// RustCrypto for everything but signatures, which are hybrid (module docs).
#[derive(Default, Debug)]
pub struct HybridCrypto {
    inner: RustCrypto,
}

impl OpenMlsCrypto for HybridCrypto {
    fn supports(&self, ciphersuite: Ciphersuite) -> Result<(), MlsCryptoError> {
        if ciphersuite == CIPHERSUITE {
            self.inner.supports(ciphersuite)
        } else {
            Err(MlsCryptoError::UnsupportedCiphersuite)
        }
    }

    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        vec![CIPHERSUITE]
    }

    fn hkdf_extract(
        &self,
        hash_type: HashType,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<SecretVLBytes, MlsCryptoError> {
        self.inner.hkdf_extract(hash_type, salt, ikm)
    }

    fn hmac(
        &self,
        hash_type: HashType,
        key: &[u8],
        message: &[u8],
    ) -> Result<SecretVLBytes, MlsCryptoError> {
        self.inner.hmac(hash_type, key, message)
    }

    fn hkdf_expand(
        &self,
        hash_type: HashType,
        prk: &[u8],
        info: &[u8],
        okm_len: usize,
    ) -> Result<SecretVLBytes, MlsCryptoError> {
        self.inner.hkdf_expand(hash_type, prk, info, okm_len)
    }

    fn hash(&self, hash_type: HashType, data: &[u8]) -> Result<Vec<u8>, MlsCryptoError> {
        self.inner.hash(hash_type, data)
    }

    fn aead_encrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        data: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, MlsCryptoError> {
        self.inner.aead_encrypt(alg, key, data, nonce, aad)
    }

    fn aead_decrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        ct_tag: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, MlsCryptoError> {
        self.inner.aead_decrypt(alg, key, ct_tag, nonce, aad)
    }

    /// Refused: device keys come from the keystore, never from the provider.
    fn signature_key_gen(
        &self,
        _alg: SignatureScheme,
    ) -> Result<(Vec<u8>, Vec<u8>), MlsCryptoError> {
        Err(MlsCryptoError::UnsupportedSignatureScheme)
    }

    /// The hybrid check for the suite's scheme; every other scheme is refused,
    /// so a plain Ed25519 / ML-DSA signature never verifies here.
    fn verify_signature(
        &self,
        alg: SignatureScheme,
        data: &[u8],
        pk: &[u8],
        signature: &[u8],
    ) -> Result<(), MlsCryptoError> {
        if alg != SIGNATURE_SCHEME {
            return Err(MlsCryptoError::UnsupportedSignatureScheme);
        }
        harmony_sig::verify_raw(pk, data, signature).map_err(|e| match e {
            harmony_sig::SigError::BadKey => MlsCryptoError::InvalidLength,
            _ => MlsCryptoError::InvalidSignature,
        })
    }

    /// Refused: [`DeviceSigner`] signs; raw private keys never reach OpenMLS.
    fn sign(
        &self,
        _alg: SignatureScheme,
        _data: &[u8],
        _key: &[u8],
    ) -> Result<Vec<u8>, MlsCryptoError> {
        Err(MlsCryptoError::UnsupportedSignatureScheme)
    }

    fn hpke_seal(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        aad: &[u8],
        ptxt: &[u8],
    ) -> Result<HpkeCiphertext, MlsCryptoError> {
        self.inner.hpke_seal(config, pk_r, info, aad, ptxt)
    }

    fn hpke_open(
        &self,
        config: HpkeConfig,
        input: &HpkeCiphertext,
        sk_r: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, MlsCryptoError> {
        self.inner.hpke_open(config, input, sk_r, info, aad)
    }

    fn hpke_setup_sender_and_export(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<(KemOutput, ExporterSecret), MlsCryptoError> {
        self.inner.hpke_setup_sender_and_export(
            config,
            pk_r,
            info,
            exporter_context,
            exporter_length,
        )
    }

    fn hpke_setup_receiver_and_export(
        &self,
        config: HpkeConfig,
        enc: &[u8],
        sk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<ExporterSecret, MlsCryptoError> {
        self.inner.hpke_setup_receiver_and_export(
            config,
            enc,
            sk_r,
            info,
            exporter_context,
            exporter_length,
        )
    }

    fn derive_hpke_keypair(
        &self,
        config: HpkeConfig,
        ikm: &[u8],
    ) -> Result<HpkeKeyPair, MlsCryptoError> {
        self.inner.derive_hpke_keypair(config, ikm)
    }
}

/// The provider behind every [`crate::ChannelGroup`] and
/// [`crate::PendingMember`]: [`HybridCrypto`], RustCrypto's RNG, and the
/// in-memory storage whose map `save_state` snapshots.
#[derive(Default, Debug)]
pub struct HarmonyProvider {
    crypto: HybridCrypto,
    storage: MemoryStorage,
}

impl OpenMlsProvider for HarmonyProvider {
    type CryptoProvider = HybridCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = MemoryStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto.inner
    }
}
