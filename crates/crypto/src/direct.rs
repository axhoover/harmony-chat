//! The DIRECT SEAL: encrypt a payload to chosen DEVICES of a space, using the
//! HPKE encryption key each device's leaf already has in that space's ratchet tree.
//! It is how a direct-message request (and a note to one's own other devices)
//! reaches a device that has never talked to us, with nobody online at the same
//! time and no key directory (docs/direct-messages.md).
//!
//! ```text
//! info     = "harmony direct seal v1" ‖ u64be(len(gid)) ‖ gid
//! wrap_i   = HPKE-Seal_{leaf_i encryption key}(info, aad = "", k)          k = 32 random bytes
//! rcpt     = u16be(n) ‖ n × ( u16be(len kem) ‖ kem ‖ u16be(len ct) ‖ ct )
//! bind     = u64be(len(gid)) ‖ gid ‖ u64be(E) ‖ SHA-384(rcpt)
//! sig      = HybridSig_{sender device}("harmony-direct-sig:v1" ‖ bind ‖ payload)
//! body     = XChaCha20-Poly1305_k(nonce, u16be(len dk) ‖ dk ‖ sig ‖ payload ; "harmony-direct-aad:v1" ‖ bind)
//! seal     = "hds1" ‖ u64be(E) ‖ rcpt ‖ nonce[24] ‖ body
//! ```
//!
//! - **Who can open it**: only a device holding the private key of one of the
//!   recipient leaves. A device that has no leaf in a space we share has no key we
//!   can seal to, which is how "only people who share a space" is enforced by MLS
//!   itself. The recipient list names no leaf: a recipient tries each wrap.
//! - **Who sent it**: the hybrid signature by the sender's device key, which the
//!   recipient checks against a device that has a leaf in its OWN current view of
//!   the space (so a removed device cannot send one), never against our own device.
//! - **Which key**: the leaf key as of the sender's epoch `E`. A recipient whose
//!   leaf key changed since (its own commit) can no longer open it and the sender
//!   re-seals; a recipient that is merely behind still can (the key is the same).
//!   Forward secrecy therefore lasts until the recipient's next own commit.
//! - The HPKE `info` carries this construction's own label, so a direct seal can
//!   never be confused with an MLS `EncryptWithLabel` (labels start "MLS 1.0 ").
//!
//! The private key of our own leaf is read from the OpenMLS provider's storage
//! (the current epoch's key pairs), where OpenMLS keeps it for decrypting
//! UpdatePaths; it never leaves this crate.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use harmony_account::VerifiedDevice;
use harmony_core_types::SignatureKey;
use openmls::prelude::tls_codec::VLBytes;
use openmls::prelude::{OpenMlsCrypto, OpenMlsProvider, OpenMlsRand};
use openmls_traits::storage::{traits as storage_traits, StorageProvider, CURRENT_VERSION};
use openmls_traits::types::{HashType, HpkeCiphertext, HpkePrivateKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::group::SpaceGroup;
use crate::provider::DeviceSigner;
use crate::CIPHERSUITE;

const MAGIC: &[u8; 4] = b"hds1";
const INFO_LABEL: &[u8] = b"harmony direct seal v1";
const SIG_DOMAIN: &[u8] = b"harmony-direct-sig:v1";
const AAD_DOMAIN: &[u8] = b"harmony-direct-aad:v1";
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const SIG_LEN: usize = harmony_core_types::SIGNATURE_LEN;
/// The most devices one seal may name.
pub const MAX_DIRECT_RECIPIENTS: usize = 16;
/// The largest payload a direct seal carries (a KeyPackage is ~16.5 KiB, plus the
/// first messages of a request).
pub const MAX_DIRECT_PAYLOAD: usize = 64 * 1024;

/// A direct seal that opened and verified.
#[derive(Debug, Clone)]
pub struct OpenedDirect {
    /// The epoch the sender sealed under.
    pub epoch: u64,
    /// The sending device, as it has a leaf in our current view of the space.
    pub sender: VerifiedDevice,
    /// The opaque payload.
    pub payload: Vec<u8>,
}

/// OpenMLS's `EncryptionKeyPair` as it is serialized in storage, mirrored here
/// because OpenMLS keeps the type crate-private. Only its serde shape matters.
#[derive(Serialize, Deserialize)]
struct StoredKeyPair {
    public_key: StoredKey<VLBytes>,
    private_key: StoredKey<HpkePrivateKey>,
}

#[derive(Serialize, Deserialize)]
struct StoredKey<T> {
    key: T,
}

impl openmls_traits::storage::Entity<CURRENT_VERSION> for StoredKeyPair {}
impl storage_traits::HpkeKeyPair<CURRENT_VERSION> for StoredKeyPair {}

fn reject(reason: &str) -> CryptoError {
    CryptoError::DirectRejected(reason.to_string())
}

fn be_len(len: usize) -> [u8; 8] {
    (len as u64).to_be_bytes()
}

fn put_u16_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CryptoError> {
    let len = u16::try_from(bytes.len()).map_err(|_| reject("field too long"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// A tiny cursor over the seal bytes.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CryptoError> {
        if self.rest.len() < n {
            return Err(reject("truncated"));
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    fn u16(&mut self) -> Result<usize, CryptoError> {
        let b = self.take(2)?;
        Ok(usize::from(u16::from_be_bytes([b[0], b[1]])))
    }

    fn u64(&mut self) -> Result<u64, CryptoError> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }

    fn u16_bytes(&mut self) -> Result<&'a [u8], CryptoError> {
        let n = self.u16()?;
        self.take(n)
    }
}

impl SpaceGroup {
    fn direct_info(&self) -> Vec<u8> {
        let gid = self.group_id();
        let mut info = Vec::with_capacity(INFO_LABEL.len() + 8 + gid.len());
        info.extend_from_slice(INFO_LABEL);
        info.extend_from_slice(&be_len(gid.len()));
        info.extend_from_slice(gid);
        info
    }

    fn direct_bind(&self, epoch: u64, rcpt: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let gid = self.group_id();
        let digest = self
            .provider
            .crypto()
            .hash(HashType::Sha2_384, rcpt)
            .map_err(|e| CryptoError::Mls(format!("direct seal hash: {e:?}")))?;
        let mut bind = Vec::with_capacity(16 + gid.len() + digest.len());
        bind.extend_from_slice(&be_len(gid.len()));
        bind.extend_from_slice(gid);
        bind.extend_from_slice(&epoch.to_be_bytes());
        bind.extend_from_slice(&digest);
        Ok(bind)
    }

    /// The HPKE private key of our OWN leaf in the current epoch, read from the
    /// provider's storage. `None` when OpenMLS holds no key pair matching our
    /// leaf's public encryption key (which would be a bug, not an attack).
    pub(crate) fn own_leaf_private_key(&self) -> Result<Option<HpkePrivateKey>, CryptoError> {
        let Some(own) = self.mls().own_leaf_node() else {
            return Ok(None);
        };
        let own_index = self.mls().own_leaf_index();
        let Some(public) = self
            .mls()
            .members()
            .find(|m| m.index == own_index)
            .map(|m| m.encryption_key)
        else {
            return Ok(None);
        };
        let pairs: Vec<StoredKeyPair> = self
            .provider
            .storage()
            .encryption_epoch_key_pairs(
                self.mls().group_id(),
                &self.mls().epoch(),
                self.mls().own_leaf_index().u32(),
            )
            .map_err(|e| CryptoError::Mls(format!("reading leaf key pairs: {e:?}")))?;
        if let Some(pair) = pairs
            .into_iter()
            .find(|p| p.public_key.key.as_slice() == public.as_slice())
        {
            return Ok(Some(pair.private_key.key));
        }
        // A leaf that has not committed since it joined still uses the key pair
        // of its KeyPackage, stored by public key.
        let single: Option<StoredKeyPair> = self
            .provider
            .storage()
            .encryption_key_pair(own.encryption_key())
            .map_err(|e| CryptoError::Mls(format!("reading leaf key pair: {e:?}")))?;
        Ok(single
            .filter(|p| p.public_key.key.as_slice() == public.as_slice())
            .map(|p| p.private_key.key))
    }

    /// The public HPKE encryption key of the leaf of `device`, if it has one.
    pub fn device_encryption_key(&self, device: &SignatureKey) -> Option<Vec<u8>> {
        let leaf = self.leaf_index_of_device(device)?;
        self.mls()
            .members()
            .find(|m| m.index.u32() == leaf)
            .map(|m| m.encryption_key)
    }

    /// Seal `payload` to the leaves of `recipients` (device keys) in the current
    /// epoch, signed as our own device. Every recipient must have a leaf here and
    /// must not be our own device.
    pub fn seal_direct(
        &self,
        signer: &DeviceSigner,
        recipients: &[SignatureKey],
        payload: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if recipients.is_empty() || recipients.len() > MAX_DIRECT_RECIPIENTS {
            return Err(reject("bad recipient count"));
        }
        if payload.len() > MAX_DIRECT_PAYLOAD {
            return Err(reject("payload too large"));
        }
        if recipients.iter().any(|r| r == signer.public()) {
            return Err(reject("cannot seal to our own device"));
        }
        let crypto = self.provider.crypto();
        let info = self.direct_info();
        let key: Zeroizing<[u8; KEY_LEN]> = Zeroizing::new(
            self.provider
                .rand()
                .random_array()
                .map_err(|e| CryptoError::Mls(format!("direct key: {e:?}")))?,
        );

        let mut rcpt = Vec::new();
        let n = u16::try_from(recipients.len()).map_err(|_| reject("too many recipients"))?;
        rcpt.extend_from_slice(&n.to_be_bytes());
        for device in recipients {
            let pk = self
                .device_encryption_key(device)
                .ok_or_else(|| reject("recipient has no leaf in this space"))?;
            let wrapped = crypto
                .hpke_seal(CIPHERSUITE.hpke_config(), &pk, &info, &[], key.as_slice())
                .map_err(|e| CryptoError::Mls(format!("direct hpke seal: {e:?}")))?;
            put_u16_bytes(&mut rcpt, wrapped.kem_output.as_slice())?;
            put_u16_bytes(&mut rcpt, wrapped.ciphertext.as_slice())?;
        }

        let epoch = self.current_epoch();
        let bind = self.direct_bind(epoch, &rcpt)?;
        let mut to_sign = Vec::with_capacity(SIG_DOMAIN.len() + bind.len() + payload.len());
        to_sign.extend_from_slice(SIG_DOMAIN);
        to_sign.extend_from_slice(&bind);
        to_sign.extend_from_slice(payload);
        let sig = signer
            .sign_raw(&to_sign)
            .map_err(|e| CryptoError::Mls(format!("direct signing failed: {e}")))?;
        if sig.len() != SIG_LEN {
            return Err(reject("unexpected signature length"));
        }

        let mut msg = Zeroizing::new(Vec::with_capacity(2 + 64 + SIG_LEN + payload.len()));
        put_u16_bytes(&mut msg, signer.public().as_bytes())?;
        msg.extend_from_slice(&sig);
        msg.extend_from_slice(payload);
        let nonce: [u8; NONCE_LEN] = self
            .provider
            .rand()
            .random_array()
            .map_err(|e| CryptoError::Mls(format!("direct nonce: {e:?}")))?;
        let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + bind.len());
        aad.extend_from_slice(AAD_DOMAIN);
        aad.extend_from_slice(&bind);
        let body = XChaCha20Poly1305::new(key.as_slice().into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &msg,
                    aad: &aad,
                },
            )
            .map_err(|_| reject("seal failed"))?;

        let mut out = Vec::with_capacity(4 + 8 + rcpt.len() + NONCE_LEN + body.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&rcpt);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Open a direct seal addressed to one of our own leaf's keys.
    ///
    /// Errors: [`CryptoError::DirectNotForUs`] when no wrap opens with our leaf key
    /// (sealed to someone else, or to a key of ours that a commit has replaced:
    /// benign, the caller drops it), and [`CryptoError::DirectRejected`] for a
    /// malformed seal, a bad signature, our own device, or a sender with no leaf in
    /// our current view of the space.
    pub fn open_direct(&self, seal: &[u8]) -> Result<OpenedDirect, CryptoError> {
        let mut r = Reader { rest: seal };
        if r.take(4)? != MAGIC {
            return Err(reject("not a direct seal"));
        }
        let epoch = r.u64()?;
        let rcpt_start = seal.len() - r.rest.len();
        let n = r.u16()?;
        if n == 0 || n > MAX_DIRECT_RECIPIENTS {
            return Err(reject("bad recipient count"));
        }
        let mut wraps = Vec::with_capacity(n);
        for _ in 0..n {
            let kem = r.u16_bytes()?;
            let ct = r.u16_bytes()?;
            wraps.push((kem, ct));
        }
        let rcpt_end = seal.len() - r.rest.len();
        let rcpt = &seal[rcpt_start..rcpt_end];
        let nonce = r.take(NONCE_LEN)?;
        let body = r.rest;

        let sk = self
            .own_leaf_private_key()?
            .ok_or_else(|| reject("no private key for our leaf"))?;
        let crypto = self.provider.crypto();
        let info = self.direct_info();
        let key = wraps
            .iter()
            .find_map(|(kem, ct)| {
                let input = HpkeCiphertext {
                    kem_output: kem.to_vec().into(),
                    ciphertext: ct.to_vec().into(),
                };
                crypto
                    .hpke_open(CIPHERSUITE.hpke_config(), &input, &sk, &info, &[])
                    .ok()
            })
            .map(Zeroizing::new)
            .ok_or(CryptoError::DirectNotForUs)?;
        if key.len() != KEY_LEN {
            return Err(reject("bad wrapped key"));
        }

        let bind = self.direct_bind(epoch, rcpt)?;
        let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + bind.len());
        aad.extend_from_slice(AAD_DOMAIN);
        aad.extend_from_slice(&bind);
        let plain = Zeroizing::new(
            XChaCha20Poly1305::new(key.as_slice().into())
                .decrypt(
                    XNonce::from_slice(nonce),
                    Payload {
                        msg: body,
                        aad: &aad,
                    },
                )
                .map_err(|_| reject("does not decrypt"))?,
        );

        let mut p = Reader { rest: &plain };
        let dk =
            SignatureKey::from_bytes(p.u16_bytes()?).ok_or_else(|| reject("bad sender key"))?;
        let sig = p.take(SIG_LEN)?;
        let payload = p.rest;

        if self
            .mls()
            .own_leaf_node()
            .is_some_and(|own| own.signature_key().as_slice() == dk.as_bytes())
        {
            return Err(reject("sealed by our own device"));
        }
        let sender = self
            .devices()
            .into_iter()
            .map(|(_, d)| d)
            .find(|d| d.device_key == dk)
            .ok_or_else(|| reject("sender has no leaf in this space"))?;
        let mut signed = Vec::with_capacity(SIG_DOMAIN.len() + bind.len() + payload.len());
        signed.extend_from_slice(SIG_DOMAIN);
        signed.extend_from_slice(&bind);
        signed.extend_from_slice(payload);
        harmony_sig::verify(&dk, &signed, sig).map_err(|_| reject("bad signature"))?;

        Ok(OpenedDirect {
            epoch,
            sender,
            payload: payload.to_vec(),
        })
    }
}

/// The key of a direct conversation's CARRIED BODIES (docs/direct-messages.md):
/// an envelope's body is `nonce[24] ‖ XChaCha20-Poly1305_key(nonce, plaintext ; aad)`.
/// The key is derived by the caller from the conversation's carrier key; the
/// carrying space only lends its RNG.
impl SpaceGroup {
    /// Seal `plaintext` under `key` with a fresh random nonce.
    pub fn seal_carried_body(
        &self,
        key: &[u8; KEY_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let nonce: [u8; NONCE_LEN] = self
            .provider
            .rand()
            .random_array()
            .map_err(|e| CryptoError::Mls(format!("carried nonce: {e:?}")))?;
        let body = XChaCha20Poly1305::new(key.as_slice().into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| reject("carried seal failed"))?;
        let mut out = Vec::with_capacity(NONCE_LEN + body.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&body);
        Ok(out)
    }
}

/// Open a body sealed by [`SpaceGroup::seal_carried_body`]. A wrong key, AAD or a
/// tampered body is [`CryptoError::DirectNotForUs`].
pub fn open_carried_body(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if sealed.len() < NONCE_LEN {
        return Err(CryptoError::DirectNotForUs);
    }
    let (nonce, body) = sealed.split_at(NONCE_LEN);
    XChaCha20Poly1305::new(key.as_slice().into())
        .decrypt(XNonce::from_slice(nonce), Payload { msg: body, aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::DirectNotForUs)
}
