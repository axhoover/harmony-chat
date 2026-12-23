//! The NEWCOMER SECRET seal: how an admitting member hands a newcomer a 32-byte
//! secret (the space's gossip topic key, #105) over a channel that is NOT private
//! to the newcomer, such as the space's relay folder, where anyone holding the
//! invite could read a plain copy (docs/relay.md §8).
//!
//! ```text
//! k_new[E] = MLS-Exporter("harmony newcomer secret v1", group id, 32)
//! sealed   = u64be(E) ‖ nonce[24] ‖ XChaCha20-Poly1305_{k_new[E]}(secret ; aad)
//! aad      = "harmony-newcomer-aad:v1" ‖ u64be(len(gid)) ‖ gid ‖ u64be(E)
//! ```
//!
//! The admitter seals under the epoch its add-commit created, which is exactly the
//! epoch the Welcome places the newcomer in. Only members of that epoch (the
//! admitter, the newcomer and everyone else already holding the secret) can derive
//! the key, so the secret is exactly as private as the Welcome. The seal carries
//! no signature: every holder of the key is a member of the epoch and already holds
//! the secret, so authenticity beyond "a member of epoch E" adds nothing.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use openmls::prelude::{OpenMlsProvider, OpenMlsRand};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::group::SpaceGroup;

/// The MLS exporter label for the per-epoch newcomer-secret key.
pub const NEWCOMER_EXPORTER_LABEL: &[u8] = b"harmony newcomer secret v1";
const AAD_DOMAIN: &[u8] = b"harmony-newcomer-aad:v1";
const NONCE_LEN: usize = 24;
const SECRET_LEN: usize = 32;
const TAG_LEN: usize = 16;
/// The exact length of a sealed newcomer secret.
pub const NEWCOMER_SEALED_LEN: usize = 8 + NONCE_LEN + SECRET_LEN + TAG_LEN;

fn reject(reason: &str) -> CryptoError {
    CryptoError::SignalRejected(format!("newcomer secret: {reason}"))
}

impl SpaceGroup {
    fn newcomer_key(&self) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let secret = self.export_secret(NEWCOMER_EXPORTER_LABEL, self.group_id(), 32)?;
        if secret.len() != 32 {
            return Err(reject("bad exporter length"));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&secret);
        Ok(key)
    }

    fn newcomer_aad(&self, epoch: u64) -> Vec<u8> {
        let gid = self.group_id();
        let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + 16 + gid.len());
        aad.extend_from_slice(AAD_DOMAIN);
        aad.extend_from_slice(&(gid.len() as u64).to_be_bytes());
        aad.extend_from_slice(gid);
        aad.extend_from_slice(&epoch.to_be_bytes());
        aad
    }

    /// Seal `secret` for a newcomer under the CURRENT epoch.
    pub fn seal_newcomer_secret(&self, secret: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
        let epoch = self.current_epoch();
        let key = self.newcomer_key()?;
        let nonce: [u8; NONCE_LEN] = self
            .provider
            .rand()
            .random_array()
            .map_err(|e| CryptoError::Mls(format!("newcomer nonce: {e:?}")))?;
        let aad = self.newcomer_aad(epoch);
        let ct = XChaCha20Poly1305::new(key.as_slice().into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: secret,
                    aad: &aad,
                },
            )
            .map_err(|_| reject("seal failed"))?;
        let mut out = Vec::with_capacity(NEWCOMER_SEALED_LEN);
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Open a newcomer secret sealed under our CURRENT epoch. Errors:
    /// [`CryptoError::SignalEpochUnknown`] for another epoch and
    /// [`CryptoError::SignalRejected`] for anything that does not authenticate.
    pub fn open_newcomer_secret(&self, sealed: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        if sealed.len() != NEWCOMER_SEALED_LEN {
            return Err(reject("bad length"));
        }
        let (epoch_bytes, rest) = sealed.split_at(8);
        let (nonce, ct) = rest.split_at(NONCE_LEN);
        let mut e = [0u8; 8];
        e.copy_from_slice(epoch_bytes);
        let epoch = u64::from_be_bytes(e);
        if epoch != self.current_epoch() {
            return Err(CryptoError::SignalEpochUnknown(epoch));
        }
        let key = self.newcomer_key()?;
        let aad = self.newcomer_aad(epoch);
        let plain = Zeroizing::new(
            XChaCha20Poly1305::new(key.as_slice().into())
                .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
                .map_err(|_| reject("does not decrypt"))?,
        );
        if plain.len() != SECRET_LEN {
            return Err(reject("bad secret length"));
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&plain);
        Ok(out)
    }
}
