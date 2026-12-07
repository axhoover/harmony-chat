//! The STATE BUNDLE seal: how an admitting member hands a newcomer the space's
//! state and recent history it could never decrypt (it predates the newcomer's
//! first epoch). It is the signal-lane construction (`signal.rs`) with its own
//! exporter label and domains, a larger body cap, and the CURRENT epoch only:
//!
//! ```text
//! k_bun[E]  = MLS-Exporter("harmony state bundle v1", space id, 32)
//! frame     = u64be(E) ‖ u32be(leaf) ‖ nonce[24] ‖ XChaCha20-Poly1305_{k_bun[E]}(sig ‖ body ; aad), sig = SIGNATURE_LEN bytes
//! aad       = "harmony-bundle-aad:v1" ‖ u64be(len(gid)) ‖ gid ‖ u64be(E) ‖ u32be(leaf)
//! sig       = hybrid Ed25519 + ML-DSA-44 (`harmony-sig`) by the leaf key over ("harmony-bundle-sig:v1" ‖ u64be(len(gid)) ‖ gid ‖ u64be(E) ‖ u32be(leaf) ‖ body)
//! ```
//!
//! The admitter seals the bundle under the epoch its add-commit created, which is
//! exactly the epoch the newcomer's Welcome places it in, so the newcomer can open
//! it at once. The newcomer learns WHICH member (device) vouched for the bundle; it
//! still trusts that member for the history inside, because the ops in it carry no
//! signature of their original authors (docs/core-architecture.md §8, "History for
//! new members"). The key and domains differ from the signal lane's, so a bundle
//! can never be opened as a signal or the reverse.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use openmls::prelude::{OpenMlsProvider, OpenMlsRand};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::group::SpaceGroup;
use crate::provider::DeviceSigner;
use harmony_account::VerifiedDevice;

/// The MLS exporter label for the per-epoch state-bundle key.
pub const BUNDLE_EXPORTER_LABEL: &[u8] = b"harmony state bundle v1";
const AAD_DOMAIN: &[u8] = b"harmony-bundle-aad:v1";
const SIG_DOMAIN: &[u8] = b"harmony-bundle-sig:v1";
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = 8 + 4 + NONCE_LEN;
const SIG_LEN: usize = harmony_core_types::SIGNATURE_LEN;
const TAG_LEN: usize = 16;
/// The largest bundle body this seal accepts. It travels beside the Welcome in one
/// direct transport message (4 MiB); the runner drops the bundle when the two would
/// not fit together.
pub const MAX_BUNDLE_BODY: usize = 768 * 1024;

/// A bundle that decrypted and verified: who vouched for it and its body.
#[derive(Debug, Clone)]
pub struct OpenedBundle {
    /// The epoch it was sealed under (always our current one).
    pub epoch: u64,
    /// The sending leaf.
    pub leaf: u32,
    /// The sending leaf's verified device.
    pub device: VerifiedDevice,
    /// The opaque body the sender sealed.
    pub body: Vec<u8>,
}

fn binding(group_id: &[u8], epoch: u64, leaf: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + group_id.len() + 12);
    out.extend_from_slice(&(group_id.len() as u64).to_be_bytes());
    out.extend_from_slice(group_id);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&leaf.to_be_bytes());
    out
}

fn reject(reason: &str) -> CryptoError {
    CryptoError::SignalRejected(format!("state bundle: {reason}"))
}

impl SpaceGroup {
    fn bundle_key(&self) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let secret = self.export_secret(BUNDLE_EXPORTER_LABEL, self.group_id(), 32)?;
        if secret.len() != 32 {
            return Err(reject("bad exporter length"));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&secret);
        Ok(key)
    }

    /// Seal `body` as a state bundle from our own leaf, under the current epoch.
    pub fn seal_bundle(
        &mut self,
        signer: &DeviceSigner,
        body: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if body.len() > MAX_BUNDLE_BODY {
            return Err(reject("body too large"));
        }
        let epoch = self.current_epoch();
        let leaf = self.own_leaf_index();
        let bind = binding(self.group_id(), epoch, leaf);
        let key = self.bundle_key()?;

        let mut to_sign = Vec::with_capacity(SIG_DOMAIN.len() + bind.len() + body.len());
        to_sign.extend_from_slice(SIG_DOMAIN);
        to_sign.extend_from_slice(&bind);
        to_sign.extend_from_slice(body);
        let sig = signer
            .sign_raw(&to_sign)
            .map_err(|e| CryptoError::Mls(format!("bundle signing failed: {e:?}")))?;
        if sig.len() != SIG_LEN {
            return Err(reject("unexpected signature length"));
        }
        let nonce: [u8; NONCE_LEN] = self
            .provider
            .rand()
            .random_array()
            .map_err(|e| CryptoError::Mls(format!("bundle nonce: {e:?}")))?;
        let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + bind.len());
        aad.extend_from_slice(AAD_DOMAIN);
        aad.extend_from_slice(&bind);
        let mut msg = Zeroizing::new(Vec::with_capacity(SIG_LEN + body.len()));
        msg.extend_from_slice(&sig);
        msg.extend_from_slice(body);
        let ct = XChaCha20Poly1305::new(key.as_slice().into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &msg,
                    aad: &aad,
                },
            )
            .map_err(|_| reject("seal failed"))?;
        let mut frame = Vec::with_capacity(HEADER_LEN + ct.len());
        frame.extend_from_slice(&epoch.to_be_bytes());
        frame.extend_from_slice(&leaf.to_be_bytes());
        frame.extend_from_slice(&nonce);
        frame.extend_from_slice(&ct);
        Ok(frame)
    }

    /// Open a state bundle: it must be sealed under our CURRENT epoch by another
    /// leaf of that epoch's roster, and its signature must verify under that leaf's
    /// key. Errors: [`CryptoError::SignalEpochUnknown`] for another epoch, and
    /// [`CryptoError::SignalRejected`] for everything that fails authentication.
    pub fn open_bundle(&mut self, frame: &[u8]) -> Result<OpenedBundle, CryptoError> {
        if frame.len() < HEADER_LEN + TAG_LEN + SIG_LEN
            || frame.len() > HEADER_LEN + TAG_LEN + SIG_LEN + MAX_BUNDLE_BODY
        {
            return Err(reject("bad frame length"));
        }
        let (epoch_bytes, rest) = frame.split_at(8);
        let (leaf_bytes, rest) = rest.split_at(4);
        let (nonce, ct) = rest.split_at(NONCE_LEN);
        let mut e = [0u8; 8];
        e.copy_from_slice(epoch_bytes);
        let epoch = u64::from_be_bytes(e);
        let mut l = [0u8; 4];
        l.copy_from_slice(leaf_bytes);
        let leaf = u32::from_be_bytes(l);

        if epoch != self.current_epoch() {
            return Err(CryptoError::SignalEpochUnknown(epoch));
        }
        if leaf == self.own_leaf_index() {
            return Err(reject("from our own leaf"));
        }
        let device = self
            .devices()
            .into_iter()
            .find(|(index, _)| *index == leaf)
            .map(|(_, device)| device)
            .ok_or_else(|| reject("from an unknown leaf"))?;

        let bind = binding(self.group_id(), epoch, leaf);
        let key = self.bundle_key()?;
        let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + bind.len());
        aad.extend_from_slice(AAD_DOMAIN);
        aad.extend_from_slice(&bind);
        let msg = Zeroizing::new(
            XChaCha20Poly1305::new(key.as_slice().into())
                .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
                .map_err(|_| reject("does not decrypt"))?,
        );
        let (sig, body) = msg.split_at(SIG_LEN);
        let mut signed = Vec::with_capacity(SIG_DOMAIN.len() + bind.len() + body.len());
        signed.extend_from_slice(SIG_DOMAIN);
        signed.extend_from_slice(&bind);
        signed.extend_from_slice(body);
        harmony_sig::verify(&device.device_key, &signed, sig)
            .map_err(|_| reject("bad signature"))?;
        Ok(OpenedBundle {
            epoch,
            leaf,
            device,
            body: body.to_vec(),
        })
    }
}
