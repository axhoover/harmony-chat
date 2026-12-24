//! The SIGNAL LANE: ephemeral, space-confidential, sender-authenticated frames
//! (presence, status, typing, ...) keyed from the MLS epoch WITHOUT touching the MLS
//! application ratchet, so a beat costs no ratchet step and no group-state write.
//!
//! ```text
//! k_sig[E]  = MLS-Exporter("harmony signal v1", space id, 32)          (per epoch E)
//! frame     = u64be(E) ‖ u32be(leaf) ‖ nonce[24] ‖ XChaCha20-Poly1305_{k_sig[E]}(sig[2484] ‖ body ; aad)
//! aad       = "harmony-signal-aad:v1" ‖ u64be(len(gid)) ‖ gid ‖ u64be(E) ‖ u32be(leaf)
//! sig       = HybridSig_{leaf key}("harmony-signal-sig:v1" ‖ u64be(len(gid)) ‖ gid ‖ u64be(E) ‖ u32be(leaf) ‖ body)
//!             (Ed25519 + ML-DSA-44, `harmony-sig`; the same key and scheme as the leaf's MLS signatures)
//! ```
//!
//! - **Confidentiality** to the members of epoch `E` (the exporter secret). The key is
//!   256-bit symmetric, so harvest-now-decrypt-later does not apply; forward secrecy is
//!   per EPOCH, not per frame (accepted for ephemeral state; chat keeps MLS's).
//! - **Authenticity** to one DEVICE: the signature is checked under the signature key
//!   of `leaf` in the roster of epoch `E`, whose credential was verified when it was
//!   seated, so one member cannot forge another's signal (a shared key alone would
//!   allow that). The signature domain cannot collide with an MLS `SignContent`
//!   (whose first byte is a 1-byte label length, while ours starts with `h` = 0x68,
//!   which would be a 2-byte varint length of 10 337).
//! - **Nonce**: fresh random 192 bits per frame, so no counter and no persistence; a
//!   collision is negligible (birthday bound ~2^-96 after 2^48 frames under one key).
//! - **Replay** across epochs fails (a different key per epoch); within an epoch the
//!   caller's per-sender `sent_ms` guard rejects stale state.
//! - **Grace for the previous epoch**: a signal sealed just before a commit can land
//!   just after it, so the PREVIOUS epoch's key is also accepted, but only from a
//!   device that still has a leaf now (a removed member cannot keep talking).
//!
//! This crate treats the body as opaque bytes; the engine owns its encoding.

use std::collections::BTreeMap;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use harmony_core_types::SignatureKey;
use openmls::prelude::{OpenMlsProvider, OpenMlsRand};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::group::SpaceGroup;
use crate::provider::DeviceSigner;
use harmony_account::VerifiedDevice;

/// The MLS exporter label for the per-epoch signal key. Distinct from the SFrame
/// label, so the two keys are independent.
pub const SIGNAL_EXPORTER_LABEL: &[u8] = b"harmony signal v1";

/// MLS exporter label of a space's per-epoch DIRECT-CARRIER key (see
/// [`SpaceGroup::carrier_key`]).
pub const CARRIER_EXPORTER_LABEL: &[u8] = b"harmony direct carrier v1";
const AAD_DOMAIN: &[u8] = b"harmony-signal-aad:v1";
const SIG_DOMAIN: &[u8] = b"harmony-signal-sig:v1";
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = 8 + 4 + NONCE_LEN;
const SIG_LEN: usize = harmony_core_types::SIGNATURE_LEN;
const TAG_LEN: usize = 16;
/// The largest signal body this lane seals or opens. Signals are small state
/// beats; the cap bounds the work an oversized frame can cost a receiver.
pub const MAX_SIGNAL_BODY: usize = 4096;

/// A signal that decrypted and verified: who sent it and its opaque body.
#[derive(Debug, Clone)]
pub struct OpenedSignal {
    /// The epoch it was sealed under (the current one, or the previous one).
    pub epoch: u64,
    /// The sending leaf.
    pub leaf: u32,
    /// The sending leaf's verified device (account + device key) in that epoch.
    pub device: VerifiedDevice,
    /// The opaque body the sender sealed.
    pub body: Vec<u8>,
}

/// One epoch's signal context: its key and its roster.
pub(crate) struct SignalEpoch {
    epoch: u64,
    key: Zeroizing<[u8; 32]>,
    /// The epoch's direct-carrier key ([`CARRIER_EXPORTER_LABEL`]).
    carrier: Zeroizing<[u8; 32]>,
    roster: BTreeMap<u32, VerifiedDevice>,
}

/// The current and previous epochs' signal contexts. In memory only: losing it
/// (a restart) only costs the previous-epoch grace until the next commit.
#[derive(Default)]
pub(crate) struct SignalCache {
    current: Option<SignalEpoch>,
    previous: Option<SignalEpoch>,
}

fn be_len(len: usize) -> [u8; 8] {
    (len as u64).to_be_bytes()
}

/// The bytes shared by the AAD and the signature input after their domain.
fn binding(group_id: &[u8], epoch: u64, leaf: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + group_id.len() + 12);
    out.extend_from_slice(&be_len(group_id.len()));
    out.extend_from_slice(group_id);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&leaf.to_be_bytes());
    out
}

fn reject(reason: &str) -> CryptoError {
    CryptoError::SignalRejected(reason.to_string())
}

impl SpaceGroup {
    /// Make sure the cache holds the CURRENT epoch's context, rotating the old
    /// current one into `previous` when the epoch has moved on.
    fn refresh_signal_epoch(&mut self) -> Result<(), CryptoError> {
        let epoch = self.current_epoch();
        if self.signals.current.as_ref().map(|c| c.epoch) == Some(epoch) {
            return Ok(());
        }
        let secret = self.export_secret(SIGNAL_EXPORTER_LABEL, self.group_id(), 32)?;
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&secret);
        let secret = self.export_secret(CARRIER_EXPORTER_LABEL, self.group_id(), 32)?;
        let mut carrier = Zeroizing::new([0u8; 32]);
        carrier.copy_from_slice(&secret);
        let roster = self.devices().into_iter().collect();
        let next = SignalEpoch {
            epoch,
            key,
            carrier,
            roster,
        };
        self.signals.previous = self.signals.current.replace(next);
        Ok(())
    }

    /// Record the current epoch's signal context before a commit moves us on, so
    /// the previous-epoch grace survives the transition. Called just before every
    /// merge; a failure only loses that grace, so it is not fatal.
    pub(crate) fn remember_signal_epoch(&mut self) {
        let _ = self.refresh_signal_epoch();
    }

    /// The CURRENT epoch and its direct-carrier key: the MLS exporter
    /// [`CARRIER_EXPORTER_LABEL`], which every member of this epoch holds and
    /// nobody else does. A direct-message envelope carried through this space is
    /// MACed under it, so members can tell an envelope from a fellow member
    /// (worth buffering) from an outsider's, without learning who sent it.
    pub fn carrier_key(&mut self) -> Result<(u64, Zeroizing<[u8; 32]>), CryptoError> {
        self.refresh_signal_epoch()?;
        match &self.signals.current {
            Some(ctx) => Ok((ctx.epoch, ctx.carrier.clone())),
            None => Err(reject("no carrier key for the current epoch")),
        }
    }

    /// The direct-carrier key of `epoch` if it is the current epoch or the one
    /// just before it (the same grace as signals), else `None`.
    pub fn carrier_key_at(
        &mut self,
        epoch: u64,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, CryptoError> {
        self.refresh_signal_epoch()?;
        let found = [&self.signals.current, &self.signals.previous]
            .into_iter()
            .flatten()
            .find(|ctx| ctx.epoch == epoch)
            .map(|ctx| ctx.carrier.clone());
        Ok(found)
    }

    /// Seal `body` on the signal lane as our own leaf, under the current epoch.
    pub fn seal_signal(
        &mut self,
        signer: &DeviceSigner,
        body: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if body.len() > MAX_SIGNAL_BODY {
            return Err(reject("signal body too large"));
        }
        self.refresh_signal_epoch()?;
        let leaf = self.own_leaf_index();
        let gid = self.group_id().to_vec();
        let current = self
            .signals
            .current
            .as_ref()
            .ok_or_else(|| reject("no signal key"))?;
        let epoch = current.epoch;
        let bind = binding(&gid, epoch, leaf);

        let mut to_sign = Vec::with_capacity(SIG_DOMAIN.len() + bind.len() + body.len());
        to_sign.extend_from_slice(SIG_DOMAIN);
        to_sign.extend_from_slice(&bind);
        to_sign.extend_from_slice(body);
        let sig = signer
            .sign_raw(&to_sign)
            .map_err(|e| CryptoError::Mls(format!("signal signing failed: {e}")))?;
        if sig.len() != SIG_LEN {
            return Err(reject("unexpected signature length"));
        }

        let nonce: [u8; NONCE_LEN] = self
            .provider
            .rand()
            .random_array()
            .map_err(|e| CryptoError::Mls(format!("signal nonce: {e:?}")))?;
        let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + bind.len());
        aad.extend_from_slice(AAD_DOMAIN);
        aad.extend_from_slice(&bind);
        let mut msg = Zeroizing::new(Vec::with_capacity(SIG_LEN + body.len()));
        msg.extend_from_slice(&sig);
        msg.extend_from_slice(body);
        let cipher = XChaCha20Poly1305::new(current.key.as_slice().into());
        let ct = cipher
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

    /// Open a signal-lane frame: decrypt it under its epoch's key and verify the
    /// sending leaf's signature.
    ///
    /// Errors: [`CryptoError::SignalEpochUnknown`] for an epoch we hold no key for
    /// (ahead of us, or older than the previous one; benign, the caller ignores it),
    /// and [`CryptoError::SignalRejected`] for everything that fails
    /// authentication, comes from our own leaf, or comes from a device that has
    /// left since the previous epoch.
    pub fn open_signal(&mut self, frame: &[u8]) -> Result<OpenedSignal, CryptoError> {
        if frame.len() < HEADER_LEN + TAG_LEN + SIG_LEN
            || frame.len() > HEADER_LEN + TAG_LEN + SIG_LEN + MAX_SIGNAL_BODY
        {
            return Err(reject("bad signal frame length"));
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

        self.refresh_signal_epoch()?;
        let gid = self.group_id().to_vec();
        let own_leaf = self.own_leaf_index();
        let current_epoch = self.current_epoch();
        let ctx = match (&self.signals.current, &self.signals.previous) {
            (Some(c), _) if c.epoch == epoch => c,
            (_, Some(p)) if p.epoch == epoch => p,
            _ => return Err(CryptoError::SignalEpochUnknown(epoch)),
        };
        if epoch == current_epoch && leaf == own_leaf {
            return Err(reject("signal from our own leaf"));
        }
        let device = ctx
            .roster
            .get(&leaf)
            .cloned()
            .ok_or_else(|| reject("signal from an unknown leaf"))?;

        let bind = binding(&gid, epoch, leaf);
        let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + bind.len());
        aad.extend_from_slice(AAD_DOMAIN);
        aad.extend_from_slice(&bind);
        let cipher = XChaCha20Poly1305::new(ctx.key.as_slice().into());
        let msg = Zeroizing::new(
            cipher
                .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
                .map_err(|_| reject("signal does not decrypt"))?,
        );
        let (sig, body) = msg.split_at(SIG_LEN);

        let mut signed = Vec::with_capacity(SIG_DOMAIN.len() + bind.len() + body.len());
        signed.extend_from_slice(SIG_DOMAIN);
        signed.extend_from_slice(&bind);
        signed.extend_from_slice(body);
        harmony_sig::verify(&device.device_key, &signed, sig)
            .map_err(|_| reject("bad signal signature"))?;

        // Previous-epoch grace only for a device that is still a member now: our
        // own leaf, or a removed device, gets nothing from the old key.
        if epoch != current_epoch {
            let still_here = self
                .signals
                .current
                .as_ref()
                .is_some_and(|c| c.roster.values().any(|d| d.device_key == device.device_key));
            if !still_here || Some(&device.device_key) == self.own_device_key().as_ref() {
                return Err(reject(
                    "signal under the previous epoch from a departed device",
                ));
            }
        }

        Ok(OpenedSignal {
            epoch,
            leaf,
            device,
            body: body.to_vec(),
        })
    }

    /// Our own device key (the signature key of our leaf), from the cached roster.
    fn own_device_key(&self) -> Option<SignatureKey> {
        let own = self.own_leaf_index();
        self.signals
            .current
            .as_ref()
            .and_then(|c| c.roster.get(&own))
            .map(|d| d.device_key.clone())
    }
}
