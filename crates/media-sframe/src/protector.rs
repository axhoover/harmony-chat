//! The drop-in [`FrameProtector`] for `harmony-media-core`, plus the injected
//! [`BaseKeyProvider`] seam.
//!
//! [`SframeProtector`] owns the SEND-side counter (RFC 9605 §4.4.1: the encryptor
//! owns the CTR; each `(KID, CTR)` is used exactly once) behind a `Mutex`. The
//! RECEIVE side takes the CTR from the header but keeps two pieces of per-call
//! state: it enforces the sender↔KID binding (RFC §7.2) before any key use, and —
//! AFTER the AEAD authenticates a frame — it runs a per-`(epoch, kid)` sliding
//! anti-replay window (RFC §9.3, see [`crate::replay`]) so a re-injected
//! `(kid, ctr)` is rejected. The two CTR states are independent: the send counter
//! is the nonce-safety high-water (DEFERRED.md #51) and the receive window is
//! defense-in-depth replay rejection (DEFERRED.md #47).

use std::collections::BTreeMap;
use std::sync::Mutex;

use harmony_media_core::{FrameProtector, Kid, ProtectError};
use zeroize::Zeroizing;

use crate::{
    error::SframeError,
    header::decode_header,
    replay::ReplayWindow,
    sframe::{sframe_decrypt, sframe_encrypt, SframeOpen},
    CipherSuite,
};

/// Supplies the SFrame `base_key` for an `(epoch, kid)`. Populating this from the
/// MLS exporter secret is a later milestone (DEFERRED.md); this trait keeps OpenMLS
/// out of `media-sframe`.
pub trait BaseKeyProvider {
    /// The base key for `(epoch, kid)`, or `None` if none is provisioned.
    fn base_key(&self, epoch: u64, kid: Kid) -> Option<&[u8]>;
}

/// A simple in-memory [`BaseKeyProvider`] keyed by `(epoch, kid)`. Base-key bytes
/// are held in [`Zeroizing`] so they are wiped on drop. Useful for tests and for a
/// shell that derives keys itself.
#[derive(Default)]
pub struct InMemoryBaseKeys {
    keys: BTreeMap<(u64, u64), Zeroizing<Vec<u8>>>,
}

impl InMemoryBaseKeys {
    pub fn new() -> Self {
        Self {
            keys: BTreeMap::new(),
        }
    }

    /// Provision (or replace) the base key for `(epoch, kid)`.
    pub fn insert(&mut self, epoch: u64, kid: Kid, base_key: impl Into<Vec<u8>>) {
        self.keys
            .insert((epoch, kid.0), Zeroizing::new(base_key.into()));
    }
}

impl BaseKeyProvider for InMemoryBaseKeys {
    fn base_key(&self, epoch: u64, kid: Kid) -> Option<&[u8]> {
        self.keys.get(&(epoch, kid.0)).map(|k| k.as_slice())
    }
}

/// A real SFrame [`FrameProtector`] over [`crate::sframe`]. Generic over the
/// injected [`BaseKeyProvider`] and parameterized by a construction-time
/// [`CipherSuite`] (shared by all peers in the call).
pub struct SframeProtector<K: BaseKeyProvider> {
    suite: CipherSuite,
    keys: K,
    /// Send-side next-CTR per `(epoch, kid)`, starting at 0 and post-incremented.
    enc_ctr: Mutex<BTreeMap<(u64, u64), u64>>,
    /// Receive-side sliding anti-replay window per `(epoch, kid)` (RFC §9.3). A
    /// new epoch's KID is a fresh window (the §5.2 KID changes per epoch). Kept
    /// SEPARATE from `enc_ctr`: this is replay rejection, not nonce reservation.
    recv_windows: Mutex<BTreeMap<(u64, u64), ReplayWindow>>,
}

impl<K: BaseKeyProvider> SframeProtector<K> {
    /// Build a protector for `suite`, sourcing base keys from `keys`.
    pub fn new(suite: CipherSuite, keys: K) -> Self {
        Self {
            suite,
            keys,
            enc_ctr: Mutex::new(BTreeMap::new()),
            recv_windows: Mutex::new(BTreeMap::new()),
        }
    }

    /// The cipher suite this protector encrypts/decrypts with.
    pub fn suite(&self) -> CipherSuite {
        self.suite
    }

    /// Shared access to the injected base-key provider (introspection / tests).
    pub fn provider(&self) -> &K {
        &self.keys
    }

    /// Mutable access to the injected base-key provider, so a shell that OWNS the
    /// provider (e.g. the engine's per-channel call-key state) can push new-epoch
    /// base keys into it as the MLS epoch advances.
    ///
    /// This is the engine-owned-provider seam (DEFERRED.md): the handoff sketched
    /// a `SframeProtector<MlsBaseKeyProvider>::insert_epoch` passthrough, but that
    /// concrete-type method would force `harmony-media-sframe` to name
    /// `MlsBaseKeyProvider` and thus depend on `harmony-media-keys` — a dependency
    /// CYCLE (media-keys already depends on media-sframe). A generic `provider_mut`
    /// keeps this crate provider-agnostic and OpenMLS/media-keys-free; the caller
    /// (which depends on both) does `protector.provider_mut().insert_epoch(..)`,
    /// preserving the provider's own nonce-safety redefine-guard. The send-side CTR
    /// state in [`Self::enc_ctr`] is independent and untouched here.
    pub fn provider_mut(&mut self) -> &mut K {
        &mut self.keys
    }

    /// Typed SFrame seal: look up the base key, take the next CTR for `(epoch,
    /// kid)`, and encrypt with empty metadata. The full SFrame ciphertext
    /// (`header ++ ciphertext`) is returned.
    pub fn seal(&self, epoch: u64, kid: u64, plaintext: &[u8]) -> Result<Vec<u8>, SframeError> {
        // Look up the key before consuming a counter, so a missing key wastes none.
        let base = self
            .keys
            .base_key(epoch, Kid(kid))
            .ok_or(SframeError::MissingBaseKey)?;
        let ctr = self.next_ctr(epoch, kid)?;
        sframe_encrypt(self.suite, base, kid, ctr, &[], plaintext)
    }

    /// Typed SFrame open with the sender↔KID binding check. `sender_kid` is the KID
    /// the transport-authenticated sender is expected to use; the header's KID must
    /// equal it (RFC §7.2) BEFORE any key lookup.
    pub fn open(
        &self,
        epoch: u64,
        sender_kid: u64,
        ciphertext: &[u8],
    ) -> Result<SframeOpen, SframeError> {
        let (header_kid, _ctr, _len) = decode_header(ciphertext)?;
        if header_kid != sender_kid {
            return Err(SframeError::KidMismatch {
                header_kid,
                expected: sender_kid,
            });
        }
        let base = self
            .keys
            .base_key(epoch, Kid(sender_kid))
            .ok_or(SframeError::MissingBaseKey)?;
        // AEAD authenticates the frame FIRST; only then do we touch the replay
        // window, so a forged/corrupt frame can never advance or poison it (a high
        // forged CTR could otherwise DoS the legit lower-CTR frames that follow).
        let open = sframe_decrypt(self.suite, base, &[], ciphertext)?;
        if !self.replay_check_and_set(epoch, open.kid, open.ctr) {
            return Err(SframeError::Replay);
        }
        Ok(open)
    }

    /// Run `(epoch, kid)`'s sliding anti-replay window over the authenticated
    /// `ctr`. Returns `true` to ACCEPT, `false` if `ctr` is a replay (already
    /// seen, or below the window floor). MUST be called only after the AEAD has
    /// authenticated the frame (see [`Self::open`]). A poisoned lock recovers the
    /// inner map rather than panicking (no `unwrap`); the worst case of a torn
    /// update is accepting a frame we might have rejected — never a false reject of
    /// a live frame, and never a panic.
    fn replay_check_and_set(&self, epoch: u64, kid: u64, ctr: u64) -> bool {
        let mut guard = match self.recv_windows.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.entry((epoch, kid)).or_default().check_and_set(ctr)
    }

    /// Take and post-increment the send counter for `(epoch, kid)`.
    ///
    /// Fails CLOSED at exhaustion: at `u64::MAX` the next counter would wrap to 0,
    /// reusing CTR 0 under the same `base_key` (a catastrophic GCM nonce reuse). A
    /// `checked_add` returns [`SframeError::CounterExhausted`] instead of wrapping,
    /// and — because `?` short-circuits before the assignment — the slot is left at
    /// `u64::MAX`, a clean never-reused high-water (the unreachable last value is
    /// sacrificed). The caller must re-key / advance the epoch to keep sending.
    fn next_ctr(&self, epoch: u64, kid: u64) -> Result<u64, SframeError> {
        let mut guard = self
            .enc_ctr
            .lock()
            .map_err(|_| SframeError::CounterLockPoisoned)?;
        let slot = guard.entry((epoch, kid)).or_insert(0);
        let ctr = *slot;
        *slot = slot.checked_add(1).ok_or(SframeError::CounterExhausted)?;
        Ok(ctr)
    }

    /// The NEXT counter `(epoch, kid)` would emit — the stored value (`0` if the
    /// pair has never been used). This is the send-side high-water the shell persists
    /// (durable reserve-ahead) so the counter survives a restart instead of resetting
    /// to 0 under a possibly-reused `base_key` (CLAUDE.md NONCE-SAFETY, ACTIVE half).
    /// A poisoned lock recovers the inner map rather than panicking (no `unwrap`).
    pub fn current_ctr(&self, epoch: u64, kid: Kid) -> u64 {
        let guard = match self.enc_ctr.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.get(&(epoch, kid.0)).copied().unwrap_or(0)
    }

    /// Drop the send counter and replay window of every `(epoch, kid)` whose base
    /// key the provider no longer holds (DEFERRED.md #102), so both maps stay as
    /// small as the provider's own bounded epoch window instead of growing by one
    /// entry per `(epoch, kid)` forever. Returns how many entries were dropped.
    ///
    /// NONCE-SAFE by construction: [`Self::seal`] looks the base key up BEFORE it
    /// takes a counter, so an `(epoch, kid)` without a key can never seal again, and
    /// its dropped counter can never restart at 0 under a key it used — PROVIDED the
    /// provider never re-provisions an epoch it evicted (`MlsBaseKeyProvider`
    /// refuses that, `EpochEvicted`). Receive-side, a frame for such a pair already
    /// fails `MissingBaseKey` before the replay window is consulted. Call after the
    /// provider changed (e.g. a new epoch inserted). A poisoned lock recovers the
    /// inner map rather than panicking.
    pub fn prune_unkeyed(&self) -> usize {
        let keys = &self.keys;
        let mut dropped = 0usize;
        {
            let mut ctrs = match self.enc_ctr.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let before = ctrs.len();
            ctrs.retain(|&(epoch, kid), _| keys.base_key(epoch, Kid(kid)).is_some());
            dropped = dropped.saturating_add(before - ctrs.len());
        }
        let mut windows = match self.recv_windows.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let before = windows.len();
        windows.retain(|&(epoch, kid), _| keys.base_key(epoch, Kid(kid)).is_some());
        dropped.saturating_add(before - windows.len())
    }

    /// How many `(epoch, kid)` send counters and replay windows are held (tests /
    /// introspection for [`Self::prune_unkeyed`]).
    pub fn tracked_pairs(&self) -> (usize, usize) {
        let ctrs = match self.enc_ctr.lock() {
            Ok(g) => g.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        };
        let windows = match self.recv_windows.lock() {
            Ok(g) => g.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        };
        (ctrs, windows)
    }

    /// Seed `(epoch, kid)`'s send counter to the MAX of its current value and `ctr`.
    /// MONOTONIC by construction: seeding can only move the counter FORWARD, never
    /// back — a backward (stale/duplicate) restore is ignored, so it can never lower a
    /// live counter and resurrect a `(key, nonce)` pair. The shell calls this on
    /// restart to resume at the durably-reserved high-water (>= any counter ever used
    /// for the pair), which keeps CTR 0 from ever recurring under a used key. A
    /// poisoned lock recovers the inner map rather than panicking.
    pub fn seed_ctr(&self, epoch: u64, kid: Kid, ctr: u64) {
        let mut guard = match self.enc_ctr.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let slot = guard.entry((epoch, kid.0)).or_insert(0);
        if ctr > *slot {
            *slot = ctr;
        }
    }
}

impl<K: BaseKeyProvider> FrameProtector for SframeProtector<K> {
    fn protect(&self, epoch: u64, kid: Kid, plaintext: &[u8]) -> Result<Vec<u8>, ProtectError> {
        self.seal(epoch, kid.0, plaintext)
            .map_err(ProtectError::from)
    }

    fn unprotect(
        &self,
        epoch: u64,
        sender_kid: Kid,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, ProtectError> {
        self.open(epoch, sender_kid.0, ciphertext)
            .map(|open| open.plaintext)
            .map_err(ProtectError::from)
    }
}
