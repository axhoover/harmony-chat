//! The cached [`BaseKeyProvider`] (B4): one SFrame `base_key` per MLS epoch, with a
//! nonce-safety insert guard and the §5.2 reorder-window eviction.

use std::collections::BTreeMap;

use harmony_media_core::Kid;
use harmony_media_sframe::{BaseKeyProvider, CipherSuite};
use zeroize::Zeroizing;

use crate::error::MediaKeysError;
use crate::kid::{epoch_low_of, window_size};

// NOTE: lookup is by the FULL epoch only (the value `media-core` supplies via
// `set_epoch`). Resolving an epoch from a KID's low-`E` bits alone is deliberately
// NOT done: within a window those bits are unique, but ACROSS a rollover an evicted
// epoch and its replacement collide (e.g. epoch 0 and epoch 4 at `E=2`), so a
// low-bit match could hand back a wrong-epoch key. Disambiguating a mixed-epoch
// frame needs an on-wire epoch/generation marker (DEFERRED.md / item 41), so until
// that exists a miss is an honest `None` (buffer-or-drop per RFC §4.4.4).

/// A cache of per-epoch SFrame base keys feeding a [`harmony_media_sframe::SframeProtector`].
///
/// Per RFC 9605 §5.2 there is exactly ONE `base_key` per epoch; per-sender
/// differentiation happens downstream in `media-sframe`'s `derive_key_salt(KID,
/// base_key)`, so this cache is keyed by epoch alone. Bytes are held in
/// [`Zeroizing`] (wiped on drop). A `BTreeMap` keeps eviction/iteration
/// deterministic (no `HashMap` ordering).
pub struct MlsBaseKeyProvider {
    suite: CipherSuite,
    e_bits: u32,
    keys: BTreeMap<u64, Zeroizing<Vec<u8>>>,
    /// One past the highest epoch ever EVICTED (0 = none yet). Inserting an epoch
    /// below this is refused ([`MediaKeysError::EpochEvicted`]): its send counter
    /// may already have been pruned from the protector (DEFERRED.md #102).
    evicted_floor: u64,
}

impl MlsBaseKeyProvider {
    /// A provider for `suite`, using an `e_bits`-wide epoch reorder window (§5.2).
    pub fn new(suite: CipherSuite, e_bits: u32) -> Self {
        Self {
            suite,
            e_bits,
            keys: BTreeMap::new(),
            evicted_floor: 0,
        }
    }

    /// The cipher suite this provider's keys are derived for.
    pub fn suite(&self) -> CipherSuite {
        self.suite
    }

    /// Insert the `base_key` for a freshly-entered `epoch`.
    ///
    /// NONCE-SAFETY GUARD (the passive half of the invariant — see CLAUDE.md /
    /// DEFERRED.md): if `epoch` is already cached with DIFFERENT bytes this returns
    /// [`MediaKeysError::EpochKeyConflict`] and leaves the map untouched, because
    /// the encryptor resets its CTR to `0` per `(epoch, kid)` and that is only safe
    /// if a given epoch maps to a single, stable key (a reused key + reset counter
    /// would repeat a `(key, nonce)` pair — catastrophic for GCM authenticity).
    /// Re-inserting the IDENTICAL bytes is a no-op `Ok`.
    pub fn insert_epoch(
        &mut self,
        epoch: u64,
        base_key: Zeroizing<Vec<u8>>,
    ) -> Result<(), MediaKeysError> {
        if epoch < self.evicted_floor {
            return Err(MediaKeysError::EpochEvicted);
        }
        match self.keys.get(&epoch) {
            Some(existing) if existing.as_slice() != base_key.as_slice() => {
                return Err(MediaKeysError::EpochKeyConflict);
            }
            // Identical re-insert: nothing to do, and no need to re-run eviction.
            Some(_) => return Ok(()),
            None => {}
        }
        self.keys.insert(epoch, base_key);
        self.enforce_window(epoch);
        Ok(())
    }

    /// Evict per the §5.2 reorder window: drop any OTHER cached epoch that shares
    /// the just-inserted epoch's low-`E` bits (the rollover rule — its KID epoch
    /// field would otherwise be ambiguous), then cap the cache at the newest
    /// `1 << e_bits` epochs (dropping the oldest first; `BTreeMap` is ascending).
    fn enforce_window(&mut self, newest_epoch: u64) {
        let newest_low = epoch_low_of(newest_epoch, self.e_bits);
        let ambiguous: Vec<u64> = self
            .keys
            .keys()
            .copied()
            .filter(|&e| e != newest_epoch && epoch_low_of(e, self.e_bits) == newest_low)
            .collect();
        for e in ambiguous {
            self.evict(e);
        }

        let cap = window_size(self.e_bits);
        while self.keys.len() > cap {
            // Drop the smallest (oldest) key. `keys()` is ascending, so the first
            // entry is the oldest epoch in the cache.
            let Some(&oldest) = self.keys.keys().next() else {
                break;
            };
            self.evict(oldest);
        }
    }

    /// Remove `epoch`'s key and raise [`Self::evicted_floor`] past it.
    fn evict(&mut self, epoch: u64) {
        self.keys.remove(&epoch);
        self.evicted_floor = self.evicted_floor.max(epoch.saturating_add(1));
    }

    /// How many epochs are currently cached (for tests / introspection).
    pub fn cached_epochs(&self) -> usize {
        self.keys.len()
    }
}

impl BaseKeyProvider for MlsBaseKeyProvider {
    /// `epoch` is the FULL current epoch supplied by `media-core` (`set_epoch`);
    /// lookup is by that epoch alone (see the module note on why low-`E`-bit
    /// resolution is deferred). `kid` is unused here — per §5.2 there is one
    /// `base_key` per epoch, and per-sender keying happens downstream in
    /// `media-sframe`'s `derive_key_salt(KID, base_key)`. Returns a borrow into the
    /// owned cache, or `None` when the epoch is not cached (the caller treats
    /// `None` as `MissingBaseKey` and buffers-or-drops per RFC §4.4.4).
    fn base_key(&self, epoch: u64, _kid: Kid) -> Option<&[u8]> {
        self.keys.get(&epoch).map(|key| key.as_slice())
    }
}
