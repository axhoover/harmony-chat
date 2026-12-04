//! The account log: an inception event plus zero or more rotations, each
//! revealing the root key the previous event committed to (pre-rotation).
//!
//! `IdentityId = BLAKE3-derive_key(CTX_IDENTITY, postcard(Inception))`. A
//! rotation is only possible with the key whose commitment the previous event
//! carried; that key exists only as the recovery phrase, so whoever holds the
//! CURRENT root (e.g. a thief with a stolen device) cannot rotate the account.

use ed25519_dalek::SigningKey;
use harmony_core_types::IdentityId;
use serde::{Deserialize, Serialize};

use crate::keys::{
    hash_of, sign, RootKey, CTX_EVENT, CTX_IDENTITY, DOMAIN_INCEPTION, DOMAIN_ROTATION,
};
use crate::{AccountError, MAX_ROTATIONS};

/// The first event of an account. Its hash IS the [`IdentityId`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inception {
    /// Root key `R_0`.
    pub root: RootKey,
    /// Commitment to `R_1` (the recovery key): `R_1.commitment()`.
    pub next: [u8; 32],
}

/// The signed part of a rotation event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationBody {
    /// The account this rotation belongs to.
    pub identity: IdentityId,
    /// `k >= 1`: the index of the root this event installs.
    pub seq: u32,
    /// Hash of the previous event (the identity for `k == 1`).
    pub prev: [u8; 32],
    /// The revealed root `R_k`; its commitment must equal the previous `next`.
    pub root: RootKey,
    /// Commitment to `R_{k+1}` (the NEW recovery key).
    pub next: [u8; 32],
}

/// A rotation event, signed by the root it reveals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotation {
    pub body: RotationBody,
    pub sig: Vec<u8>,
}

/// An account log as it travels and is stored. Deserializing does NOT verify:
/// call [`AccountLog::verify`] before trusting any field. Every API in this
/// crate that consumes a log from the outside verifies it first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountLog {
    inception: Inception,
    inception_sig: Vec<u8>,
    rotations: Vec<Rotation>,
}

impl AccountLog {
    /// Create a new account: `root` is `R_0`, `next_commitment` is the
    /// commitment to the recovery key `R_1`.
    ///
    /// Events carry no timestamps, so a log is a deterministic function of its
    /// keys: [`crate::RecoverySeed`] can rebuild it offline.
    pub fn create(
        root: &SigningKey,
        next_commitment: [u8; 32],
    ) -> Result<AccountLog, AccountError> {
        let inception = Inception {
            root: RootKey::from_ed25519(root),
            next: next_commitment,
        };
        let inception_sig = sign(root, DOMAIN_INCEPTION, &inception)?;
        Ok(AccountLog {
            inception,
            inception_sig,
            rotations: Vec::new(),
        })
    }

    /// Append a rotation that reveals `revealed` (which must match the current
    /// `next` commitment) and commits to `new_next`. Returns the extended log;
    /// `self` is unchanged. This is account RECOVERY: it retires every device
    /// certified under an earlier root.
    pub fn rotate(
        &self,
        revealed: &SigningKey,
        new_next: [u8; 32],
    ) -> Result<AccountLog, AccountError> {
        let root = RootKey::from_ed25519(revealed);
        if root.commitment() != self.next_commitment() {
            return Err(AccountError::NextKeyMismatch);
        }
        if self.rotations.len() >= MAX_ROTATIONS {
            return Err(AccountError::TooManyRotations);
        }
        let body = RotationBody {
            identity: self.identity(),
            seq: self.seq().saturating_add(1),
            prev: self.head_hash()?,
            root,
            next: new_next,
        };
        let sig = sign(revealed, DOMAIN_ROTATION, &body)?;
        let mut out = self.clone();
        out.rotations.push(Rotation { body, sig });
        Ok(out)
    }

    /// Verify the whole chain and return the account's identity.
    pub fn verify(&self) -> Result<IdentityId, AccountError> {
        if self.rotations.len() > MAX_ROTATIONS {
            return Err(AccountError::TooManyRotations);
        }
        self.inception
            .root
            .verify(DOMAIN_INCEPTION, &self.inception, &self.inception_sig)?;
        let identity = self.identity();
        let mut prev_hash = identity.0;
        let mut prev_next = self.inception.next;
        for (i, rot) in self.rotations.iter().enumerate() {
            let b = &rot.body;
            let expected_seq = u32::try_from(i + 1).map_err(|_| AccountError::TooManyRotations)?;
            if b.identity != identity {
                return Err(AccountError::WrongIdentity);
            }
            if b.seq != expected_seq || b.prev != prev_hash {
                return Err(AccountError::BrokenChain);
            }
            if b.root.commitment() != prev_next {
                return Err(AccountError::NextKeyMismatch);
            }
            b.root.verify(DOMAIN_ROTATION, b, &rot.sig)?;
            prev_hash = hash_of(CTX_EVENT, rot)?;
            prev_next = b.next;
        }
        Ok(identity)
    }

    /// The account id: the hash of the inception event. Computed, not stored,
    /// so it can never disagree with the inception it names.
    pub fn identity(&self) -> IdentityId {
        // postcard of `Inception` (fixed-size fields + a varint) cannot fail; a
        // failure would yield an id no honest log hashes to, i.e. fail closed.
        IdentityId(hash_of(CTX_IDENTITY, &self.inception).unwrap_or([0u8; 32]))
    }

    /// The current root sequence `k` (0 before any rotation).
    pub fn seq(&self) -> u32 {
        u32::try_from(self.rotations.len()).unwrap_or(u32::MAX)
    }

    /// The current root key `R_k`.
    pub fn current_root(&self) -> &RootKey {
        self.rotations
            .last()
            .map(|r| &r.body.root)
            .unwrap_or(&self.inception.root)
    }

    /// The root installed at sequence `seq`, if the log has it.
    pub fn root_at(&self, seq: u32) -> Option<&RootKey> {
        if seq == 0 {
            return Some(&self.inception.root);
        }
        let idx = usize::try_from(seq).ok()?.checked_sub(1)?;
        self.rotations.get(idx).map(|r| &r.body.root)
    }

    /// The commitment to the next (recovery) root.
    pub fn next_commitment(&self) -> [u8; 32] {
        self.rotations
            .last()
            .map(|r| r.body.next)
            .unwrap_or(self.inception.next)
    }

    /// Hash of the latest event (the identity before any rotation).
    pub fn head_hash(&self) -> Result<[u8; 32], AccountError> {
        match self.rotations.last() {
            Some(r) => hash_of(CTX_EVENT, r),
            None => Ok(self.identity().0),
        }
    }

    /// Deterministic fork choice between two VERIFIED logs of the SAME account.
    ///
    /// If one is a prefix of the other, the longer one wins (it is a later
    /// state of the same history). If they diverge, the branch whose first
    /// divergent rotation has the lexicographically smaller event hash wins —
    /// the same coordinator-free tie-break the commit resolver uses. A
    /// divergence can only exist if a recovery phrase leaked; callers surface
    /// it ([`ForkChoice::Diverged`]).
    pub fn choose<'a>(
        a: &'a AccountLog,
        b: &'a AccountLog,
    ) -> Result<ForkChoice<'a>, AccountError> {
        if a.identity() != b.identity() {
            return Err(AccountError::WrongIdentity);
        }
        for (ra, rb) in a.rotations.iter().zip(b.rotations.iter()) {
            if ra != rb {
                let ha = hash_of(CTX_EVENT, ra)?;
                let hb = hash_of(CTX_EVENT, rb)?;
                let winner = if ha <= hb { a } else { b };
                return Ok(ForkChoice::Diverged(winner));
            }
        }
        if b.rotations.len() > a.rotations.len() {
            Ok(ForkChoice::Linear(b))
        } else {
            Ok(ForkChoice::Linear(a))
        }
    }
}

/// The result of [`AccountLog::choose`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkChoice<'a> {
    /// The logs agree (one extends the other); the longer one.
    Linear(&'a AccountLog),
    /// The logs fork: the deterministic winner. Surface this to the user.
    Diverged(&'a AccountLog),
}

impl<'a> ForkChoice<'a> {
    /// The chosen log, whichever case.
    pub fn log(self) -> &'a AccountLog {
        match self {
            ForkChoice::Linear(l) | ForkChoice::Diverged(l) => l,
        }
    }
}
