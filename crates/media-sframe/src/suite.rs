//! The five RFC 9605 §4.5 (Table 1) cipher suites and their constants.

use crate::error::SframeError;

/// Which hash backs HKDF and (for the CTR suites) HMAC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hash {
    Sha256,
    Sha512,
}

/// Which AEAD construction a suite uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AeadKind {
    /// AES-GCM directly (suites 0x0004, 0x0005).
    Gcm,
    /// The RFC §4.5.1 synthetic AES-CTR + HMAC AEAD (suites 0x0001–0x0003).
    CtrHmac,
}

/// An SFrame cipher suite. The suite is a construction-time constant shared by all
/// peers in a call (RFC 9605 §4.5); it is NOT carried on the wire, so decryption
/// takes it as a parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CipherSuite {
    /// 0x0001 — AES-128-CTR + HMAC-SHA256, 80-bit tag.
    Aes128CtrHmacSha256Tag80,
    /// 0x0002 — AES-128-CTR + HMAC-SHA256, 64-bit tag.
    Aes128CtrHmacSha256Tag64,
    /// 0x0003 — AES-128-CTR + HMAC-SHA256, 32-bit tag.
    Aes128CtrHmacSha256Tag32,
    /// 0x0004 — AES-128-GCM (SHA-256 key schedule), 128-bit tag. The default.
    Aes128GcmSha256Tag128,
    /// 0x0005 — AES-256-GCM (SHA-512 key schedule), 128-bit tag.
    Aes256GcmSha512Tag128,
}

impl CipherSuite {
    /// The 2-byte big-endian suite id used in the key-derivation labels and the
    /// IANA registry (RFC 9605 §8.1).
    pub fn id(self) -> u16 {
        match self {
            CipherSuite::Aes128CtrHmacSha256Tag80 => 0x0001,
            CipherSuite::Aes128CtrHmacSha256Tag64 => 0x0002,
            CipherSuite::Aes128CtrHmacSha256Tag32 => 0x0003,
            CipherSuite::Aes128GcmSha256Tag128 => 0x0004,
            CipherSuite::Aes256GcmSha512Tag128 => 0x0005,
        }
    }

    /// Parse a suite from its registry id; [`SframeError::UnknownSuite`] otherwise.
    pub fn from_id(id: u16) -> Result<Self, SframeError> {
        match id {
            0x0001 => Ok(CipherSuite::Aes128CtrHmacSha256Tag80),
            0x0002 => Ok(CipherSuite::Aes128CtrHmacSha256Tag64),
            0x0003 => Ok(CipherSuite::Aes128CtrHmacSha256Tag32),
            0x0004 => Ok(CipherSuite::Aes128GcmSha256Tag128),
            0x0005 => Ok(CipherSuite::Aes256GcmSha512Tag128),
            other => Err(SframeError::UnknownSuite(other)),
        }
    }

    /// `Nh` — hash output size in bytes.
    pub fn nh(self) -> usize {
        match self.hash() {
            Hash::Sha256 => 32,
            Hash::Sha512 => 64,
        }
    }

    /// `Nka` — for the CTR-HMAC suites, the AES key size (16). `0` for GCM suites,
    /// which have no separate encryption subkey.
    pub fn nka(self) -> usize {
        match self.aead_kind() {
            AeadKind::CtrHmac => 16,
            AeadKind::Gcm => 0,
        }
    }

    /// `Nk` — the AEAD key size in bytes (the length the HKDF expands `sframe_key`
    /// to). For the CTR-HMAC suites this is `Nka + Nh = 48`.
    pub fn nk(self) -> usize {
        match self {
            CipherSuite::Aes128CtrHmacSha256Tag80
            | CipherSuite::Aes128CtrHmacSha256Tag64
            | CipherSuite::Aes128CtrHmacSha256Tag32 => 48,
            CipherSuite::Aes128GcmSha256Tag128 => 16,
            CipherSuite::Aes256GcmSha512Tag128 => 32,
        }
    }

    /// `Nn` — nonce size in bytes (12 for every defined suite).
    pub fn nn(self) -> usize {
        12
    }

    /// `Nt` — authentication tag size in bytes.
    pub fn nt(self) -> usize {
        match self {
            CipherSuite::Aes128CtrHmacSha256Tag80 => 10,
            CipherSuite::Aes128CtrHmacSha256Tag64 => 8,
            CipherSuite::Aes128CtrHmacSha256Tag32 => 4,
            CipherSuite::Aes128GcmSha256Tag128 | CipherSuite::Aes256GcmSha512Tag128 => 16,
        }
    }

    pub(crate) fn hash(self) -> Hash {
        match self {
            CipherSuite::Aes256GcmSha512Tag128 => Hash::Sha512,
            _ => Hash::Sha256,
        }
    }

    pub(crate) fn aead_kind(self) -> AeadKind {
        match self {
            CipherSuite::Aes128GcmSha256Tag128 | CipherSuite::Aes256GcmSha512Tag128 => {
                AeadKind::Gcm
            }
            _ => AeadKind::CtrHmac,
        }
    }
}
