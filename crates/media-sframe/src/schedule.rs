//! The RFC 9605 §4.4.2 key schedule.
//!
//! ```text
//! sframe_secret = HKDF-Extract(salt = "", IKM = base_key)
//! sframe_key  = HKDF-Expand(sframe_secret,
//!                 "SFrame 1.0 Secret key " ++ KID_be8 ++ suite_be2, Nk)
//! sframe_salt = HKDF-Expand(sframe_secret,
//!                 "SFrame 1.0 Secret salt " ++ KID_be8 ++ suite_be2, Nn)
//! ```
//!
//! Byte-exact notes (these break the Appendix C.3 vectors if wrong): the label
//! strings include the trailing space before the KID; KID is the FULL 8-byte
//! big-endian integer (not the compact header form); the suite id is 2 bytes
//! big-endian; and HKDF-Extract with an empty salt uses a salt of `Hash.Nh` zero
//! bytes (`Hkdf::new(None, ..)`, matching RFC 5869).

use hkdf::Hkdf;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::{error::SframeError, suite::Hash, CipherSuite};

const KEY_LABEL_PREFIX: &[u8] = b"SFrame 1.0 Secret key ";
const SALT_LABEL_PREFIX: &[u8] = b"SFrame 1.0 Secret salt ";

/// A derived `(sframe_key, sframe_salt)` pair, each held in [`Zeroizing`] so the
/// key material is wiped on drop.
pub(crate) type KeyAndSalt = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

/// Derive `(sframe_key, sframe_salt)` for `(suite, base_key, kid)`.
pub(crate) fn derive_key_salt(
    suite: CipherSuite,
    base_key: &[u8],
    kid: u64,
) -> Result<KeyAndSalt, SframeError> {
    let key_label = label(KEY_LABEL_PREFIX, kid, suite);
    let salt_label = label(SALT_LABEL_PREFIX, kid, suite);

    let mut key = Zeroizing::new(vec![0u8; suite.nk()]);
    let mut salt = Zeroizing::new(vec![0u8; suite.nn()]);

    match suite.hash() {
        Hash::Sha256 => {
            let hk = Hkdf::<Sha256>::new(None, base_key);
            hk.expand(&key_label, key.as_mut_slice())
                .map_err(|_| SframeError::KeyDerivation)?;
            hk.expand(&salt_label, salt.as_mut_slice())
                .map_err(|_| SframeError::KeyDerivation)?;
        }
        Hash::Sha512 => {
            let hk = Hkdf::<Sha512>::new(None, base_key);
            hk.expand(&key_label, key.as_mut_slice())
                .map_err(|_| SframeError::KeyDerivation)?;
            hk.expand(&salt_label, salt.as_mut_slice())
                .map_err(|_| SframeError::KeyDerivation)?;
        }
    }

    Ok((key, salt))
}

/// `prefix ++ KID_be8 ++ suite_be2`.
fn label(prefix: &[u8], kid: u64, suite: CipherSuite) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() + 8 + 2);
    out.extend_from_slice(prefix);
    out.extend_from_slice(&kid.to_be_bytes());
    out.extend_from_slice(&suite.id().to_be_bytes());
    out
}
