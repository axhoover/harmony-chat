//! The "stay signed in" seam: a 256-bit secret per keychain factor, held in a
//! platform secret store (macOS Keychain, Windows Credential Manager, Linux
//! Secret Service). The keystore only talks to [`SecretStore`]; the OS-backed
//! implementation lives in the app shell so this crate stays testable.

use std::collections::BTreeMap;
use std::sync::Mutex;

use zeroize::Zeroizing;

use crate::IdentityError;

/// A minimal secret store keyed by entry name.
pub trait SecretStore {
    /// Store (or replace) `secret` under `entry`.
    fn put(&self, entry: &str, secret: &[u8; 32]) -> Result<(), IdentityError>;
    /// The secret under `entry`, or `None` if there is none.
    fn get(&self, entry: &str) -> Result<Option<Zeroizing<[u8; 32]>>, IdentityError>;
    /// Remove `entry`. Removing a missing entry is not an error.
    fn delete(&self, entry: &str) -> Result<(), IdentityError>;
}

/// An in-memory [`SecretStore`] for tests and for platforms with no secret
/// store. Holds nothing across restarts.
#[derive(Default)]
pub struct MemorySecretStore {
    entries: Mutex<BTreeMap<String, Zeroizing<[u8; 32]>>>,
}

impl SecretStore for MemorySecretStore {
    fn put(&self, entry: &str, secret: &[u8; 32]) -> Result<(), IdentityError> {
        let mut map = self
            .entries
            .lock()
            .map_err(|_| IdentityError::Keychain("poisoned".into()))?;
        map.insert(entry.to_string(), Zeroizing::new(*secret));
        Ok(())
    }

    fn get(&self, entry: &str) -> Result<Option<Zeroizing<[u8; 32]>>, IdentityError> {
        let map = self
            .entries
            .lock()
            .map_err(|_| IdentityError::Keychain("poisoned".into()))?;
        Ok(map.get(entry).cloned())
    }

    fn delete(&self, entry: &str) -> Result<(), IdentityError> {
        let mut map = self
            .entries
            .lock()
            .map_err(|_| IdentityError::Keychain("poisoned".into()))?;
        map.remove(entry);
        Ok(())
    }
}
