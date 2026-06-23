//! Identity & keystore: the long-term messaging key + multi-factor unlock.
//!
//! # Trust model (see CLAUDE.md hard-problem #2)
//! The messaging identity is a generated **Ed25519** keypair, never stored in
//! the clear. The public key bytes *are* the [`IdentityId`]; a passkey or a
//! password only *unlocks* it — neither is the signing key.
//!
//! Storage uses **envelope encryption** so multiple unlock factors coexist
//! cleanly:
//! * a random 256-bit **DEK** encrypts the Ed25519 private key
//!   (XChaCha20-Poly1305, AAD = format version + identity public key);
//! * the *same* DEK is independently wrapped under one **KEK per factor**, one
//!   blob each. Either factor unlocks; because the DEK is stable, the
//!   `IdentityId` is stable across factors and across password changes.
//!
//! Factors:
//! * **Password** (always present): `KEK = Argon2id(password, salt, params)`.
//!   The username is cosmetic — there is no server, no uniqueness, no
//!   authentication of it; the real identity is the key.
//! * **Passkey** (optional): `KEK = HKDF-SHA256(prf_output, info)`, where
//!   `prf_output` comes from the WebAuthn PRF extension (CTAP2 `hmac-secret`)
//!   over a stored per-credential salt. The PRF yields a stable high-entropy
//!   secret, NOT the signing key. The app is its own Relying Party. The
//!   authenticator interaction sits behind the [`PrfEvaluator`] trait; see
//!   [`prf`] for the trait, the platform TODO, and what is stubbed.
//!
//! On any auth failure the keystore returns a typed [`IdentityError`] and
//! releases nothing.

mod attest;
mod crypto;
mod error;
mod format;
mod prf;
mod profile;
mod secret;

pub use crate::error::IdentityError;
pub use crate::format::{FactorId, FactorInfo, FactorKind};
pub use crate::prf::{PlatformPrfEvaluator, PrfEvaluator, PrfOutput};
pub use crate::profile::verify_profile;
pub use ed25519_dalek;

use crate::format::KeystoreFile;
use crate::secret::Dek;

use ed25519_dalek::SigningKey;
use harmony_core_types::IdentityId;
use rand_core::OsRng;
use std::fs::OpenOptions;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

// On-disk format version.
pub(crate) const FORMAT_VERSION: u32 = 1;

// Byte lengths (all keys/DEK are 256-bit; nonce is XChaCha20's 192-bit).
pub(crate) const KEY_LEN: usize = 32;
pub(crate) const DEK_LEN: usize = 32;
pub(crate) const XNONCE_LEN: usize = 24;
pub(crate) const PW_SALT_LEN: usize = 16;
pub(crate) const PRF_SALT_LEN: usize = 32;
pub(crate) const PRF_OUTPUT_LEN: usize = 32;

// Argon2id parameters for new password factors (OWASP baseline). Stored
// per-factor, so these can be raised later without breaking old keystores.
pub(crate) const ARGON_M_COST: u32 = 19_456; // KiB == 19 MiB
pub(crate) const ARGON_T_COST: u32 = 2;
pub(crate) const ARGON_P_COST: u32 = 1;

/// An unlocked keystore: holds the recovered DEK and signing key in zeroizing
/// memory, and can persist factor changes back to disk.
pub struct Keystore {
    path: PathBuf,
    file: KeystoreFile,
    dek: Dek,
    signing_key: SigningKey,
}

/// A keystore loaded from disk but still locked: only the cleartext public
/// identity, username, and factor list are readable until an unlock succeeds.
pub struct LockedKeystore {
    path: PathBuf,
    file: KeystoreFile,
}

// Manual, redacting Debug impls: never expose the DEK or signing key. Only the
// public identity and non-secret metadata are printed.
impl core::fmt::Debug for Keystore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keystore")
            .field("identity", &self.identity())
            .field("username", &self.file.username)
            .field("factors", &self.file.factors.len())
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for LockedKeystore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LockedKeystore")
            .field("identity", &self.identity())
            .field("username", &self.file.username)
            .field("factors", &self.file.factors.len())
            .finish_non_exhaustive()
    }
}

impl Keystore {
    /// First-run: generate a fresh identity + DEK, wrap the DEK under a password
    /// factor, persist, and return the (already unlocked) keystore. Fails with
    /// [`IdentityError::AlreadyExists`] if a file is already present.
    ///
    /// The target path is claimed ATOMICALLY (O_EXCL via `create_new`), so two
    /// concurrent creates cannot both win and an existing keystore is never
    /// overwritten — there is no check-then-write window. The file is written
    /// owner-only (0600 on unix) and fsync'd before this returns.
    pub fn create(
        path: impl AsRef<Path>,
        username: impl Into<String>,
        password: &str,
    ) -> Result<Keystore, IdentityError> {
        let path = path.as_ref().to_path_buf();

        let signing_key = SigningKey::generate(&mut OsRng);
        let identity_pubkey = signing_key.verifying_key().to_bytes();
        let dek = Dek::random();

        let wrapped_privkey = crypto::seal_privkey(FORMAT_VERSION, &signing_key, &dek)?;
        let factor = crypto::build_password_factor(
            FORMAT_VERSION,
            &identity_pubkey,
            &dek,
            password,
            FactorId::random(),
        )?;

        let file = KeystoreFile {
            format_version: FORMAT_VERSION,
            username: username.into(),
            identity_pubkey,
            wrapped_privkey,
            factors: vec![factor],
        };
        create_exclusive(&path, &file)?;

        Ok(Keystore {
            path,
            file,
            dek,
            signing_key,
        })
    }

    /// Load a keystore from disk in its locked state.
    pub fn open(path: impl AsRef<Path>) -> Result<LockedKeystore, IdentityError> {
        let path = path.as_ref().to_path_buf();
        // Best-effort at-rest migration (audit #5b Low-2): a keystore created by a
        // pre-fix build keeps its old (likely 0644, world-readable) mode until the next
        // persist. Re-tighten to owner-only on open so existing users are protected on
        // upgrade, not only after a factor change. Best-effort: a failure (read-only fs,
        // not the owner) must never block opening the keystore. No-op off unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        let bytes = std::fs::read(&path)?;
        let file: KeystoreFile =
            serde_json::from_slice(&bytes).map_err(|_| IdentityError::Corrupt)?;
        if file.format_version != FORMAT_VERSION {
            return Err(IdentityError::Corrupt);
        }
        Ok(LockedKeystore { path, file })
    }

    /// The public messaging identity (Ed25519 public key bytes).
    pub fn identity(&self) -> IdentityId {
        IdentityId(self.file.identity_pubkey)
    }

    /// Cosmetic display name. Not a security boundary.
    pub fn username(&self) -> &str {
        &self.file.username
    }

    /// Sign `msg` with the long-term identity key. Infallible once unlocked.
    pub fn sign(&self, msg: &[u8]) -> ed25519_dalek::Signature {
        use ed25519_dalek::Signer;
        self.signing_key.sign(msg)
    }

    /// Export the long-term Ed25519 **signing seed** (the 32-byte private scalar
    /// seed) so a caller can build an MLS signer bound to this identity.
    ///
    /// SENSITIVE — this is the ONLY place the long-term secret leaves the
    /// keystore. The seed is returned wrapped in [`Zeroizing`] so it is wiped
    /// from memory on drop; keep it borrowed only as long as needed and never
    /// persist it. The matching *public* key is available (in the clear) via
    /// [`Keystore::identity`]; together they construct an OpenMLS
    /// `SignatureKeyPair` (e.g. via `SignatureKeyPair::from_raw`) WITHOUT this
    /// crate having to depend on `openmls` — keeping the identity <-> MLS-signature
    /// binding decided at the engine layer, exactly as `harmony-crypto` documents.
    ///
    /// The seed is the canonical Ed25519 private representation (the same bytes
    /// `ed25519_dalek::SigningKey::to_bytes` returns), so a reconstructed signing
    /// key reproduces this identity's public key verbatim.
    pub fn export_signing_seed(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }

    /// Non-secret summary of the configured unlock factors.
    pub fn factors(&self) -> Vec<FactorInfo> {
        self.file
            .factors
            .iter()
            .map(|f| FactorInfo {
                id: f.id,
                kind: f.params.kind(),
            })
            .collect()
    }

    /// Add another password factor wrapping the same DEK. Returns its id.
    pub fn add_password_factor(&mut self, password: &str) -> Result<FactorId, IdentityError> {
        let factor = crypto::build_password_factor(
            self.file.format_version,
            &self.file.identity_pubkey,
            &self.dek,
            password,
            FactorId::random(),
        )?;
        let id = factor.id;
        self.file.factors.push(factor);
        self.persist()?;
        Ok(id)
    }

    /// Add a passkey factor wrapping the same DEK, capturing PRF output over a
    /// fresh per-credential salt. Returns its id. A rejected assertion fails
    /// with [`IdentityError::PasskeyRejected`] and changes nothing.
    pub fn add_passkey_factor(
        &mut self,
        prf: &impl PrfEvaluator,
    ) -> Result<FactorId, IdentityError> {
        let factor = crypto::build_passkey_factor(
            self.file.format_version,
            &self.file.identity_pubkey,
            &self.dek,
            prf,
            FactorId::random(),
        )?;
        let id = factor.id;
        self.file.factors.push(factor);
        self.persist()?;
        Ok(id)
    }

    /// Rotate the password: verify `current`, then re-wrap the DEK under a fresh
    /// Argon2id KEK from `new` (new salt), keeping the factor id stable. The DEK
    /// is unchanged so the `IdentityId` is unchanged; `current` no longer
    /// unlocks afterwards. Wrong `current` -> [`IdentityError::BadPassword`],
    /// nothing changed.
    pub fn change_password(&mut self, current: &str, new: &str) -> Result<(), IdentityError> {
        let idx = crypto::find_password_factor(&self.file, current)?;
        let id = self.file.factors[idx].id;
        let factor = crypto::build_password_factor(
            self.file.format_version,
            &self.file.identity_pubkey,
            &self.dek,
            new,
            id,
        )?;
        self.file.factors[idx] = factor;
        self.persist()?;
        Ok(())
    }

    /// Remove a factor by id. Refuses to remove the last one
    /// ([`IdentityError::LastFactor`]); unknown id -> [`IdentityError::NoSuchFactor`].
    pub fn remove_factor(&mut self, id: FactorId) -> Result<(), IdentityError> {
        let pos = self
            .file
            .factors
            .iter()
            .position(|f| f.id == id)
            .ok_or(IdentityError::NoSuchFactor)?;
        if self.file.factors.len() == 1 {
            return Err(IdentityError::LastFactor);
        }
        self.file.factors.remove(pos);
        self.persist()?;
        Ok(())
    }

    fn persist(&self) -> Result<(), IdentityError> {
        persist(&self.path, &self.file)
    }
}

impl LockedKeystore {
    /// The cleartext public identity, readable while still locked.
    pub fn identity(&self) -> IdentityId {
        IdentityId(self.file.identity_pubkey)
    }

    /// Cosmetic display name, readable while still locked.
    pub fn username(&self) -> &str {
        &self.file.username
    }

    /// Non-secret summary of the configured unlock factors (e.g. so a UI can
    /// offer "unlock with password" vs "unlock with passkey").
    pub fn factors(&self) -> Vec<FactorInfo> {
        self.file
            .factors
            .iter()
            .map(|f| FactorInfo {
                id: f.id,
                kind: f.params.kind(),
            })
            .collect()
    }

    /// Unlock with a password. Wrong password -> [`IdentityError::BadPassword`]
    /// and nothing released (the handle stays locked; retry as needed).
    pub fn unlock_with_password(&self, password: &str) -> Result<Keystore, IdentityError> {
        let dek = crypto::unlock_password(&self.file, password)?;
        let signing_key = crypto::recover_signing_key(&self.file, &dek)?;
        Ok(Keystore {
            path: self.path.clone(),
            file: self.file.clone(),
            dek,
            signing_key,
        })
    }

    /// Unlock with a passkey by evaluating the PRF over the stored salt.
    /// Rejected assertion / wrong PRF -> [`IdentityError::PasskeyRejected`] and
    /// nothing released.
    pub fn unlock_with_passkey(&self, prf: &impl PrfEvaluator) -> Result<Keystore, IdentityError> {
        let dek = crypto::unlock_passkey(&self.file, prf)?;
        let signing_key = crypto::recover_signing_key(&self.file, &dek)?;
        Ok(Keystore {
            path: self.path.clone(),
            file: self.file.clone(),
            dek,
            signing_key,
        })
    }
}

/// Convenience: the platform's default keystore path under the app data dir.
/// `None` if no home/data directory can be determined.
pub fn default_keystore_path() -> Option<PathBuf> {
    directories::ProjectDirs::from("computer", "harmony", "harmony-chat")
        .map(|dirs| dirs.data_dir().join("keystore.json"))
}

/// Atomically REPLACE the keystore: serialize, write a sibling temp file
/// owner-only + durably (`sync_all`), rename it over the target, then fsync the
/// parent directory so the rename itself survives a crash. Creates the parent
/// directory if needed. The tmp→rename keeps the swap atomic; on a crash only the
/// discarded `.tmp` can be left behind, never a half-written keystore.
fn persist(path: &Path, file: &KeystoreFile) -> Result<(), IdentityError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let bytes = serde_json::to_vec_pretty(file).map_err(|_| IdentityError::Crypto)?;
    let tmp = tmp_path(path);
    write_owner_only_durable(&tmp, &bytes, false)?;
    std::fs::rename(&tmp, path)?;
    fsync_parent_dir(path);
    Ok(())
}

/// First-run write: atomically CLAIM `path` (O_EXCL via `create_new`) and write the
/// keystore to it owner-only + durably, then fsync the parent directory. Fails with
/// [`IdentityError::AlreadyExists`] if the path is already taken — closing the
/// check-then-write race a separate `exists()` test would leave open. Unlike
/// [`persist`] this does NOT tmp→rename: on first run there is no prior content to
/// atomically replace, and the O_EXCL open IS the atomicity (a crash mid-write only
/// leaves an unparseable file where there was nothing, reported [`IdentityError::Corrupt`]
/// on next open). Creates the parent directory if needed.
fn create_exclusive(path: &Path, file: &KeystoreFile) -> Result<(), IdentityError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let bytes = serde_json::to_vec_pretty(file).map_err(|_| IdentityError::Crypto)?;
    write_owner_only_durable(path, &bytes, true).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            IdentityError::AlreadyExists
        } else {
            IdentityError::Io(e)
        }
    })?;
    fsync_parent_dir(path);
    Ok(())
}

/// Write `bytes` to a freshly-opened file at `path`, owner-only and durable.
///
/// `exclusive` selects O_EXCL (`create_new` — errors if the path exists, used by the
/// first-run claim) vs. plain create+truncate (used for the temp file on the replace
/// path). On unix the file is created mode 0600 so it is never even briefly
/// group/world-readable; on other platforms the perms are the umask default
/// (Windows ACLs are out of scope). The data is fsync'd (`sync_all`) before return
/// so a crash cannot lose the write; callers fsync the parent dir after the rename
/// to make the directory entry durable too.
fn write_owner_only_durable(path: &Path, bytes: &[u8], exclusive: bool) -> std::io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    if exclusive {
        opts.create_new(true);
    } else {
        opts.create(true).truncate(true);
    }
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(path)?;
    // L2 edge (audit #5b Low-1): `OpenOptions::mode` only applies when the file is
    // CREATED. On the replace path the tmp is `create+truncate`, so a LEFTOVER
    // `keystore.json.tmp` (e.g. from a pre-fix-build crash that wrote it ~0644) would
    // be REUSED at its loose mode and then renamed over the real keystore — silently
    // world-readable. Re-assert 0600 on the open handle so a reused file is tightened
    // too; fail closed if we cannot (never write secrets into a loosely-permissioned
    // file). No-op concept off unix (Windows ACLs out of scope).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Best-effort fsync of the directory containing `path` so a rename/create into it
/// is itself durable. On unix this opens the directory and `sync_all`s it; errors
/// are intentionally ignored — the data file is already fsync'd, so a failed
/// dir-sync only weakens the crash-durability of the directory entry, it never
/// corrupts state. On platforms where directory fsync is not meaningful this is an
/// (error-ignored) no-op.
fn fsync_parent_dir(path: &Path) {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = parent.unwrap_or_else(|| Path::new("."));
    let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Verifier;
    use sha2::{Digest, Sha256};
    use tempfile::tempdir;

    /// Deterministic [`PrfEvaluator`] test double standing in for a real
    /// authenticator. `evaluate(salt)` returns `SHA-256(seed || salt)`, so a
    /// fixed (credential `seed`, salt) pair always yields the same output, and a
    /// different `seed` models a different/wrong credential. `reject` models a
    /// declined assertion.
    struct FakePrf {
        seed: [u8; 32],
        reject: bool,
    }

    impl FakePrf {
        fn credential(seed_byte: u8) -> Self {
            Self {
                seed: [seed_byte; 32],
                reject: false,
            }
        }

        fn rejecting() -> Self {
            Self {
                seed: [0u8; 32],
                reject: true,
            }
        }
    }

    impl PrfEvaluator for FakePrf {
        fn evaluate(&self, salt: &[u8; PRF_SALT_LEN]) -> Result<PrfOutput, IdentityError> {
            if self.reject {
                return Err(IdentityError::PasskeyRejected);
            }
            let mut hasher = Sha256::new();
            hasher.update(self.seed);
            hasher.update(salt);
            let mut out = [0u8; PRF_OUTPUT_LEN];
            out.copy_from_slice(&hasher.finalize());
            Ok(PrfOutput::new(out))
        }
    }

    fn ks_path(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("keystore.json")
    }

    #[test]
    fn create_then_unlock_yields_same_identity_and_survives_reopen() {
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);

        let created = Keystore::create(&path, "alice", "correct horse").unwrap();
        let id_created = created.identity();
        assert_eq!(created.username(), "alice");
        drop(created);

        // Unlock the in-memory-reloaded keystore from disk.
        let locked = Keystore::open(&path).unwrap();
        assert_eq!(locked.identity(), id_created); // pubkey is cleartext
        let unlocked = locked.unlock_with_password("correct horse").unwrap();
        assert_eq!(unlocked.identity(), id_created);

        // Re-open a second time -> still the same identity.
        let reopened = Keystore::open(&path)
            .unwrap()
            .unlock_with_password("correct horse")
            .unwrap();
        assert_eq!(reopened.identity(), id_created);
    }

    #[test]
    fn wrong_password_is_rejected_and_releases_nothing() {
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);
        Keystore::create(&path, "alice", "correct horse").unwrap();

        let locked = Keystore::open(&path).unwrap();
        let err = locked.unlock_with_password("battery staple").unwrap_err();
        assert!(matches!(err, IdentityError::BadPassword));

        // The keystore is intact: the right password still works.
        assert!(locked.unlock_with_password("correct horse").is_ok());
    }

    #[test]
    fn passkey_factor_wraps_the_same_dek() {
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);
        let prf = FakePrf::credential(7);

        let mut ks = Keystore::create(&path, "alice", "correct horse").unwrap();
        let id = ks.identity();
        ks.add_passkey_factor(&prf).unwrap();
        assert_eq!(ks.factors().len(), 2);

        // Unlock via the passkey factor alone -> SAME identity (both factors
        // wrap the same DEK).
        let unlocked = Keystore::open(&path)
            .unwrap()
            .unlock_with_passkey(&prf)
            .unwrap();
        assert_eq!(unlocked.identity(), id);

        // Password factor still works too.
        let via_pw = Keystore::open(&path)
            .unwrap()
            .unlock_with_password("correct horse")
            .unwrap();
        assert_eq!(via_pw.identity(), id);
    }

    #[test]
    fn rejected_or_wrong_passkey_releases_nothing() {
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);
        let good = FakePrf::credential(7);

        let mut ks = Keystore::create(&path, "alice", "correct horse").unwrap();
        ks.add_passkey_factor(&good).unwrap();

        // Declined assertion.
        let err = Keystore::open(&path)
            .unwrap()
            .unlock_with_passkey(&FakePrf::rejecting())
            .unwrap_err();
        assert!(matches!(err, IdentityError::PasskeyRejected));

        // Right ceremony, wrong credential (different PRF output for the stored
        // salt) -> KEK mismatch -> still rejected, nothing released.
        let wrong = FakePrf::credential(42);
        let err = Keystore::open(&path)
            .unwrap()
            .unlock_with_passkey(&wrong)
            .unwrap_err();
        assert!(matches!(err, IdentityError::PasskeyRejected));

        // The legitimate passkey still unlocks.
        assert!(Keystore::open(&path)
            .unwrap()
            .unlock_with_passkey(&good)
            .is_ok());
    }

    #[test]
    fn adding_passkey_with_rejected_assertion_changes_nothing() {
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);
        let mut ks = Keystore::create(&path, "alice", "correct horse").unwrap();

        let err = ks.add_passkey_factor(&FakePrf::rejecting()).unwrap_err();
        assert!(matches!(err, IdentityError::PasskeyRejected));
        assert_eq!(ks.factors().len(), 1); // unchanged
    }

    #[test]
    fn change_password_rewraps_dek_keeps_identity_and_rejects_old() {
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);

        let mut ks = Keystore::create(&path, "alice", "old pw").unwrap();
        let id = ks.identity();
        ks.change_password("old pw", "new pw").unwrap();

        // Identity unchanged; new password works; old password rejected.
        let reopened = Keystore::open(&path).unwrap();
        let unlocked = reopened.unlock_with_password("new pw").unwrap();
        assert_eq!(unlocked.identity(), id);

        let err = Keystore::open(&path)
            .unwrap()
            .unlock_with_password("old pw")
            .unwrap_err();
        assert!(matches!(err, IdentityError::BadPassword));
    }

    #[test]
    fn change_password_with_wrong_current_is_rejected() {
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);
        let mut ks = Keystore::create(&path, "alice", "old pw").unwrap();

        let err = ks.change_password("not the pw", "new pw").unwrap_err();
        assert!(matches!(err, IdentityError::BadPassword));

        // Original still works, new never took effect.
        assert!(Keystore::open(&path)
            .unwrap()
            .unlock_with_password("old pw")
            .is_ok());
    }

    #[test]
    fn signature_verifies_under_identity() {
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);
        let ks = Keystore::create(&path, "alice", "pw").unwrap();

        let msg = b"harmony-chat: hello channel";
        let sig = ks.sign(msg);

        let id = ks.identity();
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&id.0).unwrap();
        assert!(vk.verify(msg, &sig).is_ok());
        assert!(vk.verify(b"tampered", &sig).is_err());
    }

    #[test]
    fn exported_seed_reconstructs_the_same_identity() {
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);
        let ks = Keystore::create(&path, "alice", "pw").unwrap();
        let id = ks.identity();

        // The exported seed rebuilds a SigningKey whose public key IS the
        // IdentityId — this is the seam the engine uses to bind the MLS signer.
        let seed = ks.export_signing_seed();
        let rebuilt = SigningKey::from_bytes(&seed);
        assert_eq!(rebuilt.verifying_key().to_bytes(), id.0);

        // And it really is a usable signing key: a signature under the rebuilt
        // key verifies against the public identity.
        use ed25519_dalek::{Signer, Verifier};
        let msg = b"bound to the harmony identity";
        let sig = rebuilt.sign(msg);
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&id.0).unwrap();
        assert!(vk.verify(msg, &sig).is_ok());
    }

    #[test]
    fn remove_factor_rules() {
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);
        let prf = FakePrf::credential(7);

        let mut ks = Keystore::create(&path, "alice", "pw").unwrap();
        let pw_id = ks.factors()[0].id;

        // Cannot remove the only factor.
        assert!(matches!(
            ks.remove_factor(pw_id).unwrap_err(),
            IdentityError::LastFactor
        ));

        // Add a passkey, then removing the password factor is allowed.
        let pk_id = ks.add_passkey_factor(&prf).unwrap();
        ks.remove_factor(pw_id).unwrap();
        assert_eq!(ks.factors().len(), 1);

        // Password no longer unlocks; passkey still does.
        assert!(matches!(
            Keystore::open(&path)
                .unwrap()
                .unlock_with_password("pw")
                .unwrap_err(),
            IdentityError::BadPassword
        ));
        assert!(Keystore::open(&path)
            .unwrap()
            .unlock_with_passkey(&prf)
            .is_ok());

        // Unknown id.
        let unknown = ks.add_password_factor("pw2").unwrap();
        ks.remove_factor(unknown).unwrap();
        assert!(matches!(
            ks.remove_factor(unknown).unwrap_err(),
            IdentityError::NoSuchFactor
        ));
        let _ = pk_id;
    }

    #[test]
    fn create_refuses_to_clobber_existing() {
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);
        let alice = Keystore::create(&path, "alice", "pw").unwrap();
        let alice_id = alice.identity();
        drop(alice);

        // The on-disk bytes BEFORE the racing create.
        let before = std::fs::read(&path).unwrap();

        // A second create against the SAME path is refused atomically (O_EXCL claim),
        // never overwriting the existing keystore.
        assert!(matches!(
            Keystore::create(&path, "mallory", "pw").unwrap_err(),
            IdentityError::AlreadyExists
        ));

        // The existing file is byte-for-byte unchanged, and still alice's identity.
        let after = std::fs::read(&path).unwrap();
        assert_eq!(
            before, after,
            "a refused create must not modify the keystore"
        );
        let reopened = Keystore::open(&path).unwrap();
        assert_eq!(reopened.identity(), alice_id);
        assert_eq!(reopened.username(), "alice");
    }

    /// L2 (at-rest perms): a freshly created keystore is owner-only (0600) on unix,
    /// so the password/passkey-wrapped key is never world-readable. The temp file on
    /// the relock/persist path inherits the same mode, so a re-persist stays 0600.
    #[cfg(unix)]
    #[test]
    fn created_keystore_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);

        let mut ks = Keystore::create(&path, "alice", "pw").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "create must write the keystore owner-only");

        // A subsequent persist (factor change) goes through tmp→rename and must
        // preserve the owner-only mode.
        ks.add_password_factor("second").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "persist must keep the keystore owner-only");
    }

    /// L2 edges (audit #5b Low-1 + Low-2): the final keystore ends up 0600 even when
    /// (1) a stale loose-mode `.tmp` is REUSED by the replace path, and (2) an existing
    /// keystore was left world-readable by a pre-fix build — `open` re-tightens it.
    #[cfg(unix)]
    #[test]
    fn keystore_perms_tighten_on_reused_tmp_and_on_open() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);

        let mut ks = Keystore::create(&path, "alice", "pw").unwrap();

        // (Low-1) Plant a STALE 0644 temp file where persist will write, then persist:
        // the reused tmp must be tightened so the renamed-over keystore stays 0600.
        let tmp = tmp_path(&path);
        std::fs::write(&tmp, b"stale").unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();
        ks.add_password_factor("second").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "a reused stale tmp must not leave the keystore loose"
        );

        // (Low-2) Simulate a pre-fix world-readable keystore, then open it: the
        // best-effort on-open migration must re-tighten it to owner-only.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let _ = Keystore::open(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "open must migrate an existing keystore to owner-only"
        );
    }

    /// L3 (durability) proxy: fsync can't be observed directly, but the durable-write
    /// helper is on BOTH the create and persist paths, so a create followed by a
    /// persist (relock) must still round-trip to the same identity from disk.
    #[test]
    fn create_then_persist_round_trips_from_disk() {
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);

        let mut ks = Keystore::create(&path, "alice", "pw").unwrap();
        let id = ks.identity();
        // Mutate + persist (exercises the durable replace path).
        let added = ks.add_password_factor("second").unwrap();
        let _ = added;

        // Reopen from disk via EITHER factor -> same identity.
        let via_first = Keystore::open(&path)
            .unwrap()
            .unlock_with_password("pw")
            .unwrap();
        assert_eq!(via_first.identity(), id);
        let via_second = Keystore::open(&path)
            .unwrap()
            .unlock_with_password("second")
            .unwrap();
        assert_eq!(via_second.identity(), id);
    }

    #[test]
    fn corrupt_file_is_reported() {
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);
        std::fs::write(&path, b"this is not a keystore").unwrap();
        assert!(matches!(
            Keystore::open(&path).unwrap_err(),
            IdentityError::Corrupt
        ));
    }

    #[test]
    fn platform_prf_is_unsupported_for_now() {
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);
        let mut ks = Keystore::create(&path, "alice", "pw").unwrap();
        assert!(matches!(
            ks.add_passkey_factor(&PlatformPrfEvaluator::new())
                .unwrap_err(),
            IdentityError::UnsupportedFactor
        ));
    }
}
