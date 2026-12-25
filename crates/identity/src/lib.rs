//! Identity & keystore (identity v2, `docs/identity.md`): this device's keys and
//! its view of the account, sealed at rest behind multi-factor unlock.
//!
//! # Trust model (see CLAUDE.md hard-problem #2)
//! A person is an **account** (`harmony-account`): `IdentityId` is the hash of
//! the account's inception event, not a key. Each install is a **device** with
//! its own hybrid Ed25519 + ML-DSA-44 key (`harmony-sig`) — its MLS leaf signature key, and the key that signs its
//! profile records and media attestations. The account's current **root** key
//! certifies devices and revokes them; per decision D1 every linked device holds
//! it. Every root is derived from the **recovery seed**, shown once as a 24-word
//! phrase and never stored, so a stolen device cannot rotate the account.
//!
//! A password, OS-keychain secret, or passkey only *unlocks* the keystore;
//! none is a signing key.
//!
//! Storage uses **envelope encryption** so multiple unlock factors coexist:
//! * a random 256-bit **DEK** seals the device seed and the root seed
//!   (XChaCha20-Poly1305, AAD = domain ‖ format version ‖ identity ‖ device key);
//! * the *same* DEK is wrapped under one **KEK per factor**.
//!
//! Factors:
//! * **Password** (always present): `KEK = Argon2id(password, salt, params)`.
//! * **Keychain** ("stay signed in", opt-in): a random KEK held in the OS secret
//!   store behind the [`SecretStore`] seam.
//! * **Passkey**: `KEK = HKDF-SHA256(prf_output, info)` behind [`PrfEvaluator`];
//!   the platform evaluator is still stubbed (DEFERRED #10).
//!
//! On any auth failure the keystore returns a typed [`IdentityError`] and
//! releases nothing.

mod attest;
mod crypto;
mod error;
mod format;
mod keychain;
mod phrase;
mod prf;
mod profile;
mod secret;

pub use crate::attest::KeystoreAttestationSigner;
pub use crate::error::IdentityError;
pub use crate::format::{FactorId, FactorInfo, FactorKind};
pub use crate::keychain::{FileSecretStore, MemorySecretStore, SecretStore};
pub use crate::phrase::RecoveryPhrase;
pub use crate::prf::{PlatformPrfEvaluator, PrfEvaluator, PrfOutput};
pub use crate::profile::verify_profile;
pub use harmony_account;
pub use harmony_sig;

use crate::format::{FactorParams, KeystoreFile};
use crate::secret::{Dek, Kek};

use harmony_account::{
    AccountLog, AccountRecord, AccountState, DeviceCert, DeviceCredential, DeviceRevocation,
    DeviceStatus, MergeOutcome, RecoverySeed,
};
use harmony_core_types::{DeviceId, IdentityId, SignatureKey};
use harmony_sig::SigningKey;
use rand_core::{OsRng, RngCore};
use std::fs::OpenOptions;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

// On-disk format version. Earlier versions (1: single-key identity, 2: Ed25519
// device keys) are not read: the project carries no backward compatibility
// (2026-12 refresh). 3: hybrid Ed25519 + ML-DSA-44 keys (DEFERRED.md #107).
pub(crate) const FORMAT_VERSION: u32 = 3;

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

/// The root key a linking device hands to the device it links (decision D1),
/// with the root sequence it belongs to. Zeroized on drop.
pub struct RootGrant {
    pub seq: u32,
    pub seed: Zeroizing<[u8; KEY_LEN]>,
}

impl core::fmt::Debug for RootGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RootGrant")
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

/// A device being linked: its key exists before it belongs to any account. It
/// shows its public key (inside the link code), receives a certificate, the
/// account record and the root from an existing device, then
/// [`PendingDevice::finish`]es into a keystore.
pub struct PendingDevice {
    device_key: SigningKey,
}

impl core::fmt::Debug for PendingDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PendingDevice")
            .field("device", &harmony_account::device_id(&self.public_key()))
            .finish()
    }
}

impl PendingDevice {
    /// Generate a fresh device key.
    pub fn generate() -> Self {
        PendingDevice {
            device_key: fresh_signing_key(),
        }
    }

    /// The device's public key, to be certified.
    pub fn public_key(&self) -> SignatureKey {
        self.device_key.public().clone()
    }

    /// Become a keystore for the account in `record`, which must hold a live
    /// certificate for this device. `root`, if given, must be the account's
    /// current root.
    pub fn finish(
        self,
        path: impl AsRef<Path>,
        username: impl Into<String>,
        password: &str,
        record: &AccountRecord,
        root: Option<RootGrant>,
    ) -> Result<Keystore, IdentityError> {
        let account = AccountState::from_record(record)?;
        let root = match root {
            Some(g) => {
                let key = SigningKey::from_seed(&g.seed);
                if g.seq != account.log().seq() || !root_matches(account.log(), &key) {
                    return Err(IdentityError::Account(
                        harmony_account::AccountError::NotCurrentRoot,
                    ));
                }
                Some((g.seq, key))
            }
            None => None,
        };
        Keystore::build_new(
            path.as_ref(),
            username.into(),
            password,
            self.device_key,
            root,
            account,
            None,
        )
    }
}

fn root_matches(log: &AccountLog, key: &SigningKey) -> bool {
    log.current_root() == &harmony_account::RootKey::of(key)
}

/// A new signing key from 256 bits of OS randomness.
fn fresh_signing_key() -> SigningKey {
    let mut seed = Zeroizing::new([0u8; KEY_LEN]);
    OsRng.fill_bytes(seed.as_mut());
    SigningKey::from_seed(&seed)
}

/// An unlocked keystore: holds the DEK, the device key and (normally) the
/// current root key in zeroizing memory, plus this device's view of the account.
pub struct Keystore {
    path: PathBuf,
    file: KeystoreFile,
    dek: Dek,
    device_key: SigningKey,
    root: Option<(u32, SigningKey)>,
    account: AccountState,
    /// The phrase of a just-created or just-recovered account, held in memory
    /// only until the UI takes it to show the user once.
    new_phrase: Option<RecoveryPhrase>,
}

/// A keystore loaded from disk but still locked: only the cleartext public
/// identity, username, and factor list are readable until an unlock succeeds.
pub struct LockedKeystore {
    path: PathBuf,
    file: KeystoreFile,
}

// Manual, redacting Debug impls: never expose the DEK or any secret key.
impl core::fmt::Debug for Keystore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keystore")
            .field("identity", &self.identity())
            .field("device", &self.device_id())
            .field("username", &self.file.username)
            .field("factors", &self.file.factors.len())
            .field("holds_root", &self.root.is_some())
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
    /// First run: create a NEW ACCOUNT with this device as its first device,
    /// wrap the DEK under a password factor, persist, and return the unlocked
    /// keystore. The recovery phrase is available ONCE via
    /// [`Keystore::take_recovery_phrase`] and is never written to disk. Fails
    /// with [`IdentityError::AlreadyExists`] if a file is already present.
    ///
    /// The target path is claimed ATOMICALLY (O_EXCL via `create_new`) and the
    /// file is written owner-only (0600 on unix) and fsync'd before this returns.
    pub fn create(
        path: impl AsRef<Path>,
        username: impl Into<String>,
        password: &str,
    ) -> Result<Keystore, IdentityError> {
        let mut entropy = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(entropy.as_mut());
        let seed = RecoverySeed::from_entropy(*entropy);
        let phrase = RecoveryPhrase::from_seed(&seed)?;
        let log = seed.log_at(0)?;
        let root = seed.root(0);
        let account = AccountState::new(log)?;
        Keystore::build_new(
            path.as_ref(),
            username.into(),
            password,
            fresh_signing_key(),
            Some((0, root)),
            account,
            Some(phrase),
        )
    }

    /// Recover an account from its phrase onto THIS (new) device: rebuild the
    /// log, rotate one past `newest_known` (the highest log for this account
    /// seen from peers, or `None` offline), and certify this device under the
    /// new root. Every device certified under an earlier root is retired.
    ///
    /// Rotation is recovery, so the same phrase keeps working; it is offered
    /// again via [`Keystore::take_recovery_phrase`] as a reminder.
    pub fn recover(
        path: impl AsRef<Path>,
        username: impl Into<String>,
        password: &str,
        phrase: &str,
        newest_known: Option<&AccountLog>,
    ) -> Result<Keystore, IdentityError> {
        let seed = RecoveryPhrase::parse(phrase)?;
        let (log, seq) = recovered_log(&seed, newest_known)?;
        let root = seed.root(seq);
        let account = AccountState::new(log)?;
        let phrase = RecoveryPhrase::from_seed(&seed)?;
        Keystore::build_new(
            path.as_ref(),
            username.into(),
            password,
            fresh_signing_key(),
            Some((seq, root)),
            account,
            Some(phrase),
        )
    }

    fn build_new(
        path: &Path,
        username: String,
        password: &str,
        device_key: SigningKey,
        root: Option<(u32, SigningKey)>,
        mut account: AccountState,
        new_phrase: Option<RecoveryPhrase>,
    ) -> Result<Keystore, IdentityError> {
        let device_pubkey = device_key.public().clone();
        let identity = account.identity().0;
        // A brand-new or recovered account certifies its own device; a linked
        // device arrives with its certificate already in the record.
        if account.status(&device_pubkey) != DeviceStatus::Valid {
            let (_, root_key) = root.as_ref().ok_or(IdentityError::DeviceSignedOut)?;
            let cert = DeviceCert::issue(
                account.log(),
                root_key,
                device_pubkey.clone(),
                now_ms(),
                default_device_label(),
            )?;
            account.apply_cert(&cert)?;
        }
        let dek = Dek::random();
        let binding = format::binding(&identity, &device_pubkey);
        let wrapped_device_key =
            crypto::seal_device_key(FORMAT_VERSION, &binding, &device_key, &dek)?;
        let wrapped_root_key = match &root {
            Some((seq, key)) => Some((
                *seq,
                crypto::seal_root_key(FORMAT_VERSION, &binding, *seq, key, &dek)?,
            )),
            None => None,
        };
        let factor = crypto::build_password_factor(
            FORMAT_VERSION,
            &binding,
            &dek,
            password,
            FactorId::random(),
        )?;
        let file = KeystoreFile {
            format_version: FORMAT_VERSION,
            username,
            identity,
            device_pubkey,
            account: account.to_record(),
            wrapped_device_key,
            wrapped_root_key,
            factors: vec![factor],
        };
        create_exclusive(path, &file)?;
        Ok(Keystore {
            path: path.to_path_buf(),
            file,
            dek,
            device_key,
            root,
            account,
            new_phrase,
        })
    }

    /// Load a keystore from disk in its locked state.
    pub fn open(path: impl AsRef<Path>) -> Result<LockedKeystore, IdentityError> {
        let path = path.as_ref().to_path_buf();
        // Best-effort: re-tighten to owner-only on open. A failure (read-only
        // fs, not the owner) must never block opening the keystore. No-op off unix.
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

    /// The account this device belongs to.
    pub fn identity(&self) -> IdentityId {
        IdentityId(self.file.identity)
    }

    /// This device's public key (its MLS leaf signature key).
    pub fn device_key(&self) -> SignatureKey {
        self.file.device_pubkey.clone()
    }

    /// This device's short id.
    pub fn device_id(&self) -> DeviceId {
        harmony_account::device_id(&self.file.device_pubkey)
    }

    /// Cosmetic display name. Not a security boundary.
    pub fn username(&self) -> &str {
        &self.file.username
    }

    /// This device's self-contained credential (account log + its cert), as
    /// carried in its MLS leaves and media attestations.
    pub fn credential(&self) -> Result<DeviceCredential, IdentityError> {
        let cert = self
            .account
            .to_record()
            .devices
            .into_iter()
            .find(|c| c.body.device_key == self.file.device_pubkey)
            .ok_or(IdentityError::DeviceSignedOut)?;
        Ok(DeviceCredential {
            log: self.account.log().clone(),
            cert,
        })
    }

    /// This device's verified view of its own account.
    pub fn account(&self) -> &AccountState {
        &self.account
    }

    /// Whether this device still holds the account's current root (can link
    /// and revoke devices).
    pub fn holds_root(&self) -> bool {
        self.root.is_some()
    }

    /// The recovery phrase of a just-created or just-recovered account. Returns
    /// it ONCE; it is never stored, so the UI must show it now.
    pub fn take_recovery_phrase(&mut self) -> Option<RecoveryPhrase> {
        self.new_phrase.take()
    }

    /// Sign a [`harmony_account::DeletionNotice`] saying THIS account deleted
    /// `space` at `at_ms` (logic review L10). Only the owner's notice is ever
    /// accepted; that check is the verifier's.
    pub fn sign_deletion_notice(
        &self,
        space: harmony_core_types::SpaceId,
        at_ms: u64,
    ) -> Result<harmony_account::DeletionNotice, IdentityError> {
        harmony_account::DeletionNotice::sign(
            space,
            self.identity(),
            at_ms,
            self.credential()?,
            &self.device_key,
        )
        .map_err(|_| IdentityError::Crypto)
    }

    /// Sign with the DEVICE key. Crate-private: every signing context adds its
    /// own domain prefix (profile, attestation); MLS signs via the exported seed.
    pub(crate) fn sign_device(&self, msg: &[u8]) -> Result<Vec<u8>, IdentityError> {
        self.device_key.sign(msg).map_err(|_| IdentityError::Crypto)
    }

    /// Export the DEVICE's signing seed so the caller can build the MLS signer
    /// for this device's leaves (`harmony_crypto::signer_from_device`) without
    /// this crate depending on `openmls`.
    ///
    /// SENSITIVE: returned in [`Zeroizing`]; keep it borrowed only as long as
    /// needed and never persist it. The root key is never exported this way.
    pub fn export_device_seed(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(*self.device_key.seed())
    }

    /// Hand the current root to a device being linked (decision D1).
    pub fn grant_root(&self) -> Option<RootGrant> {
        self.root.as_ref().map(|(seq, key)| RootGrant {
            seq: *seq,
            seed: Zeroizing::new(*key.seed()),
        })
    }

    /// Certify another device of this account. Requires the root.
    pub fn certify_device(
        &mut self,
        device_key: SignatureKey,
        label: &str,
    ) -> Result<DeviceCert, IdentityError> {
        let (_, root) = self.root.as_ref().ok_or(IdentityError::NoRootKey)?;
        let cert = DeviceCert::issue(self.account.log(), root, device_key, now_ms(), label)?;
        self.account.apply_cert(&cert)?;
        self.persist_account()?;
        Ok(cert)
    }

    /// Revoke another device of this account. Requires the root. Refuses to
    /// revoke THIS device (sign out by deleting the keystore instead).
    pub fn revoke_device(
        &mut self,
        device_key: &SignatureKey,
    ) -> Result<DeviceRevocation, IdentityError> {
        if device_key == &self.file.device_pubkey {
            return Err(IdentityError::CannotRevokeSelf);
        }
        let (_, root) = self.root.as_ref().ok_or(IdentityError::NoRootKey)?;
        let device = harmony_account::device_id(device_key);
        let rev = DeviceRevocation::issue(self.account.log(), root, device, now_ms())?;
        self.account.apply_revocation(&rev)?;
        self.persist_account()?;
        Ok(rev)
    }

    /// Merge an account record for THIS account learned from a peer (e.g. a
    /// device my other device linked or revoked). If a rotation elsewhere
    /// retired our root, the root is dropped. Callers check
    /// [`Keystore::is_signed_out`] afterwards.
    pub fn merge_account(&mut self, record: &AccountRecord) -> Result<MergeOutcome, IdentityError> {
        let out = self.account.merge(record)?;
        if out.changed() {
            if let Some((seq, key)) = &self.root {
                if *seq != self.account.log().seq() || !root_matches(self.account.log(), key) {
                    self.root = None;
                    self.file.wrapped_root_key = None;
                }
            }
            self.persist_account()?;
        }
        Ok(out)
    }

    /// Whether this device is no longer a live device of its account (it was
    /// revoked, or a recovery elsewhere retired it).
    pub fn is_signed_out(&self) -> bool {
        self.account.status(&self.file.device_pubkey) != DeviceStatus::Valid
    }

    /// Take the account over again from THIS device with the phrase, rotating
    /// past `newest_known` (used when peers reveal a later recovery than the
    /// one this device made). This device keeps its key and is re-certified.
    pub fn rotate_with_phrase(
        &mut self,
        phrase: &str,
        newest_known: &AccountLog,
    ) -> Result<(), IdentityError> {
        let seed = RecoveryPhrase::parse(phrase)?;
        if seed.identity()? != self.identity() {
            return Err(IdentityError::PhraseMismatch);
        }
        let newest = AccountLog::choose(self.account.log(), newest_known)?
            .log()
            .clone();
        let (log, seq) = recovered_log(&seed, Some(&newest))?;
        let root = seed.root(seq);
        let mut account = AccountState::new(log)?;
        let cert = DeviceCert::issue(
            account.log(),
            &root,
            self.file.device_pubkey.clone(),
            now_ms(),
            default_device_label(),
        )?;
        account.apply_cert(&cert)?;
        let binding = self.file.binding();
        self.file.wrapped_root_key = Some((
            seq,
            crypto::seal_root_key(self.file.format_version, &binding, seq, &root, &self.dek)?,
        ));
        self.root = Some((seq, root));
        self.account = account;
        self.persist_account()
    }

    fn persist_account(&mut self) -> Result<(), IdentityError> {
        self.file.account = self.account.to_record();
        persist(&self.path, &self.file)
    }

    /// Non-secret summary of the configured unlock factors.
    pub fn factors(&self) -> Vec<FactorInfo> {
        factor_infos(&self.file)
    }

    /// Add another password factor wrapping the same DEK. Returns its id.
    pub fn add_password_factor(&mut self, password: &str) -> Result<FactorId, IdentityError> {
        let factor = crypto::build_password_factor(
            self.file.format_version,
            &self.file.binding(),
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
            &self.file.binding(),
            &self.dek,
            prf,
            FactorId::random(),
        )?;
        let id = factor.id;
        self.file.factors.push(factor);
        self.persist()?;
        Ok(id)
    }

    /// Turn on "stay signed in" (DEFERRED #98): mint a random KEK, store it in
    /// the OS secret store under the new factor's id, and wrap the DEK under it.
    /// The secret is written to the store BEFORE the factor is persisted, so a
    /// crash leaves at worst an unused store entry, never a factor nothing
    /// unlocks. Replaces any existing keychain factor.
    pub fn enable_keychain(&mut self, store: &impl SecretStore) -> Result<FactorId, IdentityError> {
        self.disable_keychain(store)?;
        let id = FactorId::random();
        let kek = Kek::random();
        store.put(&keychain_entry(&self.file, id), kek.bytes())?;
        let factor = crypto::build_keychain_factor(
            self.file.format_version,
            &self.file.binding(),
            &self.dek,
            &kek,
            id,
        )?;
        self.file.factors.push(factor);
        self.persist()?;
        Ok(id)
    }

    /// Turn "stay signed in" off: drop the keychain factor, then delete its
    /// store entry. No-op if it was not enabled.
    pub fn disable_keychain(&mut self, store: &impl SecretStore) -> Result<(), IdentityError> {
        let ids: Vec<FactorId> = self
            .file
            .factors
            .iter()
            .filter(|f| matches!(f.params, FactorParams::Keychain))
            .map(|f| f.id)
            .collect();
        if ids.is_empty() {
            return Ok(());
        }
        self.file
            .factors
            .retain(|f| !matches!(f.params, FactorParams::Keychain));
        self.persist()?;
        for id in ids {
            store.delete(&keychain_entry(&self.file, id))?;
        }
        Ok(())
    }

    /// Rotate the password: verify `current`, then re-wrap the DEK under a fresh
    /// Argon2id KEK from `new` (new salt), keeping the factor id stable. Wrong
    /// `current` -> [`IdentityError::BadPassword`], nothing changed.
    pub fn change_password(&mut self, current: &str, new: &str) -> Result<(), IdentityError> {
        let idx = crypto::find_password_factor(&self.file, current)?;
        let id = self.file.factors[idx].id;
        let factor = crypto::build_password_factor(
            self.file.format_version,
            &self.file.binding(),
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

/// The log to recover to: one rotation past `newest_known` (or past seq 0
/// offline), checked to belong to the phrase's account.
fn recovered_log(
    seed: &RecoverySeed,
    newest_known: Option<&AccountLog>,
) -> Result<(AccountLog, u32), IdentityError> {
    let known_seq = match newest_known {
        Some(log) => {
            log.verify()?;
            // The phrase must derive exactly this history; otherwise it is a
            // different account (or a forked log we cannot extend).
            if seed.log_at(log.seq())? != *log {
                return Err(IdentityError::PhraseMismatch);
            }
            log.seq()
        }
        None => 0,
    };
    let seq = known_seq.checked_add(1).ok_or(IdentityError::Crypto)?;
    Ok((seed.log_at(seq)?, seq))
}

fn factor_infos(file: &KeystoreFile) -> Vec<FactorInfo> {
    file.factors
        .iter()
        .map(|f| FactorInfo {
            id: f.id,
            kind: f.params.kind(),
        })
        .collect()
}

/// The OS secret-store entry name for a keychain factor: unique per device and
/// factor, so two accounts or two installs never collide.
fn keychain_entry(file: &KeystoreFile, id: FactorId) -> String {
    format!(
        "{}:{}:{}",
        hex(&file.identity),
        hex(&harmony_account::device_id(&file.device_pubkey).0[..8]),
        id
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// A cosmetic default label for this device ("macOS device").
pub fn default_device_label() -> String {
    let os = match std::env::consts::OS {
        "macos" => "macOS",
        "windows" => "Windows",
        "linux" => "Linux",
        other => other,
    };
    format!("{os} device")
}

impl LockedKeystore {
    /// The account id, readable while still locked.
    pub fn identity(&self) -> IdentityId {
        IdentityId(self.file.identity)
    }

    /// Cosmetic display name, readable while still locked.
    pub fn username(&self) -> &str {
        &self.file.username
    }

    /// Non-secret summary of the configured unlock factors (e.g. so a UI can
    /// offer "unlock with password" vs "stay signed in").
    pub fn factors(&self) -> Vec<FactorInfo> {
        factor_infos(&self.file)
    }

    /// Unlock with a password. Wrong password -> [`IdentityError::BadPassword`]
    /// and nothing released (the handle stays locked; retry as needed).
    pub fn unlock_with_password(&self, password: &str) -> Result<Keystore, IdentityError> {
        let dek = crypto::unlock_password(&self.file, password)?;
        self.finish_unlock(dek)
    }

    /// Unlock with a passkey by evaluating the PRF over the stored salt.
    pub fn unlock_with_passkey(&self, prf: &impl PrfEvaluator) -> Result<Keystore, IdentityError> {
        let dek = crypto::unlock_passkey(&self.file, prf)?;
        self.finish_unlock(dek)
    }

    /// Sign out of "stay signed in" WITHOUT unlocking: delete the OS-store
    /// secret of every keychain factor, so the next launch asks for the
    /// password. The (now useless) factor stays in the file until the next
    /// unlocked [`Keystore::disable_keychain`].
    pub fn forget_keychain(&self, store: &impl SecretStore) -> Result<(), IdentityError> {
        for factor in &self.file.factors {
            if matches!(factor.params, FactorParams::Keychain) {
                store.delete(&keychain_entry(&self.file, factor.id))?;
            }
        }
        Ok(())
    }

    /// Unlock with the "stay signed in" secret from the OS store, if enabled.
    /// `Ok(None)` when no keychain factor exists or the store has no entry (fall
    /// back to the password); a present-but-wrong secret is an error.
    pub fn unlock_with_keychain(
        &self,
        store: &impl SecretStore,
    ) -> Result<Option<Keystore>, IdentityError> {
        let Some(factor) = self
            .file
            .factors
            .iter()
            .find(|f| matches!(f.params, FactorParams::Keychain))
        else {
            return Ok(None);
        };
        let Some(secret) = store.get(&keychain_entry(&self.file, factor.id))? else {
            return Ok(None);
        };
        let kek = Kek::from_bytes(*secret);
        let dek = crypto::unlock_keychain(&self.file, factor.id, &kek)?;
        self.finish_unlock(dek).map(Some)
    }

    fn finish_unlock(&self, dek: Dek) -> Result<Keystore, IdentityError> {
        let device_key = crypto::open_device_key(&self.file, &dek)?;
        let root = match &self.file.wrapped_root_key {
            Some((seq, sealed)) => {
                Some((*seq, crypto::open_root_key(&self.file, sealed, *seq, &dek)?))
            }
            None => None,
        };
        let account = AccountState::from_record(&self.file.account)?;
        if account.identity().0 != self.file.identity {
            return Err(IdentityError::Corrupt);
        }
        let root = root
            .filter(|(seq, key)| *seq == account.log().seq() && root_matches(account.log(), key));
        let ks = Keystore {
            path: self.path.clone(),
            file: self.file.clone(),
            dek,
            device_key,
            root,
            account,
            new_phrase: None,
        };
        if ks.is_signed_out() {
            return Err(IdentityError::DeviceSignedOut);
        }
        Ok(ks)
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
    fn exported_device_seed_is_the_credentialed_device_key() {
        let dir = tempdir().unwrap();
        let ks = Keystore::create(ks_path(&dir), "alice", "pw").unwrap();
        // The exported seed rebuilds the DEVICE key, which the credential
        // certifies; the account id is NOT a key.
        let rebuilt = SigningKey::from_seed(&ks.export_device_seed());
        assert_eq!(rebuilt.public(), &ks.device_key());
        assert_ne!(&ks.device_key().as_bytes()[..32], &ks.identity().0[..]);
        let cred = ks.credential().unwrap();
        let device = cred.verify(ks.device_key().as_bytes()).unwrap();
        assert_eq!(device.identity, ks.identity());
        assert_eq!(device.device_id, ks.device_id());
        // A signature by the rebuilt key verifies under the device key.
        let sig = rebuilt.sign(b"x").unwrap();
        assert!(harmony_sig::verify(&ks.device_key(), b"x", &sig).is_ok());
    }

    #[test]
    fn recovery_phrase_is_offered_once_and_never_stored() {
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);
        let mut ks = Keystore::create(&path, "alice", "pw").unwrap();
        let phrase = ks.take_recovery_phrase().unwrap();
        assert_eq!(phrase.words().split(' ').count(), 24);
        assert!(ks.take_recovery_phrase().is_none());
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(!on_disk.contains(phrase.words()));
        // An unlocked reopen has no phrase.
        let mut again = Keystore::open(&path)
            .unwrap()
            .unlock_with_password("pw")
            .unwrap();
        assert!(again.take_recovery_phrase().is_none());
        assert!(again.holds_root());
    }

    #[test]
    fn recover_offline_keeps_identity_and_retires_old_devices() {
        let dir = tempdir().unwrap();
        let mut old = Keystore::create(dir.path().join("old.json"), "alice", "pw").unwrap();
        let phrase = old.take_recovery_phrase().unwrap();

        // Messy typing is tolerated.
        let typed = format!("  {}  ", phrase.words().to_uppercase().replace(' ', "   "));
        let mut new =
            Keystore::recover(dir.path().join("new.json"), "alice", "pw2", &typed, None).unwrap();
        assert_eq!(new.identity(), old.identity());
        assert_ne!(new.device_key(), old.device_key());
        assert_eq!(new.account().log().seq(), 1);
        assert!(new.take_recovery_phrase().is_some());

        // The old device learns of the recovery: it is signed out and loses its root.
        let out = old.merge_account(&new.account().to_record()).unwrap();
        assert!(out.rotated);
        assert!(old.is_signed_out());
        assert!(!old.holds_root());
        // And it stays signed out across a restart.
        let err = Keystore::open(dir.path().join("old.json"))
            .unwrap()
            .unlock_with_password("pw")
            .unwrap_err();
        assert!(matches!(err, IdentityError::DeviceSignedOut));
    }

    #[test]
    fn recover_past_a_newer_log_and_reject_foreign_phrases() {
        let dir = tempdir().unwrap();
        let mut a = Keystore::create(dir.path().join("a.json"), "alice", "pw").unwrap();
        let phrase = a.take_recovery_phrase().unwrap();
        let mut b = Keystore::create(dir.path().join("b.json"), "bob", "pw").unwrap();
        let bob_phrase = b.take_recovery_phrase().unwrap();

        // First recovery (seq 1), then a second device recovers PAST it (seq 2).
        let r1 =
            Keystore::recover(dir.path().join("r1.json"), "a", "pw", phrase.words(), None).unwrap();
        let r2 = Keystore::recover(
            dir.path().join("r2.json"),
            "a",
            "pw",
            phrase.words(),
            Some(r1.account().log()),
        )
        .unwrap();
        assert_eq!(r2.account().log().seq(), 2);

        // Bob's phrase is refused against Alice's log.
        let err = Keystore::recover(
            dir.path().join("x.json"),
            "a",
            "pw",
            bob_phrase.words(),
            Some(r1.account().log()),
        )
        .unwrap_err();
        assert!(matches!(err, IdentityError::PhraseMismatch));

        // r1 takes the account back from r2 in-session with the phrase.
        let mut r1 = r1;
        r1.rotate_with_phrase(phrase.words(), r2.account().log())
            .unwrap();
        assert_eq!(r1.account().log().seq(), 3);
        assert!(!r1.is_signed_out());
        assert!(r1.holds_root());
        assert!(matches!(
            r1.rotate_with_phrase(bob_phrase.words(), r2.account().log()),
            Err(IdentityError::PhraseMismatch)
        ));

        // BIP-39 vectors: 23x "abandon" + "art" is the valid all-zero 256-bit
        // phrase; 24x "abandon" fails the checksum.
        let zero = ["abandon"; 23].join(" ") + " art";
        assert!(Keystore::recover(dir.path().join("y.json"), "a", "pw", &zero, None).is_ok());
        let bad = ["abandon"; 24].join(" ");
        assert!(matches!(
            Keystore::recover(dir.path().join("w.json"), "a", "pw", &bad, None),
            Err(IdentityError::BadPhrase)
        ));
        assert!(matches!(
            Keystore::recover(dir.path().join("z.json"), "a", "pw", "not a phrase", None),
            Err(IdentityError::BadPhrase)
        ));
    }

    #[test]
    fn link_certify_and_revoke_a_second_device() {
        let dir = tempdir().unwrap();
        let mut laptop = Keystore::create(dir.path().join("l.json"), "alice", "pw").unwrap();

        // The new device shows its key; the laptop certifies it and grants the root.
        let pending = PendingDevice::generate();
        laptop
            .certify_device(pending.public_key(), "phone")
            .unwrap();
        let mut phone = pending
            .finish(
                dir.path().join("p.json"),
                "alice",
                "pw",
                &laptop.account().to_record(),
                laptop.grant_root(),
            )
            .unwrap();
        assert_eq!(phone.identity(), laptop.identity());
        assert!(phone.holds_root());
        assert!(phone.take_recovery_phrase().is_none());
        assert_eq!(phone.account().live_devices().len(), 2);

        // Either device can revoke the other (D1); neither can revoke itself.
        assert!(matches!(
            phone.revoke_device(&phone.device_key()),
            Err(IdentityError::CannotRevokeSelf)
        ));
        let rev_record = {
            phone.revoke_device(&laptop.device_key()).unwrap();
            phone.account().to_record()
        };
        laptop.merge_account(&rev_record).unwrap();
        assert!(laptop.is_signed_out());

        // A device that is not certified in the record cannot finish linking.
        let stranger = PendingDevice::generate();
        assert!(matches!(
            stranger.finish(
                dir.path().join("s.json"),
                "alice",
                "pw",
                &phone.account().to_record(),
                None,
            ),
            Err(IdentityError::DeviceSignedOut)
        ));
        // A grant for the wrong root is refused.
        let other = Keystore::create(dir.path().join("o.json"), "o", "pw").unwrap();
        let p2 = PendingDevice::generate();
        phone.certify_device(p2.public_key(), "tablet").unwrap();
        assert!(p2
            .finish(
                dir.path().join("t.json"),
                "alice",
                "pw",
                &phone.account().to_record(),
                other.grant_root(),
            )
            .is_err());
    }

    #[test]
    fn keychain_factor_unlocks_without_password_and_can_be_disabled() {
        let dir = tempdir().unwrap();
        let path = ks_path(&dir);
        let store = MemorySecretStore::default();
        let mut ks = Keystore::create(&path, "alice", "pw").unwrap();
        let id = ks.identity();

        // Not enabled: no keychain unlock, fall back to the password.
        assert!(Keystore::open(&path)
            .unwrap()
            .unlock_with_keychain(&store)
            .unwrap()
            .is_none());

        ks.enable_keychain(&store).unwrap();
        let unlocked = Keystore::open(&path)
            .unwrap()
            .unlock_with_keychain(&store)
            .unwrap()
            .unwrap();
        assert_eq!(unlocked.identity(), id);

        // A different store (another machine) has no entry: falls back.
        let elsewhere = MemorySecretStore::default();
        assert!(Keystore::open(&path)
            .unwrap()
            .unlock_with_keychain(&elsewhere)
            .unwrap()
            .is_none());

        // Re-enabling replaces the factor rather than stacking them.
        ks.enable_keychain(&store).unwrap();
        assert_eq!(
            ks.factors()
                .iter()
                .filter(|f| f.kind == FactorKind::Keychain)
                .count(),
            1
        );

        // Signing out while locked forgets the secret: back to the password.
        Keystore::open(&path)
            .unwrap()
            .forget_keychain(&store)
            .unwrap();
        assert!(Keystore::open(&path)
            .unwrap()
            .unlock_with_keychain(&store)
            .unwrap()
            .is_none());
        ks.enable_keychain(&store).unwrap();

        ks.disable_keychain(&store).unwrap();
        assert!(Keystore::open(&path)
            .unwrap()
            .unlock_with_keychain(&store)
            .unwrap()
            .is_none());
        // The password still works.
        assert!(Keystore::open(&path)
            .unwrap()
            .unlock_with_password("pw")
            .is_ok());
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
