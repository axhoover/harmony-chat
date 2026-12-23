//! JOINS through the relay folder (docs/relay.md §8): a newcomer who holds an
//! invite link leaves its join request in the folder, any member who later polls
//! admits it, and the member's reply (the MLS Welcome) waits there for the
//! newcomer. Neither needs the other online.
//!
//! ```text
//! <root>/<join tag>/r/<request>.hd    sealed JoinRequestFile (written by the joiner)
//! <root>/<join tag>/c/<request>.hd    sealed JoinClaim   (a member is admitting it)
//! <root>/<join tag>/s/<request>.hd    sealed JoinStatus  (waiting for approval / refused)
//! <root>/<join tag>/w/<request>.hd    sealed JoinWelcome (the Welcome, for the joiner)
//! ```
//!
//! Every name and key derives from the space id AND the invite's key id
//! ([`JoinKeys::derive`]): the joiner has both from its invite link (the key id from
//! the invite's secret), members have both from the space context (`InviteEntry::key`).
//! So each invite has its own join folder, a request made with one invite cannot be
//! read by someone who holds only another, and the folder's owner learns nothing from
//! the names (a join tag looks like a space folder). Revoking an invite ends its
//! folder: members stop reading it.
//!
//! WHAT THE SEAL DOES NOT PROTECT. Everyone who holds this invite can open these
//! files, so nothing here may be secret from an invite holder:
//! - a request reveals the joiner's KeyPackage (its account and device) and the name
//!   and note it typed: the same things the member it reaches would see;
//! - the Welcome is MLS-encrypted to the joiner's KeyPackage, the topic key beside it
//!   is sealed under the Welcome epoch's exporter (`crypto/src/newcomer.rs`), and the
//!   state bundle is sealed to that epoch: none opens without joining;
//! - a status (pending / refused) or a claim carries no authority: an invite holder
//!   could forge one. A joiner treats a status as a hint only, and a forged claim
//!   only delays a join until it goes stale ([`CLAIM_TTL_MS`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use harmony_core_types::InviteRefusal;
use serde::{Deserialize, Serialize};

use crate::backend::{BackendError, DepotBackend};
use crate::layout::{Tag, SEALED_EXT, SEAL_VERSION};
use crate::{DepotError, MAX_STORED_FILE_BYTES};

const NONCE_LEN: usize = 24;
const AAD_PREFIX: &[u8] = b"harmony-depot-join-v1\0";

/// Largest join request a member reads (a KeyPackage is ~16.5 KB, an invite proof
/// ~3.8 KB, a name and note a few hundred bytes).
pub const MAX_JOIN_REQUEST_BYTES: u64 = 64 * 1024;
/// Largest status or claim file a member reads.
pub const MAX_JOIN_SMALL_BYTES: u64 = 4 * 1024;
/// How long a member's claim on a request holds (server clock): long enough for
/// its add commit to settle and its Welcome to be written, short enough that a
/// member who claimed and went offline delays the join only a little.
pub const CLAIM_TTL_MS: u64 = 10 * 60 * 1000;
/// How long a request or a Welcome stays in the folder (server clock) before any
/// member deletes it: the joiner normally deletes both itself once in.
pub const JOIN_FILE_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Most request files one scan fetches (the next scan picks up the rest), so a
/// flood written with the invite cannot make a member download without end.
pub const MAX_REQUESTS_PER_SCAN: usize = 16;

fn first16(hash: [u8; 32]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash[..16]);
    out
}

/// The check an invite carries on `space`'s topic key (`InviteRelay::topic_check`):
/// a joiner accepts a relay Welcome only if the topic key sealed in it matches.
/// One-way, and under its own context, so it reveals nothing about the key or the
/// space's folder name.
pub fn topic_check(topic_key: &[u8; 32], space: &[u8; 32]) -> [u8; 32] {
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(topic_key);
    input[32..].copy_from_slice(space);
    blake3::derive_key("harmony-chat 2026-12-23 invite topic check v1", &input)
}

/// The keys and names of ONE invite's join folder.
#[derive(Clone)]
pub struct JoinKeys {
    seal: [u8; 32],
    id: [u8; 32],
    folder: Tag,
}

impl std::fmt::Debug for JoinKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinKeys")
            .field("folder", &self.folder)
            .finish_non_exhaustive()
    }
}

impl JoinKeys {
    /// The join keys of the invite whose key id is `invite` in space `space`.
    pub fn derive(space: &[u8; 32], invite: &[u8; 32]) -> Self {
        let mut input = [0u8; 64];
        input[..32].copy_from_slice(space);
        input[32..].copy_from_slice(invite);
        Self {
            seal: blake3::derive_key("harmony-chat 2026-12-23 depot join v1 seal key", &input),
            id: blake3::derive_key("harmony-chat 2026-12-23 depot join v1 request id", &input),
            folder: Tag(first16(blake3::derive_key(
                "harmony-chat 2026-12-23 depot join v1 folder",
                &input,
            ))),
        }
    }

    /// The join folder's name (at the depot root, beside the space folders).
    pub fn folder(&self) -> Tag {
        self.folder
    }

    /// The id of the request carrying `key_package` (stable: a joiner re-sends the
    /// same KeyPackage until it is in, so its request keeps one name).
    pub fn request_id(&self, key_package: &[u8]) -> Tag {
        Tag(first16(
            *blake3::keyed_hash(&self.id, key_package).as_bytes(),
        ))
    }

    fn dir(&self) -> String {
        format!("{}/", self.folder.hex())
    }

    fn sub(&self, kind: Kind) -> String {
        format!("{}/{}/", self.folder.hex(), kind.letter())
    }

    fn path(&self, kind: Kind, id: &Tag) -> String {
        format!("{}{}.{SEALED_EXT}", self.sub(kind), id.hex())
    }

    fn seal_value<T: Serialize>(&self, path: &str, value: &T) -> Result<Vec<u8>, DepotError> {
        use rand_core::RngCore as _;
        let plain = postcard::to_allocvec(value).map_err(|e| DepotError::Codec(e.to_string()))?;
        let mut nonce = [0u8; NONCE_LEN];
        rand_core::OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|e| DepotError::Rng(e.to_string()))?;
        let cipher = XChaCha20Poly1305::new((&self.seal).into());
        let aad = aad(path);
        let sealed = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &aad,
                },
            )
            .map_err(|_| DepotError::Seal)?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + sealed.len());
        out.push(SEAL_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    fn open_value<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        sealed: &[u8],
    ) -> Result<T, DepotError> {
        let (&version, rest) = sealed.split_first().ok_or(DepotError::Open)?;
        if version != SEAL_VERSION || rest.len() < NONCE_LEN {
            return Err(DepotError::Open);
        }
        let (nonce, body) = rest.split_at(NONCE_LEN);
        let cipher = XChaCha20Poly1305::new((&self.seal).into());
        let aad = aad(path);
        let plain = cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: body,
                    aad: &aad,
                },
            )
            .map_err(|_| DepotError::Open)?;
        postcard::from_bytes(&plain).map_err(|e| DepotError::Codec(e.to_string()))
    }
}

fn aad(path: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_PREFIX.len() + path.len());
    aad.extend_from_slice(AAD_PREFIX);
    aad.extend_from_slice(path.as_bytes());
    aad
}

/// The four kinds of file in a join folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Request,
    Claim,
    Status,
    Welcome,
}

impl Kind {
    fn letter(self) -> &'static str {
        match self {
            Kind::Request => "r",
            Kind::Claim => "c",
            Kind::Status => "s",
            Kind::Welcome => "w",
        }
    }

    const ALL: [Kind; 4] = [Kind::Request, Kind::Claim, Kind::Status, Kind::Welcome];
}

/// A join request, as the joiner wrote it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequestFile {
    /// The joiner's MLS KeyPackage (its request id is derived from these bytes).
    pub key_package: Vec<u8>,
    /// The invite proof over this KeyPackage, encoded by the caller (opaque here).
    pub proof: Vec<u8>,
    /// The name and note an approving member sees.
    pub name: String,
    pub note: String,
}

/// A member's claim on a request: "I am admitting this one". `nonce` is fresh per
/// claim, so the claimer can tell whether its own claim is the one that stuck.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinClaim {
    pub nonce: [u8; 16],
}

/// What a member said about a request it did not admit (a HINT for the joiner:
/// anyone holding the invite could write one).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JoinStatus {
    /// A member must approve the joiner's account first.
    Pending,
    /// The invite does not admit (any more).
    Refused(InviteRefusal),
}

/// The admitting member's answer: everything a direct Welcome carries, with the
/// topic key sealed (never in the clear: see the module docs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinWelcome {
    /// The MLS Welcome.
    pub welcome: Vec<u8>,
    /// The space's topic key, sealed under the Welcome epoch's newcomer exporter.
    pub newcomer_key: Vec<u8>,
    /// The sealed state bundle, if it fits.
    pub state: Option<Vec<u8>>,
}

/// One request a member found while scanning a join folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedRequest {
    pub id: Tag,
    /// The request file's modification time (server clock), if reported.
    pub modified_ms: Option<u64>,
    /// The request itself: `None` when the caller already had this version
    /// (see [`JoinClient::scan`]'s `known`) or it did not open.
    pub request: Option<JoinRequestFile>,
    /// Whether the request file failed to open or decode (junk; pruned).
    pub unreadable: bool,
    /// A claim on it, with its age in ms by the server clock (`None` if the
    /// server reported no time).
    pub claim: Option<Option<u64>>,
    /// The status a member left on it, if any (opened).
    pub status: Option<JoinStatus>,
    /// Whether a Welcome is already waiting for it.
    pub answered: bool,
}

/// The result of one scan of one join folder.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JoinScan {
    pub server_now_ms: Option<u64>,
    pub requests: Vec<ScannedRequest>,
}

/// One invite's join folder over a [`DepotBackend`].
#[derive(Clone)]
pub struct JoinClient {
    backend: Arc<dyn DepotBackend>,
    keys: JoinKeys,
}

impl std::fmt::Debug for JoinClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinClient")
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

/// `Ok(None)` for a missing file or folder.
fn absent<T>(result: Result<T, BackendError>) -> Result<Option<T>, BackendError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(BackendError::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The `(id, modified_ms, size)` of every sealed file in a join subfolder.
type Files = BTreeMap<Tag, (Option<u64>, Option<u64>)>;

impl JoinClient {
    pub fn new(backend: Arc<dyn DepotBackend>, keys: JoinKeys) -> Self {
        Self { backend, keys }
    }

    pub fn keys(&self) -> &JoinKeys {
        &self.keys
    }

    async fn ensure_dir(&self, kind: Kind) -> Result<(), DepotError> {
        self.backend.mkcol(&self.keys.dir()).await?;
        self.backend.mkcol(&self.keys.sub(kind)).await?;
        Ok(())
    }

    async fn put<T: Serialize>(&self, kind: Kind, id: &Tag, value: &T) -> Result<(), DepotError> {
        let path = self.keys.path(kind, id);
        let sealed = self.keys.seal_value(&path, value)?;
        if sealed.len() > MAX_STORED_FILE_BYTES {
            return Err(DepotError::FileTooLarge(sealed.len()));
        }
        match self.backend.put(&path, sealed.clone()).await {
            Ok(()) => Ok(()),
            // The folder is missing (new, or pruned): make it and try once more.
            Err(BackendError::Conflict | BackendError::NotFound) => {
                self.ensure_dir(kind).await?;
                self.backend.put(&path, sealed).await?;
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn get<T: for<'de> Deserialize<'de>>(
        &self,
        kind: Kind,
        id: &Tag,
    ) -> Result<Option<Result<T, DepotError>>, DepotError> {
        let path = self.keys.path(kind, id);
        let Some(bytes) = self.backend.get(&path).await? else {
            return Ok(None);
        };
        if bytes.len() > MAX_STORED_FILE_BYTES {
            return Ok(Some(Err(DepotError::FileTooLarge(bytes.len()))));
        }
        Ok(Some(self.keys.open_value(&path, &bytes)))
    }

    async fn files(&self, kind: Kind) -> Result<(Files, Option<u64>), DepotError> {
        let Some(listing) = absent(self.backend.list(&self.keys.sub(kind)).await)? else {
            return Ok((BTreeMap::new(), None));
        };
        let files = listing
            .entries
            .iter()
            .filter(|e| !e.is_dir)
            .filter_map(|e| {
                let id = Tag::parse(e.name.strip_suffix(&format!(".{SEALED_EXT}"))?)?;
                Some((id, (e.modified_ms, e.size)))
            })
            .collect();
        Ok((files, listing.server_now_ms))
    }

    // === Joiner ===

    /// Leave `request` in the folder (idempotent: the same KeyPackage keeps the
    /// same name). Refuses a folder that is not dedicated to Harmony, like every
    /// member's client. Returns the request's id.
    pub async fn post_request(&self, request: &JoinRequestFile) -> Result<Tag, DepotError> {
        crate::client::check_root(self.backend.as_ref()).await?;
        let id = self.keys.request_id(&request.key_package);
        self.put(Kind::Request, &id, request).await?;
        Ok(id)
    }

    /// Whether our request `id` is still in the folder.
    pub async fn has_request(&self, id: &Tag) -> Result<bool, DepotError> {
        let path = self.keys.path(Kind::Request, id);
        Ok(self.backend.get(&path).await?.is_some())
    }

    /// The Welcome waiting for request `id`, if any. A file that does not open
    /// (damaged, or written by someone else under another invite) is `None`.
    pub async fn read_welcome(&self, id: &Tag) -> Result<Option<JoinWelcome>, DepotError> {
        Ok(self.get(Kind::Welcome, id).await?.and_then(Result::ok))
    }

    /// The status a member left on request `id`, if any.
    pub async fn read_status(&self, id: &Tag) -> Result<Option<JoinStatus>, DepotError> {
        Ok(self.get(Kind::Status, id).await?.and_then(Result::ok))
    }

    /// Delete everything about request `id` (the joiner is in, or gave up).
    pub async fn withdraw(&self, id: &Tag) -> Result<(), DepotError> {
        for kind in Kind::ALL {
            self.backend.delete(&self.keys.path(kind, id)).await?;
        }
        Ok(())
    }

    // === Member ===

    /// List the folder and fetch every request not in `known` (by id and
    /// modification time), at most [`MAX_REQUESTS_PER_SCAN`]. A folder that does
    /// not exist yet is an empty scan.
    pub async fn scan(&self, known: &BTreeSet<(Tag, Option<u64>)>) -> Result<JoinScan, DepotError> {
        let (requests, server_now) = self.files(Kind::Request).await?;
        if requests.is_empty() {
            return Ok(JoinScan {
                server_now_ms: server_now,
                requests: Vec::new(),
            });
        }
        let (claims, _) = self.files(Kind::Claim).await?;
        let (statuses, _) = self.files(Kind::Status).await?;
        let (welcomes, _) = self.files(Kind::Welcome).await?;
        let mut out = Vec::with_capacity(requests.len());
        let mut fetched = 0usize;
        for (id, (modified_ms, size)) in requests {
            let answered = welcomes.contains_key(&id);
            let mut request = None;
            let mut unreadable = size.is_some_and(|s| s > MAX_JOIN_REQUEST_BYTES);
            if !unreadable
                && !answered
                && !known.contains(&(id, modified_ms))
                && fetched < MAX_REQUESTS_PER_SCAN
            {
                fetched += 1;
                match self.get::<JoinRequestFile>(Kind::Request, &id).await? {
                    Some(Ok(file)) if self.keys.request_id(&file.key_package) == id => {
                        request = Some(file);
                    }
                    Some(_) => unreadable = true,
                    None => continue, // gone since the listing
                }
            }
            let claim = claims.get(&id).map(|(modified, _)| {
                server_now
                    .zip(*modified)
                    .map(|(now, at)| now.saturating_sub(at))
            });
            let status = match statuses.get(&id) {
                Some((_, size)) if size.is_none_or(|s| s <= MAX_JOIN_SMALL_BYTES) => self
                    .get::<JoinStatus>(Kind::Status, &id)
                    .await?
                    .and_then(Result::ok),
                _ => None,
            };
            out.push(ScannedRequest {
                id,
                modified_ms,
                request,
                unreadable,
                claim,
                status,
                answered,
            });
        }
        Ok(JoinScan {
            server_now_ms: server_now,
            requests: out,
        })
    }

    /// Claim request `id` with a fresh nonce; returns the claim to check with
    /// [`Self::claim_holds`] a little later.
    pub async fn claim(&self, id: &Tag) -> Result<JoinClaim, DepotError> {
        use rand_core::RngCore as _;
        let mut nonce = [0u8; 16];
        rand_core::OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|e| DepotError::Rng(e.to_string()))?;
        let claim = JoinClaim { nonce };
        self.put(Kind::Claim, id, &claim).await?;
        Ok(claim)
    }

    /// Whether `claim` is still the claim on request `id` (no other member
    /// overwrote it since).
    pub async fn claim_holds(&self, id: &Tag, claim: &JoinClaim) -> Result<bool, DepotError> {
        Ok(matches!(
            self.get::<JoinClaim>(Kind::Claim, id).await?,
            Some(Ok(c)) if c == *claim
        ))
    }

    /// Leave a status on request `id`.
    pub async fn post_status(&self, id: &Tag, status: JoinStatus) -> Result<(), DepotError> {
        self.put(Kind::Status, id, &status).await
    }

    /// Leave the Welcome for request `id`.
    pub async fn post_welcome(&self, id: &Tag, welcome: &JoinWelcome) -> Result<(), DepotError> {
        self.put(Kind::Welcome, id, welcome).await
    }

    /// Tidy the folder after `scan`: delete requests (with everything about them)
    /// older than [`JOIN_FILE_TTL_MS`] or unreadable, and claims older than
    /// [`CLAIM_TTL_MS`] on requests not yet answered. Returns how many requests
    /// went. Needs the server's clock; without it, only junk goes.
    pub async fn tidy(&self, scan: &JoinScan) -> Result<usize, DepotError> {
        let mut gone = 0;
        for request in &scan.requests {
            let age = scan
                .server_now_ms
                .zip(request.modified_ms)
                .map(|(now, at)| now.saturating_sub(at));
            if request.unreadable || age.is_some_and(|a| a > JOIN_FILE_TTL_MS) {
                self.withdraw(&request.id).await?;
                gone += 1;
            } else if !request.answered
                && matches!(request.claim, Some(Some(a)) if a > CLAIM_TTL_MS)
            {
                self.backend
                    .delete(&self.keys.path(Kind::Claim, &request.id))
                    .await?;
            }
        }
        Ok(gone)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::MemoryBackend;

    fn client(backend: &Arc<MemoryBackend>, invite: u8) -> JoinClient {
        JoinClient::new(backend.clone(), JoinKeys::derive(&[1; 32], &[invite; 32]))
    }

    fn request(kp: &[u8]) -> JoinRequestFile {
        JoinRequestFile {
            key_package: kp.to_vec(),
            proof: b"proof".to_vec(),
            name: "Bob".into(),
            note: "hi".into(),
        }
    }

    #[test]
    fn the_topic_check_binds_key_and_space() {
        let check = topic_check(&[1; 32], &[2; 32]);
        assert_eq!(check, topic_check(&[1; 32], &[2; 32]));
        assert_ne!(check, topic_check(&[3; 32], &[2; 32]));
        assert_ne!(check, topic_check(&[1; 32], &[4; 32]));
        assert_ne!(check, [1; 32]);
    }

    #[test]
    fn names_depend_on_space_and_invite_and_look_like_space_folders() {
        let a = JoinKeys::derive(&[1; 32], &[2; 32]);
        let b = JoinKeys::derive(&[1; 32], &[3; 32]);
        let c = JoinKeys::derive(&[4; 32], &[2; 32]);
        assert_ne!(a.folder(), b.folder());
        assert_ne!(a.folder(), c.folder());
        assert_ne!(a.request_id(b"kp"), b.request_id(b"kp"));
        assert_eq!(a.request_id(b"kp"), a.request_id(b"kp"));
        assert_ne!(a.request_id(b"kp"), a.request_id(b"kq"));
        // A join folder passes the "dedicated folder" check like a space folder.
        assert!(crate::layout::is_depot_root_entry(&a.folder().hex(), true));
        // Different from the space folder keyed by the same bytes as a topic key.
        let depot = crate::DepotKeys::derive(&[2; 32]);
        assert_ne!(depot.space_tag(), a.folder());
    }

    #[tokio::test]
    async fn a_request_round_trip_through_the_folder() {
        let backend = Arc::new(MemoryBackend::new());
        backend.set_now(1_000);
        let joiner = client(&backend, 2);
        let member = client(&backend, 2);
        let id = joiner.post_request(&request(b"kp")).await.expect("post");
        assert!(joiner.has_request(&id).await.expect("has"));
        // The plain note is there and the request does not show its contents.
        let paths = backend.file_paths();
        assert!(paths.iter().any(|p| p == crate::NOTE_FILE));
        let scan = member.scan(&BTreeSet::new()).await.expect("scan");
        assert_eq!(scan.requests.len(), 1);
        let found = &scan.requests[0];
        assert_eq!(found.id, id);
        assert_eq!(found.request, Some(request(b"kp")));
        assert!(!found.answered && found.claim.is_none() && found.status.is_none());
        // A known version is not fetched again.
        let known: BTreeSet<_> = [(id, found.modified_ms)].into();
        assert_eq!(
            member.scan(&known).await.expect("scan").requests[0].request,
            None
        );

        member
            .post_status(&id, JoinStatus::Pending)
            .await
            .expect("status");
        assert_eq!(
            joiner.read_status(&id).await.expect("read"),
            Some(JoinStatus::Pending)
        );
        assert_eq!(joiner.read_welcome(&id).await.expect("read"), None);
        let welcome = JoinWelcome {
            welcome: b"welcome".to_vec(),
            newcomer_key: vec![7; 72],
            state: Some(b"bundle".to_vec()),
        };
        member.post_welcome(&id, &welcome).await.expect("welcome");
        assert_eq!(joiner.read_welcome(&id).await.expect("read"), Some(welcome));
        assert!(member.scan(&BTreeSet::new()).await.expect("scan").requests[0].answered);
        joiner.withdraw(&id).await.expect("withdraw");
        assert!(member
            .scan(&BTreeSet::new())
            .await
            .expect("scan")
            .requests
            .is_empty());
        assert!(!joiner.has_request(&id).await.expect("has"));
    }

    #[tokio::test]
    async fn another_invite_sees_nothing_and_a_moved_file_does_not_open() {
        let backend = Arc::new(MemoryBackend::new());
        let joiner = client(&backend, 2);
        let id = joiner.post_request(&request(b"kp")).await.expect("post");
        // Another invite's folder is empty.
        assert!(client(&backend, 3)
            .scan(&BTreeSet::new())
            .await
            .expect("scan")
            .requests
            .is_empty());
        // A request copied under another id does not count.
        let keys = JoinKeys::derive(&[1; 32], &[2; 32]);
        let bytes = backend
            .get(&keys.path(Kind::Request, &id))
            .await
            .expect("get")
            .expect("bytes");
        let other = Tag([9; 16]);
        backend.plant(&keys.path(Kind::Request, &other), &bytes);
        let scan = joiner.scan(&BTreeSet::new()).await.expect("scan");
        let moved = scan.requests.iter().find(|r| r.id == other).expect("seen");
        assert!(moved.unreadable && moved.request.is_none());
        // Tidying deletes the junk and keeps the genuine request.
        assert_eq!(joiner.tidy(&scan).await.expect("tidy"), 1);
        let scan = joiner.scan(&BTreeSet::new()).await.expect("scan");
        assert_eq!(scan.requests.len(), 1);
        assert_eq!(scan.requests[0].id, id);
    }

    #[tokio::test]
    async fn the_last_claim_wins_and_stale_files_are_tidied() {
        let backend = Arc::new(MemoryBackend::new());
        backend.set_now(1_000);
        let joiner = client(&backend, 2);
        let a = client(&backend, 2);
        let b = client(&backend, 2);
        let id = joiner.post_request(&request(b"kp")).await.expect("post");
        let claim_a = a.claim(&id).await.expect("claim");
        let claim_b = b.claim(&id).await.expect("claim");
        assert!(!a.claim_holds(&id, &claim_a).await.expect("check"));
        assert!(b.claim_holds(&id, &claim_b).await.expect("check"));
        // Fresh claim: reported with its age, kept by tidy.
        backend.set_now(1_000 + CLAIM_TTL_MS);
        let scan = a.scan(&BTreeSet::new()).await.expect("scan");
        assert_eq!(scan.requests[0].claim, Some(Some(CLAIM_TTL_MS)));
        a.tidy(&scan).await.expect("tidy");
        assert!(a.scan(&BTreeSet::new()).await.expect("scan").requests[0]
            .claim
            .is_some());
        // A stale claim goes, so another member can admit.
        backend.set_now(2_000 + CLAIM_TTL_MS);
        let scan = a.scan(&BTreeSet::new()).await.expect("scan");
        a.tidy(&scan).await.expect("tidy");
        assert!(a.scan(&BTreeSet::new()).await.expect("scan").requests[0]
            .claim
            .is_none());
        // A request past its lifetime goes entirely.
        backend.set_now(2_000 + JOIN_FILE_TTL_MS);
        let scan = a.scan(&BTreeSet::new()).await.expect("scan");
        assert_eq!(a.tidy(&scan).await.expect("tidy"), 1);
        assert!(a
            .scan(&BTreeSet::new())
            .await
            .expect("scan")
            .requests
            .is_empty());
    }

    #[tokio::test]
    async fn a_joiner_refuses_a_folder_with_foreign_files() {
        let backend = Arc::new(MemoryBackend::new());
        backend.plant("Photos/cat.jpg", b"x");
        let err = client(&backend, 2)
            .post_request(&request(b"kp"))
            .await
            .expect_err("not dedicated");
        assert!(matches!(err, DepotError::NotDedicated(_)));
        assert_eq!(backend.file_paths().len(), 1);
    }

    #[tokio::test]
    async fn oversized_requests_are_not_fetched() {
        let backend = Arc::new(MemoryBackend::new());
        let member = client(&backend, 2);
        let keys = JoinKeys::derive(&[1; 32], &[2; 32]);
        let id = Tag([3; 16]);
        backend.plant(
            &keys.path(Kind::Request, &id),
            &vec![0u8; MAX_JOIN_REQUEST_BYTES as usize + 1],
        );
        let scan = member.scan(&BTreeSet::new()).await.expect("scan");
        assert!(scan.requests[0].unreadable && scan.requests[0].request.is_none());
    }
}
