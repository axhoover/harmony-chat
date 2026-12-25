//! The storage seam: five WebDAV-shaped operations on paths relative to the
//! depot root. [`crate::WebDavBackend`] speaks HTTP; [`MemoryBackend`] stands in
//! for it in tests (and documents the semantics every backend must keep).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use thiserror::Error;

/// A boxed, sendable future (the trait is used as `Arc<dyn DepotBackend>`).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One child of a listed folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The last path segment (no slash).
    pub name: String,
    pub is_dir: bool,
    pub etag: Option<String>,
    pub modified_ms: Option<u64>,
    /// A file's size in bytes, if the server reported it.
    pub size: Option<u64>,
}

/// A folder's children, plus what the server said about itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirListing {
    pub entries: Vec<Entry>,
    /// The server's clock when it answered (its `Date` header), ms.
    pub server_now_ms: Option<u64>,
}

/// Why a backend operation failed.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum BackendError {
    #[error("not found")]
    NotFound,
    /// The parent folder is missing (WebDAV 409).
    #[error("the parent folder is missing")]
    Conflict,
    #[error("the relay refused the login (check the link or password)")]
    Unauthorized,
    #[error("the relay is full (out of quota)")]
    Full,
    #[error("the relay answered HTTP {0}")]
    Http(u16),
    #[error("the relay could not be reached: {0}")]
    Network(String),
    #[error("the relay sent an answer this app cannot read: {0}")]
    Protocol(String),
    #[error("the relay's answer is larger than {0} bytes")]
    TooLarge(usize),
}

/// WebDAV-shaped storage. Paths are relative to the depot root; a folder path
/// ends in `/`, the empty path is the root.
pub trait DepotBackend: Send + Sync {
    /// The children of folder `dir` (not the folder itself).
    fn list<'a>(&'a self, dir: &'a str) -> BoxFuture<'a, Result<DirListing, BackendError>>;
    /// A file's bytes, `None` if it does not exist.
    fn get<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, BackendError>>;
    /// Create or replace a file. `Conflict` if its folder does not exist.
    fn put<'a>(&'a self, path: &'a str, bytes: Vec<u8>) -> BoxFuture<'a, Result<(), BackendError>>;
    /// Create a folder; succeeds if it already exists. `Conflict` if its parent
    /// does not exist.
    fn mkcol<'a>(&'a self, dir: &'a str) -> BoxFuture<'a, Result<(), BackendError>>;
    /// Delete a file or a folder (with everything in it); succeeds if absent.
    fn delete<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), BackendError>>;
}

#[derive(Default)]
struct MemoryState {
    /// Files by path.
    files: BTreeMap<String, (Vec<u8>, u64)>,
    /// Folders by path (with trailing slash), to their modification time and a
    /// change counter (their ETag).
    dirs: BTreeMap<String, (u64, u64)>,
    changes: u64,
}

/// An in-memory backend with a settable clock, for tests.
#[derive(Default)]
pub struct MemoryBackend {
    state: Mutex<MemoryState>,
    now_ms: AtomicU64,
    /// Follow the real clock instead of `now_ms` (until [`Self::set_now`]).
    real_clock: std::sync::atomic::AtomicBool,
    /// When set, every operation fails with `Network` (a relay that is down).
    down: std::sync::atomic::AtomicBool,
}

fn parent_of(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(i) => trimmed[..=i].to_string(),
        None => String::new(),
    }
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// A backend whose clock is the real one (so a commit's window closes by
    /// itself, as on a real server), until [`Self::set_now`] fixes it.
    pub fn with_real_clock() -> Self {
        let backend = Self::default();
        backend.real_clock.store(true, Ordering::SeqCst);
        backend
    }

    /// Set the server clock (and stop following the real one).
    pub fn set_now(&self, now_ms: u64) {
        self.real_clock.store(false, Ordering::SeqCst);
        self.now_ms.store(now_ms, Ordering::SeqCst);
    }

    fn now(&self) -> u64 {
        if self.real_clock.load(Ordering::SeqCst) {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                .unwrap_or(0)
        } else {
            self.now_ms.load(Ordering::SeqCst)
        }
    }

    /// Take the server down (every operation fails) or bring it back.
    pub fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }

    /// Every file path, for assertions.
    pub fn file_paths(&self) -> Vec<String> {
        self.lock().files.keys().cloned().collect()
    }

    /// Put a file straight in (creating its folders), for tests.
    pub fn plant(&self, path: &str, bytes: &[u8]) {
        let now = self.now();
        let mut state = self.lock();
        let mut dir = parent_of(path);
        while !dir.is_empty() {
            state.changes += 1;
            let change = state.changes;
            state.dirs.entry(dir.clone()).or_insert((now, change));
            dir = parent_of(&dir);
        }
        state.files.insert(path.to_string(), (bytes.to_vec(), now));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn check(&self) -> Result<u64, BackendError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(BackendError::Network("down".into()));
        }
        Ok(self.now())
    }

    fn dir_exists(state: &MemoryState, dir: &str) -> bool {
        dir.is_empty() || state.dirs.contains_key(dir)
    }

    fn touch(state: &mut MemoryState, path: &str, now: u64) {
        state.changes += 1;
        let change = state.changes;
        let mut dir = parent_of(path);
        while !dir.is_empty() {
            if let Some(m) = state.dirs.get_mut(&dir) {
                *m = (now, change);
            }
            dir = parent_of(&dir);
        }
    }
}

impl DepotBackend for MemoryBackend {
    fn list<'a>(&'a self, dir: &'a str) -> BoxFuture<'a, Result<DirListing, BackendError>> {
        Box::pin(async move {
            let now = self.check()?;
            let state = self.lock();
            if !Self::dir_exists(&state, dir) {
                return Err(BackendError::NotFound);
            }
            let mut entries = Vec::new();
            for (path, (modified, change)) in &state.dirs {
                if parent_of(path) == dir && path != dir {
                    entries.push(Entry {
                        name: path
                            .trim_end_matches('/')
                            .rsplit('/')
                            .next()
                            .unwrap_or_default()
                            .to_string(),
                        is_dir: true,
                        size: None,
                        // Changes whenever something inside changes.
                        etag: Some(format!("{change}")),
                        modified_ms: Some(*modified),
                    });
                }
            }
            for (path, (bytes, modified)) in &state.files {
                if parent_of(path) == dir {
                    entries.push(Entry {
                        name: path.rsplit('/').next().unwrap_or_default().to_string(),
                        is_dir: false,
                        etag: None,
                        modified_ms: Some(*modified),
                        size: Some(bytes.len() as u64),
                    });
                }
            }
            Ok(DirListing {
                entries,
                server_now_ms: Some(now),
            })
        })
    }

    fn get<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, BackendError>> {
        Box::pin(async move {
            self.check()?;
            Ok(self.lock().files.get(path).map(|(b, _)| b.clone()))
        })
    }

    fn put<'a>(&'a self, path: &'a str, bytes: Vec<u8>) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            let now = self.check()?;
            let mut state = self.lock();
            if !Self::dir_exists(&state, &parent_of(path)) {
                return Err(BackendError::Conflict);
            }
            state.files.insert(path.to_string(), (bytes, now));
            Self::touch(&mut state, path, now);
            Ok(())
        })
    }

    fn mkcol<'a>(&'a self, dir: &'a str) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            let now = self.check()?;
            let mut state = self.lock();
            if Self::dir_exists(&state, dir) {
                return Ok(());
            }
            if !Self::dir_exists(&state, &parent_of(dir)) {
                return Err(BackendError::Conflict);
            }
            state.changes += 1;
            let change = state.changes;
            state.dirs.insert(dir.to_string(), (now, change));
            Self::touch(&mut state, dir, now);
            Ok(())
        })
    }

    fn delete<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            let now = self.check()?;
            let mut state = self.lock();
            if path.ends_with('/') {
                state.dirs.retain(|d, _| !d.starts_with(path));
                state.files.retain(|f, _| !f.starts_with(path));
            } else {
                state.files.remove(path);
            }
            Self::touch(&mut state, path, now);
            Ok(())
        })
    }
}
