//! Keys, names and sealing: everything about WHAT lands in the depot folder.
//!
//! ```text
//! <root>/harmony-relay.txt                      a plain note for the folder's owner
//! <root>/<space tag>/w/<run>/<seq>.hd           sealed FrameFile (one writer run's frames)
//! <root>/<space tag>/a/<device tag>.hd          sealed AckFile (how far one device has read)
//! ```
//!
//! Every key and tag derives from the space's 32-byte TOPIC KEY (which only members
//! hold, `transport::space_topic`), each under its own BLAKE3 context string, so the
//! folder's owner learns nothing from names: the space tag hides the space id, a
//! device tag hides the device id, and a run is a random per-run id. Every file body
//! is `[SEAL_VERSION] ‖ nonce(24) ‖ XChaCha20-Poly1305(plaintext)`, with the file's
//! path in the associated data so a file cannot be moved to another name.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use harmony_core_types::DeviceId;
use serde::{Deserialize, Serialize};

use crate::DepotError;

/// The note written at the root of a depot folder.
pub const NOTE_FILE: &str = "harmony-relay.txt";
/// Its contents.
pub const NOTE_TEXT: &str = "This folder is a Harmony relay. It holds sealed, encrypted \
files that members of Harmony spaces leave for each other. Nothing in it is readable \
without being a member of the space, and Harmony deletes old files itself.\n\
\n\
Keep this folder for Harmony only: every member of a space that uses it can read, \
write and delete everything in it. Do not put other files here, and do not share a \
folder that contains other data.\n";

/// The extension of every sealed file.
pub const SEALED_EXT: &str = "hd";
/// The current seal format.
pub const SEAL_VERSION: u8 = 1;
const NONCE_LEN: usize = 24;
const AAD_PREFIX: &[u8] = b"harmony-depot-v1\0";

/// A writer RUN: one device's session of uploads, a fresh random id each time the
/// app starts (so a writer never needs to persist a counter: a new run starts at
/// sequence 1 in a new folder).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RunId(pub [u8; 16]);

/// A 16-byte opaque tag (a space's folder, a device's ack file).
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Tag(pub [u8; 16]);

macro_rules! hex_id {
    ($t:ty) => {
        impl $t {
            /// Lowercase hex, as used in file names.
            pub fn hex(&self) -> String {
                self.0.iter().map(|b| format!("{b:02x}")).collect()
            }

            /// Parse 32 lowercase hex characters.
            pub fn parse(name: &str) -> Option<Self> {
                parse_hex16(name).map(Self)
            }
        }
        impl std::fmt::Debug for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}({})", stringify!($t), &self.hex()[..8])
            }
        }
    };
}
hex_id!(RunId);
hex_id!(Tag);

fn parse_hex16(name: &str) -> Option<[u8; 16]> {
    if name.len() != 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(name.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

impl RunId {
    /// A fresh run id from the OS CSPRNG.
    pub fn random() -> Result<Self, DepotError> {
        use rand_core::RngCore as _;
        let mut bytes = [0u8; 16];
        rand_core::OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|e| DepotError::Rng(e.to_string()))?;
        Ok(Self(bytes))
    }
}

/// The keys and names of one space's depot folder, derived from its topic key.
#[derive(Clone)]
pub struct DepotKeys {
    seal: [u8; 32],
    device: [u8; 32],
    pub(crate) media: [u8; 32],
    space: Tag,
}

impl std::fmt::Debug for DepotKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DepotKeys")
            .field("space", &self.space)
            .finish_non_exhaustive()
    }
}

fn first16(hash: [u8; 32]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash[..16]);
    out
}

impl DepotKeys {
    /// Derive a space's depot keys from its 32-byte topic key.
    pub fn derive(topic_key: &[u8; 32]) -> Self {
        Self {
            seal: blake3::derive_key("harmony-chat 2026-12-11 depot v1 seal key", topic_key),
            device: blake3::derive_key("harmony-chat 2026-12-11 depot v1 device tag", topic_key),
            media: blake3::derive_key("harmony-chat 2026-12-24 depot v1 media tag", topic_key),
            space: Tag(first16(blake3::derive_key(
                "harmony-chat 2026-12-11 depot v1 space folder",
                topic_key,
            ))),
        }
    }

    /// The space's folder name.
    pub fn space_tag(&self) -> Tag {
        self.space
    }

    /// A device's opaque tag (its ack file's name, the writer inside a frame file).
    pub fn device_tag(&self, device: &DeviceId) -> Tag {
        Tag(first16(
            *blake3::keyed_hash(&self.device, &device.0).as_bytes(),
        ))
    }

    /// `<space>/`
    pub fn space_dir(&self) -> String {
        format!("{}/", self.space.hex())
    }

    /// `<space>/w/`
    pub fn writers_dir(&self) -> String {
        format!("{}/w/", self.space.hex())
    }

    /// `<space>/a/`
    pub fn acks_dir(&self) -> String {
        format!("{}/a/", self.space.hex())
    }

    /// `<space>/w/<run>/`
    pub fn run_dir(&self, run: &RunId) -> String {
        format!("{}/w/{}/", self.space.hex(), run.hex())
    }

    /// `<space>/w/<run>/<seq>.hd`
    pub fn frame_path(&self, run: &RunId, seq: u64) -> String {
        format!("{}{}", self.run_dir(run), frame_name(seq))
    }

    /// `<space>/a/<device>.hd`
    pub fn ack_path(&self, device: &Tag) -> String {
        format!("{}/a/{}.{SEALED_EXT}", self.space.hex(), device.hex())
    }

    /// Seal `plaintext` for `path` under a caller-supplied random `nonce`.
    pub fn seal_with_nonce(
        &self,
        path: &str,
        plaintext: &[u8],
        nonce: [u8; NONCE_LEN],
    ) -> Result<Vec<u8>, DepotError> {
        let cipher = XChaCha20Poly1305::new((&self.seal).into());
        let aad = aad(path);
        let sealed = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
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

    /// Seal `plaintext` for `path` with a fresh random nonce.
    pub fn seal(&self, path: &str, plaintext: &[u8]) -> Result<Vec<u8>, DepotError> {
        use rand_core::RngCore as _;
        let mut nonce = [0u8; NONCE_LEN];
        rand_core::OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|e| DepotError::Rng(e.to_string()))?;
        self.seal_with_nonce(path, plaintext, nonce)
    }

    /// Open a file sealed for `path`. Fails on any other key, path or byte.
    pub fn open(&self, path: &str, sealed: &[u8]) -> Result<Vec<u8>, DepotError> {
        let (&version, rest) = sealed.split_first().ok_or(DepotError::Open)?;
        if version != SEAL_VERSION || rest.len() < NONCE_LEN {
            return Err(DepotError::Open);
        }
        let (nonce, body) = rest.split_at(NONCE_LEN);
        let cipher = XChaCha20Poly1305::new((&self.seal).into());
        let aad = aad(path);
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: body,
                    aad: &aad,
                },
            )
            .map_err(|_| DepotError::Open)
    }

    /// Seal a [`FrameFile`] for `(run, seq)`.
    pub fn seal_frames(
        &self,
        run: &RunId,
        seq: u64,
        file: &FrameFile,
    ) -> Result<Vec<u8>, DepotError> {
        let plain = postcard::to_allocvec(file).map_err(|e| DepotError::Codec(e.to_string()))?;
        self.seal(&self.frame_path(run, seq), &plain)
    }

    /// Open the [`FrameFile`] at `(run, seq)`.
    pub fn open_frames(
        &self,
        run: &RunId,
        seq: u64,
        sealed: &[u8],
    ) -> Result<FrameFile, DepotError> {
        let plain = self.open(&self.frame_path(run, seq), sealed)?;
        postcard::from_bytes(&plain).map_err(|e| DepotError::Codec(e.to_string()))
    }

    /// Seal an [`AckFile`] (its own path is named by its `device`).
    pub fn seal_ack(&self, ack: &AckFile) -> Result<Vec<u8>, DepotError> {
        let plain = postcard::to_allocvec(ack).map_err(|e| DepotError::Codec(e.to_string()))?;
        self.seal(&self.ack_path(&ack.device), &plain)
    }

    /// Open the ack file of `device`. Its inner `device` must match its name.
    pub fn open_ack(&self, device: &Tag, sealed: &[u8]) -> Result<AckFile, DepotError> {
        let plain = self.open(&self.ack_path(device), sealed)?;
        let ack: AckFile =
            postcard::from_bytes(&plain).map_err(|e| DepotError::Codec(e.to_string()))?;
        if &ack.device != device {
            return Err(DepotError::Open);
        }
        Ok(ack)
    }
}

fn aad(path: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_PREFIX.len() + path.len());
    aad.extend_from_slice(AAD_PREFIX);
    aad.extend_from_slice(path.as_bytes());
    aad
}

/// The name of a run's `seq`th file.
pub fn frame_name(seq: u64) -> String {
    format!("{seq:016x}.{SEALED_EXT}")
}

/// The sequence number a frame file's name encodes.
pub fn parse_frame_name(name: &str) -> Option<u64> {
    let stem = name.strip_suffix(&format!(".{SEALED_EXT}"))?;
    if stem.len() != 16
        || !stem
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    u64::from_str_radix(stem, 16).ok()
}

/// The device tag an ack file's name encodes.
pub fn parse_ack_name(name: &str) -> Option<Tag> {
    Tag::parse(name.strip_suffix(&format!(".{SEALED_EXT}"))?)
}

/// Whether an entry at a depot ROOT is one Harmony makes there (the note, or a
/// space folder). Anything else means the folder is not dedicated to Harmony.
pub fn is_depot_root_entry(name: &str, is_dir: bool) -> bool {
    if is_dir {
        Tag::parse(name).is_some()
    } else {
        name == NOTE_FILE
    }
}

/// One uploaded file: frames from one writer, in its send order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameFile {
    /// The writing device's tag (a reader skips its own device's files).
    pub writer: Tag,
    /// Opaque MLS frames (no relay tag), oldest first.
    pub frames: Vec<Vec<u8>>,
}

/// How far one device has read: per writer run, the highest sequence it has
/// settled. Its own runs are listed too, at the last sequence it uploaded.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckFile {
    pub device: Tag,
    pub cursors: Vec<(RunId, u64)>,
    /// The buffered FILES (`crate::media`) this device holds, by tag: a file
    /// goes once every device of the space lists it.
    pub media: Vec<Tag>,
    /// The writer's clock when written (display/debug only).
    pub updated_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> DepotKeys {
        DepotKeys::derive(&[7; 32])
    }

    #[test]
    fn a_sealed_file_opens_only_under_its_own_path_and_key() {
        let k = keys();
        let sealed = k
            .seal_with_nonce("a/b.hd", b"frame", [1; 24])
            .expect("seal");
        assert_eq!(sealed[0], SEAL_VERSION);
        assert_eq!(k.open("a/b.hd", &sealed).expect("open"), b"frame");
        assert!(matches!(k.open("a/c.hd", &sealed), Err(DepotError::Open)));
        let other = DepotKeys::derive(&[8; 32]);
        assert!(matches!(
            other.open("a/b.hd", &sealed),
            Err(DepotError::Open)
        ));
        let mut flipped = sealed.clone();
        if let Some(last) = flipped.last_mut() {
            *last ^= 1;
        }
        assert!(matches!(k.open("a/b.hd", &flipped), Err(DepotError::Open)));
        assert!(matches!(k.open("a/b.hd", &[]), Err(DepotError::Open)));
        assert!(matches!(k.open("a/b.hd", &[2; 40]), Err(DepotError::Open)));
    }

    #[test]
    fn names_hide_the_space_and_device_and_differ_per_topic_key() {
        let a = keys();
        let b = DepotKeys::derive(&[8; 32]);
        assert_ne!(a.space_tag(), b.space_tag());
        let device = DeviceId([3; 16]);
        assert_ne!(a.device_tag(&device), b.device_tag(&device));
        assert_ne!(a.device_tag(&device).0, device.0);
        // Stable for the same inputs.
        assert_eq!(a.device_tag(&device), keys().device_tag(&device));
    }

    #[test]
    fn frame_and_ack_names_round_trip() {
        let k = keys();
        let run = RunId([0xab; 16]);
        let path = k.frame_path(&run, 42);
        assert!(path.starts_with(&k.space_dir()));
        assert!(path.ends_with("000000000000002a.hd"));
        assert_eq!(parse_frame_name("000000000000002a.hd"), Some(42));
        assert_eq!(parse_frame_name("2a.hd"), None);
        assert_eq!(parse_frame_name("000000000000002A.hd"), None);
        assert_eq!(parse_frame_name("000000000000002a.txt"), None);
        let tag = Tag([0x0f; 16]);
        assert_eq!(parse_ack_name(&format!("{}.hd", tag.hex())), Some(tag));
        assert_eq!(RunId::parse(&run.hex()), Some(run));
        assert_eq!(RunId::parse("xyz"), None);
    }

    #[test]
    fn only_the_note_and_space_folders_belong_at_the_root() {
        assert!(is_depot_root_entry(NOTE_FILE, false));
        assert!(is_depot_root_entry(&keys().space_tag().hex(), true));
        assert!(!is_depot_root_entry("FreeTube", true));
        assert!(!is_depot_root_entry("history.db", false));
        assert!(!is_depot_root_entry(&keys().space_tag().hex(), false));
    }

    #[test]
    fn frame_and_ack_files_round_trip_and_bind_their_names() {
        let k = keys();
        let run = RunId([1; 16]);
        let file = FrameFile {
            writer: Tag([2; 16]),
            frames: vec![b"one".to_vec(), b"two".to_vec()],
        };
        let sealed = k.seal_frames(&run, 3, &file).expect("seal");
        assert_eq!(k.open_frames(&run, 3, &sealed).expect("open"), file);
        assert!(k.open_frames(&run, 4, &sealed).is_err());
        let ack = AckFile {
            device: Tag([5; 16]),
            cursors: vec![(run, 3)],
            media: vec![Tag([7; 16])],
            updated_ms: 9,
        };
        let sealed = k.seal_ack(&ack).expect("seal");
        assert_eq!(k.open_ack(&Tag([5; 16]), &sealed).expect("open"), ack);
        assert!(k.open_ack(&Tag([6; 16]), &sealed).is_err());
    }
}
