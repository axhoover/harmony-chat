//! The UPLOAD TRAY: files waiting above the composer to go out with the next message
//! (Discord-style). Files arrive from the "+" menu (several at once), from a drop on
//! the chat, or from a paste into the message box; each shows as a chip (a thumbnail
//! for a picture, its name and size, a remove button). Send puts the text and every
//! staged file in ONE post (`RunnerHandle::send_post_with_files`).
//!
//! Every photo or video is cleaned of hidden details (`media_prep`) when it is STAGED,
//! so what the chip shows is what will be sent; one that cannot be fully cleaned waits
//! for the person's "Attach anyway" (`ui.unclean_uploads`). App-only: the tray is
//! session state per channel, like the drafts, and nothing leaves the device before
//! Send.

use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use dioxus::prelude::*;
use harmony_core_types::{
    ChannelId, SpaceId, MAX_FILE_BYTES, MAX_MESSAGE_CONTENT_BYTES, MAX_POST_ATTACHMENTS,
};
use harmony_runner::RawFile;

use crate::helpers::show_notice;
use crate::icons::{Icon, IconName};
use crate::media_prep;
use crate::profile;
use crate::state::Ui;

/// A picture at most this large gets a thumbnail on its chip (a `data:` URL of the
/// staged bytes); a larger one shows an icon, so the page never holds a huge string.
const MAX_THUMBNAIL_BYTES: usize = 4 * 1024 * 1024;

/// The largest file a PASTE may carry: it crosses into Rust as base64 text over the
/// webview's message channel, so it is kept well under the upload cap. A larger file
/// can still be dropped or picked.
pub(crate) const MAX_PASTE_BYTES: usize = 25 * 1024 * 1024;

/// One staged file.
pub(crate) struct StagedFile {
    /// Unique in this session, so a chip's remove button names one file.
    pub(crate) id: u64,
    pub(crate) raw: RawFile,
    /// A `data:` URL thumbnail for a small picture.
    pub(crate) thumb: Option<String>,
}

/// A staged photo or video that could not be fully cleaned, waiting for the person to
/// choose "Attach anyway" or "Don't attach".
#[derive(Debug)]
pub(crate) struct UncleanUpload {
    pub(crate) file: RawFile,
    pub(crate) reason: String,
    pub(crate) space: SpaceId,
    pub(crate) channel: ChannelId,
}

/// What a chip shows (cloned out of the tray so the render holds no lock).
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct ChipView {
    pub(crate) id: u64,
    pub(crate) name: String,
    pub(crate) size: u64,
    pub(crate) thumb: Option<String>,
}

fn next_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The image MIME type a thumbnail is shown as, by file name; `None` for anything
/// that is not a picture the webview shows.
pub(crate) fn thumbnail_mime(name: &str) -> Option<&'static str> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    Some(match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        _ => return None,
    })
}

fn thumbnail(raw: &RawFile) -> Option<String> {
    let mime = thumbnail_mime(&raw.name)?;
    if raw.bytes.is_empty() || raw.bytes.len() > MAX_THUMBNAIL_BYTES {
        return None;
    }
    Some(format!(
        "data:{mime};base64,{}",
        base64::engine::general_purpose::STANDARD.encode(&raw.bytes)
    ))
}

/// How many of `adding` files fit beside `staged` ones in one post.
pub(crate) fn room_for(staged: usize, adding: usize) -> usize {
    adding.min(MAX_POST_ATTACHMENTS.saturating_sub(staged))
}

/// Whether a post with `text_bytes` of text, `mentions` mentions and attachments
/// named `names` will fit in one message. An ESTIMATE of the encoded size with room to
/// spare (a file reference is its 32-byte hash, a size, its name and a MIME type of at
/// most ~40 bytes); when it says no, the text goes as a post of its own first.
pub(crate) fn fits_in_one_post(text_bytes: usize, mentions: usize, names: &[&str]) -> bool {
    let files: usize = names.iter().map(|n| n.len() + 32 + 10 + 48).sum();
    let estimate = text_bytes + mentions * 34 + files + 96;
    estimate <= MAX_MESSAGE_CONTENT_BYTES
}

/// The chips of the tray for `key`.
pub(crate) fn chips(ui: Ui, key: &(SpaceId, ChannelId)) -> Vec<ChipView> {
    ui.uploads
        .read()
        .get(key)
        .map(|files| {
            files
                .iter()
                .map(|f| ChipView {
                    id: f.id,
                    name: f.raw.name.clone(),
                    size: f.raw.bytes.len() as u64,
                    thumb: f.thumb.clone(),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Add an already-prepared file to the tray for `key`, if there is room.
pub(crate) fn stage(ui: Ui, key: (SpaceId, ChannelId), raw: RawFile) {
    if raw.bytes.is_empty() {
        return;
    }
    let mut uploads = ui.uploads;
    let staged = uploads.peek().get(&key).map_or(0, Vec::len);
    if room_for(staged, 1) == 0 {
        show_notice(
            ui,
            format!("One message can carry up to {MAX_POST_ATTACHMENTS} files."),
        );
        return;
    }
    let thumb = thumbnail(&raw);
    uploads.write().entry(key).or_default().push(StagedFile {
        id: next_id(),
        raw,
        thumb,
    });
}

/// Remove the staged file `id` from the tray for `key`.
pub(crate) fn unstage(ui: Ui, key: &(SpaceId, ChannelId), id: u64) {
    let mut uploads = ui.uploads;
    let mut map = uploads.write();
    if let Some(files) = map.get_mut(key) {
        files.retain(|f| f.id != id);
        if files.is_empty() {
            map.remove(key);
        }
    }
}

/// Take every staged file of `key` (for a send).
pub(crate) fn take(ui: Ui, key: &(SpaceId, ChannelId)) -> Vec<RawFile> {
    let mut uploads = ui.uploads;
    if !uploads.peek().contains_key(key) {
        return Vec::new();
    }
    let taken = uploads.write().remove(key);
    taken
        .map(|files| files.into_iter().map(|f| f.raw).collect())
        .unwrap_or_default()
}

/// Whether the tray for `key` holds anything.
pub(crate) fn has_files(ui: Ui, key: &(SpaceId, ChannelId)) -> bool {
    ui.uploads.read().get(key).is_some_and(|f| !f.is_empty())
}

/// The notice for a file over the upload cap.
pub(crate) fn too_large_notice(name: &str, len: u64) -> String {
    format!(
        "“{name}” is too large ({}). Max upload size is {}.",
        profile::human_size(len),
        profile::human_size(MAX_FILE_BYTES),
    )
}

/// Take in one file for the tray of `key`: refuse one over the cap, clean a photo or
/// video, and stage it (or hold it for the person's say-so when it could not be
/// fully cleaned).
pub(crate) async fn take_in(ui: Ui, key: (SpaceId, ChannelId), name: String, bytes: Vec<u8>) {
    let len = bytes.len() as u64;
    if len == 0 {
        show_notice(ui, format!("“{name}” is empty."));
        return;
    }
    if len > MAX_FILE_BYTES {
        show_notice(ui, too_large_notice(&name, len));
        return;
    }
    match media_prep::prepare(bytes, name).await {
        media_prep::Prepared::Ready(raw) => stage(ui, key, raw),
        media_prep::Prepared::NeedsConsent { file, reason } => {
            if file.bytes.is_empty() {
                show_notice(ui, format!("Couldn't read “{}”. Try again.", file.name));
                return;
            }
            let (space, channel) = key;
            let mut pending = ui.unclean_uploads;
            pending.write().push(UncleanUpload {
                file,
                reason,
                space,
                channel,
            });
        }
    }
}

/// Stage the files of a drop on the chat. Reads each from disk, skipping one over the
/// cap before reading it; a drop of more than fit says so once.
pub(crate) fn take_in_drop(ui: Ui, key: (SpaceId, ChannelId), files: Vec<dioxus::html::FileData>) {
    if files.is_empty() {
        return;
    }
    let staged = ui.uploads.peek().get(&key).map_or(0, Vec::len);
    let fit = room_for(staged, files.len());
    if fit < files.len() {
        show_notice(
            ui,
            format!("One message can carry up to {MAX_POST_ATTACHMENTS} files."),
        );
    }
    // Claim the copies held during the drag now, before a next drag lets them go.
    let held: Vec<_> = files
        .iter()
        .map(|file| crate::drop_hold::take(&file.path()))
        .collect();
    // Detached from any component, so a channel switch mid-read cannot cancel it.
    dioxus::core::spawn_forever(async move {
        for (i, (file, copy)) in files.into_iter().zip(held).enumerate() {
            if i >= fit {
                if let Some(copy) = copy {
                    crate::drop_hold::release(&copy);
                }
                continue;
            }
            let name = file.name();
            let read = match &copy {
                // The copy held while the file was dragged over the chat: its source
                // may have deleted the original as the drag ended.
                Some(copy) => read_held(copy.clone()).await,
                None if file.size() > MAX_FILE_BYTES => Err(ReadError::TooLarge(file.size())),
                None => file
                    .read_bytes()
                    .await
                    .map(|b| b.to_vec())
                    .map_err(|_| ReadError::Io(None)),
            };
            if let Some(copy) = copy {
                crate::drop_hold::release(&copy);
            }
            match read {
                Ok(bytes) => take_in(ui, key.clone(), name, bytes).await,
                Err(ReadError::TooLarge(len)) => show_notice(ui, too_large_notice(&name, len)),
                Err(ReadError::Io(kind)) => {
                    // Only the error's kind: its message can name the file.
                    tracing::warn!(?kind, "reading a dropped file failed");
                    show_notice(ui, format!("Couldn't read “{name}”."));
                }
            }
        }
    });
}

/// Why a dropped file could not be read.
enum ReadError {
    /// Over [`MAX_FILE_BYTES`] (its size), so not read at all.
    TooLarge(u64),
    /// A read error; only its kind is kept, since the message can name the file.
    Io(Option<std::io::ErrorKind>),
}

/// Read a held copy of a dropped file off the UI thread, refusing one over the cap
/// before reading it.
async fn read_held(copy: std::path::PathBuf) -> Result<Vec<u8>, ReadError> {
    let read = tokio::task::spawn_blocking(move || {
        let len = std::fs::metadata(&copy)
            .map_err(|e| ReadError::Io(Some(e.kind())))?
            .len();
        if len > MAX_FILE_BYTES {
            return Err(ReadError::TooLarge(len));
        }
        std::fs::read(&copy).map_err(|e| ReadError::Io(Some(e.kind())))
    })
    .await;
    read.unwrap_or(Err(ReadError::Io(None)))
}

/// One pasted file as the paste listener posts it.
#[derive(serde::Deserialize, Debug)]
pub(crate) struct PastedFile {
    pub(crate) name: String,
    /// Base64 of the bytes, or empty when the file was over [`MAX_PASTE_BYTES`].
    pub(crate) data: String,
    pub(crate) size: u64,
    /// The paste carried nothing the webview could read (WebKitGTK gives a copied
    /// picture no data): look in the native clipboard instead.
    #[serde(default)]
    pub(crate) probe: bool,
}

/// The paste listener for the message box: a paste that carries FILES (a screenshot,
/// a copied image or file) posts each as `{ name, data, size }` and keeps them out of
/// the text; a plain-text paste is left alone.
///
/// It listens on the DOCUMENT (capture phase) and acts on a paste whose target is the
/// message box, so it works whenever the box exists: the script can run before the
/// box is in the page, and the box can be replaced. Each run only points the one
/// listener at its own channel to Rust (`__harmonyPasteSend`), so a message box that
/// mounts again takes over the pastes.
pub(crate) const PASTE_LISTENER_JS: &str = r#"
(() => {
  window.__harmonyPasteSend = (msg) => dioxus.send(msg);
  if (window.__harmonyPaste) return;
  window.__harmonyPaste = true;
  document.addEventListener('paste', (e) => {
    const t = e.target;
    if (!t || t.id !== 'composer-input') return;
    const send = (msg) => window.__harmonyPasteSend(msg);
    const d = e.clipboardData;
    let files = [...((d && d.files) || [])];
    if (!files.length && d && d.items) {
      files = [...d.items].filter((i) => i.kind === 'file').map((i) => i.getAsFile()).filter(Boolean);
    }
    if (!files.length) {
      // Nothing readable at all (a copied picture on Linux): ask Rust to look.
      if (d && d.types && d.types.length === 0) send({ name: '', data: '', size: 0, probe: true });
      return;
    }
    e.preventDefault();
    for (const f of files) {
      const name = f.name || 'pasted-image.png';
      if (f.size > MAX_PASTE) { send({ name, data: '', size: f.size }); continue; }
      const r = new FileReader();
      r.onload = () => {
        const s = String(r.result || '');
        const i = s.indexOf(',');
        send({ name, data: i >= 0 ? s.slice(i + 1) : '', size: f.size });
      };
      r.readAsDataURL(f);
    }
  }, true);
})();
"#;

/// The paste listener with its size cap filled in.
pub(crate) fn paste_listener_js() -> String {
    PASTE_LISTENER_JS.replace("MAX_PASTE", &MAX_PASTE_BYTES.to_string())
}

/// Decode a pasted file; `Err` is the notice to show.
pub(crate) fn decode_paste(file: PastedFile) -> Result<(String, Vec<u8>), String> {
    if file.data.is_empty() {
        return Err(format!(
            "“{}” is too large to paste ({}). Drop it on the chat or use + instead.",
            file.name,
            profile::human_size(file.size)
        ));
    }
    base64::engine::general_purpose::STANDARD
        .decode(file.data.as_bytes())
        .map(|bytes| (file.name, bytes))
        .map_err(|_| "Couldn't read the pasted file.".to_string())
}

/// A picture in the NATIVE clipboard, as a PNG named `pasted-image.png`, for a paste
/// the webview could not read (Linux). `None` when it holds no picture.
#[cfg(target_os = "linux")]
pub(crate) async fn read_clipboard_image() -> Option<(String, Vec<u8>)> {
    tokio::task::spawn_blocking(|| {
        let image = arboard::Clipboard::new().ok()?.get_image().ok()?;
        let width = u32::try_from(image.width).ok()?;
        let height = u32::try_from(image.height).ok()?;
        let rgba = image::RgbaImage::from_raw(width, height, image.bytes.into_owned())?;
        let mut png = std::io::Cursor::new(Vec::new());
        rgba.write_to(&mut png, image::ImageFormat::Png).ok()?;
        Some(("pasted-image.png".to_string(), png.into_inner()))
    })
    .await
    .ok()
    .flatten()
}

/// Elsewhere the webview hands pasted pictures over itself.
#[cfg(not(target_os = "linux"))]
pub(crate) async fn read_clipboard_image() -> Option<(String, Vec<u8>)> {
    None
}

/// The tray above the message box: one chip per staged file.
#[component]
pub(crate) fn UploadTray(space: SpaceId, channel: ChannelId) -> Element {
    let ui = use_context::<Ui>();
    let key = (space, channel);
    let files = chips(ui, &key);
    if files.is_empty() {
        return rsx! {};
    }
    let count = files.len();
    rsx! {
        div {
            class: "upload-tray",
            role: "list",
            "aria-label": "Files to send ({count})",
            for chip in files {
                div { key: "{chip.id}", class: "upload-chip", role: "listitem",
                    div { class: "upload-chip-preview", "aria-hidden": "true",
                        if let Some(src) = chip.thumb.clone() {
                            img { src: "{src}", alt: "", draggable: false }
                        } else {
                            Icon {
                                name: if thumbnail_mime(&chip.name).is_some() { IconName::Image } else { IconName::File },
                                size: 28,
                            }
                        }
                    }
                    span { class: "upload-chip-name", title: "{chip.name}", "{chip.name}" }
                    span { class: "upload-chip-size", "{profile::human_size(chip.size)}" }
                    button {
                        class: "upload-chip-remove",
                        title: "Remove",
                        "aria-label": "Remove {chip.name}",
                        onclick: {
                            let key = key.clone();
                            move |_| unstage(ui, &key, chip.id)
                        },
                        Icon { name: IconName::X, size: 14 }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_is_capped_at_the_post_attachment_limit() {
        assert_eq!(room_for(0, 3), 3);
        assert_eq!(room_for(8, 5), 2);
        assert_eq!(room_for(MAX_POST_ATTACHMENTS, 1), 0);
        assert_eq!(room_for(MAX_POST_ATTACHMENTS + 2, 1), 0);
    }

    #[test]
    fn only_pictures_the_webview_shows_get_a_thumbnail() {
        assert_eq!(thumbnail_mime("a.PNG"), Some("image/png"));
        assert_eq!(thumbnail_mime("photo.jpeg"), Some("image/jpeg"));
        assert_eq!(thumbnail_mime("clip.mp4"), None);
        assert_eq!(thumbnail_mime("README"), None);
        let small = RawFile {
            bytes: vec![1, 2, 3],
            name: "x.png".into(),
        };
        assert_eq!(
            thumbnail(&small).as_deref(),
            Some("data:image/png;base64,AQID")
        );
        let big = RawFile {
            bytes: vec![0; MAX_THUMBNAIL_BYTES + 1],
            name: "x.png".into(),
        };
        assert_eq!(thumbnail(&big), None);
    }

    #[test]
    fn a_long_caption_with_files_does_not_fit_in_one_post() {
        assert!(fits_in_one_post(100, 0, &["a.png", "b.png"]));
        let ten: Vec<&str> = vec!["IMG_0001.jpeg"; MAX_POST_ATTACHMENTS];
        assert!(fits_in_one_post(500, 2, &ten));
        assert!(!fits_in_one_post(MAX_MESSAGE_CONTENT_BYTES - 200, 0, &ten));
        // The estimate is never smaller than the real encoding: a reference costs at
        // least its hash and its name.
        let long = "n".repeat(255);
        assert!(!fits_in_one_post(
            MAX_MESSAGE_CONTENT_BYTES - 255,
            0,
            &[long.as_str()]
        ));
    }

    #[test]
    fn a_paste_over_the_cap_says_how_to_send_it_instead() {
        let err = decode_paste(PastedFile {
            name: "big.mov".into(),
            data: String::new(),
            size: 40 * 1024 * 1024,
            probe: false,
        })
        .unwrap_err();
        assert!(err.contains("Drop it on the chat"), "{err}");
        let ok = decode_paste(PastedFile {
            name: "shot.png".into(),
            data: "AQID".into(),
            size: 3,
            probe: false,
        })
        .unwrap();
        assert_eq!(ok, ("shot.png".to_string(), vec![1, 2, 3]));
        assert!(paste_listener_js().contains(&MAX_PASTE_BYTES.to_string()));
        assert!(!paste_listener_js().contains("MAX_PASTE"));
    }

    /// A pasted screenshot did nothing on Windows when the script ran before the
    /// message box was in the page (it bailed out) or the box was replaced: the
    /// listener must sit on the document, find the box by id at paste time, and send
    /// through the newest run's channel.
    #[test]
    fn a_paste_reaches_a_message_box_added_after_the_listener() {
        let js = paste_listener_js();
        assert!(js.contains("document.addEventListener('paste'"));
        assert!(
            !js.contains("getElementById"),
            "must not look the box up at install time"
        );
        assert!(js.contains(&format!("t.id !== '{}'", crate::COMPOSER_INPUT_ID)));
        assert!(js.contains("window.__harmonyPasteSend = (msg) => dioxus.send(msg);"));
        // The channel is updated BEFORE the once-only guard returns.
        let update = js.find("window.__harmonyPasteSend =").unwrap_or(usize::MAX);
        let guard = js.find("if (window.__harmonyPaste) return;").unwrap_or(0);
        assert!(update < guard);
    }
}
