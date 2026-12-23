//! The screen-share PICKER (DEFERRED.md #86a): a Discord-style modal listing every screen
//! and window that can be shared, each with a live thumbnail, opened by the call's Share
//! button. Picking one starts the share of exactly that source.
//!
//! The list and the thumbnails come from `harmony_screen` (ScreenCaptureKit on macOS, WGC +
//! GDI on Windows). Both calls block, so they run on a plain thread that streams results
//! back: the modal opens at once with names and fills thumbnails in as they arrive.
//!
//! The share is started with `spawn_forever`, NOT a task of this modal's scope: closing the
//! modal unmounts it, and a scope-bound task would be cancelled mid-start (the footgun that
//! sank the first picker attempt).

use std::collections::HashMap;

use base64::Engine as _;
use dioxus::prelude::*;
use harmony_core_types::SpaceId;
use harmony_screen::{PixelFormat, RawFrame, ShareSource, ShareSourceId};

use crate::helpers::start_screen_share;
use crate::icons::{Icon, IconName};
use crate::state::Ui;

/// What the picker's loader thread reports.
enum Loaded {
    /// The source list (or why it could not be read).
    Sources(Result<Vec<ShareSource>, String>),
    /// One source's thumbnail, as a `data:` URL.
    Thumbnail(ShareSourceId, String),
}

/// Encode a captured frame as a PNG `data:` URL for an `<img>`. `None` if the frame is
/// malformed or encoding fails (the picker then keeps its placeholder).
pub(crate) fn frame_to_data_url(frame: &RawFrame) -> Option<String> {
    let mut rgba = frame.data.clone();
    if frame.format == PixelFormat::Bgra {
        for px in rgba.as_chunks_mut::<4>().0 {
            px.swap(0, 2);
        }
    }
    let image = image::RgbaImage::from_raw(frame.width, frame.height, rgba)?;
    let mut png = std::io::Cursor::new(Vec::new());
    image.write_to(&mut png, image::ImageFormat::Png).ok()?;
    Some(format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(png.into_inner())
    ))
}

/// The picker's error text for a failed listing. On macOS the usual cause is a missing
/// screen-recording permission, so say how to grant it.
fn list_error_text(error: &str) -> String {
    if cfg!(target_os = "macos") {
        format!(
            "Couldn't list your screens and windows ({error}). Harmony needs screen-recording \
             permission: allow it in System Settings → Privacy & Security → Screen Recording, \
             then reopen this picker."
        )
    } else {
        format!("Couldn't list your screens and windows ({error}).")
    }
}

/// Start sharing `source` on `space` and close the picker. Detached from the picker's
/// scope (see the module docs).
fn share(mut ui: Ui, space: SpaceId, source: ShareSourceId) {
    ui.share_picker.set(None);
    dioxus::core::spawn_forever(async move {
        start_screen_share(ui, &space, source).await;
    });
}

/// The picker modal. Rendered at the app root while `ui.share_picker` names a space.
#[component]
pub(crate) fn SharePicker() -> Element {
    let mut ui = use_context::<Ui>();
    let open_on = ui.share_picker.read().clone();
    let mut sources = use_signal(|| None::<Result<Vec<ShareSource>, String>>);
    let mut thumbs = use_signal(HashMap::<ShareSourceId, String>::new);
    let mut selected = use_signal(|| None::<ShareSourceId>);

    // Load on open: names first, then thumbnails one by one, off the UI thread. If the
    // picker closes first, this task is dropped, the receiver with it, and the thread's
    // next send fails, which ends it.
    use_future(move || async move {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Loaded>();
        let spawned = std::thread::Builder::new()
            .name("harmony-share-picker".into())
            .spawn(move || {
                let listed = harmony_screen::list_sources().map_err(|e| e.to_string());
                let ids: Vec<ShareSourceId> = listed
                    .as_ref()
                    .map(|list| list.iter().map(|s| s.id).collect())
                    .unwrap_or_default();
                if tx.send(Loaded::Sources(listed)).is_err() {
                    return;
                }
                for id in ids {
                    let Ok(frame) = harmony_screen::source_thumbnail(id) else {
                        continue;
                    };
                    let Some(url) = frame_to_data_url(&frame) else {
                        continue;
                    };
                    if tx.send(Loaded::Thumbnail(id, url)).is_err() {
                        return;
                    }
                }
            });
        if let Err(e) = spawned {
            sources.set(Some(Err(e.to_string())));
            return;
        }
        while let Some(loaded) = rx.recv().await {
            match loaded {
                Loaded::Sources(list) => {
                    // Preselect the first entry (the main screen) so Share works at once.
                    if let Ok(first) = list.as_ref().map(|l| l.first().map(|s| s.id)) {
                        if selected.peek().is_none() {
                            selected.set(first);
                        }
                    }
                    sources.set(Some(list));
                }
                Loaded::Thumbnail(id, url) => {
                    thumbs.write().insert(id, url);
                }
            }
        }
    });

    let Some(space) = open_on else {
        return rsx! {};
    };
    let close = move |_| ui.share_picker.set(None);
    let picked = *selected.read();
    let body = match &*sources.read() {
        None => rsx! { p { class: "settings-hint", "Looking for screens and windows…" } },
        Some(Err(e)) => {
            let text = list_error_text(e);
            rsx! { p { class: "modal-error share-picker-error", role: "alert", "{text}" } }
        }
        Some(Ok(list)) if list.is_empty() => rsx! {
            p { class: "settings-hint", "Nothing to share was found." }
        },
        Some(Ok(list)) => {
            let screens: Vec<ShareSource> =
                list.iter().filter(|s| !s.id.is_window()).cloned().collect();
            let windows: Vec<ShareSource> =
                list.iter().filter(|s| s.id.is_window()).cloned().collect();
            rsx! {
                if !screens.is_empty() {
                    h4 { class: "share-picker-section", "Screens" }
                    div { class: "share-picker-grid",
                        for source in screens {
                            SourceCard {
                                key: "{source.id:?}",
                                source: source.clone(),
                                thumb: thumbs.read().get(&source.id).cloned(),
                                selected: picked == Some(source.id),
                                space: space.clone(),
                                on_select: move |id| selected.set(Some(id)),
                            }
                        }
                    }
                }
                if !windows.is_empty() {
                    h4 { class: "share-picker-section", "Windows" }
                    div { class: "share-picker-grid",
                        for source in windows {
                            SourceCard {
                                key: "{source.id:?}",
                                source: source.clone(),
                                thumb: thumbs.read().get(&source.id).cloned(),
                                selected: picked == Some(source.id),
                                space: space.clone(),
                                on_select: move |id| selected.set(Some(id)),
                            }
                        }
                    }
                }
            }
        }
    };
    // When listing failed, still offer the whole screen: starting a capture is what makes
    // macOS show its permission prompt.
    let fallback_entire = matches!(&*sources.read(), Some(Err(_)));
    let share_target = if fallback_entire {
        Some(ShareSourceId::EntireScreen)
    } else {
        picked
    };
    let share_label = if fallback_entire {
        "Share entire screen"
    } else {
        "Share"
    };
    let share_space = space.clone();

    rsx! {
        div { class: "modal-scrim", onclick: close,
            div {
                class: "modal share-picker",
                id: "share-dialog",
                role: "dialog",
                "aria-modal": "true",
                "aria-labelledby": "share-dialog-title",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if crate::a11y::is_escape(&e) {
                        ui.share_picker.set(None);
                    }
                },
                crate::a11y::FocusScope { id: "share-dialog", kind: crate::a11y::ScopeKind::Dialog }
                h3 { id: "share-dialog-title", "Share your screen" }
                p { class: "settings-hint",
                    "Pick a whole screen, or one window so the rest of your desktop stays private."
                }
                div { class: "share-picker-body", {body} }
                div { class: "modal-actions",
                    button { class: "btn-ghost", onclick: close, "Cancel" }
                    button {
                        class: "btn-accent",
                        disabled: share_target.is_none(),
                        onclick: move |_| {
                            if let Some(source) = share_target {
                                share(ui, share_space.clone(), source);
                            }
                        },
                        "{share_label}"
                    }
                }
            }
        }
    }
}

/// One pickable source: thumbnail (or a placeholder) and its name. Click selects;
/// double-click shares at once.
#[component]
fn SourceCard(
    source: ShareSource,
    thumb: Option<String>,
    selected: bool,
    space: SpaceId,
    on_select: EventHandler<ShareSourceId>,
) -> Element {
    let ui = use_context::<Ui>();
    let id = source.id;
    let class = if selected {
        "share-card selected"
    } else {
        "share-card"
    };
    let placeholder = if id.is_window() {
        IconName::PanelLeft
    } else {
        IconName::Monitor
    };
    rsx! {
        button {
            class: "{class}",
            title: "{source.title}",
            // A single-choice set of cards: the pressed state is the selection.
            "aria-pressed": if selected { "true" } else { "false" },
            onclick: move |_| on_select.call(id),
            ondoubleclick: move |_| share(ui, space.clone(), id),
            div { class: "share-card-thumb",
                if let Some(url) = thumb {
                    img { src: "{url}", alt: "" }
                } else {
                    span { class: "share-card-placeholder", "aria-hidden": "true", Icon { name: placeholder, size: 32 } }
                }
            }
            div { class: "share-card-title", "{source.title}" }
            if !source.app.is_empty() {
                div { class: "share-card-app", "{source.app}" }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bgra_frames_become_png_data_urls_with_swapped_channels() {
        // 2x2 BGRA, pure blue (B=255) in every pixel.
        let frame =
            RawFrame::new(2, 2, PixelFormat::Bgra, [255u8, 0, 0, 255].repeat(4)).expect("frame");
        let url = frame_to_data_url(&frame).expect("encodes");
        let b64 = url
            .strip_prefix("data:image/png;base64,")
            .expect("png data url");
        let png = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("base64");
        let decoded = image::load_from_memory(&png).expect("png").to_rgba8();
        assert_eq!(decoded.dimensions(), (2, 2));
        // Blue survived the BGRA -> RGBA swap (it would read as red otherwise).
        assert_eq!(decoded.get_pixel(0, 0).0, [0, 0, 255, 255]);
    }

    #[test]
    fn list_errors_explain_themselves() {
        assert!(list_error_text("denied").contains("denied"));
    }
}
