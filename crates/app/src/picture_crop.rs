//! The crop step for a picked picture (a space's picture or a profile picture):
//! the person zooms and drags the picture inside a square frame, and only the
//! square they framed is sent to the runner, which cuts it out of the full-size
//! original, scales it to 256 px and compresses it ([`harmony_runner::SquareCrop`]).
//!
//! The webview never decodes the picked file: the runner makes a small upright
//! preview first ([`harmony_runner::picture_preview`]), shown here as a data URL,
//! and the frame's position is kept in pixels of the upright ORIGINAL, so the
//! preview's size never changes what is cut out. The geometry is the pure
//! [`CropView`]; the component only maps pointer, wheel and key input onto it.

use base64::Engine as _;
use dioxus::prelude::*;
use harmony_runner::{PicturePreview, SquareCrop};

/// The side of the on-screen frame, in CSS pixels.
const FRAME_PX: f64 = 256.0;
/// The most the picture can be zoomed in: the frame then spans this fraction of
/// the picture's shorter side.
const MAX_ZOOM: f64 = 10.0;
/// The frame never gets smaller than this many pixels of the original.
const MIN_SIDE_PX: f64 = 32.0;
/// How far one arrow key press moves the picture, in frame pixels (Shift: 4x).
const KEY_STEP_PX: f64 = 10.0;
/// One `+` / `-` key press multiplies the zoom by this.
const KEY_ZOOM_STEP: f64 = 1.15;

/// What the crop step shows: the preview as a data URL and the size of the
/// upright original.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CropSource {
    pub(crate) src: String,
    pub(crate) width: u32,
    pub(crate) height: u32,
}

/// The file types the picture pickers offer.
#[cfg(target_os = "macos")]
pub(crate) const PICTURE_EXTENSIONS: &[&str] =
    &["png", "jpg", "jpeg", "webp", "gif", "heic", "heif"];
/// The file types the picture pickers offer (HEIC only where the OS converts it).
#[cfg(not(target_os = "macos"))]
pub(crate) const PICTURE_EXTENSIONS: &[&str] = &["png", "jpg", "jpeg", "webp", "gif"];

/// Read a picked picture for the crop step: on macOS an HEIC photo is converted
/// to JPEG by the system first, then the runner makes the preview. Returns the
/// bytes to send (converted when needed) and the preview, or a sentence for the
/// person. Runs the CPU work on a blocking thread.
pub(crate) async fn prepare(bytes: Vec<u8>) -> Result<(Vec<u8>, CropSource), String> {
    let work = tokio::task::spawn_blocking(move || {
        let bytes = convert_heic(bytes);
        let preview = harmony_runner::picture_preview(&bytes);
        (bytes, preview)
    });
    match work.await {
        Ok((bytes, Ok(preview))) => Ok((bytes, crop_source(&preview))),
        Ok((_, Err(e))) => Err(picture_error_text(&e.to_string())),
        Err(_) => Err("Something went wrong while reading the picture.".to_string()),
    }
}

#[cfg(target_os = "macos")]
fn convert_heic(bytes: Vec<u8>) -> Vec<u8> {
    if harmony_scrub::sniff(&bytes) != harmony_scrub::Format::Heic {
        return bytes;
    }
    match crate::media_prep::heic_to_jpeg(&bytes) {
        Ok(jpeg) => jpeg,
        Err(e) => {
            tracing::warn!("HEIC conversion failed ({e})");
            bytes
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn convert_heic(bytes: Vec<u8>) -> Vec<u8> {
    bytes
}

fn crop_source(preview: &PicturePreview) -> CropSource {
    let data = base64::engine::general_purpose::STANDARD.encode(&preview.bytes);
    CropSource {
        src: format!("data:{};base64,{data}", preview.mime),
        width: preview.width,
        height: preview.height,
    }
}

/// Run `work` to the end even if the component that started it closes (it is not
/// a task of any component), and hand its result back on a channel the
/// component can await in its OWN task, so no component state is touched from
/// outside its scope.
pub(crate) fn run_detached<T: 'static>(
    work: impl std::future::Future<Output = T> + 'static,
) -> tokio::sync::oneshot::Receiver<T> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    dioxus::core::spawn_forever(async move {
        let _ = tx.send(work.await);
    });
    rx
}

/// A plain sentence for a picture the runner refused. PURE.
pub(crate) fn picture_error_text(raw: &str) -> String {
    let detail = raw.strip_prefix("picture error: ").unwrap_or(raw);
    if detail.starts_with("decode") {
        "That file could not be read as a picture. Try a PNG, JPEG, WebP or GIF.".to_string()
    } else if let Some(size) = detail.strip_prefix("too large: ") {
        format!("That picture is too big: {size}.")
    } else {
        format!("The picture was not saved: {detail}")
    }
}

/// Where the frame sits on the upright original. PURE: every input becomes a
/// call here, and every call keeps the frame inside the picture.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct CropView {
    width: f64,
    height: f64,
    /// 1 = the frame spans the shorter side; larger = zoomed in.
    zoom: f64,
    /// The frame's centre, in pixels of the original.
    cx: f64,
    cy: f64,
}

impl CropView {
    /// The largest centred square: what is used when the person changes nothing.
    pub(crate) fn new(width: u32, height: u32) -> Self {
        let (width, height) = (f64::from(width.max(1)), f64::from(height.max(1)));
        Self {
            width,
            height,
            zoom: 1.0,
            cx: width / 2.0,
            cy: height / 2.0,
        }
    }

    fn shorter(&self) -> f64 {
        self.width.min(self.height)
    }

    /// The most this picture can be zoomed in.
    pub(crate) fn max_zoom(&self) -> f64 {
        (self.shorter() / MIN_SIDE_PX).clamp(1.0, MAX_ZOOM)
    }

    pub(crate) fn zoom(&self) -> f64 {
        self.zoom
    }

    /// The frame's side, in pixels of the original.
    pub(crate) fn side(&self) -> f64 {
        self.shorter() / self.zoom
    }

    fn clamped(mut self) -> Self {
        self.zoom = self.zoom.clamp(1.0, self.max_zoom());
        let half = self.side() / 2.0;
        self.cx = self.cx.clamp(half, self.width - half);
        self.cy = self.cy.clamp(half, self.height - half);
        self
    }

    /// Move the PICTURE by `(dx, dy)` frame pixels (dragging it right shows more
    /// of its left side).
    pub(crate) fn dragged(self, dx: f64, dy: f64) -> Self {
        let per_px = self.side() / FRAME_PX;
        Self {
            cx: self.cx - dx * per_px,
            cy: self.cy - dy * per_px,
            ..self
        }
        .clamped()
    }

    /// Zoom to `zoom`, keeping the frame's centre where it is.
    pub(crate) fn zoomed_to(self, zoom: f64) -> Self {
        if !zoom.is_finite() {
            return self;
        }
        Self { zoom, ..self }.clamped()
    }

    /// The square to send, in whole pixels of the original.
    pub(crate) fn crop(&self) -> SquareCrop {
        let side = self.side().round().max(1.0);
        let x = (self.cx - side / 2.0).round().max(0.0);
        let y = (self.cy - side / 2.0).round().max(0.0);
        // `as` saturates for f64 → u32 (values here are within the picture).
        SquareCrop {
            x: x as u32,
            y: y as u32,
            side: side as u32,
        }
    }

    /// The picture's CSS box inside the frame: `(left, top, width, height)` px.
    pub(crate) fn layout(&self) -> (f64, f64, f64, f64) {
        let scale = FRAME_PX / self.side();
        let half = self.side() / 2.0;
        (
            -(self.cx - half) * scale,
            -(self.cy - half) * scale,
            self.width * scale,
            self.height * scale,
        )
    }
}

/// The crop dialog. `round` shows a circular frame (profile pictures), else a
/// rounded square (space pictures); either way a square is cut out. `on_save`
/// gets the framed square; `on_cancel` closes without saving.
#[component]
pub(crate) fn PictureCropper(
    source: CropSource,
    title: String,
    round: bool,
    on_save: EventHandler<SquareCrop>,
    on_cancel: EventHandler<()>,
) -> Element {
    let mut view = use_signal(|| CropView::new(source.width, source.height));
    // Where the last pointer event of a drag was, while dragging.
    let mut drag = use_signal(|| None::<(f64, f64)>);
    let current = view();
    let (left, top, width, height) = current.layout();
    let zoom_pct = (current.zoom() * 100.0).round();
    let max_pct = (current.max_zoom() * 100.0).round();
    let mask = if round {
        "crop-mask round"
    } else {
        "crop-mask"
    };

    let mut move_to = move |x: f64, y: f64| {
        let last = *drag.peek();
        if let Some((px, py)) = last {
            let now = *view.peek();
            view.set(now.dragged(x - px, y - py));
            drag.set(Some((x, y)));
        }
    };

    rsx! {
        div { class: "modal-scrim crop-scrim", onclick: move |_| on_cancel.call(()),
            div {
                class: "modal picture-crop",
                id: "picture-crop-dialog",
                role: "dialog",
                "aria-modal": "true",
                "aria-labelledby": "picture-crop-title",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if crate::a11y::is_escape(&e) {
                        e.stop_propagation();
                        on_cancel.call(());
                    }
                },
                crate::a11y::FocusScope { id: "picture-crop-dialog", kind: crate::a11y::ScopeKind::Dialog }
                h3 { id: "picture-crop-title", "{title}" }
                p { class: "settings-hint", "Drag to move the picture, and zoom to fit what you want to show." }
                div {
                    class: "crop-frame",
                    tabindex: "0",
                    role: "group",
                    "aria-label": "Picture position. Arrow keys move it, plus and minus zoom.",
                    "aria-keyshortcuts": "ArrowUp ArrowDown ArrowLeft ArrowRight + -",
                    onpointerdown: move |e| {
                        e.prevent_default();
                        let p = e.client_coordinates();
                        drag.set(Some((p.x, p.y)));
                    },
                    onwheel: move |e| {
                        e.prevent_default();
                        let dy = e.delta().strip_units().y;
                        let now = *view.peek();
                        view.set(now.zoomed_to(now.zoom() * (-dy * 0.002).exp()));
                    },
                    onkeydown: move |e| {
                        let step = if e.modifiers().shift() { KEY_STEP_PX * 4.0 } else { KEY_STEP_PX };
                        let now = *view.peek();
                        let next = match e.key() {
                            Key::ArrowLeft => Some(now.dragged(step, 0.0)),
                            Key::ArrowRight => Some(now.dragged(-step, 0.0)),
                            Key::ArrowUp => Some(now.dragged(0.0, step)),
                            Key::ArrowDown => Some(now.dragged(0.0, -step)),
                            Key::Character(c) if c == "+" || c == "=" => {
                                Some(now.zoomed_to(now.zoom() * KEY_ZOOM_STEP))
                            }
                            Key::Character(c) if c == "-" => {
                                Some(now.zoomed_to(now.zoom() / KEY_ZOOM_STEP))
                            }
                            _ => None,
                        };
                        if let Some(next) = next {
                            e.prevent_default();
                            view.set(next);
                        }
                    },
                    img {
                        class: "crop-image",
                        src: "{source.src}",
                        alt: "",
                        draggable: false,
                        style: "left:{left}px;top:{top}px;width:{width}px;height:{height}px",
                    }
                    div { class: "{mask}", "aria-hidden": "true" }
                }
                label { class: "crop-zoom",
                    span { "Zoom" }
                    input {
                        r#type: "range",
                        min: "100",
                        max: "{max_pct}",
                        step: "1",
                        value: "{zoom_pct}",
                        disabled: max_pct <= 100.0,
                        oninput: move |e| {
                            if let Ok(pct) = e.value().parse::<f64>() {
                                let now = *view.peek();
                                view.set(now.zoomed_to(pct / 100.0));
                            }
                        },
                    }
                }
                div { class: "modal-actions",
                    button { class: "btn-ghost", onclick: move |_| on_cancel.call(()), "Cancel" }
                    button {
                        class: "btn-accent",
                        onclick: move |_| {
                            let crop = view.peek().crop();
                            on_save.call(crop);
                        },
                        "Save"
                    }
                }
            }
        }
        if drag().is_some() {
            div {
                class: "crop-drag-layer",
                "aria-hidden": "true",
                onpointermove: move |e| {
                    let p = e.client_coordinates();
                    move_to(p.x, p.y);
                },
                onpointerup: move |_| drag.set(None),
                onpointercancel: move |_| drag.set(None),
                onpointerleave: move |_| drag.set(None),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_untouched_frame_is_the_centred_largest_square() {
        let view = CropView::new(400, 200);
        assert_eq!(
            view.crop(),
            SquareCrop {
                x: 100,
                y: 0,
                side: 200
            }
        );
    }

    #[test]
    fn dragging_the_picture_right_frames_more_of_its_left_side() {
        // At zoom 1 on a 400x200 picture the frame (256 px) spans 200 px, so
        // 128 frame px are 100 picture px.
        let view = CropView::new(400, 200).dragged(128.0, 0.0);
        assert_eq!(
            view.crop(),
            SquareCrop {
                x: 0,
                y: 0,
                side: 200
            }
        );
        let view = CropView::new(400, 200).dragged(-128.0, 0.0);
        assert_eq!(
            view.crop(),
            SquareCrop {
                x: 200,
                y: 0,
                side: 200
            }
        );
    }

    #[test]
    fn the_frame_never_leaves_the_picture() {
        let view = CropView::new(400, 200)
            .zoomed_to(2.0)
            .dragged(10_000.0, -10_000.0);
        let crop = view.crop();
        assert_eq!(
            crop,
            SquareCrop {
                x: 0,
                y: 100,
                side: 100
            }
        );
        let view = view.zoomed_to(f64::NAN).zoomed_to(-3.0);
        assert_eq!(view.zoom(), 1.0);
        let crop = view.crop();
        assert!(crop.x + crop.side <= 400 && crop.y + crop.side <= 200);
    }

    #[test]
    fn zoom_is_capped_so_the_frame_keeps_some_pixels() {
        let view = CropView::new(4000, 3000).zoomed_to(1_000.0);
        assert_eq!(view.zoom(), MAX_ZOOM);
        // A tiny picture cannot be zoomed at all.
        let tiny = CropView::new(30, 30);
        assert_eq!(tiny.max_zoom(), 1.0);
        assert_eq!(
            tiny.zoomed_to(5.0).crop(),
            SquareCrop {
                x: 0,
                y: 0,
                side: 30
            }
        );
    }

    #[test]
    fn zooming_keeps_the_frame_centre() {
        let view = CropView::new(1000, 1000).dragged(-64.0, 0.0);
        let before = view.crop();
        let after = view.zoomed_to(2.0).crop();
        assert_eq!(before.x + before.side / 2, after.x + after.side / 2);
    }

    #[test]
    fn the_picture_box_puts_the_frame_over_the_crop() {
        let view = CropView::new(400, 200).zoomed_to(2.0);
        let (left, top, width, height) = view.layout();
        // Side 100 px shown in 256 px: scale 2.56; crop at (150, 50).
        assert!((width - 1024.0).abs() < 1e-9 && (height - 512.0).abs() < 1e-9);
        assert!((left + 384.0).abs() < 1e-9 && (top + 128.0).abs() < 1e-9);
    }

    #[test]
    fn refusals_read_as_plain_sentences() {
        assert!(picture_error_text("picture error: decode: bad").contains("could not be read"));
        assert_eq!(
            picture_error_text(
                "picture error: too large: the file is 70 MB, and a picture can be at most 64 MB"
            ),
            "That picture is too big: the file is 70 MB, and a picture can be at most 64 MB."
        );
        assert!(
            picture_error_text("engine: not permitted").starts_with("The picture was not saved")
        );
    }
}
