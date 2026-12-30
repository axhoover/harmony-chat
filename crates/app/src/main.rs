//! harmony-chat desktop client — a Dioxus 0.7 (native webview) GUI.
//!
//! # The GUI holds ZERO protocol logic
//! Every action goes through [`harmony_runner::RunnerHandle`]; the UI only
//! renders [`harmony_engine::EngineEvent`]s folded into Dioxus signals. If this
//! file ever made a crypto / relay / ordering decision, that would be a bug — the
//! proven core (crypto/relay/ordering/engine) cannot be corrupted from here.
//!
//! # Runtime bridge (the one real integration risk)
//! The runner is built on `tokio`; Dioxus desktop *owns* a multi-threaded tokio
//! runtime — `dioxus-desktop`'s `launch` builds `Builder::new_multi_thread()
//! .enable_all()` and `block_on`s the event loop inside it, and the webview
//! enters that runtime (`Handle::current().enter()`) while polling. So Dioxus
//! `spawn` / `use_future` / event-handler futures all run inside ONE tokio
//! runtime: we build [`IrohTransport`] + [`Engine`] + [`Runner::spawn`] there and
//! `.await` `RunnerHandle` methods directly — no second runtime, no manual
//! bridge. The only nuance: Argon2 in keystore create/unlock is CPU-blocking, so
//! we push it onto `tokio::task::spawn_blocking` to keep the main-thread task
//! poller free (see [`build_session`]).
//!
//! A single events pump (one task, started once the session exists) owns the
//! [`RunnerHandle::events`] receiver and folds each event into signals; UI
//! actions call handle methods via `spawn`. The UI thread never blocks.

mod a11y;
mod account;
mod community;
mod connstr;
mod custom_emoji;
mod direct;
mod discover;
mod drop_hold;
mod endpoint_key;
mod feed;
mod icons;
mod inbox;
mod invite;
#[cfg(target_os = "ios")]
mod ios_keyboard;
mod keyboard;
mod layout;
mod msg_menu;
mod nav;
mod notify;
mod onboarding;
mod own_profile;
mod paths;
mod picture_crop;
mod private_channels;
mod profile;
mod quit;
mod render;
mod revisions;
mod settings;
mod settings_sync;
mod settings_ui;
mod status;
mod touch;
mod typing;
mod updates;
mod upload_tray;
mod verify;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, OnceLock};

use dioxus::desktop::{use_asset_handler, Config, WindowBuilder};
use dioxus::prelude::*;

use dioxus::html::HasFileData;
use harmony_core_types::{
    ChannelChange, ChannelId, Content, EmojiChange, EmojiRef, FileRef, IdentityId, Message,
    MessageId, Post, PresenceState, Reaction, ReactionOp, SpaceId, MAX_FILE_BYTES,
    MAX_POST_ATTACHMENTS, MAX_POST_TEXT_BYTES,
};
use harmony_engine::{Engine, EngineConfig, EngineEvent};
use harmony_identity::Keystore;
use harmony_media_cpal::{CpalBackend, DeviceSelection};
use harmony_runner::{AvatarImage, ProfileView, RawFile, Runner, RunnerConfig};
use harmony_store::RedbStore;
use harmony_transport::{IrohTransport, NetMode};

use settings::{CallIndicatorStyle, Settings, DEFAULT_VOLUME_PERCENT, MAX_VOLUME_PERCENT};

/// Copy `text` to the OS clipboard. Uses the NATIVE clipboard (`arboard`) directly
/// rather than the webview's `navigator.clipboard.writeText`, which is permission-gated
/// and unreliable in WebView2 on Windows (it succeeds in macOS WKWebView, which is why
/// the old webview-only path "worked on Mac" but not Windows). On the rare native
/// failure, falls back to the webview API so macOS still copies. Call from an event
/// handler (the fallback's `spawn` needs a reactive scope).
#[cfg(not(target_os = "ios"))]
pub(crate) fn copy_to_clipboard(text: String) {
    match arboard::Clipboard::new().and_then(|mut cb| cb.set_text(&text)) {
        Ok(()) => {}
        Err(e) => {
            tracing::warn!(error = %e, "native clipboard copy failed; trying webview clipboard");
            copy_with_webview(text);
        }
    }
}

/// iOS: `arboard` has no iOS backend, and WKWebView's clipboard API works when called
/// from a tap, which is where every copy starts.
#[cfg(target_os = "ios")]
pub(crate) fn copy_to_clipboard(text: String) {
    copy_with_webview(text);
}

/// Copy through the webview's `navigator.clipboard`.
fn copy_with_webview(text: String) {
    spawn(async move {
        let js = format!("navigator.clipboard.writeText({text:?})");
        let _ = document::eval(&js).await;
    });
}

/// The bundled stylesheet (palette + layout). `asset!` embeds it; the desktop
/// renderer serves it over its asset protocol for both `cargo run` and `dx serve`.
const CSS: Asset = asset!("/assets/main.css");

/// The bundled stylesheet's TEXT, embedded at compile time. Same file as [`CSS`],
/// but as a string the settings UI can hand to the user via "Download default
/// theme CSS" — a starting template they can edit and re-import as custom CSS.
const DEFAULT_CSS_TEXT: &str = include_str!("../assets/main.css");

/// The app icon, embedded at compile time. The 512² PNG is plenty for an OS
/// window/taskbar icon; the bundles get their own per-platform files (`.icns`,
/// `.ico`, PNG sizes, `.svg`), all made by `scripts/app-icon/generate.py` (see
/// `Dioxus.toml`).
const ICON_PNG: &[u8] = include_bytes!("../assets/icon-512.png");

/// Decode [`ICON_PNG`] into a window icon. Best-effort: a bad/undecodable icon
/// must never abort launch (house rule: no `unwrap`/`expect`/`panic` here), so a
/// failure logs and the window simply launches without an icon.
fn window_icon() -> Option<dioxus::desktop::tao::window::Icon> {
    match image::load_from_memory(ICON_PNG) {
        Ok(img) => {
            let rgba = img.to_rgba8();
            let (w, h) = rgba.dimensions();
            dioxus::desktop::tao::window::Icon::from_rgba(rgba.into_raw(), w, h)
                .map_err(|e| tracing::warn!("invalid window icon: {e}"))
                .ok()
        }
        Err(e) => {
            tracing::warn!("could not decode window icon: {e}");
            None
        }
    }
}

fn main() {
    // Install the ring rustls crypto provider as the process default, once, up front. The
    // update-check reqwest client uses `rustls-no-provider` (to avoid pulling aws-lc-rs) and
    // so needs a process-default provider; iroh shares the same process rustls. Idempotent —
    // ignore the Err if something already installed it.
    let _ = rustls::crypto::ring::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                // Quiet openmls' internal validation logs (Wrong Epoch etc.) — they
                // are EXPECTED during the join handshake / concurrent-commit warmup,
                // and the engine surfaces the meaningful outcome itself. Everything is
                // overridable via RUST_LOG.
                tracing_subscriber::EnvFilter::new(
                    "harmony_app=info,harmony_runner=info,harmony_transport=info,harmony_screen=info,screen_diag=info,warn,openmls=off",
                )
            }),
        )
        .init();

    let window = WindowBuilder::new()
        .with_title("harmony")
        .with_window_icon(window_icon());
    // On iOS tao gives the window (and so the webview) these sizes too, which put the
    // page in a 1280x800 frame on a phone: the content sat off screen and the phone
    // showed only the background. iOS keeps the screen's size.
    #[cfg(not(target_os = "ios"))]
    let window = window
        .with_inner_size(dioxus::desktop::LogicalSize::new(1280.0, 800.0))
        .with_min_inner_size(dioxus::desktop::LogicalSize::new(760.0, 480.0));

    let config = Config::new()
        .with_window(window)
        // The loop's LAST event (window closed, Cmd+Q, SIGTERM): stop the
        // runner so it says goodbye before the process exits.
        .with_custom_event_handler(|event, _| {
            if matches!(event, dioxus::desktop::tao::event::Event::LoopDestroyed) {
                quit::stop_runner_blocking();
            }
        });
    // iPhone (docs/ios.md): the page runs edge to edge and `ios.css` keeps it inside the
    // safe area and above the keyboard; `touch.rs` adds the swipes. The window sizes
    // above are ignored on iOS.
    #[cfg(target_os = "ios")]
    ios_keyboard::hide_form_accessory_bar();
    #[cfg(target_os = "ios")]
    let config = config.with_custom_head(format!("{IOS_HEAD}<script>{}</script>", touch::SWIPE_JS));

    dioxus::LaunchBuilder::desktop()
        .with_cfg(config)
        .launch(App);
}

/// Extra `<head>` for the iPhone build: an edge-to-edge viewport (`viewport-fit=cover`, so
/// `env(safe-area-inset-*)` has values), the `data-platform="ios"` hook the iOS styles key
/// off, and `--keyboard-inset`, how much of the window the on-screen keyboard covers (from
/// `visualViewport`, which WKWebView shrinks when the keyboard opens).
#[cfg(target_os = "ios")]
const IOS_HEAD: &str = r#"<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no, viewport-fit=cover">
<script>
(() => {
  const root = document.documentElement;
  root.dataset.platform = "ios";
  const vv = window.visualViewport;
  if (!vv) return;
  // Measured on an iPhone (iOS 27): with the keyboard up `visualViewport.height` drops to
  // what is left (475 of 844) while `innerHeight` stays at 844, but the resize event can
  // come before the keyboard has finished sliding in, so one reading at the event saw no
  // keyboard and the composer stayed under it. Re-measure for a second after every event
  // and after focus moves, and keep the last value that differs.
  let last = -1;
  const update = () => {
    const covered = Math.max(0, Math.round(window.innerHeight - vv.height - vv.offsetTop));
    if (covered !== last) {
      last = covered;
      root.style.setProperty("--keyboard-inset", covered + "px");
    }
    if (vv.offsetTop > 0) window.scrollTo(0, 0);
  };
  let settle = 0;
  const soon = () => {
    update();
    clearInterval(settle);
    let n = 0;
    settle = setInterval(() => { update(); if (++n >= 10) clearInterval(settle); }, 100);
  };
  vv.addEventListener("resize", soon);
  vv.addEventListener("scroll", soon);
  window.addEventListener("resize", soon);
  document.addEventListener("focusin", soon);
  document.addEventListener("focusout", soon);
  update();

  // Put the keyboard away by tapping the messages or dragging them up or down, as in
  // other chat apps (there is no Done bar: `ios_keyboard.rs`). A sideways move is left
  // to the swipes (`touch.rs`), and buttons in the feed still work after the blur.
  let t = null;
  const typing = () => {
    const a = document.activeElement;
    return !!a && (a.tagName === "TEXTAREA" || a.tagName === "INPUT" || a.isContentEditable);
  };
  const dismiss = () => { if (typing()) document.activeElement.blur(); t = null; };
  document.addEventListener("touchstart", (e) => {
    t = e.target instanceof Element && e.target.closest(".feed") && e.touches.length === 1
      ? { x: e.touches[0].clientX, y: e.touches[0].clientY } : null;
  }, { passive: true });
  document.addEventListener("touchmove", (e) => {
    if (!t) return;
    const dx = e.touches[0].clientX - t.x, dy = e.touches[0].clientY - t.y;
    if (Math.abs(dy) > 10 && Math.abs(dy) > Math.abs(dx)) dismiss();
    else if (Math.abs(dx) > 10) t = null;
  }, { passive: true });
  document.addEventListener("touchend", () => { if (t) dismiss(); }, { passive: true });
})();
</script>"#;

// ============================================================================
// App-wide reactive state (a bundle of signals shared via context)
// ============================================================================

mod file_asset;
mod file_dialog;
mod helpers;
mod media_prep;
mod roles_ui;
mod screen;
mod share_picker;
mod space_admin;
mod state;
#[cfg(target_os = "linux")]
mod video_stream;
mod watching;
use crate::file_asset::FileAssets;
use crate::helpers::*;
use crate::icons::{Icon, IconName};
use crate::screen::ScreenStore;
use crate::state::*;

#[component]
fn App() -> Element {
    let ui = Ui {
        settings: use_signal(|| {
            paths::settings_path()
                .map(settings::load)
                .unwrap_or_default()
        }),
        custom_css: use_signal(|| {
            paths::custom_css_path()
                .map(settings::load_custom_css)
                .unwrap_or_default()
        }),
        session: use_signal(|| None),
        selected: use_signal(|| None),
        selected_channel: use_signal(HashMap::new),
        spaces: use_signal(Vec::new),
        messages: use_signal(HashMap::new),
        models: use_signal(HashMap::new),
        epochs: use_signal(HashMap::new),
        profiles: use_signal(HashMap::new),
        members: use_signal(HashMap::new),
        presence: use_signal(HashMap::new),
        member_status: use_signal(HashMap::new),
        feed_notices: use_signal(HashMap::new),
        files_held: use_signal(HashSet::new),
        file_state: use_signal(HashMap::new),
        notice: use_signal(|| None),
        send_status: use_signal(HashMap::new),
        sent_here: use_signal(HashSet::new),
        badge_recounts: use_signal(HashSet::new),
        connections: use_signal(HashMap::new),
        joining: use_signal(Vec::new),
        contexts: use_signal(HashMap::new),
        directs: use_signal(HashMap::new),
        depot_status: use_signal(HashMap::new),
        join_names: use_signal(HashMap::new),
        join_status: use_signal(HashMap::new),
        syncing: use_signal(HashSet::new),
        applying: use_signal(HashSet::new),
        version_ahead: use_signal(HashSet::new),
        update: use_signal(updates::UpdateState::default),
        update_status: use_signal(String::new),
        update_checking: use_signal(|| false),
        update_dismissed: use_signal(|| None),
        show_settings: use_signal(|| false),
        modal: use_signal(|| Modal::None),
        profile_card: use_signal(|| None),
        space_menu: use_signal(|| None),
        user_menu: use_signal(|| None),
        drafts: use_signal(HashMap::new),
        uploads: use_signal(HashMap::new),
        unclean_uploads: use_signal(Vec::new),
        image_viewer: use_signal(|| None),
        invite: use_signal(|| None),
        space_settings: use_signal(|| None),
        roles_modal: use_signal(|| None),
        private_prompt: use_signal(|| None),
        private_asked: use_signal(HashSet::new),
        personal_settings: use_signal(Vec::new),
        join_prefill: use_signal(String::new),
        domains: use_signal(HashMap::new),
        domain_checked: use_signal(HashMap::new),
        react_picker: use_signal(|| None),
        msg_menu: use_signal(|| None),
        replying_to: use_signal(|| None),
        community: use_signal(community::Panels::default),
        editing: use_signal(|| None),
        delete_confirm: use_signal(|| None),
        typing: use_signal(HashMap::new),
        channel_prompt: use_signal(|| None),
        leave_confirm: use_signal(|| None),
        drag_space: use_signal(|| None),
        calls: use_signal(HashSet::new),
        unread: use_signal(HashMap::new),
        mentions: use_signal(HashMap::new),
        mention_inbox: use_signal(|| false),
        call_participants: use_signal(HashMap::new),
        call_rooms: use_signal(HashMap::new),
        speaking: use_signal(HashMap::new),
        rtt: use_signal(HashMap::new),
        muted: use_signal(|| false),
        deafened: use_signal(|| false),
        muted_before_deafen: use_signal(|| false),
        self_test: use_signal(|| false),
        sharing: use_signal(HashSet::new),
        share_picker: use_signal(|| None),
        screen_sharers: use_signal(HashMap::new),
        screen_last_seen: use_signal(HashMap::new),
        announced_sharers: use_signal(HashMap::new),
        watching: use_signal(HashMap::new),
        watch_choice: use_signal(HashMap::new),
        share_watchers: use_signal(HashMap::new),
        focused_share: use_signal(|| None),
        fullscreen_share: use_signal(|| None),
        feed_window: use_signal(|| FEED_WINDOW_MESSAGES),
        new_since: use_signal(|| None),
        status_popover: use_signal(|| false),
        nav_drawer: use_signal(|| false),
        members_drawer: use_signal(|| false),
        history_more: use_signal(HashSet::new),
        reply_targets: use_signal(HashMap::new),
        account_alert: use_signal(|| None),
        devices_rev: use_signal(|| 0),
        announcements: use_signal(Vec::new),
        shortcut_sheet: use_signal(|| false),
        quick_switcher: use_signal(|| false),
        zoom: use_signal(|| 1.0),
    };
    use_context_provider(|| ui);

    // Screen-share render plumbing (milestone screen-share): one frame store, shared
    // between the event pump (which `push`es each inbound fMP4 segment) and the custom
    // protocol handler below (which serves the bytes the webview fetches). Created once.
    let screen_store = use_hook(ScreenStore::new);
    {
        let store = screen_store.clone();
        // `harmony-screen://…/frame/<id>` -> the segment bytes. The JS manager
        // `fetch`es these and appends them to the sharer's <video> SourceBuffer.
        use_asset_handler("harmony-screen", move |request, responder| {
            screen::serve(&store, &request, responder);
        });
    }
    // Inject the per-sender Media Source manager once (defines `window.harmonyScreen`).
    use_future(|| async move {
        let _ = document::eval(screen::SCREEN_MANAGER_JS).await;
    });

    // Inline-media (image/video) render plumbing (DEFERRED.md #38): one shared state,
    // held by both this root and the custom protocol handler below, which streams blob
    // bytes by hash (Range-capable). The runner handle it reads through is populated when
    // a session unlocks (the effect below); the handler can't read a Dioxus signal.
    let file_assets = use_hook(FileAssets::new);
    {
        let assets = file_assets.clone();
        // `/harmony-file/<b64-mime>/<hex>` -> the blob bytes. An <img>/<video> `src`
        // (see `file_asset::file_src`) loads these directly — no per-render base64.
        use_asset_handler("harmony-file", move |request, responder| {
            file_asset::serve(&assets, &request, responder);
        });
    }
    // Linux plays <video> previews from a loopback stream instead (WebKitGTK cannot play
    // media from a custom scheme; see `video_stream`). Started once; a no-op elsewhere.
    #[cfg(target_os = "linux")]
    {
        let assets = file_assets.clone();
        use_hook(move || video_stream::start(assets));
    }
    // Give the handler the live session's runner handle once a session unlocks (covers
    // every session-set path; idempotent). Re-runs when `session` changes.
    {
        let assets = file_assets.clone();
        use_effect(move || {
            if let Some(session) = ui.session.read().as_ref() {
                assets.set_handle(session.handle.clone());
            }
        });
    }

    // Drop out of fullscreen if the fullscreen'd sharer stops sharing / leaves (their tile
    // — and its <video> — is gone, so a lingering fullscreen would show nothing). Re-runs on
    // any `fullscreen_share` / `screen_sharers` change; one place covers all the exit cases.
    use_effect(move || {
        let target = ui.fullscreen_share.read().clone();
        if let Some(id) = target {
            let still = ui.screen_sharers.read().values().any(|s| s.contains(&id));
            if !still {
                ui.fullscreen_share.clone().set(None);
                dioxus::desktop::window().set_fullscreen(false);
            }
        }
    });

    // Start the single events pump exactly once, when a session first appears.
    // `use_effect` re-runs when `session` changes; the guard makes it idempotent.
    // It lives in the (never-unmounted) root scope, so the task is never dropped.
    let mut pump_started = use_signal(|| false);
    use_effect(move || {
        if ui.session.read().is_some() && !pump_started() {
            pump_started.set(true);
            if let Some(session) = ui.session.peek().clone() {
                spawn(run_event_pump(ui, session, screen_store.clone()));
            }
        }
    });

    // Updates (#94): once a session is up (so nothing shows on the unlock gate), check
    // for a newer release now and then every `RECHECK_INTERVAL`. With "Download updates
    // automatically" on, a newer release is downloaded and verified in the background and
    // the banner offers a one-click restart; otherwise the banner links to the release
    // page. Every failure is quiet (a log line and a status line in Settings).
    let mut update_loop_started = use_signal(|| false);
    use_effect(move || {
        if ui.session.read().is_some() && !update_loop_started() {
            update_loop_started.set(true);
            spawn(async move {
                loop {
                    run_update_check(ui).await;
                    tokio::time::sleep(updates::RECHECK_INTERVAL).await;
                }
            });
        }
    });

    // Expire "X is typing…" windows once a second. Writes the signal only when a
    // window actually ended, so an idle app does not re-render.
    use_future(move || async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            let now = screen::now_ms();
            let expired = ui
                .typing
                .peek()
                .values()
                .any(|typists| typists.values().any(|(_, until)| *until <= now));
            if expired {
                let mut typists_by_space = ui.typing;
                let mut map = typists_by_space.write();
                for typists in map.values_mut() {
                    typing::prune_typists(typists, now);
                }
                map.retain(|_, typists| !typists.is_empty());
            }
        }
    });

    // App-wide keyboard shortcuts and navigation (see `keyboard`): ONE document-level
    // keydown listener installed via `document::eval` (a root-element `onkeydown`
    // would miss key presses while focus is on the body). It moves focus itself and
    // posts app actions back by name; this future stays alive holding the eval, so
    // the listener keeps firing.
    use_future(move || async move {
        // Notes the selection and link under a right-click in the messages (`msg_menu`).
        let _ = document::eval(msg_menu::CONTEXT_PROBE_JS);
        let mut eval = document::eval(keyboard::GLOBAL_KEYS_JS);
        while let Ok(name) = eval.recv::<String>().await {
            if let Some(action) = keyboard::Action::parse(&name) {
                keyboard::run(ui, action);
            }
        }
    });

    // iPhone (docs/ios.md): iOS suspends the app seconds after it leaves the screen, so
    // say goodbye then (peers show us offline at once, not after the staleness sweep)
    // and beat online again on return. A desktop app stays online while it runs.
    #[cfg(target_os = "ios")]
    use_future(move || async move {
        let mut eval = document::eval(
            r#"document.addEventListener("visibilitychange", () =>
                   dioxus.send(document.visibilityState === "visible"));"#,
        );
        while let Ok(visible) = eval.recv::<bool>().await {
            let Some(session) = ui.session.peek().clone() else {
                continue;
            };
            if let Err(e) = session.handle.set_foreground(visible).await {
                tracing::warn!(error = %e, visible, "could not tell the runner about the app's visibility");
            }
        }
    });

    // Base theme fallback: embed the bundled stylesheet's TEXT inline as
    // `<style id="harmony-base-css">`, PREPENDED to <head> so it stays the BASE
    // layer beneath the user CSS below. The manganis `document::Stylesheet` is the
    // primary path (and avoids a flash) for `cargo run` / `dx` builds; this inline
    // copy makes the app render even when launched as a plain `cargo build --release`
    // binary, where manganis assets are NOT collected. Same embedded file, so no
    // extra payload; `textContent` does no HTML parsing (no markup/script injection).
    // Runs once (no reactive reads) and is idempotent via the id guard.
    use_effect(move || {
        let css_literal =
            serde_json::to_string(DEFAULT_CSS_TEXT).unwrap_or_else(|_| "\"\"".to_string());
        let js = format!(
            "(() => {{ if (document.getElementById('harmony-base-css')) return; \
             const el = document.createElement('style'); el.id = 'harmony-base-css'; \
             el.textContent = {css_literal}; \
             document.head.insertBefore(el, document.head.firstChild); \
             document.documentElement.lang = 'en'; }})()"
        );
        spawn(async move {
            let _ = document::eval(&js).await;
        });
    });

    // Sync the user's custom stylesheet into a single `<style id="harmony-user-css">`
    // appended to <head> (so it cascades OVER the bundled theme). This re-runs
    // whenever the CSS text or its enabled flag changes; we use `document::eval`
    // rather than `document::Style` because the latter only inserts once and ignores
    // later prop changes (per its own docs), so it cannot live-apply edits. Assigning
    // `textContent` does no HTML parsing, so a stylesheet cannot inject markup/script.
    use_effect(move || {
        let css = if ui.settings.read().custom_css_enabled {
            ui.custom_css.read().clone()
        } else {
            String::new()
        };
        // Serialize as a JS string literal so any quotes/newlines/backslashes are
        // safely escaped.
        let css_literal = serde_json::to_string(&css).unwrap_or_else(|_| "\"\"".to_string());
        let js = format!(
            "(() => {{ let el = document.getElementById('harmony-user-css'); \
             if (!el) {{ el = document.createElement('style'); el.id = 'harmony-user-css'; \
             document.head.appendChild(el); }} el.textContent = {css_literal}; }})()"
        );
        spawn(async move {
            let _ = document::eval(&js).await;
        });
    });

    // Accessibility hooks (Settings → Accessibility): data attributes and CSS variables
    // on the document root, which `assets/main.css` reads. Re-runs on any settings
    // change; the script holds only fixed strings and formatted numbers.
    use_effect(move || {
        let js = ui.settings.read().root_hooks().script();
        spawn(async move {
            let _ = document::eval(&js).await;
        });
    });

    let theme_attr = ui.settings.read().theme.data_attr();

    rsx! {
        document::Stylesheet { href: CSS }
        div { class: "app-root", "data-theme": theme_attr,
            // Screen-reader live regions; mounted first and always, so they exist
            // before anything is announced into them.
            a11y::Announcer {}
            if *ui.shortcut_sheet.read() {
                keyboard::ShortcutSheet {}
            }
            if ui.session.read().is_some() {
                Shell {}
            } else {
                Gate {}
            }
            // Subtle always-present bug-report affordance (also bound to F2): opens a
            // pre-filled GitHub issue. Fixed to the corner, below modals/toasts.
            button {
                class: "bug-report-fab",
                title: "Report a bug (F2)",
                "aria-label": "Report a bug (F2)",
                onclick: move |_| open_bug_report(),
                Icon { name: IconName::Bug, size: 18 }
            }
        }
    }
}

// ============================================================================
// In-app updates (#94): the UI side. The logic is in `updates.rs` + `harmony-updater`.
// ============================================================================

/// Run one update check and publish its result. Skipped while another check or an
/// install is running. A check that finds NOTHING never takes away a download that is
/// already verified and waiting (a later check may simply have failed to reach GitHub).
async fn run_update_check(ui: Ui) {
    if *ui.update_checking.peek()
        || matches!(*ui.update.peek(), updates::UpdateState::Installing { .. })
    {
        return;
    }
    ui.update_checking.clone().set(true);
    ui.update_status
        .clone()
        .set("Checking for updates…".to_string());
    let auto_download = ui.settings.peek().auto_update;
    let result = updates::check(auto_download).await;
    let keep_ready = matches!(*ui.update.peek(), updates::UpdateState::Ready(_))
        && result.state == updates::UpdateState::None;
    if !keep_ready && *ui.update.peek() != result.state {
        ui.update.clone().set(result.state);
    }
    ui.update_status.clone().set(result.status);
    ui.update_checking.clone().set(false);
}

/// Install the verified download and restart into it. The order matters: the new version
/// is put in place FIRST (the app is still fully usable if that fails), THEN the session
/// is shut down so the new process can open the store, THEN the new version is started
/// and this process exits.
async fn install_update(ui: Ui, ready: updates::ReadyUpdate) {
    let version = ready.version;
    ui.update.clone().set(updates::UpdateState::Installing {
        version: version.to_string(),
    });
    let fall_back = |message: String| {
        tracing::warn!("update install failed: {message}");
        ui.update.clone().set(updates::UpdateState::Available {
            version: version.to_string(),
            url: harmony_updater::release_page_url(&version),
        });
        ui.update_status.clone().set(message.clone());
        show_notice(ui, message);
    };
    let relaunch = match updates::install(ready).await {
        Ok(relaunch) => relaunch,
        Err(message) => {
            fall_back(format!("The update was not installed: {message}"));
            return;
        }
    };
    if let Some(session) = ui.session.peek().clone() {
        session.handle.shutdown().await;
        // `shutdown` only ASKS the runner to stop; give it a moment to close the store
        // before another process opens it.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    match updates::launch(relaunch).await {
        Ok(()) => std::process::exit(0),
        Err(message) => fall_back(format!("{message} Quit Harmony and open it again.")),
    }
}

/// Open a pre-filled GitHub bug-report issue in the system browser (the corner button +
/// the F2 shortcut). The body is templated with NON-sensitive auto-filled debug info
/// (build/protocol version + OS/arch). No data leaves the machine until the user submits
/// the issue themselves; a failure to launch the browser is logged, never panicked.
fn open_bug_report() {
    let url = helpers::build_bug_report_url(
        env!("CARGO_PKG_VERSION"),
        harmony_engine::PROTOCOL_VERSION,
        std::env::consts::OS,
        std::env::consts::ARCH,
    );
    if let Err(e) = open::that(&url) {
        tracing::warn!("could not open the bug-report page: {e}");
    }
}

// ============================================================================
// Session construction + the events pump (the async bridge in one place)
// ============================================================================

/// How to obtain the unlocked keystore for a new session.
enum BuildKind {
    /// A new account; its recovery phrase is shown once afterwards.
    Create {
        path: std::path::PathBuf,
        username: String,
        password: String,
        stay: bool,
    },
    Unlock {
        path: std::path::PathBuf,
        password: String,
        stay: bool,
    },
    /// Recover the account from its phrase onto this device (rotates the root,
    /// retiring every other device).
    Recover {
        path: std::path::PathBuf,
        username: String,
        password: String,
        phrase: String,
        stay: bool,
    },
    /// Already unlocked (by the OS keychain).
    Ready(Box<Keystore>),
    /// Just linked to an existing account: import the transferred history, then
    /// join its spaces once the runner is up.
    Linked {
        keystore: Box<Keystore>,
        state: harmony_runner::link::LinkedState,
        stay: bool,
    },
}

/// Apply the "stay signed in" choice to a freshly unlocked keystore. Failure
/// to reach the OS store only costs the convenience, so it is logged, not fatal.
fn apply_stay_signed_in(keystore: &mut Keystore, stay: bool) {
    let result = if stay {
        keystore
            .enable_keychain(&account::OsSecretStore)
            .map(|_| ())
    } else {
        keystore.disable_keychain(&account::OsSecretStore)
    };
    if let Err(e) = result {
        tracing::warn!("stay signed in: {e}");
    }
}

/// Build a full session: unlock/create the keystore, open the durable store,
/// construct the engine, spawn the transport + runner. The blocking keystore +
/// store + engine construction (Argon2 is CPU-heavy) runs on `spawn_blocking`;
/// the async transport/runner work runs on the shared runtime. Returns a calm,
/// already-stringified error for display, and the recovery phrase to show
/// once (a new or recovered account).
async fn build_session(
    kind: BuildKind,
    ttl_ms: u64,
    device_selection: DeviceSelection,
) -> Result<(Session, Option<String>), String> {
    let (engine, me, username, phrase, joins) =
        tokio::task::spawn_blocking(move || -> Result<_, String> {
            let mut history = None;
            let mut joins = None;
            let mut keystore = match kind {
                BuildKind::Create {
                    path,
                    username,
                    password,
                    stay,
                } => {
                    let mut ks =
                        Keystore::create(&path, username, &password).map_err(|e| e.to_string())?;
                    apply_stay_signed_in(&mut ks, stay);
                    ks
                }
                BuildKind::Unlock {
                    path,
                    password,
                    stay,
                } => {
                    let mut ks = Keystore::open(&path)
                        .map_err(|e| e.to_string())?
                        .unlock_with_password(&password)
                        .map_err(|e| e.to_string())?;
                    apply_stay_signed_in(&mut ks, stay);
                    ks
                }
                BuildKind::Recover {
                    path,
                    username,
                    password,
                    phrase,
                    stay,
                } => {
                    let mut ks = Keystore::recover(&path, username, &password, &phrase, None)
                        .map_err(|e| e.to_string())?;
                    apply_stay_signed_in(&mut ks, stay);
                    ks
                }
                BuildKind::Ready(ks) => *ks,
                BuildKind::Linked {
                    keystore,
                    state,
                    stay,
                } => {
                    let mut ks = *keystore;
                    apply_stay_signed_in(&mut ks, stay);
                    joins = Some((state.spaces.clone(), state.bootstrap.clone()));
                    history = Some(state);
                    ks
                }
            };
            let phrase = keystore
                .take_recovery_phrase()
                .map(|p| p.words().to_string());
            let me = keystore.identity();
            let username = keystore.username().to_string();
            let store_path =
                paths::store_path().ok_or_else(|| "no data directory available".to_string())?;
            let mut store = RedbStore::open(&store_path).map_err(|e| format!("store: {e}"))?;
            if let Some(state) = history {
                state
                    .import_history(&mut store)
                    .map_err(|e| format!("history: {e}"))?;
            }
            let config = EngineConfig {
                ttl_ms,
                ..EngineConfig::default()
            };
            // A fresh store-and-forward run id every start (peers key catch-up cursors by it).
            let relay_instance =
                harmony_runner::fresh_relay_instance().map_err(|e| format!("rng: {e}"))?;
            let engine = Engine::new(keystore, store, config, relay_instance)
                .map_err(|e| format!("engine: {e}"))?;
            Ok((engine, me, username, phrase, joins))
        })
        .await
        .map_err(|e| format!("init task failed: {e}"))??;

    // Connectivity preset, chosen via the HARMONY_NET env var (default internet).
    // LOCAL is the zero-internet same-machine smoke-test path; INTERNET enables
    // relays + discovery for real cross-NAT use.
    let net = NetMode::from_env();
    // Persisted transport endpoint key, so the EndpointId is STABLE across restarts
    // (a fresh `None` key each launch would make a reopened peer undiscoverable
    // under its old connection string). Separate from the identity keystore.
    let endpoint_secret = paths::endpoint_key_path()
        .ok_or_else(|| "no data directory available".to_string())
        .and_then(|path| {
            endpoint_key::load_or_create(path).map_err(|e| format!("endpoint key: {e}"))
        })?;
    tracing::info!(mode = ?net, "starting transport");
    // Durable on-disk blob store under <data_dir>/blobs so served file attachments
    // (and avatars) survive a restart and persist for their lifetime.
    let blobs_dir = paths::data_dir().map(|dir| dir.join("blobs"));
    // The media carrier mutually attests each connection. The signer is carved out
    // of the unlocked keystore (the engine owns the keystore; this copies only the
    // long-term key + identity) and injected as a `'static` trait object — only
    // `[u8; 32]`/`[u8; 64]` bytes ever cross into transport's dalek-free surface.
    let attestation_signer = std::sync::Arc::new(
        engine
            .keystore()
            .attestation_signer()
            .map_err(|e| format!("attestation signer: {e}"))?,
    );
    let transport =
        IrohTransport::spawn_with_blobs(net, Some(endpoint_secret), blobs_dir, attestation_signer)
            .await
            .map_err(|e| format!("transport: {e}"))?;
    let local_addr = transport.local_peer_addr();
    // Persist our own normalized avatar bytes here so they survive a restart that
    // wipes the in-memory blob store (the runner re-serves them on launch — stopgap
    // pending FsStore, DEFERRED.md).
    let runner_config = RunnerConfig {
        avatar_dir: paths::data_dir().map(|dir| dir.join("avatars")),
        ..RunnerConfig::default()
    };
    // Real microphone/speaker backend. The shared `muted`
    // flag is owned by the session so the Mute button can flip it without a runner
    // round-trip; the backend reads it on each capture. The shared `devices`
    // selection is read at each call start, so a Settings change applies next call
    //.
    let muted = Arc::new(AtomicBool::new(false));
    let devices = Arc::new(Mutex::new(device_selection));
    let backend = Arc::new(CpalBackend::new(Arc::clone(&muted), Arc::clone(&devices)));
    // Screen-share capture backend (milestone screen-share): injected only where capture is
    // supported (macOS ScreenCaptureKit in M1); `None` elsewhere disables sharing + hides the
    // Share control. Captures the ENTIRE screen; the runner reads the capture's dimensions
    // at share start.
    let screen_backend: Option<harmony_runner::DynScreenBackend> = if screen::SCREEN_SHARE_SUPPORTED
    {
        Some(Arc::new(screen::AppScreenBackend))
    } else {
        None
    };
    // The runner stays alive because `handle` lives in the session; the exit path
    // (`quit`) keeps a second handle and the JoinHandle to stop it cleanly.
    let (handle, join) = Runner::spawn_with_screen(
        engine,
        transport,
        runner_config,
        Some(backend),
        screen_backend,
    );
    quit::register(handle.clone(), join);
    // A just-linked device joins its account's spaces through the normal
    // KeyPackage -> Welcome flow, bootstrapping from the device that linked it.
    if let Some((spaces, bootstrap)) = joins {
        for space in spaces {
            // These follow the account's other device (sync rule R12): their
            // completion records nothing in the note to self.
            let ticket = harmony_runner::JoinTicket {
                followed: true,
                ..Default::default()
            };
            if let Err(e) = handle
                .join_space_with(space.clone(), vec![bootstrap.clone()], ticket)
                .await
            {
                tracing::warn!(?space, "joining a linked channel failed: {e}");
            }
        }
    }
    Ok((
        Session {
            handle,
            me,
            username,
            local_addr,
            muted,
            devices,
        },
        phrase,
    ))
}

/// Permanently delete the ENTIRE on-disk data directory for this device — the
/// identity keystore, the durable message store, settings, the endpoint key, and
/// all served/fetched blobs (avatars + file attachments). This is the "reset
/// account" escape hatch on the unlock gate; it is only reachable BEFORE a session
/// exists, so nothing holds the store/blob files open. The blocking filesystem
/// walk runs on a blocking task to keep the UI poller free. A missing directory is
/// success (nothing to reset). Returns an already-stringified error for display.
async fn wipe_data_dir() -> Result<(), String> {
    let Some(dir) = paths::data_dir() else {
        return Err("No data directory available on this platform".to_string());
    };
    tokio::task::spawn_blocking(move || match std::fs::remove_dir_all(&dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("could not delete {}: {e}", dir.display())),
    })
    .await
    .map_err(|e| format!("reset task failed: {e}"))?
}

/// The ONE consumer of the engine's event stream. Repopulates state from the
/// durable log on start (rail + history + epochs — important after a restart),
/// then folds each live [`EngineEvent`] into signals forever.
async fn run_event_pump(mut ui: Ui, session: Session, screen: ScreenStore) {
    // Idle-prune inbound screen sharers: a sender whose frames stop (they pressed Stop, or
    // their connection lapsed) is dropped after the timeout, hiding its <video> tile. Reads
    // the per-frame `screen_last_seen` (which nothing renders from) and, only when something
    // actually went stale, updates the rendered `screen_sharers` SET — so a steady share does
    // NOT re-render the call view. (Implicit-stop; explicit start/stop is deferred.)
    spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
            let now = screen::now_ms();
            // Prune the (non-rendered) last-seen map; collect who is still live per space.
            let mut live: HashMap<SpaceId, HashSet<IdentityId>> = HashMap::new();
            {
                let mut seen = ui.screen_last_seen.write();
                for (space, senders) in seen.iter_mut() {
                    senders.retain(|_, &mut last| {
                        now.saturating_sub(last) < screen::SCREEN_IDLE_TIMEOUT_MS
                    });
                    if !senders.is_empty() {
                        live.insert(space.clone(), senders.keys().cloned().collect());
                    }
                }
                seen.retain(|_, senders| !senders.is_empty());
            }
            // Update the rendered SET only if it actually differs (avoid a needless re-render).
            if *ui.screen_sharers.peek() != live {
                ui.screen_sharers.set(live);
            }
        }
    });
    // Repopulate spaces we are already a member of (restart path) and — crucial
    // for reconnect — RE-SUBSCRIBE each one's transport overlay. On restart the
    // engine is revived from the durable store (already a member), but the freshly
    // built transport is subscribed to NOTHING; without re-joining, the peer is
    // severed (no live frames, no catch-up). We pass NO bootstrap: the runner owns a
    // durable per-space address book of every member it has learned, so it
    // re-dials them itself — this is what lets even a FOUNDER (no inviter) reconnect.
    // Joins still waiting for a Welcome (DEFERRED.md #8): the runner resumed them;
    // list them so the user sees they are still pending.
    // Direct conversations first: a request we sent waits like a join, but it is
    // not a space and must not show in the rail as one.
    direct::load_all(ui, &session).await;
    if let Ok(joining) = session.handle.joining_spaces().await {
        let joining: Vec<SpaceId> = joining
            .into_iter()
            .filter(|s| !direct::is_direct(ui, s))
            .collect();
        ui.joining.set(joining);
    }
    if let Ok(spaces) = session.handle.spaces().await {
        // Restore the user's preferred rail order (drag-to-reorder, persisted).
        let spaces = apply_space_order(spaces, &ui.settings.peek().space_order);
        let mut shown = Vec::with_capacity(spaces.len());
        for ch in &spaces {
            if let Err(e) = session.handle.join_space(ch.clone(), Vec::new()).await {
                tracing::warn!(space = ?ch, error = %e, "could not reconnect channel on restart");
            }
            // The space's name, invites and approvals (DEFERRED.md #117).
            if let Ok(Some(context)) = session.handle.space_context(ch.clone()).await {
                // A deleted space (DEFERRED.md #119) stays connected, so the runner
                // keeps relaying its deletion, but it is never shown.
                if context.deleted.is_some() {
                    continue;
                }
                if let Some(icon) = &context.meta.icon {
                    refresh_file_held(ui, &session.handle, icon.hash).await;
                }
                ui.contexts.write().insert(ch.clone(), context);
            }
            shown.push(ch.clone());
            // The space-wide ops plus the newest page of each channel, never the
            // whole history (DEFERRED.md #113 lazy windows); badges are recomputed
            // from each channel's lines past its watermark, so they survive a restart.
            load_space_window(ui, &session.handle, ch, &session.me).await;
            refresh_epoch(ui, &session.handle, ch).await;
        }
        let spaces = shown;
        if ui.selected.peek().is_none() {
            if let Some(first) = spaces.first() {
                select_space(ui, first.clone());
            }
        }
        ui.spaces.set(spaces);
    }
    // Seed the profile map from the durable cache (names/colours — and any held
    // avatar bytes — learned in prior runs render immediately, before anyone
    // re-announces). The display-only `ProfileView` is the GUI's whole window onto
    // a profile: no signature/version/transport types reach here.
    if let Ok(views) = session.handle.profile_views().await {
        let mut map = ui.profiles.write();
        for view in views {
            map.insert(view.identity.clone(), verify::displayable(view));
        }
    }

    // Our profile is the ACCOUNT's (R19): take its current record into the local
    // settings, so a launch never replaces what another of our devices set with
    // this device's settings. Only with no record yet on the account's only
    // device (a new account) do we push the settings to create one; a linked
    // device waits for its siblings' record. `None` keeps any picture.
    {
        if !own_profile::follow(ui, &session.handle, &session.me, &session.username).await
            && own_profile::should_create(&session.handle).await
        {
            let settings = ui.settings.peek().clone();
            let name = local_display_name(&settings, &session.username);
            if let Err(e) = session
                .handle
                .set_own_profile(
                    name,
                    settings.status.clone(),
                    settings.message_color.clone(),
                    None,
                )
                .await
            {
                tracing::warn!("initial set_own_profile failed: {e}");
            }
        }
        let settings = ui.settings.peek().clone();
        // Seed our MANUAL presence status (Active/Away/Dnd + custom) the same way, so a
        // restart re-broadcasts the choice and peers colour our dot accordingly. Distinct
        // from the profile bio above. A no-op-ish push when it is the default Active/empty.
        if let Err(e) = session
            .handle
            .set_status(settings.status_state, settings.status_custom.clone())
            .await
        {
            tracing::warn!("initial set_status failed: {e}");
        }
        // Seed the mic's voice processing (echo cancellation, noise suppression, auto gain)
        // before any call starts. Local-only; all on by default.
        if let Err(e) = session
            .handle
            .set_voice_processing(settings.voice_processing())
            .await
        {
            tracing::warn!("initial set_voice_processing failed: {e}");
        }
        // Seed the screen-share quality (capture resolution + frame rate) so the saved choice
        // applies to the next share. Local-only; defaults to 1080p/30.
        if let Err(e) = session
            .handle
            .set_screen_quality(harmony_runner::ScreenQuality {
                max_height: settings.screen_max_height,
                fps: settings.screen_fps,
            })
            .await
        {
            tracing::warn!("initial set_screen_quality failed: {e}");
        }
    }

    let Some(mut rx) = session.handle.events() else {
        tracing::warn!("event stream already taken; pump exiting");
        return;
    };
    // Speaking, ping and screen frames arrive on a separate LOSSY stream, so a burst
    // of video can never delay a chat message; state events win when both are ready.
    let Some(mut media) = session.handle.media_events() else {
        tracing::warn!("media stream already taken; pump exiting");
        return;
    };

    // When each sender last explicitly STOPPED sharing (#85a), so a frame that lands just
    // after its stop signal does not re-show the tile (see `SCREEN_STOP_GRACE_MS`). Local
    // to the pump: nothing renders from it.
    let mut screen_stopped: HashMap<(SpaceId, IdentityId), u64> = HashMap::new();

    loop {
        let event = tokio::select! {
            biased;
            Some(event) = rx.recv() => event,
            Some(event) = media.recv() => event,
            else => break,
        };
        // A deleted space (DEFERRED.md #119) leaves the interface at once, as if
        // we had left it; the runner keeps it, hidden, to relay the deletion, and
        // its real `SpaceLeft` comes later (a no-op by then).
        if let EngineEvent::SpaceDeleted { space, deletion } = &event {
            if ui.spaces.peek().contains(space) {
                let name = space_label(ui, space);
                let by = if Some(&deletion.by) == ui.session.peek().as_ref().map(|s| &s.me) {
                    "You".to_string()
                } else {
                    roles_ui::display_name(ui, &deletion.by)
                };
                show_notice(ui, format!("{by} deleted the space {name}."));
            }
        }
        // Someone removed us (a kick or a ban): the runner leaves the space
        // quietly and its `SpaceLeft` clears it; say why it went away.
        if let EngineEvent::RemovedFromSpace { space, by } = &event {
            if ui.spaces.peek().contains(space) {
                let name = space_label(ui, space);
                show_notice(
                    ui,
                    match by {
                        Some(by) => {
                            format!(
                                "{} removed you from {name}.",
                                roles_ui::display_name(ui, by)
                            )
                        }
                        None => format!("You were removed from {name}."),
                    },
                );
            }
        }
        match event {
            EngineEvent::MessageReceived(message) => {
                let space = message.space.clone();
                let id = message.id.clone();
                let author = message.author.clone();
                let is_own = author == session.me;
                // The message's logical clock, kept before the message moves into the log —
                // it advances the durable last-read watermark when this is the open space.
                let logical = message.time.logical;
                // Classify the content once (the message is moved into the log below).
                // A call signal folds into the participant set; a file loads its bytes;
                // a chat message (text/file) can go grey ("sending…") and count as unread.
                let call_kind = match &message.content {
                    Content::Call(kind) => Some(*kind),
                    _ => None,
                };
                // A file message or a custom-emoji image (#90): mark it held now if the
                // store has it (our own send already does; a previously-fetched file is
                // on disk). If absent, the runner's live auto-fetch will deliver
                // `FileAvailable` later.
                let file_hashes = wanted_file_hashes(&message);
                // A `Content::Unknown` placeholder (an unsupported future message
                // type) counts as a delivered chat for UNREAD purposes — you GOT a
                // message and should see it (and the prompt to update) — but it is
                // NOT a mention and NOT a reaction, so no mention/reaction logic runs.
                let is_chat = matches!(message.content, Content::Post(_) | Content::Unknown { .. });
                // An edit is not a new line, but its send can still be pending or fail,
                // and the edited line shows that.
                let tracks_send = is_chat || matches!(message.content, Content::Edit { .. });
                // Whether this message @-mentions US — the same check the feed and the
                // inbox use — captured before the message moves into the log, so the
                // per-space mention badge (#89) can bump live alongside unread.
                let mentions_me = harmony_model::mentions(&message, &session.me);
                // The channel whose unread badge this counts toward: a post's own
                // channel; an unsupported placeholder shows in #general.
                let channel = post_channel(&message).unwrap_or(ChannelId::GENERAL);
                // What a screen reader hears for this line, captured before the move.
                let spoken = content_snippet(&message.content);
                // Distinguish a FRESH local send from a re-receive (catch-up of our
                // own old message already in the log) so only fresh sends go grey.
                let already_present = ui
                    .messages
                    .peek()
                    .get(&space)
                    .is_some_and(|v| v.iter().any(|m| m.id == id));
                // A copy for the new-message notification, taken only when one could
                // fire (a fresh post from someone else), before the message moves.
                let notify_copy = (is_chat && !is_own && !already_present).then(|| message.clone());
                add_space_message(ui, &space, message);
                // Fold a call presence signal into the per-space participant set
                // (drives the rail's active-call indicator + count).
                if let Some(kind) = call_kind {
                    let (before, after) = refresh_call_participants(ui, &space, Some(&author));
                    let changed = before != after;
                    // Tell a screen reader who came and went, while WE are in that call.
                    let my_room = ui.call_rooms.peek().get(&space).copied();
                    if changed && !is_own && !already_present && my_room == Some(kind.channel()) {
                        let name = spoken_name(ui, &author);
                        let text = if kind.is_join() {
                            format!("{name} joined the call")
                        } else {
                            format!("{name} left the call")
                        };
                        a11y::announce(ui, a11y::Announcement::polite(text));
                    }
                }
                // A message from someone ends their "typing…" indicator at once.
                if !is_own && !already_present {
                    let ended = ui
                        .typing
                        .peek()
                        .get(&space)
                        .is_some_and(|typists| typists.contains_key(&author));
                    // (Whatever channel they were typing in: they just posted.)
                    if ended {
                        let mut map = ui.typing.write();
                        if let Some(typists) = map.get_mut(&space) {
                            typists.remove(&author);
                        }
                    }
                }
                // A note to self has nobody to deliver to, so it never shows a mark.
                let note_to_self = ui
                    .directs
                    .peek()
                    .get(&space)
                    .is_some_and(|d| d.peer == session.me);
                // Only what THIS device sent: another device of our account has
                // its own delivery marks (GUI test 2026-12-26).
                let sent_here = ui.sent_here.write().remove(&id);
                if is_own && sent_here && tracks_send && !already_present && !note_to_self {
                    // Greyed "sending…" until the runner confirms it reached a live
                    // overlay (MessageSent) or could not (MessageSendFailed).
                    ui.send_status.write().insert(id, SendStatus::Sending);
                }
                // A live chat message from someone else either marks the open space READ
                // (advance the durable watermark, so it stays read across a restart) or
                // has the channel's badges counted again from the engine's read mark:
                // never `+= 1` per arrival, which counted a message that came twice
                // and one another of our devices had read (Alex 2026-12-29), and so
                // disagreed with the count after a restart. Call signals, reactions,
                // and our own messages never count.
                if is_chat && !is_own {
                    let viewing = ui.selected.peek().as_ref() == Some(&space)
                        && channel_in_view_now(ui, &space) == channel;
                    if !already_present {
                        announce_message(
                            ui,
                            &space,
                            &channel,
                            &author,
                            &spoken,
                            viewing,
                            mentions_me,
                        );
                    }
                    if let Some(fresh) = &notify_copy {
                        notify::notify_post(ui, &space, channel, viewing, fresh, mentions_me);
                    }
                    if viewing {
                        mark_read(ui, &space, &channel, logical);
                    } else {
                        // The mention badge (#89) is counted with it.
                        schedule_badge_recount(ui, &session, &space, channel);
                    }
                }
                for hash in file_hashes {
                    let handle = session.handle.clone();
                    spawn(async move { refresh_file_held(ui, &handle, hash).await });
                }
                // A space we have not listed yet may be a conversation whose
                // `DirectChanged` is still to come (a linked device joining one):
                // read its context first so it never flashes into the rail.
                if !ui.spaces.peek().contains(&space) && !ui.contexts.peek().contains_key(&space) {
                    if let Ok(Some(context)) = session.handle.space_context(space.clone()).await {
                        ui.contexts.write().insert(space.clone(), context);
                    }
                }
                ensure_space_listed(ui, &space);
            }
            EngineEvent::SentFromHere { message, .. } => {
                ui.sent_here.write().insert(message);
            }
            EngineEvent::MessageSent { message, .. } => {
                // Handed on (a live overlay or the relay took it): clear the
                // pending state -> normal text. A "received" mark stays.
                let mut statuses = ui.send_status.write();
                if statuses.get(&message) != Some(&SendStatus::Received) {
                    statuses.remove(&message);
                }
            }
            EngineEvent::MessageDelivered { message, .. } => {
                // Another device acknowledged it (D5): mark it received, over any
                // earlier "not sent" (F5).
                ui.send_status.write().insert(message, SendStatus::Received);
            }
            EngineEvent::MessageSendFailed {
                space,
                message,
                reason,
            } => {
                tracing::warn!(?space, %reason, "message failed to send");
                // A delete has no line of its own to mark "not sent", so say it.
                let was_delete = ui.messages.peek().get(&space).is_some_and(|list| {
                    list.iter()
                        .any(|m| m.id == message && matches!(m.content, Content::Delete { .. }))
                });
                if was_delete {
                    show_notice(
                        ui,
                        "Your delete hasn't reached anyone yet. Others will hide the \
                         message once it does."
                            .to_string(),
                    );
                }
                // A receipt already came in: the failure is stale (F5).
                if ui.send_status.peek().get(&message) == Some(&SendStatus::Received) {
                    return;
                }
                ui.send_status.write().insert(message, SendStatus::Failed);
                a11y::announce(ui, a11y::Announcement::urgent("Message not sent"));
            }
            EngineEvent::Typing {
                space,
                channel,
                identity,
            } => {
                if identity != session.me {
                    ui.typing
                        .write()
                        .entry(space)
                        .or_default()
                        .insert(identity, (channel, typing::typing_until(screen::now_ms())));
                }
            }
            EngineEvent::MessageDeleted { space, message } => {
                ui.send_status.write().remove(&message);
                // A message being edited or awaiting a delete confirm is gone.
                if ui.editing.peek().as_ref().is_some_and(|d| d.id == message) {
                    ui.editing.set(None);
                }
                if ui.delete_confirm.peek().as_ref() == Some(&message) {
                    ui.delete_confirm.set(None);
                }
                remove_space_message(ui, &space, &message);
            }
            EngineEvent::SpaceContextChanged { space, context } => {
                // A new picture we may already hold (we set it, or fetched it
                // before): show it without waiting for a download.
                if let Some(icon) = context.meta.icon.clone() {
                    let handle = session.handle.clone();
                    spawn(async move { refresh_file_held(ui, &handle, icon.hash).await });
                }
                ui.contexts.write().insert(space, *context);
            }
            EngineEvent::DepotStatusChanged { space, status } => {
                ui.depot_status.write().insert(space, status);
            }
            EngineEvent::JoinRefused { space, reason } => {
                let text = match reason {
                    harmony_core_types::InviteRefusal::Unknown => {
                        "this invite isn't active yet, still trying…"
                    }
                    harmony_core_types::InviteRefusal::Expired => "invite expired",
                    harmony_core_types::InviteRefusal::UsedUp => "invite used up",
                    harmony_core_types::InviteRefusal::BadProof => "invite refused",
                    harmony_core_types::InviteRefusal::SpaceDeleted => "this space was deleted",
                    harmony_core_types::InviteRefusal::Banned => "you are banned from this space",
                    harmony_core_types::InviteRefusal::DirectConversation => {
                        "this is a direct conversation, not a space"
                    }
                };
                ui.join_status.write().insert(space, text.to_string());
            }
            EngineEvent::JoinAwaitingApproval { space } => {
                ui.join_status
                    .write()
                    .insert(space, "waiting for approval…".to_string());
            }
            EngineEvent::PersonalSettings { entries, synced } => {
                settings_sync::on_report(ui, &session.handle, entries, synced).await;
            }
            EngineEvent::ReadMarkChanged { space, channel } => {
                recount_channel(ui, &session.handle, &space, channel, &session.me).await;
            }
            EngineEvent::SpaceJoined(space) => {
                ui.joining.write().retain(|c| c != &space);
                ui.join_status.write().remove(&space);
                ui.join_names.write().remove(&space);
                if let Ok(Some(context)) = session.handle.space_context(space.clone()).await {
                    ui.contexts.write().insert(space.clone(), context);
                }
                // A direct conversation (accepted, or a linked device of ours added):
                // its list entry and history come with its `DirectChanged`.
                if direct::is_direct(ui, &space) {
                    load_space_window(ui, &session.handle, &space, &session.me).await;
                    continue;
                }
                // A space shared again can carry a paused conversation.
                direct::refresh_routes(ui, &session).await;
                ensure_space_listed(ui, &space);
                // Same window + badge backfill as the startup repopulation above.
                load_space_window(ui, &session.handle, &space, &session.me).await;
                refresh_epoch(ui, &session.handle, &space).await;
                refresh_members(ui, &session.handle, &space).await;
                if ui.selected.peek().is_none() {
                    select_space(ui, space);
                }
            }
            EngineEvent::SpaceLeft(space) | EngineEvent::SpaceDeleted { space, .. } => {
                // Drop every trace of the left space from the UI; if it was the
                // selected one, fall back to the first remaining space (or none).
                ui.spaces.write().retain(|c| c != &space);
                ui.directs.write().remove(&space);
                ui.joining.write().retain(|c| c != &space);
                ui.contexts.write().remove(&space);
                ui.depot_status.write().remove(&space);
                ui.join_names.write().remove(&space);
                ui.join_status.write().remove(&space);
                drop_space_messages(ui, &space);
                ui.epochs.write().remove(&space);
                ui.members.write().remove(&space);
                ui.presence.write().remove(&space);
                ui.member_status.write().remove(&space);
                ui.feed_notices.write().remove(&space);
                ui.connections.write().remove(&space);
                ui.syncing.write().remove(&space);
                ui.applying.write().remove(&space);
                ui.version_ahead.write().remove(&space);
                // The runner ends any active call on leave; clear the local marker too.
                ui.calls.write().remove(&space);
                ui.unread.write().remove(&space);
                ui.mentions.write().remove(&space);
                ui.selected_channel.write().remove(&space);
                ui.typing.write().remove(&space);
                forget_read_markers(ui, &space);
                ui.call_participants.write().remove(&space);
                ui.call_rooms.write().remove(&space);
                ui.speaking.write().remove(&space);
                // Call-scoped per-participant pings; clear them (keyed by identity).
                ui.rtt.write().clear();
                ui.sharing.write().remove(&space);
                ui.screen_sharers.write().remove(&space);
                ui.screen_last_seen.write().remove(&space);
                ui.announced_sharers.write().remove(&space);
                ui.watching.write().remove(&space);
                ui.watch_choice.write().retain(|(s, _), _| s != &space);
                ui.share_watchers.write().remove(&space);
                screen_stopped.retain(|(c, _), _| c != &space);
                if ui.focused_share.peek().as_ref().map(|(c, _)| c) == Some(&space) {
                    ui.focused_share.set(None);
                }
                direct::refresh_routes(ui, &session).await;
                if ui.selected.peek().as_ref() == Some(&space) {
                    let next = ui.spaces.peek().first().cloned();
                    if let Some(next) = next {
                        select_space(ui, next);
                    } else {
                        ui.selected.set(None);
                    }
                }
            }
            EngineEvent::MembershipChanged { space } | EngineEvent::CommitFinalized { space } => {
                let before = ui.members.peek().get(&space).cloned().unwrap_or_default();
                refresh_epoch(ui, &session.handle, &space).await;
                refresh_members(ui, &session.handle, &space).await;
                note_relay_link_holders(ui, &space, &before);
                // Who shares a space with whom may have changed (direct.rs).
                direct::refresh_routes(ui, &session).await;
            }
            EngineEvent::CommitRejected { space, .. } => {
                // Rollback != intent: the engine never auto-retries. We just
                // reflect the new epoch; re-originating is a deliberate user act.
                tracing::info!(?space, "a local commit lost its epoch");
                refresh_epoch(ui, &session.handle, &space).await;
            }
            EngineEvent::GapDetected { space } => {
                // The engine already asked for the missing ops (D4).
                tracing::debug!(?space, "missing ops detected; catching up");
            }
            EngineEvent::BehindDetected {
                space,
                target_epoch,
            } => {
                // We missed a commit and are catching up; the runner is already
                // pulling the gap over the direct space. Reflect the epoch once we
                // recover (the catch-up's MembershipChanged refreshes it too).
                tracing::info!(?space, target_epoch, "behind detected; catching up");
                refresh_epoch(ui, &session.handle, &space).await;
            }
            EngineEvent::ProfileUpdated { identity, .. } => {
                // Meeting an account can settle a verified mark another of our
                // devices made (R17).
                settings_sync::reapply_verified(ui, &session.handle, &identity).await;
                // Our account's profile, changed on another of our devices (R19).
                if identity == session.me {
                    own_profile::follow(ui, &session.handle, &session.me, &session.username).await;
                }
                // Rebuild the full display-only view (which folds in any held avatar
                // bytes) rather than trust the event's text fields alone, so a
                // name/colour edit never drops a previously-rendered avatar.
                refresh_profile_view(ui, &session.handle, &identity).await;
                clear_card_fetching(ui, &identity);
            }
            // Avatar bytes for a profile are now available locally: rebuild the view
            // so the held bytes render (and the open card swaps its spinner for the
            // image in place).
            EngineEvent::AvatarUpdated { identity, .. } => {
                refresh_profile_view(ui, &session.handle, &identity).await;
                clear_card_fetching(ui, &identity);
            }
            // File bytes are now available locally (auto-fetched on receipt, or a
            // click-to-fetch completed): load them so the attachment renders in place.
            EngineEvent::FileAvailable { hash } => {
                refresh_file_held(ui, &session.handle, hash).await;
            }
            // Download progress for a file we do not hold yet (#24; auto-fetch on receipt
            // or a click-to-fetch). Drives the attachment's progress bar.
            EngineEvent::FileProgress {
                hash,
                received,
                total,
            } => {
                if !ui.files_held.peek().contains(&hash) {
                    ui.file_state
                        .write()
                        .insert(hash, FileFetchState::Fetching { received, total });
                }
            }
            // A file fetch failed (sender offline / timed out): drop the "downloading"
            // state to a "couldn't download · try again" affordance.
            EngineEvent::FileUnavailable { hash, reason } => {
                tracing::debug!(%reason, "file fetch failed");
                ui.file_state.write().insert(hash, FileFetchState::Failed);
            }
            // Soft: an out-of-band refresh could not be fulfilled (offline/unknown
            // peer). Keep the cached view; the card shows a subtle "couldn't refresh".
            EngineEvent::ProfileRefreshFailed { identity, reason } => {
                tracing::debug!(?identity, %reason, "profile refresh failed");
                if let Some(card) = ui.profile_card.write().as_mut() {
                    if card.identity == identity {
                        card.fetching = false;
                        card.refresh_failed = true;
                    }
                }
            }
            EngineEvent::ConnectionChanged { space, connected } => {
                ui.connections.write().insert(space, connected);
            }
            // The space's epoch went in/out of flux (a membership commit propagating,
            // or we are catching up). Toggle the composer's non-blocking "Syncing…"
            // indicator. Flip-only from the engine, so this writes at most once per flip.
            EngineEvent::SyncStateChanged {
                space,
                syncing,
                own_change,
            } => {
                if own_change {
                    ui.applying.write().insert(space.clone());
                } else {
                    ui.applying.write().remove(&space);
                }
                if ui.selected.peek().as_ref() == Some(&space) {
                    let text = match (syncing, own_change) {
                        (true, true) => "Applying your change",
                        (true, false) => "Syncing",
                        (false, _) => "Up to date",
                    };
                    a11y::announce(ui, a11y::Announcement::polite(text).grouped("sync changes"));
                }
                if syncing {
                    ui.syncing.write().insert(space);
                } else {
                    ui.syncing.write().remove(&space);
                }
            }
            // A peer on this space is on a NEWER wire-protocol version (Compat-M3,
            // #93). Mark the space so the composer shows a non-blocking, dismissible
            // "update" banner. Flip-only from the engine, so this writes at most once
            // per newly-detected ahead peer.
            EngineEvent::PeerVersionAhead {
                space,
                identity,
                peer_protocol,
            } => {
                tracing::info!(
                    ?space,
                    ?identity,
                    peer_protocol,
                    "a peer is on a newer wire-protocol version"
                );
                ui.version_ahead.write().insert(space);
            }
            EngineEvent::PresenceChanged {
                space,
                identity,
                online,
            } => {
                // Someone who went offline is not sharing any more (their goodbye
                // may not have said so).
                if !online
                    && ui
                        .announced_sharers
                        .peek()
                        .get(&space)
                        .is_some_and(|s| s.contains(&identity))
                {
                    watching::on_share_changed(ui, &space, &identity, false);
                }
                // A peer that drops offline can no longer be in a call (it may have
                // crashed without sending a Leave): the call list is recomputed below,
                // from the log and presence.
                if !online {
                    // An offline peer can no longer be screen-sharing either — hide its
                    // <video> immediately rather than wait for the idle prune.
                    {
                        let mut seen = ui.screen_last_seen.write();
                        for senders in seen.values_mut() {
                            senders.remove(&identity);
                        }
                        seen.retain(|_, senders| !senders.is_empty());
                    }
                    let mut sharers = ui.screen_sharers.write();
                    for senders in sharers.values_mut() {
                        senders.remove(&identity);
                    }
                    sharers.retain(|_, senders| !senders.is_empty());
                }
                ui.presence
                    .write()
                    .entry(space.clone())
                    .or_default()
                    .insert(identity, online);
                refresh_call_participants(ui, &space, None);
            }
            // A member changed their MANUAL status overlay (Active/Away/Dnd + custom),
            // from the engine's flip-only StatusChanged. Record it per (space, member);
            // the members sidebar combines it with presence (offline wins) to colour the
            // dot and show the custom line. RETAINED across an offline blip — the combine
            // logic hides it while offline — and dropped only on ChannelLeft.
            EngineEvent::StatusChanged {
                space,
                identity,
                state,
                custom,
            } => {
                ui.member_status
                    .write()
                    .entry(space)
                    .or_default()
                    .insert(identity, StatusView { state, custom });
            }
            // A member started/stopped sharing their screen (#85a; ours too, from the
            // runner's own send). On STOP, drop their <video> tile now instead of waiting
            // for the idle prune, and hold back any straggler frame for a short grace. A
            // START only lifts that grace: the tile itself still appears on the first frame.
            // The runner ended OUR share itself (the shared window was closed): flip the
            // Share button back and say why. The viewers were already told.
            EngineEvent::HistoryShared { space, from, count } => {
                // The admitter's state bundle landed after we joined: its messages are
                // already in the history the held `SpaceJoined` reloads. Say who vouched
                // for that history (its authors did not sign it).
                let who = ui
                    .profiles
                    .read()
                    .get(&from)
                    .map(|p| p.display_name.clone())
                    .unwrap_or_else(|| profile::short_label(&from));
                tracing::info!(?space, count, "applied a history bundle from {who}");
                if count > 0 {
                    show_notice(
                        ui,
                        format!("Earlier messages and channels were shared with you by {who}."),
                    );
                }
            }
            EngineEvent::ScreenShareEnded { space } => {
                ui.sharing.write().remove(&space);
                if ui.focused_share.peek().as_ref().map(|(c, _)| c) == Some(&space) {
                    ui.focused_share.set(None);
                }
                show_notice(
                    ui,
                    "Screen share ended: the shared window was closed.".to_string(),
                );
            }
            EngineEvent::CallMovedToAnotherDevice { space } => {
                helpers::clear_call_ui(ui, &space);
                show_notice(
                    ui,
                    "This call moved to another of your devices: it joined a call there."
                        .to_string(),
                );
            }
            EngineEvent::MembershipChangeTooLarge { what, len, .. } => {
                show_notice(
                    ui,
                    format!(
                        "Couldn't add someone to this space: it has too many members for \
                         one membership change (the {what} would be {} KB). Nobody was added.",
                        len / 1024
                    ),
                );
            }
            EngineEvent::RevokedDevicesNotRemoved { devices, .. } => {
                show_notice(
                    ui,
                    format!(
                        "Security warning: {devices} signed-out or departed device(s) could not \
                         be removed from this space because it has too many members for one \
                         change. Until they are removed they can still read new messages. \
                         Harmony will keep retrying."
                    ),
                );
            }
            EngineEvent::ScreenShareChanged {
                space,
                identity,
                sharing,
            } => {
                // Watch it (or offer to) per the auto setting; forget a pick on stop.
                watching::on_share_changed(ui, &space, &identity, sharing);
                if identity != session.me && ui.calls.peek().contains(&space) {
                    let name = spoken_name(ui, &identity);
                    let text = if sharing {
                        format!("{name} started sharing their screen")
                    } else {
                        format!("{name} stopped sharing their screen")
                    };
                    a11y::announce(ui, a11y::Announcement::polite(text));
                }
                if sharing {
                    screen_stopped.remove(&(space, identity));
                } else {
                    {
                        let mut seen = ui.screen_last_seen.write();
                        if let Some(senders) = seen.get_mut(&space) {
                            senders.remove(&identity);
                            if senders.is_empty() {
                                seen.remove(&space);
                            }
                        }
                    }
                    let shown = ui
                        .screen_sharers
                        .peek()
                        .get(&space)
                        .is_some_and(|s| s.contains(&identity));
                    if shown {
                        let mut sharers = ui.screen_sharers.write();
                        if let Some(senders) = sharers.get_mut(&space) {
                            senders.remove(&identity);
                            if senders.is_empty() {
                                sharers.remove(&space);
                            }
                        }
                    }
                    screen_stopped.insert((space, identity), screen::now_ms());
                }
            }
            // A call participant started/stopped talking (runner-side debounced VAD).
            // Drives the call view's speaking ring; purely local (never propagated).
            EngineEvent::SpeakingChanged {
                space,
                identity,
                speaking,
            } => {
                let mut map = ui.speaking.write();
                if speaking {
                    map.entry(space).or_default().insert(identity);
                } else if let Some(set) = map.get_mut(&space) {
                    set.remove(&identity);
                    if set.is_empty() {
                        map.remove(&space);
                    }
                }
            }
            // A periodic per-participant ping for an active call: the runner reads it off
            // the media connection's RTT (free, no extra traffic) and re-emits it ~every
            // 2 s. Call-scoped + purely local — upsert the latest estimate; the whole map
            // is cleared on end_call / leave.
            // Consumed by the runner (who watches our share); never forwarded.
            // Consumed by the runner (watchers, media reach); never forwarded.
            EngineEvent::WatchBeat { .. } | EngineEvent::MediaReach { .. } => {}
            // Who watches OUR share (the sharer's own tile shows how many).
            EngineEvent::ShareWatchers { space, watchers } => {
                if watchers.is_empty() {
                    ui.share_watchers.write().remove(&space);
                } else {
                    ui.share_watchers.write().insert(space, watchers);
                }
            }
            EngineEvent::PeerRtt {
                identity, rtt_ms, ..
            } => {
                ui.rtt.write().insert(identity, rtt_ms);
            }
            EngineEvent::Dropped { space, reason } => {
                tracing::warn!(?space, %reason, "engine dropped a frame");
            }
            // Media-plane frames/losses: the engine media lane decrypts and surfaces
            // these, but there is NO codec / playback / call UI yet (DEFERRED.md
            // #43/#57). Log at trace so the plumbing is observable; rendering arrives
            // with the capture/codec shell.
            EngineEvent::MediaFrame {
                space,
                track,
                frame_seq,
                ..
            } => {
                tracing::trace!(?space, ?track, frame_seq, "media frame (no playback yet)");
            }
            EngineEvent::MediaLoss {
                space,
                track,
                missing_seq,
                ..
            } => {
                tracing::trace!(?space, ?track, missing_seq, "media loss (no PLC yet)");
            }
            // An inbound SCREEN-share segment (milestone screen-share): stash the fMP4
            // bytes in the store (the webview fetches them over the custom protocol) and
            // nudge the JS Media Source manager to fetch + append for this sender. Mark the
            // sender actively sharing so its <video> tile shows (idle-pruned when frames
            // stop). The bytes never travel through the eval space.
            EngineEvent::ScreenFrame {
                space,
                sender,
                data,
                ..
            } => {
                // A straggler frame just after this sender's explicit stop: ignore it so
                // the tile does not reappear (#85a). Past the grace, forget the stop.
                let key = (space.clone(), sender.clone());
                let now = screen::now_ms();
                if let Some(&stopped_at) = screen_stopped.get(&key) {
                    if screen::frame_within_stop_grace(Some(stopped_at), now) {
                        continue;
                    }
                    screen_stopped.remove(&key);
                }
                let is_self = sender == session.me;
                // A share we do not watch (any more): its in-flight frames are ignored.
                if !is_self && !watching::is_watching(ui, &space, &sender) {
                    continue;
                }
                let len = data.len();
                let id = screen.push(data);
                let hex = profile::identity_hex(&sender);
                // Diagnostic (throttled): confirm screen frames arrive at the GUI + we push
                // them to the webview. First frame + every 60th. Visible by default.
                static SCREEN_SEEN: std::sync::atomic::AtomicU64 =
                    std::sync::atomic::AtomicU64::new(0);
                let n = SCREEN_SEEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if n == 0 || n.is_multiple_of(60) {
                    tracing::info!(frame = n, is_self, bytes = len, %hex, "screen frame -> webview");
                }
                // Refresh the (non-rendered) last-seen timestamp every frame; add to the
                // rendered SET only on the FIRST frame from this sender (so steady frames
                // don't re-render the call view and churn the <video>).
                ui.screen_last_seen
                    .write()
                    .entry(space.clone())
                    .or_default()
                    .insert(sender.clone(), screen::now_ms());
                let already = ui
                    .screen_sharers
                    .peek()
                    .get(&space)
                    .is_some_and(|s| s.contains(&sender));
                if !already {
                    ui.screen_sharers
                        .write()
                        .entry(space)
                        .or_default()
                        .insert(sender);
                }
                let js = format!("window.harmonyScreen&&window.harmonyScreen.push('{hex}',{id})");
                // Await INLINE (do NOT `spawn`): the pump processes events in order, and
                // awaiting here keeps the per-frame pushes ORDERED into the webview. Spawning
                // each push as its own task let them race — frames hit the SourceBuffer out of
                // order, which is what made playback jump/backtrack. The eval is tiny + fast.
                let _ = document::eval(&js).await;
            }
            // `Warning` is the engine's NON-FATAL anomaly space (un-joined frame,
            // stale commit, undecryptable replay) — expected churn during join /
            // warmup. Log at debug so it does not alarm; visible via RUST_LOG.
            EngineEvent::Warning(warning) => tracing::debug!(%warning, "engine warning"),
            // Identity v2: a peer's (or our own) account record changed. Re-read
            // our device list; a revocation's frames are already dropped engine-side.
            EngineEvent::AccountChanged {
                identity,
                rotated,
                revoked,
            } => {
                if identity == session.me {
                    *ui.devices_rev.write() += 1;
                } else {
                    // R7: say so in the feed of every space they share with us. A
                    // newly certified device is routine and gets no line.
                    if rotated {
                        // R11: a rotation is how a thief with someone's recovery
                        // phrase takes the account over (a fork only shows if the
                        // owner rotates too), so a verified mark does not survive
                        // it: ask the person again, like a changed safety number.
                        if verify::is_verified_now(ui, &identity) {
                            verify::set_verified(ui, &identity, false);
                            push_member_notice(ui, &identity, NoticeKind::VerifiedKeyChanged);
                        } else {
                            push_member_notice(ui, &identity, NoticeKind::KeyChanged);
                        }
                    }
                    if rotated {
                        settings_sync::reapply_verified(ui, &session.handle, &identity).await;
                    }
                    if !revoked.is_empty() {
                        push_member_notice(
                            ui,
                            &identity,
                            NoticeKind::DevicesRemoved(revoked.len()),
                        );
                    }
                }
            }
            EngineEvent::AccountForked { identity } => {
                tracing::warn!(?identity, "account fork observed");
                if identity == session.me {
                    ui.account_alert.set(Some(AccountAlert::Forked));
                } else {
                    push_member_notice(ui, &identity, NoticeKind::AccountForked);
                    // A fork means someone else may hold their phrase: the old
                    // comparison no longer proves who is behind the account (R11).
                    // A fork keeps the root sequence, so the mark is written off
                    // for the person's other devices too (R17).
                    settings_sync::publish_verified(ui, identity.clone(), None);
                    verify::set_verified(ui, &identity, false);
                }
            }
            EngineEvent::DeviceSignedOut => ui.account_alert.set(Some(AccountAlert::SignedOut)),
            // Another of our devices left a space: the runner leaves it here too and
            // the resulting `SpaceLeft` clears the UI.
            EngineEvent::AccountLeftSpace(_) | EngineEvent::RemovedFromSpace { .. } => {}
            // Direct conversations (docs/direct-messages.md): not shown yet; the
            // interface comes in its own change.
            EngineEvent::DirectChanged(summary) => {
                direct::on_changed(ui, &session, summary).await;
            }
            EngineEvent::DirectRemoved { conversation } => {
                direct::on_removed(ui, &conversation);
            }
            EngineEvent::DirectWaiting { message, .. } => {
                // No shared space right now: the message waits on this device.
                ui.send_status.write().insert(message, SendStatus::Waiting);
            }
        }
    }
}

// ============================================================================
// Onboarding / unlock gate
// ============================================================================

/// Which onboarding / unlock screen the gate shows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GateMode {
    Create,
    Unlock,
    Recover,
    Link,
}

/// Where linking THIS (new) device to an existing account is.
#[derive(Clone, PartialEq)]
enum NewLinkPhase {
    Idle,
    Starting,
    /// Showing the code, waiting for the existing device to dial.
    Code(String),
    /// Connected; the user compares numbers.
    Confirm(String),
    Receiving,
}

#[component]
fn Gate() -> Element {
    let ui = use_context::<Ui>();
    // First run iff no keystore exists yet. Computed once on mount; a successful
    // "reset account" flips it back to create mode (the keystore is gone),
    // without a process restart.
    let has_keystore = paths::keystore_path().map(|p| p.exists()).unwrap_or(false);
    let mut mode = use_signal(move || {
        if has_keystore {
            GateMode::Unlock
        } else {
            GateMode::Create
        }
    });
    let mut username = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut phrase_input = use_signal(String::new);
    let mut stay = use_signal(|| true);
    let mut error = use_signal(String::new);
    let mut busy = use_signal(|| false);
    // A new/recovered account's phrase, shown once before entering the app.
    let mut pending: Signal<Option<(Session, String)>> = use_signal(|| None);
    let mut link_phase = use_signal(|| NewLinkPhase::Idle);
    let mut link_confirm: Signal<Option<tokio::sync::oneshot::Sender<bool>>> = use_signal(|| None);

    // "Reset account" confirmation flow (local to the gate). The destructive wipe
    // is gated behind typing DELETE, mirroring the typed-confirmation pattern.
    let mut show_reset = use_signal(|| false);
    let mut confirm_text = use_signal(String::new);
    let mut reset_error = use_signal(String::new);
    let mut resetting = use_signal(|| false);

    let session_inputs = move || {
        let s = ui.settings.peek();
        (
            s.ttl_ms,
            DeviceSelection {
                input: s.input_device.clone(),
                output: s.output_device.clone(),
            },
        )
    };

    // Finish a build: show the recovery phrase first when there is one.
    let mut finish = move |result: Result<(Session, Option<String>), String>| match result {
        Ok((session, Some(words))) => pending.set(Some((session, words))),
        Ok((session, None)) => ui.session.clone().set(Some(session)),
        Err(message) => {
            error.set(message);
            busy.set(false);
        }
    };

    // "Stay signed in": try the OS keychain once on mount.
    use_hook(move || {
        if !has_keystore {
            return;
        }
        let Some(path) = paths::keystore_path() else {
            return;
        };
        busy.set(true);
        spawn(async move {
            let unlocked = tokio::task::spawn_blocking(move || {
                Keystore::open(&path)
                    .and_then(|locked| locked.unlock_with_keychain(&account::OsSecretStore))
            })
            .await;
            match unlocked {
                Ok(Ok(Some(keystore))) => {
                    let (ttl_ms, devices) = session_inputs();
                    let result =
                        build_session(BuildKind::Ready(Box::new(keystore)), ttl_ms, devices).await;
                    finish(result);
                }
                Ok(Err(e)) => {
                    tracing::warn!("keychain unlock failed: {e}");
                    busy.set(false);
                }
                _ => busy.set(false),
            }
        });
    });

    let submit = use_callback(move |_: ()| {
        if busy() {
            return;
        }
        let current = *mode.peek();
        let password_value = password.peek().clone();
        if password_value.is_empty() {
            error.set("Enter a password".to_string());
            return;
        }
        let username_value = username.peek().trim().to_string();
        if matches!(current, GateMode::Create | GateMode::Recover) && username_value.is_empty() {
            error.set("Choose a username".to_string());
            return;
        }
        let phrase_value = phrase_input.peek().trim().to_string();
        if current == GateMode::Recover && phrase_value.is_empty() {
            error.set("Enter your recovery phrase".to_string());
            return;
        }
        let Some(path) = paths::keystore_path() else {
            error.set("No data directory available on this platform".to_string());
            return;
        };
        let stay_value = *stay.peek();
        let (ttl_ms, device_selection) = session_inputs();
        error.set(String::new());
        busy.set(true);

        if current == GateMode::Link {
            link_phase.set(NewLinkPhase::Starting);
            spawn(async move {
                let result = link_this_device(
                    path,
                    password_value,
                    stay_value,
                    link_phase,
                    link_confirm,
                    ui,
                )
                .await;
                match result {
                    Ok(kind) => finish(build_session(kind, ttl_ms, device_selection).await),
                    Err(message) => {
                        link_phase.set(NewLinkPhase::Idle);
                        finish(Err(message));
                    }
                }
            });
            return;
        }

        spawn(async move {
            let kind = match current {
                GateMode::Create => BuildKind::Create {
                    path,
                    username: username_value,
                    password: password_value,
                    stay: stay_value,
                },
                GateMode::Recover => BuildKind::Recover {
                    path,
                    username: username_value,
                    password: password_value,
                    phrase: phrase_value,
                    stay: stay_value,
                },
                GateMode::Unlock | GateMode::Link => BuildKind::Unlock {
                    path,
                    password: password_value,
                    stay: stay_value,
                },
            };
            finish(build_session(kind, ttl_ms, device_selection).await);
        });
    });

    // Wipe ALL local data, then return the gate to first-run create mode and reset
    // in-memory state to match the now-empty disk. Requires the typed "DELETE"
    // confirmation; a no-op while already running.
    let do_reset = use_callback(move |_: ()| {
        if resetting() {
            return;
        }
        if confirm_text.peek().trim() != "DELETE" {
            reset_error.set("Type DELETE to confirm.".to_string());
            return;
        }
        reset_error.set(String::new());
        resetting.set(true);
        spawn(async move {
            // Forget "stay signed in" before the keystore (and its factor ids) is gone.
            if let Some(path) = paths::keystore_path() {
                if let Ok(locked) = Keystore::open(&path) {
                    let _ = locked.forget_keychain(&account::OsSecretStore);
                }
            }
            match wipe_data_dir().await {
                Ok(()) => {
                    // The disk is empty now — drop the in-memory settings/CSS so the
                    // UI matches it, and flip the gate back to create mode.
                    ui.settings.clone().set(Settings::default());
                    ui.custom_css.clone().set(String::new());
                    mode.set(GateMode::Create);
                    username.set(String::new());
                    password.set(String::new());
                    error.set(String::new());
                    confirm_text.set(String::new());
                    show_reset.set(false);
                    resetting.set(false);
                }
                Err(message) => {
                    reset_error.set(message);
                    resetting.set(false);
                }
            }
        });
    });

    if let Some((session, words)) = pending.read().clone() {
        return rsx! {
            div { class: "gate",
                div { class: "gate-card",
                    h1 { class: "gate-wordmark mono", "harmony" }
                    p { class: "gate-sub", "Write down your recovery phrase." }
                    p { class: "settings-hint",
                        "These 24 words are the only way back into your account if you lose every device. Keep them somewhere safe and private. Harmony does not store them and cannot show them again."
                    }
                    div { class: "recovery-phrase mono", "{words}" }
                    button {
                        class: "btn-accent",
                        onclick: move |_| {
                            pending.set(None);
                            ui.session.clone().set(Some(session.clone()));
                        },
                        "I wrote it down"
                    }
                }
            }
        };
    }

    let current = mode();
    let phase = link_phase.read().clone();
    let (sub, action) = match current {
        GateMode::Create => ("Create your account.", "Create account"),
        GateMode::Unlock => ("Welcome back. Unlock to continue.", "Unlock"),
        GateMode::Recover => (
            "Recover your account with its recovery phrase. Your other devices will be signed out.",
            "Recover account",
        ),
        GateMode::Link => (
            "Link this device to an account you use on another device.",
            "Show link code",
        ),
    };
    let mut switch = move |to: GateMode| {
        if !busy() {
            error.set(String::new());
            mode.set(to);
        }
    };
    rsx! {
        main { class: "gate",
            div { class: "gate-card",
                h1 { class: "gate-wordmark mono", "harmony" }
                p { class: "gate-sub", "{sub}" }
                match phase.clone() {
                    NewLinkPhase::Code(code) => rsx! {
                        p { class: "settings-hint",
                            "On a device that is already signed in, open Settings → Devices and paste this code. It works once and expires in 5 minutes."
                        }
                        div { class: "connstr",
                            input { r#type: "text", readonly: true, "aria-label": "Link code", value: "{code}" }
                            button {
                                class: "btn-ghost",
                                onclick: move |_| copy_to_clipboard(code.clone()),
                                "Copy"
                            }
                        }
                    },
                    NewLinkPhase::Confirm(number) => rsx! {
                        p { "Does your other device show this number?" }
                        div { class: "link-number mono", "{number}" }
                        div { class: "modal-actions",
                            button {
                                class: "btn-ghost",
                                onclick: move |_| {
                                    if let Some(tx) = link_confirm.write().take() {
                                        let _ = tx.send(false);
                                    }
                                },
                                "No, cancel"
                            }
                            button {
                                class: "btn-accent",
                                onclick: move |_| {
                                    if let Some(tx) = link_confirm.write().take() {
                                        let _ = tx.send(true);
                                    }
                                },
                                "Yes, it matches"
                            }
                        }
                    },
                    NewLinkPhase::Receiving => rsx! {
                        p { class: "settings-hint", "Receiving your account, spaces and history…" }
                    },
                    NewLinkPhase::Idle | NewLinkPhase::Starting => rsx! {
                        if matches!(current, GateMode::Create | GateMode::Recover) {
                            input {
                                r#type: "text",
                                placeholder: "username",
                                "aria-label": "Username",
                                value: "{username}",
                                autofocus: true,
                                autocomplete: "username",
                                "autocorrect": "off",
                                "autocapitalize": "off",
                                spellcheck: false,
                                oninput: move |e| username.set(e.value()),
                                onkeydown: move |e| if e.key() == Key::Enter { submit.call(()); },
                            }
                        }
                        if current == GateMode::Recover {
                            textarea {
                                class: "recovery-input mono",
                                placeholder: "recovery phrase (24 words)",
                                "aria-label": "Recovery phrase, 24 words",
                                value: "{phrase_input}",
                                autocomplete: "off",
                                // The phone keyboard must not "fix" or capitalize the words.
                                "autocorrect": "off",
                                "autocapitalize": "off",
                                spellcheck: false,
                                oninput: move |e| phrase_input.set(e.value()),
                            }
                        }
                        input {
                            r#type: "password",
                            placeholder: if current == GateMode::Unlock { "password" } else { "new password for this device" },
                            "aria-label": if current == GateMode::Unlock { "Password" } else { "New password for this device" },
                            // Lets a password manager fill it (WCAG 3.3.8: no memory test).
                            autocomplete: if current == GateMode::Unlock { "current-password" } else { "new-password" },
                            value: "{password}",
                            oninput: move |e| password.set(e.value()),
                            onkeydown: move |e| if e.key() == Key::Enter { submit.call(()); },
                        }
                        label { class: "gate-check",
                            input {
                                r#type: "checkbox",
                                checked: stay(),
                                onchange: move |e| stay.set(e.checked()),
                            }
                            "Stay signed in on this device"
                        }
                        div { class: "gate-error", role: "alert", "{error}" }
                        button {
                            class: "btn-accent",
                            disabled: busy(),
                            onclick: move |_| submit.call(()),
                            if busy() { "Working…" } else { "{action}" }
                        }
                        if !busy() {
                            div { class: "gate-links",
                                if current != GateMode::Unlock && has_keystore {
                                    button { class: "btn-link", onclick: move |_| switch(GateMode::Unlock), "Unlock" }
                                }
                                if current != GateMode::Create && !has_keystore {
                                    button { class: "btn-link", onclick: move |_| switch(GateMode::Create), "New account" }
                                }
                                if current != GateMode::Link && !has_keystore {
                                    button { class: "btn-link", onclick: move |_| switch(GateMode::Link), "Link to an existing account" }
                                }
                                if current != GateMode::Recover && !has_keystore {
                                    button { class: "btn-link", onclick: move |_| switch(GateMode::Recover), "Recover with phrase" }
                                }
                            }
                        }
                    },
                }
            }
            // Bottom-left escape hatch: wipe every trace of this account from the
            // device. Only offered when an account exists to reset (the unlock
            // screen) — it also rescues a keystore that can no longer be unlocked.
            // Hidden mid-unlock so a wipe can't race the keystore/store open.
            if has_keystore && !busy() {
                button {
                    class: "gate-reset",
                    title: "Delete all local data on this device",
                    onclick: move |_| {
                        confirm_text.set(String::new());
                        reset_error.set(String::new());
                        show_reset.set(true);
                    },
                    "Reset account"
                }
            }
        }
        if show_reset() {
            div {
                class: "modal-scrim",
                onclick: move |_| if !resetting() { show_reset.set(false); },
                div {
                    class: "modal",
                    id: "reset-dialog",
                    role: "alertdialog",
                    "aria-modal": "true",
                    "aria-labelledby": "reset-dialog-title",
                    onclick: move |e| e.stop_propagation(),
                    onkeydown: move |e| {
                        if a11y::is_escape(&e) && !resetting() {
                            show_reset.set(false);
                        }
                    },
                    a11y::FocusScope { id: "reset-dialog", kind: a11y::ScopeKind::Dialog }
                    h3 { id: "reset-dialog-title", "Reset account?" }
                    p { class: "settings-hint",
                        "This permanently deletes EVERYTHING stored on this device: your identity keystore, every space and all message history, your settings, and downloaded files. It cannot be undone and your messages cannot be recovered without a backup. Other members of your spaces are not affected."
                    }
                    input {
                        r#type: "text",
                        placeholder: "Type DELETE to confirm",
                        "aria-label": "Type DELETE to confirm",
                        value: "{confirm_text}",
                        autofocus: true,
                        autocomplete: "off",
                        "autocorrect": "off",
                        "autocapitalize": "off",
                        spellcheck: false,
                        oninput: move |e| confirm_text.set(e.value()),
                        onkeydown: move |e| if e.key() == Key::Enter { do_reset.call(()); },
                    }
                    div { class: "modal-error", role: "alert", "{reset_error}" }
                    div { class: "modal-actions",
                        button {
                            class: "btn-ghost",
                            disabled: resetting(),
                            onclick: move |_| {
                                confirm_text.set(String::new());
                                reset_error.set(String::new());
                                show_reset.set(false);
                            },
                            "Cancel"
                        }
                        button {
                            class: "btn-danger",
                            disabled: resetting() || confirm_text.read().trim() != "DELETE",
                            onclick: move |_| do_reset.call(()),
                            if resetting() {
                                "Deleting…"
                            } else {
                                "Delete everything"
                            }
                        }
                    }
                }
            }
        }
    }
}

// ============================================================================
// Main three-pane shell
// ============================================================================

/// Link THIS device to an existing account: show a code, wait for the other
/// device, let the user compare numbers, receive the account, apply the
/// transferred settings and write the keystore. Returns what
/// [`build_session`] needs.
async fn link_this_device(
    path: std::path::PathBuf,
    password: String,
    stay: bool,
    mut phase: Signal<NewLinkPhase>,
    mut confirm: Signal<Option<tokio::sync::oneshot::Sender<bool>>>,
    ui: Ui,
) -> Result<BuildKind, String> {
    use harmony_runner::link::NewDeviceLink;
    let link = NewDeviceLink::start(
        NetMode::from_env(),
        harmony_identity::default_device_label(),
    )
    .await
    .map_err(|e| e.to_string())?;
    phase.set(NewLinkPhase::Code(account::encode_link_code(&link.code())?));
    let linking = link.connected().await.map_err(|e| e.to_string())?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    confirm.set(Some(tx));
    phase.set(NewLinkPhase::Confirm(linking.confirmation()));
    if !rx.await.unwrap_or(false) {
        return Err("Linking cancelled.".to_string());
    }
    phase.set(NewLinkPhase::Receiving);
    let linked = linking.receive().await.map_err(|e| e.to_string())?;
    let (keystore, state) = tokio::task::spawn_blocking(move || linked.finish(&path, &password))
        .await
        .map_err(|e| format!("link task failed: {e}"))?
        .map_err(|e| e.to_string())?;
    // Adopt the account's settings, keeping this machine's audio devices.
    if let Ok(mut settings) = serde_json::from_slice::<Settings>(&state.settings) {
        let mut current = ui.settings;
        settings.input_device = current.peek().input_device.clone();
        settings.output_device = current.peek().output_device.clone();
        if let Some(path) = paths::settings_path() {
            if let Err(e) = settings::save(path, &settings) {
                tracing::warn!("saving linked settings failed: {e}");
            }
        }
        current.set(settings);
    }
    Ok(BuildKind::Linked {
        keystore: Box::new(keystore),
        state,
        stay,
    })
}

#[component]
fn Shell() -> Element {
    let ui = use_context::<Ui>();
    // Auto-stop the local audio self-test whenever the user leaves Settings (ANY close
    // path — this watches `show_settings` rather than a single button). The self-test is
    // a deliberate local mic->speaker echo; it must not keep running once the audio panel
    // is gone, or it leaks an echo into a call that shares the one device. Idempotent: the
    // next run sees `self_test == false` and no-ops, and it never re-triggers itself
    // (`self_test` is peeked, only `show_settings` is a dependency).
    use_effect(move || {
        let mut ui = ui;
        let open = *ui.show_settings.read();
        if !open && *ui.self_test.peek() {
            ui.self_test.set(false);
            if let Some(session) = ui.session.peek().clone() {
                spawn(async move {
                    if let Err(e) = session.handle.stop_self_test().await {
                        tracing::warn!("auto-stop self-test on settings close failed: {e}");
                    }
                });
            }
        }
    });
    let show_settings = *ui.show_settings.read();
    // Settings is now a floating popup OVER the chat (not a Feed swap), so the chat +
    // members sidebar stay mounted behind it. The members column shows whenever a
    // space is selected; the grid collapses it to zero otherwise (see `.shell`).
    let with_members = ui.selected.read().is_some();
    let dm_open = ui
        .selected
        .read()
        .clone()
        .filter(|s| ui.directs.read().contains_key(s));
    // Narrow windows (R13): drawers close once a channel is picked. Switching space
    // keeps the drawer open, so the person can pick a channel there next.
    use_effect(move || {
        let _ = ui.selected_channel.read();
        ui.nav_drawer.clone().set(false);
        ui.members_drawer.clone().set(false);
    });
    let nav_open = *ui.nav_drawer.read();
    let members_open = *ui.members_drawer.read();
    // The side lists' widths and folds (dragged, or toggled from the top bar).
    let thread_here = {
        let selected = ui.selected.read();
        ui.community
            .read()
            .thread
            .as_ref()
            .is_some_and(|(space, _)| selected.as_ref() == Some(space))
    };
    let pane_drag = use_signal(|| None::<layout::PaneDrag>);
    let pane = layout::current(ui, *pane_drag.read(), layout::PaneSide::Channels);
    let mut members_pane = layout::current(ui, *pane_drag.read(), layout::PaneSide::Members);
    // An open thread takes the members column and is never folded.
    if thread_here && members_pane == layout::PaneState::Compact {
        members_pane = layout::PaneState::Width(ui.settings.read().members_pane_width);
    }
    let shell_style = format!(
        "--pane-w: {}px; --members-w: {}px",
        pane.px(),
        members_pane.px()
    );
    let mut shell_class = String::from("shell");
    if pane == layout::PaneState::Compact {
        shell_class.push_str(" pane-compact");
    }
    if members_pane == layout::PaneState::Compact {
        shell_class.push_str(" members-compact");
    }
    if pane_drag.read().is_some() {
        shell_class.push_str(" resizing");
    }
    if with_members {
        shell_class.push_str(" with-members");
    }
    if nav_open {
        shell_class.push_str(" nav-open");
    }
    if members_open {
        shell_class.push_str(" members-open");
    }
    rsx! {
        // Keyboard users land here first: one key press skips the space rail.
        button {
            class: "skip-link",
            onclick: move |_| a11y::focus_id(COMPOSER_INPUT_ID),
            "Skip to message composer"
        }
        div {
            class: "{shell_class}",
            style: "{shell_style}",
            onkeydown: move |e| {
                if e.key() == Key::Escape && (nav_open || members_open) {
                    ui.nav_drawer.clone().set(false);
                    ui.members_drawer.clone().set(false);
                }
            },
            nav::SpaceRail {}
            nav::SidePane {}
            layout::PaneHandle { side: layout::PaneSide::Channels, drag: pane_drag }
            TopBar {}
            // Phones and narrow windows: the call's Mute and Leave under the top bar.
            nav::CallStrip {}
            Feed {}
            if with_members {
                // An open thread of the selected space takes the members column.
                if thread_here {
                    community::ThreadPanel {}
                } else if let Some(space) = dm_open.clone() {
                    direct::DirectProfile { space }
                } else {
                    Members {}
                }
                layout::PaneHandle { side: layout::PaneSide::Members, drag: pane_drag }
            }
            // Click-away layer behind an open drawer (narrow windows only).
            if nav_open || members_open {
                div {
                    class: "drawer-scrim",
                    aria_hidden: "true",
                    onclick: move |_| {
                        ui.nav_drawer.clone().set(false);
                        ui.members_drawer.clone().set(false);
                    },
                }
            }
        }
        if ui.community.read().pins {
            community::PinsPanel {}
        }
        if ui.community.read().search_open {
            community::SearchPanel {}
        }
        if let Some((space, channel)) = ui.community.read().channel_edit.clone() {
            community::ChannelEditModal { space, channel }
        }
        if let Some(space) = ui.community.read().history.clone() {
            community::HistorySharingModal { space }
        }
        if let Some(space) = ui.community.read().poll.clone() {
            community::PollModal { space }
        }
        // Non-blocking "a newer build is available" banner (#94 v0). A top overlay so it
        // never overlaps the composer's bottom-anchored peer-version banner (#93).
        if *ui.update.read() != updates::UpdateState::None {
            UpdateBanner {}
        }
        if show_settings {
            settings_ui::UserSettings {}
        }
        if ui.space_settings.read().is_some() {
            settings_ui::SpaceSettings {}
        }
        if *ui.modal.read() == Modal::AddSpace {
            AddSpaceModal {}
        }
        if *ui.modal.read() == Modal::Discover {
            discover::DiscoverModal {}
        }
        if *ui.modal.read() == Modal::NewMessage {
            direct::NewMessageModal {}
        }
        if let Some(prompt) = ui.channel_prompt.read().clone() {
            ChannelModal { prompt }
        }
        if ui.profile_card.read().is_some() {
            ProfileCardPanel {}
        }
        if ui.share_picker.read().is_some() {
            share_picker::SharePicker {}
        }
        if ui.space_menu.read().is_some() {
            SpaceMenuOverlay {}
        }
        if ui.user_menu.read().is_some() {
            UserMenuOverlay {}
        }
        if ui.msg_menu.read().is_some() {
            msg_menu::MsgMenuOverlay {}
        }
        if ui.react_picker.read().is_some() {
            ReactPickerOverlay {}
        }
        if ui.image_viewer.read().is_some() {
            ImageViewer {}
        }
        if *ui.mention_inbox.read() {
            inbox::Inbox {}
        }
        if *ui.status_popover.read() {
            StatusPopover {}
        }
        if *ui.quick_switcher.read() {
            keyboard::QuickSwitcher {}
        }
        // Exit-fullscreen control, shown over the full-window video overlay.
        if ui.fullscreen_share.read().is_some() {
            button {
                class: "screen-fullscreen-exit",
                title: "Exit fullscreen (or double-click the video)",
                onclick: move |_| exit_fullscreen(ui),
                Icon { name: IconName::X, size: 16 }
                "Exit fullscreen"
            }
        }
        if ui.invite.read().is_some() {
            space_admin::InviteModal {}
        }
        if ui.roles_modal.read().is_some() {
            roles_ui::RolesModal {}
        }
        if ui.private_prompt.read().is_some() {
            private_channels::PrivateModal {}
        }
        if ui.leave_confirm.read().is_some() {
            LeaveModal {}
        }
        if ui.notice.read().is_some() {
            Toast {}
        }
        if ui.account_alert.read().is_some() {
            account::AccountAlertOverlay {}
        }
    }
}

/// A transient bottom-centred notice (e.g. a too-large-file warning). Reads the
/// `notice` signal; clicking ✕ dismisses it (it also auto-dismisses — see
/// [`show_notice`]).
#[component]
fn Toast() -> Element {
    let ui = use_context::<Ui>();
    let Some(message) = ui.notice.read().clone() else {
        return rsx! {};
    };
    rsx! {
        // Spoken through the live region (show_notice), so the toast itself is not one.
        div { class: "toast",
            span { class: "toast-msg", "{message}" }
            button {
                class: "toast-close",
                title: "Dismiss",
                "aria-label": "Dismiss notice",
                onclick: move |_| ui.notice.clone().set(None),
                Icon { name: IconName::X, size: 16 }
            }
        }
    }
}

/// The non-blocking update banner (#94). Mirrors the peer-version banner's muted look
/// (see `.composer-version`), but is a top-anchored APP banner (a newer build is global,
/// not space-scoped) so the two never overlap. Three shapes, from [`updates::UpdateState`]:
/// a verified download offers "Restart to update"; a release this copy cannot install by
/// itself links to its page (opened in the system browser via the same [`open::that`]
/// path markdown links use); an install in progress says so. ✕ hides the banner for that
/// version until the next launch; Settings → Updates still shows it.
#[component]
fn UpdateBanner() -> Element {
    let ui = use_context::<Ui>();
    let state = ui.update.read().clone();
    let version = match &state {
        updates::UpdateState::None => return rsx! {},
        updates::UpdateState::Available { version, .. }
        | updates::UpdateState::Installing { version } => version.clone(),
        updates::UpdateState::Ready(ready) => ready.version.to_string(),
    };
    if ui.update_dismissed.read().as_deref() == Some(version.as_str())
        && !matches!(state, updates::UpdateState::Installing { .. })
    {
        return rsx! {};
    }
    rsx! {
        div { class: "update-banner", role: "status",
            span { class: "update-banner-icon", "aria-hidden": "true", Icon { name: IconName::ArrowUpCircle, size: 18 } }
            match state {
                updates::UpdateState::Ready(ready) => rsx! {
                    span { class: "update-banner-text", "Harmony {version} is ready to install." }
                    button {
                        class: "update-banner-action",
                        title: "Install the update and restart Harmony",
                        onclick: move |_| {
                            let ready = ready.clone();
                            spawn(async move { install_update(ui, ready).await });
                        },
                        "Restart to update"
                    }
                },
                updates::UpdateState::Available { url, .. } => rsx! {
                    span { class: "update-banner-text",
                        "Harmony {version} is available — "
                        button {
                            class: "update-banner-link",
                            title: "{url}",
                            onclick: move |_| {
                                // Open in the system default browser; the webview never
                                // navigates. A failure is logged, never panicked.
                                if let Err(e) = open::that(&url) {
                                    tracing::warn!("failed to open release page {url}: {e}");
                                }
                            },
                            "update"
                        }
                    }
                },
                _ => rsx! {
                    span { class: "update-banner-text", "Installing Harmony {version}…" }
                },
            }
            if !matches!(*ui.update.read(), updates::UpdateState::Installing { .. }) {
                button {
                    class: "update-banner-dismiss",
                    title: "Dismiss",
                    "aria-label": "Dismiss update notice",
                    onclick: move |_| ui.update_dismissed.clone().set(Some(version.clone())),
                    Icon { name: IconName::X, size: 16 }
                }
            }
        }
    }
}

/// The channels of the selected space, listed under it in the rail: `#general`
/// first, then the rest by creation. A row opens its channel; a member who may
/// manage channels also gets the rename, delete and settings controls and the `+`
/// that creates a channel (every member's engine enforces it; this only hides
/// controls that would be refused).
#[component]
fn ChannelRows(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let models = ui.models.read();
    let empty = harmony_model::SpaceModel::default();
    let model = models.get(&space).unwrap_or(&empty);
    let in_view = channel_in_view(&ui.selected_channel.read(), &models, &space);
    let unread = ui.unread.read();
    let mentions = ui.mentions.read();
    let unread = unread.get(&space);
    let mentions = mentions.get(&space);
    let create_space = space.clone();
    let voice_space = space.clone();
    let private_space = space.clone();
    // Who is in which voice channel's call (listed under the channel's row).
    let call_rooms = ui
        .call_participants
        .read()
        .get(&space)
        .cloned()
        .unwrap_or_default();
    // While one of this space's private channels is open, none of its own
    // channels is the one in view.
    let this_space_open = ui.selected.read().as_ref() == Some(&space);
    // Creating, renaming and deleting a channel all need Manage channels; every
    // member's engine enforces it, this only hides controls that would be refused.
    let can_manage =
        roles_ui::allowed(ui, &space, harmony_core_types::Permissions::MANAGE_CHANNELS);
    // Categories folded shut in the rail (local, per session).
    let mut collapsed_categories = use_signal(std::collections::BTreeSet::<String>::new);
    // The "+" beside the heading: which kind of channel to create.
    let mut add_open = use_signal(|| false);

    rsx! {
        div { class: "rail-channels",
            div { class: "rail-channels-head",
                h3 { class: "rail-heading", id: "rail-channels-heading", "Channels" }
                if can_manage {
                    button {
                        class: "rail-channel-add",
                        title: "Create a channel",
                        "aria-label": "Create a channel",
                        "aria-haspopup": "menu",
                        "aria-expanded": if add_open() { "true" } else { "false" },
                        onclick: move |_| add_open.set(!add_open()),
                        Icon { name: IconName::Plus, size: 16 }
                    }
                }
                if can_manage && add_open() {
                    div {
                        class: "composer-plus-scrim",
                        "aria-hidden": "true",
                        onclick: move |_| add_open.set(false),
                    }
                    div {
                        class: "context-menu channel-add-menu",
                        id: "channel-add-menu",
                        role: "menu",
                        "aria-label": "Create a channel",
                        onkeydown: move |e| {
                            if a11y::is_escape(&e) {
                                add_open.set(false);
                            }
                        },
                        a11y::FocusScope { id: "channel-add-menu", kind: a11y::ScopeKind::Menu }
                        button {
                            class: "context-menu-item",
                            role: "menuitem",
                            onclick: move |_| {
                                add_open.set(false);
                                ui.channel_prompt.clone().set(Some(ChannelPrompt {
                                    space: create_space.clone(),
                                    action: ChannelAction::Create,
                                }));
                            },
                            Icon { name: IconName::Hash, size: 18 }
                            "Text channel"
                        }
                        button {
                            class: "context-menu-item",
                            role: "menuitem",
                            onclick: move |_| {
                                add_open.set(false);
                                ui.channel_prompt.clone().set(Some(ChannelPrompt {
                                    space: voice_space.clone(),
                                    action: ChannelAction::CreateVoice,
                                }));
                            },
                            Icon { name: IconName::Volume, size: 18 }
                            "Voice channel"
                        }
                        button {
                            class: "context-menu-item",
                            role: "menuitem",
                            onclick: move |_| {
                                add_open.set(false);
                                ui.private_prompt.clone().set(Some(private_channels::PrivatePrompt {
                                    parent: private_space.clone(),
                                    channel: None,
                                }));
                            },
                            Icon { name: IconName::Lock, size: 18 }
                            "Private channel"
                        }
                    }
                }
            }
            ul { class: "rail-channel-list", "aria-labelledby": "rail-channels-heading",
            for (index, channel) in model.channels.iter().enumerate() {
                {
                    let id = channel.id;
                    // A category header before the first channel of each category
                    // (the list is grouped by category already).
                    let header = (!channel.category.is_empty()
                        && model.channels.iter().nth(index.wrapping_sub(1)).map(|p| &p.category)
                            != Some(&channel.category))
                        .then(|| channel.category.clone());
                    let collapsed = !channel.category.is_empty()
                        && collapsed_categories.read().contains(&channel.category);
                    let toggle_category = channel.category.clone();
                    // Topic, category and position need Manage channels too.
                    let can_edit = can_manage;
                    let edit_space = space.clone();
                    let is_open = this_space_open && id == in_view;
                    let unread_count = if is_open {
                        0
                    } else {
                        unread.and_then(|m| m.get(&id)).copied().unwrap_or(0)
                    };
                    let mention_count = if is_open {
                        0
                    } else {
                        mentions.and_then(|m| m.get(&id)).copied().unwrap_or(0)
                    };
                    let mut class = String::from("rail-channel");
                    if is_open {
                        class.push_str(" selected");
                    }
                    if unread_count > 0 {
                        class.push_str(" unread");
                    }
                    let open_space = space.clone();
                    let name = channel.name.clone();
                    let unread_label = if unread_count > 99 {
                        "99+".to_string()
                    } else {
                        unread_count.to_string()
                    };
                    let is_voice = channel.kind == harmony_core_types::ChannelKind::Voice;
                    // Who is in this voice channel's call, listed under its row.
                    let in_call: Vec<(String, String)> = if is_voice {
                        call_rooms
                            .iter()
                            .filter(|(_, room)| **room == id)
                            .map(|(who, _)| (short_hex(&who.0).to_string(), roles_ui::display_name(ui, who)))
                            .collect()
                    } else {
                        Vec::new()
                    };
                    let in_call_here = in_call.len();
                    let icon = if is_voice { IconName::Volume } else { IconName::Hash };
                    let mut label = a11y::channel_label(&name, mention_count, unread_count);
                    if is_voice {
                        label = format!("Voice channel {label}");
                    }
                    if in_call_here > 0 {
                        label.push_str(&format!(", {in_call_here} in the call"));
                    }
                    rsx! {
                        if let Some(name) = header {
                            li { key: "cat-{name}", class: "rail-category-item",
                                button {
                                    class: "rail-category",
                                    "aria-expanded": "{!collapsed}",
                                    onclick: move |_| {
                                        let mut set = collapsed_categories.write();
                                        if !set.remove(&toggle_category) {
                                            set.insert(toggle_category.clone());
                                        }
                                    },
                                    span { class: "rail-category-caret", "aria-hidden": "true",
                                        Icon { name: if collapsed { IconName::ChevronRight } else { IconName::ChevronDown }, size: 12 }
                                    }
                                    "{name}"
                                }
                            }
                        }
                        if !collapsed || is_open {
                        li {
                            key: "{short_hex(&id.0)}",
                            class: "{class}",
                            title: "{channel.topic}",
                            // The row's main area is a real button (keyboard + screen
                            // reader); the creator's tools sit beside it, not inside it.
                            button {
                                class: "rail-channel-open",
                                "aria-label": "{label}",
                                "aria-current": if is_open { "page" } else { "false" },
                                onclick: move |_| {
                                    select_channel(ui, open_space.clone(), id);
                                    // Discord-style: clicking a voice channel joins its
                                    // call (moving from another call). Only a click
                                    // does: opening the app on it or arrowing past it
                                    // never starts a call.
                                    if is_voice {
                                        let space = open_space.clone();
                                        spawn(async move { start_call(ui, &space, id).await });
                                    }
                                },
                            span { class: "rail-hash", "aria-hidden": "true", Icon { name: icon, size: 18 } }
                            span { class: "rail-name", title: "{name}", "{name}" }
                            // The compact (folded) list shows the name's first letters
                            // under the icon; the full name is the row's label.
                            span { class: "rail-abbr", "aria-hidden": "true", title: "{name}", "{channel_abbr(&name)}" }
                            if mention_count > 0 {
                                span {
                                    class: "rail-mention",
                                    title: "{mention_count} unread mention(s)",
                                    "@{mention_count}"
                                }
                            }
                            if unread_count > 0 {
                                span { class: "rail-unread", title: "{unread_count} unread", "{unread_label}" }
                            }
                            }
                            if can_edit {
                                button {
                                    class: "rail-channel-tool",
                                    title: "Channel settings: topic, category, position",
                                    "aria-label": "Settings for #{name}",
                                    onclick: move |e| {
                                        e.stop_propagation();
                                        let mut panels = ui.community;
                                        panels.write().channel_edit = Some((edit_space.clone(), id));
                                    },
                                    Icon { name: IconName::Settings, size: 16 }
                                }
                            }
                        }
                        // Discord-style: the people in a voice channel's call sit
                        // under its row.
                        if in_call_here > 0 {
                            li {
                                key: "{short_hex(&id.0)}-call",
                                class: "rail-voice-members-item",
                                ul {
                                    class: "rail-voice-members",
                                    "aria-label": "In the call in {name}",
                                    for (key, who) in in_call.iter() {
                                        li { key: "{key}", class: "rail-voice-member", "{who}" }
                                    }
                                }
                            }
                        }
                        }
                    }
                }
            }
            }
            private_channels::PrivateRows { parent: space.clone() }
        }
    }
}

/// The first two letters of a channel name, for the folded channel list.
fn channel_abbr(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_alphanumeric())
        .take(2)
        .collect()
}

/// The create / rename / delete channel dialog. Create and rename validate the name
/// (the same rule every peer's fold applies); delete asks for a confirmation, since a
/// deleted channel cannot be brought back. Each sends one `Content::Channel` op.
#[component]
fn ChannelModal(prompt: ChannelPrompt) -> Element {
    let ui = use_context::<Ui>();
    let initial = match &prompt.action {
        ChannelAction::Rename(_, name) => name.clone(),
        _ => String::new(),
    };
    let mut name = use_signal(move || initial);
    let mut error = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let close = move |_| ui.channel_prompt.clone().set(None);
    let deleting = matches!(prompt.action, ChannelAction::Delete(..));
    let (title, button_label) = match &prompt.action {
        ChannelAction::Create => ("Create a text channel".to_string(), "Create"),
        ChannelAction::CreateVoice => ("Create a voice channel".to_string(), "Create"),
        ChannelAction::Rename(_, old) => (format!("Rename #{old}"), "Rename"),
        ChannelAction::Delete(_, old) => (format!("Delete #{old}?"), "Delete"),
    };
    let action = prompt.action.clone();
    let space = prompt.space.clone();

    let submit = use_callback(move |_: ()| {
        if busy() {
            return;
        }
        let change = match &action {
            ChannelAction::Delete(target, _) => ChannelChange::Delete { target: *target },
            ChannelAction::Create | ChannelAction::CreateVoice | ChannelAction::Rename(..) => {
                let valid = match harmony_core_types::validate_channel_name(&name.peek()) {
                    Ok(valid) => valid,
                    Err(e) => {
                        error.set(format!("{e}"));
                        return;
                    }
                };
                match &action {
                    ChannelAction::Rename(target, _) => ChannelChange::Rename {
                        target: *target,
                        name: valid,
                    },
                    ChannelAction::CreateVoice => ChannelChange::CreateVoice { name: valid },
                    _ => ChannelChange::Create { name: valid },
                }
            }
        };
        let Some(session) = ui.session.peek().clone() else {
            return;
        };
        busy.set(true);
        let space = space.clone();
        let creating = matches!(action, ChannelAction::Create | ChannelAction::CreateVoice);
        let mut ui = ui;
        spawn(async move {
            match session
                .handle
                .send_op(space.clone(), Content::Channel(change), None)
                .await
            {
                Ok(id) => {
                    ui.channel_prompt.set(None);
                    // A new channel opens at once (its id is the op's id).
                    if let Some(id) = id.filter(|_| creating) {
                        select_channel(ui, space, ChannelId::created_by(&id));
                    }
                }
                Err(e) => {
                    error.set(format!("{e}"));
                    busy.set(false);
                }
            }
        });
    });

    rsx! {
        div { class: "modal-scrim", onclick: close,
            div {
                class: "modal",
                id: "channel-dialog",
                role: "dialog",
                "aria-modal": "true",
                "aria-labelledby": "channel-dialog-title",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if a11y::is_escape(&e) {
                        ui.channel_prompt.clone().set(None);
                    }
                },
                a11y::FocusScope { id: "channel-dialog", kind: a11y::ScopeKind::Dialog }
                h3 { id: "channel-dialog-title", "{title}" }
                if deleting {
                    div { class: "settings-hint",
                        "The channel and its messages disappear for everyone. This cannot be undone."
                    }
                } else {
                    input {
                        r#type: "text",
                        placeholder: "channel name (e.g. design)",
                        "aria-label": "Channel name",
                        value: "{name}",
                        maxlength: "{harmony_core_types::MAX_CHANNEL_NAME_CHARS}",
                        autofocus: true,
                        autocomplete: "off",
                        "autocorrect": "off",
                        "autocapitalize": "off",
                        spellcheck: false,
                        oninput: move |e| name.set(e.value()),
                        onkeydown: move |e| {
                            if e.key() == Key::Enter {
                                submit.call(());
                            }
                        },
                    }
                }
                if !error.read().is_empty() {
                    div { class: "modal-error", role: "alert", "{error}" }
                }
                div { class: "modal-actions",
                    button { class: "btn-ghost", onclick: close, "Cancel" }
                    button {
                        class: if deleting { "btn-danger" } else { "btn-accent" },
                        disabled: busy(),
                        onclick: move |_| submit.call(()),
                        "{button_label}"
                    }
                }
            }
        }
    }
}

#[component]
fn TopBar() -> Element {
    let ui = use_context::<Ui>();
    let selected = ui.selected.read().clone();
    let selected_for_pins = selected.is_some();
    // Total unread mentions across all spaces (#89) — the bell badge. Mirrors the
    // per-space rail badge: it counts mentions above each space's last-read marker.
    let total_mentions: u32 = ui
        .mentions
        .read()
        .values()
        .flat_map(|per_channel| per_channel.values())
        .fold(0u32, |sum, n| sum.saturating_add(*n));
    // Direct messages count like mentions (each is addressed to us), and so does a
    // request waiting for an answer: on a phone the bell and the menu button are
    // the only places that can say so while the rail is folded away.
    let dm_badge = direct::rail_badge(&ui.directs.read(), &ui.unread.read());
    let total_mentions = total_mentions.saturating_add(dm_badge);
    let mention_label = if total_mentions > 99 {
        "99+".to_string()
    } else {
        total_mentions.to_string()
    };
    let dm_badge_label = if dm_badge > 99 {
        "99+".to_string()
    } else {
        dm_badge.to_string()
    };
    // Phones (≤ 559 px): the search field folds into a button and, opened, takes the
    // whole bar.
    let mut searching = use_signal(|| false);
    // Phones (≤ 559 px): members, pins, the inbox and "about this space" fold into
    // one "More" menu, so the bar keeps only search and that button on the right.
    let mut more_open = use_signal(|| false);
    let popover_open = *ui.status_popover.read();
    let nav_open = *ui.nav_drawer.read();
    let members_open = *ui.members_drawer.read();
    let has_space = selected.is_some();
    let pane_compact = ui.settings.read().channel_pane_compact;
    let members_compact = ui.settings.read().members_pane_compact;
    // A direct conversation shows the person instead of a channel and its calls.
    let dm_open = selected
        .as_ref()
        .filter(|s| ui.directs.read().contains_key(*s))
        .cloned();
    // In a conversation the narrow-window "members" button opens the person instead.
    let dm_person = dm_open
        .as_ref()
        .and_then(|s| direct::summary(ui, s))
        .map(|d| direct::title(ui, &d));
    let menu_label = if dm_badge > 0 {
        format!("Channels and spaces, {dm_badge} new in direct messages")
    } else {
        "Channels and spaces".to_string()
    };
    let searching_now = searching() && selected_for_pins;

    rsx! {
        header { class: if searching_now { "topbar searching" } else { "topbar" },
            // Narrow windows (R13): opens the channel list (CSS hides it otherwise).
            // It carries the Direct messages badge, which sits in the folded rail.
            button {
                class: "topbar-menu",
                title: "Channels and spaces",
                aria_label: "{menu_label}",
                aria_expanded: "{nav_open}",
                onclick: move |_| {
                    ui.members_drawer.clone().set(false);
                    ui.nav_drawer.clone().set(!nav_open);
                },
                Icon { name: IconName::Menu, size: 20 }
                if dm_badge > 0 {
                    span { class: "topbar-menu-badge", aria_hidden: "true", "{dm_badge_label}" }
                }
            }
            // Wide windows: fold the channel list to icons (or unfold it).
            button {
                class: "topbar-fold topbar-fold-channels",
                title: if pane_compact { "Show channel names" } else { "Compact channel list" },
                aria_label: "Compact channel list",
                aria_pressed: "{pane_compact}",
                onclick: move |_| layout::toggle_compact(ui, layout::PaneSide::Channels),
                Icon { name: IconName::PanelLeft, size: 20 }
            }
            if let Some(space) = dm_open {
                direct::DirectTitle { space }
            } else if let Some(space) = selected {
                {
                    // R1: the channel and space in words, and at most ONE status chip,
                    // shown only when something is not normal. Protocol detail (the
                    // epoch) moved into the space-info popover.
                    let channel = channel_name_in_view(ui, &space);
                    let channel_icon = if is_voice_channel(ui, &space, &channel_in_view_now(ui, &space)) {
                        IconName::Volume
                    } else {
                        IconName::Hash
                    };
                    let inputs = status_inputs(ui, &space);
                    let state = status::space_status(inputs);
                    let space_name = space_label(ui, &space);
                    let topic = {
                        let in_view = channel_in_view_now(ui, &space);
                        ui.models
                            .read()
                            .get(&space)
                            .and_then(|m| m.channels.get(&in_view).map(|c| c.topic.clone()))
                            .unwrap_or_default()
                    };
                    rsx! {
                        // The open channel is the page's main heading.
                        h1 { class: "topbar-title",
                            span { class: "topbar-channel",
                                Icon { name: channel_icon, size: 20 }
                                span { class: "sr-only", "#" }
                                span { class: "topbar-name", "{channel}" }
                            }
                            span { class: "sr-only", " in " }
                            span { class: "topbar-space", "{space_name}" }
                        }
                        if !topic.is_empty() {
                            span { class: "topbar-topic", title: "{topic}", "{topic}" }
                        }
                        if let Some(state) = state {
                            button {
                                // "Only you are here" is not news on a phone's
                                // narrow bar: CSS hides it there (it stays in
                                // More → About this space, with its Invite button).
                                class: if state == status::SpaceStatus::Alone { "status-chip alone {tone_class(state.tone())}" } else { "status-chip {tone_class(state.tone())}" },
                                title: "{state.detail(inputs.relay)}",
                                aria_expanded: "{popover_open}",
                                onclick: move |_| ui.status_popover.clone().set(!popover_open),
                                span { class: "status-chip-dot", aria_hidden: "true" }
                                "{state.label()}"
                            }
                        }
                        button {
                            class: "topbar-info",
                            title: "About this space",
                            aria_label: "About this space",
                            aria_expanded: "{popover_open}",
                            onclick: move |_| ui.status_popover.clone().set(!popover_open),
                            Icon { name: IconName::Info, size: 18 }
                        }
                        div { class: "topbar-spacer" }
                        // In a call, its controls live in the side pane's call panel
                        // (R10), which stays visible in every space.
                        if !ui.calls.read().contains(&space) {
                            CallControls { space }
                        } else {
                            // In a call in ANOTHER channel of this space: offer to
                            // move to this channel's call.
                            MoveCallHere { space }
                        }
                    }
                }
            } else {
                div { class: "topbar-spacer" }
            }
            // Narrow windows (R13): opens the members drawer (CSS hides it otherwise).
            if has_space {
                if let Some(person) = dm_person.clone() {
                    button {
                        class: "topbar-members",
                        title: "About {person}",
                        aria_label: "About {person}",
                        aria_expanded: "{members_open}",
                        onclick: move |_| {
                            ui.nav_drawer.clone().set(false);
                            ui.members_drawer.clone().set(!members_open);
                        },
                        Icon { name: IconName::User, size: 20 }
                    }
                } else {
                    button {
                        class: "topbar-members",
                        title: "Members",
                        aria_label: "Members",
                        aria_expanded: "{members_open}",
                        onclick: move |_| {
                            ui.nav_drawer.clone().set(false);
                            ui.members_drawer.clone().set(!members_open);
                        },
                        Icon { name: IconName::Users, size: 20 }
                    }
                }
            }
            // Search the selected space (community search, with filters), then the
            // channel's pins.
            if selected_for_pins {
                // Phones only (CSS): the search field folds into this button.
                button {
                    class: "topbar-search-toggle",
                    title: if searching_now { "Close search" } else { "Search" },
                    aria_label: if searching_now { "Close search" } else { "Search" },
                    aria_expanded: "{searching_now}",
                    onclick: move |_| {
                        let open = !searching_now;
                        searching.set(open);
                        if open {
                            // After the re-render shows the field (hidden until then).
                            spawn(async move {
                                let js = format!(
                                    "setTimeout(() => {{ {} }}, 30);",
                                    a11y::focus_js(community::SEARCH_INPUT_ID)
                                );
                                let _ = document::eval(&js).await;
                            });
                        } else {
                            let mut panels = ui.community;
                            let mut p = panels.write();
                            p.search.clear();
                            p.search_open = false;
                        }
                    },
                    Icon { name: if searching_now { IconName::X } else { IconName::Search }, size: 20 }
                }
                community::SearchBox {}
                button {
                    class: "topbar-pins",
                    title: "Pinned messages",
                    "aria-label": "Pinned messages",
                    "aria-expanded": if ui.community.read().pins { "true" } else { "false" },
                    onclick: move |_| {
                        let mut panels = ui.community;
                        let open = panels.peek().pins;
                        panels.write().pins = !open;
                    },
                    Icon { name: IconName::Pin, size: 20 }
                }
                // Wide windows: fold the member list to avatars (or unfold it).
                button {
                    class: "topbar-fold topbar-fold-members",
                    title: if members_compact { "Show member names" } else { "Compact member list" },
                    aria_label: "Compact member list",
                    aria_pressed: "{members_compact}",
                    onclick: move |_| layout::toggle_compact(ui, layout::PaneSide::Members),
                    Icon { name: IconName::PanelRight, size: 20 }
                }
            }
            // Phones only (CSS): one menu for what wider windows show as separate
            // buttons. It sits BEFORE the bell, so CSS can hide the bell after it.
            if has_space {
                div { class: "topbar-more-wrap",
                    button {
                        class: "topbar-more",
                        title: "More",
                        aria_label: if total_mentions > 0 { format!("More, {total_mentions} unread mentions and direct messages") } else { "More".to_string() },
                        aria_haspopup: "menu",
                        aria_expanded: "{more_open()}",
                        onclick: move |_| more_open.set(!more_open()),
                        Icon { name: IconName::More, size: 20 }
                        if total_mentions > 0 {
                            span { class: "topbar-bell-badge", aria_hidden: "true", "{mention_label}" }
                        }
                    }
                    if more_open() {
                        div {
                            class: "context-menu-scrim topbar-more-scrim",
                            aria_hidden: "true",
                            onclick: move |_| more_open.set(false),
                        }
                        div {
                            class: "context-menu topbar-more-menu",
                            id: "topbar-more-menu",
                            role: "menu",
                            aria_label: "More",
                            onkeydown: move |e| {
                                if a11y::is_escape(&e) {
                                    more_open.set(false);
                                }
                            },
                            a11y::FocusScope { id: "topbar-more-menu", kind: a11y::ScopeKind::Menu }
                            button {
                                class: "context-menu-item",
                                role: "menuitem",
                                onclick: move |_| {
                                    more_open.set(false);
                                    ui.nav_drawer.clone().set(false);
                                    ui.members_drawer.clone().set(true);
                                },
                                if let Some(person) = dm_person.clone() {
                                    Icon { name: IconName::User, size: 18 }
                                    "About {person}"
                                } else {
                                    Icon { name: IconName::Users, size: 18 }
                                    "Members"
                                }
                            }
                            button {
                                class: "context-menu-item",
                                role: "menuitem",
                                onclick: move |_| {
                                    more_open.set(false);
                                    let mut panels = ui.community;
                                    panels.write().pins = true;
                                },
                                Icon { name: IconName::Pin, size: 18 }
                                "Pinned messages"
                            }
                            button {
                                class: "context-menu-item",
                                role: "menuitem",
                                onclick: move |_| {
                                    more_open.set(false);
                                    ui.mention_inbox.clone().set(true);
                                },
                                Icon { name: IconName::Inbox, size: 18 }
                                "Inbox"
                                if total_mentions > 0 {
                                    span { class: "topbar-more-count", "{mention_label}" }
                                }
                            }
                            if dm_person.is_none() {
                                button {
                                    class: "context-menu-item",
                                    role: "menuitem",
                                    onclick: move |_| {
                                        more_open.set(false);
                                        ui.status_popover.clone().set(true);
                                    },
                                    Icon { name: IconName::Info, size: 18 }
                                    "About this space"
                                }
                            }
                            // The floating bug button would sit over the feed on
                            // a phone, so there it lives here instead (CSS).
                            button {
                                class: "context-menu-item",
                                role: "menuitem",
                                onclick: move |_| {
                                    more_open.set(false);
                                    open_bug_report();
                                },
                                Icon { name: IconName::Bug, size: 18 }
                                "Report a bug"
                            }
                        }
                    }
                }
            }
            // The mentions-inbox bell (#89): toggles the aggregated "your mentions"
            // panel. A small accent badge shows the total unread mention count.
            button {
                class: if total_mentions > 0 { "topbar-bell has-mentions" } else { "topbar-bell" },
                title: "Inbox: unread and mentions",
                "aria-label": if total_mentions > 0 { format!("Inbox, {total_mentions} unread mentions and direct messages") } else { "Inbox".to_string() },
                "aria-expanded": if *ui.mention_inbox.read() { "true" } else { "false" },
                onclick: move |_| {
                    let open = *ui.mention_inbox.peek();
                    ui.mention_inbox.clone().set(!open);
                },
                Icon { name: IconName::Inbox, size: 20 }
                if total_mentions > 0 {
                    span { class: "topbar-bell-badge", "{mention_label}" }
                }
            }
        }
    }
}

/// The CSS modifier for a status [`status::Tone`].
fn tone_class(tone: status::Tone) -> &'static str {
    match tone {
        status::Tone::Neutral => "neutral",
        status::Tone::Warn => "warn",
    }
}

/// Gather the inputs of a space's top-bar status from the live state (subscribing
/// the caller to each).
fn status_inputs(ui: Ui, space: &SpaceId) -> status::StatusInputs {
    let me = ui.session.read().as_ref().map(|s| s.me.clone());
    let members = ui.members.read();
    let presence = ui.presence.read();
    let roster = members.get(space).map_or(&[][..], Vec::as_slice);
    let seen = presence.get(space);
    let others: Vec<&IdentityId> = roster
        .iter()
        .filter(|id| Some(*id) != me.as_ref())
        .collect();
    let verdict = |id: &IdentityId| seen.and_then(|m| m.get(id)).copied();
    status::StatusInputs {
        connected: ui.connections.read().get(space).copied(),
        syncing: ui.syncing.read().contains(space),
        own_change: ui.applying.read().contains(space),
        version_ahead: ui.version_ahead.read().contains(space),
        others: others.len(),
        others_online: others.iter().filter(|id| verdict(id) == Some(true)).count(),
        relay: match ui.depot_status.read().get(space) {
            None | Some(harmony_engine::DepotStatus::Off) => status::RelayState::None,
            Some(harmony_engine::DepotStatus::Connecting | harmony_engine::DepotStatus::Ok) => {
                status::RelayState::Working
            }
            Some(harmony_engine::DepotStatus::Failing { .. }) => status::RelayState::Failing,
        },
    }
}

/// The space-info popover under the top bar (R1): the space's status in words, what
/// its encryption means, and the protocol detail that used to sit in the top bar.
#[component]
fn StatusPopover() -> Element {
    let ui = use_context::<Ui>();
    a11y::use_focus_scope("status-popover", a11y::ScopeKind::Dialog);
    let Some(space) = ui.selected.read().clone() else {
        return rsx! {};
    };
    let inputs = status_inputs(ui, &space);
    let state = status::space_status(inputs);
    let epoch = ui.epochs.read().get(&space).copied();
    let members = inputs.others + 1;
    let online = inputs.others_online + 1;
    let close = move |_| ui.status_popover.clone().set(false);
    let dismiss_space = space.clone();
    let invite_space = space.clone();
    rsx! {
        div { class: "popover-scrim", onclick: close,
            div {
                class: "status-popover",
                id: "status-popover",
                role: "dialog",
                aria_label: "About this space",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if a11y::is_escape(&e) {
                        ui.status_popover.clone().set(false);
                    }
                },
                h3 { class: "status-popover-title", "{space_label(ui, &space)}" }
                p { class: "status-popover-sub",
                    if members == 1 { "1 member" } else { "{members} members" }
                    " · {online} online"
                }
                match state {
                    Some(state) => rsx! {
                        div { class: "status-popover-state {tone_class(state.tone())}",
                            strong { "{state.label()}" }
                            p { "{state.detail(inputs.relay)}" }
                            if state == status::SpaceStatus::Alone {
                                button {
                                    class: "btn-accent",
                                    onclick: move |_| {
                                        ui.status_popover.clone().set(false);
                                        open_invite(ui, invite_space.clone());
                                    },
                                    "Invite people"
                                }
                            }
                            if state == status::SpaceStatus::UpdateNeeded {
                                button {
                                    class: "btn-ghost",
                                    onclick: move |_| {
                                        ui.version_ahead.clone().write().remove(&dismiss_space);
                                    },
                                    "Dismiss"
                                }
                            }
                        }
                    },
                    None => rsx! {
                        div { class: "status-popover-state ok",
                            strong { "Connected" }
                            p { "Messages reach members who are online now, and the rest when they come back." }
                        }
                    },
                }
                ul { class: "status-popover-facts",
                    li { "Only members of this space can read its messages and hear its calls." }
                    li { "There is no server. History is kept on members' devices." }
                    li { "Network relays can see that this device is online and how much it sends, not who you are here or what you say." }
                }
                details { class: "status-popover-tech",
                    summary { "Technical details" }
                    dl {
                        dt { "Group epoch" }
                        dd { if let Some(epoch) = epoch { "{epoch}" } else { "not joined yet" } }
                        dt { "Protocol" }
                        dd { "v{harmony_engine::PROTOCOL_VERSION}" }
                        dt { "Key exchange" }
                        dd { "X-Wing (ML-KEM-768 + X25519)" }
                    }
                }
            }
        }
    }
}

/// Shown in the top bar while we are in a call in another channel of `space` than
/// the one in view: one button that moves us to this channel's call.
#[component]
fn MoveCallHere(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let in_view = channel_in_view(&ui.selected_channel.read(), &ui.models.read(), &space);
    if ui.call_rooms.read().get(&space) == Some(&in_view) || !is_voice_channel(ui, &space, &in_view)
    {
        return rsx! {};
    }
    let title = "Leave your current call and join this voice channel's";
    rsx! {
        button {
            class: "call-btn call-start",
            title: "{title}",
            "aria-label": "{title}",
            onclick: move |_| {
                let space = space.clone();
                spawn(async move { start_call(ui, &space, in_view).await });
            },
            Icon { name: IconName::Phone, size: 16 }
            "Move call here"
        }
    }
}

/// Voice-call controls in the space header: a Call button
/// when idle, or an "in call" indicator + Mute + End when a call is active. Thin —
/// it only drives the [`RunnerHandle`] via the [`start_call`]/[`end_call`]/
/// [`toggle_mute`] helpers; no protocol logic.
#[component]
fn CallControls(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let in_call = ui.calls.read().contains(&space);
    let muted = *ui.muted.read();

    if !in_call {
        let ch = space.clone();
        // Calls live in VOICE channels: a text channel has no call button.
        let in_view = channel_in_view(&ui.selected_channel.read(), &ui.models.read(), &space);
        if !is_voice_channel(ui, &space, &in_view) {
            return rsx! {};
        }
        let here = !call_room_members(ui, &space, &in_view).is_empty();
        let (label, title) = if here {
            ("Join call", "Join this voice channel's call")
        } else {
            ("Join voice", "Join this voice channel (starts its call)")
        };
        return rsx! {
            button {
                class: "call-btn call-start",
                title: "{title}",
                "aria-label": "{title}",
                onclick: move |_| {
                    let ch = ch.clone();
                    let room = channel_in_view_now(ui, &ch);
                    spawn(async move { start_call(ui, &ch, room).await });
                },
                Icon { name: IconName::Phone, size: 16 }
                "{label}"
            }
        };
    }

    let ch_end = space.clone();
    let ch_share = space.clone();
    let (mute_class, mute_icon, mute_title) = if muted {
        (
            "call-btn icon-only call-mute muted",
            IconName::MicOff,
            "Unmute microphone",
        )
    } else {
        (
            "call-btn icon-only call-mute",
            IconName::Mic,
            "Mute microphone",
        )
    };
    // Screen-share toggle (milestone screen-share) — shown only where capture is supported.
    let sharing = ui.sharing.read().contains(&space);
    let (share_class, share_icon, share_title) = if sharing {
        (
            "call-btn icon-only call-screen sharing",
            IconName::MonitorOff,
            "Stop sharing your screen",
        )
    } else {
        (
            "call-btn icon-only call-screen",
            IconName::Monitor,
            "Share your screen",
        )
    };
    rsx! {
        button {
            class: "{mute_class}",
            title: "{mute_title}",
            // A toggle: a stable name plus its pressed state ("Mute microphone, pressed").
            "aria-label": "Mute microphone",
            "aria-pressed": if muted { "true" } else { "false" },
            "aria-keyshortcuts": "Control+Shift+M Meta+Shift+M",
            onclick: move |_| toggle_mute(ui),
            Icon { name: mute_icon, size: 18 }
        }
        if screen::SCREEN_SHARE_SUPPORTED {
            button {
                class: "{share_class}",
                title: "{share_title}",
                "aria-label": "{share_title}",
                onclick: move |_| {
                    let ch = ch_share.clone();
                    if sharing {
                        spawn(async move { stop_screen_share(ui, &ch).await });
                    } else {
                        // Open the picker (a screen or one window); it starts the share.
                        ui.share_picker.clone().set(Some(ch));
                    }
                },
                Icon { name: share_icon, size: 18 }
            }
        }
        button {
            class: "call-btn icon-only call-end",
            title: "Leave the voice call",
            "aria-label": "Leave the voice call",
            onclick: move |_| {
                let ch = ch_end.clone();
                spawn(async move { end_call(ui, &ch).await });
            },
            Icon { name: IconName::PhoneOff, size: 18 }
        }
    }
}

/// The rail's active-call chip text for a space, honoring the user's
/// [`CallIndicatorStyle`] preference. `None` => render nothing (no call, or the user
/// disabled the indicator); `Some("")` for icon-only; `Some("3")` for icon+count (the
/// icon itself is drawn by the caller).
fn call_chip_text(style: CallIndicatorStyle, count: usize) -> Option<String> {
    if count == 0 {
        return None;
    }
    match style {
        CallIndicatorStyle::None => None,
        CallIndicatorStyle::IconOnly => Some(String::new()),
        CallIndicatorStyle::IconCount => Some(count.to_string()),
    }
}

/// Map a space's known connectivity to a CSS dot class + human label.
/// `None` = not yet known (just opened / connecting).
/// Open the per-user menu anchored under whatever has keyboard focus (the menu button
/// that opened it), for keyboard and screen-reader users who have no cursor position.
fn open_user_menu_at_focus(ui: Ui, identity: IdentityId) {
    spawn(async move {
        let (x, y) = focused_anchor().await;
        ui.user_menu.clone().set(Some(UserMenu { identity, x, y }));
    });
}

/// The bottom-left corner of the focused element, in viewport coordinates, for
/// anchoring a popup opened from the keyboard. Falls back to a fixed point.
pub(crate) async fn focused_anchor() -> (f64, f64) {
    let js = "const el = document.activeElement;               if (!el || el === document.body) return [160, 160];               const r = el.getBoundingClientRect(); return [r.left, r.bottom + 4];";
    match document::eval(js).await {
        Ok(v) => {
            let x = v
                .get(0)
                .and_then(serde_json::Value::as_f64)
                .unwrap_or(160.0);
            let y = v
                .get(1)
                .and_then(serde_json::Value::as_f64)
                .unwrap_or(160.0);
            (x, y)
        }
        Err(_) => (160.0, 160.0),
    }
}

pub(crate) fn conn_indicator(connected: Option<bool>) -> (&'static str, &'static str) {
    match connected {
        Some(true) => ("conn-dot online", "connected"),
        Some(false) => ("conn-dot offline", "offline"),
        None => ("conn-dot unknown", "connecting…"),
    }
}

/// A round avatar: the held image rendered from a self-contained base64 data URI
/// (the webview makes no network request), or a fallback circle filled with the
/// profile colour showing the display-name initial when no bytes are held.
#[component]
fn AvatarCircle(color: String, initial: char, avatar: Option<AvatarImage>) -> Element {
    match avatar {
        Some(image) => {
            let uri = file_asset::avatar_src(&image);
            // Decorative: an avatar always sits beside the person's name.
            rsx! { img { class: "avatar avatar-img", src: "{uri}", alt: "" } }
        }
        None => rsx! {
            div { class: "avatar", style: "background:{color}", "aria-hidden": "true", "{initial}" }
        },
    }
}

/// A REUSABLE call-participant tile (milestone call-ui): avatar + name and a SPEAKING
/// ring when `speaking`. For OURSELVES it carries the mic-mute control; for a REMOTE
/// participant the WHOLE tile opens the per-user menu ([`UserMenuOverlay`]) — a roomy
/// volume slider + mute, Discord-style — on left- OR right-click, and a 🔇 badge shows
/// when that person is locally muted.
///
/// This is the SCAFFOLD the later video milestone extends: a video surface slots into
/// `.participant-media` (today just the avatar) and the parent container becomes a grid —
/// the prop shape here does not change. Volume + speaking are LOCAL: this component only
/// drives the runner via the volume helpers / [`toggle_mute`]; no protocol logic.
#[component]
fn Participant(
    space: SpaceId,
    identity: IdentityId,
    name: String,
    color: String,
    initial: char,
    avatar: Option<AvatarImage>,
    is_self: bool,
    speaking: bool,
    volume_percent: u32,
    muted: bool,
    /// Whether this participant is currently screen-sharing (milestone screen-share). When
    /// true the media slot shows a `<video>` (fed by the JS Media Source manager) instead of
    /// the avatar — including OUR OWN tile (a local self-preview of what we are sharing).
    sharing: bool,
    /// Whether this (remote) sharer is the one EXPANDED into the theater view; adds the
    /// `focused` class so CSS blows the tile up. Always false for our own tile.
    focused: bool,
    /// Estimated call ping in ms (from `EngineEvent::PeerRtt`, read off the media
    /// connection). `None` for our own tile or before the first sample; rendered as a
    /// small muted `"45 ms"` label next to the name when present.
    ping: Option<u32>,
    /// Whether this (remote) participant says it is sharing its screen, watched or not.
    /// Not watched: the tile offers a Watch button (nothing is sent to us until then).
    announced: bool,
    /// Whether we watch this (remote) participant's share.
    watching: bool,
    /// On our own tile while we share: how many members watch it.
    watchers: usize,
) -> Element {
    let ui = use_context::<Ui>();
    let tile_class = if speaking {
        "participant speaking"
    } else {
        "participant"
    };
    let muted_local = volume_percent == 0;
    // The <video> element id the JS manager targets for this sender's screen stream.
    let screen_hex = profile::identity_hex(&identity);
    // When this sharer is shown fullscreen, its (same) video element is lifted to a
    // full-window overlay via the `fullscreen-video` class. Double-click toggles it.
    let is_fullscreen = ui.fullscreen_share.read().as_ref() == Some(&identity);
    let video_class = if is_fullscreen {
        "participant-screen fullscreen-video"
    } else {
        "participant-screen"
    };
    let fs_self = identity.clone();
    let fs_remote = identity.clone();

    // Our own tile: a self-preview <video> while WE share (so we can see what we are
    // sharing), plus the mic mute control. The speaking ring on this tile is our OWN mic
    // VAD — live feedback the mic is working. No per-user volume for yourself, so no menu.
    if is_self {
        let (self_mute_class, self_mute_title, self_mute_label) = if muted {
            (
                "call-btn call-mute muted",
                "Unmute microphone",
                (IconName::MicOff, "Muted"),
            )
        } else {
            (
                "call-btn call-mute",
                "Mute microphone",
                (IconName::Mic, "Mute"),
            )
        };
        let self_class = if sharing {
            format!("{tile_class} sharing")
        } else {
            tile_class.to_string()
        };
        let self_label = a11y::participant_label(&name, true, speaking, sharing, None, None);
        return rsx! {
            div { class: "{self_class}", role: "group", "aria-label": "{self_label}",
                div { class: "participant-media",
                    if sharing {
                        video {
                            class: "{video_class}",
                            id: "harmony-screen-{screen_hex}",
                            "aria-label": "Preview of your screen share",
                            autoplay: true,
                            muted: true,
                            playsinline: true,
                            title: "Double-click for fullscreen",
                            onclick: move |e| e.stop_propagation(),
                            ondoubleclick: move |_| toggle_fullscreen_share(ui, fs_self.clone()),
                        }
                    } else {
                        AvatarCircle { color: color.clone(), initial, avatar }
                    }
                }
                div { class: "participant-name", style: "{a11y::name_style(&color)}",
                    if sharing && watchers > 0 {
                        "{name} (you · sharing · {watchers} watching)"
                    } else if sharing {
                        "{name} (you · sharing)"
                    } else {
                        "{name}"
                    }
                }
                button {
                    class: "{self_mute_class}",
                    title: "{self_mute_title}",
                    "aria-label": "Mute microphone",
                    "aria-pressed": if muted { "true" } else { "false" },
                    onclick: move |_| toggle_mute(ui),
                    Icon { name: self_mute_label.0, size: 16 }
                    "{self_mute_label.1}"
                }
            }
        };
    }

    // A remote tile: clicking anywhere on it opens the per-user menu (volume + mute)
    // anchored at the cursor — left- or right-click both work. A `sharing` tile is wider
    // to give the screen `<video>` room.
    let click_id = identity.clone();
    let ctx_id = identity.clone();
    let expand_id = identity.clone();
    let expand_ch = space.clone();
    let menu_id = identity.clone();
    let fs_button_id = identity.clone();
    let watch_space = space.clone();
    let watch_id = identity.clone();
    let unwatch_space = space.clone();
    let unwatch_id = identity.clone();
    let volume_state = if muted_local {
        Some("muted for you".to_string())
    } else if volume_percent != DEFAULT_VOLUME_PERCENT {
        Some(format!("volume {volume_percent}%"))
    } else {
        None
    };
    let tile_label = a11y::participant_label(
        &name,
        false,
        speaking,
        sharing || announced,
        volume_state.as_deref(),
        ping.map(format_rtt).as_deref(),
    );
    let mut classes = String::from(tile_class);
    classes.push_str(" participant-clickable");
    if sharing {
        classes.push_str(" sharing");
    }
    if focused {
        classes.push_str(" focused");
    }
    rsx! {
        div {
            class: "{classes}",
            // The tile is a labelled group; its keyboard entry point is the options
            // button below (a whole-tile click stays as the mouse shortcut).
            role: "group",
            "aria-label": "{tile_label}",
            title: "Click to adjust volume or mute",
            onclick: move |e| {
                let p = e.client_coordinates();
                ui.user_menu.clone().set(Some(UserMenu { identity: click_id.clone(), x: p.x, y: p.y }));
            },
            oncontextmenu: move |e| {
                e.prevent_default();
                let p = e.client_coordinates();
                ui.user_menu.clone().set(Some(UserMenu { identity: ctx_id.clone(), x: p.x, y: p.y }));
            },
            div { class: "participant-media",
                if sharing {
                    // Screen-share surface: the JS Media Source manager attaches a
                    // MediaSource here (by id) and appends inbound fMP4 segments.
                    // `stop_propagation` so clicking the video doesn't open the volume menu —
                    // which would otherwise swallow the double-click that goes fullscreen.
                    video {
                        class: "{video_class}",
                        id: "harmony-screen-{screen_hex}",
                        "aria-label": "{name}'s screen",
                        autoplay: true,
                        muted: true,
                        playsinline: true,
                        title: "Double-click for fullscreen",
                        onclick: move |e| e.stop_propagation(),
                        ondoubleclick: move |_| toggle_fullscreen_share(ui, fs_remote.clone()),
                    }
                    // Stop watching: the sharer stops sending to us; the tile goes back
                    // to the avatar with a Watch button.
                    button {
                        class: "screen-expand-btn screen-stop-watch-btn",
                        title: "Stop watching",
                        "aria-label": "Stop watching {name}'s screen",
                        onclick: move |e| {
                            e.stop_propagation();
                            watching::choose(ui, &unwatch_space, &unwatch_id, false);
                        },
                        Icon { name: IconName::MonitorOff, size: 16 }
                    }
                    // Fullscreen without a double-click (WCAG 2.1.1 / 2.5.7-style: every
                    // gesture has a plain button).
                    button {
                        class: "screen-expand-btn screen-fullscreen-btn",
                        title: "Fullscreen",
                        "aria-label": "Show {name}'s screen fullscreen",
                        onclick: move |e| {
                            e.stop_propagation();
                            toggle_fullscreen_share(ui, fs_button_id.clone());
                        },
                        Icon { name: IconName::Fullscreen, size: 16 }
                    }
                    // Expand/minimize into the theater view (double-click the video for true
                    // OS fullscreen). `stop_propagation` so it doesn't open the volume menu.
                    button {
                        class: "screen-expand-btn",
                        title: if focused { "Minimize (double-click video for fullscreen)" } else { "Expand (double-click video for fullscreen)" },
                        "aria-label": if focused { format!("Shrink {name}'s screen") } else { format!("Enlarge {name}'s screen") },
                        "aria-pressed": if focused { "true" } else { "false" },
                        onclick: move |e| {
                            e.stop_propagation();
                            let mut fs = ui.focused_share;
                            let toggled = fs.read().as_ref().map(|(_, id)| id == &expand_id).unwrap_or(false);
                            if toggled { fs.set(None); } else { fs.set(Some((expand_ch.clone(), expand_id.clone()))); }
                        },
                        if focused {
                            Icon { name: IconName::Minimize, size: 16 }
                        } else {
                            Icon { name: IconName::Maximize, size: 16 }
                        }
                    }
                } else {
                    AvatarCircle { color: color.clone(), initial, avatar }
                    if announced && !watching {
                        // Sharing, not watched: nothing of it reaches us until we ask.
                        button {
                            class: "screen-watch-btn",
                            title: "Watch {name}'s screen",
                            "aria-label": "Watch {name}'s screen",
                            onclick: move |e| {
                                e.stop_propagation();
                                watching::choose(ui, &watch_space, &watch_id, true);
                            },
                            Icon { name: IconName::Monitor, size: 14 }
                            "Watch"
                        }
                    } else if announced {
                        span { class: "screen-watch-pending", "Loading screen…" }
                    }
                }
                if muted_local {
                    span { class: "participant-muted-badge", title: "Muted for you", "aria-hidden": "true",
                        Icon { name: IconName::VolumeOff, size: 14 }
                    }
                }
            }
            div { class: "participant-name", style: "{a11y::name_style(&color)}", "{name}" }
            // Keyboard / screen-reader path to the volume-and-mute menu.
            button {
                class: "participant-menu-btn",
                title: "Volume and mute",
                "aria-label": "Volume and mute for {name}",
                "aria-haspopup": "menu",
                onclick: move |e| {
                    e.stop_propagation();
                    open_user_menu_at_focus(ui, menu_id.clone());
                },
                "⋯"
            }
            // A small, muted call ping (estimated RTT over the media connection). Shown
            // only once a sample has arrived; absent before then (and for our own tile).
            if let Some(rtt_ms) = ping {
                span { class: "participant-rtt mono", "{format_rtt(rtt_ms)}" }
            }
            // A compact state hint, only when the volume is non-default (muted or adjusted),
            // so an untouched tile stays clean.
            if muted_local {
                span { class: "participant-volume-label mono", "muted" }
            } else if volume_percent != DEFAULT_VOLUME_PERCENT {
                span { class: "participant-volume-label mono", "{volume_percent}%" }
            }
        }
    }
}

/// The per-user context menu (milestone call-ui): a scrim + a roomy popup anchored at the
/// cursor, opened by clicking a [`Participant`] tile or right-clicking a members-sidebar
/// row. Discord-style local controls — view profile, a mute toggle, and a WIDE playback
/// volume slider (much easier to drag than the old inline tile slider). All LOCAL: the
/// volume only changes how loud this person sounds to US (`oninput` previews live,
/// `onchange` persists once), never propagated. For OURSELVES it offers the mic mute.
#[component]
fn UserMenuOverlay() -> Element {
    let ui = use_context::<Ui>();
    a11y::use_focus_scope("user-menu", a11y::ScopeKind::Menu);
    let Some(menu) = ui.user_menu.read().clone() else {
        return rsx! {};
    };
    let Some(session) = ui.session.read().clone() else {
        return rsx! {};
    };
    let identity = menu.identity.clone();
    let is_self = identity == session.me;
    let (x, y) = (menu.x, menu.y);
    let close = move |_| ui.user_menu.clone().set(None);

    // Display look: our own name/colour from settings, else the cached profile, else the
    // deterministic identity-derived fallback.
    let settings = ui.settings.read().clone();
    let (name, color) = if is_self {
        (
            local_display_name(&settings, &session.username),
            settings.message_color.clone(),
        )
    } else if let Some(p) = ui.profiles.read().get(&identity) {
        (p.display_name.clone(), p.color.clone())
    } else {
        (
            profile::short_label(&identity),
            profile::color_for_identity(&identity),
        )
    };
    // Current local volume for this person (default 100%).
    let percent = settings
        .volumes
        .get(&profile::identity_hex(&identity))
        .map_or(DEFAULT_VOLUME_PERCENT, |g| settings::gain_to_percent(*g));
    let muted_local = percent == 0;
    let muted_mic = *ui.muted.read();

    // Whether this person is currently screen-sharing on the open space — gates the
    // Fullscreen menu item.
    let fs_id = identity.clone();
    let is_sharing = ui.selected.read().as_ref().is_some_and(|ch| {
        ui.screen_sharers
            .read()
            .get(ch)
            .is_some_and(|s| s.contains(&identity))
    });

    let profile_id = identity.clone();
    let mute_id = identity.clone();
    let slider_id = identity.clone();

    rsx! {
        div {
            class: "context-menu-scrim",
            onclick: close,
            oncontextmenu: move |e| { e.prevent_default(); ui.user_menu.clone().set(None); },
            div {
                class: "context-menu user-menu",
                id: "user-menu",
                // A small non-modal dialog (it holds a slider, which a role=menu may not).
                role: "dialog",
                "aria-label": "Options for {name}",
                style: "left: max(8px, min({x}px, calc(100vw - 280px))); top: max(8px, min({y}px, calc(100vh - 220px)))",
                // Keep the menu open while interacting (slider drag, mute toggle).
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if a11y::is_escape(&e) {
                        ui.user_menu.clone().set(None);
                    }
                },
                div { class: "context-menu-label", style: "{a11y::name_style(&color)}", "aria-hidden": "true", "{name}" }
                button {
                    class: "context-menu-item",
                    onclick: move |_| {
                        open_profile_card(ui, profile_id.clone());
                        ui.user_menu.clone().set(None);
                    },
                    "View profile"
                }
                if !is_self && !direct::is_blocked(ui, &identity) && direct::can_message(ui, &identity) {
                    button {
                        class: "context-menu-item",
                        onclick: {
                            let who = identity.clone();
                            move |_| direct::open_with(ui, who.clone())
                        },
                        "Message"
                    }
                }
                if is_sharing {
                    button {
                        class: "context-menu-item",
                        onclick: move |_| {
                            toggle_fullscreen_share(ui, fs_id.clone());
                            ui.user_menu.clone().set(None);
                        },
                        Icon { name: IconName::Fullscreen, size: 16 }
                        "Fullscreen"
                    }
                }
                if is_self {
                    button {
                        class: "context-menu-item",
                        "aria-pressed": if muted_mic { "true" } else { "false" },
                        onclick: move |_| toggle_mute(ui),
                        Icon { name: if muted_mic { IconName::MicOff } else { IconName::Mic }, size: 16 }
                        if muted_mic { "Unmute microphone" } else { "Mute microphone" }
                    }
                } else {
                    button {
                        class: "context-menu-item",
                        onclick: move |_| {
                            let target = if muted_local { DEFAULT_VOLUME_PERCENT } else { 0 };
                            set_participant_volume(ui, mute_id.clone(), target);
                        },
                        Icon { name: if muted_local { IconName::Volume } else { IconName::VolumeOff }, size: 16 }
                        if muted_local { "Unmute for me" } else { "Mute for me" }
                    }
                    div { class: "user-menu-volume",
                        div { class: "user-menu-volume-head",
                            label { r#for: "user-menu-volume", "Volume" }
                            span { class: "mono", "aria-hidden": "true", "{percent}%" }
                        }
                        input {
                            class: "user-menu-slider",
                            id: "user-menu-volume",
                            "aria-valuetext": "{a11y::volume_text(percent)}",
                            r#type: "range",
                            min: "0",
                            max: "{MAX_VOLUME_PERCENT}",
                            step: "5",
                            value: "{percent}",
                            // Live preview while dragging (no disk write per pixel)...
                            oninput: move |e| {
                                if let Ok(p) = e.value().parse::<u32>() {
                                    apply_participant_volume(ui, slider_id.clone(), p);
                                }
                            },
                            // ...persist once on release.
                            onchange: move |_| persist_settings(ui),
                        }
                    }
                }
            }
        }
    }
}

/// Max emoji shown in the react picker grid at once (it narrows as you type). Larger
/// than the inline composer menu — a popover grid has room.
const REACT_PICKER_CAP: usize = 24;

/// A handful of common reaction glyphs seeded into the react picker when the search is
/// empty (Discord-style quick reactions). Reuses [`EmojiCandidate`] so the grid render
/// is identical whether seeded or searched.
fn default_react_emoji() -> Vec<EmojiCandidate> {
    [
        ("👍", "+1"),
        ("❤️", "heart"),
        ("😂", "joy"),
        ("🎉", "tada"),
        ("😮", "open_mouth"),
        ("😢", "cry"),
        ("🙏", "pray"),
        ("🔥", "fire"),
    ]
    .iter()
    .map(|(glyph, shortcode)| EmojiCandidate {
        glyph: glyph.to_string(),
        shortcode: shortcode.to_string(),
    })
    .collect()
}

/// The emoji REACT picker popover (M3 reactions): a search box + a clickable grid,
/// anchored at the react button. The search drives the SAME pure
/// [`filter_emoji_candidates`] helper M2's composer menu uses; an empty search seeds a
/// few common glyphs. Clicking a glyph sends an Add reaction on the target and closes.
/// Anchored + dismissed like [`UserMenuOverlay`] (a scrim click / Esc closes it).
#[component]
fn ReactPickerOverlay() -> Element {
    let ui = use_context::<Ui>();
    a11y::use_focus_scope("react-picker", a11y::ScopeKind::Dialog);
    let Some(picker) = ui.react_picker.read().clone() else {
        return rsx! {};
    };
    let mut query = use_signal(String::new);
    let (x, y) = (picker.x, picker.y);
    let close = move |_| ui.react_picker.clone().set(None);

    let q = query.read().trim().to_string();
    let candidates = if q.is_empty() {
        default_react_emoji()
    } else {
        filter_emoji_candidates(&q, REACT_PICKER_CAP)
    };
    // The space's custom emoji (#90) matching the search, shown above the built-ins.
    // Only those whose image is held can be shown (and so picked).
    let customs: Vec<custom_emoji::SpaceEmoji> = {
        let set = ui
            .models
            .read()
            .get(&picker.space)
            .map(|model| model.emoji.clone())
            .unwrap_or_default();
        let held = ui.files_held.read();
        custom_emoji::filter_custom_emoji(&set, &q, REACT_PICKER_CAP)
            .into_iter()
            .filter(|e| held.contains(&e.image.hash))
            .cloned()
            .collect()
    };
    let me = ui.session.read().as_ref().map(|s| s.me.clone());
    let add_space = picker.space.clone();

    rsx! {
        div {
            class: "context-menu-scrim",
            onclick: close,
            oncontextmenu: move |e| { e.prevent_default(); ui.react_picker.clone().set(None); },
            div {
                class: "react-picker",
                id: "react-picker",
                role: "dialog",
                "aria-label": "Add a reaction",
                style: "left: max(8px, min({x}px, calc(100vw - 320px))); top: max(8px, min({y}px, calc(100vh - 360px)))",
                // Keep the picker open while interacting (typing / clicking).
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if a11y::is_escape(&e) {
                        ui.react_picker.clone().set(None);
                    }
                },
                input {
                    class: "react-picker-search",
                    "aria-label": "Search emoji",
                    r#type: "text",
                    placeholder: "Search emoji…",
                    autofocus: true,
                    autocomplete: "off",
                    "autocorrect": "off",
                    "autocapitalize": "off",
                    spellcheck: false,
                    value: "{query}",
                    oninput: move |e| query.set(e.value()),
                    onkeydown: move |e| {
                        if e.key() == Key::Escape {
                            ui.react_picker.clone().set(None);
                        }
                    },
                }
                if !customs.is_empty() {
                    h3 { class: "react-picker-section", "Space emoji" }
                    div { class: "react-picker-grid",
                        for e in customs.iter() {
                            {
                                let ch = picker.space.clone();
                                let tgt = picker.target.clone();
                                let emoji = EmojiRef::Custom {
                                    name: e.name.clone(),
                                    image: e.image.clone(),
                                };
                                let src = file_asset::file_src(&e.image.hash, &e.image.mime, e.image.size);
                                let mine = me.as_ref() == Some(&e.owner);
                                let (rm_ch, rm_name, rm_image) = (picker.space.clone(), e.name.clone(), e.image.clone());
                                rsx! {
                                    span { key: "{e.name}", class: "react-picker-custom",
                                        button {
                                            class: "react-picker-emoji",
                                            title: ":{e.name}:",
                                            onclick: move |_| {
                                                let Some(session) = ui.session.peek().clone() else {
                                                    return;
                                                };
                                                let (ch, tgt, emoji) = (ch.clone(), tgt.clone(), emoji.clone());
                                                // Close inside the task (see the built-in grid below).
                                                spawn(async move {
                                                    if let Err(e) = session
                                                        .handle
                                                        .send_op(ch, Content::Reaction(Reaction { target: tgt, emoji, op: ReactionOp::Add }), None)
                                                        .await
                                                    {
                                                        tracing::warn!("send reaction failed: {e}");
                                                    }
                                                    ui.react_picker.clone().set(None);
                                                });
                                            },
                                            img { class: "react-picker-custom-img", src: "{src}", alt: ":{e.name}:" }
                                        }
                                        // Only the member who added an emoji can remove it.
                                        if mine {
                                            button {
                                                class: "react-picker-remove",
                                                title: "Remove :{e.name}: from this space",
                                                "aria-label": "Remove :{e.name}: from this space",
                                                onclick: move |ev| {
                                                    ev.stop_propagation();
                                                    let Some(session) = ui.session.peek().clone() else {
                                                        return;
                                                    };
                                                    let (ch, name, image) = (rm_ch.clone(), rm_name.clone(), rm_image.clone());
                                                    dioxus::core::spawn_forever(async move {
                                                        if let Err(e) = session
                                                            .handle
                                                            .send_op(ch, Content::Emoji(EmojiChange { name, image, op: ReactionOp::Remove }), None)
                                                            .await
                                                        {
                                                            tracing::warn!("remove custom emoji failed: {e}");
                                                            show_notice(ui, "Couldn't remove that emoji.".to_string());
                                                        }
                                                    });
                                                },
                                                "×"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if candidates.is_empty() && customs.is_empty() {
                    div { class: "react-picker-empty", "No emoji match." }
                }
                div { class: "react-picker-grid",
                    for cand in candidates.iter() {
                        {
                            let ch = picker.space.clone();
                            let tgt = picker.target.clone();
                            let glyph = cand.glyph.clone();
                            rsx! {
                                button {
                                    key: "{cand.shortcode}",
                                    class: "react-picker-emoji",
                                    title: ":{cand.shortcode}:",
                                    onclick: move |_| {
                                        let Some(session) = ui.session.peek().clone() else {
                                            return;
                                        };
                                        let (ch, tgt, glyph) = (ch.clone(), tgt.clone(), glyph.clone());
                                        // Spawn the send, then close the picker INSIDE the task.
                                        // Closing it synchronously here would unmount this
                                        // component and CANCEL the just-spawned task before it
                                        // runs (the Dioxus scope footgun — see DEFERRED.md #86a),
                                        // so the reaction never reached the engine.
                                        spawn(async move {
                                            if let Err(e) = session
                                                .handle
                                                .send_op(ch, Content::Reaction(Reaction { target: tgt, emoji: EmojiRef::Unicode(glyph), op: ReactionOp::Add }), None)
                                                .await
                                            {
                                                tracing::warn!("send reaction failed: {e}");
                                            }
                                            ui.react_picker.clone().set(None);
                                        });
                                    },
                                    "{cand.glyph}"
                                }
                            }
                        }
                    }
                }
                button {
                    class: "react-picker-add btn-ghost",
                    title: "Upload a PNG, GIF, WebP or JPEG (up to 256 KB); its file name becomes :name:",
                    "aria-label": "Add a custom emoji to this space",
                    onclick: move |_| {
                        let Some(session) = ui.session.peek().clone() else {
                            return;
                        };
                        let space = add_space.clone();
                        ui.react_picker.clone().set(None);
                        // `spawn_forever`: the picker is already closing, and a task
                        // spawned in its scope would be cancelled with it.
                        dioxus::core::spawn_forever(async move {
                            add_custom_emoji_from_dialog(ui, session.handle.clone(), space).await;
                        });
                    },
                    Icon { name: IconName::Plus, size: 16 }
                    "Add emoji"
                }
            }
        }
    }
}

/// Pick an image file and add it to `space`'s shared custom-emoji set (#90), named
/// after the file (see [`custom_emoji::emoji_name_from_file`]). Every failure is a
/// notice toast: a bad name or file, a name already taken in the space, or a send
/// error. The runner re-validates before serving anything.
async fn add_custom_emoji_from_dialog(
    ui: Ui,
    handle: harmony_runner::RunnerHandle,
    space: SpaceId,
) {
    let Some(file) = crate::file_dialog::AsyncFileDialog::new()
        .set_title("Add a custom emoji")
        .add_filter("Image", &["png", "gif", "webp", "jpg", "jpeg"])
        .pick_file()
        .await
    else {
        return; // user cancelled
    };
    let file_name = file.file_name();
    let Some(name) = custom_emoji::emoji_name_from_file(&file_name) else {
        show_notice(
            ui,
            format!("“{file_name}” can't be an emoji name: use at least 2 letters or digits."),
        );
        return;
    };
    let taken = ui
        .models
        .peek()
        .get(&space)
        .is_some_and(|model| model.emoji.contains_key(&name));
    if taken {
        show_notice(
            ui,
            format!("This space already has an emoji called :{name}:."),
        );
        return;
    }
    let bytes = file.read().await;
    if bytes.len() as u64 > harmony_core_types::MAX_CUSTOM_EMOJI_BYTES {
        show_notice(
            ui,
            format!(
                "“{file_name}” is too large ({}). Emoji can be at most {}.",
                profile::human_size(bytes.len() as u64),
                profile::human_size(harmony_core_types::MAX_CUSTOM_EMOJI_BYTES),
            ),
        );
        return;
    }
    let raw = RawFile {
        bytes,
        name: file_name,
    };
    match handle.add_custom_emoji(space, name.clone(), raw).await {
        Ok(()) => show_notice(ui, format!("Added :{name}: to this space.")),
        Err(e) => {
            tracing::warn!("add custom emoji failed: {e}");
            show_notice(ui, format!("Couldn't add that emoji: {e}"));
        }
    }
}

/// The in-call participant view (milestone call-ui): a grid of reusable [`Participant`]
/// tiles, one per identity currently IN `space`'s call (folded from the propagated
/// [`CallEvent`] stream), shown above the message feed while WE are in that call. Pairs
/// each participant with the cached profile for its look, the live `speaking` set for its
/// ring, and the persisted per-user volume for its slider. Discord-like: see who's in,
/// who's talking, and balance each person. The later video milestone swaps the tile's
/// media slot for a video surface and this list for a responsive grid.
#[component]
fn CallView(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let Some(session) = ui.session.read().clone() else {
        return rsx! {};
    };
    // Only the people in OUR room (the channel whose call we are in).
    let Some(room) = ui.call_rooms.read().get(&space).copied() else {
        return rsx! {};
    };
    let participants = call_room_members(ui, &space, &room);
    if participants.is_empty() {
        return rsx! {};
    }
    let profiles = ui.profiles.read().clone();
    let speaking = ui.speaking.read().get(&space).cloned().unwrap_or_default();
    let settings = ui.settings.read().clone();
    let my_name = local_display_name(&settings, &session.username);
    let muted = *ui.muted.read();
    // Per-participant call pings (keyed by identity), read off the media connection's
    // RTT. Absent for self and until the first ~2 s poll arrives.
    let pings = ui.rtt.read().clone();
    // Who says they share (watched or not), whose shares we watch, and who watches ours.
    let announced = ui
        .announced_sharers
        .read()
        .get(&space)
        .cloned()
        .unwrap_or_default();
    let watched = ui.watching.read().get(&space).cloned().unwrap_or_default();
    let my_watchers = ui.share_watchers.read().get(&space).map_or(0, Vec::len);
    // Who is currently screen-sharing in this space (idle-pruned in the event pump).
    let sharers = ui
        .screen_sharers
        .read()
        .get(&space)
        .cloned()
        .unwrap_or_default();
    // The expanded (theater) sharer for THIS space, if still actively sharing. A stale
    // focus (sharer stopped / left) self-corrects to the normal grid.
    let focused_id = ui
        .focused_share
        .read()
        .clone()
        .filter(|(ch, id)| ch == &space && sharers.contains(id))
        .map(|(_, id)| id);
    let count = participants.len();
    let grid_class = if focused_id.is_some() {
        "call-grid theater"
    } else {
        "call-grid"
    };

    rsx! {
        section { class: "call-view", "aria-labelledby": "call-view-heading",
            div { class: "call-view-header",
                h2 { class: "sr-only", id: "call-view-heading", "Voice call" }
                span { class: "call-view-count",
                    span { class: "call-panel-dot", "aria-hidden": "true" }
                    if count == 1 { "1 in the call" } else { "{count} in the call" }
                }
                if focused_id.is_some() {
                    button {
                        class: "call-btn call-unexpand",
                        title: "Back to the participant grid",
                        "aria-label": "Back to the participant grid",
                        onclick: move |_| ui.focused_share.clone().set(None),
                        Icon { name: IconName::Minimize, size: 16 }
                        "Minimize"
                    }
                }
            }
            div { class: "{grid_class}",
                for identity in participants.iter() {
                    {
                        let is_self = identity == &session.me;
                        let (name, color) = if is_self {
                            (my_name.clone(), settings.message_color.clone())
                        } else if let Some(p) = profiles.get(identity) {
                            (p.display_name.clone(), p.color.clone())
                        } else {
                            (
                                profile::short_label(identity),
                                profile::color_for_identity(identity),
                            )
                        };
                        let initial = profile::avatar_initial(&name, identity);
                        let avatar = profiles.get(identity).and_then(|p| p.avatar.clone());
                        let is_speaking = speaking.contains(identity);
                        // A tile shows a <video> when that participant is sharing — including
                        // our own (the runner emits a local self-preview frame for us).
                        let is_sharing = sharers.contains(identity);
                        let is_focused = focused_id.as_ref() == Some(identity);
                        let percent = settings
                            .volumes
                            .get(&profile::identity_hex(identity))
                            .map_or(DEFAULT_VOLUME_PERCENT, |g| settings::gain_to_percent(*g));
                        // No ping on our own tile (we measure RTT to others only).
                        let ping = if is_self {
                            None
                        } else {
                            pings.get(identity).copied()
                        };
                        rsx! {
                            Participant {
                                key: "{identity.0:?}",
                                space: space.clone(),
                                identity: identity.clone(),
                                name,
                                color,
                                initial,
                                avatar,
                                is_self,
                                speaking: is_speaking,
                                volume_percent: percent,
                                muted,
                                sharing: is_sharing,
                                focused: is_focused,
                                ping,
                                announced: !is_self && announced.contains(identity),
                                watching: watched.contains(identity),
                                watchers: if is_self { my_watchers } else { 0 },
                            }
                        }
                    }
                }
            }
        }
    }
}

/// A header + run of consecutive lines from one author (Discord-style grouping).
struct Group {
    /// The author — clicking the header opens their profile card.
    identity: IdentityId,
    name: String,
    color: String,
    /// The author's status line, if any (shown as a tooltip on the name).
    status: String,
    initial: char,
    /// The author's avatar bytes if we hold them; `None` renders the initial circle.
    avatar: Option<AvatarImage>,
    lines: Vec<Line>,
}

/// What a rendered line carries: a post (its quoted reply target, text as markdown
/// and attachments) or the unsupported placeholder. A post also carries its resolved
/// @-mention targets (empty for a plain post), so the markdown view can highlight
/// `@Name` runs.
#[derive(Clone, PartialEq)]
enum LineBody {
    /// A post, as it reads now (its winning edit applied).
    Post {
        /// The quoted reply target, if this post replies: the replied-to id (the jump
        /// anchor) and the resolved quote (author + snippet), or `None` when the
        /// target is gone / not in the loaded window (rendered as `‹message deleted›`,
        /// not clickable).
        reply: Option<(MessageId, Option<ReplyPreview>)>,
        /// The text (empty for an attachment-only post), rendered as markdown.
        text: String,
        /// The captured @-mentions, resolved to current names for highlighting.
        mentions: Vec<render::markdown::MentionTarget>,
        /// The attached files, each rendered as an inline image/video or a card.
        attachments: Vec<FileRef>,
    },
    /// An op whose CONTENT this build does not understand (a [`Content::Unknown`]
    /// placeholder for a kind from a newer build), or a post that fails validation.
    /// Rendered as a muted "unsupported message — update" line, still attributed to
    /// its author so you see WHO sent it and know to update.
    Unsupported,
}

/// A one-line quoted preview of a reply's target message: the author's display name and
/// a truncated, single-line snippet of its content. Resolved at render time from the
/// space's loaded message list (see [`reply_preview`]); a `None` preview means the
/// target is gone / not in the loaded window, rendered as `‹message deleted›`.
#[derive(Clone, PartialEq)]
struct ReplyPreview {
    author: String,
    snippet: String,
}

/// Max chars of a quoted-reply snippet before it is truncated with an ellipsis.
const REPLY_SNIPPET_MAX: usize = 80;

/// Resolve a reply's `reply_to` target within the space's loaded `list` into a quoted
/// preview (author name + one-line snippet), or `None` if the target is not in the
/// loaded window — gone, expired, or simply above the loaded history (rendered as
/// `‹message deleted›`). PURE + unit-tested. `name_of` resolves the target author's id
/// to its current display name.
fn reply_preview(
    list: &[Message],
    quoted: &HashMap<MessageId, Message>,
    revisions: &revisions::Revisions,
    reply_to: &MessageId,
    name_of: impl Fn(&IdentityId) -> String,
) -> Option<ReplyPreview> {
    if revisions.is_deleted(reply_to) {
        return None;
    }
    // A target above the loaded pages comes from the quoted-targets side map.
    let target = list
        .iter()
        .find(|m| &m.id == reply_to)
        .or_else(|| quoted.get(reply_to))?;
    // Quote the target as it reads now: its newest edit, if any.
    let snippet = match revisions.edits.get(reply_to) {
        Some(edit) => edit.text.split_whitespace().collect::<Vec<_>>().join(" "),
        None => content_snippet(&target.content),
    };
    Some(ReplyPreview {
        author: name_of(&target.author),
        snippet: truncate_snippet(&snippet, REPLY_SNIPPET_MAX),
    })
}

/// A one-line plain-text snippet of a message's content for a quoted preview: the body
/// text for chat kinds, a paperclip + filename for a file, a short label for
/// call/reaction/unknown. All interior whitespace (incl. newlines) collapses to single
/// spaces so the preview always renders on one line.
fn content_snippet(content: &Content) -> String {
    let raw = match content {
        Content::Post(post) => post_snippet(&post.text, &post.attachments),
        Content::Call(_) => "started a call".to_string(),
        Content::Reaction(_) => "reaction".to_string(),
        Content::Unknown { .. } => "unsupported message".to_string(),
        Content::Emoji(change) => format!(":{}:", change.name),
        Content::Edit { text, .. } => text.clone(),
        Content::Delete { .. } => "deleted a message".to_string(),
        Content::Moderate { .. } => "removed a message".to_string(),
        Content::Channel(ChannelChange::Create { name }) => format!("created #{name}"),
        Content::Channel(ChannelChange::CreateVoice { name }) => {
            format!("created the voice channel {name}")
        }
        Content::Channel(ChannelChange::Rename { name, .. }) => {
            format!("renamed a channel to #{name}")
        }
        Content::Channel(ChannelChange::Delete { .. }) => "deleted a channel".to_string(),
        Content::Channel(ChannelChange::Topic { .. }) => "set a channel topic".to_string(),
        Content::Channel(ChannelChange::Arrange { .. }) => "moved a channel".to_string(),
        Content::Pin(_) => "pinned a message".to_string(),
        Content::Vote(_) => "voted in a poll".to_string(),
        Content::Policy(_) => "changed a space setting".to_string(),
        Content::Channel(ChannelChange::Private { .. }) => {
            "invited people to a private channel".to_string()
        }
        Content::Leave => "left the space".to_string(),
        Content::Admission(_) => "join request".to_string(),
        Content::Personal(_) => "updated a personal setting".to_string(),
    };
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A one-line snippet of an already-built [`LineBody`], for the reply-draft banner when
/// the user clicks ↩ on a rendered line (mirrors [`content_snippet`], but over the
/// view-model rather than the raw [`Content`]).
fn line_body_snippet(body: &LineBody) -> String {
    let raw = match body {
        LineBody::Post {
            text, attachments, ..
        } => post_snippet(text, attachments),
        LineBody::Unsupported => "unsupported message".to_string(),
    };
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// What a post reads as in one line: its text, else its first attachment's name
/// (with a page icon).
fn post_snippet(text: &str, attachments: &[FileRef]) -> String {
    match attachments.first() {
        Some(file) if text.trim().is_empty() => format!("📄 {}", file.name),
        _ => render::markdown::hide_spoilers(text),
    }
}

/// Truncate a snippet to at most `max` CHARS (not bytes — never splits a multi-byte
/// char), appending an ellipsis when cut.
fn truncate_snippet(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let kept: String = s.chars().take(max).collect();
    format!("{kept}…")
}

/// The DOM anchor id for a rendered message, used as the jump-to target by a reply's
/// quoted preview (`scrollIntoView`). Stable per message: the full lowercase hex of its
/// content-addressed id.
fn msg_anchor(id: &MessageId) -> String {
    let mut s = String::with_capacity(4 + 64);
    s.push_str("msg-");
    for b in id.0 {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Scroll the feed to the message whose DOM anchor is `anchor` (`msg-<hex>`) and flash
/// it briefly, via `document::eval` (the webview owns the scroll — there is eval
/// precedent for the global key listener / screen JS). A no-op in JS if the target is
/// not currently mounted (e.g. above the loaded window); `anchor` is `msg-` + hex, so
/// there is nothing to escape.
fn jump_to_message(anchor: String) {
    spawn(async move {
        let js = format!(
            "(() => {{ const el = document.getElementById('{anchor}'); if (el) {{ \
             el.scrollIntoView({{ behavior: 'smooth', block: 'center' }}); \
             el.classList.add('msg-flash'); \
             setTimeout(() => el.classList.remove('msg-flash'), 1200); }} }})()"
        );
        let _ = document::eval(&js).await;
    });
}

/// One rendered message line, plus the state the feed needs to style it and (for a
/// failed own send) offer resend/delete.
struct Line {
    id: MessageId,
    time: String,
    body: LineBody,
    /// `Some` only for OUR OWN unsettled messages; `None` = a peer's, or a settled
    /// own send (rendered as normal text).
    send: Option<SendStatus>,
    /// Set when this is an @-mention that targets the LOCAL identity — styled
    /// "mentioned you". Display-derived (a rename can't change the captured ids).
    mentions_me: bool,
    /// The reaction chips attached to THIS message, folded from the space's
    /// ordered [`Content::Reaction`] stream (see [`harmony_model::fold_reactions`]). Empty = none.
    reactions: Vec<ReactionChip>,
    /// The space custom emoji (#90) whose `:name:` appears in this line's text, so
    /// the render can substitute the ones whose image is held. Empty = none.
    emoji: Vec<custom_emoji::SpaceEmoji>,
    /// What the local user may do to this line and how it reads now.
    revise: LineRevise,
    /// Pinned tag, poll card and thread chip (see [`community::LineExtras`]).
    extras: community::LineExtras,
}

/// The edit/delete view-state of one line: whether it is ours (✎ / 🗑 shown),
/// whether it has been edited, and what an edit box starts from.
#[derive(Clone, PartialEq)]
struct LineRevise {
    /// The local user wrote it (so they may delete it, and edit it if `editable`).
    own: bool,
    /// Who wrote it (a moderator's removal names them, and needs to outrank them).
    author: IdentityId,
    /// Its kind can be edited (text, mention or reply).
    editable: bool,
    /// It shows an "(edited)" tag.
    edited: bool,
    /// The message whose send status the line shows and whose Resend / Discard act:
    /// the newest edit when the line was edited, else the line's own message.
    send_id: MessageId,
    /// The text as it reads now (what an edit box starts with); empty when not
    /// editable.
    text: String,
    /// The line's current @-mentions as (display name, id), so an edit can keep the
    /// ones whose `@Name` survives.
    mentions: Vec<(String, IdentityId)>,
}

/// One reaction chip on a message: an emoji glyph, how many distinct reactors chose
/// it, whether the LOCAL user is among them (own → highlight + toggle-off), and the
/// reactor display names (for the tooltip). Pure derived view-state — the propagation
/// is the engine's; the app only folds the log into counts.
#[derive(Clone, PartialEq)]
struct ReactionChip {
    /// The emoji itself (a click toggles exactly this one).
    emoji: EmojiRef,
    /// The display glyph for a Unicode emoji; empty for a custom one (#90), which
    /// renders from its image (or as `:name:` until the image is held).
    glyph: String,
    count: usize,
    reacted_by_me: bool,
    reactors: Vec<String>,
}

/// A standalone, centered status line in the feed (e.g. "alice started a call",
/// "Call ended"), derived from the folded [`CallEvent`] stream. It breaks author
/// grouping and renders grey.
struct SystemLine {
    /// A render key that stays the same for this line across feed rebuilds (see
    /// [`FeedItem::key`]).
    key: String,
    time: String,
    text: String,
    /// A security warning (R7) that must stand out from the grey status lines.
    warning: bool,
}

/// One item in the rendered feed: a run of one author's chat lines, or a standalone
/// system status line interleaved at its timeline position.
enum FeedItem {
    Group(Group),
    System(SystemLine),
    /// A day divider ("Today", "Yesterday", a date) before the first line of a day
    /// (R3). `key` is the day itself, so it is stable across rebuilds.
    Day {
        key: String,
        label: String,
    },
    /// The "new since you were last here" divider, before the first line by someone
    /// else above the channel's read watermark as it stood when the channel opened.
    New,
}

impl FeedItem {
    /// A render key that is STABLE across rebuilds: a group is keyed by its first
    /// line's message id, a system line by its source (see [`SystemLine::key`]). An
    /// index key would shift every item by one each time the feed window
    /// ([`FEED_WINDOW_MESSAGES`]) slides, forcing every rendered item to re-diff.
    fn key(&self) -> String {
        match self {
            FeedItem::Group(group) => group
                .lines
                .first()
                .map(|line| format!("g{}", short_hex(&line.id.0)))
                .unwrap_or_default(),
            FeedItem::System(line) => line.key.clone(),
            FeedItem::Day { key, .. } => key.clone(),
            FeedItem::New => "new-divider".to_string(),
        }
    }
}

/// The first 8 bytes of a 32-byte id as hex: plenty to key a space's feed items.
fn short_hex(bytes: &[u8; 32]) -> String {
    bytes[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// How many of a space's most recent messages the feed renders at first. Older
/// ones stay loaded (reactions, reply previews and call state still fold over the
/// whole log) but are not turned into DOM until the user asks for them with "Show
/// older messages", which widens the window by this much again. Keeps a long
/// channel's render cost and webview DOM size bounded instead of growing with its
/// whole history.
pub(crate) const FEED_WINDOW_MESSAGES: usize = 150;

/// How many recent messages a newcomer is shared, for the settings text.
pub(crate) const NEWCOMER_HISTORY_LABEL: usize = harmony_engine::NEWCOMER_HISTORY_OPS;

/// Widen the feed window by one page of older messages, keeping the message the user
/// is looking at in place: the newly rendered history appears ABOVE it, so without
/// this the viewport would stay at the same `scrollTop` and jump into the new rows.
/// The distance from the bottom is recorded before the render and restored after it.
///
/// When fewer than a page of the channel's loaded lines are still hidden and the
/// store holds older ones, the next page is loaded first (see
/// [`helpers::load_older_page`]).
fn show_older_messages(mut ui: Ui, space: SpaceId, channel: ChannelId, hidden: usize) {
    spawn(async move {
        let _ = document::eval(
            "{ const f = document.querySelector('.feed'); \
               if (f) window.__harmonyFeedFromBottom = f.scrollHeight - f.scrollTop; }",
        )
        .await;
        let in_store = ui.history_more.peek().contains(&(space.clone(), channel));
        if in_store && hidden < FEED_WINDOW_MESSAGES {
            let handle = ui.session.peek().as_ref().map(|s| s.handle.clone());
            if let Some(handle) = handle {
                load_older_page(ui, &handle, &space, channel).await;
            }
        }
        let wider = ui.feed_window.peek().saturating_add(FEED_WINDOW_MESSAGES);
        ui.feed_window.set(wider);
        // Two frames: the first lets Dioxus apply the edits, the second runs after
        // the resulting layout.
        let _ = document::eval(
            "requestAnimationFrame(() => requestAnimationFrame(() => { \
               const f = document.querySelector('.feed'); \
               const d = window.__harmonyFeedFromBottom; \
               if (f && typeof d === 'number') f.scrollTop = f.scrollHeight - d; }))",
        )
        .await;
    });
}

#[component]
fn Feed() -> Element {
    let ui = use_context::<Ui>();

    // Keep the feed pinned to the newest message — but only when that is where the
    // reader is. This hook must run every render, so it precedes the early returns
    // below. Reading the signals inside subscribes the effect to them; the decision
    // (`feed_scroll`) is pure: a space switch or our own new message always jumps to
    // the bottom, another new message only if the reader was already at the bottom
    // (tracked in JS by a passive scroll listener), and a change in some OTHER space
    // does nothing. `requestAnimationFrame` scrolls after layout; no feed = no-op.
    let messages = ui.messages;
    let selected = ui.selected;
    let last_seen = use_hook(|| std::rc::Rc::new(std::cell::RefCell::new(None)));
    // Groups by people we blocked that the reader chose to show (by group key).
    let mut revealed = use_signal(HashSet::<String>::new);
    // Files are being dragged over the chat (the drop overlay shows).
    let mut drop_hover = use_signal(|| false);
    // Bumped by every dragover and dragleave: a hide of the drop overlay waits and
    // goes ahead only if nothing bumped it since (see the overlay's `ondragleave`).
    let drop_leave = use_hook(|| std::rc::Rc::new(std::cell::Cell::new(0u64)));
    let drop_leave_out = drop_leave.clone();
    use_effect(move || {
        let space = selected.read().clone();
        let channel = space
            .as_ref()
            .map(|space| channel_in_view(&ui.selected_channel.read(), &ui.models.read(), space));
        let map = messages.read();
        let last = space.as_ref().zip(channel).and_then(|(space, channel)| {
            map.get(space)?
                .iter()
                .rev()
                .find(|m| shows_in_channel(m, &channel))
        });
        let me = ui.session.peek().as_ref().map(|s| s.me.clone());
        let now = space
            .clone()
            .zip(channel)
            .map(|view| (view, last.map(|m| m.id.clone())));
        let force = feed_scroll(
            last_seen.borrow().as_ref(),
            now.as_ref(),
            last.map(|m| &m.author),
            me.as_ref(),
        );
        *last_seen.borrow_mut() = now;
        drop(map);
        let Some(force) = force else {
            return;
        };
        spawn(async move {
            let _ = document::eval(&feed_scroll_js(force)).await;
        });
    });

    let Some(session) = ui.session.read().clone() else {
        return rsx! {};
    };
    let Some(space) = ui.selected.read().clone() else {
        return rsx! {
            div { class: "feed-wrap",
                onboarding::Home {}
            }
        };
    };

    let settings = ui.settings.read();
    let my_name = local_display_name(&settings, &session.username);
    // Borrow the space's history in place: a space can hold thousands of
    // messages, and cloning them on every render cost more than folding them.
    let messages = ui.messages.read();
    let list: &[Message] = messages.get(&space).map_or(&[], Vec::as_slice);
    let notices = ui.feed_notices.read();
    let feed_notices: &[FeedNotice] = notices.get(&space).map_or(&[], Vec::as_slice);
    let models = ui.models.read();
    let empty_model = harmony_model::SpaceModel::default();
    let model = models.get(&space).unwrap_or(&empty_model);
    let channel = channel_in_view(&ui.selected_channel.read(), &models, &space);
    // Local feed notices are space-wide; they show in #general.
    let feed_notices = if channel.is_general() {
        feed_notices
    } else {
        &[]
    };
    // Render only the channel's newest `feed_window` lines (see `FEED_WINDOW_MESSAGES`).
    let (first_shown, older) = feed_window_start(list, &channel, *ui.feed_window.read());
    let new_after = ui
        .new_since
        .read()
        .as_ref()
        .filter(|(s, c, _)| *s == space && *c == channel)
        .map(|(_, _, marker)| *marker);
    let channel_name = model
        .channels
        .get(&channel)
        .map_or_else(|| ChannelId::GENERAL_NAME.to_string(), |c| c.name.clone());
    let quoted_map = ui.reply_targets.read();
    let no_quotes = HashMap::new();
    let quoted = quoted_map.get(&space).unwrap_or(&no_quotes);
    // Older lines may also wait in the store, beyond the loaded pages.
    let older_in_store = ui.history_more.read().contains(&(space.clone(), channel));
    let items = build_feed(
        list,
        quoted,
        model,
        &session.me,
        &my_name,
        &settings.message_color,
        &settings.status,
        &ui.profiles.read(),
        &ui.send_status.read(),
        feed_notices,
        channel,
        first_shown,
        feed::today(),
        new_after,
    );
    drop((messages, models, notices, settings, quoted_map));
    let invite_space = space.clone();
    // R8: where an unsent message of ours is: on its way to the members who are
    // online or to the space's relay, or waiting on this device for a peer. A
    // conversation holds its sends while the two people share no space.
    let dm = direct::summary(ui, &space);
    let path = if dm
        .as_ref()
        .is_some_and(|d| direct::is_paused(d, &session.me))
    {
        status::SendPath::Held
    } else {
        status::send_path(status_inputs(ui, &space))
    };
    let dm_title = dm.as_ref().map(|d| direct::title(ui, d));
    let dm_note = dm.as_ref().is_some_and(|d| d.peer == session.me);
    let dm_request = dm.as_ref().is_some_and(|d| {
        matches!(
            d.status,
            harmony_runner::DirectStatus::RequestReceived { .. }
        )
    });
    // Posts by people we blocked fold into one line per group, until shown.
    let blocked = direct::blocked_now(ui);
    // The call participant view sits above the feed while we are in this space's call
    // (per-user volume + active-speaker indicators); it renders nothing otherwise.
    let in_call = ui.calls.read().contains(&space);

    let feed_label = format!("Messages in #{}", channel_name_in_view(ui, &space));
    let voice = is_voice_channel(ui, &space, &channel);
    let intro_icon = if voice {
        IconName::Volume
    } else {
        IconName::Hash
    };
    // A voice channel is named without the `#` its header icon replaces.
    let shown_name = channel_label(&channel_name, voice);
    // Files dragged over the chat: the drop overlay, and where a drop goes.
    let drop_target = (space.clone(), channel);
    let can_drop = !dm_request;
    rsx! {
        main { class: "feed-wrap",
            // Files dropped anywhere on the chat go to the upload tray above the message
            // box. Only a drag that carries files shows the overlay; dropping text into
            // the message box keeps working.
            ondragover: move |e| {
                if !can_drop {
                    return;
                }
                e.prevent_default();
                // A drag still over the chat: a pending hide of the overlay is off.
                drop_leave.set(drop_leave.get().wrapping_add(1));
                let files = e.files();
                if files.is_empty() {
                    return;
                }
                // A file that its source deletes when the drag ends (a macOS
                // screenshot thumbnail) is held now, while it still exists.
                let paths: Vec<_> = files.iter().map(|f| f.path()).collect();
                drop_hold::hold(&paths);
                if !*drop_hover.peek() {
                    drop_hover.set(true);
                }
            },
            ondrop: move |e| {
                drop_hover.set(false);
                let files = e.files();
                if !can_drop || files.is_empty() {
                    return;
                }
                e.prevent_default();
                upload_tray::take_in_drop(ui, drop_target.clone(), files);
            },
            if drop_hover() {
                div {
                    class: "drop-overlay",
                    "aria-hidden": "true",
                    // Hide a moment later, unless the drag comes back or drops. On
                    // Windows the drop arrives right AFTER a dragleave on the overlay;
                    // hiding at once took the overlay, the drop's target, out of the
                    // page first, so the drop was lost.
                    ondragleave: move |_| {
                        let gen = drop_leave_out.get().wrapping_add(1);
                        drop_leave_out.set(gen);
                        let pending = drop_leave_out.clone();
                        spawn(async move {
                            tokio::time::sleep(DROP_OVERLAY_HIDE_DELAY).await;
                            if pending.get() == gen {
                                drop_hover.set(false);
                            }
                        });
                    },
                    div { class: "drop-overlay-card",
                        Icon { name: IconName::Upload, size: 32 }
                        span { class: "drop-overlay-title", "Drop to attach" }
                        span { class: "drop-overlay-hint", "Up to {MAX_POST_ATTACHMENTS} files in one message" }
                    }
                }
            }
            if in_call {
                CallView { space: space.clone() }
            }
            // The message history. A `log` for screen-reader navigation, but NOT a live
            // region: new messages are spoken through the announcer instead, which
            // summarises catch-up bursts and stays quiet for "show older" and channel
            // switches. Focusable so it can be scrolled from the keyboard.
            div {
                class: "feed",
                id: "message-feed",
                role: "log",
                "aria-live": "off",
                "aria-label": "{feed_label}",
                tabindex: "0",
                if older > 0 || older_in_store {
                    button {
                        class: "feed-older",
                        onclick: {
                            let space = space.clone();
                            move |_| show_older_messages(ui, space.clone(), channel, older)
                        },
                        if older_in_store {
                            "Show older messages"
                        } else {
                            "Show older messages ({older} more)"
                        }
                    }
                } else {
                    // The start of the channel's history (R3, R4): what this place is,
                    // and, while it is empty, the action that fills it.
                    if let Some(name) = dm_title.clone() {
                        div { class: "feed-intro",
                            div { class: "feed-intro-hash", aria_hidden: "true",
                                Icon { name: if dm_note { IconName::Pencil } else { IconName::MessageSquare }, size: 32 }
                            }
                            h2 { class: "feed-intro-title", "{name}" }
                            p { class: "feed-intro-text",
                                if dm_note {
                                    "Keep notes, links and files here. Every device linked to your account sees them, and nobody else can."
                                } else if dm_request {
                                    "Accept to read their messages and reply. Until then they can't tell you've seen this."
                                } else {
                                    "This is the start of your conversation with {name}. It is end-to-end encrypted and carried by the spaces you share; no server keeps it."
                                }
                            }
                        }
                    } else {
                    div { class: "feed-intro",
                        div { class: "feed-intro-hash", aria_hidden: "true", Icon { name: intro_icon, size: 32 } }
                        h2 { class: "feed-intro-title", "Welcome to {shown_name}" }
                        p { class: "feed-intro-text",
                            "This is the start of {shown_name}. Messages here are end-to-end encrypted and kept on members' devices, not on a server."
                        }
                        if items.is_empty() {
                            div { class: "feed-intro-actions",
                                button {
                                    class: "btn-accent",
                                    onclick: move |_| open_invite(ui, invite_space.clone()),
                                    "Invite people"
                                }
                                span { class: "feed-intro-hint", "or say hello below." }
                            }
                        }
                    }
                    }
                }
                for item in items.iter() {
                    match item {
                        FeedItem::Day { key, label } => rsx! {
                            div { key: "{key}", class: "feed-day", role: "separator",
                                span { "{label}" }
                            }
                        },
                        FeedItem::New => rsx! {
                            div { key: "{item.key()}", class: "feed-new", role: "separator",
                                span { "New since you were last here" }
                            }
                        },
                        FeedItem::System(line) => rsx! {
                            div {
                                key: "{line.key}",
                                class: if line.warning { "msg-system warning" } else { "msg-system" },
                                role: if line.warning { "alert" },
                                span { class: "msg-system-text", "{line.text}" }
                                span { class: "msg-time mono", "{line.time}" }
                            }
                        },
                        FeedItem::Group(group) if blocked.contains(&group.identity)
                            && !revealed.read().contains(&item.key()) =>
                        {
                            let key = item.key();
                            let show = key.clone();
                            rsx! {
                                div { key: "{key}",
                                    direct::BlockedGroup {
                                        count: group.lines.len(),
                                        reveal: move |_| {
                                            revealed.write().insert(show.clone());
                                        },
                                    }
                                }
                            }
                        }
                        FeedItem::Group(group) => {
                            let on_avatar = group.identity.clone();
                            let on_name = group.identity.clone();
                            let key = item.key();
                            rsx! {
                                div { key: "{key}", class: "msg-group",
                                    // Mouse shortcut only: the author name below is the
                                    // keyboard / screen-reader way to the same profile.
                                    div {
                                        class: "avatar-click",
                                        title: "View profile",
                                        "aria-hidden": "true",
                                        onclick: move |_| open_profile_card(ui, on_avatar.clone()),
                                        AvatarCircle {
                                            color: group.color.clone(),
                                            initial: group.initial,
                                            avatar: group.avatar.clone(),
                                        }
                                    }
                                    div { class: "msg-body",
                                        div { class: "msg-head",
                                            button {
                                                class: "msg-author clickable",
                                                style: "{a11y::name_style(&group.color)}",
                                                title: "{group.status}",
                                                "aria-haspopup": "dialog",
                                                onclick: move |_| open_profile_card(ui, on_name.clone()),
                                                "{group.name}"
                                            }
                                            if !group.status.is_empty() {
                                                span { class: "msg-status", "{group.status}" }
                                            }
                                            if let Some(line) = group.lines.first() {
                                                span { class: "msg-time mono", "{line.time}" }
                                            }
                                        }
                                        for (n, line) in group.lines.iter().enumerate() {
                                            MsgLine {
                                                key: "{line.id.0:?}",
                                                time: line.time.clone(),
                                                continued: n > 0,
                                                path,
                                                space: space.clone(),
                                                id: line.id.clone(),
                                                author: group.name.clone(),
                                                body: line.body.clone(),
                                                send: line.send,
                                                mentions_me: line.mentions_me,
                                                reactions: line.reactions.clone(),
                                                emoji: line.emoji.clone(),
                                                revise: line.revise.clone(),
                                                extras: line.extras.clone(),
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Shown by the feed's scroll listener (`feed_scroll_js`) once the reader
            // has scrolled away from the newest messages.
            button {
                class: "jump-present",
                onclick: move |_| {
                    spawn(async move {
                        let _ = document::eval(JUMP_TO_PRESENT_JS).await;
                    });
                },
                "Jump to present ↓"
            }
            if dm_request {
                direct::RequestBar { space }
            } else {
                if dm.is_some() {
                    direct::RequestNote { space: space.clone() }
                }
                Composer { space, channel }
            }
        }
    }
}

/// The message box's caret listener: one listener per event on the DOCUMENT that acts
/// when the message box is the target, so it works even when this script runs before
/// the box is in the page (it did on Windows, and the caret was never tracked). Each
/// run points the listeners at its own channel to Rust, so a remounted box takes over.
const CARET_LISTENER_JS: &str = "window.__harmonyCaretSend = (pos) => dioxus.send(pos); \
     if (!window.__harmonyCaret) { window.__harmonyCaret = true; \
       ['keyup','click','select'].forEach(ev => document.addEventListener(ev, (e) => { \
         const el = e.target; \
         if (el && el.id === 'composer-input') window.__harmonyCaretSend(el.selectionStart); \
       }, true)); }";

/// How long the drop overlay stays after a drag leaves it, so a drop that follows at
/// once (Windows sends a dragleave just before its drop) still finds it.
const DROP_OVERLAY_HIDE_DELAY: std::time::Duration = std::time::Duration::from_millis(150);

/// Scroll the feed to its newest message (the "Jump to present" button).
const JUMP_TO_PRESENT_JS: &str = "{ const f = document.querySelector('.feed'); \
     if (f) f.scrollTo({ top: f.scrollHeight, behavior: 'smooth' }); }";

/// The right-hand members sidebar: every active member of the selected space,
/// each with their propagated name/colour/avatar (or the deterministic fallback
/// look), and a presence dot. Clicking a member opens their profile card. The
/// roster refreshes whenever the selected space changes; membership-change
/// events refresh it via the event pump.
#[component]
fn Members() -> Element {
    let ui = use_context::<Ui>();

    // Pull the roster + presence snapshot whenever the selected space changes
    // (covers click, programmatic select, and restart). This hook runs every
    // render, so it precedes the early returns below.
    use_effect(move || {
        let sel = ui.selected.read().clone();
        if let (Some(space), Some(session)) = (sel, ui.session.peek().clone()) {
            spawn(async move {
                refresh_members(ui, &session.handle, &space).await;
                refresh_presence(ui, &session.handle, &space).await;
            });
        }
    });

    let Some(space) = ui.selected.read().clone() else {
        return rsx! {};
    };
    let Some(session) = ui.session.read().clone() else {
        return rsx! {};
    };
    let roster = ui.members.read().get(&space).cloned().unwrap_or_default();
    let profiles = ui.profiles.read().clone();
    let presence = ui.presence.read().get(&space).cloned().unwrap_or_default();
    let member_status = ui
        .member_status
        .read()
        .get(&space)
        .cloned()
        .unwrap_or_default();
    let settings = ui.settings.read().clone();
    let verified_set = settings.verified.clone();
    let my_name = local_display_name(&settings, &session.username);
    let role_table = roles_ui::role_table(ui, &space);
    // Online first, then everyone else (offline or not heard from yet), each
    // under its own heading with a count (R5).
    let is_online = |id: &IdentityId| id == &session.me || presence.get(id).copied() == Some(true);
    let (online, offline): (Vec<IdentityId>, Vec<IdentityId>) =
        roster.iter().cloned().partition(|id| is_online(id));
    let sections = [("Online", online), ("Offline", offline)];

    rsx! {
        aside { class: "members", "aria-labelledby": "members-heading",
            h2 { class: "sr-only", id: "members-heading", "Members" }
            div { class: "members-list",
                for (title, list) in sections.iter() {
                    if !list.is_empty() {
                        h3 { class: "members-header", "{title} — {list.len()}" }
                    }
                    ul { class: "members-group",
                    for identity in list.iter() {
                    {
                        let is_me = identity == &session.me;
                        let (name, color) = if is_me {
                            (my_name.clone(), settings.message_color.clone())
                        } else if let Some(p) = profiles.get(identity) {
                            (p.display_name.clone(), p.color.clone())
                        } else {
                            (
                                profile::short_label(identity),
                                profile::color_for_identity(identity),
                            )
                        };
                        let initial = profile::avatar_initial(&name, identity);
                        let avatar = profiles.get(identity).and_then(|p| p.avatar.clone());
                        let on_click = identity.clone();
                        let on_ctx = identity.clone();
                        // In the member list the name takes the colour of the
                        // member's highest coloured role (the avatar keeps theirs).
                        let name_color = roles_ui::member_color(&role_table, identity)
                            .unwrap_or_else(|| color.clone());
                        let is_owner = role_table.is_owner(identity);
                        // Our own row is always online; for others, use the last
                        // heartbeat (absent = unknown until the first beat arrives).
                        let online = if is_me {
                            Some(true)
                        } else {
                            presence.get(identity).copied()
                        };
                        // The MANUAL status overlay: our own comes from Settings, others'
                        // from the live StatusChanged signal. Only SHOWN while online —
                        // `member_dot` ignores it offline, and the custom line is gated on
                        // online below.
                        let (manual_state, custom) = if is_me {
                            (settings.status_state, settings.status_custom.clone())
                        } else {
                            match member_status.get(identity) {
                                Some(s) => (s.state, s.custom.clone()),
                                None => (PresenceState::Active, String::new()),
                            }
                        };
                        let (dot_class, dot_title) = member_dot(online, Some(manual_state));
                        // Show the custom message ONLY while online and non-empty.
                        let show_custom = online == Some(true) && !custom.is_empty();
                        let on_key = identity.clone();
                        rsx! {
                            li {
                                key: "{identity.0:?}",
                                class: if online == Some(true) { "member-item" } else { "member-item away-from" },
                            button {
                                class: "member-row",
                                title: "Click to view profile · right-click for volume/mute",
                                "aria-haspopup": "dialog",
                                onclick: move |_| open_profile_card(ui, on_click.clone()),
                                // Shift+F10 / the Menu key opens the volume menu from the keyboard.
                                onkeydown: move |e| {
                                    if a11y::is_context_menu_key(&e) {
                                        e.prevent_default();
                                        open_user_menu_at_focus(ui, on_key.clone());
                                    }
                                },
                                // Right-click opens the per-user menu (volume + mute),
                                // anchored at the cursor — Discord-style.
                                oncontextmenu: move |e| {
                                    e.prevent_default();
                                    let p = e.client_coordinates();
                                    ui.user_menu.clone().set(Some(UserMenu {
                                        identity: on_ctx.clone(),
                                        x: p.x,
                                        y: p.y,
                                    }));
                                },
                                AvatarCircle {
                                    color: color.clone(),
                                    initial,
                                    avatar,
                                }
                                div { class: "member-id",
                                    div { class: "member-name-row",
                                        span { class: "member-name", style: "{a11y::name_style(&name_color)}", "{name}" }
                                        if is_owner {
                                            span { class: "member-owner", title: "Owns this space", "owner" }
                                        }
                                        if is_me {
                                            span { class: "member-you", "you" }
                                        }
                                        if !is_me && verified_set.contains(&profile::identity_hex(identity)) {
                                            verify::VerifiedBadge {
                                                class: "member-verified",
                                                label: "Verified: you compared safety codes".to_string(),
                                            }
                                        }
                                    }
                                    if show_custom {
                                        span { class: "member-status", title: "{custom}", "{custom}" }
                                    }
                                }
                                span { class: "{dot_class}", title: "{dot_title}", "aria-hidden": "true" }
                                span { class: "sr-only", "{a11y::presence_words(dot_title)}" }
                            }
                            }
                        }
                    }
                    }
                    }
                }
            }
        }
    }
}

/// One message line. Normal text for a peer's message or a settled own send;
/// greyed "sending…" while a send is in flight; a "not sent" note with Resend /
/// Delete actions for a failed own send. A hover ☺ affordance opens the react
/// picker; any reactions fold into a chips row beneath the body (M3).
#[component]
fn MsgLine(
    space: SpaceId,
    id: MessageId,
    /// Where an unsent line of ours is: on its way to peers or the relay, or
    /// waiting on this device (R8).
    path: status::SendPath,
    author: String,
    body: LineBody,
    send: Option<SendStatus>,
    mentions_me: bool,
    reactions: Vec<ReactionChip>,
    emoji: Vec<custom_emoji::SpaceEmoji>,
    revise: LineRevise,
    /// This line's time, for the screen-reader prefix of a continuation line.
    #[props(default)]
    time: String,
    /// Whether this is NOT the first line of its group (no visual header of its own).
    #[props(default)]
    continued: bool,
    extras: community::LineExtras,
) -> Element {
    let ui = use_context::<Ui>();
    let sr_author = author.clone();
    let reply_label = author.clone();
    // Editing this line in place / confirming its delete.
    let editing_here = ui.editing.read().as_ref().is_some_and(|d| d.id == id);
    let confirming_delete = ui.delete_confirm.read().as_ref() == Some(&id);
    // A settled line of someone else's can be removed by a member who may manage
    // messages and outranks its author (the engine checks again, on every member).
    let may_manage_messages =
        roles_ui::allowed(ui, &space, harmony_core_types::Permissions::MANAGE_MESSAGES);
    let may_moderate = ui.session.read().as_ref().is_some_and(|session| {
        roles_ui::role_table(ui, &space).may_moderate(&session.me, &revise.author)
    });
    let can_moderate = !revise.own && send.is_none() && may_moderate;
    let delete_author = revise.author.clone();
    let own_line = revise.own;
    let edit_ch = space.clone();
    let edit_id = id.clone();
    let edit_text = revise.text.clone();
    let delete_ch = space.clone();
    let delete_ask_id = id.clone();
    // Space custom emoji this line names whose image we hold (#90); one not held
    // yet stays literal `:name:` text until its auto-fetch lands.
    let emoji_targets: Vec<render::markdown::CustomEmojiTarget> = {
        let held = ui.files_held.read();
        emoji
            .iter()
            .filter(|e| held.contains(&e.image.hash))
            .map(|e| render::markdown::CustomEmojiTarget {
                name: e.name.clone(),
                src: file_asset::file_src(&e.image.hash, &e.image.mime, e.image.size),
            })
            .collect()
    };
    let line_class = match send {
        Some(SendStatus::Sending | SendStatus::Waiting) => "msg-line sending",
        Some(SendStatus::Failed) if path.failure_is_a_wait() => "msg-line sending",
        Some(SendStatus::Failed) => "msg-line failed",
        Some(SendStatus::Received) | None if mentions_me => "msg-line mentioned-me",
        Some(SendStatus::Received) | None => "msg-line",
    };
    // This line's own jump anchor (a reply elsewhere scrolls here).
    let anchor = msg_anchor(&id);
    let react_ch = space.clone();
    let react_id = id.clone();
    // Reply-draft inputs, captured before `body` is consumed by the match below: a
    // click on ↩ makes THIS message the composer's reply target (author + snippet
    // cached for the banner — see `ReplyTarget`).
    let reply_ch = space.clone();
    let reply_id = id.clone();
    let reply_snippet = truncate_snippet(&line_body_snippet(&body), REPLY_SNIPPET_MAX);
    // The right-click menu (`msg_menu`): the toolbar's actions plus Copy text, for a
    // settled line that is not being edited.
    let menu_for = (!editing_here && send.is_none()).then(|| msg_menu::MsgMenu {
        space: space.clone(),
        id: id.clone(),
        x: 0.0,
        y: 0.0,
        author_name: author.clone(),
        snippet: reply_snippet.clone(),
        text: revise.text.clone(),
        own: revise.own,
        can_edit: revise.own && revise.editable,
        can_delete: revise.own || can_moderate,
        can_pin: may_manage_messages,
        pinned: extras.pinned,
        threadable: extras.threadable,
        selection: String::new(),
        link: String::new(),
    });
    rsx! {
        // Focusable by script (tabindex -1): the message list's arrow keys move
        // between lines (see `keyboard`), and R / E / + / Delete act on the focused one;
        // Shift+F10 or the Menu key opens the right-click menu.
        div { id: "{anchor}", class: "{line_class}", tabindex: "-1",
            oncontextmenu: move |e| {
                let Some(menu) = menu_for.clone() else {
                    return;
                };
                e.prevent_default();
                let p = e.client_coordinates();
                msg_menu::open(ui, msg_menu::MsgMenu { x: p.x, y: p.y, ..menu });
            },
            // Screen readers: a continuation line names its author and time (the
            // visual group header is only on the first line).
            if continued {
                // Shown in the avatar gutter on hover or focus (R3).
                span { class: "msg-line-time mono", "aria-hidden": "true", "{time}" }
                span { class: "sr-only", "{sr_author}, {time}: " }
            }
            if editing_here {
                EditBox {
                    space: space.clone(),
                    id: id.clone(),
                    original: revise.text.clone(),
                    mentions: revise.mentions.clone(),
                }
            } else {
                match body {
                // A reply: the quoted preview of its target (clickable -> jump), then
                // the body (text with @-mention highlighting, then any attachments).
                LineBody::Post { reply: Some((target, preview)), text, mentions, attachments } => {
                    let jump = msg_anchor(&target);
                    let invites = invite::find_links(&text);
                    rsx! {
                        div { class: "reply-body",
                            match preview {
                                Some(p) => rsx! {
                                    button {
                                        class: "reply-quote",
                                        title: "Jump to message",
                                        onclick: move |_| jump_to_message(jump.clone()),
                                        span { class: "reply-quote-author", "{p.author}" }
                                        span { class: "reply-quote-snippet", "{p.snippet}" }
                                    }
                                },
                                None => rsx! {
                                    div { class: "reply-quote deleted", "‹message deleted›" }
                                },
                            }
                            if !text.is_empty() {
                                render::Markdown { text, mentions, emoji: emoji_targets.clone() }
                            }
                            for file in attachments {
                                FileAttachment { space: space.clone(), id: id.clone(), file }
                            }
                            for link in invites {
                                discover::InviteEmbed { link }
                            }
                        }
                    }
                }
                // A plain post: its text, then any attachments, then a card per
                // invite link in the text.
                LineBody::Post { reply: None, text, mentions, attachments } => {
                    let invites = invite::find_links(&text);
                    rsx! {
                        if !text.is_empty() {
                            render::Markdown { text, mentions, emoji: emoji_targets.clone() }
                        }
                        for file in attachments {
                            FileAttachment { space: space.clone(), id: id.clone(), file }
                        }
                        for link in invites {
                            discover::InviteEmbed { link }
                        }
                    }
                }
                LineBody::Unsupported => rsx! {
                    span { class: "msg-unsupported", "Unsupported message — update Harmony to view" }
                },
                }
                if revise.edited {
                    span { class: "msg-edited", title: "This message was edited", "(edited)" }
                }
                community::LineExtrasView { space: space.clone(), id: id.clone(), extras: extras.clone() }
            }
            if confirming_delete {
                DeleteConfirm {
                    space: space.clone(),
                    id: id.clone(),
                    author: revise.author.clone(),
                    own: revise.own,
                }
            }
            match send {
                // D5: another device has it. A quiet check, named for screen readers.
                Some(SendStatus::Received) => rsx! {
                    span {
                        class: "msg-tag received",
                        title: "Received: another device in this space has it.",
                        Icon { name: IconName::Check, size: 12 }
                        span { class: "sr-only", "Received" }
                    }
                },
                // R8: say where the message is, in peer-to-peer terms. With no server,
                // "sending…" can last hours, which reads as broken.
                Some(SendStatus::Waiting) => rsx! {
                    span {
                        class: "msg-tag waiting",
                        title: "Saved on this device. It goes out once you and this person share a space again.",
                        "Waiting for a shared space"
                    }
                },
                Some(SendStatus::Sending) if path == status::SendPath::Relay => rsx! {
                    span {
                        class: "msg-tag",
                        title: "Uploading it to this space's relay. Members get it from there, even if they are offline now.",
                        "Sending to the relay…"
                    }
                },
                Some(SendStatus::Sending) if path == status::SendPath::RelayDown => rsx! {
                    span {
                        class: "msg-tag waiting",
                        title: "The space's relay can't be reached right now. Members who are online get it directly; Harmony keeps trying the relay for everyone else.",
                        "Waiting for the relay"
                    }
                },
                Some(SendStatus::Sending) if path == status::SendPath::Held => rsx! {
                    span {
                        class: "msg-tag waiting",
                        title: "Saved on this device. It goes out when someone in this space is online.",
                        "Waiting for a peer"
                    }
                },
                Some(SendStatus::Sending) => rsx! {
                    span {
                        class: "msg-tag",
                        title: "Handing it to the members who are online.",
                        "Sending…"
                    }
                },
                Some(SendStatus::Failed) => {
                    // Resend / Discard act on what failed: the newest edit of an
                    // edited line (discarding it reverts the edit), else the line.
                    let resend_ch = space.clone();
                    let resend_id = revise.send_id.clone();
                    let delete_ch = space.clone();
                    let delete_id = revise.send_id.clone();
                    // Alone or unreachable is the expected state for a new space, not an
                    // error: say "not sent yet" calmly instead of in red (R8).
                    let (tag_class, tag_title, tag_text) = if matches!(
                        path,
                        status::SendPath::Relay | status::SendPath::RelayDown
                    ) {
                        (
                            "msg-tag waiting",
                            "The space's relay couldn't be reached yet. Harmony keeps trying; Retry sends it again now.",
                            "Not sent yet",
                        )
                    } else if path == status::SendPath::Held {
                        (
                            "msg-tag waiting",
                            "No one else in this space is online, so nobody could take it. Press Retry once someone is.",
                            "Not sent yet",
                        )
                    } else {
                        (
                            "msg-tag failed",
                            "This device could not hand it to anyone. Retry once you are back online.",
                            "Not sent",
                        )
                    };
                    rsx! {
                        span { class: "{tag_class}", title: "{tag_title}", "{tag_text}" }
                        button {
                            class: "msg-action",
                            "aria-label": "Resend message",
                            onclick: move |_| {
                                let Some(session) = ui.session.peek().clone() else {
                                    return;
                                };
                                let (ch, mid) = (resend_ch.clone(), resend_id.clone());
                                spawn(async move {
                                    if let Err(e) = session.handle.resend(ch, mid).await {
                                        tracing::warn!("resend failed: {e}");
                                    }
                                });
                            },
                            "Retry"
                        }
                        button {
                            class: "msg-action ghost",
                            "aria-label": "Discard unsent message",
                            onclick: move |_| {
                                let Some(session) = ui.session.peek().clone() else {
                                    return;
                                };
                                let (ch, mid) = (delete_ch.clone(), delete_id.clone());
                                spawn(async move {
                                    if let Err(e) = session.handle.delete_message(ch, mid).await {
                                        tracing::warn!("delete failed: {e}");
                                    }
                                });
                            },
                            "Delete"
                        }
                    }
                }
                None => rsx! {},
            }
            // Reaction chips beneath the body. Clicking a chip TOGGLES the local
            // user's own reaction (Remove if already reacted, else Add); the tooltip
            // lists the reactors. Hidden when the message has no reactions.
            if !reactions.is_empty() {
                div { class: "reactions",
                    for chip in reactions.iter() {
                        {
                            let chip_ch = space.clone();
                            let chip_id = id.clone();
                            let chip_emoji = chip.emoji.clone();
                            // A custom emoji (#90) shows its image once held, else
                            // `:name:`; a Unicode one its glyph.
                            let chip_key = match chip.emoji.custom() {
                                Some((name, image)) => {
                                    format!("{name}-{}", file_asset::hash_to_hex(&image.hash))
                                }
                                None => chip.glyph.clone(),
                            };
                            let chip_image = chip.emoji.custom().and_then(|(name, image)| {
                                ui.files_held.read().contains(&image.hash).then(|| {
                                    (
                                        name.to_string(),
                                        file_asset::file_src(&image.hash, &image.mime, image.size),
                                    )
                                })
                            });
                            let chip_label = match chip.emoji.custom() {
                                Some((name, _)) => format!(":{name}:"),
                                None => chip.glyph.clone(),
                            };
                            let op = if chip.reacted_by_me {
                                ReactionOp::Remove
                            } else {
                                ReactionOp::Add
                            };
                            let chip_class = if chip.reacted_by_me {
                                "reaction-chip mine"
                            } else {
                                "reaction-chip"
                            };
                            let tip = chip.reactors.join(", ");
                            let chip_aria = a11y::reaction_label(&chip_label, chip.count, chip.reacted_by_me);
                            rsx! {
                                button {
                                    key: "{chip_key}",
                                    class: "{chip_class}",
                                    title: "{tip}",
                                    "aria-label": "{chip_aria}",
                                    "aria-pressed": if chip.reacted_by_me { "true" } else { "false" },
                                    onclick: move |_| {
                                        let Some(session) = ui.session.peek().clone() else {
                                            return;
                                        };
                                        let (ch, tgt, emoji) = (
                                            chip_ch.clone(),
                                            chip_id.clone(),
                                            chip_emoji.clone(),
                                        );
                                        spawn(async move {
                                            if let Err(e) = session
                                                .handle
                                                .send_op(ch, Content::Reaction(Reaction { target: tgt, emoji, op }), None)
                                                .await
                                            {
                                                tracing::warn!("toggle reaction failed: {e}");
                                            }
                                        });
                                    },
                                    match &chip_image {
                                        Some((name, src)) => rsx! {
                                            img { class: "reaction-custom", src: "{src}", alt: ":{name}:" }
                                        },
                                        None => rsx! {
                                            span { class: "reaction-glyph", "{chip_label}" }
                                        },
                                    }
                                    span { class: "reaction-count", "{chip.count}" }
                                }
                            }
                        }
                    }
                }
            }
            // ONE floating toolbar of line actions (Discord-style), after the content
            // in reading order (CSS floats it at the top-right) so a screen reader
            // hears the message first. Revealed on hover OR keyboard focus.
            // Shift-click on delete skips the confirm.
            if !editing_here && send.is_none() {
            div { class: "msg-toolbar", role: "group", "aria-label": "Message actions",
                button {
                    class: "msg-tool react-btn",
                    title: "Add reaction",
                    "aria-label": "Add reaction",
                    "aria-haspopup": "dialog",
                    onclick: move |e| {
                        let p = e.client_coordinates();
                        let (space, target) = (react_ch.clone(), react_id.clone());
                        // From the keyboard there is no pointer position: anchor under
                        // the focused button instead.
                        if p.x == 0.0 && p.y == 0.0 {
                            spawn(async move {
                                let (x, y) = focused_anchor().await;
                                ui.react_picker.clone().set(Some(ReactPicker { space, target, x, y }));
                            });
                        } else {
                            ui.react_picker
                                .clone()
                                .set(Some(ReactPicker { space, target, x: p.x, y: p.y }));
                        }
                    },
                    Icon { name: IconName::Smile, size: 18 }
                }
                button {
                    class: "msg-tool reply-btn",
                    title: "Reply",
                    "aria-label": "Reply to {reply_label}",
                    onclick: move |_| {
                        ui.replying_to
                            .clone()
                            .set(Some(ReplyTarget {
                                space: reply_ch.clone(),
                                id: reply_id.clone(),
                                author: author.clone(),
                                snippet: reply_snippet.clone(),
                            }));
                        // Type the reply straight away (mouse or the R key), as in
                        // Discord: the focus moves to the message box.
                        focus_composer();
                    },
                    Icon { name: IconName::Reply, size: 18 }
                }
                community::LineTools {
                    space: space.clone(),
                    id: id.clone(),
                    pinned: extras.pinned,
                    threadable: extras.threadable,
                    can_pin: may_manage_messages,
                }
                if revise.own && revise.editable && !editing_here {
                    button {
                        class: "msg-tool edit-btn",
                        title: "Edit",
                        "aria-label": "Edit message",
                        onclick: move |_| {
                            ui.editing
                                .clone()
                                .set(Some(EditDraft {
                                    space: edit_ch.clone(),
                                    id: edit_id.clone(),
                                    text: edit_text.clone(),
                                }));
                        },
                        Icon { name: IconName::Pencil, size: 18 }
                    }
                }
                if (revise.own || can_moderate) && !editing_here {
                    button {
                        class: "msg-tool delete-btn",
                        title: if own_line {
                            "Delete for everyone (Shift-click to skip the confirm)"
                        } else {
                            "Remove this message for everyone (Shift-click to skip the confirm)"
                        },
                        "aria-label": if own_line {
                            "Delete message for everyone"
                        } else {
                            "Remove this person's message for everyone"
                        },
                        onclick: move |e| {
                            if e.modifiers().shift() {
                                delete_for_everyone(
                                    ui,
                                    delete_ch.clone(),
                                    delete_ask_id.clone(),
                                    delete_author.clone(),
                                    own_line,
                                );
                            } else {
                                ui.delete_confirm.clone().set(Some(delete_ask_id.clone()));
                            }
                        },
                        Icon { name: IconName::Trash, size: 18 }
                    }
                }
            }
            }
        }
    }
}

/// Delete a message for everyone, reporting a failure as a toast: our `own` one
/// with a `Delete`, someone else's (as a moderator) with a `Moderate`.
fn delete_for_everyone(ui: Ui, space: SpaceId, id: MessageId, author: IdentityId, own: bool) {
    ui.delete_confirm.clone().set(None);
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    // `spawn_forever`: closing the confirm (just above) unmounts the component
    // this runs in, which would cancel a scoped `spawn` before the delete is sent.
    dioxus::core::spawn_forever(async move {
        if let Err(e) = session
            .handle
            .send_op(
                space,
                if own {
                    Content::Delete { target: id }
                } else {
                    Content::Moderate { target: id, author }
                },
                None,
            )
            .await
        {
            tracing::warn!("delete for everyone failed: {e}");
            show_notice(ui, "Couldn't delete that message.".to_string());
        }
    });
}

/// Save the in-place edit of `id`: an unchanged text just closes the box, an empty
/// one asks to delete the message instead (as Discord does), and an over-long one
/// stays open with a toast (an edit cannot fall back to a file the way a long new
/// message does).
fn save_edit(
    ui: Ui,
    space: SpaceId,
    id: MessageId,
    original: &str,
    previous_mentions: &[(String, IdentityId)],
) {
    let Some(draft) = ui.editing.peek().clone() else {
        return;
    };
    let text = draft.text.trim().to_string();
    if text == original.trim() {
        ui.editing.clone().set(None);
        return;
    }
    if text.is_empty() {
        ui.editing.clone().set(None);
        ui.delete_confirm.clone().set(Some(id));
        return;
    }
    if text.len() > MAX_POST_TEXT_BYTES {
        show_notice(
            ui,
            "That edit is too long to send. Shorten it, or send it as a new message.".to_string(),
        );
        return;
    }
    let mentions = revisions::kept_mentions(&text, previous_mentions);
    ui.editing.clone().set(None);
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    // `spawn_forever`: closing the edit box (just above) unmounts the component
    // this runs in, and a scoped `spawn` would be cancelled with it before the
    // edit is sent.
    dioxus::core::spawn_forever(async move {
        if let Err(e) = session
            .handle
            .send_op(
                space,
                Content::Edit {
                    target: id,
                    text,
                    mentions,
                },
                None,
            )
            .await
        {
            tracing::warn!("edit failed: {e}");
            show_notice(ui, "Couldn't save that edit.".to_string());
        }
    });
}

/// The DOM id of the in-place edit box (only one is open at a time).
const EDIT_INPUT_ID: &str = "edit-input";

/// The in-place edit box that replaces a line's body while it is being edited.
/// Enter saves, Shift+Enter adds a new line, Esc cancels. It has no autocomplete:
/// an edit keeps the @-mentions whose `@Name` survives but cannot add new ones.
#[component]
fn EditBox(
    space: SpaceId,
    id: MessageId,
    original: String,
    mentions: Vec<(String, IdentityId)>,
) -> Element {
    let ui = use_context::<Ui>();
    // Focus the box with the caret at the end when it opens.
    use_effect(move || {
        spawn(async move {
            let _ = document::eval(&format!(
                "requestAnimationFrame(() => {{ const el = document.getElementById('{EDIT_INPUT_ID}'); \
                 if (el) {{ el.focus(); el.selectionStart = el.selectionEnd = el.value.length; }} }})"
            ))
            .await;
        });
    });
    let value = ui
        .editing
        .read()
        .as_ref()
        .map(|d| d.text.clone())
        .unwrap_or_default();
    let rows = value.split('\n').count().clamp(1, 10);
    let save = {
        let (space, id, original, mentions) = (
            space.clone(),
            id.clone(),
            original.clone(),
            mentions.clone(),
        );
        move || save_edit(ui, space.clone(), id.clone(), &original, &mentions)
    };
    let save_click = save.clone();
    rsx! {
        div { class: "edit-box",
            textarea {
                id: "{EDIT_INPUT_ID}",
                class: "edit-input",
                "aria-label": "Edit message",
                "aria-describedby": "edit-hint",
                value: "{value}",
                rows: "{rows}",
                "autocorrect": PROSE_AUTOCORRECT,
                "autocapitalize": PROSE_AUTOCAPITALIZE,
                spellcheck: PROSE_SPELLCHECK,
                // Enter saves the edit.
                "enterkeyhint": "done",
                oninput: move |e| {
                    if let Some(draft) = ui.editing.clone().write().as_mut() {
                        draft.text = e.value();
                    }
                },
                onkeydown: move |e| {
                    if e.key() == Key::Enter && !e.modifiers().shift() {
                        e.prevent_default();
                        save();
                    } else if e.key() == Key::Escape {
                        e.prevent_default();
                        ui.editing.clone().set(None);
                    }
                },
            }
            div { class: "edit-hint", id: "edit-hint",
                "Esc to "
                button {
                    class: "link-btn",
                    onclick: move |_| ui.editing.clone().set(None),
                    "cancel"
                }
                " · Enter to "
                button { class: "link-btn", onclick: move |_| save_click(), "save" }
            }
        }
    }
}

/// The inline "delete for everyone?" confirm shown under a line: our `own`, or
/// someone else's when we may manage messages.
#[component]
fn DeleteConfirm(space: SpaceId, id: MessageId, author: IdentityId, own: bool) -> Element {
    let ui = use_context::<Ui>();
    let (ask, verb) = if own {
        ("Delete this message for everyone?", "Delete")
    } else {
        ("Remove this person's message for everyone?", "Remove")
    };
    rsx! {
        div {
            class: "delete-confirm",
            id: "delete-confirm",
            role: "alertdialog",
            "aria-labelledby": "delete-confirm-title",
            onkeydown: move |e| {
                if a11y::is_escape(&e) {
                    ui.delete_confirm.clone().set(None);
                }
            },
            a11y::FocusScope { id: "delete-confirm", kind: a11y::ScopeKind::Dialog }
            span { id: "delete-confirm-title", "{ask}" }
            button {
                class: "msg-action danger",
                onclick: move |_| {
                    delete_for_everyone(ui, space.clone(), id.clone(), author.clone(), own)
                },
                "{verb}"
            }
            // Focus starts on the safe choice.
            button {
                class: "msg-action ghost",
                autofocus: true,
                onclick: move |_| ui.delete_confirm.clone().set(None),
                "Cancel"
            }
        }
    }
}

/// Bytes read+written per step when streaming a held file to disk via the native
/// Save dialog. Matches the `harmony-file` Range window (#24): large enough to keep
/// disk throughput up, small enough that a multi-hundred-MiB save never holds the
/// whole file in RAM.
const SAVE_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

/// Plan a streamed save as the sequence of `(offset, len)` byte ranges that tile
/// `[0, size)` in `chunk`-sized steps, the last range carrying the remainder.
///
/// Pure + total: `size == 0` (or a degenerate `chunk == 0`) yields an empty plan;
/// `size < chunk` yields a single `(0, size)` range. The ranges are contiguous and
/// non-overlapping, and their `len`s sum exactly to `size`, so the save loop reads
/// each with `read_blob_range` and writes it incrementally — never buffering the
/// whole blob (#24).
fn save_chunks(size: u64, chunk: u64) -> Vec<(u64, u64)> {
    if chunk == 0 {
        return Vec::new();
    }
    let mut plan = Vec::new();
    let mut offset = 0u64;
    while offset < size {
        let len = chunk.min(size - offset);
        plan.push((offset, len));
        offset += len;
    }
    plan
}

/// Stream a held file's bytes to a user-chosen path via the native Save dialog,
/// reading the blob in bounded [`SAVE_CHUNK_BYTES`] chunks (`read_blob_range`, a
/// genuine ranged disk read) and writing each chunk to the destination
/// incrementally — so a multi-hundred-MiB save never holds the whole file in RAM
/// (#24). `size` is the blob's known length (`FileRef::size`), which bounds the
/// chunk plan. Cancel is a no-op; success / failure surface as a notice toast, and
/// a read/write failure removes the partial file rather than leaving a silently
/// truncated one.
fn save_file_to_disk(ui: Ui, hash: [u8; 32], name: String, size: u64) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    spawn(async move {
        // Ask for the destination FIRST, so a cancel does no disk work at all.
        let Some(handle) = crate::file_dialog::AsyncFileDialog::new()
            .set_file_name(&name)
            .set_title("Save file")
            .save_file()
            .await
        else {
            return; // cancelled
        };
        use std::io::Write as _;
        let path = handle.path().to_path_buf();
        // Create (truncating) the destination, then write each chunk in order. We
        // never accumulate the chunks — each is read off disk, written, and dropped.
        let mut file = match std::fs::File::create(&path) {
            Ok(f) => f,
            Err(e) => {
                show_notice(ui, format!("Could not save: {e}"));
                return;
            }
        };
        for (offset, len) in save_chunks(size, SAVE_CHUNK_BYTES) {
            // Read ONLY this span off disk (covering bao chunks), never the whole blob.
            let chunk = match session.handle.read_blob_range(hash, offset, len).await {
                Ok(Some(bytes)) if bytes.len() as u64 == len => bytes,
                // None (gone / partial sync), a short read, or a typed error: stop and
                // discard the partial file rather than leave a truncated one behind.
                _ => {
                    drop(file);
                    let _ = std::fs::remove_file(&path);
                    show_notice(
                        ui,
                        "Could not save: file is no longer fully available.".to_string(),
                    );
                    return;
                }
            };
            if let Err(e) = file.write_all(&chunk) {
                drop(file);
                let _ = std::fs::remove_file(&path);
                show_notice(ui, format!("Could not save: {e}"));
                return;
            }
        }
        match file.flush() {
            Ok(()) => show_notice(ui, format!("Saved {}", handle.file_name())),
            Err(e) => {
                drop(file);
                let _ = std::fs::remove_file(&path);
                show_notice(ui, format!("Could not save: {e}"));
            }
        }
    });
}

/// A file attachment in the feed. If the local store holds the file (`files_held`),
/// an image or video renders inline, streamed by hash over the `harmony-file` asset
/// protocol, and any other file shows a card whose Save… streams it to disk (#24).
/// Otherwise a placeholder card shows the download progress while a fetch is in flight,
/// else a Download button that asks the runner to pull the bytes from the sender
/// (auto-fetch already tried on live receipt; this covers a sender who was offline then).
#[component]
fn FileAttachment(space: SpaceId, id: MessageId, file: FileRef) -> Element {
    let ui = use_context::<Ui>();
    let hash = file.hash;
    let held = ui.files_held.read().contains(&hash);
    let state = ui.file_state.read().get(&hash).copied();
    // History loaded at startup (or a space join) carries file refs whose blobs may
    // already be on disk from an earlier run; ask the runner once per mounted card. A
    // metadata lookup (`has_file`), so it never reads the file.
    use_hook(move || {
        if !ui.files_held.peek().contains(&hash) && ui.file_state.peek().get(&hash).is_none() {
            if let Some(session) = ui.session.peek().clone() {
                // Only ever ADD to the held set here: a click-to-fetch started
                // meanwhile owns `file_state`, so this check must not clear it.
                spawn(async move {
                    if let Ok(true) = session.handle.has_file(hash).await {
                        ui.files_held.clone().write().insert(hash);
                    }
                });
            }
        }
    });
    // The webview could not show this image or video (HEIC outside macOS, a codec it
    // lacks): fall back to the Save card instead of a broken preview.
    let mut preview_failed = use_signal(|| false);
    let size = profile::human_size(file.size);
    let icon = if file.is_image() {
        IconName::Image
    } else if file.is_video() {
        IconName::Film
    } else {
        IconName::File
    };

    if held {
        // Image/video stream by hash over the `harmony-file` asset protocol — no
        // per-render base64 clone and no bytes held in app memory; a <video> Range-seeks
        // (DEFERRED.md #38, #24). An <img> issues no Range, so its read is whole: images
        // above `MAX_UNRANGED_READ_BYTES` get the Save card instead of an inline preview.
        if file.is_image() && file.size <= file_asset::MAX_UNRANGED_READ_BYTES && !preview_failed()
        {
            let src = file_asset::file_src(&hash, &file.mime, file.size);
            let open = file.clone();
            return rsx! {
                button {
                    class: "file-link",
                    title: "{file.name}",
                    "aria-label": "Open image {file.name}",
                    "aria-haspopup": "dialog",
                    onclick: move |_| ui.image_viewer.clone().set(Some(open.clone())),
                    img {
                        class: "file-image",
                        src: "{src}",
                        alt: "{file.name}",
                        onerror: move |_| preview_failed.set(true),
                    }
                }
            };
        }
        if file.is_video() && !preview_failed() {
            return rsx! {
                video {
                    class: "file-video",
                    controls: true,
                    "aria-label": "{file.name}",
                    src: file_asset::video_src(&hash, &file.mime, file.size),
                    onerror: move |_| preview_failed.set(true),
                }
            };
        }
        // Everything else: a card whose native Save… streams the blob to disk in
        // chunks, never holding the whole file in memory (#24).
        let save_name = file.name.clone();
        let save_size = file.size;
        return rsx! {
            div { class: "file-card",
                span { class: "file-icon", "aria-hidden": "true", Icon { name: icon, size: 28 } }
                span { class: "file-meta",
                    span { class: "file-name", "{file.name}" }
                    span { class: "file-size", "{size}" }
                }
                button {
                    class: "file-dl btn",
                    onclick: move |_| save_file_to_disk(ui, hash, save_name.clone(), save_size),
                    "aria-label": "Save {file.name}",
                    "Save…"
                }
            }
        };
    }

    // Click-to-fetch: mark this file fetching and ask the runner to pull it (shared
    // by the initial Download and the post-failure Try again).
    let fetch_label = match state {
        Some(FileFetchState::Failed) => "Try again",
        _ => "Download",
    };
    // Download progress (#24): the runner's throttled reports, against the FileRef size.
    let progress = match state {
        Some(FileFetchState::Fetching { received, .. }) => {
            Some(progress_percent(received, file.size))
        }
        _ => None,
    };

    rsx! {
        div { class: "file-card pending",
            span { class: "file-icon", "aria-hidden": "true", Icon { name: icon, size: 28 } }
            span { class: "file-meta",
                span { class: "file-name", "{file.name}" }
                match state {
                    Some(FileFetchState::Failed) => rsx! {
                        span { class: "file-size error", "Couldn't download — the sender may be offline." }
                    },
                    _ => rsx! {
                        span { class: "file-size", "{size}" }
                    },
                }
                if let Some(pct) = progress {
                    span {
                        class: "file-progress",
                        role: "progressbar",
                        "aria-valuemin": "0",
                        "aria-valuemax": "100",
                        "aria-valuenow": "{pct}",
                        "aria-label": "Downloading {file.name}",
                        span { class: "file-progress-bar", style: "width: {pct}%" }
                    }
                }
            }
            if let Some(pct) = progress {
                span { class: "file-dl loading", "Downloading… {pct}%" }
            } else {
                button {
                    class: "file-dl btn",
                    onclick: move |_| {
                        let Some(session) = ui.session.peek().clone() else {
                            return;
                        };
                        let (ch, mid) = (space.clone(), id.clone());
                        spawn(async move {
                            // Already on disk (e.g. a re-open after a failed attempt)?
                            // Mark it held locally — no network fetch, even if the
                            // sender is offline.
                            if let Ok(true) = session.handle.has_file(hash).await {
                                ui.files_held.clone().write().insert(hash);
                                ui.file_state.clone().write().remove(&hash);
                                return;
                            }
                            // Not held locally: pull it from the sender.
                            ui.file_state.clone().write().insert(
                                hash,
                                FileFetchState::Fetching {
                                    received: 0,
                                    total: file.size,
                                },
                            );
                            if let Err(e) = session.handle.fetch_file(ch, mid).await {
                                tracing::warn!("fetch_file failed: {e}");
                            }
                        });
                    },
                    "{fetch_label}"
                }
            }
        }
    }
}

/// The edit draft for our newest editable message in the selected space (the
/// Up-arrow shortcut in an empty composer), or `None` when there is none.
fn edit_last_message(ui: Ui) -> Option<EditDraft> {
    let space = ui.selected.peek().clone()?;
    let me = ui.session.peek().as_ref()?.me.clone();
    let messages = ui.messages.peek();
    let list = messages.get(&space)?;
    let models = ui.models.peek();
    let revisions = &models.get(&space)?.revisions;
    let target = revisions::last_editable(list, revisions, &me)?;
    let text = revisions.current_text(target)?.0.to_string();
    Some(EditDraft {
        space,
        id: target.id.clone(),
        text,
    })
}

/// Take the oldest staged file waiting for "Attach anyway" off the queue.
fn drop_first_unclean(ui: Ui) -> Option<upload_tray::UncleanUpload> {
    let mut pending = ui.unclean_uploads;
    if pending.peek().is_empty() {
        return None;
    }
    let first = pending.write().remove(0);
    Some(first)
}

#[component]
fn Composer(space: SpaceId, channel: ChannelId) -> Element {
    let ui = use_context::<Ui>();
    // The text being written, kept PER CHANNEL (Discord-style): switching channels
    // stashes it in `ui.drafts` and brings back the other channel's. The component
    // stays mounted across a switch (so a focused message box keeps its focus); the
    // effect below swaps the text when the channel changes.
    let mut draft_for = use_signal(|| (space.clone(), channel));
    let saved = ui.drafts.peek().get(&(space.clone(), channel)).cloned();
    let (saved_text, saved_mentions) = saved.map(|d| (d.text, d.mentions)).unwrap_or_default();
    let mut draft = use_signal(move || saved_text);
    // Composer autocomplete state, local to this composer. ONE menu serves both the
    // `@` (members) and `:` (emoji) triggers. `menu_open` is only ever true with ≥1
    // candidate (an empty filter closes it), so the keyboard handler can assume a
    // non-empty list. `inserted_mentions` records each (DisplayName, id) the user
    // picked — the source of truth for the ids we attach on send (emoji never touch it).
    let mut menu_open = use_signal(|| false);
    let mut candidates = use_signal(Vec::<AcItem>::new);
    let mut selected_idx = use_signal(|| 0usize);
    let mut inserted_mentions = use_signal(move || saved_mentions);
    // The textarea caret as a BYTE index into the draft (#87), kept in sync with the
    // webview's `selectionStart` (converted from UTF-16) on input/keyup/click/select.
    // Feeds the caret-aware autocomplete so a trigger fires AROUND the caret, not only
    // at the end of the draft.
    let mut caret_pos = use_signal(|| 0usize);
    // The "+" menu (upload a file, create a poll).
    let mut plus_open = use_signal(|| false);
    // Another channel (or space) came into view: show its saved draft.
    use_effect(use_reactive!(|space, channel| {
        let key = (space, channel);
        if *draft_for.peek() == key {
            return;
        }
        let saved = ui.drafts.peek().get(&key).cloned().unwrap_or_default();
        draft_for.set(key);
        menu_open.set(false);
        plus_open.set(false);
        inserted_mentions.set(saved.mentions);
        caret_pos.set(saved.text.len());
        draft.set(saved.text);
    }));
    // Keep the shown channel's draft saved as it changes (an empty one is dropped).
    use_effect(move || {
        let text = draft();
        let mentions = inserted_mentions();
        let key = draft_for.peek().clone();
        let mut drafts = ui.drafts;
        if text.is_empty() {
            if drafts.peek().contains_key(&key) {
                drafts.write().remove(&key);
            }
        } else {
            drafts.write().insert(key, ChannelDraft { text, mentions });
        }
    });
    // The roster source for autocomplete (the composer's own space). One clone per
    // async consumer (the typing path moves one in; the caret listener the other).
    let roster_space = space.clone();
    let caret_roster = space.clone();

    // Insert the highlighted candidate: SPLICE the item's `insert` in place of the
    // active trigger token's byte RANGE (`@<partial>` / `:<partial>` around the caret),
    // restore the caret right after it, and for a member row remember the (name, id)
    // pairing. Shared by click + Enter/Tab. Caret-aware (#87): no longer end-only.
    let select_item = use_callback(move |idx: usize| {
        let Some(item) = candidates.peek().get(idx).cloned() else {
            return;
        };
        let text = draft.peek().clone();
        let caret = (*caret_pos.peek()).min(text.len());
        // The active token is `@<query>` XOR `:<query>` ending at the caret; replace its
        // byte range with `insert`, keeping any text after the caret intact.
        let Some(active) =
            active_mention_query(&text, caret).or_else(|| active_emoji_query(&text, caret))
        else {
            menu_open.set(false);
            return;
        };
        let mut next = String::with_capacity(text.len() + item.insert.len());
        next.push_str(&text[..active.range.start]);
        next.push_str(&item.insert);
        let new_caret = active.range.start + item.insert.len();
        next.push_str(&text[active.range.end..]);
        // Restore the caret just after the inserted text (the webview wants UTF-16).
        let caret16 = byte_to_utf16_idx(&next, new_caret);
        draft.set(next);
        caret_pos.set(new_caret);
        set_composer_caret(caret16);
        if let Some(mention) = item.mention {
            inserted_mentions.write().push(mention);
        }
        menu_open.set(false);
    });

    // Track the textarea caret on caret-MOVING events (keyup/click/select) — typing is
    // handled in `oninput` below. One delegated listener posts `selectionStart` (UTF-16)
    // back over the eval space; we convert it to a byte index and re-evaluate the menu
    // so moving the caret into / out of a trigger token opens / closes it (#87). The
    // future stays alive holding the eval, so the listeners keep firing.
    use_future(move || {
        let caret_roster = caret_roster.clone();
        async move {
            let mut eval = document::eval(CARET_LISTENER_JS);
            while let Ok(pos16) = eval.recv::<u32>().await {
                let value = draft.peek().clone();
                let caret = utf16_to_byte_idx(&value, pos16 as usize);
                caret_pos.set(caret);
                let items = build_ac_items(ui, &caret_roster, &value, caret);
                if items.is_empty() {
                    menu_open.set(false);
                } else if !*menu_open.peek() {
                    // Caret moved INTO a trigger token → open a fresh list at the top.
                    candidates.set(items);
                    selected_idx.set(0);
                    menu_open.set(true);
                } else if *candidates.peek() != items {
                    // Menu already open but the active token CHANGED → fresh list, top.
                    candidates.set(items);
                    selected_idx.set(0);
                }
                // else: menu open + SAME candidates (a caret move that did NOT change the
                // token — e.g. arrow-key MENU navigation, whose keyup fires this listener)
                // → leave `selected_idx` untouched so the selection sticks. Resetting it
                // here was the #87 regression that pinned the emoji picker to the top.
            }
        }
    });

    let send = use_callback(move |_: ()| {
        let text = draft.peek().trim().to_string();
        let Some(session) = ui.session.peek().clone() else {
            return;
        };
        let Some(space) = ui.selected.peek().clone() else {
            return;
        };
        let channel = channel_in_view_now(ui, &space);
        let key = (space.clone(), channel);
        if text.is_empty() && !upload_tray::has_files(ui, &key) {
            return;
        }
        // Apply the user's auto-deletion preference to every message they send.
        let lifetime = ui.settings.peek().message_lifetime_ms;
        // The active reply target, only if it belongs to THIS space (a stale draft
        // from another space is ignored).
        let reply = ui.replying_to.peek().clone().filter(|r| r.space == space);
        // The ids to attach: those whose `@DisplayName` survives in the final draft.
        let inserted = inserted_mentions.peek().clone();
        let mentions = resolve_mentions(&text, &inserted);
        let mut files = upload_tray::take(ui, &key);
        draft.set(String::new());
        inserted_mentions.write().clear();
        menu_open.set(false);
        ui.replying_to.clone().set(None);

        // #7: a message too large to broadcast inline (the engine hard-rejects it
        // with `MessageTooLarge`, since gossip caps frames at ~4 KiB) rides the
        // proven blob rail instead, as a `message.txt` attachment. UTF-8 byte length
        // is a close proxy for the content's postcard size. Its structured mentions and
        // reply are NOT carried (a rare, acceptable edge); the receiver renders it via
        // the file download card.
        let (text, mentions, reply, long_text) = if text.len() > MAX_POST_TEXT_BYTES {
            let raw = RawFile {
                bytes: text.into_bytes(),
                name: "message.txt".to_string(),
            };
            (String::new(), Vec::new(), None, Some(raw))
        } else {
            (text, mentions, reply, None)
        };
        spawn(async move {
            let long = long_text.is_some();
            if let Some(raw) = long_text {
                if files.len() < MAX_POST_ATTACHMENTS {
                    files.insert(0, raw);
                } else {
                    // A full tray: the long text goes as its own file post first.
                    let result = session
                        .handle
                        .send_file(space.clone(), channel, raw, lifetime)
                        .await;
                    if let Err(e) = result {
                        tracing::warn!("send_file (large message) failed: {e}");
                        show_notice(ui, "Couldn't send that long message.".to_string());
                        return;
                    }
                }
            }
            let mut post = Post::text(text).with_mentions(mentions).in_channel(channel);
            if let Some(reply) = reply {
                post = post.replying_to(reply.id);
            }
            if files.is_empty() {
                // One post: the text, the @-mentions captured from the autocomplete,
                // and the quoted reply target if the user is replying.
                let result = session
                    .handle
                    .send_op(space, Content::Post(post), lifetime)
                    .await;
                if let Err(e) = result {
                    tracing::warn!("send failed: {e}");
                }
                return;
            }
            // Text and files as ONE post when it fits; otherwise the text (with its
            // reply) first, then the files.
            let names: Vec<&str> = files.iter().map(|f| f.name.as_str()).collect();
            if !post.text.is_empty()
                && !upload_tray::fits_in_one_post(post.text.len(), post.mentions.len(), &names)
            {
                let result = session
                    .handle
                    .send_op(space.clone(), Content::Post(post), lifetime)
                    .await;
                if let Err(e) = result {
                    tracing::warn!("send failed: {e}");
                    show_notice(ui, "Couldn't send that message.".to_string());
                    return;
                }
                post = Post::default().in_channel(channel);
            }
            let count = files.len();
            match session
                .handle
                .send_post_with_files(space, post, files, lifetime)
                .await
            {
                Ok(_) if long => show_notice(ui, "Long message sent as a file.".to_string()),
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!("send_post_with_files failed: {e}");
                    show_notice(
                        ui,
                        if count == 1 {
                            "Couldn't send that file.".to_string()
                        } else {
                            "Couldn't send those files.".to_string()
                        },
                    );
                }
            }
        });
    });

    // The "+" menu's Upload: a native picker (several files at once) whose picks go
    // to the upload tray, cleaned of hidden details first (see `upload_tray`).
    let attach = use_callback(move |_: ()| {
        let Some(space) = ui.selected.peek().clone() else {
            return;
        };
        let channel = channel_in_view_now(ui, &space);
        let key = (space, channel);
        spawn(async move {
            let Some(picked) = crate::file_dialog::AsyncFileDialog::new()
                .set_title("Attach files")
                .pick_files()
                .await
            else {
                return; // user cancelled
            };
            let staged = ui.uploads.peek().get(&key).map_or(0, Vec::len);
            let fit = upload_tray::room_for(staged, picked.len());
            if fit < picked.len() {
                show_notice(
                    ui,
                    format!("One message can carry up to {MAX_POST_ATTACHMENTS} files."),
                );
            }
            for file in picked.into_iter().take(fit) {
                let name = file.file_name();
                // Check the size BEFORE reading, so a huge pick never fills memory.
                if let Ok(meta) = std::fs::metadata(file.path()) {
                    if meta.len() > MAX_FILE_BYTES {
                        show_notice(ui, upload_tray::too_large_notice(&name, meta.len()));
                        continue;
                    }
                }
                let bytes = file.read().await;
                upload_tray::take_in(ui, key.clone(), name, bytes).await;
            }
        });
    });

    // Files pasted into the message box (a screenshot, a copied picture or file) go to
    // the upload tray; a plain-text paste is left to the textarea.
    use_future(move || async move {
        let mut eval = document::eval(&upload_tray::paste_listener_js());
        while let Ok(file) = eval.recv::<upload_tray::PastedFile>().await {
            // The space in view NOW: the message box stays mounted across switches.
            let Some(space) = ui.selected.peek().clone() else {
                continue;
            };
            let channel = channel_in_view_now(ui, &space);
            let key = (space, channel);
            if file.probe {
                dioxus::core::spawn_forever(async move {
                    if let Some((name, bytes)) = upload_tray::read_clipboard_image().await {
                        upload_tray::take_in(ui, key, name, bytes).await;
                    }
                });
                continue;
            }
            match upload_tray::decode_paste(file) {
                Ok((name, bytes)) => {
                    dioxus::core::spawn_forever(upload_tray::take_in(ui, key, name, bytes));
                }
                Err(notice) => show_notice(ui, notice),
            }
        }
    });

    // Grow the textarea with its content (newline count), capped so it never eats
    // the feed. A rough line count is enough; wrapped long lines aren't measured.
    let rows = draft.read().split('\n').count().clamp(1, 6);

    // Catch-up (M4) and a newer peer (#93) are shown by the top bar's status chip
    // (R1, `status::space_status`); the composer itself never blocks on either.

    // The active reply draft for THIS space (a quoted-reply banner above the input).
    // Reading the signal re-renders the composer when the ↩ affordance sets/clears it;
    // a draft from another space is ignored (so a space switch drops it visually).
    let replying = ui.replying_to.read().clone().filter(|r| r.space == space);

    // The channel in view; reading the signals re-renders the composer on a switch.
    let channel = channel_in_view(&ui.selected_channel.read(), &ui.models.read(), &space);
    let channel_name = ui
        .models
        .read()
        .get(&space)
        .and_then(|model| model.channels.get(&channel).map(|c| c.name.clone()))
        .unwrap_or_else(|| ChannelId::GENERAL_NAME.to_string());
    let channel_name = channel_label(&channel_name, is_voice_channel(ui, &space, &channel));
    // A direct conversation is addressed to the person; its "+" menu offers files
    // only (polls are for spaces).
    let dm = ui.directs.read().get(&space).cloned();
    let me_now = ui.session.read().as_ref().map(|s| s.me.clone());
    let composer_label = match &dm {
        Some(d) if Some(&d.peer) == me_now.as_ref() => "Write a note to self".to_string(),
        Some(d) => format!("Message {}", direct::title(ui, d)),
        None => format!("Message {channel_name}"),
    };
    let in_dm = dm.is_some();

    // Who is typing in this channel, by display name.
    let typing_line = {
        let typing = ui.typing.read();
        let profiles = ui.profiles.read();
        let mut names: Vec<String> = typing
            .get(&space)
            .map(|typists| {
                typists
                    .iter()
                    .filter(|(_, (in_channel, _))| *in_channel == channel)
                    .map(|(id, _)| match profiles.get(id) {
                        Some(p) => p.display_name.clone(),
                        None => profile::short_label(id),
                    })
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        typing::typing_label(&names)
    };

    rsx! {
        div { class: "composer",
            if let Some((pending_name, pending_reason)) = ui
                .unclean_uploads
                .read()
                .first()
                .map(|p| (p.file.name.clone(), p.reason.clone()))
            {
                div {
                    class: "upload-confirm",
                    id: "upload-confirm",
                    role: "alertdialog",
                    "aria-labelledby": "upload-confirm-title",
                    "aria-describedby": "upload-confirm-reason",
                    onkeydown: move |e| {
                        if a11y::is_escape(&e) {
                            drop_first_unclean(ui);
                        }
                    },
                    a11y::FocusScope { id: "upload-confirm", kind: a11y::ScopeKind::Dialog }
                    p { id: "upload-confirm-title", class: "upload-confirm-title",
                        "Attach “{pending_name}” with its hidden details?"
                    }
                    p { id: "upload-confirm-reason", class: "upload-confirm-reason",
                        "{pending_reason}"
                    }
                    div { class: "upload-confirm-actions",
                        button {
                            class: "msg-action danger",
                            onclick: move |_| {
                                if let Some(pending) = drop_first_unclean(ui) {
                                    upload_tray::stage(
                                        ui,
                                        (pending.space, pending.channel),
                                        pending.file,
                                    );
                                }
                            },
                            "Attach anyway"
                        }
                        // Focus starts on the safe choice.
                        button {
                            class: "msg-action ghost",
                            autofocus: true,
                            onclick: move |_| {
                                drop_first_unclean(ui);
                            },
                            "Don't attach"
                        }
                    }
                }
            }
            upload_tray::UploadTray { space: space.clone(), channel }
            // Quoted-reply banner: "Replying to <author>: <snippet>  ✕". Floated above
            // the input like the sync pill; ✕ cancels. Never blocks input.
            if let Some(reply) = replying.clone() {
                div { class: "composer-reply",
                    span { class: "composer-reply-label",
                        "Replying to "
                        span { class: "composer-reply-author", "{reply.author}" }
                    }
                    span { class: "composer-reply-snippet", "{reply.snippet}" }
                    button {
                        class: "composer-reply-cancel",
                        title: "Cancel reply",
                        "aria-label": "Cancel reply",
                        onclick: move |_| ui.replying_to.clone().set(None),
                        Icon { name: IconName::X, size: 16 }
                    }
                }
            }
            // "X is typing…", floated above the input's top-left edge.
            if let Some(label) = typing_line.clone() {
                div { class: "composer-typing",
                    span { class: "typing-dots", "aria-hidden": "true",
                        span {}
                        span {}
                        span {}
                    }
                    "{label}"
                }
            }
            // Composer autocomplete (`@` members / `:` emoji): an absolutely-positioned
            // list ABOVE the input (anchored by `.composer { position: relative }`).
            // Only shown when open.
            if menu_open() {
                div { class: "autocomplete-menu", id: "composer-ac", role: "listbox", "aria-label": "Suggestions",
                    for (i, item) in candidates.read().iter().enumerate() {
                        div {
                            key: "{i}",
                            id: "composer-ac-{i}",
                            role: "option",
                            "aria-selected": if i == selected_idx() { "true" } else { "false" },
                            class: if i == selected_idx() { "autocomplete-item active" } else { "autocomplete-item" },
                            onmouseenter: move |_| selected_idx.set(i),
                            // Select on mousedown (BEFORE the textarea blurs) and keep
                            // focus + caret by preventing the default focus shift.
                            onmousedown: move |e| {
                                e.prevent_default();
                                select_item.call(i);
                            },
                            match &item.lead {
                                AcLead::Dot(color) => rsx! {
                                    span { class: "autocomplete-dot", style: "background:{color}", "aria-hidden": "true" }
                                },
                                AcLead::Glyph(glyph) => rsx! {
                                    span { class: "autocomplete-glyph", "aria-hidden": "true", "{glyph}" }
                                },
                                AcLead::Image(src) => rsx! {
                                    img { class: "autocomplete-custom-emoji", src: "{src}", alt: "" }
                                },
                            }
                            span { class: "autocomplete-label", "{item.label}" }
                        }
                    }
                }
            }
            // One rounded box: "+" (file, poll), the text, and Send.
            div { class: "composer-box",
                // Discord-style: ONE "+" beside the box opens the things you can add to
                // a message (a file, a poll), instead of a row of buttons.
                button {
                    class: "composer-plus",
                    title: if in_dm { "Add a file" } else { "Add a file or a poll" },
                    "aria-label": if in_dm { "Add a file" } else { "Add a file or a poll" },
                    "aria-haspopup": "menu",
                    "aria-expanded": if plus_open() { "true" } else { "false" },
                    onclick: move |_| plus_open.set(!plus_open()),
                    Icon { name: IconName::PlusCircle, size: 22 }
                }
                if plus_open() {
                    div {
                        class: "composer-plus-scrim",
                        "aria-hidden": "true",
                        onclick: move |_| plus_open.set(false),
                    }
                    div {
                        class: "context-menu composer-plus-menu",
                        id: "composer-plus-menu",
                        role: "menu",
                        "aria-label": "Add to your message",
                        onkeydown: move |e| {
                            if a11y::is_escape(&e) {
                                plus_open.set(false);
                            }
                        },
                        a11y::FocusScope { id: "composer-plus-menu", kind: a11y::ScopeKind::Menu }
                        button {
                            class: "context-menu-item",
                            role: "menuitem",
                            onclick: move |_| {
                                plus_open.set(false);
                                attach.call(());
                            },
                            Icon { name: IconName::Upload, size: 18 }
                            "Upload files"
                        }
                        if !in_dm {
                        button {
                            class: "context-menu-item",
                            role: "menuitem",
                            onclick: {
                                let space = space.clone();
                                move |_| {
                                    plus_open.set(false);
                                    let mut panels = ui.community;
                                    panels.write().poll = Some(space.clone());
                                }
                            },
                            Icon { name: IconName::BarChart, size: 18 }
                            "Create a poll"
                        }
                        }
                    }
                }
                textarea {
                    id: "{COMPOSER_INPUT_ID}",
                    class: "composer-input",
                    placeholder: "{composer_label}",
                    "aria-label": "{composer_label}",
                    // The @ / : suggestion list, announced via the active option
                    // (WAI-ARIA autocomplete on a textbox).
                    "aria-autocomplete": "list",
                    "aria-controls": if menu_open() { "composer-ac" } else { "" },
                    "aria-activedescendant": if menu_open() { format!("composer-ac-{}", selected_idx()) } else { String::new() },
                    value: "{draft}",
                    rows: "{rows}",
                    autocomplete: "off",
                    "autocorrect": PROSE_AUTOCORRECT,
                    "autocapitalize": PROSE_AUTOCAPITALIZE,
                    spellcheck: PROSE_SPELLCHECK,
                    // Enter sends, so the on-screen Return key says so.
                    "enterkeyhint": "send",
                    oninput: move |e| {
                        let value = e.value();
                        draft.set(value.clone());
                        // Tell the runner we are typing (it throttles the beats).
                        if !value.trim().is_empty() && ui.settings.peek().show_typing {
                            if let Some(session) = ui.session.peek().as_ref() {
                                let channel = channel_in_view_now(ui, &roster_space);
                                session.handle.typing(roster_space.clone(), channel);
                            }
                        }
                        // Caret-aware token detection (#87): read the post-input caret from
                        // the webview, convert UTF-16 -> byte index, then rebuild the menu
                        // around it. The trigger (`@` member XOR `:` emoji) is whichever token
                        // ends at the caret; an empty filter closes the menu.
                        let rc = roster_space.clone();
                        spawn(async move {
                            let caret16 = read_composer_caret()
                                .await
                                .unwrap_or_else(|| value.encode_utf16().count());
                            let caret = utf16_to_byte_idx(&value, caret16);
                            caret_pos.set(caret);
                            let items = build_ac_items(ui, &rc, &value, caret);
                            if items.is_empty() {
                                menu_open.set(false);
                            } else {
                                candidates.set(items);
                                selected_idx.set(0);
                                menu_open.set(true);
                            }
                        });
                    },
                    onkeydown: move |e| {
                        // When the autocomplete is open, it OWNS the navigation keys.
                        if menu_open() {
                            let n = candidates.peek().len();
                            match e.key() {
                                Key::ArrowDown => {
                                    e.prevent_default();
                                    if n > 0 {
                                        selected_idx.set((selected_idx() + 1) % n);
                                    }
                                }
                                Key::ArrowUp => {
                                    e.prevent_default();
                                    if n > 0 {
                                        selected_idx.set((selected_idx() + n - 1) % n);
                                    }
                                }
                                Key::Enter | Key::Tab => {
                                    e.prevent_default();
                                    select_item.call(selected_idx());
                                }
                                Key::Escape => {
                                    e.prevent_default();
                                    menu_open.set(false);
                                }
                                _ => {}
                            }
                            return;
                        }
                        // Menu closed: Enter sends; Shift+Enter inserts a newline (default);
                        // Escape cancels an active reply draft; Up in an empty composer
                        // edits our newest message.
                        if e.key() == Key::Enter && !e.modifiers().shift() {
                            e.prevent_default();
                            send.call(());
                        } else if e.key() == Key::Escape {
                            ui.replying_to.clone().set(None);
                        } else if e.key() == Key::ArrowUp && draft.peek().is_empty() {
                            if let Some(edit) = edit_last_message(ui) {
                                e.prevent_default();
                                ui.editing.clone().set(Some(edit));
                            }
                        }
                    },
                }
                button {
                    class: "composer-send",
                    title: "Send (Enter). Shift+Enter starts a new line.",
                    "aria-label": "Send",
                    onclick: move |_| send.call(()),
                    Icon { name: IconName::Send, size: 20 }
                }
            }
        }
    }
}

// ============================================================================
// Create / join modal
// ============================================================================

#[component]
fn AddSpaceModal() -> Element {
    let ui = use_context::<Ui>();
    // An invite embed or the Discover dialog opens this dialog on Join with
    // the link filled in.
    let prefill = use_hook(|| ui.join_prefill.peek().clone());
    // 0 = create, 1 = join.
    let mut tab = use_signal(|| u8::from(!prefill.is_empty()));
    let mut name = use_signal(String::new);
    let mut link = use_signal(|| prefill.clone());
    let mut note = use_signal(String::new);
    let mut intro = use_signal(String::new);
    let mut advanced = use_signal(|| false);
    let mut error = use_signal(String::new);
    let mut busy = use_signal(|| false);
    // The preview of the pasted invite (DEFERRED.md #117): `None` = not asked,
    // `Some(Err)` = nobody answered yet.
    let mut card = use_signal(|| None::<Result<harmony_core_types::SpaceCard, String>>);
    let mut card_for = use_signal(String::new);
    // The domain the person asked to look up in the join box, if any.
    let mut domain_query = use_signal(|| None::<String>);

    let close = move |_| ui.modal.clone().set(Modal::None);

    // Ask the invite's contacts for the preview card whenever a new, valid link
    // is pasted. Only a holder of a live invite gets an answer.
    let mut fetch_card = move |pasted: String| {
        let Ok(inv) = invite::decode(&pasted) else {
            card.set(None);
            return;
        };
        if *card_for.peek() == pasted {
            return;
        }
        card_for.set(pasted.clone());
        card.set(None);
        let Some(session) = ui.session.peek().clone() else {
            return;
        };
        spawn(async move {
            let result = session
                .handle
                .fetch_space_card(inv.space, inv.secret, inv.contacts)
                .await
                .map_err(|e| e.to_string());
            if *card_for.peek() == pasted {
                card.set(Some(result));
            }
        });
    };

    use_hook(move || {
        if !prefill.is_empty() {
            ui.join_prefill.clone().set(String::new());
            fetch_card(prefill);
        }
    });

    let submit = use_callback(move |_: ()| {
        if busy() {
            return;
        }
        let joining = *tab.peek() == 1;
        let Some(session) = ui.session.peek().clone() else {
            return;
        };
        error.set(String::new());
        if joining {
            let inv = match invite::decode(link.peek().trim()) {
                Ok(inv) => inv,
                Err(e) => {
                    error.set(format!("Invalid invite link: {e}"));
                    return;
                }
            };
            let my_name = {
                let typed = intro.peek().trim().to_string();
                if typed.is_empty() {
                    local_display_name(&ui.settings.peek(), &session.username)
                } else {
                    typed
                }
            };
            let ticket = harmony_runner::JoinTicket {
                invite: Some(inv.secret),
                name: my_name,
                note: note.peek().trim().to_string(),
                // The relay link, if the inviter included it (docs/relay.md §8).
                relay: inv.relay.clone(),
                // Refuse a Welcome into any group but the invited space.
                topic_check: Some(inv.topic_check),
                followed: false,
            };
            busy.set(true);
            let mut ui = ui;
            spawn(async move {
                let space = inv.space.clone();
                match session
                    .handle
                    .join_space_with(space.clone(), inv.contacts, ticket)
                    .await
                {
                    Ok(()) => {
                        // A fresh join waits for a member to admit us (DEFERRED.md
                        // #8): list it as pending until `SpaceJoined` arrives, and
                        // show Home, which explains the wait (and a refusal) and
                        // offers Cancel. Selecting the pending space would show an
                        // empty space with a composer that cannot send.
                        if ui.spaces.peek().contains(&space) {
                            select_space(ui, space);
                        } else {
                            if !inv.name.is_empty() {
                                ui.join_names.write().insert(space.clone(), inv.name);
                            }
                            ui.join_status.write().remove(&space);
                            {
                                let mut pending = ui.joining.write();
                                if !pending.contains(&space) {
                                    pending.push(space.clone());
                                }
                            }
                            ui.selected.set(None);
                        }
                        ui.modal.set(Modal::None);
                    }
                    Err(e) => {
                        error.set(format!("{e}"));
                        busy.set(false);
                    }
                }
            });
        } else {
            // Validate + trim the name (non-empty, ≤ the char cap) at creation.
            let valid = match SpaceId::validate_name(&name.peek()) {
                Ok(valid) => valid,
                Err(reason) => {
                    error.set(reason);
                    return;
                }
            };
            busy.set(true);
            let mut ui = ui;
            spawn(async move {
                match session.handle.create_space(&valid).await {
                    Ok(space) => {
                        helpers::add_default_voice_channel(&session, &space).await;
                        if let Ok(Some(context)) = session.handle.space_context(space.clone()).await
                        {
                            ui.contexts.write().insert(space.clone(), context);
                        }
                        select_space(ui, space.clone());
                        ui.modal.set(Modal::None);
                        // Straight on to inviting people: the new space is empty.
                        ui.invite.set(Some(InvitePrompt { space, link: None }));
                    }
                    Err(e) => {
                        error.set(format!("{e}"));
                        busy.set(false);
                    }
                }
            });
        }
    });

    rsx! {
        div { class: "modal-scrim", onclick: close,
            div {
                class: "modal",
                id: "add-space-dialog",
                role: "dialog",
                "aria-modal": "true",
                "aria-labelledby": "add-space-dialog-title",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if a11y::is_escape(&e) {
                        ui.modal.clone().set(Modal::None);
                    }
                },
                a11y::FocusScope { id: "add-space-dialog", kind: a11y::ScopeKind::Dialog }
                h3 { id: "add-space-dialog-title", "Add a space" }
                div { class: "tabs",
                    button {
                        class: if tab() == 0 { "tab active" } else { "tab" },
                        "aria-pressed": if tab() == 0 { "true" } else { "false" },
                        onclick: move |_| {
                            tab.set(0);
                            error.set(String::new());
                        },
                        "Create"
                    }
                    button {
                        class: if tab() == 1 { "tab active" } else { "tab" },
                        "aria-pressed": if tab() == 1 { "true" } else { "false" },
                        onclick: move |_| {
                            tab.set(1);
                            error.set(String::new());
                        },
                        "Join"
                    }
                }
                if tab() == 0 {
                    input {
                        r#type: "text",
                        placeholder: "space name (e.g. friends)",
                        "aria-label": "Space name",
                        value: "{name}",
                        maxlength: "30",
                        autofocus: true,
                        autocomplete: "off",
                        "autocorrect": "off",
                        "autocapitalize": "off",
                        spellcheck: false,
                        oninput: move |e| name.set(e.value()),
                    }
                    div { class: "settings-hint",
                        "You can rename it, add a description and make invite links afterwards."
                    }
                } else {
                    textarea {
                        placeholder: "paste an invite link (harmony://join/…) or type a domain",
                        "aria-label": "Invite link",
                        value: "{link}",
                        autofocus: true,
                        autocomplete: "off",
                        "autocorrect": "off",
                        "autocapitalize": "off",
                        spellcheck: false,
                        oninput: move |e| {
                            let value = e.value();
                            fetch_card(value.trim().to_string());
                            link.set(value);
                        },
                    }
                    {
                        let decoded = invite::decode(link().trim()).ok();
                        match (decoded, card()) {
                            // A domain is looked up only on request (not per
                            // keystroke), so partial names never reach the resolver.
                            (None, _) if harmony_core_types::normalize_domain(link().trim()).is_some() => {
                                let typed = harmony_core_types::normalize_domain(link().trim()).unwrap_or_default();
                                if domain_query().as_deref() == Some(typed.as_str()) {
                                    rsx! {
                                        discover::DomainInvites {
                                            key: "{typed}",
                                            domain: typed.clone(),
                                            on_pick: move |picked: String| {
                                                fetch_card(picked.clone());
                                                link.set(picked);
                                            },
                                        }
                                    }
                                } else {
                                    rsx! {
                                        button {
                                            class: "btn-ghost",
                                            onclick: move |_| domain_query.set(Some(typed.clone())),
                                            "Look up {typed}"
                                        }
                                    }
                                }
                            }
                            (None, _) if !link().trim().is_empty() => rsx! {
                                div { class: "join-preview muted", "This is not a Harmony invite link or a domain." }
                            },
                            (None, _) => rsx! {},
                            (Some(inv), None) => rsx! {
                                div { class: "join-preview",
                                    div { class: "join-preview-name", "{inv.name}" }
                                    div { class: "join-preview-meta muted", "Asking a member for details…" }
                                }
                            },
                            (Some(inv), Some(Err(_))) => rsx! {
                                div { class: "join-preview",
                                    div { class: "join-preview-name", "{inv.name}" }
                                    div { class: "join-preview-meta muted",
                                        "No member is online right now. You can still join: Harmony keeps asking until one is."
                                    }
                                }
                            },
                            (Some(inv), Some(Ok(card))) => {
                                let inv_space = inv.space.clone();
                                let members = if card.members == 1 {
                                    "1 member".to_string()
                                } else {
                                    format!("{} members", card.members)
                                };
                                let tags = card.meta.tags.join(" · ");
                                rsx! {
                                    div { class: "join-preview",
                                        div { class: "join-preview-name", "{card.meta.name}" }
                                        if !card.meta.description.is_empty() {
                                            div { class: "join-preview-desc", "{card.meta.description}" }
                                        }
                                        div { class: "join-preview-meta muted", "{members}" }
                                        if !tags.is_empty() {
                                            div { class: "join-preview-tags", "{tags}" }
                                        }
                                        if let Some(domain) = card.meta.domain.clone() {
                                            discover::DomainBadge { space: inv_space.clone(), domain }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    button {
                        class: "btn-link",
                        "aria-expanded": advanced(),
                        onclick: move |_| advanced.set(!advanced()),
                        if advanced() { "Hide options" } else { "Options" }
                    }
                    if advanced() {
                        label { class: "field",
                            span { "Your name (shown if a member must approve you)" }
                            input {
                                r#type: "text",
                                maxlength: "{harmony_core_types::MAX_JOIN_NAME_CHARS}",
                                value: "{intro}",
                                oninput: move |e| intro.set(e.value()),
                            }
                        }
                        label { class: "field",
                            span { "A note to the members" }
                            input {
                                r#type: "text",
                                maxlength: "{harmony_core_types::MAX_JOIN_NOTE_CHARS}",
                                placeholder: "Sam from the meetup",
                                value: "{note}",
                                oninput: move |e| note.set(e.value()),
                            }
                        }
                    }
                }
                div { class: "modal-error", role: "alert", "{error}" }
                div { class: "modal-actions",
                    button { class: "btn-ghost", onclick: close, "Cancel" }
                    button {
                        class: "btn-accent",
                        disabled: busy(),
                        onclick: move |_| submit.call(()),
                        if busy() {
                            "Working…"
                        } else if tab() == 1 {
                            "Join"
                        } else {
                            "Create"
                        }
                    }
                }
            }
        }
    }
}

// ============================================================================
// Click-to-view peer profile card
// ============================================================================

/// A picture from a message at full size (Discord-style), over a dimmed window:
/// Save… streams it to disk like the file card; a click outside the picture,
/// Close or Escape closes it, and focus returns to the picture in the feed.
#[component]
fn ImageViewer() -> Element {
    let ui = use_context::<Ui>();
    let Some(file) = ui.image_viewer.read().clone() else {
        return rsx! {};
    };
    let src = file_asset::file_src(&file.hash, &file.mime, file.size);
    let size = profile::human_size(file.size);
    let close = move |_| ui.image_viewer.clone().set(None);
    let (save_hash, save_name, save_size) = (file.hash, file.name.clone(), file.size);
    rsx! {
        div { class: "modal-scrim image-viewer-scrim", onclick: close,
            div {
                class: "image-viewer",
                id: "image-viewer",
                role: "dialog",
                "aria-modal": "true",
                "aria-label": "{file.name}",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if a11y::is_escape(&e) {
                        ui.image_viewer.clone().set(None);
                    }
                },
                a11y::FocusScope { id: "image-viewer", kind: a11y::ScopeKind::Dialog }
                img { class: "image-viewer-img", src: "{src}", alt: "{file.name}" }
                div { class: "image-viewer-bar",
                    span { class: "image-viewer-name", title: "{file.name}", "{file.name}" }
                    span { class: "image-viewer-size", "{size}" }
                    button {
                        class: "btn-ghost",
                        onclick: move |_| save_file_to_disk(ui, save_hash, save_name.clone(), save_size),
                        "Save…"
                    }
                    button { class: "btn-ghost", title: "Close (Esc)", onclick: close, "Close" }
                }
            }
        }
    }
}

/// The click-to-view profile card. Renders from the live `profiles` map, so it
/// fills in/updates in place as `ProfileUpdated` / `AvatarUpdated` arrive; shows a
/// spinner over the avatar only while a refresh is in flight, and a subtle note
/// when the last refresh could not be fulfilled. Holds ZERO protocol logic.
#[component]
fn ProfileCardPanel() -> Element {
    let ui = use_context::<Ui>();
    let Some(card) = ui.profile_card.read().clone() else {
        return rsx! {};
    };
    let identity = card.identity.clone();
    // Display fields from the live view-model, falling back to the deterministic
    // identity-derived look when we hold no record yet.
    let view = ui.profiles.read().get(&identity).cloned();
    let (name, color, status, avatar) = match view {
        Some(v) => (v.display_name, v.color, v.status, v.avatar),
        None => (
            profile::short_label(&identity),
            profile::color_for_identity(&identity),
            String::new(),
            None,
        ),
    };
    let initial = profile::avatar_initial(&name, &identity);
    let id_label = profile::short_label(&identity);
    let close = move |_| ui.profile_card.clone().set(None);
    // Message them (or open the note to self): offered to people we share a space
    // with, or already talk to, and never to someone we blocked.
    let is_self = ui.session.read().as_ref().is_some_and(|s| s.me == identity);
    let can_message =
        is_self || (!direct::is_blocked(ui, &identity) && direct::can_message(ui, &identity));
    let message_id = identity.clone();

    rsx! {
        div { class: "modal-scrim", onclick: close,
            div {
                class: "modal profile-card",
                id: "profile-dialog",
                role: "dialog",
                "aria-modal": "true",
                "aria-labelledby": "profile-dialog-title",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if a11y::is_escape(&e) {
                        ui.profile_card.clone().set(None);
                    }
                },
                a11y::FocusScope { id: "profile-dialog", kind: a11y::ScopeKind::Dialog }
                div { class: "profile-card-head",
                    div { class: "card-avatar-wrap",
                        match avatar {
                            Some(image) => {
                                let uri = file_asset::avatar_src(&image);
                                rsx! { img { class: "card-avatar avatar-img", src: "{uri}", alt: "" } }
                            }
                            None => rsx! {
                                div { class: "card-avatar", style: "background:{color}", "{initial}" }
                            },
                        }
                        if card.fetching {
                            div { class: "avatar-spinner", title: "Refreshing…" }
                        }
                    }
                    div { class: "profile-card-id",
                        div { class: "profile-card-name", id: "profile-dialog-title", style: "{a11y::name_style(&color)}", "{name}" }
                        div { class: "profile-card-hash mono", "{id_label}" }
                    }
                }
                if !status.is_empty() {
                    div { class: "profile-card-status", "{status}" }
                }
                if card.refresh_failed {
                    div { class: "profile-card-note", "Couldn't refresh — showing the last known profile." }
                }
                verify::VerifySection { identity: identity.clone(), name: name.clone() }
                div { class: "modal-actions",
                    if can_message {
                        button {
                            class: "btn-accent",
                            onclick: move |_| direct::open_with(ui, message_id.clone()),
                            Icon { name: IconName::MessageSquare, size: 16 }
                            if is_self { "Note to self" } else { "Message" }
                        }
                    }
                    button { class: "btn-ghost", onclick: close, "Close" }
                }
            }
        }
    }
}

// ============================================================================
// Space right-click menu + invite link
// ============================================================================

/// The right-click context menu on a rail space. A transparent full-viewport
/// scrim (click anywhere to dismiss) with a small menu anchored at the cursor. Its
/// one action builds a `harmony://join/…` invite link (space + our own address)
/// and opens the share modal. Holds ZERO protocol logic — the link is a pure
/// bundling of the inputs `join_space` already takes.
#[component]
fn SpaceMenuOverlay() -> Element {
    let ui = use_context::<Ui>();
    a11y::use_focus_scope("space-menu", a11y::ScopeKind::Menu);
    let Some(menu) = ui.space_menu.read().clone() else {
        return rsx! {};
    };
    let close = move |_| ui.space_menu.clone().set(None);
    // One clone per action closure (each is a `move` closure; `SpaceId` is not Copy).
    let (up_space, down_space) = (menu.space.clone(), menu.space.clone());
    let position = ui.spaces.read().iter().position(|s| s == &menu.space);
    let count = ui.spaces.read().len();
    let can_up = position.is_some_and(|i| i > 0);
    let can_down = position.is_some_and(|i| i + 1 < count);
    let roles_space = menu.space.clone();
    let (label_space, invite_space, leave_space, settings_space, history_space) = (
        menu.space.clone(),
        menu.space.clone(),
        menu.space.clone(),
        menu.space.clone(),
        menu.space.clone(),
    );
    let (x, y) = (menu.x, menu.y);

    rsx! {
        div { class: "context-menu-scrim", onclick: close, oncontextmenu: move |e| { e.prevent_default(); ui.space_menu.clone().set(None); },
            div {
                class: "context-menu",
                id: "space-menu",
                role: "menu",
                "aria-label": "{space_label(ui, &label_space)} options",
                // Clamp into the viewport so the menu (and its bottom "Leave" item)
                // is never pushed off-screen when right-clicking low/near an edge.
                style: "left: max(8px, min({x}px, calc(100vw - 270px))); top: max(8px, min({y}px, calc(100vh - 200px)))",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if a11y::is_escape(&e) {
                        ui.space_menu.clone().set(None);
                    }
                },
                div { class: "context-menu-label", "aria-hidden": "true", "{space_label(ui, &label_space)}" }
                // Keyboard / single-click twin of drag-to-reorder (WCAG 2.5.7).
                if can_up {
                    button {
                        class: "context-menu-item",
                        role: "menuitem",
                        onclick: move |_| {
                            move_space(ui, &up_space, true);
                            ui.space_menu.clone().set(None);
                        },
                        "Move up"
                    }
                }
                if can_down {
                    button {
                        class: "context-menu-item",
                        role: "menuitem",
                        onclick: move |_| {
                            move_space(ui, &down_space, false);
                            ui.space_menu.clone().set(None);
                        },
                        "Move down"
                    }
                }
                button {
                    class: "context-menu-item",
                    role: "menuitem",
                    onclick: move |_| {
                        ui.space_menu.clone().set(None);
                        ui.invite.clone().set(Some(InvitePrompt {
                            space: invite_space.clone(),
                            link: None,
                        }));
                    },
                    {
                        let waiting = space_admin::waiting_requests(ui, &invite_space).len();
                        if waiting > 0 {
                            format!("Invite people ({waiting} waiting)")
                        } else {
                            "Invite people".to_string()
                        }
                    }
                }
                button {
                    class: "context-menu-item",
                    role: "menuitem",
                    onclick: move |_| {
                        ui.space_menu.clone().set(None);
                        ui.space_settings.clone().set(Some(settings_space.clone()));
                    },
                    "Space settings…"
                }
                button {
                    class: "context-menu-item",
                    role: "menuitem",
                    onclick: move |_| {
                        let mut panels = ui.community;
                        panels.write().history = Some(history_space.clone());
                        ui.space_menu.clone().set(None);
                    },
                    "History for new members…"
                }
                button {
                    class: "context-menu-item",
                    role: "menuitem",
                    onclick: move |_| {
                        ui.space_menu.clone().set(None);
                        ui.roles_modal.clone().set(Some(roles_space.clone()));
                    },
                    "Roles…"
                }
                button {
                    class: "context-menu-item danger",
                    role: "menuitem",
                    onclick: move |_| {
                        // Confirm first (leaving deletes local history).
                        ui.leave_confirm.clone().set(Some(leave_space.clone()));
                        ui.space_menu.clone().set(None);
                    },
                    "Leave space"
                }
            }
        }
    }
}

/// Open the invite dialog for `space` (invites v2: the dialog creates the link,
/// with its expiry and use limits, and lists the space's live invites).
fn open_invite(ui: Ui, space: SpaceId) {
    ui.invite
        .clone()
        .set(Some(InvitePrompt { space, link: None }));
}

/// Add a local feed notice about `identity` (redesign R7) to every space we know
/// them in. Session-only, never logged or sent.
/// Members who left `space` (or were removed) still hold its relay share link:
/// tell the members who can replace it (docs/relay.md §7). Local feed lines only.
fn note_relay_link_holders(ui: Ui, space: &SpaceId, before: &[IdentityId]) {
    let has_relay = ui
        .contexts
        .peek()
        .get(space)
        .is_some_and(|c| c.depot.is_some());
    if !has_relay || !roles_ui::allowed(ui, space, harmony_core_types::Permissions::MANAGE_SPACE) {
        return;
    }
    let gone = relay_link_holders(
        before,
        ui.members.peek().get(space).map_or(&[][..], Vec::as_slice),
    );
    if gone.is_empty() {
        return;
    }
    let now = screen::now_ms();
    let mut notices = ui.feed_notices;
    let mut notices = notices.write();
    let lines = notices.entry(space.clone()).or_default();
    for identity in gone {
        lines.push(FeedNotice {
            wall_clock_ms: now,
            identity,
            kind: NoticeKind::RelayLinkHeld,
        });
    }
}

/// The accounts in `before` that are not in `after` (pure).
fn relay_link_holders(before: &[IdentityId], after: &[IdentityId]) -> Vec<IdentityId> {
    if after.is_empty() {
        // An empty roster is "not loaded" (or we left), not "everyone left".
        return Vec::new();
    }
    before
        .iter()
        .filter(|id| !after.contains(id))
        .cloned()
        .collect()
}

fn push_member_notice(ui: Ui, identity: &IdentityId, kind: NoticeKind) {
    let spaces: Vec<SpaceId> = ui
        .members
        .peek()
        .iter()
        .filter(|(_, roster)| roster.contains(identity))
        .map(|(space, _)| space.clone())
        .collect();
    let now = screen::now_ms();
    let mut notices = ui.feed_notices;
    let mut notices = notices.write();
    for space in spaces {
        notices.entry(space).or_default().push(FeedNotice {
            wall_clock_ms: now,
            identity: identity.clone(),
            kind,
        });
    }
}

/// Confirmation modal for leaving a space. Leaving is irreversible-ish (it
/// deletes the local history), so we confirm before calling the runner.
#[component]
fn LeaveModal() -> Element {
    let ui = use_context::<Ui>();
    let Some(space) = ui.leave_confirm.read().clone() else {
        return rsx! {};
    };
    let close = move |_| ui.leave_confirm.clone().set(None);
    let confirm_space = space.clone();
    let settings_space = space.clone();
    // The owner of a space with other members cannot simply leave (nobody else
    // may remove the owner): point them at the Danger zone instead of failing.
    let must_hand_over = ui.session.read().as_ref().is_some_and(|session| {
        roles_ui::role_table(ui, &space).is_owner(&session.me)
            && ui
                .members
                .read()
                .get(&space)
                .is_some_and(|m| m.iter().any(|id| id != &session.me))
    });
    if must_hand_over {
        return rsx! {
            div { class: "modal-scrim", onclick: close,
                div {
                    class: "modal",
                    id: "leave-dialog",
                    role: "dialog",
                    "aria-modal": "true",
                    "aria-labelledby": "leave-dialog-title",
                    onclick: move |e| e.stop_propagation(),
                    onkeydown: move |e| {
                        if a11y::is_escape(&e) {
                            ui.leave_confirm.clone().set(None);
                        }
                    },
                    a11y::FocusScope { id: "leave-dialog", kind: a11y::ScopeKind::Dialog }
                    h3 { id: "leave-dialog-title", "You own {space_label(ui, &space)}" }
                    p { class: "settings-hint",
                        "Before you leave, make another member the owner (they don't need to be online), or delete the space for everyone. Both are in Space settings → Danger zone."
                    }
                    div { class: "modal-actions",
                        button { class: "btn-ghost", onclick: close, "Cancel" }
                        button {
                            class: "btn-accent",
                            onclick: move |_| {
                                ui.leave_confirm.clone().set(None);
                                ui.space_settings.clone().set(Some(settings_space.clone()));
                            },
                            "Open Space settings"
                        }
                    }
                }
            }
        };
    }

    rsx! {
        div { class: "modal-scrim", onclick: close,
            div {
                class: "modal",
                id: "leave-dialog",
                role: "dialog",
                "aria-modal": "true",
                "aria-labelledby": "leave-dialog-title",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if a11y::is_escape(&e) {
                        ui.leave_confirm.clone().set(None);
                    }
                },
                a11y::FocusScope { id: "leave-dialog", kind: a11y::ScopeKind::Dialog }
                h3 { id: "leave-dialog-title", "Leave {space_label(ui, &space)}?" }
                p { class: "settings-hint",
                    "You'll stop receiving messages and your local history for this space will be deleted. Others in the space are not affected. You can re-join later with an invite link."
                }
                div { class: "modal-actions",
                    button { class: "btn-ghost", onclick: close, "Cancel" }
                    button {
                        class: "btn-danger",
                        onclick: move |_| {
                            let Some(session) = ui.session.peek().clone() else {
                                return;
                            };
                            let space = confirm_space.clone();
                            // Close the modal only AFTER the leave round-trip: setting
                            // `leave_confirm` to None here would unmount this component
                            // and Dioxus would cancel the task spawned in its scope,
                            // dropping the leave before it reaches the runner (the bug
                            // that made "Leave" do nothing). Mirror `AddSpaceModal`.
                            // Leaving a private channel: its old invitation must
                            // not pull this device back in.
                            let was_private =
                                private_channels::family_now(ui).contains_key(&space);
                            spawn(async move {
                                match session.handle.leave_space(space.clone()).await {
                                    Ok(()) if was_private => {
                                        private_channels::remember_left(ui, &space);
                                    }
                                    Ok(()) => {}
                                    Err(e) => {
                                        tracing::warn!("leave failed: {e}");
                                        // E.g. the owner must hand the space over first.
                                        show_notice(ui, format!("Couldn't leave: {e}"));
                                    }
                                }
                                ui.leave_confirm.clone().set(None);
                            });
                        },
                        "Leave"
                    }
                }
            }
        }
    }
}

// ============================================================================
// Pure view helpers
// ============================================================================

/// The local user's display name: their chosen name, or the keystore username.
fn local_display_name(settings: &Settings, username: &str) -> String {
    let chosen = settings.display_name.trim();
    if chosen.is_empty() {
        username.to_string()
    } else {
        chosen.to_string()
    }
}

// ============================================================================
// Composer autocomplete helpers (PURE — unit-tested; the autocomplete UI drives
// them). ONE menu serves two triggers: `@` (members) and `:` (emoji shortcodes).
// Keyboard nav / open-close / narrowing / select are shared; only the candidate
// SOURCE and the INSERTION differ per trigger, unified through `AcItem` below.
// ============================================================================

/// The visual lead of an autocomplete row: a member colour dot or an emoji glyph.
#[derive(Clone, PartialEq)]
enum AcLead {
    /// A member's colour (CSS colour string) — tints the row's dot.
    Dot(String),
    /// An emoji glyph (the unicode the row inserts).
    Glyph(String),
    /// A space custom emoji's image URL (#90).
    Image(String),
}

/// One uniform autocomplete row, regardless of trigger. `insert` is spliced into
/// the draft in place of the active trailing token; `mention` is `Some` only for a
/// member row (recorded so the right ids ride the send) and `None` for emoji.
#[derive(Clone, PartialEq)]
struct AcItem {
    lead: AcLead,
    /// The visible label: a member name, or `:shortcode:` for an emoji.
    label: String,
    /// What replaces the trailing token: `@Name ` for a member, the glyph for an
    /// emoji (no trailing space — the user keeps typing).
    insert: String,
    /// `Some((DisplayName, id))` for a member (recorded in `inserted_mentions`),
    /// `None` for an emoji (a glyph is plain text, never a mention).
    mention: Option<(String, IdentityId)>,
}

impl AcItem {
    /// A member row: a colour dot, the name as label, `@Name ` inserted, and the
    /// (name, id) recorded so the send attaches the right id.
    fn member(c: MentionCandidate) -> Self {
        AcItem {
            lead: AcLead::Dot(c.color),
            label: c.name.clone(),
            insert: format!("@{} ", c.name),
            mention: Some((c.name, c.identity)),
        }
    }

    /// A space custom-emoji row (#90): its image as lead, `:name:` as label, and
    /// `:name:` inserted (the text stays plain; the feed substitutes the image).
    fn custom_emoji(e: &custom_emoji::SpaceEmoji, src: String) -> Self {
        AcItem {
            lead: AcLead::Image(src),
            label: format!(":{}:", e.name),
            insert: format!(":{}:", e.name),
            mention: None,
        }
    }

    /// An emoji row: the glyph as lead, `:shortcode:` as label, the glyph inserted,
    /// and no mention (a glyph is plain post text).
    fn emoji(c: EmojiCandidate) -> Self {
        AcItem {
            lead: AcLead::Glyph(c.glyph.clone()),
            label: format!(":{}:", c.shortcode),
            insert: c.glyph,
            mention: None,
        }
    }
}

/// Max members shown in the @-mention autocomplete at once (it narrows as you type).
const MENTION_MENU_CAP: usize = 8;

/// One candidate in the @-mention autocomplete: a member's id + current display
/// name + colour (the colour tints the row's dot). Built from the space roster.
#[derive(Clone, PartialEq)]
struct MentionCandidate {
    identity: IdentityId,
    name: String,
    color: String,
}

/// A resolved composer-autocomplete query: the partial text to filter on, plus the
/// byte RANGE in the draft the trigger token occupies (`@`/`:` through the caret).
/// The selected item's text replaces exactly that range on insertion. Caret-aware
/// (#87): the active token is the one whose span ENDS at the caret, not necessarily
/// at the end of the draft.
#[derive(Clone, Debug, PartialEq, Eq)]
struct AcQuery {
    query: String,
    range: std::ops::Range<usize>,
}

/// The active `@<partial>` autocomplete query AROUND the caret (`caret` is a BYTE
/// index into `draft`), or `None`.
///
/// Caret-aware (#87): we scan only the draft UP TO the caret and take the LAST `@`
/// there; the token runs from that `@` to the caret. The `@` must sit at a WORD
/// BOUNDARY (start or after whitespace, so `a@b.com` never triggers) and the token
/// must contain no whitespace (a space closes the menu). `@` immediately before the
/// caret yields `Some(query = "")` (list everyone). The trailing case (caret at the
/// end) behaves exactly as before. The returned [`AcQuery::range`] is `@..caret`, so
/// insertion splices in place.
fn active_mention_query(draft: &str, caret: usize) -> Option<AcQuery> {
    let caret = caret.min(draft.len());
    if !draft.is_char_boundary(caret) {
        return None;
    }
    let before = &draft[..caret];
    // The last '@' at or before the caret anchors the token.
    let at = before.rfind('@')?;
    // The char before '@' must be a word boundary (start or whitespace).
    if !before[..at]
        .chars()
        .next_back()
        .is_none_or(|c| c.is_whitespace())
    {
        return None;
    }
    let partial = &before[at + 1..];
    if partial.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    Some(AcQuery {
        query: partial.to_string(),
        range: at..caret,
    })
}

/// Filter `roster` to candidates whose display name CONTAINS `query`
/// (case-insensitive, SUBSTRING), capped at `cap`. PREFIX matches are ranked
/// before substring-only matches, with roster order preserved WITHIN each group.
/// An empty query lists everyone (every name "starts with" `""`), capped. The
/// roster is small, so a two-pass scan needs no precomputed index.
fn filter_mention_candidates(
    roster: &[MentionCandidate],
    query: &str,
    cap: usize,
) -> Vec<MentionCandidate> {
    let q = query.to_lowercase();
    let mut prefix: Vec<&MentionCandidate> = Vec::new();
    let mut substr: Vec<&MentionCandidate> = Vec::new();
    for c in roster {
        let name_lower = c.name.to_lowercase();
        if name_lower.starts_with(&q) {
            prefix.push(c);
        } else if name_lower.contains(&q) {
            substr.push(c);
        }
    }
    prefix
        .into_iter()
        .chain(substr)
        .take(cap)
        .cloned()
        .collect()
}

/// The id list to actually SEND, from the trimmed `draft` and the `(DisplayName,
/// id)` pairs the user selected while composing. An id survives only if its
/// `@DisplayName` token still appears in the draft (so deleting the text drops the
/// mention); ids are de-duplicated and kept in selection order.
fn resolve_mentions(draft: &str, inserted: &[(String, IdentityId)]) -> Vec<IdentityId> {
    let mut out: Vec<IdentityId> = Vec::new();
    for (name, id) in inserted {
        if draft.contains(&format!("@{name}")) && !out.contains(id) {
            out.push(id.clone());
        }
    }
    out
}

/// Resolve a space's MLS roster into @-mention autocomplete candidates (id +
/// CURRENT display name + colour), using the live profile cache and our own local
/// name/colour for our own id. Roster order is preserved. Reads via `peek` (an
/// event-handler call, not a reactive read).
fn space_roster_candidates(ui: Ui, space: &SpaceId) -> Vec<MentionCandidate> {
    let Some(session) = ui.session.peek().clone() else {
        return Vec::new();
    };
    let roster = ui.members.peek().get(space).cloned().unwrap_or_default();
    let profiles = ui.profiles.peek();
    let settings = ui.settings.peek();
    let my_name = local_display_name(&settings, &session.username);
    roster
        .iter()
        .map(|id| {
            let (name, color) = if id == &session.me {
                (my_name.clone(), settings.message_color.clone())
            } else if let Some(p) = profiles.get(id) {
                (p.display_name.clone(), p.color.clone())
            } else {
                (profile::short_label(id), profile::color_for_identity(id))
            };
            MentionCandidate {
                identity: id.clone(),
                name,
                color,
            }
        })
        .collect()
}

/// Build the autocomplete candidate rows for `value` + `caret` (a BYTE index): the
/// active trigger token AROUND the caret (`@` member XOR `:` emoji) drives the list,
/// empty when no token is active (#87). Pulls the member roster from `ui` via `peek`s,
/// so it is safe to call from a spawned task. Shared by the typing path (`oninput`) and
/// the caret-move listener; the caller applies the result to the menu signals.
fn build_ac_items(ui: Ui, roster_space: &SpaceId, value: &str, caret: usize) -> Vec<AcItem> {
    if let Some(active) = active_mention_query(value, caret) {
        let roster = space_roster_candidates(ui, roster_space);
        filter_mention_candidates(&roster, &active.query, MENTION_MENU_CAP)
            .into_iter()
            .map(AcItem::member)
            .collect()
    } else if let Some(active) = active_emoji_query(value, caret) {
        // The space's custom emoji (#90) whose image is held come first, then the
        // built-in emoji fill the rest of the menu.
        let set = ui
            .models
            .peek()
            .get(roster_space)
            .map(|model| model.emoji.clone())
            .unwrap_or_default();
        let held = ui.files_held.peek();
        let mut items: Vec<AcItem> =
            custom_emoji::filter_custom_emoji(&set, &active.query, EMOJI_MENU_CAP)
                .into_iter()
                .filter(|e| held.contains(&e.image.hash))
                .map(|e| {
                    let src = file_asset::file_src(&e.image.hash, &e.image.mime, e.image.size);
                    AcItem::custom_emoji(e, src)
                })
                .collect();
        let rest = EMOJI_MENU_CAP.saturating_sub(items.len());
        items.extend(
            filter_emoji_candidates(&active.query, rest)
                .into_iter()
                .map(AcItem::emoji),
        );
        items
    } else {
        Vec::new()
    }
}

/// Max emoji shown in the `:`-trigger picker at once (it narrows as you type).
const EMOJI_MENU_CAP: usize = 8;
/// Min partial length before the emoji picker opens. There are ~3700 emoji, so a
/// lone `:` or `:a` would list far too many — require at least two chars.
const EMOJI_MENU_MIN_CHARS: usize = 2;

/// One candidate in the `:`-trigger emoji picker: the glyph it inserts plus the
/// matched shortcode (shown as `:shortcode:` in the row). Reusable by reactions (M3
/// maps the chosen glyph straight to an abstract emoji ref).
#[derive(Clone, PartialEq)]
struct EmojiCandidate {
    glyph: String,
    shortcode: String,
}

/// The active `:<partial>` emoji query AROUND the caret (`caret` is a BYTE index into
/// `draft`), or `None`.
///
/// MIRRORS [`active_mention_query`]'s caret-aware scan (#87): we take the LAST `:` at
/// or before the caret; the token runs from it to the caret. The `:` must sit at a
/// WORD BOUNDARY (start or after whitespace, so `http://`, `12:30`, and `word:x` never
/// trigger), the partial is the shortcode charset (`[a-z0-9_+-]`, shared via
/// [`render::markdown::is_shortcode_char`]) with no whitespace, and it must be at
/// least [`EMOJI_MENU_MIN_CHARS`] long. A completed `:smile:` (caret after the closing
/// `:`) yields `None` (the trailing `:` sits off a boundary), so the menu doesn't
/// re-pop after a completed shortcode. The returned [`AcQuery::range`] is `:..caret`.
fn active_emoji_query(draft: &str, caret: usize) -> Option<AcQuery> {
    let caret = caret.min(draft.len());
    if !draft.is_char_boundary(caret) {
        return None;
    }
    let before = &draft[..caret];
    let colon = before.rfind(':')?;
    // The char before ':' must be a word boundary (start or whitespace).
    if !before[..colon]
        .chars()
        .next_back()
        .is_none_or(|c| c.is_whitespace())
    {
        return None;
    }
    let partial = &before[colon + 1..];
    // Below the min length (a lone `:` or `:a`) does NOT open the menu.
    if partial.chars().count() < EMOJI_MENU_MIN_CHARS {
        return None;
    }
    // Any non-shortcode char (whitespace, a stray `:`, punctuation) closes it.
    if !partial.chars().all(render::markdown::is_shortcode_char) {
        return None;
    }
    Some(AcQuery {
        query: partial.to_string(),
        range: colon..caret,
    })
}

/// Convert a JS `selectionStart` (a UTF-16 code-unit offset) to a UTF-8 BYTE index
/// into `s`, clamped to `s.len()`. The webview reports the caret in UTF-16 units; the
/// query helpers index by byte, and the two diverge once the draft holds any non-BMP
/// char (an emoji glyph from the `:`-picker). Always lands on a char boundary. Pure.
fn utf16_to_byte_idx(s: &str, utf16_idx: usize) -> usize {
    let mut units = 0;
    for (byte_idx, ch) in s.char_indices() {
        if units >= utf16_idx {
            return byte_idx;
        }
        units += ch.len_utf16();
    }
    s.len()
}

/// Convert a UTF-8 BYTE index into `s` to a UTF-16 code-unit offset, for handing a
/// caret position back to the webview (`selectionStart`/`selectionEnd`). The inverse
/// of [`utf16_to_byte_idx`]. Pure.
fn byte_to_utf16_idx(s: &str, byte_idx: usize) -> usize {
    let mut units = 0;
    for (b, ch) in s.char_indices() {
        if b >= byte_idx {
            break;
        }
        units += ch.len_utf16();
    }
    units
}

/// The composer textarea's stable DOM id, used by the caret read/restore evals (#87).
const COMPOSER_INPUT_ID: &str = "composer-input";

/// Typing aids for the boxes where people write messages (the composer and the edit box):
/// the iPhone keyboard's autocorrection, capital letter at the start of a sentence and
/// spelling marks, as in Messages. They were off everywhere, a desktop choice that took
/// autocorrect away on the phone (Alex, 2026-12-29). The desktop keeps them off. Names,
/// codes, links and the recovery phrase keep them off on every platform.
const PROSE_AUTOCORRECT: &str = if cfg!(target_os = "ios") { "on" } else { "off" };
/// See [`PROSE_AUTOCORRECT`].
const PROSE_AUTOCAPITALIZE: &str = if cfg!(target_os = "ios") {
    "sentences"
} else {
    "off"
};
/// See [`PROSE_AUTOCORRECT`].
const PROSE_SPELLCHECK: bool = cfg!(target_os = "ios");

/// Read the composer textarea's caret (`selectionStart`, a UTF-16 offset) from the
/// webview, or `None` if it is not mounted. One-shot eval over the `dioxus.send`
/// space (the same mechanism as the global key listener).
async fn read_composer_caret() -> Option<usize> {
    let mut eval = document::eval(
        "const el = document.getElementById('composer-input'); \
         dioxus.send(el ? el.selectionStart : 0);",
    );
    eval.recv::<u32>().await.ok().map(|n| n as usize)
}

/// How a channel is named in running text: `#name` for a text channel, the bare
/// name for a voice channel (its speaker icon stands where the `#` would).
fn channel_label(name: &str, voice: bool) -> String {
    if voice {
        name.to_string()
    } else {
        format!("#{name}")
    }
}

/// Focus the composer textarea, caret at the end, on the next animation frame (after
/// Dioxus commits whatever the caller just changed, such as the reply banner).
pub(crate) fn focus_composer() {
    // Not tied to the caller's component, which may be a menu that has just closed.
    dioxus::core::spawn_forever(async move {
        let js = format!(
            "requestAnimationFrame(() => {{ \
               const el = document.getElementById('{COMPOSER_INPUT_ID}'); \
               if (el) {{ el.focus(); el.selectionStart = el.selectionEnd = el.value.length; }} \
             }})"
        );
        let _ = document::eval(&js).await;
    });
}

/// Move the composer textarea's caret to UTF-16 offset `utf16_pos` after a
/// programmatic splice (a value change otherwise jumps the caret to the end). Runs on
/// the next animation frame so it applies AFTER Dioxus commits the new value.
fn set_composer_caret(utf16_pos: usize) {
    spawn(async move {
        let js = format!(
            "requestAnimationFrame(() => {{ \
               const el = document.getElementById('{COMPOSER_INPUT_ID}'); \
               if (el) {{ el.focus(); el.selectionStart = {utf16_pos}; el.selectionEnd = {utf16_pos}; }} \
             }});"
        );
        let _ = document::eval(&js).await;
    });
}

/// PRECOMPUTED `(shortcode_lowercased, glyph)` index over every emoji shortcode,
/// built ONCE on first use. There are ~3700 emoji with several shortcodes each, so
/// re-lowercasing them on every keystroke (the old path) was wasteful; this pays the
/// lowercasing once. Order mirrors the crate's stable `emojis::iter()` →
/// `shortcodes()` order, so matching off it stays deterministic.
static EMOJI_INDEX: OnceLock<Vec<(String, String)>> = OnceLock::new();

/// The lazily-built [`EMOJI_INDEX`].
fn emoji_index() -> &'static [(String, String)] {
    EMOJI_INDEX.get_or_init(|| {
        emojis::iter()
            .flat_map(|emoji| {
                let glyph = emoji.as_str().to_string();
                emoji
                    .shortcodes()
                    .map(move |s| (s.to_lowercase(), glyph.clone()))
            })
            .collect()
    })
}

/// Emoji whose shortcode CONTAINS `query` (case-insensitive, SUBSTRING), capped at
/// `cap`. PREFIX matches are ranked before substring-only ones; an emoji appears AT
/// MOST ONCE even when several of its shortcodes match (DEDUPED by glyph), labelled
/// by the first/best-ranked matching shortcode. Matches off the precomputed
/// [`emoji_index`], so the per-keystroke cost is `contains` checks only — no
/// re-lowercasing.
fn filter_emoji_candidates(query: &str, cap: usize) -> Vec<EmojiCandidate> {
    let q = query.to_lowercase();
    let index = emoji_index();

    // Pass 1 — prefix matches, deduped by glyph (the first matching shortcode in
    // index order labels the row). Stop once `cap` of them are gathered.
    let mut out: Vec<EmojiCandidate> = Vec::new();
    let mut prefix_glyphs: HashSet<&str> = HashSet::new();
    for (code, glyph) in index {
        if out.len() >= cap {
            break;
        }
        if code.starts_with(&q) && prefix_glyphs.insert(glyph.as_str()) {
            out.push(EmojiCandidate {
                glyph: glyph.clone(),
                shortcode: code.clone(),
            });
        }
    }

    // Pass 2 — substring-only matches, ranked below the prefix block, for glyphs
    // with NO prefix hit. Skipped entirely once the prefix block already fills `cap`
    // (in which case `prefix_glyphs` may be partial, but we never consult it here).
    if out.len() < cap {
        let mut substr_glyphs: HashSet<&str> = HashSet::new();
        for (code, glyph) in index {
            if out.len() >= cap {
                break;
            }
            if code.contains(&q)
                && !prefix_glyphs.contains(glyph.as_str())
                && substr_glyphs.insert(glyph.as_str())
            {
                out.push(EmojiCandidate {
                    glyph: glyph.clone(),
                    shortcode: code.clone(),
                });
            }
        }
    }
    out
}

/// Turn the model's reaction groups ([`harmony_model::fold_reactions`]) into the
/// chips each line renders: the glyph (or custom image), the count, whether `me` is
/// among the reactors (the toggle state), and the reactors' names for the tooltip.
/// `name_of` resolves a reactor id to its display name. Pure.
fn reaction_chips(
    reactions: &harmony_model::Reactions,
    me: &IdentityId,
    name_of: impl Fn(&IdentityId) -> String,
) -> HashMap<MessageId, Vec<ReactionChip>> {
    reactions
        .iter()
        .map(|(target, groups)| {
            let chips = groups
                .iter()
                .map(|group| ReactionChip {
                    emoji: group.emoji.clone(),
                    glyph: group.emoji.unicode().unwrap_or_default().to_string(),
                    count: group.reactors.len(),
                    reacted_by_me: group.reactors.iter().any(|r| r == me),
                    reactors: group.reactors.iter().map(&name_of).collect(),
                })
                .collect();
            (target.clone(), chips)
        })
        .collect()
}

/// How far (px) from the bottom the reader may be and still count as "at the bottom",
/// so a new message keeps the feed pinned. Covers sub-pixel rounding and a short
/// line or two of drift.
const FEED_STICK_PX: u32 = 80;

/// Decide whether the feed should scroll after a change to the message state.
///
/// `prev` / `now` are the view (the selected space and channel) and its newest line's
/// id before and after the change. Returns `None` when nothing the reader sees moved
/// (a message in another channel, or no space selected), `Some(true)` to jump to the
/// bottom unconditionally (we switched view, or the new newest message is OUR OWN), and `Some(false)` to
/// jump only if the reader was already at the bottom. Pure, so it is unit-tested.
fn feed_scroll<V: PartialEq>(
    prev: Option<&(V, Option<MessageId>)>,
    now: Option<&(V, Option<MessageId>)>,
    newest_author: Option<&IdentityId>,
    me: Option<&IdentityId>,
) -> Option<bool> {
    let now = now?;
    match prev {
        Some(prev) if prev.0 == now.0 => {
            if prev.1 == now.1 || now.1.is_none() {
                None
            } else {
                Some(newest_author.is_some() && newest_author == me)
            }
        }
        _ => Some(true),
    }
}

/// The JS that applies a [`feed_scroll`] decision after layout. On first use it hooks
/// a passive scroll listener on the feed that records whether the reader is within
/// [`FEED_STICK_PX`] of the bottom. Content growth fires no scroll event, so the flag
/// still describes where the reader was BEFORE the new message arrived.
///
/// It also watches the feed's own size: when the feed gets shorter (the iPhone keyboard
/// opens and the app stops above it, or the message box grows a line) the scroll position
/// would stay put and the newest messages would slide under the message box (Alex,
/// 2026-12-29). A reader who was at the bottom is kept at the bottom.
fn feed_scroll_js(force: bool) -> String {
    format!(
        "requestAnimationFrame(() => {{ const f = document.querySelector('.feed'); \
         if (!f) return; \
         if (!f.__hfInit) {{ f.__hfInit = true; f.__hfStick = true; \
           f.addEventListener('scroll', () => {{ \
             f.__hfStick = f.scrollHeight - f.scrollTop - f.clientHeight <= {FEED_STICK_PX}; \
             if (f.parentElement) f.parentElement.classList.toggle('scrolled-up', !f.__hfStick); \
           }}, {{ passive: true }}); \
           if (window.ResizeObserver) new ResizeObserver(() => {{ \
             if (f.__hfStick) f.scrollTop = f.scrollHeight; }}).observe(f); }} \
         if ({force} || f.__hfStick) {{ f.scrollTop = f.scrollHeight; f.__hfStick = true; \
           if (f.parentElement) f.parentElement.classList.remove('scrolled-up'); }} }})"
    )
}

/// Build the rendered feed from the space's sorted messages: runs of an author's
/// chat lines ([`FeedItem::Group`]) interleaved with standalone call-status lines
/// ([`FeedItem::System`]). Consecutive same-author chat messages group Discord-style;
/// the LOCAL user uses their own settings (name/colour show immediately, ahead of any
/// round-trip), a REMOTE user their propagated [`ProfileView`] if known, else the
/// deterministic identity-derived look.
///
/// Call signals fold a running participant set so ONLY the call-OPENING join
/// ("X started a call") and the call-CLOSING leave ("Call ended") surface a grey line
/// — interior joins/leaves stay silent (matching the chosen start/end verbosity). The
/// fold is over the same ordered log every peer holds, so the lines are deterministic
/// and identical across peers.
///
/// Only messages at index `>= first_shown` in `list` produce items (the feed window,
/// see [`FEED_WINDOW_MESSAGES`]); earlier ones still feed the call-state, reaction and
/// reply-preview folds, so a shown line renders exactly as it would in a full build.
/// Local feed notices timed before the first shown message are dropped with them.
/// Whether `message` is a line of `channel`'s feed: a post in that channel, a call
/// line of that (voice) channel's call, or (in `#general` only) a "left the space"
/// line or an unsupported-message placeholder. Edits, deletes, reactions, emoji, channel changes, pins and votes are
/// never lines; they fold onto their targets wherever those are shown. Thread replies
/// show only in the thread panel. PURE.
fn shows_in_channel(message: &Message, channel: &ChannelId) -> bool {
    match &message.content {
        // A thread reply shows in its thread's panel, not in the channel feed.
        Content::Post(post) => post.channel == *channel && post.thread.is_none(),
        // A call line shows in the channel whose call it is about.
        Content::Call(event) => event.channel() == *channel,
        Content::Leave | Content::Unknown { .. } => channel.is_general(),
        Content::Reaction(_)
        | Content::Emoji(_)
        | Content::Edit { .. }
        | Content::Delete { .. }
        | Content::Moderate { .. }
        | Content::Channel(_)
        | Content::Pin(_)
        | Content::Vote(_)
        | Content::Policy(_)
        | Content::Personal(_)
        | Content::Admission(_) => false,
    }
}

/// The feed window over one channel: the index in `list` from which [`build_feed`]
/// emits lines so that at most `window` of the channel's lines show, and how many
/// older lines of the channel stay hidden. PURE.
fn feed_window_start(list: &[Message], channel: &ChannelId, window: usize) -> (usize, usize) {
    let lines: Vec<usize> = list
        .iter()
        .enumerate()
        .filter(|(_, m)| shows_in_channel(m, channel))
        .map(|(i, _)| i)
        .collect();
    let hidden = lines.len().saturating_sub(window);
    let start = if hidden == 0 {
        0
    } else {
        // With `window` = 0 every line is hidden: start past the end.
        lines.get(hidden).copied().unwrap_or(list.len())
    };
    (start, hidden)
}

// A pure render fold over many independent display inputs (the local profile fields,
// the profile/send-status maps, and the local feed notices); bundling them into a
// struct would not make the call sites clearer.
#[allow(clippy::too_many_arguments)]
fn build_feed(
    list: &[Message],
    quoted: &HashMap<MessageId, Message>,
    model: &harmony_model::SpaceModel,
    me: &IdentityId,
    my_name: &str,
    my_color: &str,
    my_status: &str,
    profiles: &HashMap<IdentityId, ProfileView>,
    send_status: &HashMap<MessageId, SendStatus>,
    feed_notices: &[FeedNotice],
    channel: ChannelId,
    first_shown: usize,
    today: Option<jiff::civil::Date>,
    new_after: Option<u64>,
) -> Vec<FeedItem> {
    let mut items: Vec<FeedItem> = Vec::new();
    // The author and wall clock of the last chat line, while it can still be
    // continued (see `feed::continues_group`); any system line or divider clears it.
    let mut current_author: Option<(IdentityId, u64)> = None;
    // The local day of the last emitted item, for the day dividers (R3).
    let mut current_day: Option<jiff::civil::Date> = None;
    let mut new_placed = new_after.is_none();
    // Emit a day divider when `wall_ms` falls on a later local day than the last item.
    let mut day_break = |items: &mut Vec<FeedItem>,
                         current_author: &mut Option<(IdentityId, u64)>,
                         wall_ms: u64| {
        let Some(day) = feed::local_date(wall_ms) else {
            return;
        };
        if current_day.is_none_or(|d| day > d) {
            items.push(FeedItem::Day {
                key: format!("d{day}"),
                label: feed::day_label(day, today),
            });
            *current_author = None;
        }
        current_day = Some(current_day.map_or(day, |d| d.max(day)));
    };
    // LOCAL feed notices (account events) to interleave by wall-clock time (sorted
    // defensively; appended in arrival order, so already ~increasing). Folded in as
    // grey system lines exactly like the call open/close lines.
    let mut notices: Vec<&FeedNotice> = feed_notices.iter().collect();
    notices.sort_by_key(|n| n.wall_clock_ms);
    let mut notice_idx = 0usize;

    let name_of = |author: &IdentityId| -> String {
        if author == me {
            my_name.to_string()
        } else if let Some(p) = profiles.get(author) {
            p.display_name.clone()
        } else {
            profile::short_label(author)
        }
    };

    // Every fold of the space's ops (edits, deletes, reactions, the custom-emoji
    // set and call transitions) is the caller's kept `harmony-model` model, updated
    // one op at a time as ops land, so a render never re-folds the whole space. The
    // folds do not depend on the list's order, so the display order below is free.
    let reactions = reaction_chips(&model.reactions, me, name_of);
    let emoji_set = &model.emoji;
    let revisions = &model.revisions;

    for (index, message) in list.iter().enumerate() {
        // Outside the feed window: fold state only, emit nothing (see doc).
        let shown = index >= first_shown;
        // Flush any feed notices that belong before this message in the timeline.
        while notice_idx < notices.len()
            && notices[notice_idx].wall_clock_ms <= message.time.wall_clock_ms
        {
            let n = notices[notice_idx];
            if shown {
                day_break(&mut items, &mut current_author, n.wall_clock_ms);
                items.push(FeedItem::System(SystemLine {
                    key: format!("n{notice_idx}"),
                    time: fmt_time(n.wall_clock_ms),
                    text: n.kind.text(&name_of(&n.identity)),
                    warning: n.kind.is_warning(),
                }));
                current_author = None;
            }
            notice_idx += 1;
        }
        // Only this channel's lines (a call line lives in its voice channel;
        // placeholders and "left" lines in #general).
        if !shows_in_channel(message, &channel) {
            continue;
        }

        // A call op renders as a standalone grey status line (and breaks author
        // grouping), but only at a transition the model marked: the join that OPENS
        // the call, or the leave that CLOSES it. Interior joins and leaves are silent.
        if let Content::Call(_) = &message.content {
            let text = model.calls.lines.get(&message.id).map(|line| match line {
                harmony_model::CallLine::Started(who) => format!("{} started a call", name_of(who)),
                harmony_model::CallLine::Ended => "Call ended".to_string(),
            });
            if let Some(text) = text.filter(|_| shown) {
                day_break(&mut items, &mut current_author, message.time.wall_clock_ms);
                items.push(FeedItem::System(SystemLine {
                    key: format!("c{}", short_hex(&message.id.0)),
                    time: fmt_time(message.time.wall_clock_ms),
                    text,
                    warning: false,
                }));
                current_author = None;
            }
            continue;
        }
        // A leave (DEFERRED.md #35) renders as a standalone grey status line, like
        // a call line, and breaks author grouping.
        if let Content::Leave = &message.content {
            let who = model.departures.lines.get(&message.id);
            if let Some(who) = who.filter(|_| shown) {
                items.push(FeedItem::System(SystemLine {
                    key: format!("l{}", short_hex(&message.id.0)),
                    time: fmt_time(message.time.wall_clock_ms),
                    text: format!("{} left the space", name_of(who)),
                    warning: false,
                }));
                current_author = None;
            }
            continue;
        }
        if !shown {
            continue;
        }

        // A reaction is NOT a feed line: it is folded into chips attached to its
        // target message (see `reactions` below), never rendered standalone. Skip it
        // like a silent interior call event — and WITHOUT breaking author grouping.
        // A custom-emoji set change (#90) is folded into the space's emoji set the
        // same way and never shown as a line either.
        // Edits and deletes fold onto their targets the same way.
        if matches!(
            message.content,
            Content::Reaction(_)
                | Content::Emoji(_)
                | Content::Edit { .. }
                | Content::Delete { .. }
                | Content::Moderate { .. }
        ) {
            continue;
        }
        // A message its author deleted is not shown at all.
        if revisions.is_deleted(&message.id) {
            continue;
        }
        let edit = revisions.edits.get(&message.id);
        let mention_targets = |ids: &[IdentityId]| -> Vec<render::markdown::MentionTarget> {
            ids.iter()
                .map(|id| render::markdown::MentionTarget {
                    name: name_of(id),
                    is_me: id == me,
                })
                .collect()
        };

        // Whether this message @-mentions US (the local identity). Computed from the
        // CAPTURED ids via the SHARED `harmony_model::mentions` helper, so the feed highlight
        // and the per-space badge / inbox (#89) never diverge. Reliable even with
        // duplicate display names and unaffected by a later rename.
        let mentions_me = harmony_model::mentions(message, me);
        // The text and @-mentions as they read now: the newest edit, else the
        // original (`None` for a file / placeholder).
        let current = revisions.current_text(message);
        let body = match &message.content {
            // A post: resolve each captured @-mention id to its CURRENT display name
            // (is_me when it targets us; a rename after send desyncs the highlight but
            // never the notification). A reply quotes its target above the text,
            // resolved in the loaded list (None -> ‹message deleted›).
            Content::Post(post) if harmony_model::is_valid(message) => {
                let (text, ids) = current.unwrap_or_default();
                LineBody::Post {
                    reply: post.reply_to.as_ref().map(|target| {
                        (
                            target.clone(),
                            reply_preview(list, quoted, revisions, target, name_of),
                        )
                    }),
                    text: text.to_string(),
                    mentions: mention_targets(ids),
                    attachments: post.attachments.clone(),
                }
            }
            // A content kind this build does not understand (a future op kind, decoded
            // to the placeholder), or a post that fails validation: a muted
            // "unsupported message" line, still attributed to its author.
            Content::Post(_) | Content::Unknown { .. } => LineBody::Unsupported,
            // Handled above; keep the match total without re-emitting.
            Content::Call(_)
            | Content::Reaction(_)
            | Content::Emoji(_)
            | Content::Edit { .. }
            | Content::Delete { .. }
            | Content::Moderate { .. }
            | Content::Channel(_)
            | Content::Pin(_)
            | Content::Vote(_)
            | Content::Policy(_)
            // A person's own settings in their note to self; never a line.
            | Content::Personal(_) => continue,
            Content::Leave => continue,
            // Join requests show in the invite dialog, not the feed.
            Content::Admission(_) => continue,
        };
        // Send status applies only to our own messages; a peer's is always normal. An
        // edited line shows its newest edit's status (that is what may still be
        // sending), and Resend / Discard act on that edit.
        let own = &message.author == me;
        let send_id = edit.map_or(&message.id, |e| &e.edit_id).clone();
        let send = if own {
            send_status.get(&send_id).copied()
        } else {
            None
        };
        let revise = LineRevise {
            own,
            author: message.author.clone(),
            editable: message.content.is_editable(),
            edited: edit.is_some(),
            send_id,
            text: current.map(|(t, _)| t.to_string()).unwrap_or_default(),
            mentions: current
                .map(|(_, ids)| ids.iter().map(|id| (name_of(id), id.clone())).collect())
                .unwrap_or_default(),
        };
        let line = Line {
            id: message.id.clone(),
            time: fmt_time(message.time.wall_clock_ms),
            body,
            send,
            mentions_me,
            reactions: reactions.get(&message.id).cloned().unwrap_or_default(),
            emoji: match current {
                Some((text, _)) => custom_emoji::emoji_named_in(emoji_set, text),
                None => Vec::new(),
            },
            revise,
            extras: community::line_extras(model, message, me, name_of),
        };

        day_break(&mut items, &mut current_author, message.time.wall_clock_ms);
        if !new_placed && !own && new_after.is_some_and(|marker| message.time.logical > marker) {
            items.push(FeedItem::New);
            new_placed = true;
            current_author = None;
        }
        let continues = feed::continues_group(
            current_author.as_ref().map(|(a, t)| (a, *t)),
            &message.author,
            message.time.wall_clock_ms,
        );
        current_author = Some((message.author.clone(), message.time.wall_clock_ms));
        if continues {
            if let Some(FeedItem::Group(group)) = items.last_mut() {
                group.lines.push(line);
                continue;
            }
        }

        let (name, color, status) = if &message.author == me {
            (
                my_name.to_string(),
                my_color.to_string(),
                my_status.to_string(),
            )
        } else if let Some(p) = profiles.get(&message.author) {
            (p.display_name.clone(), p.color.clone(), p.status.clone())
        } else {
            (
                profile::short_label(&message.author),
                profile::color_for_identity(&message.author),
                String::new(),
            )
        };
        // Avatar bytes come from the propagated profile view for ANY author,
        // including ourselves (own avatar round-trips back through the cache).
        let avatar = profiles.get(&message.author).and_then(|p| p.avatar.clone());
        items.push(FeedItem::Group(Group {
            identity: message.author.clone(),
            initial: profile::avatar_initial(&name, &message.author),
            name,
            color,
            status,
            avatar,
            lines: vec![line],
        }));
    }
    // Any feed notices after the last loaded message (the common case: an account
    // event "now") trail the feed in order.
    while notice_idx < notices.len() {
        let n = notices[notice_idx];
        day_break(&mut items, &mut current_author, n.wall_clock_ms);
        items.push(FeedItem::System(SystemLine {
            key: format!("n{notice_idx}"),
            time: fmt_time(n.wall_clock_ms),
            text: n.kind.text(&name_of(&n.identity)),
            warning: n.kind.is_warning(),
        }));
        notice_idx += 1;
    }
    items
}

/// The feed window that keeps message `id` of `channel` rendered: enough of the
/// channel's newest lines to reach back to it, plus a little context above.
fn window_reaching(list: &[Message], channel: &ChannelId, id: &MessageId) -> usize {
    let Some(at) = list.iter().position(|m| &m.id == id) else {
        return FEED_WINDOW_MESSAGES;
    };
    let from_it = list[at..]
        .iter()
        .filter(|m| shows_in_channel(m, channel))
        .count();
    from_it.saturating_add(10).max(FEED_WINDOW_MESSAGES)
}

/// Open the channel holding message `id`, widen the feed window so it is rendered,
/// then scroll to it once the feed has mounted (inbox mentions, R9).
fn open_message(mut ui: Ui, space: SpaceId, channel: ChannelId, id: MessageId) {
    select_channel(ui, space.clone(), channel);
    let window = ui
        .messages
        .peek()
        .get(&space)
        .map_or(FEED_WINDOW_MESSAGES, |list| {
            window_reaching(list, &channel, &id)
        });
    ui.feed_window.set(window);
    let anchor = msg_anchor(&id);
    spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        jump_to_message(anchor);
    });
}

/// A member's name as a screen reader should say it: their display name, else the
/// short id label the UI shows.
fn spoken_name(ui: Ui, identity: &IdentityId) -> String {
    if let Some(session) = ui.session.peek().as_ref() {
        if &session.me == identity {
            return local_display_name(&ui.settings.peek(), &session.username);
        }
    }
    ui.profiles
        .peek()
        .get(identity)
        .map(|p| p.display_name.clone())
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| profile::short_label(identity))
}

/// A channel's name (without `#`), for announcements. Falls back to "general".
fn spoken_channel(ui: Ui, space: &SpaceId, channel: &ChannelId) -> String {
    ui.models
        .peek()
        .get(space)
        .and_then(|model| model.channels.get(channel))
        .map_or_else(|| ChannelId::GENERAL_NAME.to_string(), |c| c.name.clone())
}

/// Announce one incoming chat line. In the open channel it is read politely
/// ("Alex: lunch?"), grouped so a catch-up burst becomes "14 new messages in
/// #general". Elsewhere only a mention of us is spoken, and urgently; ordinary
/// traffic in other channels shows up as the channel's unread count instead.
fn announce_message(
    ui: Ui,
    space: &SpaceId,
    channel: &ChannelId,
    author: &IdentityId,
    snippet: &str,
    viewing: bool,
    mentions_me: bool,
) {
    let name = spoken_name(ui, author);
    let channel_name = spoken_channel(ui, space, channel);
    if viewing {
        a11y::announce(
            ui,
            a11y::Announcement::polite(format!("{name}: {snippet}"))
                .grouped(format!("new messages in #{channel_name}")),
        );
    } else if mentions_me {
        a11y::announce(
            ui,
            a11y::Announcement::urgent(format!("{name} mentioned you in #{channel_name}")),
        );
    }
}

/// Format a wall-clock millisecond timestamp as local `HH:MM`. This is also the
/// primary feed sort key (see [`display_key`]), so the displayed times read in
/// order; the logical clock + id are deterministic tie-breaks beneath it.
fn fmt_time(wall_clock_ms: u64) -> String {
    i64::try_from(wall_clock_ms)
        .ok()
        .and_then(|ms| jiff::Timestamp::from_millisecond(ms).ok())
        .map(|ts| {
            ts.to_zoned_datetime(jiff::tz::TimeZone::system())
                .strftime("%H:%M")
                .to_string()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {

    /// The caret listener must not depend on the message box being in the page when it
    /// is installed (on Windows it was not, and the caret was never tracked).
    #[test]
    fn caret_tracking_works_for_a_message_box_added_after_the_listener() {
        assert!(!CARET_LISTENER_JS.contains("getElementById"));
        assert!(CARET_LISTENER_JS.contains("document.addEventListener(ev"));
        assert!(CARET_LISTENER_JS.contains(&format!("el.id === '{COMPOSER_INPUT_ID}'")));
        let update = CARET_LISTENER_JS
            .find("window.__harmonyCaretSend =")
            .unwrap_or(usize::MAX);
        let guard = CARET_LISTENER_JS
            .find("if (!window.__harmonyCaret)")
            .unwrap_or(0);
        assert!(update < guard);
    }
    #[test]
    fn whoever_left_still_holds_the_relay_link() {
        let (a, b, c) = (
            IdentityId([1; 32]),
            IdentityId([2; 32]),
            IdentityId([3; 32]),
        );
        let before = [a.clone(), b.clone(), c.clone()];
        assert_eq!(
            super::relay_link_holders(&before, &[a.clone(), c.clone()]),
            vec![b.clone()]
        );
        assert!(super::relay_link_holders(&before, &before).is_empty());
        // An empty roster is "not loaded", never "everyone left".
        assert!(super::relay_link_holders(&before, &[]).is_empty());
    }

    use super::*;

    #[test]
    fn a_voice_channel_is_named_without_a_hash() {
        assert_eq!(channel_label("general", false), "#general");
        assert_eq!(channel_label("General", true), "General");
    }
    use harmony_core_types::{
        CallEvent, Content, EmojiRef, IdentityId, Reaction, ReactionOp, SendTime,
    };

    /// `fmt_time` renders local `HH:MM`, and an out-of-range instant renders empty
    /// (never a panic).
    #[test]
    fn fmt_time_is_local_hh_mm_and_total() {
        let t = fmt_time(1_764_779_000_000);
        assert_eq!(t.len(), 5, "{t:?}");
        assert_eq!(t.as_bytes()[2], b':');
        assert!(t.chars().filter(|c| *c != ':').all(|c| c.is_ascii_digit()));
        assert_eq!(fmt_time(u64::MAX), "");
    }

    fn msg(wall_ms: u64, logical: u64, id: u8, text: &str) -> Message {
        Message {
            id: MessageId([id; 32]),
            space: SpaceId::from_label("general"),
            author: IdentityId([0; 32]),
            time: SendTime {
                logical,
                wall_clock_ms: wall_ms,
            },
            content: Content::Post(Post::text(text)),
            lifetime_ms: None,
        }
    }

    // === save_chunks: the streamed-save chunk plan (#24) ===

    #[test]
    fn save_chunks_zero_size_is_empty() {
        assert!(save_chunks(0, SAVE_CHUNK_BYTES).is_empty());
    }

    #[test]
    fn save_chunks_sub_chunk_is_single_range() {
        // size < chunk → one range covering the whole blob.
        assert_eq!(save_chunks(10, 4096), vec![(0, 10)]);
    }

    #[test]
    fn save_chunks_exact_multiple_tiles_evenly() {
        let chunk = 4096u64;
        assert_eq!(
            save_chunks(chunk * 3, chunk),
            vec![(0, chunk), (chunk, chunk), (chunk * 2, chunk)],
        );
    }

    #[test]
    fn save_chunks_remainder_is_final_short_range() {
        let chunk = 4096u64;
        let size = chunk * 2 + 7;
        let plan = save_chunks(size, chunk);
        // Last range carries exactly the remainder.
        assert_eq!(plan.last(), Some(&(chunk * 2, 7)));
        // Contiguous, non-overlapping, lens sum to size.
        let mut next = 0u64;
        let mut total = 0u64;
        for &(offset, len) in &plan {
            assert_eq!(offset, next);
            next += len;
            total += len;
        }
        assert_eq!(total, size);
    }

    #[test]
    fn save_chunks_degenerate_zero_chunk_is_empty() {
        // A zero chunk size never loops forever — it just yields no plan.
        assert!(save_chunks(100, 0).is_empty());
    }

    /// The voice channel the call tests use: created by [`voice_channel_op`].
    const VOICE: ChannelId = ChannelId([0x55; 32]);

    /// The op that creates [`VOICE`] (calls happen only in voice channels).
    fn voice_channel_op() -> Message {
        Message {
            id: MessageId(VOICE.0),
            space: SpaceId::from_label("general"),
            author: IdentityId([0; 32]),
            time: SendTime {
                logical: 0,
                wall_clock_ms: 0,
            },
            content: Content::Channel(harmony_core_types::ChannelChange::CreateVoice {
                name: "lounge".into(),
            }),
            lifetime_ms: None,
        }
    }

    /// `message` (a post) moved into [`VOICE`]'s feed.
    fn in_voice(mut message: Message) -> Message {
        if let Content::Post(post) = &mut message.content {
            post.channel = VOICE;
        }
        message
    }

    fn call_msg(wall_ms: u64, logical: u64, id: u8, author: u8, kind: CallEvent) -> Message {
        Message {
            id: MessageId([id; 32]),
            space: SpaceId::from_label("general"),
            author: IdentityId([author; 32]),
            time: SendTime {
                logical,
                wall_clock_ms: wall_ms,
            },
            content: Content::Call(kind),
            lifetime_ms: None,
        }
    }

    /// `build_feed` surfaces ONLY the call-opening and call-closing transitions as
    /// grey system lines (per the chosen start/end verbosity); interior joins/leaves
    /// stay silent but still fold the participant set so the close is detected
    /// correctly. A chat message between them renders as a normal author group.
    #[test]
    fn build_feed_marks_call_start_and_end_only() {
        let me = IdentityId([9; 32]);
        let profiles = HashMap::new();
        let send_status = HashMap::new();
        let list = vec![
            voice_channel_op(),
            call_msg(1_000, 1, 10, 1, CallEvent::Join(VOICE)), // opens the call -> "started"
            call_msg(1_100, 2, 11, 2, CallEvent::Join(VOICE)), // interior join -> silent
            in_voice(msg(1_200, 3, 12, "hi")),                 // one author group
            call_msg(1_300, 4, 13, 1, CallEvent::Leave(VOICE)), // call still active -> silent
            call_msg(1_400, 5, 14, 2, CallEvent::Leave(VOICE)), // closes the call -> "ended"
        ];
        let items = build_feed(
            &list,
            &HashMap::new(),
            &harmony_model::SpaceModel::build(&list),
            &me,
            "me",
            "#fff",
            "",
            &profiles,
            &send_status,
            &[],
            VOICE,
            0,
            None,
            None,
        );

        let systems: Vec<&str> = items
            .iter()
            .filter_map(|i| match i {
                FeedItem::System(s) => Some(s.text.as_str()),
                FeedItem::Group(_) | FeedItem::Day { .. } | FeedItem::New => None,
            })
            .collect();
        assert_eq!(
            systems.len(),
            2,
            "only the open + close transitions surface"
        );
        assert!(systems[0].ends_with("started a call"));
        assert_eq!(systems[1], "Call ended");

        let groups = items
            .iter()
            .filter(|i| matches!(i, FeedItem::Group(_)))
            .count();
        assert_eq!(groups, 1, "the single chat message is one author group");
    }

    /// Edits and deletes never render as lines and never break author grouping; an
    /// edited line shows the newest text with an "(edited)" tag and tracks the edit's
    /// send status; a deleted line disappears.
    /// A post renders as one line carrying its quoted reply target, its text and
    /// its attachments together; a post that fails validation (an empty one, which
    /// no honest client sends) renders as the unsupported placeholder.
    #[test]
    fn build_feed_renders_a_reply_with_text_and_attachments() {
        let me = IdentityId([0; 32]); // `msg` authors as [0; 32]
        let file = FileRef {
            hash: [5; 32],
            size: 10,
            name: "a.png".to_string(),
            mime: "image/png".to_string(),
        };
        let mut reply = msg(1_100, 2, 2, "");
        reply.content = Content::Post(Post {
            text: "look".to_string(),
            mentions: Vec::new(),
            reply_to: Some(MessageId([1; 32])),
            attachments: vec![file.clone()],
            channel: ChannelId::GENERAL,
            thread: None,
            poll: None,
        });
        let mut empty = msg(1_200, 3, 3, "");
        empty.content = Content::Post(Post::default());
        let list = vec![msg(1_000, 1, 1, "original"), reply, empty];
        let items = build_feed(
            &list,
            &HashMap::new(),
            &harmony_model::SpaceModel::build(&list),
            &me,
            "me",
            "#fff",
            "",
            &HashMap::new(),
            &HashMap::new(),
            &[],
            ChannelId::GENERAL,
            0,
            None,
            None,
        );
        // items[0] is the day divider.
        let FeedItem::Group(group) = &items[1] else {
            panic!("expected a group");
        };
        assert_eq!(group.lines.len(), 3);
        match &group.lines[1].body {
            LineBody::Post {
                reply: Some((target, Some(preview))),
                text,
                attachments,
                ..
            } => {
                assert_eq!(target, &MessageId([1; 32]));
                assert_eq!(preview.snippet, "original");
                assert_eq!(text, "look");
                assert_eq!(attachments, &vec![file]);
            }
            _ => panic!("expected a reply post"),
        }
        assert!(matches!(group.lines[2].body, LineBody::Unsupported));
    }

    #[test]
    fn build_feed_applies_edits_and_hides_deleted_lines() {
        let me = IdentityId([0; 32]); // `msg` authors as [0; 32]
        let profiles = HashMap::new();
        let with = |mut m: Message, content: Content| {
            m.content = content;
            m
        };
        let list = vec![
            msg(1_000, 1, 1, "helo"),
            msg(1_100, 2, 2, "gone soon"),
            with(
                msg(1_200, 3, 3, ""),
                Content::Edit {
                    target: MessageId([1; 32]),
                    text: "hello".to_string(),
                    mentions: Vec::new(),
                },
            ),
            with(
                msg(1_300, 4, 4, ""),
                Content::Delete {
                    target: MessageId([2; 32]),
                },
            ),
            msg(1_400, 5, 5, "after"),
        ];
        let send_status = HashMap::from([(MessageId([3; 32]), SendStatus::Sending)]);
        let items = build_feed(
            &list,
            &HashMap::new(),
            &harmony_model::SpaceModel::build(&list),
            &me,
            "me",
            "#fff",
            "",
            &profiles,
            &send_status,
            &[],
            ChannelId::GENERAL,
            0,
            None,
            None,
        );
        assert_eq!(
            items.len(),
            2,
            "a day divider, then one author group, unbroken"
        );
        let FeedItem::Group(group) = &items[1] else {
            panic!("expected a group");
        };
        let bodies: Vec<String> = group
            .lines
            .iter()
            .map(|l| match &l.body {
                LineBody::Post { text, .. } => text.clone(),
                LineBody::Unsupported => String::new(),
            })
            .collect();
        assert_eq!(bodies, vec!["hello".to_string(), "after".to_string()]);
        let edited = &group.lines[0];
        assert!(edited.revise.edited && edited.revise.own && edited.revise.editable);
        assert_eq!(edited.revise.send_id, MessageId([3; 32]));
        assert!(matches!(edited.send, Some(SendStatus::Sending)));
        assert_eq!(edited.revise.text, "hello");
        assert!(!group.lines[1].revise.edited);
    }

    /// `build_feed` interleaves LOCAL feed notices as grey system lines by
    /// wall-clock time: one whose stamp falls between two messages lands between them,
    /// and one stamped after the last message trails the feed.
    /// Account events (R7) render as their own lines, and only a fork is a warning.
    #[test]
    fn build_feed_shows_account_notices_and_flags_forks() {
        let me = IdentityId([9; 32]);
        let list = vec![msg(1_000, 1, 1, "hi")];
        let notice = |kind| FeedNotice {
            wall_clock_ms: 2_000,
            identity: IdentityId([1; 32]),
            kind,
        };
        let notices = vec![
            notice(NoticeKind::KeyChanged),
            notice(NoticeKind::DevicesRemoved(2)),
            notice(NoticeKind::AccountForked),
        ];
        let items = build_feed(
            &list,
            &HashMap::new(),
            &harmony_model::SpaceModel::build(&list),
            &me,
            "me",
            "#fff",
            "",
            &HashMap::new(),
            &HashMap::new(),
            &notices,
            ChannelId::GENERAL,
            0,
            None,
            None,
        );
        let systems: Vec<(&str, bool)> = items
            .iter()
            .filter_map(|i| match i {
                FeedItem::System(s) => Some((s.text.as_str(), s.warning)),
                _ => None,
            })
            .collect();
        assert_eq!(systems.len(), 3);
        assert!(systems[0].0.contains("account key changed") && !systems[0].1);
        assert!(systems[1].0.contains("signed out 2 of their devices") && !systems[1].1);
        assert!(systems[2].0.starts_with("Warning:") && systems[2].1);
        assert_eq!(
            NoticeKind::DevicesRemoved(1).text("Ana"),
            "Ana signed out one of their devices"
        );
    }

    #[test]
    fn build_feed_interleaves_feed_notices() {
        let me = IdentityId([9; 32]);
        let profiles = HashMap::new();
        let send_status = HashMap::new();
        let list = vec![msg(1_000, 1, 1, "first"), msg(3_000, 2, 1, "second")];
        let notices = vec![
            // Between the two messages (1_000 < 2_000 < 3_000).
            FeedNotice {
                wall_clock_ms: 2_000,
                identity: IdentityId([1; 32]),
                kind: NoticeKind::DevicesRemoved(1),
            },
            // After the last message -> trails the feed.
            FeedNotice {
                wall_clock_ms: 9_000,
                identity: IdentityId([1; 32]),
                kind: NoticeKind::DevicesRemoved(1),
            },
        ];
        let items = build_feed(
            &list,
            &HashMap::new(),
            &harmony_model::SpaceModel::build(&list),
            &me,
            "me",
            "#fff",
            "",
            &profiles,
            &send_status,
            &notices,
            ChannelId::GENERAL,
            0,
            None,
            None,
        );
        let systems: Vec<&str> = items
            .iter()
            .filter_map(|i| match i {
                FeedItem::System(s) => Some(s.text.as_str()),
                FeedItem::Group(_) | FeedItem::Day { .. } | FeedItem::New => None,
            })
            .collect();
        assert_eq!(systems.len(), 2, "both notices surface");
        assert!(systems
            .iter()
            .all(|s| s.ends_with("signed out one of their devices")));
        // The mid-timeline notice splits the two messages into TWO author groups (it
        // breaks grouping); the trailing notice comes after the second group.
        let kinds: Vec<&str> = items
            .iter()
            .map(|i| match i {
                FeedItem::Group(_) => "group",
                FeedItem::System(_) => "system",
                FeedItem::Day { .. } => "day",
                FeedItem::New => "new",
            })
            .collect();
        // One day divider first: every instant here falls on the same local day.
        assert_eq!(kinds, vec!["day", "group", "system", "group", "system"]);
    }

    #[test]
    fn feed_scroll_jumps_on_switch_or_own_message_and_ignores_other_spaces() {
        let a = SpaceId::from_label("a");
        let b = SpaceId::from_label("b");
        let me = IdentityId([1; 32]);
        let them = IdentityId([2; 32]);
        let at = |c: &SpaceId, id: Option<u8>| (c.clone(), id.map(|i| MessageId([i; 32])));
        // First render, or a space switch: always jump.
        assert_eq!(
            feed_scroll(None, Some(&at(&a, Some(1))), Some(&them), Some(&me)),
            Some(true)
        );
        assert_eq!(
            feed_scroll(Some(&at(&a, Some(1))), Some(&at(&b, None)), None, Some(&me)),
            Some(true)
        );
        // Nothing selected: nothing to scroll.
        assert_eq!(
            feed_scroll(Some(&at(&a, Some(1))), None, None, Some(&me)),
            None
        );
        // Same space, same newest message (a change elsewhere): leave the reader be.
        assert_eq!(
            feed_scroll(
                Some(&at(&a, Some(1))),
                Some(&at(&a, Some(1))),
                Some(&them),
                Some(&me)
            ),
            None
        );
        // Our own new message: jump even if scrolled up.
        assert_eq!(
            feed_scroll(
                Some(&at(&a, Some(1))),
                Some(&at(&a, Some(2))),
                Some(&me),
                Some(&me)
            ),
            Some(true)
        );
        // Someone else's: only if already at the bottom.
        assert_eq!(
            feed_scroll(
                Some(&at(&a, Some(1))),
                Some(&at(&a, Some(2))),
                Some(&them),
                Some(&me)
            ),
            Some(false)
        );
        // The space emptied (e.g. its last message expired): nothing to pin to.
        assert_eq!(
            feed_scroll(Some(&at(&a, Some(1))), Some(&at(&a, None)), None, Some(&me)),
            None
        );
        // No session yet: not "our own".
        assert_eq!(
            feed_scroll(
                Some(&at(&a, Some(1))),
                Some(&at(&a, Some(2))),
                Some(&them),
                None
            ),
            Some(false)
        );
    }

    /// The feed window (`first_shown`): messages before it emit NOTHING (no lines,
    /// no call lines, no earlier feed notices), yet still drive the folds, so the
    /// shown tail renders exactly as in a full build. Item keys are identical in both
    /// builds, so sliding the window never re-keys a still-shown item.
    #[test]
    fn build_feed_window_folds_hidden_messages_but_emits_only_the_tail() {
        let me = IdentityId([9; 32]);
        let profiles = HashMap::new();
        let send_status = HashMap::new();
        let list = vec![
            in_voice(msg(1_000, 1, 1, "hidden one")),
            // Opens a call BEFORE the window ...
            call_msg(2_000, 2, 2, 5, CallEvent::Join(VOICE)),
            in_voice(msg(3_000, 3, 3, "hidden two")),
            in_voice(msg(4_000, 4, 4, "shown one")),
            // ... which closes INSIDE it: "Call ended" must still be detected.
            call_msg(5_000, 5, 5, 5, CallEvent::Leave(VOICE)),
            in_voice(msg(6_000, 6, 6, "shown two")),
            // The voice channel's create (a line of no feed) comes last so the
            // window indexes above stay put.
            voice_channel_op(),
        ];
        let notices = vec![
            // Before the window: dropped with the hidden messages.
            FeedNotice {
                wall_clock_ms: 1_500,
                identity: IdentityId([1; 32]),
                kind: NoticeKind::DevicesRemoved(1),
            },
            // Inside the window: kept.
            FeedNotice {
                wall_clock_ms: 5_500,
                identity: IdentityId([1; 32]),
                kind: NoticeKind::DevicesRemoved(1),
            },
        ];
        let build = |first| {
            build_feed(
                &list,
                &HashMap::new(),
                &harmony_model::SpaceModel::build(&list),
                &me,
                "me",
                "#fff",
                "",
                &profiles,
                &send_status,
                &notices,
                VOICE,
                first,
                None,
                None,
            )
        };
        let shape = |items: &[FeedItem]| -> Vec<String> {
            items
                .iter()
                .filter_map(|i| match i {
                    FeedItem::Group(g) => Some(format!("group:{}", g.lines.len())),
                    FeedItem::System(s) => Some(s.text.clone()),
                    FeedItem::Day { .. } | FeedItem::New => None,
                })
                .collect()
        };
        let windowed = build(3);
        assert_eq!(
            shape(&windowed),
            vec![
                "group:1".to_string(),
                "Call ended".to_string(),
                format!(
                    "{} signed out one of their devices",
                    profile::short_label(&IdentityId([1; 32]))
                ),
                "group:1".to_string(),
            ]
        );
        // Every windowed item after the first has the SAME key as in the full build.
        // (The first group may be the tail of a longer group the window cut, which
        // is then keyed by its first SHOWN line — the only item a slide re-keys.)
        let full = build(0);
        let full_keys: Vec<String> = full.iter().map(FeedItem::key).collect();
        for item in windowed
            .iter()
            .filter(|i| !matches!(i, FeedItem::Day { .. }))
            .skip(1)
        {
            assert!(full_keys.contains(&item.key()), "stable key {}", item.key());
        }
        // Keys are unique within a build (they key the rendered list).
        let mut keys = full_keys.clone();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), full_keys.len());
        // A window past the end shows nothing but still never panics.
        assert!(build(list.len() + 10)
            .iter()
            .all(|i| !matches!(i, FeedItem::Group(_))));
    }

    fn texts(list: &[Message]) -> Vec<&str> {
        list.iter()
            .map(|m| match &m.content {
                Content::Post(post) => post.text.as_str(),
                Content::Call(_) => "<call>",
                Content::Reaction(_) => "<reaction>",
                Content::Unknown { .. } => "<unsupported>",
                Content::Emoji(_) => "<emoji>",
                Content::Edit { .. } => "<edit>",
                Content::Delete { .. } => "<delete>",
                Content::Moderate { .. } => "<moderate>",
                Content::Channel(_) => "<channel>",
                Content::Pin(_) => "<pin>",
                Content::Vote(_) => "<vote>",
                Content::Policy(_) => "<policy>",
                Content::Leave => "<leave>",
                Content::Admission(_) => "<admission>",
                Content::Personal(_) => "<personal>",
            })
            .collect()
    }

    /// A thread reply stays out of the channel feed; its root shows a "1 reply" chip,
    /// pins mark their post, and a poll's tally reaches its card.
    #[test]
    fn threads_pins_and_polls_fold_onto_their_feed_lines() {
        let me = IdentityId([0; 32]);
        let root = msg(1_000, 1, 1, "root");
        let mut reply = msg(1_100, 2, 2, "in thread");
        reply.content = Content::Post(Post::text("in thread").in_thread(root.id.clone()));
        let mut poll = msg(1_200, 3, 3, "lunch?");
        poll.content =
            Content::Post(Post::text("lunch?").with_poll(vec!["yes".into(), "no".into()], false));
        let mut pin = msg(1_300, 4, 4, "");
        pin.content = Content::Pin(harmony_core_types::PinChange {
            target: root.id.clone(),
            op: harmony_core_types::PinOp::Add,
        });
        let mut vote = msg(1_400, 5, 5, "");
        vote.content = Content::Vote(harmony_core_types::Vote {
            poll: poll.id.clone(),
            choices: vec![1],
        });
        let list = vec![root.clone(), reply.clone(), poll.clone(), pin, vote];
        let general = ChannelId::GENERAL;
        assert!(shows_in_channel(&root, &general));
        assert!(!shows_in_channel(&reply, &general));
        let model = harmony_model::SpaceModel::build(&list);
        let name = |_: &IdentityId| "me".to_string();
        let root_extras = community::line_extras(&model, &root, &me, name);
        assert!(root_extras.pinned && root_extras.threadable);
        assert_eq!(root_extras.thread.map(|t| t.replies), Some(1));
        let poll_card = community::line_extras(&model, &poll, &me, name)
            .poll
            .expect("a poll card");
        assert_eq!(poll_card.counts, vec![0, 1]);
        assert_eq!(poll_card.mine, vec![1]);
        assert!(!community::line_extras(&model, &reply, &me, name).threadable);
    }

    #[test]
    fn a_channel_feed_shows_its_own_posts_and_a_voice_channel_its_call_lines() {
        let me = IdentityId([1; 32]);
        let design = ChannelId([7; 32]);
        let mut in_design = msg(1_100, 2, 2, "in design");
        if let Content::Post(post) = &mut in_design.content {
            post.channel = design;
        }
        let mut call = msg(1_050, 3, 3, "");
        call.content = Content::Call(CallEvent::Join(VOICE));
        let list = vec![
            voice_channel_op(),
            msg(1_000, 1, 1, "in general"),
            call,
            in_design,
        ];
        let model = harmony_model::SpaceModel::build(&list);
        let lines = |channel: ChannelId| -> Vec<String> {
            build_feed(
                &list,
                &HashMap::new(),
                &model,
                &me,
                "me",
                "#fff",
                "",
                &HashMap::new(),
                &HashMap::new(),
                &[],
                channel,
                0,
                None,
                None,
            )
            .iter()
            .filter_map(|item| match item {
                FeedItem::System(line) => Some(line.text.clone()),
                FeedItem::Group(group) => Some(
                    group
                        .lines
                        .iter()
                        .map(|line| match &line.body {
                            LineBody::Post { text, .. } => text.clone(),
                            _ => "<other>".to_string(),
                        })
                        .collect::<Vec<_>>()
                        .join("|"),
                ),
                FeedItem::Day { .. } | FeedItem::New => None,
            })
            .collect()
        };
        assert_eq!(lines(ChannelId::GENERAL), vec!["in general".to_string()]);
        let voice = lines(VOICE);
        assert_eq!(voice.len(), 1);
        assert!(voice[0].ends_with("started a call"));
        assert_eq!(lines(design), vec!["in design".to_string()]);
        // The window counts only the channel's own lines.
        assert_eq!(feed_window_start(&list, &design, 1), (0, 0));
        assert_eq!(feed_window_start(&list, &ChannelId::GENERAL, 1), (0, 0));
        assert_eq!(feed_window_start(&list, &ChannelId::GENERAL, 0), (4, 1));
        // The call line is the voice channel's only line.
        assert_eq!(feed_window_start(&list, &VOICE, 1), (0, 0));
        assert_eq!(feed_window_start(&list, &VOICE, 0), (4, 1));
    }

    /// R3: a long pause or a new day starts a new author header, a day divider
    /// precedes each day's first line, and the "new" divider sits before the first
    /// line by someone else above the read watermark (never before our own).
    #[test]
    fn build_feed_breaks_groups_on_gaps_and_days_and_marks_new() {
        let me = IdentityId([9; 32]);
        let peer = IdentityId([1; 32]);
        let day = 86_400_000u64;
        // Noon UTC on two consecutive days, so any local zone within ±11 h keeps
        // each pair of messages on one local day.
        let d1 = 20_000 * day + day / 2;
        let d2 = d1 + day;
        let by = |author: &IdentityId, wall: u64, logical: u64, id: u8| {
            let mut m = msg(wall, logical, id, "x");
            m.author = author.clone();
            m
        };
        let list = vec![
            by(&peer, d1, 1, 1),
            by(&peer, d1 + feed::GROUP_GAP_MS, 2, 2), // continues the group
            by(&peer, d1 + 2 * feed::GROUP_GAP_MS + 1, 3, 3), // a pause: new header
            by(&me, d2, 4, 4),                        // next day, ours
            by(&peer, d2 + 1_000, 5, 5),              // first new line by someone else
        ];
        let items = build_feed(
            &list,
            &HashMap::new(),
            &harmony_model::SpaceModel::build(&list),
            &me,
            "me",
            "#fff",
            "",
            &HashMap::new(),
            &HashMap::new(),
            &[],
            ChannelId::GENERAL,
            0,
            None,
            Some(3),
        );
        let shape: Vec<String> = items
            .iter()
            .map(|i| match i {
                FeedItem::Group(g) => format!("group:{}", g.lines.len()),
                FeedItem::System(s) => s.text.clone(),
                FeedItem::Day { .. } => "day".to_string(),
                FeedItem::New => "new".to_string(),
            })
            .collect();
        assert_eq!(
            shape,
            vec!["day", "group:2", "group:1", "day", "group:1", "new", "group:1"]
        );
        // Day keys are unique and stable (they key the rendered list).
        let keys: Vec<String> = items.iter().map(FeedItem::key).collect();
        let mut unique = keys.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), keys.len());
        // No watermark, or nothing above it: no "new" divider.
        for marker in [None, Some(5)] {
            let items = build_feed(
                &list,
                &HashMap::new(),
                &harmony_model::SpaceModel::build(&list),
                &me,
                "me",
                "#fff",
                "",
                &HashMap::new(),
                &HashMap::new(),
                &[],
                ChannelId::GENERAL,
                0,
                None,
                marker,
            );
            assert!(!items.iter().any(|i| matches!(i, FeedItem::New)));
        }
    }

    #[test]
    fn display_order_is_wall_clock_first() {
        // A late-joining peer (low Lamport clock) sends with a CURRENT wall clock; it
        // must sort AFTER older messages despite its lower logical time — the exact
        // "third user connects and sends" out-of-order the fix targets.
        let old_a = msg(1_000, 5, 1, "old-a");
        let old_b = msg(1_500, 6, 2, "old-b");
        let new_c = msg(2_000, 1, 3, "new-c"); // joiner behind on the logical clock

        // Scrambled arrival order through the incremental insert.
        let mut list = Vec::new();
        insert_message(&mut list, new_c.clone());
        insert_message(&mut list, old_a.clone());
        insert_message(&mut list, old_b.clone());
        assert_eq!(texts(&list), vec!["old-a", "old-b", "new-c"]);

        // The bulk history sort yields the identical order.
        let sorted = sort_for_display(vec![new_c, old_b, old_a]);
        assert_eq!(texts(&sorted), vec!["old-a", "old-b", "new-c"]);
    }

    #[test]
    fn same_wall_clock_breaks_ties_by_logical_then_id() {
        let a = msg(1_000, 2, 9, "a");
        let b = msg(1_000, 1, 8, "b"); // lower logical -> first
        assert_eq!(texts(&sort_for_display(vec![a, b])), vec!["b", "a"]);
    }

    #[test]
    fn insert_message_dedups_by_id() {
        let m = msg(1_000, 1, 7, "hi");
        let mut list = Vec::new();
        insert_message(&mut list, m.clone());
        insert_message(&mut list, m);
        assert_eq!(list.len(), 1, "a message present twice appears once");
    }

    fn chans(names: &[&str]) -> Vec<SpaceId> {
        names.iter().map(|n| SpaceId::from_label(n)).collect()
    }

    #[test]
    fn apply_space_order_sorts_known_first_then_keeps_rest_stable() {
        // Saved order [c, a]; the live set {a, b, c, d} (discovery order) becomes
        // [c, a, b, d]: listed names in saved order, then unlisted in original order.
        let spaces = chans(&["a", "b", "c", "d"]);
        let order = vec![
            SpaceId::from_label("c").to_hex(),
            SpaceId::from_label("a").to_hex(),
        ];
        assert_eq!(
            apply_space_order(spaces, &order),
            chans(&["c", "a", "b", "d"])
        );
    }

    #[test]
    fn apply_space_order_ignores_stale_names_and_empty_order() {
        // A saved name no longer present is simply ignored; an empty order is identity.
        let spaces = chans(&["a", "b"]);
        assert_eq!(
            apply_space_order(
                spaces.clone(),
                &[
                    SpaceId::from_label("gone").to_hex(),
                    SpaceId::from_label("b").to_hex()
                ]
            ),
            chans(&["b", "a"])
        );
        assert_eq!(
            apply_space_order(chans(&["a", "b"]), &[]),
            chans(&["a", "b"])
        );
    }

    // === @-mention composer helpers ===

    /// Trailing-token mention query: caret at the END of the draft (the legacy case).
    fn mq_end(draft: &str) -> Option<String> {
        active_mention_query(draft, draft.len()).map(|q| q.query)
    }

    /// Trailing-token emoji query: caret at the END of the draft (the legacy case).
    fn eq_end(draft: &str) -> Option<String> {
        active_emoji_query(draft, draft.len()).map(|q| q.query)
    }

    #[test]
    fn active_mention_query_detects_trailing_token() {
        // A trailing `@partial` at a word boundary is the active query (caret at end).
        assert_eq!(mq_end("hi @al"), Some("al".to_string()));
        // A bare `@` lists everyone (empty query).
        assert_eq!(mq_end("@"), Some(String::new()));
        assert_eq!(mq_end("hi @"), Some(String::new()));
        // A trailing space closes the menu (the token is no longer at the caret).
        assert_eq!(mq_end("hi @al "), None);
        // An `@` glued onto a preceding word (e.g. an email) is NOT a mention.
        assert_eq!(mq_end("a@b.com"), None);
        // No `@` at all.
        assert_eq!(mq_end("hello"), None);
        // Only the LAST token before the caret counts: the trailing one wins.
        assert_eq!(mq_end("@bob @al"), Some("al".to_string()));
    }

    #[test]
    fn active_mention_query_is_caret_aware() {
        // A trigger token in the MIDDLE of the draft, caret at the token END, is
        // detected with the right query AND replace-range (`@al` at bytes 3..6).
        let draft = "hi @al there";
        let got = active_mention_query(draft, 6).expect("a mention query mid-draft");
        assert_eq!(got.query, "al");
        assert_eq!(got.range, 3..6);
        assert_eq!(&draft[got.range], "@al");

        // A caret OUTSIDE any trigger token -> None (caret sits inside "there", which
        // has no `@` before it that reaches the caret without crossing a space).
        assert_eq!(active_mention_query(draft, draft.len()), None);

        // A caret in the MIDDLE of a token sees only the partial up to the caret.
        let got = active_mention_query("yo @alice", 6).expect("partial up to caret");
        assert_eq!(got.query, "al"); // `@alice` but caret after `@al`
        assert_eq!(got.range, 3..6);

        // A bare `@` right at the caret, mid-draft, lists everyone.
        let got = active_mention_query("a @ b", 3).expect("bare @ at caret");
        assert_eq!(got.query, "");
        assert_eq!(got.range, 2..3);

        // The boundary rule still holds mid-draft: an `@` glued to a word never fires.
        assert_eq!(active_mention_query("see a@b mid", 7), None);
    }

    fn cand(name: &str, id: u8) -> MentionCandidate {
        MentionCandidate {
            identity: IdentityId([id; 32]),
            name: name.to_string(),
            color: "#fff".to_string(),
        }
    }

    #[test]
    fn filter_mention_candidates_substring_ranked_ci_and_cap() {
        let roster = vec![
            cand("Alice", 1),
            cand("alphonse", 2),
            cand("Bob", 3),
            cand("alvin", 4),
            cand("Val", 5), // contains "al" but does NOT start with it
        ];
        // Case-insensitive: PREFIX matches first (roster order), then SUBSTRING-only.
        let got = filter_mention_candidates(&roster, "al", 8);
        let names: Vec<&str> = got.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["Alice", "alphonse", "alvin", "Val"]);
        // A SUBSTRING that is not a prefix of any name is still found.
        let got = filter_mention_candidates(&roster, "ob", 8);
        let names: Vec<&str> = got.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["Bob"]);
        // The cap counts prefix + substring TOGETHER (the prefix block fills first, so
        // the lower-ranked "Val" is dropped before any prefix match).
        let got = filter_mention_candidates(&roster, "al", 3);
        let names: Vec<&str> = got.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["Alice", "alphonse", "alvin"]);
        // Empty query lists everyone (here under the cap).
        assert_eq!(filter_mention_candidates(&roster, "", 8).len(), 5);
        // The cap bounds the result.
        assert_eq!(filter_mention_candidates(&roster, "", 2).len(), 2);
        // No match -> empty.
        assert!(filter_mention_candidates(&roster, "zz", 8).is_empty());
    }

    #[test]
    fn resolve_mentions_drops_deleted_dedups_preserves_order() {
        let inserted = vec![
            ("Bob".to_string(), IdentityId([3; 32])),
            ("Alice".to_string(), IdentityId([1; 32])),
            ("Carol".to_string(), IdentityId([5; 32])), // will be "deleted"
            ("Bob".to_string(), IdentityId([3; 32])),   // duplicate id
        ];
        // Draft keeps @Bob and @Alice but NOT @Carol.
        let got = resolve_mentions("hey @Bob and @Alice", &inserted);
        // Order preserved (Bob then Alice), Carol dropped, Bob de-duplicated.
        assert_eq!(got, vec![IdentityId([3; 32]), IdentityId([1; 32])]);
        // Nothing selected -> nothing sent.
        assert!(resolve_mentions("plain text", &[]).is_empty());
    }

    // === `:`-trigger emoji picker helpers ===

    #[test]
    fn active_emoji_query_detects_trailing_token() {
        // A trailing `:partial` (>= min chars) at a word boundary is the query.
        assert_eq!(eq_end(":smi"), Some("smi".to_string()));
        assert_eq!(eq_end("hi :sm"), Some("sm".to_string()));
        // A lone `:` and a one-char partial are BELOW the min — no menu.
        assert_eq!(eq_end(":"), None);
        assert_eq!(eq_end(":a"), None);
        // A `:` glued onto a preceding word/char is NOT at a boundary.
        assert_eq!(eq_end("12:30"), None);
        assert_eq!(eq_end("a:sm"), None);
        // A URL's `://` is off a boundary (preceded by the scheme letters).
        assert_eq!(eq_end("https://x"), None);
        // A COMPLETED `:smile:` does NOT re-pop the menu (trailing `:` off boundary).
        assert_eq!(eq_end(":smile:"), None);
        // No colon at all.
        assert_eq!(eq_end("hello"), None);
    }

    #[test]
    fn active_emoji_query_is_caret_aware() {
        // A `:partial` mid-draft with the caret at the token end is detected with the
        // right query + replace-range (`:smi` at bytes 3..7).
        let draft = "hi :smi there";
        let got = active_emoji_query(draft, 7).expect("an emoji query mid-draft");
        assert_eq!(got.query, "smi");
        assert_eq!(got.range, 3..7);
        assert_eq!(&draft[got.range], ":smi");

        // A caret OUTSIDE the token (at the end, past the closing space) -> None.
        assert_eq!(active_emoji_query(draft, draft.len()), None);

        // The boundary rules still hold with a mid-draft caret: a URL scheme `://`
        // and a clock `12:30` never fire even when the caret is just past them.
        assert_eq!(active_emoji_query("see https://x ok", 13), None);
        assert_eq!(active_emoji_query("at 12:30 today", 8), None);

        // Caret in the middle of a longer shortcode sees only the partial up to it.
        let got = active_emoji_query(":smile face", 4).expect("partial up to caret");
        assert_eq!(got.query, "smi");
        assert_eq!(got.range, 0..4);
    }

    #[test]
    fn utf16_byte_index_round_trips_through_emoji() {
        // ASCII: byte index == utf16 index.
        assert_eq!(utf16_to_byte_idx("hello", 3), 3);
        assert_eq!(byte_to_utf16_idx("hello", 3), 3);
        // A non-BMP emoji is 2 UTF-16 units but 4 UTF-8 bytes; a caret AFTER it must
        // map 2 (utf16) <-> 4 (bytes), and text after it stays aligned.
        let s = "a😀b"; // 'a'(1B/1u) '😀'(4B/2u) 'b'(1B/1u)
        assert_eq!(utf16_to_byte_idx(s, 0), 0);
        assert_eq!(utf16_to_byte_idx(s, 1), 1); // after 'a'
        assert_eq!(utf16_to_byte_idx(s, 3), 5); // after the emoji (1 + 4 bytes)
        assert_eq!(utf16_to_byte_idx(s, 4), 6); // after 'b'
        assert_eq!(byte_to_utf16_idx(s, 1), 1);
        assert_eq!(byte_to_utf16_idx(s, 5), 3);
        assert_eq!(byte_to_utf16_idx(s, 6), 4);
        // Out-of-range indices clamp to the end rather than panic.
        assert_eq!(utf16_to_byte_idx(s, 99), s.len());
        assert_eq!(byte_to_utf16_idx(s, 99), 4);
    }

    #[test]
    fn filter_emoji_candidates_prefix_and_cap() {
        // "smi" matches a smile shortcode (prefix, case-insensitive).
        let got = filter_emoji_candidates("smi", EMOJI_MENU_CAP);
        assert!(
            got.iter().any(|c| c.shortcode.starts_with("smi")),
            "expected a smi* shortcode, got {:?}",
            got.iter().map(|c| &c.shortcode).collect::<Vec<_>>()
        );
        // Every kept row carries a non-empty glyph + the matched shortcode.
        assert!(got.iter().all(|c| !c.glyph.is_empty()));
        // The cap bounds the result.
        assert!(filter_emoji_candidates("s", 3).len() <= 3);
        // No shortcode contains this -> empty.
        assert!(filter_emoji_candidates("zzzzzz", EMOJI_MENU_CAP).is_empty());
    }

    #[test]
    fn filter_emoji_candidates_substring_dedupe_and_ranking() {
        // SUBSTRING (not prefix): "mile" sits INSIDE "smile"/"smiley" but starts no
        // shortcode, yet it still matches.
        let got = filter_emoji_candidates("mile", REACT_PICKER_CAP);
        assert!(
            !got.is_empty(),
            "‘mile’ should match the smile family as a substring"
        );
        assert!(
            got.iter().all(|c| c.shortcode.contains("mile")),
            "every substring-only label contains the query: {:?}",
            got.iter().map(|c| &c.shortcode).collect::<Vec<_>>()
        );

        // DEDUPE by glyph: with a cap above the match count, the result is exactly
        // ONE row per DISTINCT glyph whose shortcode contains the query — so a broken
        // dedupe (a multi-shortcode emoji listed twice) fails here. Cross-checked
        // against the index so the test can't go stale against the emoji set.
        let q = "smil";
        let want: HashSet<&str> = emoji_index()
            .iter()
            .filter(|(code, _)| code.contains(q))
            .map(|(_, glyph)| glyph.as_str())
            .collect();
        let got = filter_emoji_candidates(q, want.len() + 5);
        let got_glyphs: HashSet<&str> = got.iter().map(|c| c.glyph.as_str()).collect();
        assert_eq!(got.len(), got_glyphs.len(), "no duplicate glyphs");
        assert_eq!(got_glyphs, want, "exactly the distinct matching glyphs");

        // RANKING: pass-1 rows are labelled by a PREFIX shortcode and pass-2 rows by a
        // contains-but-not-prefix one, so `starts_with(q)` cleanly splits the blocks —
        // and every prefix row must precede every substring-only row.
        let last_prefix = got.iter().rposition(|c| c.shortcode.starts_with(q));
        let first_substr_only = got.iter().position(|c| !c.shortcode.starts_with(q));
        if let (Some(lp), Some(fs)) = (last_prefix, first_substr_only) {
            assert!(lp < fs, "prefix matches rank before substring-only matches");
        }

        // CASE-INSENSITIVE: an upper-cased query yields the same glyphs.
        let upper: Vec<String> = filter_emoji_candidates("SMIL", want.len() + 5)
            .into_iter()
            .map(|c| c.glyph)
            .collect();
        let lower: Vec<String> = filter_emoji_candidates("smil", want.len() + 5)
            .into_iter()
            .map(|c| c.glyph)
            .collect();
        assert_eq!(upper, lower);
    }

    #[test]
    fn emoji_item_inserts_glyph_without_mention() {
        let item = AcItem::emoji(EmojiCandidate {
            glyph: "😄".to_string(),
            shortcode: "smile".to_string(),
        });
        // The glyph is inserted verbatim (no trailing space), labelled `:shortcode:`,
        // and an emoji is NEVER a mention (so a glyph-only message stays plain text).
        assert_eq!(item.insert, "😄");
        assert_eq!(item.label, ":smile:");
        assert!(item.mention.is_none());
        assert!(matches!(item.lead, AcLead::Glyph(_)));
    }

    #[test]
    fn member_item_inserts_at_name_and_records_mention() {
        let item = AcItem::member(cand("Alice", 1));
        // A member row inserts `@Name ` (trailing space) and records the (name, id).
        assert_eq!(item.insert, "@Alice ");
        assert_eq!(item.label, "Alice");
        assert_eq!(
            item.mention,
            Some(("Alice".to_string(), IdentityId([1; 32])))
        );
        assert!(matches!(item.lead, AcLead::Dot(_)));
    }

    /// A reaction message authored by `author` that `op`s `glyph` on the message with
    /// id byte `target`. `id` is both the row id byte and the logical/wall stamp, so
    /// passing increasing ids fixes the fold order.
    fn reaction_msg(id: u8, author: u8, target: u8, glyph: &str, op: ReactionOp) -> Message {
        Message {
            id: MessageId([id; 32]),
            space: SpaceId::from_label("general"),
            author: IdentityId([author; 32]),
            time: SendTime {
                logical: id as u64,
                wall_clock_ms: id as u64 * 1_000,
            },
            content: Content::Reaction(Reaction {
                target: MessageId([target; 32]),
                emoji: EmojiRef::Unicode(glyph.to_string()),
                op,
            }),
            lifetime_ms: None,
        }
    }

    /// The model's reaction fold rendered as chips: per-emoji counts, `reacted_by_me`,
    /// toggle-off (the latest op per `(reactor, emoji)` wins), an emoji whose set
    /// empties is dropped, chips in first-current-reaction order, and reactions on a
    /// non-post / missing target are ignored.
    #[test]
    fn reaction_chips_count_toggles_and_order() {
        let me = IdentityId([10; 32]);
        let name_of = |id: &IdentityId| format!("user{}", id.0[0]);
        let list = vec![
            // Two chat targets (ids 1, 2) and a non-chat call target (id 9).
            msg(1_000, 1, 1, "hello"),
            msg(2_000, 2, 2, "world"),
            call_msg(3_000, 3, 9, 0, CallEvent::Join(VOICE)),
            // 👍 on target 1: 10 adds, 11 adds then removes (toggle off), 12 adds.
            reaction_msg(20, 10, 1, "👍", ReactionOp::Add),
            reaction_msg(21, 11, 1, "👍", ReactionOp::Add),
            reaction_msg(22, 11, 1, "👍", ReactionOp::Remove),
            // ❤️ on target 1 by me (appears AFTER 👍 → second chip).
            reaction_msg(23, 10, 1, "❤️", ReactionOp::Add),
            reaction_msg(24, 12, 1, "👍", ReactionOp::Add),
            // target 2: 🎉 stays; 😢 is added then removed by its only reactor → dropped.
            reaction_msg(25, 10, 2, "🎉", ReactionOp::Add),
            reaction_msg(26, 11, 2, "😢", ReactionOp::Add),
            reaction_msg(27, 11, 2, "😢", ReactionOp::Remove),
            // A reaction on a non-chat (call) target and on a missing target: ignored.
            reaction_msg(28, 10, 9, "🔥", ReactionOp::Add),
            reaction_msg(29, 10, 99, "😮", ReactionOp::Add),
        ];

        let folded = reaction_chips(&harmony_model::fold_reactions(&list), &me, name_of);

        // Target 1: 👍 then ❤️ in first-reaction order.
        let chips = folded.get(&MessageId([1; 32])).expect("target 1 chips");
        assert_eq!(chips.len(), 2);
        assert_eq!(chips[0].glyph, "👍");
        assert_eq!(chips[0].count, 2); // {user10, user12} (user11 toggled off)
        assert!(chips[0].reacted_by_me);
        assert_eq!(chips[0].reactors, vec!["user10", "user12"]);
        assert_eq!(chips[1].glyph, "❤️");
        assert_eq!(chips[1].count, 1);
        assert!(chips[1].reacted_by_me);

        // Target 2: only 🎉 — 😢 emptied and was dropped.
        let chips2 = folded.get(&MessageId([2; 32])).expect("target 2 chips");
        assert_eq!(chips2.len(), 1);
        assert_eq!(chips2[0].glyph, "🎉");
        assert_eq!(chips2[0].count, 1);

        // A reaction on a non-chat (call) target or a missing message folds onto nothing.
        assert!(!folded.contains_key(&MessageId([9; 32])));
        assert!(!folded.contains_key(&MessageId([99; 32])));
    }

    /// `reacted_by_me` is false when the local user is not among the reactors.
    #[test]
    fn reaction_chips_reacted_by_me_is_false_for_others() {
        let me = IdentityId([10; 32]);
        let name_of = |id: &IdentityId| format!("user{}", id.0[0]);
        let list = vec![
            msg(1_000, 1, 1, "hi"),
            reaction_msg(20, 11, 1, "👍", ReactionOp::Add),
        ];
        let folded = reaction_chips(&harmony_model::fold_reactions(&list), &me, name_of);
        let chips = folded.get(&MessageId([1; 32])).expect("chips");
        assert_eq!(chips[0].count, 1);
        assert!(!chips[0].reacted_by_me);
    }

    /// #90: a custom-emoji reaction folds into its own chip (keyed by name AND image,
    /// with no glyph), and an invalid custom emoji never produces a chip.
    #[test]
    fn reaction_chips_handle_custom_emoji() {
        let me = IdentityId([10; 32]);
        let name_of = |id: &IdentityId| format!("user{}", id.0[0]);
        let image = |tag: u8, size: u64| FileRef {
            hash: [tag; 32],
            size,
            name: "e.png".to_string(),
            mime: "image/png".to_string(),
        };
        let custom = |id: u8, author: u8, name: &str, img: FileRef| {
            let mut m = reaction_msg(id, author, 1, "", ReactionOp::Add);
            m.content = Content::Reaction(Reaction {
                target: MessageId([1; 32]),
                emoji: EmojiRef::Custom {
                    name: name.to_string(),
                    image: img,
                },
                op: ReactionOp::Add,
            });
            m
        };
        let list = vec![
            msg(1_000, 1, 1, "hi"),
            custom(20, 10, "parrot", image(1, 100)),
            custom(21, 11, "parrot", image(1, 100)),
            // Same name, different image: a different emoji.
            custom(22, 11, "parrot", image(2, 100)),
            // Oversize image: invalid, never shown.
            custom(
                23,
                11,
                "huge",
                image(3, harmony_core_types::MAX_CUSTOM_EMOJI_BYTES + 1),
            ),
        ];
        let folded = reaction_chips(&harmony_model::fold_reactions(&list), &me, name_of);
        let chips = folded.get(&MessageId([1; 32])).expect("chips");
        assert_eq!(chips.len(), 2, "two valid custom emoji");
        assert_eq!(chips[0].count, 2);
        assert!(chips[0].reacted_by_me);
        assert!(chips[0].glyph.is_empty(), "a custom chip has no glyph");
        assert_eq!(
            chips[0]
                .emoji
                .custom()
                .map(|(n, i)| (n.to_string(), i.hash)),
            Some(("parrot".to_string(), [1; 32]))
        );
        assert_eq!(chips[1].count, 1);
    }

    /// `content_snippet` collapses interior whitespace/newlines to single spaces and
    /// labels each content kind for the quoted preview.
    #[test]
    fn content_snippet_collapses_and_labels_kinds() {
        assert_eq!(
            content_snippet(&Content::Post(Post::text("  hi\n  there  "))),
            "hi there"
        );
        assert_eq!(
            content_snippet(&Content::Post(
                Post::text("nested reply").replying_to(MessageId([1; 32]))
            )),
            "nested reply"
        );
        let file = FileRef {
            hash: [0; 32],
            size: 10,
            name: "report.pdf".to_string(),
            mime: "application/pdf".to_string(),
        };
        assert_eq!(
            content_snippet(&Content::Post(Post::file(file.clone()))),
            "📄 report.pdf"
        );
        // A post with both text and a file reads as its text.
        let mut captioned = Post::text("see attached");
        captioned.attachments.push(file);
        assert_eq!(content_snippet(&Content::Post(captioned)), "see attached");
        assert_eq!(
            content_snippet(&Content::Call(CallEvent::Join(VOICE))),
            "started a call"
        );
    }

    /// `truncate_snippet` is char-based (never splits a multi-byte char) and appends an
    /// ellipsis only when it actually cuts.
    #[test]
    fn channel_abbr_takes_two_letters_or_digits() {
        assert_eq!(channel_abbr("general"), "ge");
        assert_eq!(channel_abbr("off-topic"), "of");
        assert_eq!(channel_abbr("-x"), "x");
        assert_eq!(channel_abbr("élan"), "él");
        assert_eq!(channel_abbr("--"), "");
    }

    #[test]
    fn truncate_snippet_is_char_based() {
        assert_eq!(truncate_snippet("short", 80), "short");
        assert_eq!(truncate_snippet("abcdef", 3), "abc…");
        // Multi-byte chars are counted as chars, not bytes (no panic on a boundary).
        assert_eq!(truncate_snippet("😀😀😀😀", 2), "😀😀…");
    }

    /// `reply_preview` resolves a target in the loaded list to (author, snippet), and
    /// returns `None` (rendered ‹message deleted›) when the target is absent.
    #[test]
    fn reply_preview_resolves_target_or_none() {
        // `msg` authors with IdentityId([0; 32]); name that author "orig".
        let name_of = |id: &IdentityId| {
            if id == &IdentityId([0; 32]) {
                "orig".to_string()
            } else {
                "other".to_string()
            }
        };
        let list = vec![msg(1_000, 1, 7, "the original message")];

        // Present target -> author + snippet.
        let got = reply_preview(
            &list,
            &HashMap::new(),
            &revisions::Revisions::default(),
            &MessageId([7; 32]),
            name_of,
        )
        .expect("preview");
        assert_eq!(got.author, "orig");
        assert_eq!(got.snippet, "the original message");

        // Missing target -> None (renders ‹message deleted›).
        assert!(reply_preview(
            &list,
            &HashMap::new(),
            &revisions::Revisions::default(),
            &MessageId([99; 32]),
            name_of
        )
        .is_none());

        // A target above the loaded pages resolves from the quoted side map.
        let quoted: HashMap<MessageId, Message> =
            [(MessageId([42; 32]), msg(500, 1, 42, "from long ago"))]
                .into_iter()
                .collect();
        let got = reply_preview(
            &list,
            &quoted,
            &revisions::Revisions::default(),
            &MessageId([42; 32]),
            name_of,
        )
        .expect("quoted preview");
        assert_eq!(got.snippet, "from long ago");
    }

    /// Timing probe, not a correctness test: the app-side cost of ONE inbound chat
    /// message at 1k and 10k history (dedup scan + sorted insert + the full
    /// `build_feed` re-fold the next render does). Run with
    /// `cargo test --release -p harmony-app -- --ignored --nocapture inbound_message_cost`.
    #[test]
    #[ignore]
    fn inbound_message_cost_probe() {
        use std::time::Instant;
        let me = IdentityId([9; 32]);
        let profiles = HashMap::new();
        let send_status = HashMap::new();
        for n in [1_000u64, 10_000] {
            // 90% text, 10% reactions on recent messages; distinct 32-byte ids.
            let id = |i: u64| {
                let mut b = [0u8; 32];
                b[..8].copy_from_slice(&i.to_be_bytes());
                MessageId(b)
            };
            let mut list: Vec<Message> = (0..n)
                .map(|i| {
                    let content = if i % 10 == 9 {
                        Content::Reaction(Reaction {
                            target: id(i - 1),
                            emoji: EmojiRef::Unicode("👍".into()),
                            op: ReactionOp::Add,
                        })
                    } else {
                        Content::Post(Post::text(format!(
                            "history message {i} with a normal length"
                        )))
                    };
                    Message {
                        id: id(i),
                        space: SpaceId::from_label("general"),
                        author: IdentityId([(i % 7) as u8; 32]),
                        time: SendTime {
                            logical: i + 1,
                            wall_clock_ms: 1_000 + i,
                        },
                        content,
                        lifetime_ms: None,
                    }
                })
                .collect();
            let reps = 50u32;
            let mut model = harmony_model::SpaceModel::build(&list);
            let (mut ingest, mut feed, mut full_fold) = (0.0f64, 0.0f64, 0.0f64);
            for r in 0..u64::from(reps) {
                let m = Message {
                    id: id(n + r),
                    space: SpaceId::from_label("general"),
                    author: IdentityId([1; 32]),
                    time: SendTime {
                        logical: n + r + 1,
                        wall_clock_ms: 1_000 + n + r,
                    },
                    content: Content::Post(Post::text("a new message")),
                    lifetime_ms: None,
                };
                let t = Instant::now();
                let present = list.iter().any(|x| x.id == m.id);
                std::hint::black_box(model.apply(&m));
                insert_message(&mut list, m);
                std::hint::black_box(present);
                ingest += t.elapsed().as_secs_f64();
                let first = list.len().saturating_sub(FEED_WINDOW_MESSAGES);
                let t = Instant::now();
                std::hint::black_box(build_feed(
                    &list,
                    &HashMap::new(),
                    &model,
                    &me,
                    "me",
                    "#fff",
                    "",
                    &profiles,
                    &send_status,
                    &[],
                    ChannelId::GENERAL,
                    first,
                    None,
                    None,
                ));
                feed += t.elapsed().as_secs_f64();
                let t = Instant::now();
                std::hint::black_box(harmony_model::SpaceModel::build(&list));
                full_fold += t.elapsed().as_secs_f64();
            }
            let per = |x: f64| x * 1e3 / f64::from(reps);
            println!(
                "{n:>6} msgs: ingest+apply {:.3} ms, build_feed {:.3} ms (a full re-fold would add {:.3} ms)",
                per(ingest),
                per(feed),
                per(full_fold)
            );
        }
    }
}
