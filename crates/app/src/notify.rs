//! New-message notifications (Settings → Notifications): whether a message notifies
//! ([`decide`], pure and tested), and the OS notification + sound that follow
//! ([`notify_post`]). App-side only: nothing here touches the wire.

use std::collections::HashMap;
use std::sync::Mutex;

use dioxus::prelude::*;
use harmony_core_types::{ChannelId, Content, IdentityId, Message, PresenceState, SpaceId};

use crate::settings::Settings;
use crate::state::Ui;

/// A message older than this when it arrives is catch-up (history we missed while
/// offline), not news: it never notifies, so reconnecting does not set off a burst.
pub(crate) const MAX_NOTIFY_AGE_MS: u64 = 2 * 60 * 1000;

/// At most one non-mention notification per space in this window; a mention always
/// gets through.
pub(crate) const SPACE_THROTTLE_MS: u64 = 4_000;

/// What a new message should set off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Decision {
    pub(crate) os: bool,
    pub(crate) sound: bool,
}

impl Decision {
    fn none() -> Self {
        Self::default()
    }
}

/// The facts about one arriving message that [`decide`] weighs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Arrival<'a> {
    pub(crate) space: &'a str,
    pub(crate) mentions_me: bool,
    /// Its sender's wall clock, ms.
    pub(crate) sent_ms: u64,
    pub(crate) now_ms: u64,
    /// Harmony is the focused window.
    pub(crate) focused: bool,
    /// The message is in the channel on screen.
    pub(crate) in_view: bool,
    /// When this space last notified, ms (for the throttle).
    pub(crate) last_notified_ms: Option<u64>,
}

/// Whether a new post from someone else notifies, by the settings. Pure.
pub(crate) fn decide(settings: &Settings, a: Arrival<'_>) -> Decision {
    if !settings.notify_level_for(a.space).notifies(a.mentions_me) {
        return Decision::none();
    }
    // Do not disturb silences everything.
    if settings.status_state == PresenceState::Dnd {
        return Decision::none();
    }
    // Catch-up history is not news. A clock in the future (skew) counts as fresh.
    if a.now_ms.saturating_sub(a.sent_ms) > MAX_NOTIFY_AGE_MS {
        return Decision::none();
    }
    if a.focused && (a.in_view || !settings.notify_when_focused) {
        return Decision::none();
    }
    let throttled = !a.mentions_me
        && a.last_notified_ms
            .is_some_and(|last| a.now_ms.saturating_sub(last) < SPACE_THROTTLE_MS);
    if throttled {
        return Decision::none();
    }
    Decision {
        os: settings.desktop_notifications,
        sound: settings.notification_sound,
    }
}

/// The notification's title and body. `preview` false hides the text.
pub(crate) fn notification_text(
    author: &str,
    space: &str,
    channel: &str,
    mentions_me: bool,
    content: &Content,
    preview: bool,
) -> (String, String) {
    let place = if channel.is_empty() {
        space.to_string()
    } else {
        format!("{space} › #{channel}")
    };
    let title = if mentions_me {
        format!("{author} mentioned you in {place}")
    } else {
        format!("{author} in {place}")
    };
    if !preview {
        return (title, "New message".to_string());
    }
    let body = match content {
        Content::Post(post) if !post.text.trim().is_empty() => truncate(
            &crate::render::markdown::hide_spoilers(post.text.trim()),
            200,
        ),
        Content::Post(post) if post.attachments.len() == 1 => "Sent a file".to_string(),
        Content::Post(post) if !post.attachments.is_empty() => {
            format!("Sent {} files", post.attachments.len())
        }
        _ => "New message".to_string(),
    };
    (title, body)
}

fn truncate(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

/// When each space last notified (wall-clock ms), for the throttle. Process-local.
static LAST_NOTIFIED: Mutex<Option<HashMap<SpaceId, u64>>> = Mutex::new(None);

fn last_notified(space: &SpaceId) -> Option<u64> {
    let guard = LAST_NOTIFIED.lock().unwrap_or_else(|p| p.into_inner());
    guard.as_ref().and_then(|map| map.get(space).copied())
}

fn record_notified(space: &SpaceId, now_ms: u64) {
    let mut guard = LAST_NOTIFIED.lock().unwrap_or_else(|p| p.into_inner());
    guard
        .get_or_insert_with(HashMap::new)
        .insert(space.clone(), now_ms);
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Whether the Harmony window has focus (false when it cannot be told).
fn window_focused() -> bool {
    try_consume_context::<dioxus::desktop::DesktopContext>()
        .is_some_and(|desktop| desktop.window.is_focused())
}

/// Ask the OS to flag the window (dock bounce / taskbar flash) when unfocused.
fn request_attention() {
    if let Some(desktop) = try_consume_context::<dioxus::desktop::DesktopContext>() {
        desktop.window.request_user_attention(Some(
            dioxus::desktop::tao::window::UserAttentionType::Informational,
        ));
    }
}

/// React to a fresh post from someone else in `channel` of `space`: show an OS
/// notification and/or play the sound, as the settings decide. Call it only for a
/// message not already in the log (a live arrival, not a re-receive).
pub(crate) fn notify_post(
    ui: Ui,
    space: &SpaceId,
    channel: ChannelId,
    in_view: bool,
    message: &Message,
    mentions_me: bool,
) {
    let settings = ui.settings.peek().clone();
    let now = now_ms();
    let focused = window_focused();
    let decision = decide(
        &settings,
        Arrival {
            space: &space.to_hex(),
            mentions_me,
            sent_ms: message.time.wall_clock_ms,
            now_ms: now,
            focused,
            in_view,
            last_notified_ms: last_notified(space),
        },
    );
    if !decision.os && !decision.sound {
        return;
    }
    record_notified(space, now);
    if decision.sound {
        play_sound();
    }
    if decision.os {
        let author = author_name(ui, &message.author);
        let channel_name = ui
            .models
            .peek()
            .get(space)
            .and_then(|m| m.channels.get(&channel).map(|c| c.name.clone()))
            .unwrap_or_default();
        let (title, body) = notification_text(
            &author,
            &crate::helpers::space_label(ui, space),
            &channel_name,
            mentions_me,
            &message.content,
            settings.notification_preview,
        );
        show_os_notification(title, body);
        if !focused {
            request_attention();
        }
    }
}

/// The display name for `identity` (its profile name, else its short id).
fn author_name(ui: Ui, identity: &IdentityId) -> String {
    ui.profiles
        .peek()
        .get(identity)
        .map(|p| p.display_name.clone())
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| crate::profile::short_label(identity))
}

/// Show an OS notification off the UI thread. Failure (no notification daemon, a
/// sandbox) is logged, never surfaced: notifications are best effort.
#[cfg(not(target_os = "ios"))]
pub(crate) fn show_os_notification(title: String, body: String) {
    // Inside a macOS .app bundle, post as Harmony instead of the default sender.
    #[cfg(target_os = "macos")]
    {
        static APP_SET: std::sync::Once = std::sync::Once::new();
        APP_SET.call_once(|| {
            let bundled = std::env::current_exe()
                .is_ok_and(|p| p.to_string_lossy().contains(".app/Contents/MacOS"));
            if bundled {
                if let Err(e) = notify_rust::set_application("chat.harmony.app") {
                    tracing::debug!("notification sender not set: {e}");
                }
            }
        });
    }
    tokio::task::spawn_blocking(move || {
        let result = notify_rust::Notification::new()
            .appname("Harmony")
            .summary(&title)
            .body(&body)
            .show();
        if let Err(e) = result {
            tracing::warn!("could not show a notification: {e}");
        }
    });
}

/// iOS: no OS notifications yet (`notify-rust` has no iOS backend). The chime and the
/// badges still work while the app is open; alerts are phase 2 (docs/ios.md).
#[cfg(target_os = "ios")]
pub(crate) fn show_os_notification(title: String, body: String) {
    tracing::debug!(%title, body_len = body.len(), "OS notifications are not available on iPhone yet");
}

/// A short two-note chime through the webview's audio (no asset, no device setup).
/// Best effort: a webview that blocks audio just stays quiet.
pub(crate) fn play_sound() {
    spawn(async move {
        let _ = document::eval(
            "(() => { try { \
               const C = window.AudioContext || window.webkitAudioContext; if (!C) return; \
               window.__harmonyChime = window.__harmonyChime || new C(); \
               const c = window.__harmonyChime; if (c.state === 'suspended') c.resume(); \
               const t = c.currentTime + 0.01; \
               [[880, 0], [1320, 0.1]].forEach(([f, d]) => { \
                 const o = c.createOscillator(); const g = c.createGain(); \
                 o.type = 'sine'; o.frequency.value = f; \
                 g.gain.setValueAtTime(0.0001, t + d); \
                 g.gain.exponentialRampToValueAtTime(0.12, t + d + 0.015); \
                 g.gain.exponentialRampToValueAtTime(0.0001, t + d + 0.2); \
                 o.connect(g); g.connect(c.destination); o.start(t + d); o.stop(t + d + 0.22); \
               }); \
             } catch (e) {} })()",
        )
        .await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::NotifyLevel;
    use harmony_core_types::{FileRef, Post};

    fn arrival(space: &str) -> Arrival<'_> {
        Arrival {
            space,
            mentions_me: false,
            sent_ms: 1_000_000,
            now_ms: 1_000_500,
            focused: false,
            in_view: false,
            last_notified_ms: None,
        }
    }

    const BOTH: Decision = Decision {
        os: true,
        sound: true,
    };

    #[test]
    fn a_fresh_message_in_the_background_notifies_by_default() {
        assert_eq!(decide(&Settings::default(), arrival("s")), BOTH);
        let quiet = Settings {
            notification_sound: false,
            ..Settings::default()
        };
        assert_eq!(
            decide(&quiet, arrival("s")),
            Decision {
                os: true,
                sound: false
            }
        );
    }

    #[test]
    fn levels_overrides_and_dnd_gate_it() {
        let mut s = Settings {
            notify_level: NotifyLevel::Mentions,
            ..Settings::default()
        };
        assert_eq!(decide(&s, arrival("s")), Decision::none());
        let mention = Arrival {
            mentions_me: true,
            ..arrival("s")
        };
        assert_eq!(decide(&s, mention), BOTH);
        s.space_notify.insert("muted".into(), NotifyLevel::Nothing);
        assert_eq!(
            decide(
                &s,
                Arrival {
                    space: "muted",
                    ..mention
                }
            ),
            Decision::none()
        );
        s.space_notify.insert("loud".into(), NotifyLevel::All);
        assert_eq!(decide(&s, arrival("loud")), BOTH);
        s.status_state = PresenceState::Dnd;
        assert_eq!(decide(&s, mention), Decision::none());
    }

    #[test]
    fn catch_up_focus_and_throttle_suppress_it() {
        let s = Settings::default();
        let old = Arrival {
            now_ms: 1_000_000 + MAX_NOTIFY_AGE_MS + 1,
            ..arrival("s")
        };
        assert_eq!(decide(&s, old), Decision::none());
        // A sender clock ahead of ours is still fresh.
        let future = Arrival {
            now_ms: 999_000,
            ..arrival("s")
        };
        assert_eq!(decide(&s, future), BOTH);

        let focused = Arrival {
            focused: true,
            ..arrival("s")
        };
        assert_eq!(decide(&s, focused), Decision::none());
        let opted_in = Settings {
            notify_when_focused: true,
            ..Settings::default()
        };
        assert_eq!(decide(&opted_in, focused), BOTH);
        // Never for the channel on screen.
        let reading = Arrival {
            in_view: true,
            ..focused
        };
        assert_eq!(decide(&opted_in, reading), Decision::none());

        let soon = Arrival {
            last_notified_ms: Some(1_000_500 - 1_000),
            ..arrival("s")
        };
        assert_eq!(decide(&s, soon), Decision::none());
        assert_eq!(
            decide(
                &s,
                Arrival {
                    mentions_me: true,
                    ..soon
                }
            ),
            BOTH
        );
        let later = Arrival {
            last_notified_ms: Some(1_000_500 - SPACE_THROTTLE_MS),
            ..arrival("s")
        };
        assert_eq!(decide(&s, later), BOTH);
    }

    #[test]
    fn notification_text_names_the_place_and_hides_text_on_request() {
        let post = Content::Post(Post::text("hello there"));
        let (title, body) = notification_text("Ann", "club", "general", false, &post, true);
        assert_eq!(title, "Ann in club › #general");
        assert_eq!(body, "hello there");
        let (title, body) = notification_text("Ann", "club", "", true, &post, false);
        assert_eq!(title, "Ann mentioned you in club");
        assert_eq!(body, "New message");

        let file = FileRef {
            hash: [1; 32],
            size: 3,
            mime: "image/png".into(),
            name: "a.png".into(),
        };
        let mut with_files = Post::text("");
        with_files.attachments = vec![file.clone(), file];
        let (_, body) =
            notification_text("Ann", "club", "", false, &Content::Post(with_files), true);
        assert_eq!(body, "Sent 2 files");
        let long = Content::Post(Post::text("x".repeat(300)));
        let (_, body) = notification_text("Ann", "club", "", false, &long, true);
        assert_eq!(body.chars().count(), 201);
        assert!(body.ends_with('…'));
    }
}
