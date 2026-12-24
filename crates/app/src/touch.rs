//! iPhone swipes (Alex, 2026-12-24): swipe LEFT on a message to reply to it, swipe
//! RIGHT to go back. The phone uses the narrow-window layout, where "back" is the
//! drawer of spaces, channels and conversations, so a right swipe opens it (or
//! closes the person / members drawer when that is open) and a left swipe closes
//! the open drawer.
//!
//! The gestures only press buttons that already exist (the top bar's menu button,
//! the drawer scrim, a message's Reply button), so they decide nothing the buttons
//! do not and need no Rust state. `main.rs` adds [`SWIPE_JS`] to the page on iOS
//! only; `main.css` gives the feed `touch-action: pan-y` there, so a sideways move
//! reaches the script while an up/down one still scrolls.
//!
//! The script exposes `window.__harmonySwipe` (`start` / `move` / `end` with
//! coordinates) so the logic can be driven without a touch screen.

/// The swipe handler, as a `<script>` body.
#[cfg_attr(not(target_os = "ios"), allow(dead_code))]
pub(crate) const SWIPE_JS: &str = r#"
(() => {
  // A swipe is a mostly sideways move of at least DISTANCE px.
  const DISTANCE = 60, LOCK = 12, RATIO = 1.5, FOLLOW = 72;
  let s = null;
  const visible = (el) => !!el && getComputedStyle(el).display !== "none";
  const press = (sel) => {
    const el = document.querySelector(sel);
    if (!visible(el)) return false;
    el.click();
    return true;
  };
  // Not inside fields, code and tables (they scroll sideways), dialogs, menus
  // and call video.
  const ignored = (t) => !(t instanceof Element) || !!t.closest(
    "input, textarea, select, pre, table, [role=dialog], [role=alertdialog], " +
    ".modal-scrim, .context-menu-scrim, .participant-screen, .msg-toolbar");
  const settle = (el) => {
    if (!el) return;
    el.classList.remove("swipe-reply");
    el.classList.add("swipe-settle");
    el.style.transform = "";
    setTimeout(() => el.classList.remove("swipe-settle"), 200);
  };
  const api = {
    start(x, y, target) {
      s = null;
      if (ignored(target)) return;
      const line = target.closest(".feed .msg-line");
      // What follows the finger: the line, or its whole group when it is the
      // group's first line (so the text never slides over the avatar).
      let moving = line;
      const group = line && line.closest(".msg-group");
      if (group && group.querySelector(".msg-line") === line) moving = group;
      s = { x, y, axis: null, line, moving };
    },
    move(x, y) {
      if (!s) return;
      const dx = x - s.x, dy = y - s.y;
      if (!s.axis && Math.hypot(dx, dy) > LOCK) {
        s.axis = Math.abs(dx) > Math.abs(dy) * RATIO ? "h" : "v";
      }
      const shell = document.querySelector(".shell");
      const drawer = shell && (shell.classList.contains("nav-open") || shell.classList.contains("members-open"));
      if (s.axis === "h" && s.moving && dx < 0 && !drawer) {
        s.moving.classList.add("swipe-reply");
        s.moving.style.transform = "translateX(" + Math.max(dx, -FOLLOW) + "px)";
      }
    },
    // Returns what the swipe did (for tests): "reply", "back", "close" or null.
    end(x, y) {
      if (!s) return null;
      const { x: x0, axis, line, moving } = s;
      s = null;
      settle(moving);
      const dx = x - x0;
      if (axis !== "h" || Math.abs(dx) < DISTANCE) return null;
      const shell = document.querySelector(".shell");
      if (!shell) return null;
      const navOpen = shell.classList.contains("nav-open");
      const membersOpen = shell.classList.contains("members-open");
      if (dx > 0) {
        if (membersOpen) return press(".drawer-scrim") ? "close" : null;
        if (!navOpen) return press(".topbar-menu") ? "back" : null;
        return null;
      }
      if (navOpen) return press(".drawer-scrim") ? "close" : null;
      if (line && !membersOpen) {
        const reply = line.querySelector(".reply-btn");
        if (reply) { reply.click(); return "reply"; }
      }
      return null;
    },
    cancel() { if (s) settle(s.moving); s = null; },
  };
  window.__harmonySwipe = api;
  const point = (e) => e.changedTouches && e.changedTouches[0];
  document.addEventListener("touchstart", (e) => {
    const p = point(e);
    if (e.touches.length !== 1 || !p) { api.cancel(); return; }
    api.start(p.clientX, p.clientY, e.target);
  }, { passive: true });
  document.addEventListener("touchmove", (e) => {
    const p = point(e);
    if (p) api.move(p.clientX, p.clientY);
  }, { passive: true });
  document.addEventListener("touchend", (e) => {
    const p = point(e);
    if (p) api.end(p.clientX, p.clientY); else api.cancel();
  }, { passive: true });
  document.addEventListener("touchcancel", () => api.cancel(), { passive: true });
})();
"#;

#[cfg(test)]
mod tests {
    use super::*;

    /// The script presses buttons by class name; a rename in the app or the CSS
    /// would silently break the swipes, so every class it names must still exist.
    #[test]
    fn every_class_the_swipes_press_still_exists() {
        let main = include_str!("main.rs");
        let css = include_str!("../assets/main.css");
        for (class, source) in [
            ("\"topbar-menu\"", main),
            ("\"drawer-scrim\"", main),
            ("msg-tool reply-btn", main),
            ("\"msg-line", main),
            ("main { class: \"feed-wrap\"", main),
            ("class: \"feed\"", main),
            ("nav-open", main),
            ("members-open", main),
            ("class: \"msg-group\"", main),
            (".swipe-reply {", css),
            (".swipe-settle {", css),
            (
                "html[data-platform=\"ios\"] .feed { touch-action: pan-y; }",
                css,
            ),
        ] {
            assert!(source.contains(class), "missing {class}");
        }
        for name in [
            ".topbar-menu",
            ".drawer-scrim",
            ".reply-btn",
            ".feed .msg-line",
            "nav-open",
            "members-open",
            "swipe-reply",
            "swipe-settle",
            ".msg-group",
        ] {
            assert!(SWIPE_JS.contains(name), "script lost {name}");
        }
    }
}
