//! Accessibility plumbing shared by every component (WCAG 2.2 AA).
//!
//! Three pieces, all app-side and display-only (nothing here reaches the wire):
//!
//! - **Focus scopes** ([`use_focus_scope`]): a dialog or menu moves focus inside itself
//!   when it opens, keeps Tab inside itself while open (dialogs), moves between items
//!   with the arrow keys (menus), and gives focus BACK to whatever opened it when it
//!   closes. Escape is handled by each component's own `onkeydown` (it owns its close
//!   path), via [`is_escape`].
//! - **The announcer** ([`Announcer`] + [`announce`]): two visually hidden live regions
//!   (polite and assertive) that screen readers speak. Events are queued and flushed
//!   every [`FLUSH_MS`]; a burst of new messages (store-and-forward catch-up) is
//!   summarised to one line by the pure [`summarize`] instead of being read one by one.
//! - **Small pure helpers** for accessible names ([`presence_words`],
//!   [`reaction_label`], [`volume_text`]) so the wording is unit-tested.

use dioxus::prelude::*;

use crate::state::Ui;

/// How often queued announcements are flushed to the live regions. Long enough to
/// coalesce a catch-up burst, short enough that a single message is spoken at once.
pub(crate) const FLUSH_MS: u64 = 400;

/// More grouped items than this in one flush are summarised as a count.
pub(crate) const SUMMARY_THRESHOLD: usize = 3;

/// How urgently a screen reader should speak an announcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Priority {
    /// Spoken when the reader is idle (`aria-live="polite"`).
    Polite,
    /// Interrupts (`aria-live="assertive"`): mentions of us and errors only.
    Urgent,
}

/// One queued announcement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Announcement {
    pub(crate) text: String,
    pub(crate) priority: Priority,
    /// Items sharing a group are summarised together when too many arrive at once:
    /// the group is the plural noun phrase used in the summary, e.g.
    /// `"new messages in #general"` → "14 new messages in #general".
    pub(crate) group: Option<String>,
}

impl Announcement {
    pub(crate) fn polite(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            priority: Priority::Polite,
            group: None,
        }
    }

    pub(crate) fn urgent(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            priority: Priority::Urgent,
            group: None,
        }
    }

    pub(crate) fn grouped(mut self, group: impl Into<String>) -> Self {
        self.group = Some(group.into());
        self
    }
}

/// Queue an announcement for screen readers. Cheap; safe to call from the event pump.
pub(crate) fn announce(ui: Ui, announcement: Announcement) {
    if announcement.text.trim().is_empty() {
        return;
    }
    let mut queue = ui.announcements;
    queue.write().push(announcement);
}

/// Turn one flush's worth of queued announcements into what each live region says:
/// `(polite, urgent)`. Pure.
///
/// - Urgent items are always spoken individually (they are rare: mentions, errors).
/// - Polite items in a group with more than [`SUMMARY_THRESHOLD`] members collapse to
///   one "N <group>" line, so a catch-up of 40 messages is one sentence, not 40.
/// - Order of first appearance is kept; duplicate consecutive lines are dropped.
pub(crate) fn summarize(batch: &[Announcement]) -> (Option<String>, Option<String>) {
    let mut urgent: Vec<String> = Vec::new();
    // (group, count, texts) in first-seen order; ungrouped items are their own entry.
    let mut polite: Vec<(Option<String>, Vec<String>)> = Vec::new();
    for item in batch {
        match item.priority {
            Priority::Urgent => {
                if urgent.last() != Some(&item.text) {
                    urgent.push(item.text.clone());
                }
            }
            Priority::Polite => match &item.group {
                Some(group) => {
                    if let Some((_, texts)) = polite
                        .iter_mut()
                        .find(|(g, _)| g.as_deref() == Some(group.as_str()))
                    {
                        texts.push(item.text.clone());
                    } else {
                        polite.push((Some(group.clone()), vec![item.text.clone()]));
                    }
                }
                None => polite.push((None, vec![item.text.clone()])),
            },
        }
    }
    let mut lines: Vec<String> = Vec::new();
    for (group, texts) in polite {
        match group {
            Some(group) if texts.len() > SUMMARY_THRESHOLD => {
                lines.push(format!("{} {group}", texts.len()));
            }
            _ => {
                for text in texts {
                    if lines.last() != Some(&text) {
                        lines.push(text);
                    }
                }
            }
        }
    }
    let join = |v: Vec<String>| {
        if v.is_empty() {
            None
        } else {
            Some(v.join(". "))
        }
    };
    (join(lines), join(urgent))
}

/// The two live regions. Mounted once, in the app root, so they exist BEFORE any
/// text is put in them (a region inserted together with its text is not spoken).
#[component]
pub(crate) fn Announcer() -> Element {
    let ui = use_context::<Ui>();
    // (sequence, text): the sequence keys the inner span, so the same sentence twice
    // in a row is still a DOM insertion and is spoken again.
    let mut polite = use_signal(|| (0u64, String::new()));
    let mut urgent = use_signal(|| (0u64, String::new()));
    use_future(move || async move {
        let mut queue = ui.announcements;
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(FLUSH_MS)).await;
            if queue.peek().is_empty() {
                continue;
            }
            let batch = std::mem::take(&mut *queue.write());
            let (p, u) = summarize(&batch);
            if let Some(text) = p {
                let seq = polite.peek().0.wrapping_add(1);
                polite.set((seq, text));
            }
            if let Some(text) = u {
                let seq = urgent.peek().0.wrapping_add(1);
                urgent.set((seq, text));
            }
        }
    });
    let (p_seq, p_text) = polite.read().clone();
    let (u_seq, u_text) = urgent.read().clone();
    rsx! {
        div { class: "sr-only", role: "status", "aria-live": "polite", "aria-atomic": "true",
            span { key: "p{p_seq}", "{p_text}" }
        }
        div { class: "sr-only", role: "alert", "aria-live": "assertive", "aria-atomic": "true",
            span { key: "u{u_seq}", "{u_text}" }
        }
    }
}

/// What a focus scope does with the keyboard.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ScopeKind {
    /// A modal dialog: focus moves in, Tab and Shift+Tab wrap inside it.
    Dialog,
    /// A menu or popup list: focus moves to the first item; Up/Down/Home/End move
    /// between items (`[role=menuitem]`, `[role=option]`, or any button); Tab closes
    /// nothing but is allowed to leave (the component closes on Escape or click-out).
    Menu,
}

/// The selector for "things that can take focus", shared by both scope kinds.
const FOCUSABLE: &str = "a[href], button:not([disabled]), input:not([disabled]), \
select:not([disabled]), textarea:not([disabled]), video[controls], \
[tabindex]:not([tabindex='-1'])";

/// The JS that installs a focus scope on the element with id `id`. Pure (string only)
/// so it can be tested for the bits that matter.
pub(crate) fn focus_scope_js(id: &str, kind: ScopeKind) -> String {
    let id_lit = serde_json::to_string(id).unwrap_or_else(|_| "\"\"".to_string());
    let sel_lit = serde_json::to_string(FOCUSABLE).unwrap_or_else(|_| "\"\"".to_string());
    let menu = matches!(kind, ScopeKind::Menu);
    format!(
        "(() => {{\n\
           const id = {id_lit}; const SEL = {sel_lit}; const MENU = {menu};\n\
           window.__harmonyOpeners = window.__harmonyOpeners || {{}};\n\
           const opener = document.activeElement;\n\
           if (opener && opener !== document.body && !window.__harmonyOpeners[id]) {{\n\
             window.__harmonyOpeners[id] = opener;\n\
           }}\n\
           let tries = 0;\n\
           const install = () => {{\n\
             const root = document.getElementById(id);\n\
             if (!root) {{ if (tries++ < 20) requestAnimationFrame(install); return; }}\n\
             if (root.__harmonyScope) return; root.__harmonyScope = true;\n\
             const items = () => [...root.querySelectorAll(SEL)]\n\
               .filter(el => el.offsetParent !== null || el === document.activeElement);\n\
             const menuItems = () => {{\n\
               const marked = [...root.querySelectorAll('[role=menuitem], [role=option], [role=menuitemradio]')];\n\
               return marked.length ? marked : items();\n\
             }};\n\
             if (!root.contains(document.activeElement)) {{\n\
               const auto = root.querySelector('[autofocus]');\n\
               const first = MENU ? menuItems()[0] : (auto || items()[0]);\n\
               (first || root).focus();\n\
             }}\n\
             root.addEventListener('keydown', (e) => {{\n\
               if (MENU && ['ArrowDown','ArrowUp','Home','End'].includes(e.key)) {{\n\
                 const list = menuItems(); if (!list.length) return;\n\
                 let i = list.indexOf(document.activeElement);\n\
                 if (e.key === 'ArrowDown') i = (i + 1) % list.length;\n\
                 else if (e.key === 'ArrowUp') i = (i - 1 + list.length) % list.length;\n\
                 else if (e.key === 'Home') i = 0; else i = list.length - 1;\n\
                 const t = list[i]; if (t.tagName === 'INPUT' && t.type === 'range') return;\n\
                 e.preventDefault(); t.focus(); return;\n\
               }}\n\
               if (!MENU && e.key === 'Tab') {{\n\
                 const list = items();\n\
                 if (!list.length) {{ e.preventDefault(); return; }}\n\
                 const first = list[0], last = list[list.length - 1];\n\
                 if (e.shiftKey && (document.activeElement === first || !root.contains(document.activeElement))) {{\n\
                   e.preventDefault(); last.focus();\n\
                 }} else if (!e.shiftKey && document.activeElement === last) {{\n\
                   e.preventDefault(); first.focus();\n\
                 }}\n\
               }}\n\
             }});\n\
           }};\n\
           install();\n\
         }})()"
    )
}

/// The JS that returns focus to whatever opened scope `id` (if it is still in the
/// document), then forgets it.
pub(crate) fn restore_focus_js(id: &str) -> String {
    let id_lit = serde_json::to_string(id).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        "(() => {{ const m = window.__harmonyOpeners || {{}}; const el = m[{id_lit}]; \
         delete m[{id_lit}]; \
         if (el && document.contains(el)) {{ el.focus(); }} \
         else {{ const c = document.getElementById('composer-input'); if (c) c.focus(); }} }})()"
    )
}

/// Make the element with id `id` (rendered by the calling component) a focus scope
/// for as long as the component is mounted. Call it unconditionally at the top of a
/// dialog or menu component; give the scope's root element that `id`.
pub(crate) fn use_focus_scope(id: &'static str, kind: ScopeKind) {
    use_effect(move || {
        let js = focus_scope_js(id, kind);
        spawn(async move {
            let _ = document::eval(&js).await;
        });
    });
    use_drop(move || {
        // Fire-and-forget: the eval is sent at once; nothing to await on unmount.
        let _ = document::eval(&restore_focus_js(id));
    });
}

/// A render-nothing component that makes the element with `id` a focus scope for
/// as long as it is mounted. Put it INSIDE the dialog's markup, so it mounts and
/// unmounts with the dialog even when the parent component stays (e.g. a confirm
/// that is one `if` inside a larger view).
#[component]
pub(crate) fn FocusScope(id: &'static str, kind: ScopeKind) -> Element {
    use_focus_scope(id, kind);
    rsx! {}
}

/// Whether a key event is Escape.
pub(crate) fn is_escape(e: &KeyboardEvent) -> bool {
    e.key() == Key::Escape
}

/// Whether a key event is the keyboard "right-click": Shift+F10 or the Menu key.
pub(crate) fn is_context_menu_key(e: &KeyboardEvent) -> bool {
    match e.key() {
        Key::ContextMenu => true,
        Key::F10 => e.modifiers().shift(),
        _ => false,
    }
}

/// Words for a presence dot, for screen readers (the dot itself is decorative).
pub(crate) fn presence_words(dot_title: &str) -> String {
    if dot_title.is_empty() {
        String::new()
    } else {
        format!(", {dot_title}")
    }
}

/// The accessible name of a reaction chip: what it is, how many, and whether we
/// are one of them (the chip is a toggle; its pressed state is `aria-pressed`).
pub(crate) fn reaction_label(emoji: &str, count: usize, mine: bool) -> String {
    let people = if count == 1 { "reaction" } else { "reactions" };
    if mine {
        format!("{emoji}, {count} {people}, including you")
    } else {
        format!("{emoji}, {count} {people}")
    }
}

/// The accessible name of a space in the rail: its name, connection, and any call,
/// mentions and unread count (the badges are visual only).
pub(crate) fn space_label(
    name: &str,
    connection: &str,
    call_count: usize,
    mentions: u32,
    unread: u32,
) -> String {
    let mut parts = vec![name.to_string()];
    if !connection.is_empty() {
        parts.push(connection.to_string());
    }
    if call_count > 0 {
        parts.push(if call_count == 1 {
            "voice call, 1 person".to_string()
        } else {
            format!("voice call, {call_count} people")
        });
    }
    if mentions > 0 {
        parts.push(plural(mentions, "mention", "mentions"));
    }
    if unread > 0 {
        parts.push(format!("{unread} unread"));
    }
    parts.join(", ")
}

/// The accessible name of a channel row: `#name`, plus mentions and unread.
pub(crate) fn channel_label(name: &str, mentions: u32, unread: u32) -> String {
    let mut label = format!("#{name}");
    if mentions > 0 {
        label.push_str(", ");
        label.push_str(&plural(mentions, "mention", "mentions"));
    }
    if unread > 0 {
        label.push_str(&format!(", {unread} unread"));
    }
    label
}

fn plural(n: u32, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// The accessible name of a call tile: who, and what is happening with them.
pub(crate) fn participant_label(
    name: &str,
    is_self: bool,
    speaking: bool,
    sharing: bool,
    volume: Option<&str>,
    ping: Option<&str>,
) -> String {
    let mut parts = vec![if is_self {
        format!("{name} (you)")
    } else {
        name.to_string()
    }];
    if speaking {
        parts.push("speaking".to_string());
    }
    if sharing {
        parts.push("sharing screen".to_string());
    }
    if let Some(v) = volume {
        parts.push(v.to_string());
    }
    if let Some(p) = ping {
        parts.push(format!("ping {p}"));
    }
    parts.join(", ")
}

/// The darkest surface a name is drawn on in the dark themes, and the lightest in
/// the light themes (`--surface-2`): the worst case each name colour must clear.
const DARK_SURFACE: (u8, u8, u8) = (0x1d, 0x1d, 0x22);
const LIGHT_SURFACE: (u8, u8, u8) = (0xf1, 0xf1, 0xf4);

/// The WCAG AA contrast floor for normal text.
pub(crate) const TEXT_CONTRAST: f64 = 4.5;

/// Parse `#rgb` / `#rrggbb` (case-insensitive). `None` for anything else.
pub(crate) fn parse_hex(color: &str) -> Option<(u8, u8, u8)> {
    let hex = color.trim().strip_prefix('#')?;
    let digits: Vec<u8> = hex
        .chars()
        .map(|c| c.to_digit(16).and_then(|d| u8::try_from(d).ok()))
        .collect::<Option<_>>()?;
    match digits.as_slice() {
        [r, g, b] => Some((r * 17, g * 17, b * 17)),
        [r1, r2, g1, g2, b1, b2] => Some((r1 * 16 + r2, g1 * 16 + g2, b1 * 16 + b2)),
        _ => None,
    }
}

fn channel_lum(c: u8) -> f64 {
    let c = f64::from(c) / 255.0;
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

/// WCAG relative luminance.
pub(crate) fn luminance((r, g, b): (u8, u8, u8)) -> f64 {
    0.2126 * channel_lum(r) + 0.7152 * channel_lum(g) + 0.0722 * channel_lum(b)
}

/// WCAG contrast ratio between two colours (1.0 to 21.0).
pub(crate) fn contrast(a: (u8, u8, u8), b: (u8, u8, u8)) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

fn mix(a: (u8, u8, u8), b: (u8, u8, u8), t: f64) -> (u8, u8, u8) {
    let ch = |x: u8, y: u8| -> u8 {
        let v = f64::from(x) + (f64::from(y) - f64::from(x)) * t;
        // Clamped to 0..=255 first, so the cast cannot truncate.
        v.round().clamp(0.0, 255.0) as u8
    };
    (ch(a.0, b.0), ch(a.1, b.1), ch(a.2, b.2))
}

/// `color` moved toward `toward` (white on dark surfaces, black on light) just far
/// enough to reach [`TEXT_CONTRAST`] against `surface`, keeping its hue where it can.
/// Pure and total: an unparsable colour falls back to `toward` itself.
pub(crate) fn readable_on(color: &str, surface: (u8, u8, u8), toward: (u8, u8, u8)) -> String {
    let Some(base) = parse_hex(color) else {
        return to_hex(toward);
    };
    let mut step = 0u32;
    loop {
        let t = f64::from(step) / 20.0;
        let candidate = mix(base, toward, t);
        if contrast(candidate, surface) >= TEXT_CONTRAST || step >= 20 {
            return to_hex(candidate);
        }
        step += 1;
    }
}

fn to_hex((r, g, b): (u8, u8, u8)) -> String {
    format!("#{r:02x}{g:02x}{b:02x}")
}

/// The inline style for a member-chosen name colour: two readable variants as CSS
/// custom properties; the stylesheet's `.name-colored` rule picks the one for the
/// active theme (WCAG 1.4.3 for every chosen colour, in every theme).
pub(crate) fn name_style(color: &str) -> String {
    let dark = readable_on(color, DARK_SURFACE, (0xff, 0xff, 0xff));
    let light = readable_on(color, LIGHT_SURFACE, (0, 0, 0));
    format!("--name-dark:{dark};--name-light:{light}")
}

/// The spoken value of a volume slider (`aria-valuetext`).
pub(crate) fn volume_text(percent: u32) -> String {
    if percent == 0 {
        "muted".to_string()
    } else {
        format!("{percent}%")
    }
}

/// The JS that moves keyboard focus to the element with id `id`, if present.
pub(crate) fn focus_js(id: &str) -> String {
    let id_lit = serde_json::to_string(id).unwrap_or_else(|_| "\"\"".to_string());
    format!("(() => {{ const el = document.getElementById({id_lit}); if (el) el.focus(); }})()")
}

/// Move keyboard focus to the element with id `id`.
pub(crate) fn focus_id(id: &str) {
    let js = focus_js(id);
    spawn(async move {
        let _ = document::eval(&js).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(text: &str, group: &str) -> Announcement {
        Announcement::polite(text).grouped(group)
    }

    #[test]
    fn a_few_messages_are_read_individually() {
        let batch = vec![
            msg("Alex: hi", "new messages in #general"),
            msg("Sam: hello", "new messages in #general"),
        ];
        let (polite, urgent) = summarize(&batch);
        assert_eq!(polite.as_deref(), Some("Alex: hi. Sam: hello"));
        assert_eq!(urgent, None);
    }

    #[test]
    fn a_burst_is_summarised_as_a_count() {
        let batch: Vec<_> = (0..14)
            .map(|i| msg(&format!("m{i}"), "new messages in #general"))
            .collect();
        let (polite, _) = summarize(&batch);
        assert_eq!(polite.as_deref(), Some("14 new messages in #general"));
    }

    #[test]
    fn the_threshold_itself_is_still_read_out() {
        let batch: Vec<_> = (0..SUMMARY_THRESHOLD)
            .map(|i| msg(&format!("m{i}"), "g"))
            .collect();
        let (polite, _) = summarize(&batch);
        assert_eq!(polite.as_deref(), Some("m0. m1. m2"));
    }

    #[test]
    fn groups_are_summarised_separately_in_first_seen_order() {
        let mut batch: Vec<_> = (0..5).map(|i| msg(&format!("a{i}"), "in #a")).collect();
        batch.push(Announcement::polite("Sam joined the call"));
        batch.push(msg("b0", "in #b"));
        let (polite, _) = summarize(&batch);
        assert_eq!(polite.as_deref(), Some("5 in #a. Sam joined the call. b0"));
    }

    #[test]
    fn urgent_items_are_never_summarised() {
        let batch: Vec<_> = (0..6)
            .map(|i| Announcement::urgent(format!("mention {i}")).grouped("g"))
            .collect();
        let (polite, urgent) = summarize(&batch);
        assert_eq!(polite, None);
        assert_eq!(
            urgent.as_deref(),
            Some("mention 0. mention 1. mention 2. mention 3. mention 4. mention 5")
        );
    }

    #[test]
    fn consecutive_duplicates_are_dropped() {
        let batch = vec![
            Announcement::polite("Syncing"),
            Announcement::polite("Syncing"),
            Announcement::urgent("Message not sent"),
            Announcement::urgent("Message not sent"),
        ];
        assert_eq!(
            summarize(&batch),
            (Some("Syncing".into()), Some("Message not sent".into()))
        );
    }

    #[test]
    fn an_empty_batch_says_nothing() {
        assert_eq!(summarize(&[]), (None, None));
    }

    #[test]
    fn reaction_labels_read_naturally() {
        assert_eq!(reaction_label("👍", 1, false), "👍, 1 reaction");
        assert_eq!(
            reaction_label("👍", 3, true),
            "👍, 3 reactions, including you"
        );
    }

    #[test]
    fn space_and_channel_labels_name_every_badge() {
        assert_eq!(space_label("team", "connected", 0, 0, 0), "team, connected");
        assert_eq!(
            space_label("team", "offline", 2, 1, 14),
            "team, offline, voice call, 2 people, 1 mention, 14 unread"
        );
        assert_eq!(channel_label("general", 0, 0), "#general");
        assert_eq!(channel_label("dev", 3, 5), "#dev, 3 mentions, 5 unread");
    }

    #[test]
    fn participant_labels_list_state_in_order() {
        assert_eq!(
            participant_label("Sam", false, false, false, None, None),
            "Sam"
        );
        assert_eq!(
            participant_label(
                "Sam",
                false,
                true,
                true,
                Some("muted for you"),
                Some("45 ms")
            ),
            "Sam, speaking, sharing screen, muted for you, ping 45 ms"
        );
        assert_eq!(
            participant_label("Me", true, true, false, None, None),
            "Me (you), speaking"
        );
    }

    #[test]
    fn hex_parsing_accepts_short_and_long_forms_only() {
        assert_eq!(parse_hex("#fff"), Some((255, 255, 255)));
        assert_eq!(parse_hex("#6D28d9"), Some((0x6d, 0x28, 0xd9)));
        assert_eq!(parse_hex("6d28d9"), None);
        assert_eq!(parse_hex("#12345"), None);
        assert_eq!(parse_hex("#ggg"), None);
    }

    #[test]
    fn contrast_matches_the_wcag_reference_values() {
        let black = (0, 0, 0);
        let white = (255, 255, 255);
        assert!((contrast(black, white) - 21.0).abs() < 1e-9);
        assert!((contrast(white, white) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn every_name_colour_becomes_readable_in_both_themes() {
        for c in [
            "#6d28d9", "#000000", "#ffffff", "#1d1d22", "#ffff00", "#3a3a42", "bogus",
        ] {
            let dark = parse_hex(&readable_on(c, DARK_SURFACE, (255, 255, 255))).unwrap();
            let light = parse_hex(&readable_on(c, LIGHT_SURFACE, (0, 0, 0))).unwrap();
            assert!(contrast(dark, DARK_SURFACE) >= TEXT_CONTRAST, "{c} dark");
            assert!(contrast(light, LIGHT_SURFACE) >= TEXT_CONTRAST, "{c} light");
        }
    }

    #[test]
    fn a_readable_colour_is_left_alone() {
        assert_eq!(
            readable_on("#a78bfa", DARK_SURFACE, (255, 255, 255)),
            "#a78bfa"
        );
        assert!(name_style("#a78bfa").starts_with("--name-dark:#a78bfa;--name-light:#"));
    }

    #[test]
    fn volume_text_names_mute() {
        assert_eq!(volume_text(0), "muted");
        assert_eq!(volume_text(120), "120%");
    }

    #[test]
    fn presence_words_are_appended_only_when_known() {
        assert_eq!(presence_words(""), "");
        assert_eq!(presence_words("away"), ", away");
    }

    #[test]
    fn scope_js_escapes_the_id_and_picks_the_mode() {
        let js = focus_scope_js("a\"b", ScopeKind::Menu);
        assert!(js.contains("const id = \"a\\\"b\""));
        assert!(js.contains("const MENU = true"));
        let js = focus_scope_js("dlg", ScopeKind::Dialog);
        assert!(js.contains("const MENU = false"));
        assert!(restore_focus_js("dlg").contains("\"dlg\""));
    }

    // ---- Stylesheet guards: the CSS is data, so test it like data. ----

    const CSS_SOURCE: &str = include_str!("../assets/main.css");

    /// The stylesheet with `/* ... */` comments blanked out (line count preserved).
    fn css() -> String {
        let mut out = String::with_capacity(CSS_SOURCE.len());
        let mut rest = CSS_SOURCE;
        while let Some(start) = rest.find("/*") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let end = after.find("*/").map_or(after.len(), |e| e + 2);
            out.extend(after[..end].chars().filter(|c| *c == '\n'));
            rest = &after[end..];
        }
        out.push_str(rest);
        out
    }

    /// The `--token: #hex;` declarations of the first rule whose selector text ends
    /// with `header` (e.g. `[data-theme="light"] {`).
    fn palette(header: &str) -> std::collections::HashMap<String, (u8, u8, u8)> {
        let css = css();
        let start = css
            .find(header)
            .unwrap_or_else(|| panic!("no rule {header}"));
        let body = &css[start + header.len()..];
        let end = body.find('}').unwrap();
        body[..end]
            .lines()
            .filter_map(|l| {
                let l = l.trim();
                let (name, rest) = l.strip_prefix("--")?.split_once(':')?;
                let value = rest.split_whitespace().next()?.trim_end_matches(';');
                Some((name.to_string(), parse_hex(value)?))
            })
            .collect()
    }

    fn check(name: &str, p: &std::collections::HashMap<String, (u8, u8, u8)>) {
        let get = |k: &str| *p.get(k).unwrap_or_else(|| panic!("{name}: --{k} missing"));
        let surfaces = ["bg", "surface", "surface-2"];
        let white = (255, 255, 255);
        for s in surfaces {
            for (fg, min) in [
                ("text", 4.5),
                ("text-muted", 4.5),
                ("accent-text", 4.5),
                ("danger", 4.5),
                ("border-strong", 3.0),
                ("focus", 3.0),
            ] {
                let ratio = contrast(get(fg), get(s));
                assert!(
                    ratio >= min,
                    "{name}: --{fg} on --{s} is {ratio:.2}:1, needs {min}:1"
                );
            }
        }
        for (bg, min) in [("danger-bg", 4.5), ("accent", 4.5)] {
            let ratio = contrast(white, get(bg));
            assert!(
                ratio >= min,
                "{name}: white on --{bg} is {ratio:.2}:1, needs {min}:1"
            );
        }
    }

    /// Every rule is closed before the next one opens. The stylesheet uses no
    /// CSS nesting, so a style rule opened inside another style rule is a missing
    /// `}`. Found in the multi-instance GUI test: one unclosed `.btn-accent.danger`
    /// nested every rule after it (the Roles dialog, the Space settings blocks)
    /// under that selector, so none of them applied.
    #[test]
    fn every_css_rule_is_closed_before_the_next_opens() {
        let css = css();
        // One entry per open block: is it an at-rule (`@media`, `@supports`, ...)?
        let mut open: Vec<bool> = Vec::new();
        let mut header = String::new();
        for (n, line) in css.lines().enumerate() {
            for ch in line.chars() {
                match ch {
                    '{' => {
                        let at_rule = header.trim_start().starts_with('@');
                        assert!(
                            at_rule || open.last() != Some(&false),
                            "main.css:{}: `{}` opens inside an unclosed style rule \
                             (a missing `}}`?)",
                            n + 1,
                            header.trim()
                        );
                        open.push(at_rule);
                        header.clear();
                    }
                    '}' => {
                        assert!(open.pop().is_some(), "main.css:{}: stray `}}`", n + 1);
                        header.clear();
                    }
                    ';' if open.last() != Some(&true) => header.clear(),
                    _ => header.push(ch),
                }
            }
            header.push('\n');
        }
        assert!(
            open.is_empty(),
            "main.css ends with {} unclosed block(s)",
            open.len()
        );
    }

    /// A message line is a WRAPPING flex row (`.msg-line`), and a part that must sit
    /// on its own row under the text says so with `flex-basis: 100%`. A `max-width`
    /// on that same rule clamps the basis, so the part fits BESIDE short text on a
    /// wide window. Seen on Windows: a poll card (max 440 px) sat to the right of
    /// its question. Put the width limit on an inner element instead.
    #[test]
    fn a_full_row_part_of_a_message_line_has_no_max_width() {
        let css = css();
        let mut rest = css.as_str();
        while let Some(open) = rest.find('{') {
            let selector = rest[..open].rsplit(['}', ';']).next().unwrap_or("").trim();
            let after = &rest[open + 1..];
            let close = after.find('}').unwrap_or(after.len());
            let block = &after[..close];
            if block.contains('{') {
                // An at-rule (`@media ...`): look at the rules inside it.
                rest = after;
                continue;
            }
            let decls: Vec<&str> = block.split(';').map(str::trim).collect();
            let full_row = decls
                .iter()
                .any(|d| d.replace(' ', "") == "flex-basis:100%");
            let capped = decls.iter().any(|d| d.starts_with("max-width"));
            assert!(
                !(full_row && capped),
                "main.css: `{selector}` has flex-basis: 100% and a max-width; \
                 it will sit beside the text on a wide window"
            );
            rest = &after[close.min(after.len())..];
        }
    }

    /// Every part a message line shows UNDER its text either takes a full row itself
    /// (`flex-basis: 100%`) or is named in the caption rule that puts the text on its
    /// own row (`.msg-line > .msg-text:has(~ ...)`). Seen on Windows: a poll card, and
    /// then (pre-merge check) an invite card and a thread chip, sat beside short text.
    /// A new part under the text goes in this list.
    #[test]
    fn every_part_under_a_message_text_takes_its_own_row() {
        const UNDER_THE_TEXT: [&str; 9] = [
            "file-link",
            "file-video",
            "file-card",
            "invite-embed",
            "thread-chip",
            "poll-row",
            "msg-pinned",
            "reactions",
            "reply-body",
        ];
        let css = css();
        let caption = css
            .find(".msg-line > .msg-text:has(")
            .map(|i| {
                let rest = &css[i..];
                &rest[..rest.find('{').unwrap_or(rest.len())]
            })
            .unwrap_or("");
        for part in UNDER_THE_TEXT {
            let named = caption.contains(&format!("~ .{part}"));
            let full_row = css.match_indices(&format!(".{part} {{")).any(|(i, m)| {
                let body = &css[i + m.len()..];
                let body = &body[..body.find('}').unwrap_or(body.len())];
                body.lines()
                    .any(|l| l.trim().replace(' ', "") == "flex-basis:100%;")
            });
            assert!(
                named || full_row,
                "main.css: `.{part}` goes under a message's text but neither has \
                 flex-basis: 100% nor is named in the `.msg-text:has(...)` caption rule; \
                 it will sit beside short text on a wide window"
            );
        }
    }

    /// The verified badge's SVG fills its box (`width: 100%`), so the box itself
    /// must have a size wherever it is used. Seen on Windows: the badge beside a
    /// direct conversation's name in the top bar had none and filled the window.
    #[test]
    fn the_verified_badge_has_a_size_of_its_own() {
        let css = css();
        let start = css
            .find(".verified-badge {")
            .expect("no .verified-badge rule");
        let body = &css[start..];
        let body = &body[..body.find('}').unwrap_or(body.len())];
        assert!(
            body.contains("width:") && body.contains("height:"),
            "`.verified-badge` needs a width and a height, or a use without its own \
             size draws the badge as big as its container"
        );
    }

    #[test]
    fn theme_contrast_meets_wcag_aa_in_every_palette() {
        check("dark", &palette("[data-theme=\"system\"] {"));
        check("light", &palette("[data-theme=\"light\"] {"));
        check(
            "high contrast dark",
            &palette(":root[data-contrast=\"high\"] [data-theme] {"),
        );
        check(
            "high contrast light",
            &palette(":root[data-contrast=\"high\"] [data-theme=\"light\"] {"),
        );
    }

    #[test]
    fn the_stylesheet_never_removes_the_focus_outline() {
        for (n, line) in css().lines().enumerate() {
            let l = line.replace(' ', "");
            assert!(
                !(l.contains("outline:none") || l.contains("outline:0;")),
                "main.css:{}: `{}` hides keyboard focus; use the global :focus-visible ring",
                n + 1,
                line.trim()
            );
        }
    }

    #[test]
    fn every_hover_reveal_also_reveals_on_keyboard_focus() {
        // A rule that shows something only on `X:hover Y` must have an
        // `X:focus-within Y` twin, or keyboard users never see that control.
        let css = css();
        for line in css.lines() {
            let l = line
                .trim()
                .trim_end_matches(',')
                .trim_end_matches('{')
                .trim();
            if let Some((parent, child)) = l.split_once(":hover ") {
                if parent.contains(' ') || child.is_empty() {
                    continue;
                }
                let twin = format!("{parent}:focus-within {child}");
                assert!(css.contains(&twin), "`{l}` has no `{twin}` twin");
            }
        }
    }

    #[test]
    fn font_sizes_are_relative_so_text_scales() {
        for (n, line) in css().lines().enumerate() {
            let l = line.trim();
            // The one root size is px by design: it is what everything else scales from.
            if l.starts_with("font-size:") && !l.contains("var(--text-scale") {
                assert!(
                    !l.contains("px"),
                    "main.css:{}: `{l}` is fixed; use rem so the text-size setting scales it",
                    n + 1
                );
            }
        }
    }

    /// The attribute text of the rsx element that opens on `lines[start]`: its own
    /// `name: value` entries (values may span lines), stopping at its first child.
    fn element_attributes(lines: &[&str], start: usize) -> String {
        let first = lines[start];
        let mut out = first.to_string();
        // Inline attributes on the opening line count too: `div { class: "x", onclick: ...`.
        let mut depth: i32 = first.matches('{').count() as i32 - first.matches('}').count() as i32;
        if depth <= 0 {
            return out;
        }
        for line in lines.iter().skip(start + 1) {
            let t = line.trim_start();
            if depth == 1 {
                let is_attr = t.split_once(": ").is_some_and(|(name, _)| {
                    !name.is_empty()
                        && name
                            .trim_start_matches("r#")
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '"' || c == '-')
                });
                if !is_attr && !t.starts_with("//") {
                    break;
                }
            }
            out.push('\n');
            out.push_str(line);
            depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
            if depth <= 0 {
                break;
            }
        }
        out
    }

    #[test]
    fn the_rsx_scanner_reads_only_an_elements_own_attributes() {
        let src = [
            "div { class: \"row\",",
            "    onclick: move |_| {",
            "        go();",
            "    },",
            "    span { onclick: move |_| child() }",
            "}",
        ];
        let head = element_attributes(&src, 0);
        assert!(head.contains("go();"));
        assert!(!head.contains("child()"));
    }

    #[test]
    fn rsx_has_no_click_only_divs_or_spans() {
        // A `div`/`span` with `onclick` is invisible to the keyboard. The allowed ones
        // are scrims/containers that only stop propagation or close on a backdrop click
        // (their dialog has Escape), and elements made operable by hand (role + tabindex
        // + onkeydown). New UI must use <button> / <a>.
        let sources = [
            ("main.rs", include_str!("main.rs")),
            ("account.rs", include_str!("account.rs")),
            ("share_picker.rs", include_str!("share_picker.rs")),
            ("render/mod.rs", include_str!("render/mod.rs")),
            ("keyboard.rs", include_str!("keyboard.rs")),
            ("community.rs", include_str!("community.rs")),
            ("helpers.rs", include_str!("helpers.rs")),
            ("settings_ui/mod.rs", include_str!("settings_ui/mod.rs")),
            ("settings_ui/app.rs", include_str!("settings_ui/app.rs")),
            ("settings_ui/space.rs", include_str!("settings_ui/space.rs")),
            ("settings_ui/user.rs", include_str!("settings_ui/user.rs")),
            ("space_admin.rs", include_str!("space_admin.rs")),
            ("discover.rs", include_str!("discover.rs")),
            ("roles_ui.rs", include_str!("roles_ui.rs")),
            ("private_channels.rs", include_str!("private_channels.rs")),
            ("nav.rs", include_str!("nav.rs")),
            ("layout.rs", include_str!("layout.rs")),
            ("stage.rs", include_str!("stage.rs")),
        ];
        for (file, src) in sources {
            let lines: Vec<&str> = src.lines().collect();
            for (i, line) in lines.iter().enumerate() {
                let t = line.trim_start();
                let tag = t.split_whitespace().next().unwrap_or("");
                if !(t.starts_with("div {") || t.starts_with("span {") || t.starts_with("li {")) {
                    continue;
                }
                let head = element_attributes(&lines, i);
                let clicks = head.contains("onclick:")
                    && !head.contains("onclick: move |e| e.stop_propagation()")
                    && !head.contains("onclick: move |ev| ev.stop_propagation()");
                if !clicks {
                    continue;
                }
                let backdrop = head.contains("scrim")
                    || head.contains("\"aria-hidden\": \"true\"")
                    || head.contains("role: \"group\"");
                let operable = head.contains("tabindex") && head.contains("onkeydown");
                assert!(
                    backdrop || operable,
                    "{file}:{}: a clickable {tag} with no keyboard path; use a <button>",
                    i + 1
                );
            }
        }
    }
}
