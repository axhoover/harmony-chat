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
#[derive(Clone, Copy, PartialEq, Eq)]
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

/// Whether a key event is Escape.
pub(crate) fn is_escape(e: &KeyboardEvent) -> bool {
    e.key() == Key::Escape
}

/// Whether a key event activates a button-like element (Enter or Space).
pub(crate) fn is_activate(e: &KeyboardEvent) -> bool {
    match e.key() {
        Key::Enter => true,
        Key::Character(c) => c == " ",
        _ => false,
    }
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
}
