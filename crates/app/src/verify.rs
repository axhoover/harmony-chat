//! Verify a person (redesign R11): two people compare a 60-digit safety code, in
//! person or on a call, and mark each other verified. The code is derived from the
//! two account ids in `harmony_account::safety_code`, so it proves both sides hold
//! the same pair of accounts; a display name alone proves nothing. The mark is a
//! local preference (`Settings.verified`), shown as a check in the members list and
//! on the profile card, and dropped when the account's history forks or its root
//! key is rotated (either can mean someone else now holds the recovery phrase).
//!
//! The badge is the [`VerifiedBadge`] icon, never a text glyph, and display names
//! have check-like characters removed ([`strip_check_marks`]), so a member who
//! names themselves "Ana ✓" cannot pass for a verified Ana.

use dioxus::prelude::*;
use harmony_core_types::IdentityId;

use crate::helpers::persist_settings;
use crate::profile::identity_hex;
use crate::state::Ui;

/// Whether `identity` is marked verified (subscribes the caller).
pub(crate) fn is_verified(ui: Ui, identity: &IdentityId) -> bool {
    ui.settings
        .read()
        .verified
        .contains(&identity_hex(identity))
}

/// Whether `identity` is marked verified, without subscribing (event handlers).
pub(crate) fn is_verified_now(ui: Ui, identity: &IdentityId) -> bool {
    ui.settings
        .peek()
        .verified
        .contains(&identity_hex(identity))
}

/// Mark `identity` verified or not, and save.
pub(crate) fn set_verified(mut ui: Ui, identity: &IdentityId, verified: bool) {
    let key = identity_hex(identity);
    let mut next = ui.settings.peek().clone();
    let changed = if verified {
        next.verified.insert(key)
    } else {
        let had_head = next.verified_heads.remove(&key).is_some();
        next.verified.remove(&key) || had_head
    };
    if changed {
        ui.settings.set(next);
        persist_settings(ui);
    }
}

/// The person compared safety codes and they matched: mark `identity` verified
/// here, and for the person's other devices at the account log head `seen` read
/// when the comparison started (R17). If the log moved on since (a rotation
/// arrived mid-comparison), nothing is marked: the codes were read for an
/// account that may have changed hands.
pub(crate) fn confirm_verified(ui: Ui, identity: IdentityId, seen: Option<[u8; 32]>) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    dioxus::core::spawn_forever(async move {
        let now = session
            .handle
            .account_head(identity.clone())
            .await
            .ok()
            .flatten();
        let Some(head) = seen.filter(|h| Some(*h) == now) else {
            tracing::warn!("the account changed during the comparison; not marked verified");
            return;
        };
        let mut ui = ui;
        let mut next = ui.settings.peek().clone();
        let key = identity_hex(&identity);
        next.verified_heads
            .insert(key.clone(), crate::settings_sync::head_hex(&head));
        next.verified.insert(key);
        ui.settings.set(next);
        persist_settings(ui);
        crate::settings_sync::publish_verified(ui, identity, Some(head));
    });
}

/// Characters that look like a check mark. They are removed from other people's
/// display names so a name cannot imitate the verified badge (R11).
const CHECK_MARKS: &[char] = &[
    '\u{2713}',  // ✓ check mark
    '\u{2714}',  // ✔ heavy check mark
    '\u{2705}',  // ✅ white heavy check mark
    '\u{2611}',  // ☑ ballot box with check
    '\u{221A}',  // √ square root
    '\u{237B}',  // ⍻ not check mark
    '\u{1F5F8}', // 🗸 light check mark
    '\u{1F5F9}', // 🗹 ballot box with bold check
    '\u{10102}', // 𐄂 Aegean check mark
];

/// `name` without check-like characters (and the variation selectors that may
/// follow them), trimmed; a name that was nothing else becomes "Unnamed".
pub(crate) fn strip_check_marks(name: &str) -> String {
    if !name.chars().any(|c| CHECK_MARKS.contains(&c)) {
        return name.to_owned();
    }
    let mut out = String::with_capacity(name.len());
    let mut after_mark = false;
    for c in name.chars() {
        if CHECK_MARKS.contains(&c) {
            after_mark = true;
            continue;
        }
        if after_mark && matches!(c, '\u{FE0E}' | '\u{FE0F}') {
            continue;
        }
        after_mark = false;
        out.push(c);
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        "Unnamed".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// A peer's profile view as the app shows it: the display name cannot carry a
/// check mark. Every insert into `ui.profiles` goes through this.
pub(crate) fn displayable(mut view: harmony_runner::ProfileView) -> harmony_runner::ProfileView {
    view.display_name = strip_check_marks(&view.display_name);
    view
}

/// The verified badge: a filled shield with a check, drawn as an icon so no
/// display name can reproduce it. `label` is its accessible name.
#[component]
pub(crate) fn VerifiedBadge(class: &'static str, label: String) -> Element {
    rsx! {
        span { class: "verified-badge {class}", role: "img", aria_label: "{label}", title: "{label}",
            svg {
                view_box: "0 0 16 16",
                width: "100%",
                height: "100%",
                "aria-hidden": "true",
                path {
                    d: "M8 1 2.5 3v4.2c0 3.4 2.3 6.3 5.5 7.8 3.2-1.5 5.5-4.4 5.5-7.8V3L8 1z",
                    fill: "currentColor",
                }
                path {
                    d: "M5.2 8.1 7.2 10l3.7-4",
                    fill: "none",
                    stroke: "var(--verified-badge-check, #fff)",
                    stroke_width: "1.8",
                    stroke_linecap: "round",
                    stroke_linejoin: "round",
                }
            }
        }
    }
}

/// The code as three lines of four groups, for reading aloud.
pub(crate) fn code_rows(me: &IdentityId, other: &IdentityId) -> Vec<String> {
    harmony_account::safety_code(me, other)
        .chunks(4)
        .map(|row| row.join(" "))
        .collect()
}

/// The verify section of someone else's profile card.
#[component]
pub(crate) fn VerifySection(identity: IdentityId, name: String) -> Element {
    let ui = use_context::<Ui>();
    let mut comparing = use_signal(|| false);
    // The account log head read when the comparison started (R17).
    let seen_head = use_signal(|| None::<[u8; 32]>);
    let Some(me) = ui.session.read().as_ref().map(|s| s.me.clone()) else {
        return rsx! {};
    };
    if me == identity {
        return rsx! {};
    }
    // The derivation is deliberately slow (2^16 BLAKE3 rounds), so compute it
    // once per pair, not on every render.
    let pair = (me.clone(), identity.clone());
    let rows = use_memo(use_reactive!(|pair| code_rows(&pair.0, &pair.1)));
    let verified = is_verified(ui, &identity);
    let mark = identity.clone();
    let unmark = identity.clone();
    let mark_head = identity.clone();

    if verified {
        return rsx! {
            div { class: "verify verified",
                VerifiedBadge { class: "verify-badge", label: "Verified".to_string() }
                span { class: "verify-text",
                    strong { "Verified" }
                    " You compared safety codes with {name}."
                }
                button {
                    class: "btn-ghost verify-action",
                    onclick: move |_| {
                        set_verified(ui, &unmark, false);
                        crate::settings_sync::publish_verified(ui, unmark.clone(), None);
                    },
                    "Remove"
                }
            }
        };
    }
    if !*comparing.read() {
        return rsx! {
            div { class: "verify",
                span { class: "verify-text",
                    strong { "Not verified." }
                    " Anyone can pick a name. Compare a safety code to be sure this is {name}."
                }
                button {
                    class: "btn-ghost verify-action",
                    onclick: move |_| {
                        // Read the account as it is now, so the mark names it (R17).
                        let seen = seen_head;
                        let target = mark_head.clone();
                        if let Some(session) = ui.session.peek().clone() {
                            dioxus::core::spawn_forever(async move {
                                let head = session.handle.account_head(target).await.ok().flatten();
                                let mut seen = seen;
                                seen.set(head);
                            });
                        }
                        comparing.set(true);
                    },
                    "Verify…"
                }
            }
        };
    }
    let rows = rows.read().clone();
    rsx! {
        div { class: "verify comparing",
            p { class: "verify-text",
                "Meet {name} in person or call them, and read these numbers to each other. Their screen shows the same numbers for you."
            }
            div { class: "verify-code mono", aria_label: "Safety code",
                for (i, row) in rows.iter().enumerate() {
                    div { key: "{i}", "{row}" }
                }
            }
            div { class: "modal-actions",
                button { class: "btn-ghost", onclick: move |_| comparing.set(false), "Cancel" }
                button {
                    class: "btn-accent",
                    onclick: move |_| {
                        confirm_verified(ui, mark.clone(), *seen_head.peek());
                        comparing.set(false);
                    },
                    "They match"
                }
            }
            p { class: "verify-hint",
                "If even one digit differs, don't mark them verified: you may be talking to someone else."
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_are_three_lines_of_four_groups_and_symmetric() {
        let a = IdentityId([4; 32]);
        let b = IdentityId([5; 32]);
        let rows = code_rows(&a, &b);
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|r| r.split(' ').count() == 4));
        assert_eq!(rows, code_rows(&b, &a));
    }

    #[test]
    fn names_cannot_carry_a_check_mark() {
        assert_eq!(strip_check_marks("Ana"), "Ana");
        assert_eq!(strip_check_marks("Ana ✓"), "Ana");
        assert_eq!(strip_check_marks("Ana ✔️"), "Ana");
        assert_eq!(strip_check_marks("✅ Ana ☑"), "Ana");
        assert_eq!(strip_check_marks("A√na🗸"), "Ana");
        assert_eq!(strip_check_marks("✓✓"), "Unnamed");
        // A variation selector not after a mark is kept.
        assert_eq!(strip_check_marks("❤\u{FE0F}"), "❤\u{FE0F}");
    }
}
