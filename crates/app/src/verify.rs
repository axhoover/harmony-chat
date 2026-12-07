//! Verify a person (redesign R11): two people compare a 60-digit safety code, in
//! person or on a call, and mark each other verified. The code is derived from the
//! two account ids in `harmony_account::safety_code`, so it proves both sides hold
//! the same pair of accounts; a display name alone proves nothing. The mark is a
//! local preference (`Settings.verified`), shown as a check in the members list and
//! on the profile card, and dropped when the account's history forks.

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

/// Mark `identity` verified or not, and save.
pub(crate) fn set_verified(mut ui: Ui, identity: &IdentityId, verified: bool) {
    let key = identity_hex(identity);
    let mut next = ui.settings.peek().clone();
    let changed = if verified {
        next.verified.insert(key)
    } else {
        next.verified.remove(&key)
    };
    if changed {
        ui.settings.set(next);
        persist_settings(ui);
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
    let Some(me) = ui.session.read().as_ref().map(|s| s.me.clone()) else {
        return rsx! {};
    };
    if me == identity {
        return rsx! {};
    }
    let verified = is_verified(ui, &identity);
    let mark = identity.clone();
    let unmark = identity.clone();

    if verified {
        return rsx! {
            div { class: "verify verified",
                span { class: "verify-badge", aria_hidden: "true", "✓" }
                span { class: "verify-text",
                    strong { "Verified" }
                    " You compared safety codes with {name}."
                }
                button {
                    class: "btn-ghost verify-action",
                    onclick: move |_| set_verified(ui, &unmark, false),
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
                    onclick: move |_| comparing.set(true),
                    "Verify…"
                }
            }
        };
    }
    let rows = code_rows(&me, &identity);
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
                        set_verified(ui, &mark, true);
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
}
