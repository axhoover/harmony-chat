//! What the main window shows before there is a conversation to show (redesign R4):
//! a first-run guide when the person has no spaces yet, and a pointer to the rail
//! when they have spaces but none is open. Empty screens are an onboarding surface:
//! they should say what will appear and offer the action that fills them (NN/g,
//! "Designing Empty States in Complex Applications").

use dioxus::prelude::*;

use crate::state::{Modal, Ui};
use harmony_core_types::SpaceId;

/// The home screen when no space is open.
#[component]
pub(crate) fn Home() -> Element {
    let ui = use_context::<Ui>();
    let name = ui
        .session
        .read()
        .as_ref()
        .map(|s| s.username.clone())
        .unwrap_or_default();
    let has_spaces = !ui.spaces.read().is_empty();
    if has_spaces {
        return rsx! {
            div { class: "home",
                div { class: "home-card",
                    PendingJoins {}
                    h2 { class: "home-title", "Direct messages" }
                    p { class: "home-text",
                        "Pick a conversation beside the rail, or message anyone you share a space with. Choose a space on the left to open its channels."
                    }
                    div { class: "home-actions",
                        button {
                            class: "btn-accent",
                            onclick: move |_| ui.modal.clone().set(Modal::NewMessage),
                            "New message"
                        }
                        button {
                            class: "btn-ghost",
                            onclick: move |_| ui.modal.clone().set(Modal::AddSpace),
                            "Create or join another space"
                        }
                    }
                }
            }
        };
    }
    rsx! {
        div { class: "home",
            div { class: "home-card",
                h2 { class: "home-title", "Welcome to Harmony, {name}" }
                PendingJoins {}
                p { class: "home-text",
                    "There is no server. Your spaces live on your devices and on the devices of the people you share them with."
                }
                ol { class: "home-steps",
                    li { class: "home-step done",
                        span { class: "home-step-mark", aria_hidden: "true", crate::icons::Icon { name: crate::icons::IconName::Check, size: 14 } }
                        span { class: "home-step-text",
                            strong { "Your account is ready" }
                            span { "Keep your recovery phrase somewhere safe. It is the only way back in if you lose every device." }
                        }
                    }
                    li { class: "home-step",
                        span { class: "home-step-mark", aria_hidden: "true", "2" }
                        span { class: "home-step-text",
                            strong { "Create a space, or join one" }
                            span { "A space is a group with its own channels and calls. Paste an invite link from a friend, or start your own and invite them." }
                        }
                        button {
                            class: "btn-accent",
                            onclick: move |_| ui.modal.clone().set(Modal::AddSpace),
                            "Get started"
                        }
                    }
                    li { class: "home-step",
                        span { class: "home-step-mark", aria_hidden: "true", "3" }
                        span { class: "home-step-text",
                            strong { "Add your other devices" }
                            span { "Link a laptop or another computer so your spaces and history follow you. You can do this later in Settings." }
                        }
                        button {
                            class: "btn-ghost",
                            onclick: move |_| ui.show_settings.clone().set(true),
                            "Open Settings"
                        }
                    }
                }
            }
        }
    }
}

/// Joins that are waiting for a member of the space to come online and admit us
/// (DEFERRED.md #8). The join keeps going in the background, across restarts, so
/// the list says so and offers a way to give up.
#[component]
fn PendingJoins() -> Element {
    let ui = use_context::<Ui>();
    let joining = ui.joining.read().clone();
    if joining.is_empty() {
        return rsx! {};
    }
    rsx! {
        section { class: "home-joining", aria_label: "Waiting to join",
            h3 { class: "home-joining-title", "Waiting to join" }
            p { class: "home-text",
                "Someone already in the space has to let you in. If your invite included the space's relay, they can do that while you are offline; otherwise you both need to be online at the same time. This keeps trying in the background, even after you restart."
            }
            ul { class: "home-joining-list",
                for space in joining.iter() {
                    li { key: "{space.to_hex()}", class: "home-joining-row",
                        span { class: "home-joining-name", "{crate::space_label(ui, space)}" }
                        if let Some(status) = ui.join_status.read().get(space).cloned() {
                            span { class: "home-joining-status", "{status}" }
                        }
                        button {
                            class: "btn-ghost",
                            aria_label: "Cancel joining {crate::space_label(ui, space)}",
                            onclick: {
                                let space = space.clone();
                                move |_| cancel_join(ui, space.clone())
                            },
                            "Cancel"
                        }
                    }
                }
            }
        }
    }
}

/// Give up on a pending join. The runner drops the stored join and reports the
/// change back, which removes the row.
fn cancel_join(ui: Ui, space: SpaceId) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    spawn(async move {
        if let Err(e) = session.handle.leave_space(space.clone()).await {
            tracing::warn!(?space, "could not cancel join: {e}");
        }
    });
}
