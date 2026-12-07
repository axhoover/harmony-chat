//! What the main window shows before there is a conversation to show (redesign R4):
//! a first-run guide when the person has no spaces yet, and a pointer to the rail
//! when they have spaces but none is open. Empty screens are an onboarding surface:
//! they should say what will appear and offer the action that fills them (NN/g,
//! "Designing Empty States in Complex Applications").

use dioxus::prelude::*;

use crate::state::{Modal, Ui};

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
                    h2 { class: "home-title", "Pick a space" }
                    p { class: "home-text", "Choose a space on the left to open its channels." }
                    button {
                        class: "btn-ghost",
                        onclick: move |_| ui.modal.clone().set(Modal::AddSpace),
                        "Create or join another space"
                    }
                }
            }
        };
    }
    rsx! {
        div { class: "home",
            div { class: "home-card",
                h2 { class: "home-title", "Welcome to Harmony, {name}" }
                p { class: "home-text",
                    "There is no server. Your spaces live on your devices and on the devices of the people you share them with."
                }
                ol { class: "home-steps",
                    li { class: "home-step done",
                        span { class: "home-step-mark", aria_hidden: "true", "✓" }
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
