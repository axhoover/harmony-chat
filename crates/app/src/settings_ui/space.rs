//! A space's settings dialog (the space's right-click menu → Space settings…):
//! overview, channels, emoji, members, this space's notifications, roles and
//! moderation, and leaving. Controls a member's roles do not allow are hidden
//! (`roles_ui::allowed`); the engine of every member is what enforces them.

use dioxus::prelude::*;
use harmony_core_types::{
    ChannelId, Content, EmojiChange, IdentityId, Permissions, ReactionOp, SpaceId,
};

use super::app::SpaceLevelSelect;
use super::index::{Section, SPACE_SECTIONS};
use super::{ctl, Block, Frame, Row, Search, SectionBlock};
use crate::state::{ChannelAction, ChannelPrompt, InvitePrompt, Ui};
use crate::{file_asset, helpers, profile, roles_ui};

/// The open space dialog, if any. Closes itself if the space goes away (left).
#[component]
pub(crate) fn SpaceSettings() -> Element {
    let ui = use_context::<Ui>();
    let query = use_signal(String::new);
    use_context_provider(|| Search { query });
    let open = ui.space_settings.read().clone();
    let listed = open
        .as_ref()
        .is_some_and(|space| ui.spaces.read().contains(space));
    use_effect(use_reactive!(|listed| {
        if !listed {
            ui.space_settings.clone().set(None);
        }
    }));
    let Some(space) = open.filter(|_| listed) else {
        return rsx! {};
    };
    rsx! {
        Frame {
            title: format!("{} settings", helpers::space_label(ui, &space)),
            sections: SPACE_SECTIONS,
            on_close: move |_| ui.space_settings.clone().set(None),
            OverviewSection { space: space.clone() }
            ChannelsSection { space: space.clone() }
            EmojiSection { space: space.clone() }
            MembersSection { space: space.clone() }
            SpaceNotificationsSection { space: space.clone() }
            RolesSection { space: space.clone() }
            super::relay::RelaySection { space: space.clone() }
            LeaveSection { space }
        }
    }
}

/// A person's display name (their profile name, else their short id).
fn name_of(ui: Ui, identity: &IdentityId) -> String {
    ui.profiles
        .read()
        .get(identity)
        .map(|p| p.display_name.clone())
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| profile::short_label(identity))
}

/// Open the invite dialog for `space` (`space_admin::InviteModal`): it lists the
/// space's invites and makes a new one (expiry, use limit, approval) on request. The
/// one place both the space menu and Space settings open invites.
pub(crate) async fn open_invite(ui: Ui, space: SpaceId) {
    ui.invite
        .clone()
        .set(Some(InvitePrompt { space, link: None }));
}

/// A stable list key for a channel.
fn channel_key(id: &ChannelId) -> String {
    id.0.iter().map(|b| format!("{b:02x}")).collect()
}

/// `n` with the right noun form, e.g. "1 member", "3 members".
pub(crate) fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

#[component]
fn OverviewSection(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let members = ui.members.read().get(&space).map_or(0, Vec::len);
    let (channels, emoji) = ui
        .models
        .read()
        .get(&space)
        .map_or((1, 0), |m| (m.channels.len(), m.emoji.len()));
    let online = ui.connections.read().get(&space).copied();
    let epoch = ui.epochs.read().get(&space).copied();
    let connection = match online {
        Some(true) => "Connected to at least one member",
        Some(false) => "No member reachable right now; messages wait until someone is",
        None => "Connecting…",
    };
    let invite_space = space.clone();
    rsx! {
        SectionBlock { section: Section::SpaceOverview,
            Block { id: "space-about",
                dl { class: "space-facts",
                    dt { "Name" }
                    dd { "{helpers::space_label(ui, &space)}" }
                    dt { "Size" }
                    dd {
                        "{count(members, \"member\", \"members\")} · {count(channels, \"channel\", \"channels\")} · {count(emoji, \"custom emoji\", \"custom emoji\")}"
                    }
                    dt { "Network" }
                    dd { "{connection}" }
                }
            }
            Block { id: "space-profile",
                crate::space_admin::SpaceProfileForm { key: "{space.to_hex()}", space: space.clone() }
            }
            Block { id: "space-encryption",
                p { class: "settings-hint",
                    "End-to-end encrypted with MLS and a hybrid post-quantum key exchange. The keys change whenever someone joins or leaves."
                }
                if let Some(epoch) = epoch {
                    p { class: "settings-hint", "Key generation {epoch}." }
                }
            }
            Row { id: "space-invite",
                button {
                    id: ctl("space-invite"),
                    class: "btn-accent",
                    onclick: move |_| {
                        spawn(open_invite(ui, invite_space.clone()));
                    },
                    "Invite people…"
                }
            }
        }
    }
}

#[component]
fn ChannelsSection(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let me = ui.session.read().as_ref().map(|s| s.me.clone());
    let channels: Vec<_> = ui
        .models
        .read()
        .get(&space)
        .map(|m| m.channels.iter().cloned().collect())
        .unwrap_or_default();
    let create_space = space.clone();
    let voice_space = space.clone();
    let can_manage = roles_ui::allowed(ui, &space, Permissions::MANAGE_CHANNELS);
    rsx! {
        SectionBlock { section: Section::SpaceChannels,
            Block { id: "space-channels",
                ul { class: "settings-list",
                    for channel in channels {
                        {
                            let mine = channel.id != ChannelId::GENERAL && can_manage;
                            let by = match &channel.creator {
                                None => "Built in".to_string(),
                                Some(id) if Some(id) == me.as_ref() => "Created by you".to_string(),
                                Some(id) => format!("Created by {}", name_of(ui, id)),
                            };
                            let (rename_space, delete_space) = (space.clone(), space.clone());
                            let (rename_ch, delete_ch) = (channel.clone(), channel.clone());
                            let icon = if channel.kind == harmony_core_types::ChannelKind::Voice {
                                "🔊"
                            } else {
                                "#"
                            };
                            rsx! {
                                li { key: "{channel_key(&channel.id)}", class: "settings-list-item",
                                    div { class: "settings-list-text",
                                        span { class: "settings-list-name", "{icon} {channel.name}" }
                                        span { class: "settings-hint", "{by}" }
                                    }
                                    if mine {
                                        div { class: "settings-list-actions",
                                            button {
                                                class: "btn-ghost",
                                                "aria-label": "Rename #{channel.name}",
                                                onclick: move |_| {
                                                    ui.channel_prompt.clone().set(Some(ChannelPrompt {
                                                        space: rename_space.clone(),
                                                        action: ChannelAction::Rename(rename_ch.id, rename_ch.name.clone()),
                                                    }));
                                                },
                                                "Rename"
                                            }
                                            button {
                                                class: "btn-ghost danger",
                                                "aria-label": "Delete #{channel.name}",
                                                onclick: move |_| {
                                                    ui.channel_prompt.clone().set(Some(ChannelPrompt {
                                                        space: delete_space.clone(),
                                                        action: ChannelAction::Delete(delete_ch.id, delete_ch.name.clone()),
                                                    }));
                                                },
                                                "Delete"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if !can_manage {
                    p { class: "settings-hint", "Creating and changing channels needs the Manage channels permission." }
                }
                button {
                    id: ctl("space-channels"),
                    class: "btn-ghost",
                    disabled: !can_manage,
                    onclick: move |_| {
                        ui.channel_prompt.clone().set(Some(ChannelPrompt {
                            space: create_space.clone(),
                            action: ChannelAction::Create,
                        }));
                    },
                    "＋ Create text channel"
                }
                button {
                    class: "btn-ghost",
                    disabled: !can_manage,
                    onclick: move |_| {
                        ui.channel_prompt.clone().set(Some(ChannelPrompt {
                            space: voice_space.clone(),
                            action: ChannelAction::CreateVoice,
                        }));
                    },
                    "＋ Create voice channel"
                }
            }
        }
    }
}

#[component]
fn EmojiSection(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let me = ui.session.read().as_ref().map(|s| s.me.clone());
    let set: Vec<_> = ui
        .models
        .read()
        .get(&space)
        .map(|m| m.emoji.values().cloned().collect())
        .unwrap_or_default();
    let held = ui.files_held.read().clone();
    let add_space = space.clone();
    rsx! {
        SectionBlock { section: Section::SpaceEmoji,
            Block { id: "space-emoji",
                if set.is_empty() {
                    p { class: "settings-hint", "No custom emoji yet." }
                }
                ul { class: "settings-list emoji-list",
                    for emoji in set {
                        {
                            let mine = me.as_ref() == Some(&emoji.owner);
                            let by = if mine {
                                "Added by you".to_string()
                            } else {
                                format!("Added by {}", name_of(ui, &emoji.owner))
                            };
                            let src = held.contains(&emoji.image.hash).then(|| {
                                file_asset::file_src(&emoji.image.hash, &emoji.image.mime, emoji.image.size)
                            });
                            let remove_space = space.clone();
                            let removed = emoji.clone();
                            rsx! {
                                li { key: "{emoji.name}", class: "settings-list-item",
                                    match src {
                                        Some(src) => rsx! { img { class: "emoji-preview", src: "{src}", alt: ":{emoji.name}:" } },
                                        None => rsx! { span { class: "emoji-preview pending", "aria-hidden": "true", "…" } },
                                    }
                                    div { class: "settings-list-text",
                                        span { class: "settings-list-name mono", ":{emoji.name}:" }
                                        span { class: "settings-hint", "{by}" }
                                    }
                                    if mine {
                                        button {
                                            class: "btn-ghost danger",
                                            "aria-label": "Remove :{emoji.name}:",
                                            onclick: move |_| {
                                                let Some(session) = ui.session.peek().clone() else {
                                                    return;
                                                };
                                                let space = remove_space.clone();
                                                let change = EmojiChange {
                                                    name: removed.name.clone(),
                                                    image: removed.image.clone(),
                                                    op: ReactionOp::Remove,
                                                };
                                                spawn(async move {
                                                    if let Err(e) = session.handle.send_op(space, Content::Emoji(change), None).await {
                                                        tracing::warn!("remove custom emoji failed: {e}");
                                                        helpers::show_notice(ui, "Couldn't remove that emoji.".to_string());
                                                    }
                                                });
                                            },
                                            "Remove"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                button {
                    id: ctl("space-emoji"),
                    class: "btn-ghost",
                    onclick: move |_| {
                        let Some(session) = ui.session.peek().clone() else {
                            return;
                        };
                        let space = add_space.clone();
                        spawn(async move {
                            crate::add_custom_emoji_from_dialog(ui, session.handle.clone(), space).await;
                        });
                    },
                    "＋ Upload emoji"
                }
            }
        }
    }
}

#[component]
fn MembersSection(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let me = ui.session.read().as_ref().map(|s| s.me.clone());
    let members = ui.members.read().get(&space).cloned().unwrap_or_default();
    let presence = ui.presence.read().get(&space).cloned().unwrap_or_default();
    let statuses = ui
        .member_status
        .read()
        .get(&space)
        .cloned()
        .unwrap_or_default();
    // Removing someone needs Remove members (`Permissions::KICK_MEMBERS`) and a
    // higher rank; every member's
    // engine checks the commit, this only hides a button that would be refused.
    let table = roles_ui::role_table(ui, &space);
    let mut confirming = use_signal(|| None::<IdentityId>);
    // (name, id, online?, dot class, dot title, is me)
    let mut rows: Vec<(String, IdentityId, bool, &'static str, &'static str, bool)> = members
        .iter()
        .map(|id| {
            let is_me = me.as_ref() == Some(id);
            let online = if is_me {
                Some(true)
            } else {
                presence.get(id).copied()
            };
            let state = if is_me {
                Some(ui.settings.read().status_state)
            } else {
                statuses.get(id).map(|v| v.state)
            };
            let (class, title) = helpers::member_dot(online, state);
            (
                name_of(ui, id),
                id.clone(),
                online == Some(true),
                class,
                title,
                is_me,
            )
        })
        .collect();
    // Online first, then by name.
    rows.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
    });
    rsx! {
        SectionBlock { section: Section::SpaceMembers,
            Block { id: "space-members",
                p { class: "settings-hint", "{count(rows.len(), \"member\", \"members\")}" }
                ul { class: "settings-list",
                    for (name , id , _ , dot , status , is_me) in rows {
                        {
                            let removable = !is_me
                                && me.as_ref().is_some_and(|me| table.may_remove(me, &id));
                            let asking = confirming.read().as_ref() == Some(&id);
                            let (card_id, ask_id, remove_id) = (id.clone(), id.clone(), id.clone());
                            let remove_space = space.clone();
                            let remove_name = name.clone();
                            rsx! {
                                li { key: "{profile::identity_hex(&id)}", class: "settings-list-item",
                                    div { class: "settings-list-text",
                                        button {
                                            class: "link-button settings-list-name",
                                            onclick: move |_| helpers::open_profile_card(ui, card_id.clone()),
                                            "{name}"
                                        }
                                        span { class: "settings-hint",
                                            if is_me { "You · {status}" } else { "{status}" }
                                        }
                                    }
                                    if removable && !asking {
                                        div { class: "settings-list-actions",
                                            button {
                                                class: "btn-ghost danger",
                                                "aria-label": "Remove {name} from this space",
                                                onclick: move |_| confirming.set(Some(ask_id.clone())),
                                                "Remove"
                                            }
                                        }
                                    }
                                    if removable && asking {
                                        div { class: "settings-list-actions",
                                            span { class: "settings-hint", "They can come back with an invite. They stay in any private channel they are in until removed there too." }
                                            button {
                                                class: "btn-ghost",
                                                onclick: move |_| confirming.set(None),
                                                "Cancel"
                                            }
                                            button {
                                                class: "btn-danger",
                                                "aria-label": "Confirm removing {name}",
                                                onclick: move |_| {
                                                    confirming.set(None);
                                                    remove_member(ui, remove_space.clone(), remove_id.clone(), remove_name.clone());
                                                },
                                                "Remove from space"
                                            }
                                        }
                                    }
                                    span { class: "{dot}", title: "{status}", "aria-hidden": "true" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Remove `identity` (every device of that account) from `space`. The runner makes
/// the removal commit; every member checks that we were allowed to.
fn remove_member(ui: Ui, space: SpaceId, identity: IdentityId, name: String) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    // Not a task of this dialog's scope: closing the dialog must not cancel it.
    dioxus::core::spawn_forever(async move {
        match session.handle.remove_member(space, identity).await {
            Ok(()) => helpers::show_notice(ui, format!("Removed {name} from the space.")),
            Err(e) => helpers::show_notice(ui, format!("Couldn't remove {name}: {e}")),
        }
    });
}

#[component]
fn SpaceNotificationsSection(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    rsx! {
        SectionBlock { section: Section::SpaceNotifications,
            Row { id: "space-notify",
                SpaceLevelSelect {
                    space: space.to_hex(),
                    name: helpers::space_label(ui, &space),
                    id: ctl("space-notify"),
                }
            }
        }
    }
}

#[component]
fn RolesSection(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let table = roles_ui::role_table(ui, &space);
    let owner = table.owner.as_ref().map_or_else(
        || "nobody (every member may do everything)".to_string(),
        |id| name_of(ui, id),
    );
    let manages = roles_ui::allowed(ui, &space, Permissions::MANAGE_ROLES);
    let open_space = space.clone();
    rsx! {
        SectionBlock { section: Section::SpaceRoles,
            Block { id: "space-roles",
                p { class: "settings-hint",
                    "Owner: {owner} · {count(table.roles.len(), \"role\", \"roles\")}"
                }
                button {
                    id: ctl("space-roles"),
                    class: "btn-ghost",
                    // The Roles dialog replaces this one (one dialog at a time).
                    onclick: move |_| {
                        ui.space_settings.clone().set(None);
                        ui.roles_modal.clone().set(Some(open_space.clone()));
                    },
                    if manages { "Manage roles…" } else { "View roles…" }
                }
                ul { class: "planned-list",
                    li { "Planned: time out or ban a member" }
                    li { "Planned: space icon and rules" }
                }
            }
        }
    }
}

#[component]
fn LeaveSection(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    rsx! {
        SectionBlock { section: Section::SpaceLeave,
            Row { id: "space-leave",
                button {
                    id: ctl("space-leave"),
                    class: "btn-danger",
                    // The confirmation dialog does the leaving; this dialog closes
                    // itself once the space is gone.
                    onclick: move |_| ui.leave_confirm.clone().set(Some(space.clone())),
                    "Leave space…"
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_pick_the_noun_form() {
        assert_eq!(count(1, "member", "members"), "1 member");
        assert_eq!(count(0, "member", "members"), "0 members");
        assert_eq!(count(3, "channel", "channels"), "3 channels");
    }
}
