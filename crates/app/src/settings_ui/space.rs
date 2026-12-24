//! A space's settings dialog (the space's right-click menu → Space settings…),
//! laid out like a Discord server's: overview, roles, members, invites, channels,
//! emoji, this space's notifications, and a danger zone (transfer ownership,
//! delete the space, leave). Controls a member's roles do not allow are hidden or
//! disabled (`roles_ui::allowed`); the engine of every member is what enforces
//! them.
//!
//! Every change here is a commit or a logged op, so it reaches members who are
//! offline when they next connect: nothing needs the other person online.

use dioxus::prelude::*;
use harmony_core_types::{
    ChannelId, Content, EmojiChange, IdentityId, Permissions, ReactionOp, RolesEdit, SpaceId,
};

use super::app::SpaceLevelSelect;
use super::index::{Section, SPACE_SECTIONS};
use super::{ctl, Block, Frame, Row, Search, SectionBlock};
use crate::icons::{Icon, IconName};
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
            RolesSection { space: space.clone() }
            MembersSection { space: space.clone() }
            InvitesSection { space: space.clone() }
            ChannelsSection { space: space.clone() }
            EmojiSection { space: space.clone() }
            SpaceNotificationsSection { space: space.clone() }
            super::relay::RelaySection { space: space.clone() }
            DangerSection { space }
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
            Row { id: "space-icon",
                crate::space_admin::SpaceIconPicker { key: "{space.to_hex()}", space: space.clone() }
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
        }
    }
}

#[component]
fn InvitesSection(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let can_invite = roles_ui::allowed(ui, &space, Permissions::CREATE_INVITES);
    let invites = ui
        .contexts
        .read()
        .get(&space)
        .map(|c| c.invites.clone())
        .unwrap_or_default();
    let now = crate::screen::now_ms();
    let invite_space = space.clone();
    rsx! {
        SectionBlock { section: Section::SpaceInvites,
            Row { id: "space-invite",
                button {
                    id: ctl("space-invite"),
                    class: "btn-accent",
                    disabled: !can_invite,
                    title: if can_invite { "" } else { "Needs the Create invites permission" },
                    onclick: move |_| {
                        spawn(open_invite(ui, invite_space.clone()));
                    },
                    "Create invite link…"
                }
            }
            Block { id: "space-invite-list",
                crate::space_admin::JoinRequests { space: space.clone() }
                if invites.is_empty() {
                    p { class: "settings-hint", "No active invites." }
                } else {
                    ul { class: "invite-list",
                        for entry in invites {
                            crate::space_admin::InviteRow {
                                key: "{crate::space_admin::hex(&entry.key.0)}",
                                space: space.clone(),
                                entry: entry.clone(),
                                now,
                            }
                        }
                    }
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
                                IconName::Volume
                            } else {
                                IconName::Hash
                            };
                            rsx! {
                                li { key: "{channel_key(&channel.id)}", class: "settings-list-item",
                                    div { class: "settings-list-text",
                                        span { class: "settings-list-name",
                                            Icon { name: icon, size: 16 }
                                            "{channel.name}"
                                        }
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
                    Icon { name: IconName::Plus, size: 16 }
                    "Create text channel"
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
                    Icon { name: IconName::Plus, size: 16 }
                    "Create voice channel"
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
                    Icon { name: IconName::Plus, size: 16 }
                    "Upload emoji"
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
    let i_own = me.as_ref().is_some_and(|me| table.is_owner(me));
    let mut confirming = use_signal(|| None::<IdentityId>);
    let mut handing = use_signal(|| None::<IdentityId>);
    let mut banning = use_signal(|| None::<IdentityId>);
    // Banning needs Ban members and a higher rank; lifting a ban needs Ban members.
    let may_unban = me.as_ref().is_some_and(|me| {
        table.owner.is_none()
            || table
                .permissions_of(me)
                .contains(harmony_core_types::Permissions::BAN_MEMBERS)
    });
    let context = ui.contexts.read().get(&space).cloned().unwrap_or_default();
    let bans: Vec<(String, IdentityId, String)> = context
        .banned
        .iter()
        .map(|ban| {
            (
                name_of(ui, &ban.account),
                ban.account.clone(),
                name_of(ui, &ban.by),
            )
        })
        .collect();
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
                            let bannable = !is_me
                                && me.as_ref().is_some_and(|me| table.may_ban(me, &id));
                            let asking = confirming.read().as_ref() == Some(&id);
                            let asking_ban = banning.read().as_ref() == Some(&id);
                            let (ban_ask_id, ban_id, ban_space, ban_name) =
                                (id.clone(), id.clone(), space.clone(), name.clone());
                            let (card_id, ask_id, remove_id) = (id.clone(), id.clone(), id.clone());
                            let remove_space = space.clone();
                            let remove_name = name.clone();
                            let is_owner = table.is_owner(&id);
                            let role_names: Vec<String> = table
                                .roles_of(&id)
                                .iter()
                                .filter_map(|r| table.role(*r).map(|r| r.name.clone()))
                                .collect();
                            let name_color = roles_ui::member_color(&table, &id)
                                .unwrap_or_else(|| "var(--text)".to_string());
                            let can_hand = i_own && !is_me;
                            let offering = handing.read().as_ref() == Some(&id);
                            let (hand_id, give_id, give_space, give_name) =
                                (id.clone(), id.clone(), space.clone(), name.clone());
                            rsx! {
                                li { key: "{profile::identity_hex(&id)}", class: "settings-list-item",
                                    div { class: "settings-list-text",
                                        span { class: "settings-list-name",
                                            button {
                                                class: "link-button",
                                                style: "color:{name_color}",
                                                onclick: move |_| helpers::open_profile_card(ui, card_id.clone()),
                                                "{name}"
                                            }
                                            if is_owner {
                                                span { class: "role-owner", title: "Owns this space", "Owner" }
                                            }
                                        }
                                        span { class: "settings-hint",
                                            if is_me { "You · {status}" } else { "{status}" }
                                            if !role_names.is_empty() {
                                                " · {role_names.join(\", \")}"
                                            }
                                        }
                                    }
                                    if can_hand && offering {
                                        div { class: "settings-list-actions",
                                            span { class: "settings-hint",
                                                "{give_name} becomes the owner, now or when they next connect. You can't undo this yourself."
                                            }
                                            button {
                                                class: "btn-ghost",
                                                onclick: move |_| handing.set(None),
                                                "Cancel"
                                            }
                                            button {
                                                class: "btn-danger",
                                                "aria-label": "Confirm making {give_name} the owner",
                                                onclick: move |_| {
                                                    handing.set(None);
                                                    transfer_ownership(ui, give_space.clone(), give_id.clone(), give_name.clone());
                                                },
                                                "Make owner"
                                            }
                                        }
                                    }
                                    if (removable || bannable) && !asking && !offering && !asking_ban {
                                        div { class: "settings-list-actions",
                                            if can_hand {
                                                button {
                                                    class: "btn-ghost",
                                                    "aria-label": "Make {name} the owner of this space",
                                                    onclick: move |_| {
                                                        confirming.set(None);
                                                        handing.set(Some(hand_id.clone()));
                                                    },
                                                    "Make owner"
                                                }
                                            }
                                            if removable {
                                                button {
                                                    class: "btn-ghost danger",
                                                    "aria-label": "Remove {name} from this space",
                                                    onclick: move |_| {
                                                        handing.set(None);
                                                        banning.set(None);
                                                        confirming.set(Some(ask_id.clone()));
                                                    },
                                                    "Remove"
                                                }
                                            }
                                            if bannable {
                                                button {
                                                    class: "btn-ghost danger",
                                                    "aria-label": "Ban {name} from this space",
                                                    onclick: move |_| {
                                                        handing.set(None);
                                                        confirming.set(None);
                                                        banning.set(Some(ban_ask_id.clone()));
                                                    },
                                                    "Ban"
                                                }
                                            }
                                        }
                                    }
                                    if bannable && asking_ban {
                                        div { class: "settings-list-actions",
                                            span { class: "settings-hint",
                                                "{ban_name} is removed now and can't rejoin, even with an invite, until someone lifts the ban. Private channels have their own bans."
                                            }
                                            button {
                                                class: "btn-ghost",
                                                onclick: move |_| banning.set(None),
                                                "Cancel"
                                            }
                                            button {
                                                class: "btn-danger",
                                                "aria-label": "Confirm banning {ban_name}",
                                                onclick: move |_| {
                                                    banning.set(None);
                                                    ban_member(ui, ban_space.clone(), ban_id.clone(), ban_name.clone());
                                                },
                                                "Ban from space"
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
            Block { id: "space-bans",
                if bans.is_empty() {
                    p { class: "settings-hint", "Nobody is banned." }
                } else {
                    ul { class: "settings-list",
                        for (name , id , by) in bans {
                            {
                                let (unban_id, unban_space, unban_name) =
                                    (id.clone(), space.clone(), name.clone());
                                rsx! {
                                    li { key: "{profile::identity_hex(&id)}", class: "settings-list-item",
                                        div { class: "settings-list-text",
                                            span { class: "settings-list-name", "{name}" }
                                            span { class: "settings-hint", "Banned by {by}" }
                                        }
                                        if may_unban {
                                            div { class: "settings-list-actions",
                                                button {
                                                    class: "btn-ghost",
                                                    "aria-label": "Lift the ban on {name}",
                                                    onclick: move |_| unban_member(ui, unban_space.clone(), unban_id.clone(), unban_name.clone()),
                                                    "Unban"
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
    }
}

/// Ban `identity` from `space`: one commit that lists the account as banned and
/// removes its devices; every member checks we were allowed to.
fn ban_member(ui: Ui, space: SpaceId, identity: IdentityId, name: String) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    let ban = harmony_core_types::BanEntry {
        account: identity,
        by: session.me.clone(),
        at_ms: crate::screen::now_ms(),
    };
    // Not a task of this dialog's scope: closing the dialog must not cancel it.
    dioxus::core::spawn_forever(async move {
        let edit = harmony_core_types::ContextEdit::Ban(ban);
        match session.handle.edit_space_context(space, edit).await {
            Ok(()) => helpers::show_notice(ui, format!("Banned {name} from the space.")),
            Err(e) => helpers::show_notice(ui, format!("Couldn't ban {name}: {e}")),
        }
    });
}

/// Lift the ban on `identity` in `space` (they can then join with a new invite).
fn unban_member(ui: Ui, space: SpaceId, identity: IdentityId, name: String) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    dioxus::core::spawn_forever(async move {
        let edit = harmony_core_types::ContextEdit::Unban(identity);
        match session.handle.edit_space_context(space, edit).await {
            Ok(()) => helpers::show_notice(
                ui,
                format!("Lifted the ban on {name}. They need a new invite to come back."),
            ),
            Err(e) => helpers::show_notice(ui, format!("Couldn't lift the ban on {name}: {e}")),
        }
    });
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

/// Make `to` the owner of `space`: a roles commit every member applies, now or
/// whenever they next connect, so `to` need not be online.
fn transfer_ownership(ui: Ui, space: SpaceId, to: IdentityId, name: String) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    // Not a task of this dialog's scope: closing the dialog must not cancel it.
    dioxus::core::spawn_forever(async move {
        let edit = harmony_core_types::ContextEdit::Roles(RolesEdit::TransferOwnership { to });
        match session.handle.edit_space_context(space, edit).await {
            Ok(()) => helpers::show_notice(
                ui,
                format!("{name} is the owner now. They'll see it when they next connect."),
            ),
            Err(e) => helpers::show_notice(ui, format!("Couldn't hand the space over: {e}")),
        }
    });
}

/// Delete `space` for everyone (owner only).
fn delete_space(ui: Ui, space: SpaceId) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    dioxus::core::spawn_forever(async move {
        if let Err(e) = session.handle.delete_space(space).await {
            helpers::show_notice(ui, format!("Couldn't delete the space: {e}"));
        }
        // On success the space leaves the interface once the deletion lands
        // (`EngineEvent::SpaceDeleted`), which also closes this dialog.
    });
}

/// Whether `typed` names `name` closely enough to confirm deleting it: the same
/// text, ignoring surrounding spaces and letter case.
pub(crate) fn confirms_name(typed: &str, name: &str) -> bool {
    let typed = typed.trim();
    !typed.is_empty() && typed.to_lowercase() == name.trim().to_lowercase()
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
        || "Nobody (every member may do everything)".to_string(),
        |id| name_of(ui, id),
    );
    rsx! {
        SectionBlock { section: Section::SpaceRoles,
            Row { id: "space-owner",
                span { id: ctl("space-owner"), class: "settings-value", "{owner}" }
            }
            Block { id: "space-roles",
                roles_ui::RolesEditor { space }
            }
        }
    }
}

/// Transfer ownership, delete the space, leave it: the actions that cannot be
/// undone, last and in red, each behind a confirmation.
#[component]
fn DangerSection(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let me = ui.session.read().as_ref().map(|s| s.me.clone());
    let table = roles_ui::role_table(ui, &space);
    let i_own = me.as_ref().is_some_and(|me| table.is_owner(me));
    let members = ui.members.read().get(&space).cloned().unwrap_or_default();
    let mut others: Vec<(String, IdentityId)> = members
        .iter()
        .filter(|id| Some(*id) != me.as_ref())
        .map(|id| (name_of(ui, id), id.clone()))
        .collect();
    others.sort_by_key(|(name, _)| name.to_lowercase());
    let owner_name = table
        .owner
        .as_ref()
        .map_or_else(|| "the owner".to_string(), |id| name_of(ui, id));
    let space_name = helpers::space_label(ui, &space);

    let mut heir = use_signal(|| None::<IdentityId>);
    let mut confirm_transfer = use_signal(|| false);
    let mut confirm_delete = use_signal(|| false);
    let mut typed = use_signal(String::new);
    // The picked heir must still be a member.
    let picked = heir().filter(|id| others.iter().any(|(_, o)| o == id));
    let picked_name = picked
        .as_ref()
        .map(|id| name_of(ui, id))
        .unwrap_or_default();
    let named = confirms_name(&typed(), &space_name);
    let must_hand_over = i_own && !others.is_empty();

    let (transfer_space, delete_space_id, leave_space) =
        (space.clone(), space.clone(), space.clone());
    rsx! {
        SectionBlock { section: Section::SpaceDanger,
            Row { id: "space-transfer",
                if !i_own {
                    span { class: "settings-hint", "Only the owner, {owner_name}, can do this." }
                } else if others.is_empty() {
                    span { class: "settings-hint", "Invite someone first: there is nobody to hand the space to." }
                } else if confirm_transfer() && picked.is_some() {
                    div { class: "danger-confirm",
                        span { class: "settings-hint",
                            "Make {picked_name} the owner of {space_name}? If they are offline, it takes effect for them when they next connect."
                        }
                        button { class: "btn-ghost", onclick: move |_| confirm_transfer.set(false), "Cancel" }
                        button {
                            class: "btn-danger",
                            onclick: move |_| {
                                if let Some(to) = heir() {
                                    confirm_transfer.set(false);
                                    heir.set(None);
                                    transfer_ownership(ui, transfer_space.clone(), to.clone(), name_of(ui, &to));
                                }
                            },
                            "Transfer ownership"
                        }
                    }
                } else {
                    div { class: "danger-confirm",
                        select {
                            id: ctl("space-transfer"),
                            "aria-label": "New owner",
                            onchange: move |e| {
                                heir.set(crate::profile::identity_from_hex(&e.value()));
                            },
                            option { value: "", selected: picked.is_none(), "Choose a member…" }
                            for (name , id) in others.iter() {
                                option {
                                    value: "{crate::profile::identity_hex(id)}",
                                    selected: picked.as_ref() == Some(id),
                                    "{name}"
                                }
                            }
                        }
                        button {
                            class: "btn-ghost danger",
                            disabled: picked.is_none(),
                            onclick: move |_| confirm_transfer.set(true),
                            "Transfer…"
                        }
                    }
                }
            }
            Row { id: "space-delete",
                if !i_own {
                    span { class: "settings-hint", "Only the owner, {owner_name}, can do this." }
                } else if confirm_delete() {
                    div { class: "danger-confirm",
                        label { class: "settings-hint", r#for: ctl("space-delete"),
                            "Type the space's name, {space_name}, to delete it for everyone."
                        }
                        input {
                            id: ctl("space-delete"),
                            r#type: "text",
                            autocomplete: "off",
                            value: "{typed}",
                            oninput: move |e| typed.set(e.value()),
                        }
                        button {
                            class: "btn-ghost",
                            onclick: move |_| {
                                confirm_delete.set(false);
                                typed.set(String::new());
                            },
                            "Cancel"
                        }
                        button {
                            class: "btn-danger",
                            disabled: !named,
                            onclick: move |_| {
                                confirm_delete.set(false);
                                typed.set(String::new());
                                delete_space(ui, delete_space_id.clone());
                            },
                            "Delete for everyone"
                        }
                    }
                } else {
                    button {
                        id: ctl("space-delete"),
                        class: "btn-danger",
                        onclick: move |_| confirm_delete.set(true),
                        "Delete space…"
                    }
                }
            }
            Row { id: "space-leave",
                if must_hand_over {
                    span { class: "settings-hint",
                        "You own this space. Transfer ownership or delete the space first."
                    }
                } else {
                    button {
                        id: ctl("space-leave"),
                        class: "btn-danger",
                        // The confirmation dialog does the leaving; this dialog closes
                        // itself once the space is gone.
                        onclick: move |_| ui.leave_confirm.clone().set(Some(leave_space.clone())),
                        "Leave space…"
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deleting_needs_the_space_name_typed() {
        assert!(confirms_name("Book club", "Book club"));
        assert!(confirms_name("  book CLUB ", "Book club"));
        assert!(!confirms_name("", ""));
        assert!(!confirms_name("Book", "Book club"));
        assert!(!confirms_name("Book club!", "Book club"));
    }

    #[test]
    fn counts_pick_the_noun_form() {
        assert_eq!(count(1, "member", "members"), "1 member");
        assert_eq!(count(0, "member", "members"), "0 members");
        assert_eq!(count(3, "channel", "channels"), "3 channels");
    }
}
