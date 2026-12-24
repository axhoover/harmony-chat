//! Roles and permissions in the interface: the Roles dialog (create, edit, rank,
//! delete roles; what everyone may do; who holds which role; ownership) and the
//! small helpers the rest of the app uses to ask "may I?" and "what colour?".
//!
//! The app decides NOTHING here. It reads the space's role table from the agreed
//! context (`Ui::contexts`) and asks the runner to commit a
//! `ContextEdit::Roles(..)`; the engine (ours and every other member's) checks the
//! change. The checks below only decide which controls to show or disable.

use dioxus::prelude::*;
use harmony_core_types::{
    ContextEdit, IdentityId, Permissions, Role, RoleId, RoleTable, RolesEdit, SpaceId, MAX_ROLES,
    MAX_ROLE_NAME_CHARS,
};

use crate::helpers::{show_notice, space_label};
use crate::state::Ui;
use crate::{a11y, profile};

/// `space`'s role table as of the last context we saw. A space whose context has
/// not arrived yet has the empty table; one whose roles this build cannot read is
/// sealed (nobody may do anything that needs a permission).
pub(crate) fn role_table(ui: Ui, space: &SpaceId) -> RoleTable {
    match ui.contexts.read().get(space) {
        Some(context) => {
            harmony_engine::decode_roles(&context.roles).unwrap_or_else(|_| RoleTable::sealed())
        }
        None => RoleTable::default(),
    }
}

/// What WE may do in `space` (everything, before a session exists: nothing is
/// shown then anyway).
pub(crate) fn my_permissions(ui: Ui, space: &SpaceId) -> Permissions {
    match ui.session.read().as_ref() {
        Some(session) => role_table(ui, space).permissions_of(&session.me),
        None => Permissions::NONE,
    }
}

/// Whether we hold every permission in `needed` in `space`.
pub(crate) fn allowed(ui: Ui, space: &SpaceId, needed: Permissions) -> bool {
    my_permissions(ui, space).contains(needed)
}

/// `#rrggbb` for a role colour.
pub(crate) fn color_hex(color: [u8; 3]) -> String {
    format!("#{:02x}{:02x}{:02x}", color[0], color[1], color[2])
}

/// A role colour from `#rrggbb` (what a colour input yields); `None` if malformed.
pub(crate) fn parse_hex(hex: &str) -> Option<[u8; 3]> {
    let digits = hex.strip_prefix('#')?;
    if digits.len() != 6 || !digits.is_ascii() {
        return None;
    }
    let byte = |i: usize| u8::from_str_radix(&digits[i..i + 2], 16).ok();
    Some([byte(0)?, byte(2)?, byte(4)?])
}

/// The colour to show `account`'s name in, if a role of theirs has one.
pub(crate) fn member_color(table: &RoleTable, account: &IdentityId) -> Option<String> {
    table.color_of(account).map(color_hex)
}

/// A permission's title and one-line explanation, by its stable name.
pub(crate) fn permission_text(name: &str) -> (&'static str, &'static str) {
    match name {
        "administrator" => (
            "Administrator",
            "Every permission, now and in future. Give this out with care.",
        ),
        "manage_space" => (
            "Manage space",
            "Change the space's name, description and tags.",
        ),
        "manage_roles" => (
            "Manage roles",
            "Create, edit and hand out roles below their own highest role.",
        ),
        "manage_channels" => ("Manage channels", "Create, rename and delete channels."),
        "manage_invites" => ("Manage invites", "Revoke anyone's invite links."),
        "admit_members" => (
            "Approve join requests",
            "Approve or decline people who ask to join.",
        ),
        "kick_members" => (
            "Remove members",
            "Remove lower-ranked members from the space. They can rejoin with an invite.",
        ),
        "ban_members" => (
            "Ban members",
            "Ban lower-ranked members (they can't rejoin until unbanned) and lift bans.",
        ),
        "manage_messages" => (
            "Manage messages",
            "Remove lower-ranked members' messages, and pin messages.",
        ),
        "send_messages" => ("Send messages", "Post and edit messages."),
        "send_direct_messages" => (
            "Send message requests",
            "Ask other members of this space to start a direct conversation.",
        ),
        "add_reactions" => ("Add reactions", "React to messages."),
        "attach_files" => ("Attach files", "Attach files and images to messages."),
        "add_emoji" => ("Add emoji", "Add custom emoji to the space."),
        "create_invites" => ("Create invites", "Create invite links."),
        "join_calls" => ("Join calls", "Join calls in the space's voice channels."),
        _ => ("Unknown permission", ""),
    }
}

/// Whether a member at `rank` holding `mine` may change the role at `index`
/// (mirrors `RoleTable::authorize_change`; the engine has the final word).
pub(crate) fn can_manage_index(
    is_owner: bool,
    mine: Permissions,
    rank: usize,
    index: usize,
) -> bool {
    is_owner || (mine.contains(Permissions::MANAGE_ROLES) && rank <= index)
}

/// Ask the runner to commit one roles edit; a refusal shows as a notice.
pub(crate) fn commit(ui: Ui, space: SpaceId, edit: RolesEdit) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    spawn(async move {
        if let Err(e) = session
            .handle
            .edit_space_context(space, ContextEdit::Roles(edit))
            .await
        {
            tracing::warn!("roles edit failed: {e}");
            show_notice(ui, format!("Couldn't change roles: {e}"));
        }
    });
}

/// A member's display name, as the members sidebar shows it.
pub(crate) fn display_name(ui: Ui, identity: &IdentityId) -> String {
    if let Some(session) = ui.session.read().as_ref() {
        if &session.me == identity {
            let settings = ui.settings.read();
            let name = settings.display_name.trim();
            return if name.is_empty() {
                session.username.clone()
            } else {
                name.to_string()
            };
        }
    }
    match ui.profiles.read().get(identity) {
        Some(p) => p.display_name.clone(),
        None => profile::short_label(identity),
    }
}

/// What the Roles dialog is showing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Pane {
    Members,
    Everyone,
    Role(RoleId),
}

/// The Roles dialog of the space in `Ui::roles_modal`.
#[component]
pub(crate) fn RolesModal() -> Element {
    let ui = use_context::<Ui>();
    let Some(space) = ui.roles_modal.read().clone() else {
        return rsx! {};
    };
    let close = move |_| ui.roles_modal.clone().set(None);
    rsx! {
        div { class: "modal-scrim", onclick: close,
            div {
                class: "modal roles-modal",
                id: "roles-modal",
                role: "dialog",
                "aria-modal": "true",
                "aria-label": "Roles",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if a11y::is_escape(&e) {
                        ui.roles_modal.clone().set(None);
                    }
                },
                a11y::FocusScope { id: "roles-modal", kind: a11y::ScopeKind::Dialog }
                div { class: "roles-head",
                    h3 { "Roles — {space_label(ui, &space)}" }
                    button { class: "btn-ghost", onclick: close, "Close" }
                }
                RolesEditor { space }
            }
        }
    }
}

/// The whole roles editor of `space` (a nav of Members, the roles in rank order
/// and Everyone, and the selected pane). Shown in the Roles dialog and inline in
/// Space settings → Roles.
#[component]
pub(crate) fn RolesEditor(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let mut pane = use_signal(|| Pane::Members);
    let Some(me) = ui.session.read().as_ref().map(|s| s.me.clone()) else {
        return rsx! {};
    };
    let table = role_table(ui, &space);
    let is_owner = table.is_owner(&me);
    let mine = table.permissions_of(&me);
    let rank = table.rank_of(&me);
    let manages = is_owner || mine.contains(Permissions::MANAGE_ROLES);
    // A role deleted under us (by anyone) falls back to the members pane.
    let showing = match pane() {
        Pane::Role(id) if table.role(id).is_none() => Pane::Members,
        other => other,
    };
    let can_add = manages && table.roles.len() < MAX_ROLES;
    let add_space = space.clone();
    let count = table.roles.len();

    rsx! {
            div { class: "roles-editor",
                if !manages {
                    p { class: "settings-hint",
                        "You can look, but changing roles needs the Manage roles permission."
                    }
                }
                div { class: "roles-body",
                    div { class: "roles-nav",
                        button {
                            class: if showing == Pane::Members { "roles-nav-item selected" } else { "roles-nav-item" },
                            onclick: move |_| pane.set(Pane::Members),
                            "Members"
                        }
                        div { class: "roles-nav-label", "Roles, highest first" }
                        for (index , role) in table.roles.iter().enumerate() {
                            {
                                let id = role.id;
                                let editable = can_manage_index(is_owner, mine, rank, index);
                                let dot = role.color.map(color_hex).unwrap_or_else(|| "var(--text-muted)".to_string());
                                let (up_space, down_space) = (space.clone(), space.clone());
                                // Moving up means "just above the role before us";
                                // moving down means "just above the role two below",
                                // or the bottom.
                                let above = index.checked_sub(1).and_then(|i| table.roles.get(i)).map(|r| r.id);
                                let can_up = editable && index > 0 && can_manage_index(is_owner, mine, rank, index - 1);
                                let below = table.roles.get(index + 2).map(|r| r.id);
                                let can_down = editable && index + 1 < count;
                                rsx! {
                                    div {
                                        key: "{id.0}",
                                        class: if showing == Pane::Role(id) { "roles-nav-item selected" } else { "roles-nav-item" },
                                        button {
                                            class: "roles-nav-name",
                                            onclick: move |_| pane.set(Pane::Role(id)),
                                            span { class: "role-dot", style: "background:{dot}" }
                                            span { "{role.name}" }
                                        }
                                        button {
                                            class: "roles-move",
                                            title: "Move up",
                                            "aria-label": "Move {role.name} up",
                                            disabled: !can_up,
                                            onclick: move |_| commit(ui, up_space.clone(), RolesEdit::MoveRole { id, before: above }),
                                            "▲"
                                        }
                                        button {
                                            class: "roles-move",
                                            title: "Move down",
                                            "aria-label": "Move {role.name} down",
                                            disabled: !can_down,
                                            onclick: move |_| commit(ui, down_space.clone(), RolesEdit::MoveRole { id, before: below }),
                                            "▼"
                                        }
                                    }
                                }
                            }
                        }
                        button {
                            class: if showing == Pane::Everyone { "roles-nav-item selected" } else { "roles-nav-item" },
                            onclick: move |_| pane.set(Pane::Everyone),
                            span { class: "role-dot", style: "background:var(--text-muted)" }
                            "Everyone"
                        }
                        button {
                            class: "btn-ghost roles-add",
                            disabled: !can_add,
                            onclick: move |_| {
                                commit(
                                    ui,
                                    add_space.clone(),
                                    RolesEdit::CreateRole {
                                        name: "New role".to_string(),
                                        color: None,
                                        permissions: Permissions::NONE,
                                    },
                                );
                            },
                            "+ New role"
                        }
                    }
                    div { class: "roles-pane",
                        match showing {
                            Pane::Members => rsx! {
                                MembersPane { space: space.clone() }
                            },
                            Pane::Everyone => rsx! {
                                RoleEditor {
                                    // Keyed by what it edits and its agreed value, so
                                    // the form resets when the selection or the
                                    // committed state changes.
                                    key: "everyone-{table.everyone.0}",
                                    space: space.clone(),
                                    role: None,
                                    permissions: table.everyone,
                                    editable: manages,
                                    mine,
                                }
                            },
                            Pane::Role(id) => {
                                let index = table.roles.iter().position(|r| r.id == id).unwrap_or(usize::MAX);
                                let role = table.role(id).cloned();
                                let permissions = role.as_ref().map_or(Permissions::NONE, |r| r.permissions);
                                let stamp = role
                                    .as_ref()
                                    .map(|r| format!("{}-{}-{:?}-{}", r.id.0, r.name, r.color, r.permissions.0))
                                    .unwrap_or_default();
                                rsx! {
                                    RoleEditor {
                                        key: "role-{stamp}",
                                        space: space.clone(),
                                        role,
                                        permissions,
                                        editable: can_manage_index(is_owner, mine, rank, index),
                                        mine,
                                    }
                                }
                            }
                        }
                    }
                }
            }
    }
}

/// The form for one role (`role` is `Some`) or for what everyone may do (`None`).
#[component]
fn RoleEditor(
    space: SpaceId,
    role: Option<Role>,
    permissions: Permissions,
    editable: bool,
    mine: Permissions,
) -> Element {
    let ui = use_context::<Ui>();
    let initial_name = role.as_ref().map(|r| r.name.clone()).unwrap_or_default();
    let initial_color = role.as_ref().and_then(|r| r.color);
    let mut name = use_signal(|| initial_name.clone());
    let mut color = use_signal(|| initial_color);
    let mut bits = use_signal(|| permissions.0);
    let mut confirm_delete = use_signal(|| false);
    let role_id = role.as_ref().map(|r| r.id);
    let is_role = role.is_some();
    let dirty = name() != initial_name || color() != initial_color || bits() != permissions.0;
    let name_ok = !is_role || harmony_core_types::valid_role_name(name().trim());
    let (save_space, delete_space) = (space.clone(), space.clone());
    let swatch = color()
        .map(color_hex)
        .unwrap_or_else(|| "#99aab5".to_string());

    let save = move |_| {
        let permissions = Permissions(*bits.peek());
        let edit = match role_id {
            Some(id) => RolesEdit::UpdateRole {
                id,
                name: name.peek().trim().to_string(),
                color: *color.peek(),
                permissions,
            },
            None => RolesEdit::SetEveryone { permissions },
        };
        commit(ui, save_space.clone(), edit);
    };

    rsx! {
        div { class: "role-editor",
            if is_role {
                label { class: "field",
                    span { "Role name" }
                    input {
                        r#type: "text",
                        maxlength: "{MAX_ROLE_NAME_CHARS}",
                        disabled: !editable,
                        value: "{name}",
                        oninput: move |e| name.set(e.value()),
                    }
                }
                div { class: "role-color",
                    span { "Colour" }
                    input {
                        r#type: "color",
                        "aria-label": "Role colour",
                        disabled: !editable,
                        value: "{swatch}",
                        oninput: move |e| color.set(parse_hex(&e.value())),
                    }
                    button {
                        class: "btn-ghost",
                        disabled: !editable || color().is_none(),
                        onclick: move |_| color.set(None),
                        "No colour"
                    }
                }
            } else {
                p { class: "settings-hint",
                    "What every member may do, with or without a role. A role adds to this; it never takes away."
                }
            }
            div { class: "role-perms",
                for (permission , key) in Permissions::NAMED {
                    {
                        let (title, help) = permission_text(key);
                        let held = Permissions(bits()).contains(permission);
                        // Nobody hands out a permission they do not hold; taking one
                        // away is always possible for someone who may edit the role.
                        let can_toggle = editable && (held || mine.contains(permission));
                        rsx! {
                            label { key: "{key}", class: "role-perm",
                                input {
                                    r#type: "checkbox",
                                    checked: held,
                                    disabled: !can_toggle,
                                    onchange: move |e| {
                                        let current = Permissions(*bits.peek());
                                        let next = if e.checked() {
                                            current.union(permission)
                                        } else {
                                            current.without(permission)
                                        };
                                        bits.set(next.0);
                                    },
                                }
                                span { class: "role-perm-text",
                                    span { class: "role-perm-title", "{title}" }
                                    span { class: "role-perm-help", "{help}" }
                                }
                            }
                        }
                    }
                }
            }
            if editable {
                div { class: "modal-actions",
                    if let Some(id) = role_id {
                        if confirm_delete() {
                            span { class: "role-delete-ask", "Delete this role for everyone who holds it?" }
                            button {
                                class: "btn-ghost danger",
                                onclick: move |_| commit(ui, delete_space.clone(), RolesEdit::DeleteRole { id }),
                                "Yes, delete"
                            }
                            button { class: "btn-ghost", onclick: move |_| confirm_delete.set(false), "Keep" }
                        } else {
                            button { class: "btn-ghost danger", onclick: move |_| confirm_delete.set(true), "Delete role" }
                        }
                    }
                    button {
                        class: "btn-accent",
                        disabled: !dirty || !name_ok,
                        onclick: save,
                        "Save"
                    }
                }
            } else {
                p { class: "settings-hint", "This role is at or above your own, so you cannot change it." }
            }
        }
    }
}

/// Who holds which role, with a toggle per role we may hand out, and ownership.
#[component]
fn MembersPane(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let mut confirm_owner = use_signal(|| None::<IdentityId>);
    let Some(me) = ui.session.read().as_ref().map(|s| s.me.clone()) else {
        return rsx! {};
    };
    let table = role_table(ui, &space);
    let is_owner = table.is_owner(&me);
    let mine = table.permissions_of(&me);
    let rank = table.rank_of(&me);
    let mut roster = ui.members.read().get(&space).cloned().unwrap_or_default();
    // Highest rank first, then by name, so the people in charge are on top.
    roster.sort_by_key(|id| (table.rank_of(id), display_name(ui, id).to_lowercase()));

    rsx! {
        div { class: "role-members",
            if table.roles.is_empty() {
                p { class: "settings-hint",
                    "No roles yet. Create one on the left, then give it to people here."
                }
            }
            for identity in roster.iter() {
                {
                    let name = display_name(ui, identity);
                    let owner = table.is_owner(identity);
                    let held = table.roles_of(identity).to_vec();
                    let name_color = member_color(&table, identity).unwrap_or_else(|| "var(--text)".to_string());
                    let asking = confirm_owner().as_ref() == Some(identity);
                    let (ask_id, yes_id, yes_space) = (identity.clone(), identity.clone(), space.clone());
                    rsx! {
                        div { key: "{identity.0:?}", class: "role-member",
                            div { class: "role-member-name",
                                span { style: "color:{name_color}", "{name}" }
                                if owner {
                                    span { class: "role-owner", title: "Owns this space", "Owner" }
                                }
                            }
                            div { class: "role-chips",
                                for (index , role) in table.roles.iter().enumerate() {
                                    {
                                        let has = held.contains(&role.id);
                                        let can = can_manage_index(is_owner, mine, rank, index);
                                        let id = role.id;
                                        let (chip_space, account) = (space.clone(), identity.clone());
                                        let tint = role.color.map(color_hex).unwrap_or_else(|| "var(--text-muted)".to_string());
                                        rsx! {
                                            button {
                                                key: "{id.0}",
                                                class: if has { "role-chip held" } else { "role-chip" },
                                                style: "--role:{tint}",
                                                "aria-pressed": "{has}",
                                                title: if has { "Take this role away" } else { "Give this role" },
                                                disabled: !can,
                                                onclick: move |_| {
                                                    let edit = if has {
                                                        RolesEdit::Revoke { account: account.clone(), role: id }
                                                    } else {
                                                        RolesEdit::Grant { account: account.clone(), role: id }
                                                    };
                                                    commit(ui, chip_space.clone(), edit);
                                                },
                                                "{role.name}"
                                            }
                                        }
                                    }
                                }
                            }
                            if is_owner && !owner {
                                if asking {
                                    span { class: "role-delete-ask", "Hand the space to {name}? They need not be online: it takes effect for them when they next connect. You cannot undo this yourself." }
                                    button {
                                        class: "btn-ghost danger",
                                        onclick: move |_| {
                                            confirm_owner.set(None);
                                            commit(ui, yes_space.clone(), RolesEdit::TransferOwnership { to: yes_id.clone() });
                                        },
                                        "Yes, make owner"
                                    }
                                    button { class: "btn-ghost", onclick: move |_| confirm_owner.set(None), "Cancel" }
                                } else {
                                    button {
                                        class: "btn-ghost role-make-owner",
                                        onclick: move |_| confirm_owner.set(Some(ask_id.clone())),
                                        "Make owner"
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colours_round_trip_through_hex() {
        assert_eq!(color_hex([255, 0, 16]), "#ff0010");
        assert_eq!(parse_hex("#ff0010"), Some([255, 0, 16]));
        assert_eq!(parse_hex("#FF0010"), Some([255, 0, 16]));
        for bad in ["", "ff0010", "#ff001", "#ff00100", "#gg0010", "#ééé"] {
            assert_eq!(parse_hex(bad), None, "{bad}");
        }
    }

    #[test]
    fn every_known_permission_has_text() {
        for (_, key) in Permissions::NAMED {
            let (title, help) = permission_text(key);
            assert_ne!(title, "Unknown permission", "{key}");
            assert!(!help.is_empty(), "{key}");
        }
    }

    #[test]
    fn a_manager_reaches_only_roles_below_their_rank() {
        let manage = Permissions::MANAGE_ROLES;
        // Rank 2 = highest role is the second one (index 1).
        assert!(!can_manage_index(false, manage, 2, 0));
        assert!(!can_manage_index(false, manage, 2, 1));
        assert!(can_manage_index(false, manage, 2, 2));
        assert!(!can_manage_index(false, Permissions::NONE, 0, 5));
        assert!(can_manage_index(true, Permissions::NONE, 0, 0));
    }

    #[test]
    fn a_members_colour_is_their_highest_coloured_role() {
        let who = IdentityId([3; 32]);
        let mut table = RoleTable::founded_by(IdentityId([1; 32]));
        for edit in [
            RolesEdit::CreateRole {
                name: "plain".into(),
                color: None,
                permissions: Permissions::NONE,
            },
            RolesEdit::CreateRole {
                name: "red".into(),
                color: Some([255, 0, 0]),
                permissions: Permissions::NONE,
            },
            RolesEdit::Grant {
                account: who.clone(),
                role: RoleId(0),
            },
            RolesEdit::Grant {
                account: who.clone(),
                role: RoleId(1),
            },
        ] {
            table = table.apply(&edit).expect("valid edit");
        }
        assert_eq!(member_color(&table, &who).as_deref(), Some("#ff0000"));
        assert_eq!(member_color(&table, &IdentityId([9; 32])), None);
    }
}
