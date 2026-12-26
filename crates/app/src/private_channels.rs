//! Private channels in the interface.
//!
//! A private channel is a SPACE OF ITS OWN (its own MLS group, so only its
//! members can read it). Its parent space only logs a pointer to it
//! (`ChannelChange::Private`), which lists it under the parent for its members
//! and tells the invited accounts where to join. Who gets in is decided by the
//! private channel's own context (an approval), never by the pointer.
//!
//! This module holds NO protocol logic: it reads the folded links
//! (`harmony_model::PrivateLink`), asks the runner to create / approve / join /
//! post, and decides only what to show:
//! - a linked space is listed UNDER its parent (and not in the rail) when one of
//!   the people who linked it runs it (holds Manage space there), so a member
//!   cannot tuck someone else's space under this one;
//! - an invitation to one is acted on once per run, and never again for a
//!   private channel this device left (`Settings::private_left`).

use std::collections::{BTreeSet, HashMap, HashSet};

use dioxus::prelude::*;
use harmony_core_types::{
    ChannelChange, Content, ContextEdit, IdentityId, Permissions, SpaceId, MAX_PRIVATE_CONTACTS,
    MAX_PRIVATE_CONTACT_BYTES, MAX_PRIVATE_INVITED,
};
use harmony_model::{PrivateLink, SpaceModel};
use harmony_transport::PeerAddr;

use crate::helpers::{persist_settings, select_space, show_notice, space_badge, space_label};
use crate::icons::{Icon, IconName};
use crate::state::{Session, Ui};
use crate::{a11y, roles_ui};

/// The open private-channel dialog: create one in `parent`, or (with `channel`)
/// invite more people to an existing one.
#[derive(Clone, PartialEq)]
pub(crate) struct PrivatePrompt {
    pub(crate) parent: SpaceId,
    pub(crate) channel: Option<SpaceId>,
}

/// Which spaces are private channels of which: `child -> parent`. PURE.
///
/// `spaces` are the ones we are in (in rail order) and `pending` the ones we are
/// joining. A linked space counts as a child when `runs(child, linkers)` says one
/// of the people who linked it runs it. There is no nesting: a space that is
/// itself a child, or that already has children, is never made someone's child,
/// so at least one space of any group stays in the rail.
pub(crate) fn family(
    spaces: &[SpaceId],
    pending: &[SpaceId],
    models: &HashMap<SpaceId, SpaceModel>,
    runs: impl Fn(&SpaceId, &[IdentityId]) -> bool,
) -> HashMap<SpaceId, SpaceId> {
    let mut children: HashMap<SpaceId, SpaceId> = HashMap::new();
    let mut parents: HashSet<SpaceId> = HashSet::new();
    for parent in spaces {
        if children.contains_key(parent) {
            continue;
        }
        let Some(model) = models.get(parent) else {
            continue;
        };
        for link in model.channels.private() {
            let child = &link.space;
            let known = spaces.contains(child) || pending.contains(child);
            if !known
                || child == parent
                || children.contains_key(child)
                || parents.contains(child)
                || !runs(child, &link.linked_by)
            {
                continue;
            }
            children.insert(child.clone(), parent.clone());
            parents.insert(parent.clone());
        }
    }
    children
}

/// [`family`] over the live state (subscribes the caller). A space we are still
/// joining has no role table yet, so its link is taken at its word for where the
/// "joining…" row shows; nothing of it can be opened until we are in, and a join
/// only ever starts from the person's own click ([`accept_invitation`]).
pub(crate) fn family_now(ui: Ui) -> HashMap<SpaceId, SpaceId> {
    let spaces = ui.spaces.read().clone();
    let pending = ui.joining.read().clone();
    let models = ui.models.read();
    family(&spaces, &pending, &models, |child, linkers| {
        if !spaces.contains(child) {
            return true;
        }
        let table = roles_ui::role_table(ui, child);
        linkers.iter().any(|who| {
            table
                .permissions_of(who)
                .contains(Permissions::MANAGE_SPACE)
        })
    })
}

/// An invitation to a private channel that the person has not answered yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Invitation {
    /// The space whose channel list holds the link.
    pub(crate) parent: SpaceId,
    /// The private channel's own space.
    pub(crate) space: SpaceId,
    /// Who the link says linked it (shown, never trusted: see [`invitations`]).
    pub(crate) linked_by: Vec<IdentityId>,
    /// Whom to ask for admission.
    pub(crate) contacts: Vec<Vec<u8>>,
}

/// The private channels we were invited to and have not answered. PURE. Skips ones
/// we are in, are joining, already asked for this run, or left; and ones whose
/// link names nobody to ask.
///
/// An invitation is only ever OFFERED, never acted on by itself: a link is a
/// folded op, and a newcomer's history bundle can feed that fold with links no
/// member with Manage channels ever logged (bundle ops carry no author
/// signature and skip the engine's permission gate). Joining dials the link's
/// contacts and enters a space, so the person decides ([`accept_invitation`]).
pub(crate) fn invitations(
    me: &IdentityId,
    spaces: &[SpaceId],
    pending: &[SpaceId],
    models: &HashMap<SpaceId, SpaceModel>,
    asked: &HashSet<SpaceId>,
    left: &BTreeSet<String>,
) -> Vec<Invitation> {
    let mut open: Vec<Invitation> = Vec::new();
    for parent in spaces {
        let Some(model) = models.get(parent) else {
            continue;
        };
        for link in model.channels.private() {
            let skip = !link.invited.contains(me)
                || link.contacts.is_empty()
                || spaces.contains(&link.space)
                || pending.contains(&link.space)
                || asked.contains(&link.space)
                || left.contains(&link.space.to_hex())
                || open.iter().any(|known| known.space == link.space);
            if !skip {
                open.push(Invitation {
                    parent: parent.clone(),
                    space: link.space.clone(),
                    linked_by: link.linked_by.clone(),
                    contacts: link.contacts.clone(),
                });
            }
        }
    }
    open
}

/// [`invitations`] over the live state (subscribes the caller).
pub(crate) fn invitations_now(ui: Ui) -> Vec<Invitation> {
    let Some(session) = ui.session.read().clone() else {
        return Vec::new();
    };
    let spaces = ui.spaces.read();
    let pending = ui.joining.read();
    let models = ui.models.read();
    let asked = ui.private_asked.read();
    invitations(
        &session.me,
        &spaces,
        &pending,
        &models,
        &asked,
        &ui.settings.read().private_left,
    )
}

/// Admitting contacts as the opaque bytes a link carries: at most
/// [`MAX_PRIVATE_CONTACTS`], skipping any that would not fit.
pub(crate) fn encode_contacts(contacts: &[PeerAddr]) -> Vec<Vec<u8>> {
    contacts
        .iter()
        .filter_map(|addr| postcard::to_allocvec(addr).ok())
        .filter(|bytes| !bytes.is_empty() && bytes.len() <= MAX_PRIVATE_CONTACT_BYTES)
        .take(MAX_PRIVATE_CONTACTS)
        .collect()
}

/// The contacts a link carries that this build can read.
pub(crate) fn decode_contacts(contacts: &[Vec<u8>]) -> Vec<PeerAddr> {
    contacts
        .iter()
        .filter_map(|bytes| postcard::from_bytes::<PeerAddr>(bytes).ok())
        .collect()
}

/// The person accepted `invitation`: ask its contacts to let us into the private
/// channel. No invite is needed, the channel's own context approved our account
/// (and if it did not, the join is simply refused). `Ui::private_asked` hides the
/// invitation for the rest of this run.
pub(crate) fn accept_invitation(mut ui: Ui, invitation: &Invitation) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    let space = invitation.space.clone();
    let contacts = decode_contacts(&invitation.contacts);
    if contacts.is_empty() {
        return;
    }
    ui.private_asked.write().insert(space.clone());
    dioxus::core::spawn_forever(async move {
        match session.handle.join_space(space.clone(), contacts).await {
            Ok(()) => {
                if !ui.spaces.peek().contains(&space) && !ui.joining.peek().contains(&space) {
                    ui.joining.write().push(space);
                }
            }
            Err(e) => {
                ui.private_asked.write().remove(&space);
                tracing::warn!(?space, "could not join a private channel: {e}");
            }
        }
    });
}

/// Remember that this device left (or turned down) the private channel `space`,
/// so its old invitation is not acted on again.
pub(crate) fn remember_left(mut ui: Ui, space: &SpaceId) {
    ui.settings.write().private_left.insert(space.to_hex());
    persist_settings(ui);
    crate::settings_sync::publish_private_left(ui, space);
}

/// The links of `parent` in fold order (oldest first).
fn links_of(ui: Ui, parent: &SpaceId) -> Vec<PrivateLink> {
    ui.models
        .read()
        .get(parent)
        .map(|model| model.channels.private().to_vec())
        .unwrap_or_default()
}

/// The private channels of `parent`, as rows under its channel list: one we are
/// in opens on click; one we are still joining shows as pending.
#[component]
pub(crate) fn PrivateRows(parent: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let family = family_now(ui);
    let spaces = ui.spaces.read().clone();
    let pending = ui.joining.read().clone();
    let selected = ui.selected.read().clone();
    let unread = ui.unread.read();
    let mentions = ui.mentions.read();
    let models = ui.models.read();
    let may_link = roles_ui::allowed(ui, &parent, Permissions::MANAGE_CHANNELS);
    let rows: Vec<SpaceId> = links_of(ui, &parent)
        .into_iter()
        .map(|link| link.space)
        .filter(|space| family.get(space) == Some(&parent))
        .collect();

    let invited: Vec<Invitation> = invitations_now(ui)
        .into_iter()
        .filter(|invitation| invitation.parent == parent)
        .collect();

    if rows.is_empty() && invited.is_empty() {
        return rsx! {};
    }
    rsx! {
        h3 { class: "rail-heading rail-private-heading", id: "rail-private-heading", "Private" }
        ul { class: "rail-channel-list", "aria-labelledby": "rail-private-heading",
        for invitation in invited.iter() {
            {
                let key = invitation.space.to_hex();
                let from = invitation
                    .linked_by
                    .iter()
                    .map(|who| roles_ui::display_name(ui, who))
                    .collect::<Vec<_>>()
                    .join(", ");
                let (accept, decline) = (invitation.clone(), invitation.space.clone());
                rsx! {
                    li {
                        key: "invitation-{key}",
                        class: "rail-channel rail-private rail-private-invitation",
                        title: "Joining connects you to the people this invitation names and adds the private channel to this space.",
                        span { class: "rail-private-wait",
                            span { class: "rail-hash", "aria-hidden": "true", Icon { name: IconName::Lock, size: 18 } }
                            span { class: "rail-name", "Invitation from {from}" }
                        }
                        button {
                            class: "rail-private-answer",
                            "aria-label": "Join the private channel {from} invited you to",
                            onclick: move |_| accept_invitation(ui, &accept),
                            "Join"
                        }
                        button {
                            class: "rail-private-answer",
                            "aria-label": "Decline the private channel invitation from {from}",
                            onclick: move |_| remember_left(ui, &decline),
                            "Decline"
                        }
                    }
                }
            }
        }
        for space in rows.iter() {
            {
                let key = space.to_hex();
                let name = space_label(ui, space);
                if spaces.contains(space) {
                    let is_open = selected.as_ref() == Some(space);
                    let model = models.get(space);
                    let (unread_count, mention_count) = if is_open {
                        (0, 0)
                    } else {
                        (
                            space_badge(unread.get(space), model, None),
                            space_badge(mentions.get(space), model, None),
                        )
                    };
                    let mut class = String::from("rail-channel rail-private");
                    if is_open {
                        class.push_str(" selected");
                    }
                    if unread_count > 0 {
                        class.push_str(" unread");
                    }
                    let unread_label = if unread_count > 99 {
                        "99+".to_string()
                    } else {
                        unread_count.to_string()
                    };
                    let label = a11y::channel_label(&name, mention_count, unread_count);
                    let can_invite = may_link
                        && roles_ui::allowed(ui, space, Permissions::ADMIT_MEMBERS);
                    let can_manage = roles_ui::allowed(ui, space, Permissions::MANAGE_SPACE);
                    let (open, invite, settings, leave) =
                        (space.clone(), space.clone(), space.clone(), space.clone());
                    let invite_parent = parent.clone();
                    rsx! {
                        li {
                            key: "private-{key}",
                            class: "{class}",
                            title: "Private channel: only its members can read it",
                            button {
                                class: "rail-channel-open",
                                "aria-label": "Private channel {label}",
                                "aria-current": if is_open { "page" } else { "false" },
                                onclick: move |_| select_space(ui, open.clone()),
                                span { class: "rail-hash", "aria-hidden": "true", Icon { name: IconName::Lock, size: 18 } }
                                span { class: "rail-name", title: "{name}", "{name}" }
                                if mention_count > 0 {
                                    span {
                                        class: "rail-mention",
                                        title: "{mention_count} unread mention(s)",
                                        "@{mention_count}"
                                    }
                                }
                                if unread_count > 0 {
                                    span { class: "rail-unread", title: "{unread_count} unread", "{unread_label}" }
                                }
                            }
                            if can_invite {
                                button {
                                    class: "rail-channel-tool",
                                    title: "Invite people to this private channel",
                                    "aria-label": "Invite people to {name}",
                                    onclick: move |_| {
                                        ui.private_prompt.clone().set(Some(PrivatePrompt {
                                            parent: invite_parent.clone(),
                                            channel: Some(invite.clone()),
                                        }));
                                    },
                                    Icon { name: IconName::Plus, size: 16 }
                                }
                            }
                            if can_manage {
                                button {
                                    class: "rail-channel-tool",
                                    title: "Private channel settings (name, roles)",
                                    "aria-label": "Settings of {name}",
                                    onclick: move |_| {
                                        ui.space_settings.clone().set(Some(settings.clone()));
                                    },
                                    Icon { name: IconName::Settings, size: 16 }
                                }
                            }
                            button {
                                class: "rail-channel-tool",
                                title: "Leave this private channel",
                                "aria-label": "Leave {name}",
                                onclick: move |_| {
                                    ui.leave_confirm.clone().set(Some(leave.clone()));
                                },
                                Icon { name: IconName::X, size: 16 }
                            }
                        }
                    }
                } else if pending.contains(space) {
                    let cancel = space.clone();
                    rsx! {
                        li {
                            key: "private-{key}",
                            class: "rail-channel rail-private rail-private-pending",
                            title: "You were invited to this private channel. Joining continues in the background until one of its members is online.",
                            span { class: "rail-private-wait",
                                span { class: "rail-hash", "aria-hidden": "true", Icon { name: IconName::Lock, size: 18 } }
                                span { class: "rail-name", "private channel" }
                                span { class: "rail-private-status", "joining…" }
                            }
                            button {
                                class: "rail-channel-tool",
                                title: "Don't join this private channel",
                                "aria-label": "Don't join this private channel",
                                onclick: move |_| {
                                    let Some(session) = ui.session.peek().clone() else {
                                        return;
                                    };
                                    let space = cancel.clone();
                                    remember_left(ui, &space);
                                    spawn(async move {
                                        if let Err(e) = session.handle.leave_space(space.clone()).await {
                                            tracing::warn!(?space, "could not cancel join: {e}");
                                        }
                                    });
                                },
                                Icon { name: IconName::X, size: 16 }
                            }
                        }
                    }
                } else {
                    rsx! {}
                }
            }
        }
        }
    }
}

/// Approve `people` in the private channel `channel` and post (or repeat) its
/// link in `parent`, naming them and whom to ask for admission.
async fn invite_people(
    session: &Session,
    parent: SpaceId,
    channel: SpaceId,
    people: Vec<IdentityId>,
) -> Result<(), String> {
    for account in &people {
        session
            .handle
            .edit_space_context(channel.clone(), ContextEdit::Approve(account.clone()))
            .await
            .map_err(|e| e.to_string())?;
    }
    let contacts = session
        .handle
        .invite_contacts(channel.clone())
        .await
        .map_err(|e| e.to_string())?;
    let contacts = encode_contacts(&contacts);
    if contacts.is_empty() && !people.is_empty() {
        return Err("this device has no address others could reach yet".to_string());
    }
    session
        .handle
        .send_op(
            parent,
            Content::Channel(ChannelChange::Private {
                space: channel,
                invited: people,
                contacts,
            }),
            None,
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// The private-channel dialog (`Ui::private_prompt`): name a new private channel
/// and pick who to invite, or pick more people for an existing one.
#[component]
pub(crate) fn PrivateModal() -> Element {
    let ui = use_context::<Ui>();
    let mut name = use_signal(String::new);
    let mut picked = use_signal(Vec::<IdentityId>::new);
    let mut error = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let Some(prompt) = ui.private_prompt.read().clone() else {
        return rsx! {};
    };
    let Some(session) = ui.session.read().clone() else {
        return rsx! {};
    };
    let close = move |_| ui.private_prompt.clone().set(None);
    let creating = prompt.channel.is_none();
    // Whom we can invite: members of the parent who are not us and (as far as we
    // know) not in the private channel already.
    let inside: Vec<IdentityId> = prompt
        .channel
        .as_ref()
        .and_then(|channel| ui.members.read().get(channel).cloned())
        .unwrap_or_default();
    let mut candidates: Vec<IdentityId> = ui
        .members
        .read()
        .get(&prompt.parent)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|id| id != &session.me && !inside.contains(id))
        .collect();
    candidates.sort_by_key(|id| roles_ui::display_name(ui, id).to_lowercase());
    let title = match &prompt.channel {
        None => "Create a private channel".to_string(),
        Some(channel) => format!("Invite people to {}", space_label(ui, channel)),
    };
    let too_many = picked.read().len() > MAX_PRIVATE_INVITED;
    let submit_prompt = prompt.clone();

    let submit = use_callback(move |_: ()| {
        if busy() {
            return;
        }
        let Some(session) = ui.session.peek().clone() else {
            return;
        };
        let people = picked.peek().clone();
        let prompt = submit_prompt.clone();
        let wanted_name = match &prompt.channel {
            Some(_) => None,
            None => match SpaceId::validate_name(&name.peek()) {
                Ok(valid) => Some(valid),
                Err(reason) => {
                    error.set(reason);
                    return;
                }
            },
        };
        if prompt.channel.is_some() && people.is_empty() {
            error.set("Pick at least one person.".to_string());
            return;
        }
        error.set(String::new());
        busy.set(true);
        let mut ui = ui;
        // `spawn_forever`: the work must outlive this dialog if it is closed.
        dioxus::core::spawn_forever(async move {
            let channel = match (&prompt.channel, wanted_name) {
                (Some(channel), _) => Ok(channel.clone()),
                (None, Some(valid)) => match session
                    .handle
                    .create_private_channel(prompt.parent.clone(), &valid)
                    .await
                {
                    Ok(space) => {
                        // A private channel is a space: its call needs a voice channel.
                        crate::helpers::add_default_voice_channel(&session, &space).await;
                        Ok(space)
                    }
                    Err(e) => Err(e.to_string()),
                },
                (None, None) => Err("a private channel needs a name".to_string()),
            };
            let result = match channel {
                Ok(channel) => {
                    invite_people(&session, prompt.parent.clone(), channel.clone(), people)
                        .await
                        .map(|()| channel)
                }
                Err(e) => Err(e),
            };
            match result {
                Ok(channel) => {
                    ui.private_prompt.set(None);
                    if prompt.channel.is_none() {
                        // Its name and roles live in its own context.
                        if let Ok(Some(context)) =
                            session.handle.space_context(channel.clone()).await
                        {
                            ui.contexts.write().insert(channel.clone(), context);
                        }
                        select_space(ui, channel);
                    } else {
                        show_notice(
                            ui,
                            "Invited. They join once one of you is online.".to_string(),
                        );
                    }
                }
                Err(e) => {
                    error.set(format!("Couldn't finish: {e}"));
                    busy.set(false);
                }
            }
        });
    });

    rsx! {
        div { class: "modal-scrim", onclick: close,
            div {
                class: "modal private-modal",
                id: "private-modal",
                role: "dialog",
                "aria-modal": "true",
                "aria-label": "{title}",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if a11y::is_escape(&e) {
                        ui.private_prompt.clone().set(None);
                    }
                },
                a11y::FocusScope { id: "private-modal", kind: a11y::ScopeKind::Dialog }
                h3 { "{title}" }
                p { class: "settings-hint",
                    "A private channel is encrypted separately: only the people in it can read it or see its name. Other members of the space can see that a private channel exists and who was invited."
                }
                if creating {
                    input {
                        r#type: "text",
                        "aria-label": "Private channel name",
                        placeholder: "private channel name",
                        value: "{name}",
                        maxlength: "{harmony_core_types::MAX_CHANNEL_NAME_CHARS}",
                        autofocus: true,
                        autocomplete: "off",
                        spellcheck: false,
                        oninput: move |e| name.set(e.value()),
                    }
                }
                div { class: "modal-subhead", "Invite" }
                if candidates.is_empty() {
                    p { class: "settings-hint", "There is nobody else to invite right now." }
                }
                ul { class: "private-people",
                    for person in candidates.iter() {
                        {
                            let id = person.clone();
                            let label = roles_ui::display_name(ui, person);
                            let checked = picked.read().contains(person);
                            rsx! {
                                li { key: "{id.0:?}",
                                    label { class: "field field-check",
                                        input {
                                            r#type: "checkbox",
                                            checked,
                                            onchange: move |e| {
                                                let mut list = picked.write();
                                                list.retain(|p| p != &id);
                                                if e.checked() {
                                                    list.push(id.clone());
                                                }
                                            },
                                        }
                                        span { "{label}" }
                                    }
                                }
                            }
                        }
                    }
                }
                if too_many {
                    div { class: "modal-error",
                        "Invite at most {MAX_PRIVATE_INVITED} people at a time."
                    }
                }
                if !error.read().is_empty() {
                    div { class: "modal-error", role: "alert", "{error}" }
                }
                div { class: "modal-actions",
                    button { class: "btn-ghost", onclick: close, "Cancel" }
                    button {
                        class: "btn-accent",
                        disabled: busy() || too_many,
                        onclick: move |_| submit.call(()),
                        if creating { "Create" } else { "Invite" }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use harmony_core_types::{Message, MessageId, SendTime};

    fn space(n: u8) -> SpaceId {
        SpaceId([n; 32])
    }

    fn who(n: u8) -> IdentityId {
        IdentityId([n; 32])
    }

    /// A model of `parent` holding one link op per `(tag, author, child, invited)`.
    fn model(parent: u8, links: &[(u8, u8, u8, &[u8])]) -> SpaceModel {
        let ops: Vec<Message> = links
            .iter()
            .map(|(tag, author, child, invited)| Message {
                id: MessageId([*tag; 32]),
                space: space(parent),
                author: who(*author),
                time: SendTime {
                    logical: u64::from(*tag),
                    wall_clock_ms: 0,
                },
                content: Content::Channel(ChannelChange::Private {
                    space: space(*child),
                    invited: invited.iter().map(|n| who(*n)).collect(),
                    contacts: vec![vec![1, 2, 3]],
                }),
                lifetime_ms: None,
            })
            .collect();
        SpaceModel::build(&ops)
    }

    #[test]
    fn a_linked_space_nests_only_when_a_linker_runs_it() {
        let spaces = [space(1), space(2), space(3)];
        let models = HashMap::from([(space(1), model(1, &[(1, 9, 2, &[]), (2, 8, 3, &[])]))]);
        // Linker 9 runs space 2; linker 8 does not run space 3.
        let nested = family(&spaces, &[], &models, |_, linkers| {
            linkers.contains(&who(9))
        });
        assert_eq!(nested, HashMap::from([(space(2), space(1))]));
    }

    #[test]
    fn nesting_never_hides_every_space() {
        // 1 links 2 and 2 links 1: only the first in rail order becomes a parent.
        let spaces = [space(1), space(2)];
        let models = HashMap::from([
            (space(1), model(1, &[(1, 9, 2, &[])])),
            (space(2), model(2, &[(2, 9, 1, &[])])),
        ]);
        let nested = family(&spaces, &[], &models, |_, _| true);
        assert_eq!(nested, HashMap::from([(space(2), space(1))]));
        // A space we are in nowhere, or a self-link, is ignored.
        let models = HashMap::from([(space(1), model(1, &[(1, 9, 1, &[]), (2, 9, 7, &[])]))]);
        assert!(family(&spaces, &[], &models, |_, _| true).is_empty());
        // One we are still joining nests (shown as pending).
        assert_eq!(
            family(&spaces, &[space(7)], &models, |_, _| true),
            HashMap::from([(space(7), space(1))])
        );
    }

    #[test]
    fn an_invitation_is_offered_once_and_never_after_leaving() {
        let me = who(5);
        let spaces = [space(1)];
        let models = HashMap::from([(
            space(1),
            model(1, &[(1, 9, 2, &[5]), (2, 9, 3, &[6]), (3, 9, 4, &[5])]),
        )]);
        let none = HashSet::new();
        let left = BTreeSet::new();
        let open = invitations(&me, &spaces, &[], &models, &none, &left);
        // Space 3 invited someone else.
        assert_eq!(
            open.iter().map(|i| i.space.clone()).collect::<Vec<_>>(),
            vec![space(2), space(4)]
        );
        // Each names its parent and who linked it, for the person to judge.
        assert!(open
            .iter()
            .all(|i| i.parent == space(1) && i.linked_by == vec![who(9)]));
        // Already joining 2, already accepted 4 this run.
        let asked = HashSet::from([space(4)]);
        assert!(invitations(&me, &spaces, &[space(2)], &models, &asked, &left).is_empty());
        // We left (or declined) 2 earlier: its old invitation is not offered again.
        let left = BTreeSet::from([space(2).to_hex()]);
        let open = invitations(&me, &spaces, &[], &models, &none, &left);
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].space, space(4));
    }

    /// The review's case: nothing in this module starts a join from a link by
    /// itself. The only caller of `join_space` here is `accept_invitation`, which
    /// runs from the Join button, so a link planted in a newcomer's history bundle
    /// can at most show an invitation row.
    #[test]
    fn no_join_starts_without_the_persons_click() {
        let source = include_str!("private_channels.rs");
        let production = source.split("#[cfg(test)]").next().unwrap_or_default();
        assert_eq!(production.matches(".join_space(").count(), 1);
        assert!(!production.contains("use_effect"));
        let nav = include_str!("nav.rs");
        assert!(!nav.contains("accept_invitation") && !nav.contains("join_invited"));
    }

    #[test]
    fn contacts_round_trip_and_oversized_ones_are_dropped() {
        let addr = |n: u8, addrs: usize| PeerAddr {
            endpoint_pubkey: [n; 32],
            direct_addrs: (0..addrs)
                .map(|i| std::net::SocketAddr::from(([10, 0, 0, n], 4000 + i as u16)))
                .collect(),
            relay_url: None,
        };
        let contacts = [addr(1, 2), addr(2, 200), addr(3, 1), addr(4, 1), addr(5, 1)];
        let encoded = encode_contacts(&contacts);
        // The second is too large; at most three are carried.
        assert_eq!(encoded.len(), MAX_PRIVATE_CONTACTS);
        assert_eq!(
            decode_contacts(&encoded),
            vec![addr(1, 2), addr(3, 1), addr(4, 1)]
        );
        assert!(decode_contacts(&[vec![0xff; 3]]).is_empty());
    }
}
