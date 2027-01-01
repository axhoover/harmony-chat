//! Invites v2 in the interface (DEFERRED.md #117): the invite dialog (options,
//! link, QR code, the list of live invites with Revoke, and join requests waiting
//! for approval) and the space settings dialog (name, description, tags).
//!
//! All protocol work happens in the runner; this module only reads the space's
//! context (`Ui::contexts`) and its folded join requests (`Ui::models`), and calls
//! `create_invite` / `edit_space_context` / `send_op`.

use dioxus::prelude::*;
use harmony_core_types::{
    AdmissionOp, Content, ContextEdit, IdentityId, InviteEntry, SpaceContext, SpaceId, SpaceMeta,
    MAX_SPACE_DESCRIPTION_CHARS, MAX_SPACE_TAGS,
};
use harmony_runner::InviteOptions;

use crate::discover;
use crate::helpers::space_label;
use crate::invite;
use crate::state::{InvitePrompt, Ui};

const HOUR_MS: u64 = 60 * 60 * 1000;
const DAY_MS: u64 = 24 * HOUR_MS;

/// The expiry choices of a new invite, label and validity (`None` = never).
pub(crate) const EXPIRY_CHOICES: &[(&str, Option<u64>)] = &[
    ("1 hour", Some(HOUR_MS)),
    ("1 day", Some(DAY_MS)),
    ("7 days", Some(7 * DAY_MS)),
    ("30 days", Some(30 * DAY_MS)),
    ("Never", None),
];

/// The index of the default expiry (7 days, the design's default).
pub(crate) const DEFAULT_EXPIRY: usize = 2;

/// The use-limit choices of a new invite (`None` = no limit).
pub(crate) const USE_CHOICES: &[(&str, Option<u32>)] = &[
    ("No limit", None),
    ("1 use", Some(1)),
    ("5 uses", Some(5)),
    ("10 uses", Some(10)),
    ("25 uses", Some(25)),
    ("100 uses", Some(100)),
];

/// The dark modules of `text`'s QR code, row by row, and the side length.
/// `None` if the text does not fit a QR code.
pub(crate) fn qr_modules(text: &str) -> Option<(usize, Vec<bool>)> {
    let code = qrcode::QrCode::with_error_correction_level(text, qrcode::EcLevel::L).ok()?;
    let width = code.width();
    let dark = code
        .to_colors()
        .into_iter()
        .map(|c| c == qrcode::Color::Dark)
        .collect();
    Some((width, dark))
}

/// One SVG path drawing every dark module as a unit square (offset by a 4-module
/// quiet zone), so the code is a single element however large it is.
pub(crate) fn qr_path(width: usize, dark: &[bool]) -> String {
    let mut d = String::new();
    for (i, _) in dark.iter().enumerate().filter(|(_, on)| **on) {
        let (x, y) = (i % width + 4, i / width + 4);
        d.push_str(&format!("M{x} {y}h1v1h-1z"));
    }
    d
}

/// "in 3 days", "in 5 hours", "expired" for an expiry time.
pub(crate) fn expiry_text(expires_ms: Option<u64>, now_ms: u64) -> String {
    let Some(at) = expires_ms else {
        return "never expires".to_string();
    };
    if at <= now_ms {
        return "expired".to_string();
    }
    let left = at - now_ms;
    if left >= 2 * DAY_MS {
        format!("expires in {} days", left / DAY_MS)
    } else if left >= 2 * HOUR_MS {
        format!("expires in {} hours", left / HOUR_MS)
    } else {
        format!("expires in {} min", (left / 60_000).max(1))
    }
}

/// "3 / 10 uses", "3 uses".
pub(crate) fn uses_text(entry: &InviteEntry) -> String {
    match entry.max_uses {
        Some(max) => format!("{} / {max} uses", entry.uses),
        None if entry.uses == 1 => "1 use".to_string(),
        None => format!("{} uses", entry.uses),
    }
}

/// Tags typed as "rust, games  ,music" → trimmed, lowercased, deduplicated,
/// empty ones dropped, at most [`MAX_SPACE_TAGS`].
pub(crate) fn parse_tags(text: &str) -> Vec<String> {
    let mut tags: Vec<String> = Vec::new();
    for tag in text.split(',') {
        let tag = tag.trim().to_lowercase();
        if !tag.is_empty() && !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    tags.truncate(MAX_SPACE_TAGS);
    tags
}

/// A person's name as this device knows it.
fn person_name(ui: Ui, id: &IdentityId) -> String {
    if let Some(session) = ui.session.peek().as_ref() {
        if &session.me == id {
            return "you".to_string();
        }
    }
    ui.profiles
        .read()
        .get(id)
        .map(|p| p.display_name.clone())
        .unwrap_or_else(|| crate::profile::short_label(id))
}

/// A QR code of `text`, drawn as one SVG path.
#[component]
pub(crate) fn QrCode(text: String) -> Element {
    let Some((width, dark)) = qr_modules(&text) else {
        return rsx! {
            p { class: "settings-hint", "This link is too long for a QR code." }
        };
    };
    let side = width + 8;
    let path = qr_path(width, &dark);
    rsx! {
        svg {
            class: "invite-qr",
            view_box: "0 0 {side} {side}",
            role: "img",
            "aria-label": "QR code of the invite link",
            rect { width: "{side}", height: "{side}", fill: "#ffffff" }
            path { d: "{path}", fill: "#000000" }
        }
    }
}

/// The invite dialog for `ui.invite`'s space.
#[component]
pub(crate) fn InviteModal() -> Element {
    let ui = use_context::<Ui>();
    let Some(prompt) = ui.invite.read().clone() else {
        return rsx! {};
    };
    let mut expiry = use_signal(|| DEFAULT_EXPIRY);
    let mut uses = use_signal(|| 0usize);
    let mut approval = use_signal(|| false);
    // On by default (Alex, 2026-12-23): the link carries the space's relay link
    // so a newcomer can join while nobody is online (docs/relay.md §8).
    let mut via_relay = use_signal(|| true);
    let mut label = use_signal(String::new);
    let mut error = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut copied = use_signal(|| false);
    let close = move |_| ui.invite.clone().set(None);

    let space = prompt.space.clone();
    let name = space_label(ui, &space);
    let context = ui.contexts.read().get(&space).cloned();
    let now = crate::screen::now_ms();
    let depot = context.as_ref().and_then(|c| c.depot.clone());
    let has_relay = depot.is_some();

    let create_space = space.clone();
    let create = move |_| {
        if busy() {
            return;
        }
        let Some(session) = ui.session.peek().clone() else {
            return;
        };
        let options = InviteOptions {
            valid_for_ms: EXPIRY_CHOICES.get(*expiry.peek()).and_then(|(_, v)| *v),
            max_uses: USE_CHOICES.get(*uses.peek()).and_then(|(_, v)| *v),
            approval: *approval.peek(),
            label: label.peek().trim().to_string(),
        };
        let space = create_space.clone();
        let relay = depot
            .as_ref()
            .filter(|_| *via_relay.peek())
            .map(|d| d.access());
        busy.set(true);
        error.set(String::new());
        spawn(async move {
            let result = async {
                let secret = session
                    .handle
                    .create_invite(space.clone(), options)
                    .await
                    .map_err(|e| e.to_string())?;
                // A check on the space's topic key, so the joiner cannot be
                // welcomed into anyone else's group (docs/relay.md §8).
                let topic_check = session
                    .handle
                    .invite_check(space.clone())
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "this space has no topic key yet".to_string())?;
                // Our address plus a few recently seen members, so the joiner is
                // admitted by whoever is online (DEFERRED.md #8).
                let contacts = match session.handle.invite_contacts(space.clone()).await {
                    Ok(contacts) if !contacts.is_empty() => contacts,
                    _ => vec![session.local_addr.clone()],
                };
                invite::encode(&invite::Invite {
                    version: invite::INVITE_VERSION,
                    space: space.clone(),
                    secret,
                    name: space_label(ui, &space),
                    contacts,
                    relay,
                    topic_check,
                })
                .map_err(|e| e.to_string())
            }
            .await;
            busy.set(false);
            match result {
                Ok(link) => {
                    crate::copy_to_clipboard(link.clone());
                    copied.set(true);
                    ui.invite.clone().set(Some(InvitePrompt {
                        space,
                        link: Some(link),
                    }));
                }
                Err(e) => error.set(e),
            }
        });
    };

    let invites: Vec<InviteEntry> = context
        .as_ref()
        .map(|c| {
            c.invites
                .iter()
                .filter(|i| i.check(now).is_ok())
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    rsx! {
        div { class: "modal-scrim", onclick: close,
            div {
                class: "modal modal-wide",
                id: "invite-dialog",
                role: "dialog",
                "aria-modal": "true",
                "aria-labelledby": "invite-dialog-title",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if crate::a11y::is_escape(&e) {
                        ui.invite.clone().set(None);
                    }
                },
                crate::a11y::FocusScope { id: "invite-dialog", kind: crate::a11y::ScopeKind::Dialog }
                h3 { id: "invite-dialog-title", "Invite people to {name}" }
                if let Some(link) = prompt.link.clone() {
                    {
                        let copy_link = link.clone();
                        rsx! {
                            p { class: "settings-hint",
                                "Share this link or let them scan the code. It lists you and a few other members; the join completes as soon as one of you is online, or through the space's relay if the link includes it."
                            }
                            div { class: "connstr",
                                input { r#type: "text", readonly: true, value: "{link}" }
                                button {
                                    class: "btn-ghost",
                                    onclick: move |_| {
                                        copied.set(true);
                                        crate::copy_to_clipboard(copy_link.clone());
                                    },
                                    "Copy"
                                }
                                if copied() {
                                    span { class: "copied", "copied" }
                                }
                            }
                            div { class: "invite-qr-wrap", QrCode { text: link.clone() } }
                            button {
                                class: "btn-ghost",
                                onclick: move |_| {
                                    let space = ui.invite.peek().as_ref().map(|p| p.space.clone());
                                    if let Some(space) = space {
                                        copied.set(false);
                                        ui.invite.clone().set(Some(InvitePrompt { space, link: None }));
                                    }
                                },
                                "Make another link"
                            }
                        }
                    }
                } else {
                    div { class: "invite-options",
                        label { class: "field",
                            span { "Expires after" }
                            select {
                                onchange: move |e| expiry.set(e.value().parse().unwrap_or(DEFAULT_EXPIRY)),
                                for (i, (text, _)) in EXPIRY_CHOICES.iter().enumerate() {
                                    option { value: "{i}", selected: i == expiry(), "{text}" }
                                }
                            }
                        }
                        label { class: "field",
                            span { "Number of uses" }
                            select {
                                onchange: move |e| uses.set(e.value().parse().unwrap_or(0)),
                                for (i, (text, _)) in USE_CHOICES.iter().enumerate() {
                                    option { value: "{i}", selected: i == uses(), "{text}" }
                                }
                            }
                        }
                        label { class: "field field-check",
                            input {
                                r#type: "checkbox",
                                checked: approval(),
                                onchange: move |e| approval.set(e.checked()),
                            }
                            span { "A member must approve each person who uses it" }
                        }
                        if has_relay {
                            label { class: "field field-check",
                                input {
                                    r#type: "checkbox",
                                    checked: via_relay(),
                                    onchange: move |e| via_relay.set(e.checked()),
                                }
                                span { "Let them join while everyone is offline, through the space's relay" }
                            }
                            p { class: "settings-hint",
                                "The link then includes the relay folder's share link. Anyone who gets the link can reach that folder (never read it), so turn this off for a link you post publicly."
                            }
                        }
                        label { class: "field",
                            span { "Note for members (optional)" }
                            input {
                                r#type: "text",
                                maxlength: "{harmony_core_types::MAX_INVITE_LABEL_CHARS}",
                                placeholder: "for the meetup",
                                value: "{label}",
                                oninput: move |e| label.set(e.value()),
                            }
                        }
                        if !error().is_empty() {
                            p { class: "form-error", role: "alert", "{error}" }
                        }
                        button {
                            class: "btn-accent",
                            disabled: busy(),
                            onclick: create,
                            if busy() { "Creating…" } else { "Create link" }
                        }
                    }
                }

                JoinRequests { space: space.clone() }

                if !invites.is_empty() {
                    h4 { class: "modal-subhead", "Active invites" }
                    ul { class: "invite-list",
                        for entry in invites {
                            InviteRow { key: "{hex(&entry.key.0)}", space: space.clone(), entry: entry.clone(), now }
                        }
                    }
                }

                div { class: "modal-actions",
                    button { class: "btn-ghost", onclick: close, "Close" }
                }
            }
        }
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// One live invite with its Revoke button.
#[component]
pub(crate) fn InviteRow(space: SpaceId, entry: InviteEntry, now: u64) -> Element {
    let ui = use_context::<Ui>();
    let mut busy = use_signal(|| false);
    let title = if entry.label.is_empty() {
        "Invite".to_string()
    } else {
        entry.label.clone()
    };
    let creator = person_name(ui, &entry.creator);
    let uses = uses_text(&entry);
    let expiry = expiry_text(entry.expires_ms, now);
    let key = entry.key;
    rsx! {
        li { class: "invite-row",
            div { class: "invite-row-main",
                span { class: "invite-row-title", "{title}" }
                if entry.approval {
                    span { class: "badge", "approval" }
                }
                span { class: "invite-row-meta", "by {creator} · {uses} · {expiry}" }
            }
            button {
                class: "btn-ghost danger",
                disabled: busy(),
                onclick: move |_| {
                    let Some(session) = ui.session.peek().clone() else {
                        return;
                    };
                    let space = space.clone();
                    busy.set(true);
                    spawn(async move {
                        if let Err(e) = session
                            .handle
                            .edit_space_context(space, ContextEdit::RevokeInvite(key))
                            .await
                        {
                            tracing::warn!("could not revoke invite: {e}");
                            busy.set(false);
                        }
                    });
                },
                "Revoke"
            }
        }
    }
}

/// The join requests of `space` still waiting: logged requests whose account is
/// neither a member nor already approved, newest first.
pub(crate) fn waiting_requests(
    ui: Ui,
    space: &SpaceId,
) -> Vec<(IdentityId, harmony_model::JoinRequestView)> {
    let members = ui.members.read().get(space).cloned().unwrap_or_default();
    let approved: Vec<IdentityId> = ui
        .contexts
        .read()
        .get(space)
        .map(|c| c.approved.clone())
        .unwrap_or_default();
    let mut out: Vec<_> = ui
        .models
        .read()
        .get(space)
        .map(|m| {
            m.join_requests
                .pending
                .iter()
                .filter(|(account, _)| !members.contains(account) && !approved.contains(account))
                .map(|(a, v)| (a.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default();
    out.sort_by_key(|(_, view)| std::cmp::Reverse(view.order));
    out
}

/// Join requests waiting for approval, with Approve and Decline.
#[component]
pub(crate) fn JoinRequests(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let waiting = waiting_requests(ui, &space);
    if waiting.is_empty() {
        return rsx! {};
    }
    rsx! {
        h4 { class: "modal-subhead", "Waiting for approval ({waiting.len()})" }
        ul { class: "invite-list",
            for (account, request) in waiting {
                {
                    let (approve_space, decline_space) = (space.clone(), space.clone());
                    let (approve_id, decline_id) = (account.clone(), account.clone());
                    let reporter = person_name(ui, &request.reported_by);
                    let name = if request.name.is_empty() {
                        crate::profile::short_label(&account)
                    } else {
                        request.name.clone()
                    };
                    rsx! {
                        li { key: "{hex(&account.0)}", class: "invite-row",
                            div { class: "invite-row-main",
                                span { class: "invite-row-title", "{name}" }
                                if !request.note.is_empty() {
                                    span { class: "invite-row-note", "“{request.note}”" }
                                }
                                span { class: "invite-row-meta", "asked {reporter}" }
                            }
                            button {
                                class: "btn-accent",
                                onclick: move |_| {
                                    let Some(session) = ui.session.peek().clone() else {
                                        return;
                                    };
                                    let (space, account) = (approve_space.clone(), approve_id.clone());
                                    spawn(async move {
                                        if let Err(e) = session
                                            .handle
                                            .edit_space_context(space, ContextEdit::Approve(account))
                                            .await
                                        {
                                            tracing::warn!("could not approve: {e}");
                                        }
                                    });
                                },
                                "Approve"
                            }
                            button {
                                class: "btn-ghost",
                                onclick: move |_| {
                                    let Some(session) = ui.session.peek().clone() else {
                                        return;
                                    };
                                    let (space, account) = (decline_space.clone(), decline_id.clone());
                                    spawn(async move {
                                        let op = Content::Admission(AdmissionOp::Decline { account });
                                        if let Err(e) = session.handle.send_op(space, op, None).await {
                                            tracing::warn!("could not decline: {e}");
                                        }
                                    });
                                },
                                "Decline"
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The space's picture, in Space settings → Overview: a preview, then Upload and
/// Remove. A change is a space-context commit at once (no separate Save), like
/// the relay settings; the runner crops, scales and re-encodes the image, so the
/// picture members get carries nothing from the original file but its pixels.
#[component]
pub(crate) fn SpaceIconPicker(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let may_edit =
        crate::roles_ui::allowed(ui, &space, harmony_core_types::Permissions::MANAGE_SPACE);
    let has_icon = ui
        .contexts
        .read()
        .get(&space)
        .is_some_and(|c| c.meta.icon.is_some());
    let mut busy = use_signal(|| false);
    let mut error = use_signal(String::new);
    // A picked picture waiting in the crop step: the bytes to send and its preview.
    let mut cropping = use_signal(|| None::<(Vec<u8>, crate::picture_crop::CropSource)>);

    // Upload (`Some`) or remove (`None`), reporting the runner's typed error. The
    // change must reach the runner even if Settings closes meanwhile, so the call
    // is detached; only the report back is a task of this component.
    let mut apply = move |space: SpaceId, image: Option<harmony_runner::RawImage>| {
        let Some(session) = ui.session.peek().clone() else {
            return;
        };
        busy.set(true);
        error.set(String::new());
        let done = crate::picture_crop::run_detached(async move {
            session.handle.set_space_icon(space, image).await
        });
        spawn(async move {
            if let Ok(Err(e)) = done.await {
                tracing::warn!("space picture not saved: {e}");
                error.set(crate::picture_crop::picture_error_text(&e.to_string()));
            }
            busy.set(false);
        });
    };
    let choose = move |_| {
        spawn(async move {
            let Some(file) = crate::file_dialog::AsyncFileDialog::new()
                .add_filter("Images", crate::picture_crop::PICTURE_EXTENSIONS)
                .set_title("Choose a picture for this space")
                .pick_file()
                .await
            else {
                return; // cancelled
            };
            let bytes = file.read().await;
            busy.set(true);
            error.set(String::new());
            match crate::picture_crop::prepare(bytes).await {
                Ok(ready) => cropping.set(Some(ready)),
                Err(text) => error.set(text),
            }
            busy.set(false);
        });
    };
    let save_space = space.clone();
    let remove_space = space.clone();
    rsx! {
        div { class: "avatar-picker",
            crate::nav::SpaceAvatar { space: space.clone(), class: "space-icon-preview".to_string() }
            div { class: "avatar-picker-actions",
                button {
                    id: "ctl-space-icon",
                    class: "btn-ghost",
                    disabled: !may_edit || busy(),
                    onclick: choose,
                    if has_icon { "Change picture…" } else { "Upload picture…" }
                }
                if has_icon {
                    button {
                        class: "btn-ghost",
                        disabled: !may_edit || busy(),
                        onclick: move |_| apply(remove_space.clone(), None),
                        "Remove"
                    }
                }
                if busy() {
                    span { class: "settings-hint", role: "status", "Saving…" }
                }
            }
        }
        if let Some((bytes, source)) = cropping() {
            crate::picture_crop::PictureCropper {
                source,
                title: "Frame the space's picture".to_string(),
                round: false,
                on_save: move |crop| {
                    cropping.set(None);
                    let image = harmony_runner::RawImage {
                        bytes: bytes.clone(),
                        mime_hint: None,
                        crop: Some(crop),
                    };
                    apply(save_space.clone(), Some(image));
                },
                on_cancel: move |_| cropping.set(None),
            }
        }
        if !may_edit {
            p { class: "settings-hint", "Only members who can manage the space can change its picture." }
        }
        if !error().is_empty() {
            p { class: "form-error", role: "alert", "{error}" }
        }
    }
}

/// The space's profile (name, description, tags, claimed domain), edited in Space
/// settings → Overview. Saving is a space-context commit every member applies.
#[component]
pub(crate) fn SpaceProfileForm(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let current: SpaceContext = ui.contexts.read().get(&space).cloned().unwrap_or_default();
    let initial = current.meta.clone();
    let mut name = use_signal(|| initial.name.clone());
    let mut description = use_signal(|| initial.description.clone());
    let mut tags = use_signal(|| initial.tags.join(", "));
    let mut domain = use_signal(|| initial.domain.clone().unwrap_or_default());
    let mut error = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut saved = use_signal(|| false);

    let shown_space = space.clone();
    let saved_domain = initial.domain.clone();
    let save = move |_| {
        let Some(session) = ui.session.peek().clone() else {
            return;
        };
        let meta = SpaceMeta {
            name: name.peek().trim().to_string(),
            description: description.peek().trim().to_string(),
            tags: parse_tags(&tags.peek()),
            domain: {
                let typed = domain.peek().trim().to_string();
                if typed.is_empty() {
                    None
                } else {
                    match harmony_core_types::normalize_domain(&typed) {
                        Some(d) => Some(d),
                        None => {
                            error.set(format!(
                                "“{typed}” is not a domain name (like example.org)."
                            ));
                            return;
                        }
                    }
                }
            },
            // Fields this form does not edit (the picture) come from the context
            // as it is now, not as it was when the form opened.
            ..ui.contexts
                .peek()
                .get(&space)
                .map_or_else(|| current.meta.clone(), |c| c.meta.clone())
        };
        if let Err(e) = meta.validate() {
            error.set(e.to_string());
            return;
        }
        let space = space.clone();
        saved.set(false);
        busy.set(true);
        spawn(async move {
            match session
                .handle
                .edit_space_context(space, ContextEdit::SetMeta(meta))
                .await
            {
                Ok(()) => {
                    error.set(String::new());
                    saved.set(true);
                    busy.set(false);
                }
                Err(e) => {
                    error.set(e.to_string());
                    busy.set(false);
                }
            }
        });
    };

    rsx! {
        div { class: "space-profile",
            div {
                label { class: "field",
                    span { "Name" }
                    input {
                        r#type: "text",
                        maxlength: "{harmony_core_types::MAX_SPACE_NAME_CHARS}",
                        value: "{name}",
                        oninput: move |e| name.set(e.value()),
                    }
                }
                label { class: "field",
                    span { "Description" }
                    textarea {
                        maxlength: "{MAX_SPACE_DESCRIPTION_CHARS}",
                        rows: "3",
                        value: "{description}",
                        oninput: move |e| description.set(e.value()),
                    }
                }
                label { class: "field",
                    span { "Tags (comma separated, up to {MAX_SPACE_TAGS})" }
                    input {
                        r#type: "text",
                        placeholder: "rust, games",
                        value: "{tags}",
                        oninput: move |e| tags.set(e.value()),
                    }
                }
                label { class: "field",
                    span { "Domain (optional)" }
                    input {
                        r#type: "text",
                        placeholder: "example.org",
                        autocomplete: "off",
                        spellcheck: false,
                        value: "{domain}",
                        oninput: move |e| domain.set(e.value()),
                    }
                }
                if let Some(d) = harmony_core_types::normalize_domain(&domain()) {
                    {
                        let record = harmony_core_types::space_txt_record(&shown_space);
                        rsx! {
                            div { class: "domain-setup",
                                p { class: "settings-hint",
                                    "To show ✓ {d} on this space, the domain's owner adds this TXT record at _harmony.{d} (an invite link can go in another record as “v=harmony1 invite=<link>”, so people can join by typing the domain):"
                                }
                                div { class: "domain-record-row",
                                    code { class: "domain-record", "{record}" }
                                    button {
                                        class: "btn-ghost",
                                        onclick: move |_| crate::copy_to_clipboard(record.clone()),
                                        "Copy"
                                    }
                                }
                                // Checked only for the saved domain, not on every keystroke.
                                if saved_domain.as_deref() == Some(d.as_str()) {
                                    discover::DomainBadge { key: "{d}", space: shown_space.clone(), domain: d.clone() }
                                }
                            }
                        }
                    }
                }
                if !error().is_empty() {
                    p { class: "form-error", role: "alert", "{error}" }
                }
                div { class: "modal-actions",
                    if saved() {
                        span { class: "settings-hint", role: "status", "Saved." }
                    }
                    button {
                        class: "btn-accent",
                        disabled: busy(),
                        onclick: save,
                        "Save"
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
    fn a_link_makes_a_square_qr_code_with_a_path_per_dark_module() {
        let (width, dark) = qr_modules("harmony://join/AAAA").expect("fits");
        assert_eq!(dark.len(), width * width);
        let path = qr_path(width, &dark);
        assert_eq!(
            path.matches('M').count(),
            dark.iter().filter(|d| **d).count()
        );
        // The finder pattern's top-left module is dark, offset by the quiet zone.
        assert!(path.starts_with("M4 4h1v1h-1z"));
    }

    #[test]
    fn a_long_invite_link_still_fits_a_qr_code() {
        let link = format!("harmony://join/{}", "A".repeat(900));
        assert!(qr_modules(&link).is_some());
    }

    #[test]
    fn expiry_and_uses_read_naturally() {
        assert_eq!(expiry_text(None, 0), "never expires");
        assert_eq!(expiry_text(Some(10), 10), "expired");
        assert_eq!(expiry_text(Some(3 * DAY_MS), 0), "expires in 3 days");
        assert_eq!(expiry_text(Some(5 * HOUR_MS), 0), "expires in 5 hours");
        assert_eq!(expiry_text(Some(30_000), 0), "expires in 1 min");
        let mut entry = InviteEntry {
            key: harmony_core_types::InviteKey([0; 32]),
            creator: IdentityId([0; 32]),
            created_ms: 0,
            expires_ms: None,
            max_uses: Some(10),
            uses: 3,
            approval: false,
            label: String::new(),
        };
        assert_eq!(uses_text(&entry), "3 / 10 uses");
        entry.max_uses = None;
        entry.uses = 1;
        assert_eq!(uses_text(&entry), "1 use");
    }

    #[test]
    fn tags_are_trimmed_lowercased_deduplicated_and_capped() {
        assert_eq!(parse_tags(" Rust, games ,,rust"), vec!["rust", "games"]);
        assert_eq!(parse_tags("a,b,c,d,e,f,g").len(), MAX_SPACE_TAGS);
        assert!(parse_tags("  ").is_empty());
    }

    #[test]
    fn the_default_expiry_is_seven_days() {
        assert_eq!(EXPIRY_CHOICES[DEFAULT_EXPIRY].1, Some(7 * DAY_MS));
    }
}
