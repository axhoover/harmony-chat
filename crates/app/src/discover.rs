//! The Discover tab (DEFERRED.md #117 follow-ups, design idea 13) and invite
//! embeds in chat (idea 5).
//!
//! There is no global index. Discover lists spaces whose invite links were
//! shared in the spaces you are already in, so every entry comes from a person
//! you share a space with (a "directory space" is simply a channel where people
//! post links). A preview card is fetched only when asked, from the invite's own
//! contacts, with a proof that we hold the invite.

use std::collections::HashMap;

use dioxus::prelude::*;
use harmony_core_types::{
    normalize_domain, DomainRecords, IdentityId, Message, SpaceCard, SpaceId,
};

use crate::helpers::{select_space, space_label};
use crate::invite;
use crate::state::{Modal, Ui};

/// One space found in a shared invite link.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SharedInvite {
    pub(crate) link: String,
    pub(crate) invite: invite::Invite,
    /// Where it was shared, by whom, and when (wall-clock ms of the post).
    pub(crate) shared_in: SpaceId,
    pub(crate) shared_by: IdentityId,
    pub(crate) shared_ms: u64,
    /// How many posts shared a link to this space.
    pub(crate) shares: usize,
}

/// Every space linked from a post in `messages`, newest share first, one entry
/// per space (its newest link), leaving out spaces in `exclude`.
pub(crate) fn shared_invites(
    messages: &HashMap<SpaceId, Vec<Message>>,
    exclude: &[SpaceId],
) -> Vec<SharedInvite> {
    let mut by_space: HashMap<SpaceId, SharedInvite> = HashMap::new();
    for (space, list) in messages {
        for message in list {
            let Some(post) = message.content.post() else {
                continue;
            };
            for link in invite::find_links(&post.text) {
                let Ok(inv) = invite::decode(&link) else {
                    continue;
                };
                if exclude.contains(&inv.space) {
                    continue;
                }
                let when = message.time.wall_clock_ms;
                let entry = by_space
                    .entry(inv.space.clone())
                    .or_insert_with(|| SharedInvite {
                        link: link.clone(),
                        invite: inv.clone(),
                        shared_in: space.clone(),
                        shared_by: message.author.clone(),
                        shared_ms: when,
                        shares: 0,
                    });
                entry.shares += 1;
                if when > entry.shared_ms {
                    entry.link = link;
                    entry.invite = inv;
                    entry.shared_in = space.clone();
                    entry.shared_by = message.author.clone();
                    entry.shared_ms = when;
                }
            }
        }
    }
    let mut out: Vec<SharedInvite> = by_space.into_values().collect();
    out.sort_by(|a, b| {
        b.shared_ms
            .cmp(&a.shared_ms)
            .then_with(|| a.invite.space.cmp(&b.invite.space))
    });
    out
}

/// Whether `entry` matches a search `query` (name hint, card name, description
/// or tags; case-insensitive). An empty query matches everything.
pub(crate) fn matches_query(entry: &SharedInvite, card: Option<&SpaceCard>, query: &str) -> bool {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return true;
    }
    let mut hay = entry.invite.name.to_lowercase();
    if let Some(card) = card {
        hay.push(' ');
        hay.push_str(&card.meta.name.to_lowercase());
        hay.push(' ');
        hay.push_str(&card.meta.description.to_lowercase());
        for tag in &card.meta.tags {
            hay.push(' ');
            hay.push_str(tag);
        }
    }
    query.split_whitespace().all(|word| hay.contains(word))
}

/// Open the join dialog with `link` filled in, or go to the space if we are in it.
pub(crate) fn open_invite(mut ui: Ui, link: &str) {
    let Ok(inv) = invite::decode(link) else {
        return;
    };
    if ui.spaces.peek().contains(&inv.space) || ui.joining.peek().contains(&inv.space) {
        ui.modal.set(Modal::None);
        select_space(ui, inv.space);
        return;
    }
    ui.join_prefill.set(link.to_string());
    ui.modal.set(Modal::AddSpace);
}

/// How long a domain's answer is trusted before the next view looks it up again
/// (so a domain that stops listing a space loses its mark).
pub(crate) const DOMAIN_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// Start looking up `domain`'s `_harmony` records unless they were looked up
/// within [`DOMAIN_CACHE_TTL`]. The answer lands in `ui.domains`.
pub(crate) fn check_domain(ui: Ui, domain: &str) {
    let Some(domain) = normalize_domain(domain) else {
        return;
    };
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    let mut domains = ui.domains;
    let mut checked = ui.domain_checked;
    if checked
        .peek()
        .get(&domain)
        .is_some_and(|at| at.elapsed() < DOMAIN_CACHE_TTL)
    {
        return;
    }
    checked
        .write()
        .insert(domain.clone(), std::time::Instant::now());
    // An older answer stays shown until the new one lands.
    if !domains.peek().contains_key(&domain) {
        domains.write().insert(domain.clone(), None);
    }
    spawn(async move {
        let result = session
            .handle
            .lookup_domain(&domain)
            .await
            .map_err(|e| e.to_string());
        domains.write().insert(domain, Some(result));
    });
}

/// Whether `domain` vouches for `space`, as far as we know now: `None` while
/// unknown or being looked up.
pub(crate) fn domain_vouches(
    domains: &HashMap<String, Option<Result<DomainRecords, String>>>,
    domain: &str,
    space: &SpaceId,
) -> Option<bool> {
    match domains.get(domain)? {
        None => None,
        Some(Ok(records)) => Some(records.vouches_for(space)),
        Some(Err(_)) => Some(false),
    }
}

/// A space's domain, shown only once the domain's records list the space
/// (an unverified claim shows nothing).
#[component]
pub(crate) fn DomainBadge(space: SpaceId, domain: String) -> Element {
    let ui = use_context::<Ui>();
    let lookup = domain.clone();
    use_hook(move || check_domain(ui, &lookup));
    let vouched = domain_vouches(&ui.domains.read(), &domain, &space);
    match vouched {
        Some(true) => rsx! {
            span {
                class: "domain-badge",
                title: "{domain} lists this space in its DNS records",
                span { class: "domain-badge-mark", "aria-hidden": "true", "✓" }
                span { class: "domain-badge-domain", "{domain}" }
                span { class: "domain-badge-note", "verified by DNS" }
            }
        },
        _ => rsx! {},
    }
}

/// The invite links `domain` publishes in its `_harmony` records, each with a
/// button that hands the link to `on_pick`.
#[component]
pub(crate) fn DomainInvites(domain: String, on_pick: EventHandler<String>) -> Element {
    let ui = use_context::<Ui>();
    let lookup = domain.clone();
    use_effect(use_reactive!(|lookup| check_domain(ui, &lookup)));
    let Some(normalized) = normalize_domain(&domain) else {
        return rsx! {};
    };
    let state = ui.domains.read().get(&normalized).cloned();
    match state {
        None | Some(None) => rsx! {
            div { class: "join-preview muted", "Looking up {normalized}…" }
        },
        Some(Some(Err(e))) => rsx! {
            div { class: "join-preview muted", "Could not look up {normalized}: {e}" }
        },
        Some(Some(Ok(records))) if records.invites.is_empty() => rsx! {
            div { class: "join-preview muted",
                "{normalized} publishes no Harmony invite. Its owner can add a TXT record at _harmony.{normalized} reading “v=harmony1 invite=<link>”."
            }
        },
        Some(Some(Ok(records))) => rsx! {
            for link in records.invites.clone() {
                {
                    let decoded = invite::decode(&link).ok();
                    let valid = decoded.is_some();
                    // A domain should list the space its invite leads to; if it
                    // does not, the record may have been tampered with on the way
                    // (plain DNS) or is stale.
                    let listed = decoded
                        .as_ref()
                        .is_some_and(|inv| records.vouches_for(&inv.space));
                    let hint = decoded
                        .map(|inv| inv.name)
                        .filter(|n| !n.is_empty())
                        .unwrap_or_else(|| "A space".to_string());
                    rsx! {
                        div { key: "{link}", class: "invite-embed",
                            div { class: "invite-embed-text",
                                span { class: "invite-embed-kicker", "Published by {normalized}" }
                                span { class: "invite-embed-name",
                                    if valid { "{hint}" } else { "An invite this version cannot read" }
                                }
                                if valid && !listed {
                                    span { class: "invite-embed-warning",
                                        "{normalized} does not list this space's id (no “space=” record), so this link cannot be checked against the domain."
                                    }
                                }
                            }
                            if valid {
                                button {
                                    class: "btn-accent",
                                    onclick: move |_| on_pick.call(link.clone()),
                                    "Use"
                                }
                            }
                        }
                    }
                }
            }
        },
    }
}

/// An invite link inside a post, shown as a small card with a Join button.
#[component]
pub(crate) fn InviteEmbed(link: String) -> Element {
    let ui = use_context::<Ui>();
    let Ok(inv) = invite::decode(&link) else {
        return rsx! {};
    };
    let member = ui.spaces.read().contains(&inv.space);
    let joining = ui.joining.read().contains(&inv.space);
    let name = if member {
        space_label(ui, &inv.space)
    } else if inv.name.is_empty() {
        "a Harmony space".to_string()
    } else {
        inv.name.clone()
    };
    let action = if member {
        "Open"
    } else if joining {
        "Joining…"
    } else {
        "Join"
    };
    rsx! {
        div { class: "invite-embed",
            div { class: "invite-embed-text",
                span { class: "invite-embed-kicker", "Invite to a space" }
                span { class: "invite-embed-name", "{name}" }
            }
            button {
                class: if member { "btn-ghost" } else { "btn-accent" },
                onclick: move |_| open_invite(ui, &link),
                "{action}"
            }
        }
    }
}

/// The Discover dialog: spaces shared in your spaces, searchable, previewed on
/// request.
#[component]
pub(crate) fn DiscoverModal() -> Element {
    let ui = use_context::<Ui>();
    let mut query = use_signal(String::new);
    let mut cards = use_signal(HashMap::<SpaceId, Result<SpaceCard, String>>::new);
    let mut domain = use_signal(String::new);
    let mut looked_up = use_signal(|| None::<String>);
    let close = move |_| ui.modal.clone().set(Modal::None);
    let mut look_up = move || {
        if let Some(d) = normalize_domain(&domain.peek()) {
            looked_up.set(Some(d));
        }
    };

    let exclude: Vec<SpaceId> = ui
        .spaces
        .read()
        .iter()
        .chain(ui.joining.read().iter())
        .cloned()
        .collect();
    let all = shared_invites(&ui.messages.read(), &exclude);
    let total = all.len();
    let shown: Vec<SharedInvite> = {
        let cards = cards.read();
        all.into_iter()
            .filter(|e| {
                let card = cards.get(&e.invite.space).and_then(|c| c.as_ref().ok());
                matches_query(e, card, &query())
            })
            .collect()
    };

    rsx! {
        div { class: "modal-scrim", onclick: close,
            div {
                class: "modal modal-wide discover",
                id: "discover-dialog",
                role: "dialog",
                "aria-modal": "true",
                "aria-labelledby": "discover-dialog-title",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if crate::a11y::is_escape(&e) {
                        ui.modal.clone().set(Modal::None);
                    }
                },
                crate::a11y::FocusScope { id: "discover-dialog", kind: crate::a11y::ScopeKind::Dialog }
                h3 { id: "discover-dialog-title", "Discover spaces" }
                p { class: "settings-hint",
                    "Spaces whose invite links were shared in your spaces. There is no global directory: everything here was posted by someone you share a space with."
                }
                input {
                    r#type: "search",
                    placeholder: "Search by name, description or tag",
                    "aria-label": "Search spaces",
                    value: "{query}",
                    oninput: move |e| query.set(e.value()),
                }
                div { class: "discover-domain",
                    input {
                        r#type: "text",
                        placeholder: "Find by domain, e.g. example.org",
                        "aria-label": "Find a space by domain",
                        value: "{domain}",
                        autocomplete: "off",
                        spellcheck: false,
                        oninput: move |e| domain.set(e.value()),
                        onkeydown: move |e| {
                            if e.key() == Key::Enter {
                                look_up();
                            }
                        },
                    }
                    button {
                        class: "btn-ghost",
                        disabled: normalize_domain(&domain()).is_none(),
                        onclick: move |_| look_up(),
                        "Look up"
                    }
                }
                if let Some(d) = looked_up() {
                    DomainInvites { key: "{d}", domain: d.clone(), on_pick: move |link: String| open_invite(ui, &link) }
                }
                if total == 0 {
                    div { class: "discover-empty",
                        "Nothing yet. When someone posts an invite link in one of your spaces, it shows up here. A space can keep a channel just for links to partner spaces."
                    }
                } else if shown.is_empty() {
                    div { class: "discover-empty", "No space matches “{query}”." }
                }
                ul { class: "discover-list",
                    for entry in shown {
                        {
                            let card = cards.read().get(&entry.invite.space).cloned();
                            let space_id = entry.invite.space.clone();
                            let fetch_inv = entry.invite.clone();
                            let link = entry.link.clone();
                            let shared_in = space_label(ui, &entry.shared_in);
                            let by = ui
                                .profiles
                                .read()
                                .get(&entry.shared_by)
                                .map(|p| p.display_name.clone())
                                .unwrap_or_else(|| crate::profile::short_label(&entry.shared_by));
                            let shares = if entry.shares > 1 {
                                format!(" · shared {} times", entry.shares)
                            } else {
                                String::new()
                            };
                            let hint = if entry.invite.name.is_empty() {
                                "Unnamed space".to_string()
                            } else {
                                entry.invite.name.clone()
                            };
                            rsx! {
                                li { key: "{space_id.to_hex()}", class: "discover-card",
                                    div { class: "discover-card-main",
                                        match &card {
                                            Some(Ok(card)) => {
                                                let members = if card.members == 1 {
                                                    "1 member".to_string()
                                                } else {
                                                    format!("{} members", card.members)
                                                };
                                                let tags = card.meta.tags.join(" · ");
                                                rsx! {
                                                    span { class: "join-preview-name", "{card.meta.name}" }
                                                    if !card.meta.description.is_empty() {
                                                        span { class: "join-preview-desc", "{card.meta.description}" }
                                                    }
                                                    span { class: "join-preview-meta", "{members}" }
                                                    if !tags.is_empty() {
                                                        span { class: "join-preview-tags", "{tags}" }
                                                    }
                                                    if let Some(domain) = card.meta.domain.clone() {
                                                        DomainBadge { space: space_id.clone(), domain }
                                                    }
                                                }
                                            }
                                            Some(Err(_)) => rsx! {
                                                span { class: "join-preview-name", "{hint}" }
                                                span { class: "join-preview-meta", "No member answered. The invite may have expired, or nobody is online." }
                                            },
                                            None => rsx! {
                                                span { class: "join-preview-name", "{hint}" }
                                            },
                                        }
                                        span { class: "discover-card-source", "Shared by {by} in {shared_in}{shares}" }
                                    }
                                    div { class: "discover-card-actions",
                                        if card.is_none() {
                                            button {
                                                class: "btn-ghost",
                                                onclick: move |_| {
                                                    let Some(session) = ui.session.peek().clone() else {
                                                        return;
                                                    };
                                                    let inv = fetch_inv.clone();
                                                    spawn(async move {
                                                        let space = inv.space.clone();
                                                        let result = session
                                                            .handle
                                                            .fetch_space_card(inv.space, inv.secret, inv.contacts)
                                                            .await
                                                            .map_err(|e| e.to_string());
                                                        cards.write().insert(space, result);
                                                    });
                                                },
                                                "Preview"
                                            }
                                        }
                                        button {
                                            class: "btn-accent",
                                            onclick: move |_| open_invite(ui, &link),
                                            "Join"
                                        }
                                    }
                                }
                            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use harmony_core_types::{ChannelId, Content, MessageId, Post, SendTime};

    fn link(space: u8, name: &str) -> String {
        invite::encode(&invite::Invite {
            version: invite::INVITE_VERSION,
            space: SpaceId([space; 32]),
            secret: [1; 32],
            name: name.into(),
            contacts: vec![harmony_transport::PeerAddr {
                endpoint_pubkey: [2; 32],
                direct_addrs: Vec::new(),
                relay_url: None,
            }],
            relay: None,
            topic_check: [3; 32],
        })
        .expect("encode")
    }

    fn post(id: u8, wall: u64, text: &str) -> Message {
        Message {
            id: MessageId([id; 32]),
            space: SpaceId([100; 32]),
            author: IdentityId([id; 32]),
            time: SendTime {
                logical: wall,
                wall_clock_ms: wall,
            },
            lifetime_ms: None,
            content: Content::Post(Post {
                text: text.into(),
                channel: ChannelId::GENERAL,
                ..Post::default()
            }),
        }
    }

    #[test]
    fn shared_links_are_one_per_space_newest_first_minus_our_spaces() {
        let mut messages = HashMap::new();
        messages.insert(
            SpaceId([100; 32]),
            vec![
                post(1, 10, &format!("try {}", link(1, "Rust"))),
                post(2, 30, &format!("also {}", link(2, "Games"))),
                post(3, 20, &format!("again {}", link(1, "Rust Club"))),
                post(4, 40, &format!("ours {}", link(9, "Mine"))),
            ],
        );
        let got = shared_invites(&messages, &[SpaceId([9; 32])]);
        let names: Vec<&str> = got.iter().map(|e| e.invite.name.as_str()).collect();
        assert_eq!(names, vec!["Games", "Rust Club"]);
        assert_eq!(got[1].shares, 2);
        assert_eq!(got[1].shared_by, IdentityId([3; 32]));
    }

    #[test]
    fn a_domain_vouches_only_once_its_records_list_the_space() {
        let space = SpaceId([7; 32]);
        let mut domains = HashMap::new();
        assert_eq!(domain_vouches(&domains, "example.org", &space), None);
        domains.insert("example.org".to_string(), None);
        assert_eq!(domain_vouches(&domains, "example.org", &space), None);
        domains.insert(
            "example.org".to_string(),
            Some(Ok(DomainRecords::parse(&[
                harmony_core_types::space_txt_record(&SpaceId([8; 32])),
            ]))),
        );
        assert_eq!(domain_vouches(&domains, "example.org", &space), Some(false));
        domains.insert(
            "example.org".to_string(),
            Some(Ok(DomainRecords::parse(&[
                harmony_core_types::space_txt_record(&space),
            ]))),
        );
        assert_eq!(domain_vouches(&domains, "example.org", &space), Some(true));
        domains.insert("example.org".to_string(), Some(Err("timeout".into())));
        assert_eq!(domain_vouches(&domains, "example.org", &space), Some(false));
    }

    #[test]
    fn search_matches_every_word_in_the_hint_or_the_card() {
        let mut messages = HashMap::new();
        messages.insert(SpaceId([100; 32]), vec![post(1, 1, &link(1, "Rust Club"))]);
        let entry = &shared_invites(&messages, &[])[0];
        assert!(matches_query(entry, None, ""));
        assert!(matches_query(entry, None, "rust"));
        assert!(!matches_query(entry, None, "games"));
        let card = SpaceCard {
            meta: harmony_core_types::SpaceMeta {
                name: "Rust Club".into(),
                description: "Weekly meetups".into(),
                tags: vec!["gamedev".into()],
                ..Default::default()
            },
            members: 3,
        };
        assert!(matches_query(entry, Some(&card), "club gamedev"));
        assert!(matches_query(entry, Some(&card), "WEEKLY"));
    }
}
