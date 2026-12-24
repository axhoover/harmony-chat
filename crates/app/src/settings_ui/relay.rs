//! Space settings → Relay (`docs/relay.md`): an optional, always-on folder on a
//! WebDAV server (a Nextcloud share link) that holds the space's sealed messages
//! so members need not be online at the same time.
//!
//! Safety is the point of this screen. A Nextcloud ACCOUNT address is refused
//! (`DepotConfig::validate`), the folder must hold nothing but Harmony's files
//! (checked by "Test and save" before anything is saved, and by every member's
//! client before it writes), and the advanced login says plainly that every member
//! receives it. The UI decides nothing: the space context (Manage space) does.

use dioxus::prelude::*;
use harmony_core_types::{
    nextcloud_share_config, ContextEdit, DepotConfig, DepotMode, Permissions, SpaceId,
    DEFAULT_DEPOT_MAX_MB, DEFAULT_DEPOT_MEDIA_FILE_MB, DEFAULT_DEPOT_MEDIA_MB,
    DEFAULT_DEPOT_RETENTION_DAYS, MAX_DEPOT_MAX_MB, MAX_DEPOT_MEDIA_FILE_MB, MAX_DEPOT_MEDIA_MB,
    MAX_DEPOT_RETENTION_DAYS, MIN_DEPOT_MAX_MB, MIN_DEPOT_RETENTION_DAYS,
};
use harmony_engine::DepotStatus;

use super::index::Section;
use super::{ctl, Block, Row, SectionBlock};
use crate::roles_ui;
use crate::state::Ui;

/// The relay's limits as typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Limits {
    pub(crate) retention_days: u16,
    pub(crate) max_mb: u32,
    /// The file buffer; 0 = files do not go through the relay.
    pub(crate) media_mb: u32,
    pub(crate) media_file_mb: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            retention_days: DEFAULT_DEPOT_RETENTION_DAYS,
            max_mb: DEFAULT_DEPOT_MAX_MB,
            media_mb: DEFAULT_DEPOT_MEDIA_MB,
            media_file_mb: DEFAULT_DEPOT_MEDIA_FILE_MB,
        }
    }
}

impl Limits {
    fn of(config: &DepotConfig) -> Self {
        Self {
            retention_days: config.retention_days,
            max_mb: config.max_mb,
            media_mb: config.media_mb,
            media_file_mb: config.media_file_mb,
        }
    }

    /// Parse the four fields, or say what is wrong (pure, tested).
    pub(crate) fn parse(
        days: &str,
        max_mb: &str,
        media_mb: &str,
        file_mb: &str,
    ) -> Result<Self, String> {
        let retention_days = match days.trim().parse::<u16>() {
            Ok(d) if (MIN_DEPOT_RETENTION_DAYS..=MAX_DEPOT_RETENTION_DAYS).contains(&d) => d,
            _ => {
                return Err(format!(
                    "Keep files for {MIN_DEPOT_RETENTION_DAYS} to {MAX_DEPOT_RETENTION_DAYS} days."
                ))
            }
        };
        let max_mb = match max_mb.trim().parse::<u32>() {
            Ok(m) if (MIN_DEPOT_MAX_MB..=MAX_DEPOT_MAX_MB).contains(&m) => m,
            _ => {
                return Err(format!(
                    "The message limit must be {MIN_DEPOT_MAX_MB} to {MAX_DEPOT_MAX_MB} MB."
                ))
            }
        };
        let media_mb = match media_mb.trim().parse::<u32>() {
            Ok(m) if m <= MAX_DEPOT_MEDIA_MB => m,
            _ => {
                return Err(format!(
                    "The file buffer must be 0 (off) to {MAX_DEPOT_MEDIA_MB} MB."
                ))
            }
        };
        let media_file_mb = match file_mb.trim().parse::<u32>() {
            Ok(m) if (1..=MAX_DEPOT_MEDIA_FILE_MB).contains(&m) && (media_mb == 0 || m <= media_mb) => m,
            _ => {
                return Err(format!(
                    "The largest file must be 1 to {MAX_DEPOT_MEDIA_FILE_MB} MB, and no bigger than the file buffer."
                ))
            }
        };
        Ok(Self {
            retention_days,
            max_mb,
            media_mb,
            media_file_mb,
        })
    }
}

/// What the person typed, turned into a config (pure, tested).
pub(crate) fn config_from_form(
    link: &str,
    link_password: &str,
    advanced: Option<(&str, &str, &str)>,
    mode: DepotMode,
    limits: Limits,
    current: Option<&DepotConfig>,
) -> Result<DepotConfig, String> {
    let mut config =
        if let Some((url, user, password)) = advanced.filter(|(u, _, _)| !u.trim().is_empty()) {
            DepotConfig {
                url: url.trim().trim_end_matches('/').to_string(),
                username: user.trim().to_string(),
                password: password.to_string(),
                ..DepotConfig::new("")
            }
        } else if !link.trim().is_empty() {
            nextcloud_share_config(link, link_password).ok_or_else(|| {
                "That is not a Nextcloud share link. It looks like https://your-cloud/s/AbC123."
                    .to_string()
            })?
        } else if let Some(current) = current {
            // Only the mode or a limit changed: keep the saved folder and login.
            current.clone()
        } else {
            return Err("Paste the folder's share link first.".into());
        };
    config.mode = mode;
    config.retention_days = limits.retention_days;
    config.max_mb = limits.max_mb;
    config.media_mb = limits.media_mb;
    config.media_file_mb = limits.media_file_mb;
    config.validate().map_err(|e| e.to_string())?;
    Ok(config)
}

fn mode_label(mode: DepotMode) -> &'static str {
    match mode {
        DepotMode::DepotAndPeers => "Relay and peers",
        DepotMode::DepotOnly => "Relay only",
    }
}

/// One sentence for a relay's health.
pub(crate) fn status_text(status: Option<&DepotStatus>, configured: bool) -> String {
    match (status, configured) {
        (_, false) | (Some(DepotStatus::Off), _) => {
            "No relay: messages travel only between members who are online at the same time.".into()
        }
        (Some(DepotStatus::Ok), true) => {
            "Working: messages wait at the relay for members who are offline.".into()
        }
        (Some(DepotStatus::Failing { error }), true) => format!("Not working: {error}. Retrying."),
        (Some(DepotStatus::Connecting) | None, true) => "Connecting to the relay…".into(),
    }
}

#[component]
pub(crate) fn RelaySection(space: SpaceId) -> Element {
    let ui = use_context::<Ui>();
    let current = ui.contexts.read().get(&space).and_then(|c| c.depot.clone());
    let status = ui.depot_status.read().get(&space).cloned();
    let may_edit = roles_ui::allowed(ui, &space, Permissions::MANAGE_SPACE);

    let mut link = use_signal(String::new);
    let mut link_password = use_signal(String::new);
    let mut show_advanced = use_signal(|| false);
    let mut url = use_signal(String::new);
    let mut user = use_signal(String::new);
    let mut password = use_signal(String::new);
    let initial_mode = current
        .as_ref()
        .map_or(DepotMode::DepotAndPeers, |c| c.mode);
    let initial = current.as_ref().map_or_else(Limits::default, Limits::of);
    let mut mode = use_signal(|| initial_mode);
    let mut days = use_signal(|| initial.retention_days.to_string());
    let mut max_mb = use_signal(|| initial.max_mb.to_string());
    let mut media_mb = use_signal(|| initial.media_mb.to_string());
    let mut media_file_mb = use_signal(|| initial.media_file_mb.to_string());
    let mut message = use_signal(String::new);
    let mut busy = use_signal(|| false);

    let status_line = status_text(status.as_ref(), current.is_some());
    let where_line = current.as_ref().map(|c| {
        let files = if c.media_mb == 0 {
            "files only peer to peer".to_string()
        } else {
            format!(
                "files up to {} MB in a {} MB buffer",
                c.media_file_mb, c.media_mb
            )
        };
        format!(
            "Relay at {} · {} · kept up to {} days · messages at most {} MB · {files}",
            c.host(),
            mode_label(c.mode),
            c.retention_days,
            c.max_mb
        )
    });

    let save_space = space.clone();
    let saved = current.clone();
    let save = move |_| {
        let Some(session) = ui.session.peek().clone() else {
            return;
        };
        let limits = match Limits::parse(
            &days.peek(),
            &max_mb.peek(),
            &media_mb.peek(),
            &media_file_mb.peek(),
        ) {
            Ok(limits) => limits,
            Err(e) => {
                message.set(e);
                return;
            }
        };
        let advanced = show_advanced.peek().then(|| {
            (
                url.peek().clone(),
                user.peek().clone(),
                password.peek().clone(),
            )
        });
        let config = match config_from_form(
            &link.peek(),
            &link_password.peek(),
            advanced
                .as_ref()
                .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str())),
            *mode.peek(),
            limits,
            saved.as_ref(),
        ) {
            Ok(config) => config,
            Err(e) => {
                message.set(e);
                return;
            }
        };
        let space = save_space.clone();
        busy.set(true);
        message.set("Checking the folder…".into());
        spawn(async move {
            // Nothing is saved unless the folder is dedicated and writable.
            if let Err(e) = session
                .handle
                .test_depot(space.clone(), config.clone())
                .await
            {
                message.set(e.to_string());
                busy.set(false);
                return;
            }
            match session
                .handle
                .edit_space_context(space, ContextEdit::SetDepot(Some(config)))
                .await
            {
                Ok(()) => {
                    link.set(String::new());
                    link_password.set(String::new());
                    password.set(String::new());
                    message.set("Saved. Every member will start using the relay.".into());
                }
                Err(e) => message.set(e.to_string()),
            }
            busy.set(false);
        });
    };
    let remove_space = space.clone();
    let remove = move |_| {
        let Some(session) = ui.session.peek().clone() else {
            return;
        };
        let space = remove_space.clone();
        busy.set(true);
        spawn(async move {
            match session
                .handle
                .edit_space_context(space, ContextEdit::SetDepot(None))
                .await
            {
                Ok(()) => message.set("Relay removed. Messages travel peer to peer only.".into()),
                Err(e) => message.set(e.to_string()),
            }
            busy.set(false);
        });
    };

    rsx! {
        SectionBlock { section: Section::SpaceRelay,
            Block { id: "relay-status",
                p { class: "settings-hint", role: "status", "{status_line}" }
                if let Some(line) = where_line.clone() {
                    p { class: "settings-hint", "{line}" }
                }
                if !may_edit {
                    p { class: "settings-hint",
                        "Only members who can manage the space can change the relay."
                    }
                }
            }
            if may_edit {
                Block { id: "relay-setup",
                    ol { class: "relay-steps",
                        li { "In Nextcloud, make a NEW, EMPTY folder just for Harmony (for example “harmony-relay”). Never use a folder that holds other files, or a parent of other synced folders." }
                        li { "Share that folder by link with “Allow upload and editing”. A link password is optional." }
                        li { "Paste the link below and press Test and save. Harmony refuses a folder that already holds other files." }
                    }
                    p { class: "settings-hint",
                        "Everyone in the space can use this link, so it reaches only that one folder, never the rest of your account. What Harmony stores there is sealed: the folder's owner sees only unreadable files."
                    }
                    p { class: "settings-hint",
                        "Someone who leaves or is removed keeps the link: they cannot read messages, but they can still see the folder and change or delete its files. To shut them out, make a new share link for the SAME folder, delete the old link, and paste the new one here. Members who were offline meanwhile pick it up from other members."
                    }
                }
                Row { id: "relay-link",
                    div { class: "relay-fields",
                        input {
                            id: ctl("relay-link"),
                            r#type: "url",
                            placeholder: "https://cloud.example.com/s/AbC123",
                            autocomplete: "off",
                            value: "{link}",
                            oninput: move |e| link.set(e.value()),
                        }
                        input {
                            r#type: "password",
                            "aria-label": "Link password (if the share has one)",
                            placeholder: "Link password (optional)",
                            autocomplete: "off",
                            value: "{link_password}",
                            oninput: move |e| link_password.set(e.value()),
                        }
                    }
                }
                Row { id: "relay-mode",
                    select {
                        id: ctl("relay-mode"),
                        onchange: move |e| {
                            mode.set(if e.value() == "only" {
                                DepotMode::DepotOnly
                            } else {
                                DepotMode::DepotAndPeers
                            })
                        },
                        option { value: "peers", selected: *mode.read() == DepotMode::DepotAndPeers, "{mode_label(DepotMode::DepotAndPeers)}" }
                        option { value: "only", selected: *mode.read() == DepotMode::DepotOnly, "{mode_label(DepotMode::DepotOnly)}" }
                    }
                }
                Row { id: "relay-retention",
                    input {
                        id: ctl("relay-retention"),
                        r#type: "number",
                        min: "{MIN_DEPOT_RETENTION_DAYS}",
                        max: "{MAX_DEPOT_RETENTION_DAYS}",
                        value: "{days}",
                        oninput: move |e| days.set(e.value()),
                    }
                }
                Row { id: "relay-max",
                    input {
                        id: ctl("relay-max"),
                        r#type: "number",
                        min: "{MIN_DEPOT_MAX_MB}",
                        max: "{MAX_DEPOT_MAX_MB}",
                        value: "{max_mb}",
                        oninput: move |e| max_mb.set(e.value()),
                    }
                }
                Row { id: "relay-media",
                    input {
                        id: ctl("relay-media"),
                        r#type: "number",
                        min: "0",
                        max: "{MAX_DEPOT_MEDIA_MB}",
                        value: "{media_mb}",
                        oninput: move |e| media_mb.set(e.value()),
                    }
                }
                Row { id: "relay-media-file",
                    input {
                        id: ctl("relay-media-file"),
                        r#type: "number",
                        min: "1",
                        max: "{MAX_DEPOT_MEDIA_FILE_MB}",
                        value: "{media_file_mb}",
                        oninput: move |e| media_file_mb.set(e.value()),
                    }
                }
                Block { id: "relay-advanced",
                    label { class: "relay-check",
                        input {
                            id: ctl("relay-advanced"),
                            r#type: "checkbox",
                            checked: *show_advanced.read(),
                            onchange: move |e| show_advanced.set(e.checked()),
                        }
                        " Use another WebDAV server with a user name and password"
                    }
                    if *show_advanced.read() {
                        p { class: "settings-hint relay-warning", role: "note",
                            "Every member of the space receives this login. Use a login made only for this, that can reach only this one folder, never your own account. Nextcloud account addresses (…/remote.php/…) are refused: use a share link instead."
                        }
                        div { class: "relay-fields",
                            input {
                                r#type: "url",
                                "aria-label": "WebDAV folder address",
                                placeholder: "https://dav.example.com/harmony",
                                autocomplete: "off",
                                value: "{url}",
                                oninput: move |e| url.set(e.value()),
                            }
                            input {
                                r#type: "text",
                                "aria-label": "User name",
                                placeholder: "User name",
                                autocomplete: "off",
                                value: "{user}",
                                oninput: move |e| user.set(e.value()),
                            }
                            input {
                                r#type: "password",
                                "aria-label": "Password",
                                placeholder: "Password",
                                autocomplete: "off",
                                value: "{password}",
                                oninput: move |e| password.set(e.value()),
                            }
                        }
                    }
                }
                Row { id: "relay-save",
                    div { class: "relay-actions",
                        button {
                            id: ctl("relay-save"),
                            class: "btn-accent",
                            disabled: *busy.read(),
                            onclick: save,
                            "Test and save"
                        }
                        if current.is_some() {
                            button {
                                class: "btn-ghost",
                                disabled: *busy.read(),
                                onclick: remove,
                                "Remove relay"
                            }
                        }
                    }
                }
                if !message.read().is_empty() {
                    p { class: "settings-hint", role: "status", "aria-live": "polite", "{message}" }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_share_link_becomes_a_config_and_the_mode_and_retention_apply() {
        let config = config_from_form(
            "https://cloud.example.com/s/AbC123",
            "pw",
            None,
            DepotMode::DepotOnly,
            Limits {
                retention_days: 7,
                ..Limits::default()
            },
            None,
        )
        .expect("config");
        assert_eq!(
            config.url,
            "https://cloud.example.com/public.php/dav/files/AbC123"
        );
        assert_eq!(config.username, "anonymous");
        assert_eq!(config.password, "pw");
        assert_eq!(config.mode, DepotMode::DepotOnly);
        assert_eq!(config.retention_days, 7);
    }

    #[test]
    fn an_account_address_is_refused_even_in_advanced() {
        let err = config_from_form(
            "",
            "",
            Some((
                "https://cloud.example.com/remote.php/dav/files/alex/harmony",
                "alex",
                "app-pw",
            )),
            DepotMode::DepotAndPeers,
            Limits {
                retention_days: 30,
                ..Limits::default()
            },
            None,
        )
        .expect_err("refused");
        assert!(err.contains("ACCOUNT"), "{err}");
        assert!(config_from_form(
            "https://cloud.example.com/f/1",
            "",
            None,
            DepotMode::DepotAndPeers,
            Limits {
                retention_days: 30,
                ..Limits::default()
            },
            None
        )
        .is_err());
        assert!(config_from_form(
            "",
            "",
            None,
            DepotMode::DepotAndPeers,
            Limits {
                retention_days: 30,
                ..Limits::default()
            },
            None
        )
        .is_err());
    }

    #[test]
    fn with_nothing_typed_the_saved_folder_keeps_and_only_the_mode_changes() {
        let saved = DepotConfig::new("https://dav.example.com/h");
        let config = config_from_form(
            "",
            "",
            None,
            DepotMode::DepotOnly,
            Limits {
                retention_days: 9,
                ..Limits::default()
            },
            Some(&saved),
        )
        .expect("config");
        assert_eq!(config.url, saved.url);
        assert_eq!(config.mode, DepotMode::DepotOnly);
        assert_eq!(config.retention_days, 9);
    }

    #[test]
    fn limits_parse_and_reach_the_config() {
        let limits = Limits::parse("7", "64", "0", "300").expect("files off");
        assert_eq!(limits.media_mb, 0);
        let limits = Limits::parse(" 30 ", "512", "2048", "250").expect("limits");
        let config = config_from_form(
            "https://c.example.com/s/AbC",
            "",
            None,
            DepotMode::DepotAndPeers,
            limits,
            None,
        )
        .expect("config");
        assert_eq!((config.media_mb, config.media_file_mb), (2048, 250));
        assert!(Limits::parse("30", "512", "100", "101").is_err());
        assert!(Limits::parse("30", "512", "1024", "0").is_err());
        assert!(Limits::parse("30", "512", "1024", "301").is_err());
        assert!(Limits::parse("30", "512", "-1", "10").is_err());
        assert!(Limits::parse("0", "512", "1024", "10").is_err());
        assert!(Limits::parse("30", "8", "1024", "10").is_err());
        assert_eq!(
            Limits::parse("30", "512", "1024", "100"),
            Ok(Limits::default())
        );
    }

    #[test]
    fn status_sentences() {
        assert!(status_text(None, false).starts_with("No relay"));
        assert!(status_text(Some(&DepotStatus::Ok), true).starts_with("Working"));
        assert!(status_text(
            Some(&DepotStatus::Failing {
                error: "down".into()
            }),
            true
        )
        .contains("down"));
    }
}
