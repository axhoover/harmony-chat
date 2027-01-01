//! The settings SEARCH INDEX: every section of the two settings dialogs (your
//! settings and a space's settings) and every searchable row in them, with its label,
//! hint and extra keywords. Pure data plus a pure matcher, so search is unit-tested
//! with no GUI.
//!
//! The index is the single source of each row's label and hint: a section renders a
//! row as `Row { id: "appearance-theme", .. }` and the row reads its text from here.
//! `tests::every_row_id_in_the_sections_is_indexed` scans the section sources, so a
//! row that is rendered but not indexed (or indexed but never rendered) fails a test.

/// A heading in the dialog's left nav, grouping sections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Group {
    Account,
    App,
    Space,
}

impl Group {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Group::Account => "Account",
            Group::App => "App",
            Group::Space => "Space",
        }
    }
}

/// One section of a settings dialog: a nav item and a block of rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Section {
    Profile,
    Devices,
    Privacy,
    Appearance,
    Accessibility,
    Voice,
    Notifications,
    Keybinds,
    Advanced,
    Updates,
    SpaceOverview,
    SpaceRoles,
    SpaceMembers,
    SpaceInvites,
    SpaceChannels,
    SpaceEmoji,
    SpaceNotifications,
    SpaceRelay,
    SpaceDanger,
}

/// The user dialog's sections, in nav order.
pub(crate) const USER_SECTIONS: &[Section] = &[
    Section::Profile,
    Section::Devices,
    Section::Privacy,
    Section::Appearance,
    Section::Accessibility,
    Section::Voice,
    Section::Notifications,
    Section::Keybinds,
    Section::Advanced,
    Section::Updates,
];

/// The space dialog's sections, in nav order (Discord's server settings order:
/// the space itself, its people, its parts, your own preference, then the
/// irreversible actions last).
pub(crate) const SPACE_SECTIONS: &[Section] = &[
    Section::SpaceOverview,
    Section::SpaceRoles,
    Section::SpaceMembers,
    Section::SpaceInvites,
    Section::SpaceChannels,
    Section::SpaceEmoji,
    Section::SpaceNotifications,
    Section::SpaceRelay,
    Section::SpaceDanger,
];

impl Section {
    /// Stable key: the section's DOM anchor is `settings-{key}`.
    pub(crate) fn key(self) -> &'static str {
        match self {
            Section::Profile => "profile",
            Section::Devices => "devices",
            Section::Privacy => "privacy",
            Section::Appearance => "appearance",
            Section::Accessibility => "accessibility",
            Section::Voice => "voice",
            Section::Notifications => "notifications",
            Section::Keybinds => "keybinds",
            Section::Advanced => "advanced",
            Section::Updates => "updates",
            Section::SpaceOverview => "space-overview",
            Section::SpaceChannels => "space-channels",
            Section::SpaceEmoji => "space-emoji",
            Section::SpaceMembers => "space-members",
            Section::SpaceNotifications => "space-notifications",
            Section::SpaceRoles => "space-roles",
            Section::SpaceInvites => "space-invites",
            Section::SpaceDanger => "space-danger",
            Section::SpaceRelay => "space-relay",
        }
    }

    /// The nav label and section heading.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Section::Profile => "My profile",
            Section::Devices => "Devices & sign-in",
            Section::Privacy => "Privacy & safety",
            Section::Appearance => "Appearance",
            Section::Accessibility => "Accessibility",
            Section::Voice => "Voice & video",
            Section::Notifications => "Notifications",
            Section::Keybinds => "Keyboard shortcuts",
            Section::Advanced => "Advanced",
            Section::Updates => "Updates & about",
            Section::SpaceOverview => "Overview",
            Section::SpaceChannels => "Channels",
            Section::SpaceEmoji => "Emoji",
            Section::SpaceMembers => "Members",
            Section::SpaceNotifications => "Notifications",
            Section::SpaceRoles => "Roles",
            Section::SpaceInvites => "Invites",
            Section::SpaceDanger => "Danger zone",
            Section::SpaceRelay => "Relay",
        }
    }

    /// A one-line introduction under the heading ("" = none).
    pub(crate) fn intro(self) -> &'static str {
        match self {
            Section::Profile => {
                "Your name, colour, picture and status are shown on your messages and sent to the people in your spaces."
            }
            Section::Privacy => "What others can see about you, and how long your messages last.",
            Section::Accessibility => {
                "Make Harmony easier to read and use. These apply only on this device."
            }
            Section::Voice => {
                "Self-test plays your microphone straight back through your speaker (no network), with the voice processing below applied, so you can hear what others will hear."
            }
            Section::Notifications => {
                "Choose what makes Harmony notify you. Setting your availability to Do not disturb silences everything."
            }
            Section::SpaceRoles => {
                "Roles decide who can invite, manage channels, remove messages and remove members. The owner and anyone with Manage roles can change them."
            }
            Section::SpaceMembers => {
                "Changes here reach members who are offline when they next connect: nobody needs to be online at the same time."
            }
            Section::SpaceDanger => {
                "These cannot be undone. Each one reaches every member, including those offline right now, when they next connect."
            }
            Section::SpaceRelay => {
                "An optional always-on folder (for example a Nextcloud share link) that keeps this space's sealed messages, so members need not be online at the same time."
            }
            _ => "",
        }
    }

    /// Words that find every row of the section ("" = none), beyond its label.
    pub(crate) fn keywords(self) -> &'static str {
        match self {
            Section::Profile => "account me",
            Section::Voice => "audio sound call calls camera",
            Section::Notifications => "alerts",
            Section::Accessibility => "a11y",
            Section::Updates => "upgrade",
            Section::SpaceRoles => "admin permissions moderation",
            Section::SpaceDanger => "owner",
            Section::SpaceRelay => "nextcloud webdav server offline store forward always on",
            _ => "",
        }
    }

    pub(crate) fn group(self) -> Group {
        match self {
            Section::Profile | Section::Devices | Section::Privacy => Group::Account,
            Section::Appearance
            | Section::Accessibility
            | Section::Voice
            | Section::Notifications
            | Section::Keybinds
            | Section::Advanced
            | Section::Updates => Group::App,
            _ => Group::Space,
        }
    }

    /// Recover a section from its DOM anchor id (`settings-{key}`), for scroll-spy.
    pub(crate) fn from_anchor(id: &str) -> Option<Self> {
        let key = id.strip_prefix("settings-")?;
        USER_SECTIONS
            .iter()
            .chain(SPACE_SECTIONS)
            .copied()
            .find(|s| s.key() == key)
    }
}

/// One searchable row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    /// Stable id: the row's DOM id is `set-{id}` (and its control's `ctl-{id}`).
    pub(crate) id: &'static str,
    pub(crate) section: Section,
    pub(crate) label: &'static str,
    /// Help text under the label ("" = none).
    pub(crate) hint: &'static str,
    /// Extra words a person might search for (synonyms), never shown.
    pub(crate) keywords: &'static str,
}

const fn e(
    id: &'static str,
    section: Section,
    label: &'static str,
    hint: &'static str,
    keywords: &'static str,
) -> Entry {
    Entry {
        id,
        section,
        label,
        hint,
        keywords,
    }
}

use Section as S;

/// Every searchable row, grouped by section in render order.
pub(crate) const ENTRIES: &[Entry] = &[
    // --- My profile ---
    e("profile-name", S::Profile, "Display name", "", "username nickname nick"),
    e("profile-color", S::Profile, "Name colour", "Your colour on your name and messages.", "color colour accent"),
    e("profile-about", S::Profile, "About me", "A short line on your profile card.", "bio status description"),
    e(
        "profile-availability",
        S::Profile,
        "Availability",
        "Shown on your presence dot while you are online, with an optional custom message.",
        "status away busy do not disturb dnd online presence custom",
    ),
    e(
        "profile-avatar",
        S::Profile,
        "Profile picture",
        "Any size of PNG, JPEG, WebP or GIF (HEIC on a Mac); you frame it, then it is scaled to 256 × 256. A moving GIF keeps its first frame.",
        "avatar image photo picture crop zoom",
    ),
    // --- Devices & sign-in ---
    e("devices-list", S::Devices, "Your devices", "", "device link linked laptop phone computer remove revoke code pair"),
    e("devices-signout", S::Devices, "Sign out", "", "logout log out stay signed in keychain erase password"),
    // --- Privacy & safety ---
    e(
        "privacy-typing",
        S::Privacy,
        "Show when I'm typing",
        "People in the channel see “typing…” while you write there.",
        "typing indicator",
    ),
    e(
        "privacy-lifetime",
        S::Privacy,
        "Auto-delete my messages",
        "Messages you send disappear for everyone after this long. The choice travels with each message.",
        "disappearing ephemeral expire delete retention lifetime",
    ),
    e(
        "privacy-dm-requests",
        S::Privacy,
        "Message requests",
        "Who you share a space with can ask to message you. Turn a space off to refuse requests from its members.",
        "direct messages dm requests private message inbox strangers",
    ),
    e(
        "privacy-blocked",
        S::Privacy,
        "Blocked people",
        "They can't message you, their posts in your spaces are folded away and they are silent in calls. They are not told.",
        "block unblock blocked ignore mute harass",
    ),
    e(
        "privacy-account",
        S::Privacy,
        "Your account ID",
        "Read it to someone over another channel so they can check they have the real you.",
        "identity fingerprint verify safety number id",
    ),
    e(
        "privacy-encryption",
        S::Privacy,
        "Encryption",
        "",
        "e2ee end-to-end mls post-quantum pq security keys",
    ),
    // --- Appearance ---
    e("appearance-theme", S::Appearance, "Theme", "", "dark light mode colour color scheme system"),
    e(
        "appearance-density",
        S::Appearance,
        "Message density",
        "How tightly messages are packed. Automatic is compact on a phone and cozy on a wider window.",
        "compact cozy dense spacing avatar size phone mobile",
    ),
    e(
        "appearance-name-colors",
        S::Appearance,
        "Coloured names",
        "Show each person's chosen colour on their name.",
        "name color colour author",
    ),
    e(
        "appearance-call-indicator",
        S::Appearance,
        "Space call indicator",
        "How an active voice call shows on a space in the sidebar.",
        "voice call sidebar rail count",
    ),
    e(
        "appearance-css",
        S::Appearance,
        "Custom CSS",
        "Layer your own stylesheet over the built-in theme. Download the default theme as a starting point; Clear reverts a broken layout.",
        "stylesheet theme css import advanced",
    ),
    // --- Accessibility ---
    e("a11y-text-size", S::Accessibility, "Text size", "", "font zoom scale bigger larger smaller"),
    e("a11y-motion", S::Accessibility, "Motion", "", "animation reduce reduced motion"),
    e("a11y-contrast", S::Accessibility, "Contrast", "", "high contrast"),
    e("a11y-underline", S::Accessibility, "Always underline links", "", "links underline"),
    e("a11y-line-height", S::Accessibility, "Line height", "Space between lines of message text.", "spacing reading dyslexia"),
    e("a11y-letter-spacing", S::Accessibility, "Letter spacing", "", "spacing reading dyslexia tracking"),
    e("a11y-word-spacing", S::Accessibility, "Word spacing", "", "spacing reading dyslexia"),
    e(
        "a11y-announce",
        S::Accessibility,
        "Screen reader announcements",
        "What a screen reader reads out as it happens.",
        "screen reader voiceover narrator nvda jaws orca live region",
    ),
    // --- Voice & video ---
    e("voice-self-test", S::Voice, "Audio self-test", "Turn it off before joining a call; both use the same device.", "test mic microphone hear myself"),
    e("voice-input", S::Voice, "Microphone", "Applies to your next call.", "input mic device"),
    e("voice-output", S::Voice, "Speaker", "Applies to your next call.", "output headphones device"),
    e(
        "voice-echo",
        S::Voice,
        "Echo cancellation",
        "Keeps others from hearing themselves when you use speakers instead of headphones.",
        "aec echo",
    ),
    e(
        "voice-noise",
        S::Voice,
        "Noise suppression",
        "Filters steady background noise such as fans, hum and hiss from your mic.",
        "noise background fan",
    ),
    e(
        "voice-gain",
        S::Voice,
        "Automatic gain",
        "Evens out your mic level so you are not too quiet or too loud.",
        "agc volume level",
    ),
    e(
        "video-resolution",
        S::Voice,
        "Screen-share resolution",
        "Higher looks sharper but uses more CPU and bandwidth. Original sends the screen or window at its own size. Applies to your next share.",
        "screen share quality 720p 1080p original native ultrawide",
    ),
    e("video-fps", S::Voice, "Screen-share frame rate", "", "screen share fps frames"),
    e(
        "video-auto-watch",
        S::Voice,
        "Watch screen shares automatically",
        "Off: a share shows a Watch button, and nothing is sent to you until you press it.",
        "screen share watch stream auto automatic bandwidth",
    ),
    // --- Notifications ---
    e(
        "notify-desktop",
        S::Notifications,
        "Desktop notifications",
        "Shown by your operating system when a message arrives.",
        "os system alert popup banner",
    ),
    e(
        "notify-level",
        S::Notifications,
        "Notify me about",
        "The default for every space. Change it for one space in its Space settings.",
        "mentions all nothing mute level",
    ),
    e("notify-sound", S::Notifications, "Notification sound", "", "sound ding audio chime"),
    e(
        "notify-preview",
        S::Notifications,
        "Show message text",
        "Off shows only “New message”, so nothing readable appears on a locked or shared screen.",
        "preview content privacy",
    ),
    e(
        "notify-focused",
        S::Notifications,
        "Notify while Harmony is open",
        "Also notify when Harmony is the active window (never for the channel you are reading).",
        "focused foreground",
    ),
    e("notify-test", S::Notifications, "Try it", "", "test notification"),
    e(
        "notify-spaces",
        S::Notifications,
        "Per-space settings",
        "",
        "override mute space muted",
    ),
    // --- Keyboard shortcuts ---
    e("keys-list", S::Keybinds, "Shortcuts", "", "keyboard shortcut hotkey keybind keys"),
    // --- Advanced ---
    e(
        "advanced-connection",
        S::Advanced,
        "Your connection string",
        "Share it so another person can add you to a space when an invite link cannot reach you.",
        "connect address endpoint peer bootstrap",
    ),
    e(
        "advanced-ttl",
        S::Advanced,
        "Keep messages for offline members (days)",
        "How long this device stores and forwards messages for people who are offline.",
        "ttl buffer store forward relay offline delivery",
    ),
    e(
        "advanced-backup",
        S::Advanced,
        "Your settings",
        "Move your preferences to another device, or start over. Read markers and audio devices stay as they are on this device.",
        "export import backup reset defaults restore transfer json",
    ),
    e("advanced-data", S::Advanced, "Data folder", "Where this device keeps your keys, messages and files.", "folder directory path storage files"),
    e(
        "advanced-log",
        S::Advanced,
        "Log file",
        "What Harmony did, kept on this device to help find bugs; never sent anywhere. It leaves out message text, keys, invites, relay links, passwords, IP addresses and who you talked to. At most 15 MB; files older than a week are deleted.",
        "log logs file debug diagnostics troubleshoot bug",
    ),
    e(
        "advanced-network-log",
        S::Advanced,
        "Detailed network logging",
        "For testing connection problems. Adds the network library's debug lines to the log file, with IP addresses and device network ids, so the log shows which addresses were tried. Still no message text, keys, invites or passwords. Turn it off after the test.",
        "log logs network debug connection iroh ip address detailed verbose",
    ),
    e("advanced-bug", S::Advanced, "Report a bug", "Opens a pre-filled GitHub issue (F2). Nothing is sent until you submit it.", "bug issue feedback github"),
    // --- Updates & about ---
    e("updates-version", S::Updates, "Version", "", "about build protocol release"),
    e(
        "updates-auto",
        S::Updates,
        "Download updates automatically",
        "Off: Harmony still checks, but only links to the release page.",
        "auto update download install",
    ),
    e("updates-check", S::Updates, "Updates", "", "update upgrade new version release check restart"),
    // --- Space: overview ---
    e("space-about", S::SpaceOverview, "About", "", "name members channels summary"),
    e("space-encryption", S::SpaceOverview, "Encryption", "", "e2ee mls post-quantum security epoch keys"),
    e("space-icon", S::SpaceOverview, "Picture", "Shown in the space list instead of the initials. Any size of PNG, JPEG, WebP or GIF (HEIC on a Mac); you frame it, then it is scaled to 256 × 256. A moving GIF keeps its first frame.", "icon picture image logo avatar photo crop zoom"),
    e("space-profile", S::SpaceOverview, "Profile", "Name, description, tags and an optional domain. Members see these, and so does anyone holding a live invite.", "name rename description tags topic domain dns verified"),
    // --- Space: roles ---
    e("space-owner", S::SpaceRoles, "Owner", "The owner can do everything, and is the only one who can hand the space over or delete it.", "owner ownership admin"),
    e("space-roles", S::SpaceRoles, "Roles", "Highest first. A role can only be managed by someone whose own highest role is above it.", "roles permissions rank colour color everyone grant"),
    // --- Space: members ---
    e("space-members", S::SpaceMembers, "Members", "", "people member roster online remove kick owner"),
    e("space-bans", S::SpaceMembers, "Banned", "A banned account can't rejoin, even with an invite, until the ban is lifted. Banning needs the Ban members permission.", "ban banned unban block kick moderation"),
    // --- Space: invites ---
    e("space-invite", S::SpaceInvites, "Invite people", "Links expire after 7 days by default; you can limit uses, require approval or revoke a link.", "invite link share join add qr approval revoke expiry"),
    e("space-invite-list", S::SpaceInvites, "Active invites", "", "invite links revoke requests approve decline waiting"),
    // --- Space: channels ---
    e("space-channels", S::SpaceChannels, "Channels", "Creating, renaming and deleting channels needs the Manage channels permission.", "channel create rename delete voice text"),
    // --- Space: emoji ---
    e("space-emoji", S::SpaceEmoji, "Custom emoji", "Shared with everyone in the space. Only the person who added an emoji can remove it.", "emoji emote sticker upload"),
    // --- Space: notifications ---
    e("space-notify", S::SpaceNotifications, "Notify me about", "Overrides your default from Settings → Notifications for this space.", "mute mentions all nothing"),
    // --- Space: relay ---
    e("relay-status", S::SpaceRelay, "Status", "", "relay health working offline"),
    e("relay-setup", S::SpaceRelay, "Set up a relay", "", "nextcloud share link folder empty dedicated"),
    e("relay-link", S::SpaceRelay, "Share link", "A Nextcloud folder share link with upload and editing allowed.", "nextcloud url link password public"),
    e("relay-mode", S::SpaceRelay, "Mode", "Relay and peers keeps working if the relay goes down. Relay only sends everything through the relay.", "mode peer p2p only both"),
    e("relay-retention", S::SpaceRelay, "Keep files for (days)", "Files are deleted once every member has read them, or after this many days. Membership changes are kept until every device has them, so a device away for longer can still catch up.", "retention days prune delete expire"),
    e("relay-max", S::SpaceRelay, "Message limit (MB)", "Room for messages. Members stop writing at this size and delete the oldest messages first. Set a Nextcloud quota as well: anyone holding the link can still fill the folder.", "size quota limit full space megabytes"),
    e("relay-media", S::SpaceRelay, "File buffer (MB)", "Room for attached files, apart from messages, so members who are offline can still open them. When a new file does not fit, the oldest files are deleted first. A file is deleted once every member's device has it. 0 sends files only peer to peer.", "files media photos videos attachments buffer storage megabytes"),
    e("relay-media-file", S::SpaceRelay, "Largest file (MB)", "Bigger files travel only peer to peer, so one large video cannot empty the buffer.", "files media size limit largest video"),
    e("relay-advanced", S::SpaceRelay, "Other WebDAV server", "", "webdav login user password advanced"),
    e("relay-save", S::SpaceRelay, "Save", "Nothing is saved unless the folder holds only Harmony's files.", "test save remove"),
    // --- Space: danger zone ---
    e(
        "space-transfer",
        S::SpaceDanger,
        "Transfer ownership",
        "Make another member the owner. They need not be online: the change waits for them, and they become owner when they next connect. You keep your roles but can no longer undo this yourself.",
        "owner ownership hand over give transfer offline",
    ),
    e(
        "space-delete",
        S::SpaceDanger,
        "Delete space",
        "Deletes the space and its history for every member, including those offline now (they get it when they next connect). Nobody can join it again. Private channels inside are separate spaces and are not deleted.",
        "delete remove destroy close shut down",
    ),
    e(
        "space-leave",
        S::SpaceDanger,
        "Leave this space",
        "You stop receiving its messages and this device deletes its history. Others are not affected; you can rejoin with an invite.",
        "leave quit exit",
    ),
];

/// The index entry for `id`, if any.
pub(crate) fn entry(id: &str) -> Option<&'static Entry> {
    ENTRIES.iter().find(|e| e.id == id)
}

/// The normalised search terms of a query: lowercased, split on whitespace.
pub(crate) fn terms(query: &str) -> Vec<String> {
    query.split_whitespace().map(str::to_lowercase).collect()
}

/// Whether `entry` matches every term (an empty query matches everything). A term
/// matches when it is a substring of the row's label, hint, keywords, or its section's
/// label, so "audio" finds the whole Voice & video section and "dark" finds Theme.
pub(crate) fn matches(entry: &Entry, terms: &[String]) -> bool {
    if terms.is_empty() {
        return true;
    }
    let haystack = format!(
        "{} {} {} {} {}",
        entry.label,
        entry.hint,
        entry.keywords,
        entry.section.label(),
        entry.section.keywords()
    )
    .to_lowercase();
    terms.iter().all(|t| haystack.contains(t.as_str()))
}

/// Whether the row `id` shows for `terms`. An id missing from the index always shows
/// (fail open: a forgotten entry must never hide a control), and a test keeps every
/// rendered id indexed.
pub(crate) fn row_visible(id: &str, terms: &[String]) -> bool {
    entry(id).is_none_or(|e| matches(e, terms))
}

/// Whether `section` has any row matching `terms`.
pub(crate) fn section_visible(section: Section, terms: &[String]) -> bool {
    terms.is_empty()
        || ENTRIES
            .iter()
            .any(|e| e.section == section && matches(e, terms))
}

/// The number of rows in `sections` matching `terms` (shown beside the search box).
pub(crate) fn match_count(sections: &[Section], terms: &[String]) -> usize {
    ENTRIES
        .iter()
        .filter(|e| sections.contains(&e.section) && matches(e, terms))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ids_are_unique_and_every_section_has_a_row() {
        let mut seen = HashSet::new();
        for entry in ENTRIES {
            assert!(seen.insert(entry.id), "duplicate id {}", entry.id);
            assert!(!entry.label.is_empty(), "{} has no label", entry.id);
        }
        for section in USER_SECTIONS.iter().chain(SPACE_SECTIONS) {
            assert!(
                ENTRIES.iter().any(|e| e.section == *section),
                "{section:?} has no searchable row"
            );
        }
    }

    #[test]
    fn sections_sit_in_their_dialog_and_anchors_round_trip() {
        for s in USER_SECTIONS {
            assert_ne!(s.group(), Group::Space, "{s:?}");
        }
        for s in SPACE_SECTIONS {
            assert_eq!(s.group(), Group::Space, "{s:?}");
        }
        for s in USER_SECTIONS.iter().chain(SPACE_SECTIONS) {
            assert_eq!(
                Section::from_anchor(&format!("settings-{}", s.key())),
                Some(*s)
            );
        }
        assert_eq!(Section::from_anchor("settings-nope"), None);
        assert_eq!(Section::from_anchor("profile"), None);
    }

    #[test]
    fn search_matches_labels_hints_keywords_and_section_names() {
        let t = terms("  DARK ");
        assert_eq!(t, vec!["dark".to_string()]);
        assert!(row_visible("appearance-theme", &t));
        assert!(!row_visible("voice-input", &t));
        // A section name finds every row in it.
        let audio = terms("voice");
        assert!(ENTRIES
            .iter()
            .filter(|e| e.section == Section::Voice)
            .all(|e| matches(e, &audio)));
        // A section keyword finds the whole section.
        assert!(row_visible("voice-input", &terms("audio")));
        // A keyword (synonym) finds the row.
        assert!(row_visible("a11y-text-size", &terms("font")));
        assert!(row_visible("profile-availability", &terms("dnd")));
        // Every term must match (AND).
        assert!(row_visible("voice-noise", &terms("noise fan")));
        assert!(!row_visible("voice-noise", &terms("noise theme")));
        // The empty query shows everything.
        assert!(ENTRIES.iter().all(|e| matches(e, &[])));
        // An unknown id fails open.
        assert!(row_visible("not-indexed", &terms("zzz")));
    }

    #[test]
    fn section_visibility_and_counts_follow_the_rows() {
        let t = terms("mute");
        assert!(section_visible(Section::Notifications, &t));
        assert!(section_visible(Section::SpaceNotifications, &t));
        assert!(!section_visible(Section::Appearance, &t));
        assert!(section_visible(Section::Appearance, &[]));
        assert_eq!(match_count(USER_SECTIONS, &terms("zzzz")), 0);
        let all_user = ENTRIES
            .iter()
            .filter(|e| e.section.group() != Group::Space)
            .count();
        assert_eq!(match_count(USER_SECTIONS, &[]), all_user);
    }

    /// Every `Row { id: "…"` / `Block { id: "…"` a section renders is indexed, and every indexed id is rendered,
    /// so search never silently misses (or invents) a row.
    #[test]
    fn every_row_id_in_the_sections_is_indexed() {
        let sources = [
            include_str!("user.rs"),
            include_str!("app.rs"),
            include_str!("space.rs"),
            include_str!("relay.rs"),
        ];
        let mut rendered = HashSet::new();
        for src in sources {
            for pattern in ["Row { id: \"", "Block { id: \""] {
                for (i, _) in src.match_indices(pattern) {
                    let rest = &src[i + pattern.len()..];
                    if let Some(end) = rest.find('"') {
                        rendered.insert(rest[..end].to_string());
                    }
                }
            }
        }
        for id in &rendered {
            assert!(entry(id).is_some(), "row {id} is rendered but not indexed");
        }
        for entry in ENTRIES {
            assert!(
                rendered.contains(entry.id),
                "{} is indexed but never rendered",
                entry.id
            );
        }
    }
}
