//! The one status a space shows in the top bar (redesign R1).
//!
//! Connection, catch-up, a peer on a newer build and "nobody else is online" used to
//! be three separate indicators (a dot plus a word, a composer pill, a composer
//! banner) next to an MLS epoch number. Research on security indicators favours a
//! few plain-language states that stay silent while things are normal, so the
//! abnormal one stands out (Felt et al., SOUPS 2016; Akhawe & Felt, USENIX Security
//! 2013). This module folds the inputs into at most ONE such state. Pure.

/// How serious a [`SpaceStatus`] is, for its colour. Never the only signal: every
/// state also has a label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tone {
    /// Something is in progress and will resolve by itself.
    Neutral,
    /// The person may want to know or act.
    Warn,
}

/// The abnormal state of a space, if any. Ordered by priority: the first that
/// applies is the one shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpaceStatus {
    /// The space has other members, but this device reaches none of them right now
    /// (they are all offline, or this device has no network; the transport cannot
    /// tell the two apart). Normal in a peer-to-peer app, so a warning, not an error.
    Unreachable,
    /// Still joining the space's network (startup, or just created/joined).
    Connecting,
    /// Receiving what was missed while away (an epoch change is settling).
    CatchingUp,
    /// Our own change to the space (a setting, a role, a member) is being agreed
    /// with the others: it waits out the commit settle window before it applies.
    Applying,
    /// A member runs a newer Harmony, so some of their messages may not show.
    UpdateNeeded,
    /// Nobody else has joined the space yet.
    Alone,
}

impl SpaceStatus {
    /// The chip's short label.
    pub(crate) fn label(self) -> &'static str {
        match self {
            SpaceStatus::Unreachable => "No one reachable",
            SpaceStatus::Connecting => "Connecting…",
            SpaceStatus::CatchingUp => "Catching up…",
            SpaceStatus::Applying => "Applying your change…",
            SpaceStatus::UpdateNeeded => "Update available",
            SpaceStatus::Alone => "Only you are here",
        }
    }

    /// One sentence saying what it means for the person, from their side. A
    /// working relay changes where messages go while nobody is reachable.
    pub(crate) fn detail(self, relay: RelayState) -> &'static str {
        match self {
            SpaceStatus::Unreachable if relay == RelayState::Working => {
                "No other member is reachable right now. Your messages go to this space's relay, and members get them from there when they come back."
            }
            SpaceStatus::Unreachable => {
                "No other member is reachable right now. You can keep reading and writing; messages are saved here and go out when someone comes online."
            }
            SpaceStatus::Connecting => {
                "Looking for other members of this space. You can start writing now."
            }
            SpaceStatus::CatchingUp => {
                "You were away and are receiving what you missed. Messages you write now are sent once that finishes."
            }
            SpaceStatus::Applying => {
                "Your change to this space (a setting, a role or a member) waits up to half a minute in case another member changed something at the same moment, then applies by itself. You can keep writing."
            }
            SpaceStatus::UpdateNeeded => {
                "Someone here uses a newer version of Harmony. Update to see all of their messages."
            }
            SpaceStatus::Alone => {
                "Nobody else has joined this space yet. Invite people, and they will receive what you post here."
            }
        }
    }

    pub(crate) fn tone(self) -> Tone {
        match self {
            SpaceStatus::Connecting
            | SpaceStatus::CatchingUp
            | SpaceStatus::Applying
            | SpaceStatus::Alone => Tone::Neutral,
            SpaceStatus::Unreachable | SpaceStatus::UpdateNeeded => Tone::Warn,
        }
    }

    /// Whether a message sent now would sit on this device until a peer appears.
    /// Drives the delivery wording on our own unsent messages (R8).
    pub(crate) fn holds_sends(self) -> bool {
        matches!(
            self,
            SpaceStatus::Unreachable | SpaceStatus::Connecting | SpaceStatus::Alone
        )
    }
}

/// A space's relay (docs/relay.md), as far as sending goes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum RelayState {
    /// The space has no relay.
    #[default]
    None,
    /// The relay works, or is still making its first exchange: our messages are
    /// uploaded to it, and the upload confirms them.
    Working,
    /// The relay cannot be reached right now; the runner keeps retrying it.
    Failing,
}

/// Where an unsent message of ours is, for the words on its line (R8). With no
/// server, "Sending…" can last hours, which reads as broken, so say what it waits
/// for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SendPath {
    /// Being handed to the members who are online.
    Peers,
    /// Being uploaded to the space's relay, which holds it for members who are
    /// offline (so being alone in the space is no obstacle).
    Relay,
    /// The space has a relay that cannot be reached right now. Members who are
    /// online still get the message, but the relay's upload is what confirms it,
    /// and the runner keeps retrying that.
    RelayDown,
    /// No relay and nobody reachable: it waits on this device for a peer.
    Held,
}

impl SendPath {
    /// Whether a message that failed to go out on this path is an expected wait
    /// (said calmly, "Not sent yet") rather than an error.
    pub(crate) fn failure_is_a_wait(self) -> bool {
        self != SendPath::Peers
    }
}

/// Where a message sent now goes. A working relay wins: it takes the message
/// whoever is online, and its upload is the delivery confirmation.
pub(crate) fn send_path(i: StatusInputs) -> SendPath {
    let held = space_status(i).is_some_and(SpaceStatus::holds_sends);
    match (i.relay, held) {
        (RelayState::Working, _) => SendPath::Relay,
        (RelayState::Failing, _) => SendPath::RelayDown,
        (RelayState::None, false) => SendPath::Peers,
        (RelayState::None, true) => SendPath::Held,
    }
}

/// The inputs to [`space_status`], all already tracked by the app.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct StatusInputs {
    /// The transport's view of the space: `Some(true)` at least one peer connected,
    /// `Some(false)` none, `None` not known yet.
    pub(crate) connected: Option<bool>,
    /// The engine reported `SyncStateChanged { syncing: true }`.
    pub(crate) syncing: bool,
    /// ...and the only reason is our own pending change (`own_change`).
    pub(crate) own_change: bool,
    /// A peer advertised a newer protocol version, and it was not dismissed.
    pub(crate) version_ahead: bool,
    /// How many OTHER members the roster lists.
    pub(crate) others: usize,
    /// How many other members are online (for the space-info popover).
    pub(crate) others_online: usize,
    /// The space's relay, if it has one.
    pub(crate) relay: RelayState,
}

/// Fold the inputs into the one state to show, or `None` when all is normal.
///
/// A space nobody else has joined says so whatever the transport reports, since
/// "no peer connected" is then expected rather than a problem.
pub(crate) fn space_status(i: StatusInputs) -> Option<SpaceStatus> {
    let in_flux = || {
        if i.own_change {
            SpaceStatus::Applying
        } else {
            SpaceStatus::CatchingUp
        }
    };
    if i.others == 0 {
        return Some(if i.syncing {
            in_flux()
        } else {
            SpaceStatus::Alone
        });
    }
    match i.connected {
        Some(false) => return Some(SpaceStatus::Unreachable),
        None => return Some(SpaceStatus::Connecting),
        Some(true) => {}
    }
    if i.syncing {
        return Some(in_flux());
    }
    if i.version_ahead {
        return Some(SpaceStatus::UpdateNeeded);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connected() -> StatusInputs {
        StatusInputs {
            connected: Some(true),
            others: 2,
            others_online: 1,
            ..StatusInputs::default()
        }
    }

    #[test]
    fn a_normal_space_shows_nothing() {
        assert_eq!(space_status(connected()), None);
    }

    #[test]
    fn reachability_wins_over_sync_and_version() {
        let mut i = connected();
        i.syncing = true;
        i.version_ahead = true;
        i.connected = Some(false);
        assert_eq!(space_status(i), Some(SpaceStatus::Unreachable));
        i.connected = None;
        assert_eq!(space_status(i), Some(SpaceStatus::Connecting));
    }

    #[test]
    fn catching_up_then_update() {
        let mut i = connected();
        i.version_ahead = true;
        i.syncing = true;
        assert_eq!(space_status(i), Some(SpaceStatus::CatchingUp));
        i.syncing = false;
        assert_eq!(space_status(i), Some(SpaceStatus::UpdateNeeded));
    }

    #[test]
    fn our_own_change_reads_as_applying_not_catching_up() {
        let mut i = connected();
        i.syncing = true;
        i.own_change = true;
        assert_eq!(space_status(i), Some(SpaceStatus::Applying));
        i.own_change = false;
        assert_eq!(space_status(i), Some(SpaceStatus::CatchingUp));
        // Alone, an own change still reads as ours.
        i.others = 0;
        i.own_change = true;
        assert_eq!(space_status(i), Some(SpaceStatus::Applying));
    }

    #[test]
    fn a_space_nobody_else_joined_is_alone_not_offline() {
        for connected in [None, Some(false), Some(true)] {
            let i = StatusInputs {
                connected,
                ..StatusInputs::default()
            };
            assert_eq!(space_status(i), Some(SpaceStatus::Alone));
        }
    }

    #[test]
    fn a_working_relay_takes_sends_whoever_is_online() {
        let alone = StatusInputs {
            relay: RelayState::Working,
            ..StatusInputs::default()
        };
        assert_eq!(space_status(alone), Some(SpaceStatus::Alone));
        assert_eq!(send_path(alone), SendPath::Relay);
        let mut unreachable = connected();
        unreachable.connected = Some(false);
        unreachable.relay = RelayState::Working;
        assert_eq!(send_path(unreachable), SendPath::Relay);
        let mut online = connected();
        online.relay = RelayState::Working;
        assert_eq!(send_path(online), SendPath::Relay);
    }

    #[test]
    fn without_a_working_relay_sends_wait_for_a_peer() {
        let alone = StatusInputs::default();
        assert_eq!(send_path(alone), SendPath::Held);
        let down = StatusInputs {
            relay: RelayState::Failing,
            ..StatusInputs::default()
        };
        assert_eq!(send_path(down), SendPath::RelayDown);
        let mut online = connected();
        assert_eq!(send_path(online), SendPath::Peers);
        // With a relay, its upload confirms the send even while peers are online,
        // so a relay that is down is what the message waits for.
        online.relay = RelayState::Failing;
        assert_eq!(send_path(online), SendPath::RelayDown);
        assert!(!SendPath::Peers.failure_is_a_wait());
        for path in [SendPath::Relay, SendPath::RelayDown, SendPath::Held] {
            assert!(path.failure_is_a_wait());
        }
    }

    #[test]
    fn unreachable_with_a_relay_says_where_messages_go() {
        let with = SpaceStatus::Unreachable.detail(RelayState::Working);
        let without = SpaceStatus::Unreachable.detail(RelayState::None);
        assert!(with.contains("relay"));
        assert_ne!(with, without);
        assert_eq!(
            without,
            SpaceStatus::Unreachable.detail(RelayState::Failing)
        );
    }

    #[test]
    fn only_unreachable_states_hold_sends() {
        assert!(SpaceStatus::Unreachable.holds_sends());
        assert!(SpaceStatus::Alone.holds_sends());
        assert!(SpaceStatus::Connecting.holds_sends());
        assert!(!SpaceStatus::CatchingUp.holds_sends());
        assert!(!SpaceStatus::Applying.holds_sends());
        assert!(!SpaceStatus::UpdateNeeded.holds_sends());
    }
}
