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
            SpaceStatus::UpdateNeeded => "Update available",
            SpaceStatus::Alone => "Only you are here",
        }
    }

    /// One sentence saying what it means for the person, from their side.
    pub(crate) fn detail(self) -> &'static str {
        match self {
            SpaceStatus::Unreachable => {
                "No other member is reachable right now. You can keep reading and writing; messages are saved here and go out when someone comes online."
            }
            SpaceStatus::Connecting => {
                "Looking for other members of this space. You can start writing now."
            }
            SpaceStatus::CatchingUp => {
                "You were away and are receiving what you missed. Messages you write now are sent once that finishes."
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
            SpaceStatus::Connecting | SpaceStatus::CatchingUp | SpaceStatus::Alone => Tone::Neutral,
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

/// The inputs to [`space_status`], all already tracked by the app.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct StatusInputs {
    /// The transport's view of the space: `Some(true)` at least one peer connected,
    /// `Some(false)` none, `None` not known yet.
    pub(crate) connected: Option<bool>,
    /// The engine reported `SyncStateChanged { syncing: true }`.
    pub(crate) syncing: bool,
    /// A peer advertised a newer protocol version, and it was not dismissed.
    pub(crate) version_ahead: bool,
    /// How many OTHER members the roster lists.
    pub(crate) others: usize,
    /// How many other members are online (for the space-info popover).
    pub(crate) others_online: usize,
}

/// Fold the inputs into the one state to show, or `None` when all is normal.
///
/// A space nobody else has joined says so whatever the transport reports, since
/// "no peer connected" is then expected rather than a problem.
pub(crate) fn space_status(i: StatusInputs) -> Option<SpaceStatus> {
    if i.others == 0 {
        return Some(if i.syncing {
            SpaceStatus::CatchingUp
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
        return Some(SpaceStatus::CatchingUp);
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
    fn only_unreachable_states_hold_sends() {
        assert!(SpaceStatus::Unreachable.holds_sends());
        assert!(SpaceStatus::Alone.holds_sends());
        assert!(SpaceStatus::Connecting.holds_sends());
        assert!(!SpaceStatus::CatchingUp.holds_sends());
        assert!(!SpaceStatus::UpdateNeeded.holds_sends());
    }
}
