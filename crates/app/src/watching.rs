//! Watching screen shares. A sharer sends its screen only to the call members who
//! WATCH it (the runner's watching beat, protocol v27), so watching is a choice:
//! automatic by default (`Settings::auto_watch_shares`), with Watch / Stop watching
//! on each share's tile.
//!
//! What we watch on a space is DERIVED ([`desired`]): the members announcing a share
//! there (their member-state beat), while we are in the space's call, filtered by
//! the auto setting and the person's per-share choice. [`refresh`] recomputes it,
//! tells the runner when it changed, and takes down the picture of a share we no
//! longer watch.

use std::collections::HashSet;

use dioxus::prelude::*;
use harmony_core_types::{IdentityId, SpaceId};

use crate::state::Ui;

/// The shares to watch on one space, sorted. `None` from `choice` means the person
/// has not picked for that share: `auto` decides. Never ourselves; nothing outside a
/// call. PURE.
pub(crate) fn desired(
    in_call: bool,
    announced: &HashSet<IdentityId>,
    me: &IdentityId,
    auto: bool,
    choice: impl Fn(&IdentityId) -> Option<bool>,
) -> Vec<IdentityId> {
    if !in_call {
        return Vec::new();
    }
    let mut out: Vec<IdentityId> = announced
        .iter()
        .filter(|sharer| *sharer != me && choice(sharer).unwrap_or(auto))
        .cloned()
        .collect();
    out.sort();
    out.truncate(harmony_core_types::MAX_WATCHED_SHARES);
    out
}

/// Recompute what we watch on `space`; on a change, store it, tell the runner, and
/// drop the video of any share we stopped watching (its tile goes back to the
/// avatar with a Watch button).
pub(crate) fn refresh(mut ui: Ui, space: &SpaceId) {
    let Some(session) = ui.session.peek().clone() else {
        return;
    };
    let in_call = ui.calls.peek().contains(space);
    let announced = ui
        .announced_sharers
        .peek()
        .get(space)
        .cloned()
        .unwrap_or_default();
    let auto = ui.settings.peek().auto_watch_shares;
    let choices = ui.watch_choice.peek().clone();
    let want = desired(in_call, &announced, &session.me, auto, |sharer| {
        choices.get(&(space.clone(), sharer.clone())).copied()
    });
    let before: Vec<IdentityId> = {
        let mut v: Vec<IdentityId> = ui
            .watching
            .peek()
            .get(space)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        v.sort();
        v
    };
    if want == before {
        return;
    }
    // Take down the pictures of shares we no longer watch.
    let dropped: Vec<IdentityId> = before
        .iter()
        .filter(|s| !want.contains(s))
        .cloned()
        .collect();
    if !dropped.is_empty() {
        if let Some(seen) = ui.screen_last_seen.write().get_mut(space) {
            for sharer in &dropped {
                seen.remove(sharer);
            }
        }
        if let Some(shown) = ui.screen_sharers.write().get_mut(space) {
            for sharer in &dropped {
                shown.remove(sharer);
            }
        }
        let unfocus = ui
            .focused_share
            .peek()
            .as_ref()
            .is_some_and(|(s, id)| s == space && dropped.contains(id));
        if unfocus {
            ui.focused_share.set(None);
        }
    }
    if want.is_empty() {
        ui.watching.write().remove(space);
    } else {
        ui.watching
            .write()
            .insert(space.clone(), want.iter().cloned().collect());
    }
    // Leaving the call already stopped watching in the runner (it told the sharers).
    if !in_call {
        return;
    }
    let space = space.clone();
    spawn(async move {
        if let Err(e) = session.handle.set_watching(space, want).await {
            tracing::warn!("set_watching failed: {e}");
        }
    });
}

/// [`refresh`] every space we are in a call on (the auto setting changed).
pub(crate) fn refresh_all(ui: Ui) {
    let spaces: Vec<SpaceId> = ui.calls.peek().iter().cloned().collect();
    for space in spaces {
        refresh(ui, &space);
    }
}

/// The person pressed Watch (`true`) or Stop watching (`false`) on `sharer`'s share.
pub(crate) fn choose(mut ui: Ui, space: &SpaceId, sharer: &IdentityId, watch: bool) {
    ui.watch_choice
        .write()
        .insert((space.clone(), sharer.clone()), watch);
    refresh(ui, space);
}

/// `identity` started or stopped announcing a share on `space`. A stopped share
/// forgets the person's choice, so their next share follows the auto setting again.
pub(crate) fn on_share_changed(mut ui: Ui, space: &SpaceId, identity: &IdentityId, sharing: bool) {
    {
        let mut announced = ui.announced_sharers.write();
        let set = announced.entry(space.clone()).or_default();
        if sharing {
            set.insert(identity.clone());
        } else {
            set.remove(identity);
            if set.is_empty() {
                announced.remove(space);
            }
        }
    }
    if !sharing {
        ui.watch_choice
            .write()
            .remove(&(space.clone(), identity.clone()));
    }
    refresh(ui, space);
}

/// Whether we watch `sharer` on `space` (frames from anyone else are ignored).
pub(crate) fn is_watching(ui: Ui, space: &SpaceId, sharer: &IdentityId) -> bool {
    ui.watching
        .peek()
        .get(space)
        .is_some_and(|set| set.contains(sharer))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn who(n: u8) -> IdentityId {
        IdentityId([n; 32])
    }

    /// Auto watches every other sharer; a pick overrides it either way; nothing outside
    /// a call; never ourselves.
    #[test]
    fn desired_follows_auto_and_picks() {
        let announced: HashSet<IdentityId> = [who(1), who(2), who(3)].into_iter().collect();
        let me = who(1);
        let none = |_: &IdentityId| None;
        assert_eq!(
            desired(true, &announced, &me, true, none),
            vec![who(2), who(3)]
        );
        assert!(desired(true, &announced, &me, false, none).is_empty());
        assert!(desired(false, &announced, &me, true, none).is_empty());

        let picks = |id: &IdentityId| match id.0[0] {
            2 => Some(false),
            3 => Some(true),
            _ => None,
        };
        assert_eq!(desired(true, &announced, &me, true, picks), vec![who(3)]);
        assert_eq!(desired(true, &announced, &me, false, picks), vec![who(3)]);
    }
}
