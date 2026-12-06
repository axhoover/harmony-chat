//! "X is typing…" — the receive side of the ephemeral typing beat.
//!
//! The runner sends a beat at most every [`harmony_runner::TYPING_BEAT_INTERVAL_MS`]
//! while our composer holds a draft. Here each received beat (re)starts a
//! [`TYPING_SHOW_MS`] window for its sender, and a message from them ends it at once.
//! The window is a little longer than the beat interval so a steady typist never
//! flickers off between beats.

use std::collections::HashMap;

use harmony_core_types::{ChannelId, IdentityId};

/// How long (ms) a member shows as typing after their newest beat.
pub(crate) const TYPING_SHOW_MS: u64 = 7_000;

/// When the member whose beat arrived at `now_ms` stops showing as typing.
pub(crate) fn typing_until(now_ms: u64) -> u64 {
    now_ms.saturating_add(TYPING_SHOW_MS)
}

/// Drop every typist whose window ended by `now_ms`. Returns whether anything was
/// dropped, so the caller writes the signal only on a change.
pub(crate) fn prune_typists(
    typists: &mut HashMap<IdentityId, (ChannelId, u64)>,
    now_ms: u64,
) -> bool {
    let before = typists.len();
    typists.retain(|_, (_, until)| *until > now_ms);
    typists.len() != before
}

/// The line shown above the composer for the members typing in a channel, by
/// display name (already sorted by the caller), or `None` when nobody is.
pub(crate) fn typing_label(names: &[String]) -> Option<String> {
    match names {
        [] => None,
        [one] => Some(format!("{one} is typing…")),
        [a, b] => Some(format!("{a} and {b} are typing…")),
        [a, b, c] => Some(format!("{a}, {b} and {c} are typing…")),
        _ => Some("Several people are typing…".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn label_reads_naturally_for_each_count() {
        assert_eq!(typing_label(&[]), None);
        assert_eq!(
            typing_label(&names(&["Ann"])).as_deref(),
            Some("Ann is typing…")
        );
        assert_eq!(
            typing_label(&names(&["Ann", "Bo"])).as_deref(),
            Some("Ann and Bo are typing…")
        );
        assert_eq!(
            typing_label(&names(&["Ann", "Bo", "Cy"])).as_deref(),
            Some("Ann, Bo and Cy are typing…")
        );
        assert_eq!(
            typing_label(&names(&["Ann", "Bo", "Cy", "Di"])).as_deref(),
            Some("Several people are typing…")
        );
    }

    #[test]
    fn prune_drops_only_ended_windows() {
        let ann = IdentityId([1; 32]);
        let bo = IdentityId([2; 32]);
        let general = ChannelId::GENERAL;
        let mut typists = HashMap::from([
            (ann.clone(), (general, typing_until(1_000))),
            (bo, (general, 9_000)),
        ]);
        assert!(!prune_typists(&mut typists, 7_999));
        assert!(prune_typists(&mut typists, 8_000));
        assert_eq!(typists.len(), 1);
        assert!(!typists.contains_key(&ann));
        // Saturating: a beat stamped at the end of time never overflows.
        assert_eq!(typing_until(u64::MAX), u64::MAX);
    }
}
