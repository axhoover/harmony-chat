//! Message edits and deletes in the GUI. The fold itself (which edit wins, what a
//! delete hides) lives in `harmony-model` and is re-exported here so call sites keep
//! one path; this module adds only the edit box's mention handling.

use harmony_core_types::IdentityId;

pub(crate) use harmony_model::{fold_revisions, last_editable, Revisions};

/// The @-mentions to attach to an edited `text`: the ids from `previous` (the
/// message's current mentions, each paired with the display name it rendered as)
/// whose `@Name` still appears in `text`. An edit box has no autocomplete, so it can
/// keep or drop a mention but not add one.
pub(crate) fn kept_mentions(text: &str, previous: &[(String, IdentityId)]) -> Vec<IdentityId> {
    let mut out: Vec<IdentityId> = Vec::new();
    for (name, id) in previous {
        if text.contains(&format!("@{name}")) && !out.contains(id) {
            out.push(id.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOB: u8 = 2;

    #[test]
    fn kept_mentions_keeps_only_names_still_present() {
        let bob = IdentityId([BOB; 32]);
        let carol = IdentityId([3; 32]);
        let previous = vec![
            ("Bob".to_string(), bob.clone()),
            ("Carol".to_string(), carol),
            ("Bob".to_string(), bob.clone()),
        ];
        assert_eq!(kept_mentions("hi @Bob!", &previous), vec![bob]);
        assert!(kept_mentions("hi all", &previous).is_empty());
    }
}
