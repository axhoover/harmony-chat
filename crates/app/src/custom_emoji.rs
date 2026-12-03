//! A channel's shared custom-emoji set (DEFERRED.md #90), folded APP-SIDE from the
//! ordered log exactly like reactions: the engine only carries the logged
//! [`Content::Emoji`] changes, and every peer folds the same ordered log to the same
//! set, with no conflict resolution beyond "first claim in log order wins".
//!
//! Everything here is pure (no I/O, no signals) and unit-tested below.

use std::collections::BTreeMap;

use harmony_core_types::{
    validate_custom_emoji, Content, FileRef, IdentityId, Message, ReactionOp,
};

/// One emoji in a channel's set: its `:name:`, its image, and the member whose `Add`
/// holds the name (the only member whose `Remove` frees it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChannelEmoji {
    pub(crate) name: String,
    pub(crate) image: FileRef,
    pub(crate) owner: IdentityId,
}

/// Fold `list` (a channel's messages, in display order) into its custom-emoji set,
/// keyed and sorted by name. In log order:
/// - an `Add` claims its name if the name is free (a later `Add` of a taken name is
///   ignored, whoever sends it, so the first claim wins on every peer);
/// - a `Remove` frees the name only if it comes from the current owner AND names the
///   same image (a stale remove of an older image never frees a newer claim).
///
/// Changes that fail [`validate_custom_emoji`] are ignored, so a malformed or
/// oversize emoji from a misbehaving peer never enters the set.
pub(crate) fn fold_custom_emoji(list: &[Message]) -> BTreeMap<String, ChannelEmoji> {
    let mut set: BTreeMap<String, ChannelEmoji> = BTreeMap::new();
    for message in list {
        let Content::Emoji(change) = &message.content else {
            continue;
        };
        if validate_custom_emoji(&change.name, &change.image).is_err() {
            continue;
        }
        match change.op {
            ReactionOp::Add => {
                set.entry(change.name.clone())
                    .or_insert_with(|| ChannelEmoji {
                        name: change.name.clone(),
                        image: change.image.clone(),
                        owner: message.author.clone(),
                    });
            }
            ReactionOp::Remove => {
                let held_by_sender = set
                    .get(&change.name)
                    .is_some_and(|held| held.owner == message.author && held.image == change.image);
                if held_by_sender {
                    set.remove(&change.name);
                }
            }
        }
    }
    set
}

/// The set's emoji matching a search `query` (case-insensitive), at most `cap`:
/// name-prefix matches first, then other substring matches, each group in name order.
/// An empty query lists the first `cap` by name.
pub(crate) fn filter_custom_emoji<'a>(
    set: &'a BTreeMap<String, ChannelEmoji>,
    query: &str,
    cap: usize,
) -> Vec<&'a ChannelEmoji> {
    let q = query.to_lowercase();
    let prefix = set.values().filter(|e| e.name.starts_with(&q));
    let inner = set
        .values()
        .filter(|e| !e.name.starts_with(&q) && e.name.contains(&q));
    prefix.chain(inner).take(cap).collect()
}

/// The set's emoji whose `:name:` appears literally in `text`, in name order. A cheap
/// pre-filter so a feed line carries only the emoji it might render; the markdown pass
/// decides the exact tokens (and skips code).
pub(crate) fn emoji_named_in(
    set: &BTreeMap<String, ChannelEmoji>,
    text: &str,
) -> Vec<ChannelEmoji> {
    if !text.contains(':') {
        return Vec::new();
    }
    set.values()
        .filter(|e| text.contains(&format!(":{}:", e.name)))
        .cloned()
        .collect()
}

/// A valid custom-emoji name derived from an uploaded file's name: the stem,
/// lowercased, with every character outside `[a-z0-9_]` turned into `_`, runs of `_`
/// collapsed, leading/trailing `_` trimmed, and cut to the maximum length. `None` if
/// fewer than the minimum characters remain (e.g. a stem of only symbols).
pub(crate) fn emoji_name_from_file(file_name: &str) -> Option<String> {
    use harmony_core_types::{CUSTOM_EMOJI_NAME_MAX, CUSTOM_EMOJI_NAME_MIN};
    let stem = match file_name.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => stem,
        _ => file_name,
    };
    let mut name = String::new();
    for c in stem.chars().flat_map(char::to_lowercase) {
        let c = if c.is_ascii_lowercase() || c.is_ascii_digit() {
            c
        } else {
            '_'
        };
        if c == '_' && (name.is_empty() || name.ends_with('_')) {
            continue;
        }
        name.push(c);
    }
    let name: String = name
        .trim_end_matches('_')
        .chars()
        .take(CUSTOM_EMOJI_NAME_MAX)
        .collect();
    let name = name.trim_end_matches('_').to_string();
    (name.chars().count() >= CUSTOM_EMOJI_NAME_MIN).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use harmony_core_types::{ChannelId, EmojiChange, MessageId, SendTime};

    fn image(tag: u8) -> FileRef {
        FileRef {
            hash: [tag; 32],
            size: 1_000,
            name: format!("{tag}.png"),
            mime: "image/png".to_string(),
        }
    }

    fn change(seq: u8, author: u8, name: &str, image: FileRef, op: ReactionOp) -> Message {
        Message {
            id: MessageId([seq; 32]),
            channel: ChannelId("general".to_string()),
            author: IdentityId([author; 32]),
            time: SendTime {
                logical: u64::from(seq),
                wall_clock_ms: u64::from(seq) * 1_000,
            },
            content: Content::Emoji(EmojiChange {
                name: name.to_string(),
                image,
                op,
            }),
            lifetime_ms: None,
        }
    }

    /// The first claim of a name wins; a later add of the same name (by anyone) is
    /// ignored; only the owner's remove of the same image frees it; then the name can
    /// be claimed again.
    #[test]
    fn fold_first_claim_wins_and_only_the_owner_removes() {
        let list = vec![
            change(1, 1, "parrot", image(1), ReactionOp::Add),
            change(2, 2, "parrot", image(2), ReactionOp::Add), // taken -> ignored
            change(3, 2, "parrot", image(1), ReactionOp::Remove), // not the owner
            change(4, 1, "parrot", image(9), ReactionOp::Remove), // wrong image
        ];
        let set = fold_custom_emoji(&list);
        let held = set.get("parrot").expect("parrot held");
        assert_eq!(held.image, image(1));
        assert_eq!(held.owner, IdentityId([1; 32]));

        let mut list = list;
        list.push(change(5, 1, "parrot", image(1), ReactionOp::Remove));
        assert!(
            fold_custom_emoji(&list).is_empty(),
            "the owner's remove frees it"
        );
        list.push(change(6, 2, "parrot", image(2), ReactionOp::Add));
        assert_eq!(
            fold_custom_emoji(&list)
                .get("parrot")
                .map(|e| e.owner.clone()),
            Some(IdentityId([2; 32])),
            "a freed name can be claimed again"
        );
    }

    /// Invalid changes (bad name, non-image, oversize) never enter the set.
    #[test]
    fn fold_ignores_invalid_changes() {
        let mut big = image(3);
        big.size = harmony_core_types::MAX_CUSTOM_EMOJI_BYTES + 1;
        let mut svg = image(4);
        svg.mime = "image/svg+xml".to_string();
        let list = vec![
            change(1, 1, "Bad-Name", image(1), ReactionOp::Add),
            change(2, 1, "big", big, ReactionOp::Add),
            change(3, 1, "svg", svg, ReactionOp::Add),
        ];
        assert!(fold_custom_emoji(&list).is_empty());
    }

    #[test]
    fn filter_ranks_prefix_before_substring_and_caps() {
        let list = vec![
            change(1, 1, "blob_cat", image(1), ReactionOp::Add),
            change(2, 1, "cat_jam", image(2), ReactionOp::Add),
            change(3, 1, "catto", image(3), ReactionOp::Add),
            change(4, 1, "dog", image(4), ReactionOp::Add),
        ];
        let set = fold_custom_emoji(&list);
        let names =
            |v: Vec<&ChannelEmoji>| v.into_iter().map(|e| e.name.clone()).collect::<Vec<_>>();
        assert_eq!(
            names(filter_custom_emoji(&set, "CAT", 10)),
            ["cat_jam", "catto", "blob_cat"]
        );
        assert_eq!(names(filter_custom_emoji(&set, "cat", 1)), ["cat_jam"]);
        assert_eq!(filter_custom_emoji(&set, "", 10).len(), 4);
        assert!(filter_custom_emoji(&set, "zzz", 10).is_empty());
    }

    #[test]
    fn emoji_named_in_finds_only_whole_tokens() {
        let list = vec![
            change(1, 1, "cat", image(1), ReactionOp::Add),
            change(2, 1, "dog", image(2), ReactionOp::Add),
        ];
        let set = fold_custom_emoji(&list);
        let names: Vec<String> = emoji_named_in(&set, "a :cat: and dog")
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names, ["cat"]);
        assert!(emoji_named_in(&set, "no colons here").is_empty());
    }

    #[test]
    fn names_from_file_names_are_valid() {
        assert_eq!(
            emoji_name_from_file("Party Parrot.gif").as_deref(),
            Some("party_parrot")
        );
        assert_eq!(
            emoji_name_from_file("blob--cat!!.png").as_deref(),
            Some("blob_cat")
        );
        assert_eq!(
            emoji_name_from_file("_x_.png"),
            None,
            "one char is too short"
        );
        assert_eq!(emoji_name_from_file("%%%.png"), None);
        assert_eq!(emoji_name_from_file("noext").as_deref(), Some("noext"));
        let long = emoji_name_from_file(&format!("{}.png", "a".repeat(50))).expect("long");
        assert_eq!(long.len(), harmony_core_types::CUSTOM_EMOJI_NAME_MAX);
        for name in ["Party Parrot.gif", "blob--cat!!.png", "noext"] {
            let n = emoji_name_from_file(name).expect("name");
            assert!(validate_custom_emoji(&n, &image(1)).is_ok(), "{n}");
        }
    }
}
