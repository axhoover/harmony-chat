//! Custom emoji (DEFERRED.md #90) in the GUI. The channel's set is folded by
//! `harmony-model` (re-exported here so call sites keep one path); this module adds
//! only what is GUI-specific: naming an uploaded image.

pub(crate) use harmony_model::{
    emoji_named_in, filter_custom_emoji, fold_custom_emoji, ChannelEmoji,
};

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
    use harmony_core_types::{validate_custom_emoji, FileRef};

    fn image(tag: u8) -> FileRef {
        FileRef {
            hash: [tag; 32],
            size: 1_000,
            name: format!("{tag}.png"),
            mime: "image/png".to_string(),
        }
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
