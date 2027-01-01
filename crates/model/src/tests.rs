//! Deterministic tests for every fold, plus the permutation property: a model built
//! from any arrival order of the same ops is identical.

use super::*;
use harmony_core_types::{
    CallEvent, ChannelChange, ChannelId, EmojiChange, EmojiRef, FileRef, IdentityId, Post,
    Reaction, ReactionOp, SendTime, SpaceId, MAX_CUSTOM_EMOJI_BYTES,
};

const ALICE: u8 = 1;
const BOB: u8 = 2;
const CAROL: u8 = 3;

fn who(author: u8) -> IdentityId {
    IdentityId([author; 32])
}

fn id(tag: u8) -> MessageId {
    MessageId([tag; 32])
}

fn op(tag: u8, author: u8, logical: u64, content: Content) -> Message {
    Message {
        id: id(tag),
        space: SpaceId::from_label("c"),
        author: who(author),
        time: SendTime {
            logical,
            // Deliberately NOT monotonic in `logical`, so no fold can lean on it.
            wall_clock_ms: 10_000 - logical * 7,
        },
        content,
        lifetime_ms: None,
    }
}

fn text(tag: u8, author: u8, logical: u64, body: &str) -> Message {
    op(tag, author, logical, Content::Post(Post::text(body)))
}

fn image(tag: u8) -> FileRef {
    FileRef {
        hash: [tag; 32],
        size: 1_000,
        name: format!("{tag}.png"),
        mime: "image/png".to_string(),
    }
}

fn file(tag: u8, author: u8, logical: u64) -> Message {
    op(tag, author, logical, Content::Post(Post::file(image(tag))))
}

fn edit(tag: u8, author: u8, logical: u64, target: u8, body: &str) -> Message {
    op(
        tag,
        author,
        logical,
        Content::Edit {
            target: id(target),
            text: body.to_string(),
            mentions: Vec::new(),
        },
    )
}

fn delete(tag: u8, author: u8, logical: u64, target: u8) -> Message {
    op(tag, author, logical, Content::Delete { target: id(target) })
}

fn react(tag: u8, author: u8, logical: u64, target: u8, glyph: &str, add: bool) -> Message {
    op(
        tag,
        author,
        logical,
        Content::Reaction(Reaction {
            target: id(target),
            emoji: EmojiRef::Unicode(glyph.to_string()),
            op: if add {
                ReactionOp::Add
            } else {
                ReactionOp::Remove
            },
        }),
    )
}

fn emoji(tag: u8, author: u8, logical: u64, name: &str, img: FileRef, add: bool) -> Message {
    op(
        tag,
        author,
        logical,
        Content::Emoji(EmojiChange {
            name: name.to_string(),
            image: img,
            op: if add {
                ReactionOp::Add
            } else {
                ReactionOp::Remove
            },
        }),
    )
}

/// A call op. Unlike every other fold, the call fold orders by the author's wall
/// clock first (`CallOrderKey`), so these get a wall clock that rises with
/// `logical`, as an honest device's would.
fn call(tag: u8, author: u8, logical: u64, event: CallEvent) -> Message {
    let mut op = op(tag, author, logical, Content::Call(event));
    op.time.wall_clock_ms = 1_000 + logical * 10;
    op
}

fn channel_op(tag: u8, author: u8, logical: u64, change: ChannelChange) -> Message {
    op(tag, author, logical, Content::Channel(change))
}

fn create_voice(tag: u8, author: u8, logical: u64, name: &str) -> Message {
    channel_op(
        tag,
        author,
        logical,
        ChannelChange::CreateVoice {
            name: name.to_string(),
        },
    )
}

fn create(tag: u8, author: u8, logical: u64, name: &str) -> Message {
    channel_op(
        tag,
        author,
        logical,
        ChannelChange::Create {
            name: name.to_string(),
        },
    )
}

fn rename(tag: u8, author: u8, logical: u64, target: u8, name: &str) -> Message {
    channel_op(
        tag,
        author,
        logical,
        ChannelChange::Rename {
            target: ChannelId(id(target).0),
            name: name.to_string(),
        },
    )
}

fn drop_channel(tag: u8, author: u8, logical: u64, target: u8) -> Message {
    channel_op(
        tag,
        author,
        logical,
        ChannelChange::Delete {
            target: ChannelId(id(target).0),
        },
    )
}

fn pin(tag: u8, author: u8, logical: u64, target: u8, add: bool) -> Message {
    op(
        tag,
        author,
        logical,
        Content::Pin(harmony_core_types::PinChange {
            target: id(target),
            op: if add {
                harmony_core_types::PinOp::Add
            } else {
                harmony_core_types::PinOp::Remove
            },
        }),
    )
}

fn poll(tag: u8, author: u8, logical: u64, options: &[&str], multi: bool) -> Message {
    op(
        tag,
        author,
        logical,
        Content::Post(
            Post::text("which?").with_poll(options.iter().map(|o| o.to_string()).collect(), multi),
        ),
    )
}

fn vote(tag: u8, author: u8, logical: u64, poll: u8, choices: &[u8]) -> Message {
    op(
        tag,
        author,
        logical,
        Content::Vote(harmony_core_types::Vote {
            poll: id(poll),
            choices: choices.to_vec(),
        }),
    )
}

fn reply_in(tag: u8, author: u8, logical: u64, root: u8, body: &str) -> Message {
    op(
        tag,
        author,
        logical,
        Content::Post(Post::text(body).in_thread(id(root))),
    )
}

fn topic(tag: u8, author: u8, logical: u64, target: u8, topic: &str) -> Message {
    channel_op(
        tag,
        author,
        logical,
        ChannelChange::Topic {
            target: ChannelId(id(target).0),
            topic: topic.to_string(),
        },
    )
}

fn arrange(tag: u8, author: u8, logical: u64, target: u8, category: &str, rank: i32) -> Message {
    channel_op(
        tag,
        author,
        logical,
        ChannelChange::Arrange {
            target: ChannelId(id(target).0),
            category: category.to_string(),
            rank,
        },
    )
}

fn private(
    tag: u8,
    author: u8,
    logical: u64,
    space: u8,
    invited: &[u8],
    contact: Option<u8>,
) -> Message {
    channel_op(
        tag,
        author,
        logical,
        ChannelChange::Private {
            space: SpaceId([space; 32]),
            invited: invited.iter().map(|a| who(*a)).collect(),
            contacts: contact.map(|c| vec![c; 8]).into_iter().collect(),
        },
    )
}

/// Private links: one entry per linked space, ordered by its oldest link; the
/// invitees of every link are united; the newest link with contacts supplies them.
#[test]
fn private_links_unite_invitees_and_keep_the_newest_contacts() {
    let log = [
        private(3, BOB, 9, 70, &[CAROL], Some(2)),
        private(1, ALICE, 4, 70, &[BOB], Some(1)),
        private(2, ALICE, 2, 71, &[CAROL], Some(5)),
        // A later link with no contacts invites nobody new and keeps the contacts.
        private(4, ALICE, 12, 70, &[], None),
        // An invalid link (invitees but nobody to ask) changes nothing.
        private(5, ALICE, 13, 72, &[BOB], None),
    ];
    let list = fold_channels(&log);
    assert_eq!(names(&list), vec!["general"]);
    assert_eq!(
        list.private().to_vec(),
        vec![
            PrivateLink {
                space: SpaceId([71; 32]),
                linked_by: vec![who(ALICE)],
                invited: vec![who(CAROL)],
                contacts: vec![vec![5; 8]],
            },
            PrivateLink {
                space: SpaceId([70; 32]),
                linked_by: vec![who(ALICE), who(BOB)],
                invited: vec![who(BOB), who(CAROL)],
                contacts: vec![vec![2; 8]],
            },
        ]
    );
}

fn names(list: &ChannelList) -> Vec<String> {
    list.iter().map(|c| c.name.clone()).collect()
}

// === Channels ===

/// A voice channel is a channel like any other (listed, renamed, deleted, arranged)
/// whose kind is fixed by its create op; `#general` and `Create` channels are text.
#[test]
fn a_voice_channel_is_listed_with_its_kind() {
    use harmony_core_types::ChannelKind;
    let ops = [
        create(1, ALICE, 1, "design"),
        create_voice(2, BOB, 2, " General "),
        rename(3, ALICE, 5, 2, "Lounge"),
        create_voice(4, BOB, 3, "gone"),
        drop_channel(5, ALICE, 6, 4),
    ];
    let list = fold_channels(&ops);
    assert_eq!(names(&list), vec!["general", "design", "Lounge"]);
    let voice = ChannelId(id(2).0);
    assert_eq!(list.get(&voice).map(|c| c.kind), Some(ChannelKind::Voice));
    assert_eq!(
        list.get(&ChannelId(id(1).0)).map(|c| c.kind),
        Some(ChannelKind::Text)
    );
    assert!(list.is_voice(&voice));
    // Text channels, `#general`, a deleted voice channel and an unknown id are not.
    assert!(!list.is_voice(&ChannelId(id(1).0)));
    assert!(!list.is_voice(&ChannelId::GENERAL));
    assert!(!list.is_voice(&ChannelId(id(4).0)));
    assert!(!list.is_voice(&ChannelId([99; 32])));
    let mut reversed = ops.to_vec();
    reversed.reverse();
    assert_eq!(fold_channels(&reversed), list);
}

#[test]
fn channels_list_general_first_then_by_creation() {
    let list = fold_channels(&[create(2, BOB, 5, "later"), create(1, ALICE, 3, " design ")]);
    assert_eq!(names(&list), vec!["general", "design", "later"]);
    assert_eq!(
        list.get(&ChannelId(id(1).0))
            .and_then(|c| c.creator.clone()),
        Some(who(ALICE))
    );
    assert!(list.contains(&ChannelId::GENERAL));
}

#[test]
fn any_logged_rename_or_delete_counts_and_the_newest_rename_wins() {
    // Who MAY change channels is the engine's check (the manage-channels
    // permission); an op that reached the log counts, whoever sent it.
    let log = vec![
        create(1, ALICE, 1, "design"),
        rename(2, BOB, 9, 1, "bob-was-here"),
        rename(3, ALICE, 4, 1, "older"),
        rename(4, ALICE, 6, 1, "newest"),
        create(5, BOB, 2, "random"),
        drop_channel(6, ALICE, 7, 5),
    ];
    assert_eq!(names(&fold_channels(&log)), vec!["general", "bob-was-here"]);
    // A deleted channel is gone for good, even if renamed afterwards.
    let mut log = log;
    log.push(rename(8, BOB, 9, 5, "back"));
    assert_eq!(names(&fold_channels(&log)), vec!["general", "bob-was-here"]);
}

#[test]
fn invalid_channel_ops_change_nothing() {
    let log = vec![
        create(1, ALICE, 1, "   "),
        channel_op(
            2,
            ALICE,
            2,
            ChannelChange::Delete {
                target: ChannelId::GENERAL,
            },
        ),
        create(3, ALICE, 3, "ok"),
        rename(4, ALICE, 4, 3, ""),
    ];
    assert_eq!(names(&fold_channels(&log)), vec!["general", "ok"]);
}

#[test]
fn unread_and_mentions_count_per_channel() {
    let design = ChannelId(id(9).0);
    let me = who(ALICE);
    let log = vec![
        text(1, BOB, 2, "in general"),
        op(
            2,
            BOB,
            3,
            Content::Post(Post::text("in design").in_channel(design)),
        ),
        op(
            3,
            CAROL,
            4,
            Content::Post(
                Post::text("@alice")
                    .in_channel(design)
                    .with_mentions(vec![me.clone()]),
            ),
        ),
    ];
    assert_eq!(unread_in_channel(&log, &ChannelId::GENERAL, 0, &me), 1);
    assert_eq!(unread_in_channel(&log, &design, 0, &me), 2);
    assert_eq!(unread_in_channel(&log, &design, 3, &me), 1);
    assert_eq!(mentions_in_channel(&log, &design, 0, &me), 1);
    assert_eq!(mentions_in_channel(&log, &ChannelId::GENERAL, 0, &me), 0);
}

// === Revisions ===

#[test]
fn newest_edit_by_the_author_wins() {
    let list = vec![
        edit(12, ALICE, 5, 1, "third"),
        text(1, ALICE, 1, "first"),
        edit(11, ALICE, 3, 1, "second"),
    ];
    let revisions = fold_revisions(&list);
    assert_eq!(
        revisions.current_text(&list[1]).map(|(t, _)| t),
        Some("third")
    );
    assert_eq!(
        revisions.edits.get(&id(1)).map(|e| e.edit_id.clone()),
        Some(id(12))
    );
}

#[test]
fn edits_tie_on_logical_break_by_id() {
    let list = vec![
        text(1, ALICE, 1, "first"),
        edit(20, ALICE, 4, 1, "lower id"),
        edit(21, ALICE, 4, 1, "higher id"),
    ];
    let revisions = fold_revisions(&list);
    assert_eq!(
        revisions.current_text(&list[0]).map(|(t, _)| t),
        Some("higher id")
    );
}

#[test]
fn someone_elses_edit_or_delete_is_ignored() {
    let list = vec![
        text(1, ALICE, 1, "alice's"),
        edit(11, BOB, 2, 1, "bob was here"),
        delete(12, BOB, 3, 1),
    ];
    let revisions = fold_revisions(&list);
    assert_eq!(revisions, Revisions::default());
    assert_eq!(
        revisions.current_text(&list[0]).map(|(t, _)| t),
        Some("alice's")
    );
}

#[test]
fn a_delete_hides_its_target_and_drops_its_edits() {
    let list = vec![
        delete(12, ALICE, 3, 1),
        edit(11, ALICE, 2, 1, "edited"),
        text(1, ALICE, 1, "gone"),
    ];
    let revisions = fold_revisions(&list);
    assert!(revisions.is_deleted(&id(1)));
    assert!(revisions.edits.is_empty());
}

#[test]
fn edits_of_missing_or_attachment_only_posts_fold_onto_nothing() {
    let list = vec![
        file(1, ALICE, 1),
        edit(11, ALICE, 2, 1, "not a text"),
        edit(12, ALICE, 3, 9, "no such message"),
    ];
    assert!(fold_revisions(&list).edits.is_empty());
    // An attachment-only post can still be deleted.
    let list = vec![file(1, ALICE, 1), delete(11, ALICE, 2, 1)];
    assert!(fold_revisions(&list).is_deleted(&id(1)));
}

#[test]
fn last_editable_skips_deleted_foreign_and_attachment_only_posts() {
    let list = vec![
        text(1, ALICE, 1, "mine, older"),
        text(2, ALICE, 2, "mine, deleted"),
        delete(3, ALICE, 3, 2),
        text(4, BOB, 4, "bob's"),
        file(5, ALICE, 5),
    ];
    let revisions = fold_revisions(&list);
    assert_eq!(
        last_editable(&list, &revisions, &who(ALICE)).map(|m| m.id.clone()),
        Some(id(1))
    );
    assert!(last_editable(&list, &revisions, &who(9)).is_none());
}

// === Reactions ===

#[test]
fn reactions_count_toggles_and_order_by_first_current_add() {
    let list = vec![
        text(1, ALICE, 1, "hi"),
        react(10, BOB, 2, 1, "👍", true),
        react(11, CAROL, 3, 1, "🎉", true),
        react(12, ALICE, 4, 1, "👍", true),
        react(13, BOB, 5, 1, "👍", false), // Bob toggles off
        react(14, BOB, 6, 1, "😀", true),
        react(15, CAROL, 7, 1, "😀", false), // removing what was never added
    ];
    let folded = fold_reactions(&list);
    let groups = folded.get(&id(1)).expect("reactions on the post");
    let summary: Vec<(String, Vec<IdentityId>)> = groups
        .iter()
        .map(|g| {
            (
                g.emoji.unicode().unwrap_or("").to_string(),
                g.reactors.clone(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            ("🎉".to_string(), vec![who(CAROL)]),
            ("👍".to_string(), vec![who(ALICE)]),
            ("😀".to_string(), vec![who(BOB)]),
        ]
    );
}

#[test]
fn reactions_on_missing_or_non_post_targets_or_invalid_fold_onto_nothing() {
    let list = vec![
        text(1, ALICE, 1, "hi"),
        call(2, ALICE, 2, CallEvent::Join(ChannelId([40; 32]))),
        react(10, BOB, 3, 2, "👍", true), // a call op is not a post
        react(11, BOB, 4, 9, "👍", true), // no such post
        react(12, BOB, 5, 1, "", true),   // invalid (empty glyph)
        op(
            13,
            BOB,
            6,
            Content::Reaction(Reaction {
                target: id(1),
                emoji: EmojiRef::Custom {
                    name: "Bad Name".to_string(),
                    image: image(7),
                },
                op: ReactionOp::Add,
            }),
        ),
    ];
    assert!(fold_reactions(&list).is_empty());
}

#[test]
fn custom_emoji_reactions_group_by_name_and_image() {
    let custom = |tag: u8, author: u8, logical: u64, img: u8| {
        op(
            tag,
            author,
            logical,
            Content::Reaction(Reaction {
                target: id(1),
                emoji: EmojiRef::Custom {
                    name: "parrot".to_string(),
                    image: image(img),
                },
                op: ReactionOp::Add,
            }),
        )
    };
    let list = vec![
        text(1, ALICE, 1, "hi"),
        custom(10, BOB, 2, 7),
        custom(11, CAROL, 3, 7),
        custom(12, ALICE, 4, 8), // same name, other image: another group
    ];
    let groups = fold_reactions(&list).remove(&id(1)).expect("groups");
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].reactors, vec![who(BOB), who(CAROL)]);
    assert_eq!(groups[1].reactors, vec![who(ALICE)]);
}

// === Custom emoji ===

#[test]
fn first_claim_wins_and_only_the_owner_removes() {
    let list = vec![
        emoji(1, ALICE, 1, "parrot", image(1), true),
        emoji(2, BOB, 2, "parrot", image(2), true), // taken -> ignored
        emoji(3, BOB, 3, "parrot", image(1), false), // not the owner
        emoji(4, ALICE, 4, "parrot", image(9), false), // wrong image
    ];
    let set = fold_custom_emoji(&list);
    let held = set.get("parrot").expect("parrot held");
    assert_eq!(held.image, image(1));
    assert_eq!(held.owner, who(ALICE));

    let mut list = list;
    list.push(emoji(5, ALICE, 5, "parrot", image(1), false));
    assert!(
        fold_custom_emoji(&list).is_empty(),
        "the owner's remove frees it"
    );
    list.push(emoji(6, BOB, 6, "parrot", image(2), true));
    assert_eq!(
        fold_custom_emoji(&list)
            .get("parrot")
            .map(|e| e.owner.clone()),
        Some(who(BOB)),
        "a freed name can be claimed again"
    );
}

#[test]
fn the_earliest_claim_wins_whatever_the_arrival_order() {
    // Bob's claim arrives first but Alice's has the smaller (logical, id).
    let list = vec![
        emoji(2, BOB, 3, "parrot", image(2), true),
        emoji(1, ALICE, 3, "parrot", image(1), true),
    ];
    assert_eq!(
        fold_custom_emoji(&list)
            .get("parrot")
            .map(|e| e.owner.clone()),
        Some(who(ALICE))
    );
}

#[test]
fn invalid_emoji_changes_never_enter_the_set() {
    let mut big = image(3);
    big.size = MAX_CUSTOM_EMOJI_BYTES + 1;
    let mut svg = image(4);
    svg.mime = "image/svg+xml".to_string();
    let list = vec![
        emoji(1, ALICE, 1, "Bad-Name", image(1), true),
        emoji(2, ALICE, 2, "big", big, true),
        emoji(3, ALICE, 3, "svg", svg, true),
    ];
    assert!(fold_custom_emoji(&list).is_empty());
}

#[test]
fn filter_ranks_prefix_before_substring_and_caps() {
    let list = vec![
        emoji(1, ALICE, 1, "blob_cat", image(1), true),
        emoji(2, ALICE, 2, "cat_jam", image(2), true),
        emoji(3, ALICE, 3, "catto", image(3), true),
        emoji(4, ALICE, 4, "dog", image(4), true),
    ];
    let set = fold_custom_emoji(&list);
    let names = |v: Vec<&SpaceEmoji>| v.into_iter().map(|e| e.name.clone()).collect::<Vec<_>>();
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
        emoji(1, ALICE, 1, "cat", image(1), true),
        emoji(2, ALICE, 2, "dog", image(2), true),
    ];
    let set = fold_custom_emoji(&list);
    let names: Vec<String> = emoji_named_in(&set, "a :cat: and dog")
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, ["cat"]);
    assert!(emoji_named_in(&set, "no colons here").is_empty());
}

// === Calls ===

/// Call ops are ordered by the author's wall clock, which the author chooses. A
/// member who stamps a join far in the future (a wrong clock, or on purpose) moves
/// only their OWN account: they stay "in" the call past their own later leave,
/// while everyone else's joins and leaves still count, in any arrival order.
#[test]
fn a_join_dated_far_in_the_future_moves_only_its_own_author() {
    let voice = ChannelId(id(40).0);
    let mut bob_future = call(1, BOB, 2, CallEvent::Join(voice));
    bob_future.time.wall_clock_ms = u64::MAX - 1;
    let mut alice_join = call(2, ALICE, 3, CallEvent::Join(voice));
    alice_join.time.wall_clock_ms = 100_000;
    let mut bob_leave = call(3, BOB, 4, CallEvent::Leave(voice));
    bob_leave.time.wall_clock_ms = 110_000;
    let mut carol_join = call(4, CAROL, 5, CallEvent::Join(voice));
    carol_join.time.wall_clock_ms = 120_000;
    let mut alice_leave = call(5, ALICE, 6, CallEvent::Leave(voice));
    alice_leave.time.wall_clock_ms = 130_000;
    let list = vec![
        create_voice(40, CAROL, 1, "lounge"),
        bob_future,
        alice_join,
        bob_leave,
        carol_join,
        alice_leave,
    ];
    let calls = fold_calls(&list);
    assert_eq!(calls.in_room(&voice), {
        let mut v = vec![who(BOB), who(CAROL)];
        v.sort();
        v
    });
    let mut model = SpaceModel::default();
    for op in list.iter().rev() {
        model.apply(op);
    }
    assert_eq!(model.calls, calls, "the incremental model agrees");
}

/// Two devices of one account whose clocks disagree by a few seconds: the sender
/// stamps after every call op of its account it holds (`Engine::call_wall_clock`,
/// tested in the engine), so only ops it had NOT seen are ordered by the raw
/// clocks, and those are seconds apart only if the person switched devices within
/// the skew.
/// Alex, 2026-12-29: a device that was away (the phone) joins with a stale Lamport
/// clock, below the leave another device of the same account (the laptop) logged
/// minutes earlier. The account must show in the call, on every device, in any
/// arrival order.
#[test]
fn a_join_from_a_device_that_was_away_beats_its_siblings_earlier_leave() {
    let voice = ChannelId(id(40).0);
    let mut laptop_join = call(1, ALICE, 50, CallEvent::Join(voice));
    let mut laptop_leave = call(2, ALICE, 60, CallEvent::Leave(voice));
    let mut phone_join = call(3, ALICE, 20, CallEvent::Join(voice));
    laptop_join.time.wall_clock_ms = 100_000;
    laptop_leave.time.wall_clock_ms = 200_000;
    phone_join.time.wall_clock_ms = 300_000;
    let list = vec![
        create_voice(40, BOB, 1, "lounge"),
        laptop_join,
        laptop_leave,
        phone_join,
    ];
    let calls = fold_calls(&list);
    assert_eq!(calls.in_room(&voice), vec![who(ALICE)]);
    assert_eq!(
        calls.lines.get(&id(3)),
        Some(&CallLine::Started(who(ALICE)))
    );
    let mut model = SpaceModel::default();
    for op in list.iter().rev() {
        model.apply(op);
    }
    assert_eq!(model.calls, calls, "the incremental model agrees");
}

#[test]
fn only_the_opening_join_and_closing_leave_earn_lines() {
    let voice = ChannelId(id(40).0);
    let list = vec![
        create_voice(40, ALICE, 1, "lounge"),
        call(1, ALICE, 1, CallEvent::Join(voice)),
        call(2, BOB, 2, CallEvent::Join(voice)),
        call(3, ALICE, 3, CallEvent::Leave(voice)),
        call(4, BOB, 4, CallEvent::Leave(voice)),
        call(5, CAROL, 5, CallEvent::Leave(voice)), // nobody left to close
        call(6, CAROL, 6, CallEvent::Join(voice)),
    ];
    let calls = fold_calls(&list);
    assert_eq!(
        calls.lines.get(&id(1)),
        Some(&CallLine::Started(who(ALICE)))
    );
    assert_eq!(calls.lines.get(&id(4)), Some(&CallLine::Ended));
    assert_eq!(
        calls.lines.get(&id(6)),
        Some(&CallLine::Started(who(CAROL)))
    );
    assert_eq!(calls.lines.len(), 3);
    assert_eq!(
        calls.participants.iter().cloned().collect::<Vec<_>>(),
        vec![who(CAROL)]
    );
}

/// Every voice channel holds its own call: lines open and close per room, a member
/// is in one room at a time, and a leave counts only for the room they are in.
#[test]
fn each_voice_channel_has_its_own_call() {
    let (lounge, studio) = (ChannelId(id(40).0), ChannelId(id(41).0));
    let list = vec![
        create_voice(40, ALICE, 1, "lounge"),
        create_voice(41, ALICE, 1, "studio"),
        call(1, ALICE, 2, CallEvent::Join(lounge)),
        call(2, BOB, 2, CallEvent::Join(studio)), // opens the studio's call
        call(3, CAROL, 3, CallEvent::Join(studio)),
        call(4, BOB, 4, CallEvent::Leave(lounge)), // not in the lounge: ignored
        call(5, CAROL, 5, CallEvent::Join(lounge)), // moves to the lounge
        call(6, BOB, 6, CallEvent::Leave(studio)), // closes the studio's call
        call(7, ALICE, 7, CallEvent::Leave(lounge)),
    ];
    let calls = fold_calls(&list);
    assert_eq!(
        calls.lines.get(&id(1)),
        Some(&CallLine::Started(who(ALICE)))
    );
    assert_eq!(calls.lines.get(&id(2)), Some(&CallLine::Started(who(BOB))));
    assert_eq!(calls.lines.get(&id(6)), Some(&CallLine::Ended));
    assert_eq!(calls.lines.len(), 3, "the lounge's call is still open");
    assert_eq!(calls.in_room(&lounge), vec![who(CAROL)]);
    assert!(calls.in_room(&studio).is_empty());
    assert_eq!(
        calls.participants.iter().cloned().collect::<Vec<_>>(),
        vec![who(CAROL)]
    );
}

/// Only voice channels hold calls: a join naming a TEXT channel, an unknown one or
/// a deleted voice channel is ignored (it does not even move its author), in any
/// arrival order, in the batch fold and the incremental model alike.
#[test]
fn calls_happen_only_in_voice_channels() {
    let (text_ch, voice, gone, unknown) = (
        ChannelId(id(40).0),
        ChannelId(id(41).0),
        ChannelId(id(42).0),
        ChannelId([99; 32]),
    );
    let list = vec![
        create(40, ALICE, 1, "chat"),
        create_voice(41, ALICE, 1, "lounge"),
        create_voice(42, ALICE, 1, "old"),
        drop_channel(43, ALICE, 2, 42),
        call(1, BOB, 3, CallEvent::Join(voice)),
        call(2, BOB, 4, CallEvent::Join(text_ch)), // ignored: Bob stays in the lounge
        call(3, CAROL, 4, CallEvent::Join(unknown)),
        call(4, DAVE, 4, CallEvent::Join(gone)),
    ];
    let calls = fold_calls(&list);
    assert_eq!(calls.in_room(&voice), vec![who(BOB)]);
    assert_eq!(calls.rooms.len(), 1);
    assert_eq!(calls.lines.len(), 1);
    // Incrementally, the call in the voice channel counts only once the channel
    // is known, and a join in it before its create is picked up when it lands.
    let mut model = SpaceModel::default();
    assert!(
        model.apply(&list[4]).is_empty(),
        "no such voice channel yet"
    );
    assert_eq!(
        model.apply(&list[1]),
        vec![Delta::ChannelsChanged, Delta::CallsChanged]
    );
    assert_eq!(model.calls.in_room(&voice), vec![who(BOB)]);
    // Deleting the voice channel ends its call for every view.
    let deleted = drop_channel(44, ALICE, 5, 41);
    assert_eq!(
        model.apply(&deleted),
        vec![Delta::ChannelsChanged, Delta::CallsChanged]
    );
    assert!(model.calls.rooms.is_empty());
}

// === Departures (DEFERRED.md #35) ===

#[test]
fn every_leave_is_a_line_naming_its_author() {
    let list = vec![
        text(1, ALICE, 1, "hi"),
        op(2, BOB, 2, Content::Leave),
        op(
            3,
            CAROL,
            3,
            Content::Call(CallEvent::Join(ChannelId([40; 32]))),
        ),
        op(4, CAROL, 4, Content::Leave),
    ];
    let departures = fold_departures(&list);
    assert_eq!(departures.lines.len(), 2);
    assert_eq!(departures.lines.get(&id(2)), Some(&who(BOB)));
    assert_eq!(departures.lines.get(&id(4)), Some(&who(CAROL)));
    // A leave is not a post: it never counts as unread.
    assert_eq!(unread_after(&list, 0, &who(ALICE)), 0);
}

#[test]
fn a_leave_reports_its_own_delta_and_erases_cleanly() {
    let mut model = SpaceModel::default();
    let leave = op(1, BOB, 1, Content::Leave);
    assert_eq!(model.apply(&leave), vec![Delta::DeparturesChanged]);
    assert!(model.apply(&leave).is_empty(), "idempotent per op id");
    assert_eq!(model.departures.lines.get(&id(1)), Some(&who(BOB)));
    assert_eq!(model.erase(&id(1)), vec![Delta::DeparturesChanged]);
    assert!(model.departures.lines.is_empty());
}

// === Unread and mentions ===

#[test]
fn unread_counts_only_others_posts_above_the_watermark() {
    let me = who(ALICE);
    let mention = |tag: u8, author: u8, logical: u64, ids: Vec<IdentityId>| {
        op(
            tag,
            author,
            logical,
            Content::Post(Post::text("@x").with_mentions(ids)),
        )
    };
    let list = vec![
        text(1, BOB, 1, "read"),
        text(2, BOB, 3, "unread"),
        text(3, ALICE, 4, "mine"),
        file(4, CAROL, 5),
        mention(5, BOB, 6, vec![me.clone()]),
        mention(6, BOB, 7, vec![who(CAROL)]),
        react(7, BOB, 8, 2, "👍", true),
        call(8, BOB, 9, CallEvent::Join(ChannelId([40; 32]))),
        op(9, BOB, 10, Content::Post(Post::default())), // invalid: empty
    ];
    assert_eq!(unread_after(&list, 2, &me), 4);
    assert_eq!(unread_after(&list, 99, &me), 0);
    assert_eq!(unread_after(&[], 0, &me), 0);
    assert_eq!(mentions_after(&list, 0, &me), 1);
    assert_eq!(mentions_after(&list, 6, &me), 0);
    assert!(mentions(&list[4], &me));
    assert!(!mentions(&list[5], &me));
    assert!(!mentions(&list[1], &me));
    // A reply to my post that does not @-mention me is not a mention.
    let reply = op(
        10,
        BOB,
        11,
        Content::Post(Post::text("re").replying_to(id(3))),
    );
    assert!(!mentions(&reply, &me));
}

// === The permutation property ===

/// A deterministic shuffle (xorshift), so the test needs no RNG dependency and
/// every run checks the same permutations.
fn shuffled<T: Clone>(items: &[T], seed: u64) -> Vec<T> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = items.to_vec();
    for i in (1..out.len()).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let j = usize::try_from(state % (i as u64 + 1)).unwrap_or(0);
        out.swap(i, j);
    }
    out
}

/// A space exercising every fold at once, including the tricky cases: ties on
/// `logical`, toggles, contested emoji names, a delete before its target, foreign
/// revisions and invalid ops.
fn mixed_log() -> Vec<Message> {
    vec![
        text(1, ALICE, 1, "hello"),
        text(2, BOB, 1, "same clock as alice"),
        edit(3, ALICE, 4, 1, "hello!"),
        edit(4, ALICE, 4, 1, "hello!!"),
        edit(5, BOB, 5, 1, "bob edits alice"),
        delete(6, BOB, 6, 2),
        delete(29, CAROL, 7, 1),
        text(7, CAROL, 2, "carol"),
        delete(8, CAROL, 2, 7),
        edit(9, CAROL, 3, 7, "too late"),
        react(10, BOB, 3, 1, "👍", true),
        react(11, BOB, 7, 1, "👍", false),
        react(12, BOB, 7, 1, "🎉", true),
        react(13, CAROL, 7, 1, "🎉", true),
        react(14, ALICE, 8, 2, "👍", true),
        react(15, ALICE, 9, 2, "", true),
        emoji(16, ALICE, 5, "parrot", image(1), true),
        emoji(17, BOB, 5, "parrot", image(2), true),
        emoji(18, ALICE, 9, "parrot", image(1), false),
        emoji(19, BOB, 10, "parrot", image(2), true),
        emoji(20, CAROL, 10, "Bad", image(3), true),
        // Calls in the "lounge" voice channel (op 87) and, ignored, in the
        // "design" text channel (op 30).
        call(21, ALICE, 2, CallEvent::Join(ChannelId([87; 32]))),
        call(22, BOB, 3, CallEvent::Join(ChannelId([87; 32]))),
        call(23, ALICE, 4, CallEvent::Leave(ChannelId([87; 32]))),
        call(24, BOB, 5, CallEvent::Leave(ChannelId([87; 32]))),
        call(25, CAROL, 6, CallEvent::Join(ChannelId([87; 32]))),
        call(84, ALICE, 7, CallEvent::Join(ChannelId([30; 32]))),
        call(85, BOB, 8, CallEvent::Join(ChannelId([30; 32]))),
        call(86, ALICE, 9, CallEvent::Leave(ChannelId([30; 32]))),
        file(26, BOB, 11),
        create(30, ALICE, 3, "design"),
        rename(31, BOB, 8, 30, "bob-renames"),
        rename(32, ALICE, 6, 30, "design-2"),
        create(33, BOB, 2, "random"),
        drop_channel(34, BOB, 9, 33),
        rename(35, ALICE, 1, 36, "before-its-create"),
        create(36, ALICE, 1, "x"),
        create_voice(87, BOB, 4, "lounge"),
        rename(88, ALICE, 10, 87, "lounge-2"),
        topic(62, ALICE, 7, 30, "all things design"),
        topic(63, BOB, 9, 30, "a newer topic"),
        topic(64, CAROL, 4, 0, "welcome"),
        arrange(65, ALICE, 7, 36, "Work", -1),
        arrange(66, ALICE, 2, 36, "Old", 5),
        // Pins: Bob pins Alice's post, Carol unpins it later; Alice pins it again
        // later still. A pin of a deleted post shows nothing.
        pin(40, BOB, 3, 1, true),
        pin(41, CAROL, 5, 1, false),
        pin(42, ALICE, 6, 1, true),
        pin(43, ALICE, 7, 2, true),
        pin(44, CAROL, 2, 99, true),
        // Polls: a single-choice poll; Bob changes his mind, Carol withdraws, an
        // out-of-range and a two-choice vote fold onto nothing.
        poll(45, ALICE, 4, &["red", "blue", "green"], false),
        vote(46, BOB, 5, 45, &[0]),
        vote(47, BOB, 6, 45, &[2]),
        vote(48, CAROL, 5, 45, &[1]),
        vote(49, CAROL, 7, 45, &[]),
        vote(50, ALICE, 5, 45, &[0, 1]),
        vote(51, ALICE, 6, 45, &[7]),
        vote(52, ALICE, 4, 45, &[1]),
        poll(53, BOB, 4, &["a"], false),
        // Threads: two replies (one later deleted), a reply arriving before its
        // root, a reply in a reply (ignored), and one naming a missing root.
        reply_in(54, BOB, 5, 1, "in thread"),
        reply_in(55, CAROL, 6, 1, "me too"),
        delete(56, CAROL, 8, 55),
        reply_in(57, CAROL, 9, 1, "again"),
        reply_in(58, ALICE, 10, 54, "nested"),
        reply_in(59, ALICE, 3, 98, "orphan"),
        private(80, ALICE, 5, 70, &[BOB], Some(1)),
        private(81, BOB, 5, 70, &[CAROL], Some(2)),
        private(82, CAROL, 2, 71, &[ALICE], Some(3)),
        op(27, BOB, 12, Content::Post(Post::default())),
        op(
            28,
            CAROL,
            13,
            Content::Unknown {
                kind: 99,
                raw: vec![1],
            },
        ),
        op(60, CAROL, 14, Content::Leave),
        op(61, BOB, 3, Content::Leave),
        op(
            67,
            CAROL,
            9,
            Content::Policy(harmony_core_types::PolicyChange::ShareHistory(true)),
        ),
        op(
            68,
            BOB,
            12,
            Content::Policy(harmony_core_types::PolicyChange::ShareHistory(false)),
        ),
        op(
            69,
            ALICE,
            11,
            Content::Policy(harmony_core_types::PolicyChange::ShareHistory(false)),
        ),
        // Join requests: DAVE asked twice (the newer wins), EVE asked and was
        // declined after, FRANK was declined BEFORE his newer request (shown).
        request(70, ALICE, 2, DAVE, "dave"),
        request(71, BOB, 5, DAVE, "dave again"),
        request(72, ALICE, 3, EVE, "eve"),
        decline(73, BOB, 4, EVE),
        decline(74, CAROL, 2, FRANK),
        request(75, ALICE, 6, FRANK, "frank"),
        op(
            76,
            BOB,
            12,
            Content::Moderate {
                target: id(77),
                author: who(CAROL),
            },
        ),
        text(77, CAROL, 15, "removed by a moderator"),
        // A removal naming the wrong author removes nothing.
        op(
            89,
            BOB,
            13,
            Content::Moderate {
                target: id(1),
                author: who(BOB),
            },
        ),
        // Alice's own entries (her note to self): joined, then left later; a
        // second space joined; Bob's entry about the same space is not hers.
        follow(200, ALICE, 3, 1, true),
        follow(201, ALICE, 9, 1, false),
        follow(202, ALICE, 4, 2, true),
        follow(203, BOB, 12, 2, false),
        read_mark(204, ALICE, 13, &[(1, 5)], 40),
        read_mark(205, ALICE, 14, &[(1, 3), (2, 7)], 30),
        read_mark(206, BOB, 15, &[(3, 9)], 90),
        // Alice's settings: two volumes for Bob, the newest wins; Bob's own
        // entry about her notify level is not hers.
        setting(207, ALICE, 16, volume_of(BOB, 500)),
        setting(208, ALICE, 17, volume_of(BOB, 1_500)),
        setting(
            209,
            BOB,
            18,
            harmony_core_types::PersonalEntry {
                key: harmony_core_types::PersonalKey::Notify(None),
                value: Some(harmony_core_types::PersonalValue::Notify(
                    harmony_core_types::NotifyChoice::Nothing,
                )),
            },
        ),
    ]
}

/// A personal entry. Unlike most folds, `fold_personal` orders by the author's
/// wall clock first (`PersonalOrderKey`), so these get a wall clock that rises
/// with `logical`, as an honest device's would.
fn setting(tag: u8, author: u8, logical: u64, entry: harmony_core_types::PersonalEntry) -> Message {
    let mut op = op(tag, author, logical, Content::Personal(entry));
    op.time.wall_clock_ms = 1_000 + logical * 10;
    op
}

fn volume_of(account: u8, permille: u16) -> harmony_core_types::PersonalEntry {
    harmony_core_types::PersonalEntry {
        key: harmony_core_types::PersonalKey::Volume(who(account)),
        value: Some(harmony_core_types::PersonalValue::Volume(permille)),
    }
}

fn follow(tag: u8, author: u8, logical: u64, space: u8, joined: bool) -> Message {
    setting(
        tag,
        author,
        logical,
        harmony_core_types::PersonalEntry {
            key: harmony_core_types::PersonalKey::Space(SpaceId([space; 32])),
            value: Some(harmony_core_types::PersonalValue::Space(
                harmony_core_types::SpaceFollow {
                    joined,
                    name: format!("space {space}"),
                    contacts: Vec::new(),
                    topic_check: None,
                },
            )),
        },
    )
}

/// A read mark of channel GENERAL in space 1 naming `devices` (device byte, ops
/// read up to) and Lamport `upto`.
fn read_mark(tag: u8, author: u8, logical: u64, devices: &[(u8, u64)], upto: u64) -> Message {
    op(
        tag,
        author,
        logical,
        Content::Personal(harmony_core_types::PersonalEntry {
            key: harmony_core_types::PersonalKey::ReadMark {
                space: SpaceId([1; 32]),
                channel: harmony_core_types::ChannelId::GENERAL,
            },
            value: Some(harmony_core_types::PersonalValue::ReadMark(
                harmony_core_types::ReadMark {
                    logical: upto,
                    devices: devices
                        .iter()
                        .map(|&(d, high)| {
                            (
                                harmony_core_types::DeviceId([d; 16]),
                                harmony_core_types::OpRanges::up_to(high),
                            )
                        })
                        .collect(),
                },
            )),
        }),
    )
}

const DAVE: u8 = 0xD0;
const EVE: u8 = 0xE0;
const FRANK: u8 = 0xF0;

fn request(tag: u8, author: u8, logical: u64, account: u8, name: &str) -> Message {
    op(
        tag,
        author,
        logical,
        Content::Admission(harmony_core_types::AdmissionOp::Request {
            account: who(account),
            name: name.to_string(),
            note: String::new(),
            invite: harmony_core_types::InviteKey([9; 32]),
        }),
    )
}

fn decline(tag: u8, author: u8, logical: u64, account: u8) -> Message {
    op(
        tag,
        author,
        logical,
        Content::Admission(harmony_core_types::AdmissionOp::Decline {
            account: who(account),
        }),
    )
}

#[test]
fn every_fold_is_independent_of_arrival_order() {
    let log = mixed_log();
    let reference = SpaceModel::build(&log);
    // Sanity: the reference really exercises each fold.
    assert_eq!(
        reference.revisions.current_text(&log[0]).map(|(t, _)| t),
        Some("hello!!")
    );
    assert!(
        reference.revisions.is_deleted(&id(7)),
        "deleted before it arrived"
    );
    assert!(
        reference.revisions.is_deleted(&id(2)),
        "bob deleted his own"
    );
    assert!(
        !reference.revisions.is_deleted(&id(1)),
        "carol cannot delete alice's, nor a removal naming bob as its author"
    );
    assert!(
        reference.revisions.is_deleted(&id(77)),
        "a moderator removed carol's, before it arrived"
    );
    assert_eq!(reference.reactions.get(&id(1)).map(Vec::len), Some(1));
    assert_eq!(
        reference.emoji.get("parrot").map(|e| e.owner.clone()),
        Some(who(BOB))
    );
    // The lounge: started, ended, started again; the text channel 30 holds no call.
    assert_eq!(reference.calls.lines.len(), 3);
    assert_eq!(
        reference.calls.in_room(&ChannelId([87; 32])),
        vec![who(CAROL)]
    );
    assert!(reference.calls.in_room(&ChannelId([30; 32])).is_empty());
    assert_eq!(
        names(&reference.channels),
        // "x" (renamed before-its-create) was filed under "Work", after the
        // uncategorized channels.
        vec!["general", "bob-renames", "lounge-2", "before-its-create"]
    );
    assert!(reference.channels.is_voice(&ChannelId(id(87).0)));
    let design = reference
        .channels
        .get(&ChannelId(id(30).0))
        .expect("design");
    assert_eq!(design.topic, "a newer topic");
    let general = reference
        .channels
        .get(&ChannelId::GENERAL)
        .expect("general");
    assert_eq!(general.topic, "welcome");
    assert_eq!(
        reference.pins.get(&id(1)).map(|p| p.by.clone()),
        Some(who(ALICE))
    );
    assert!(!reference.pins.contains_key(&id(2)), "a deleted post");
    assert!(!reference.pins.contains_key(&id(99)), "a missing post");
    let tally = reference.polls.get(&id(45)).expect("poll");
    assert_eq!(tally.counts, vec![0, 1, 1]);
    assert_eq!(tally.choices_of(&who(BOB)), &[2]);
    assert!(
        !reference.polls.contains_key(&id(53)),
        "a one-option poll is invalid"
    );
    let thread = reference.threads.get(&id(1)).expect("thread");
    assert_eq!(thread.replies, 2);
    assert_eq!(thread.participants, vec![who(BOB), who(CAROL)]);
    assert_eq!(thread.last.1, who(CAROL));
    assert!(
        !reference.threads.contains_key(&id(54)),
        "no thread in a thread"
    );
    assert!(!reference.threads.contains_key(&id(98)));
    assert_eq!(reference.departures.lines.len(), 2);
    let pending: Vec<_> = reference
        .join_requests
        .pending
        .iter()
        .map(|(account, r)| (account.clone(), r.name.as_str()))
        .collect();
    assert_eq!(
        pending,
        vec![(who(DAVE), "dave again"), (who(FRANK), "frank")],
        "newest request wins; a later decline hides one"
    );
    assert_eq!(reference.policy.history_stopped_by, Some(who(ALICE)));
    let me = who(ALICE);
    let personal = fold_personal(&log, &me);
    assert_eq!(personal.left_spaces(), vec![SpaceId([1; 32])]);
    let joined: Vec<SpaceId> = personal
        .joined_spaces()
        .into_iter()
        .map(|(s, _)| s)
        .collect();
    assert_eq!(
        joined,
        vec![SpaceId([2; 32])],
        "only Alice's own entries count"
    );
    let mark = &personal.read_marks[&(SpaceId([1; 32]), harmony_core_types::ChannelId::GENERAL)];
    assert_eq!(mark.logical, 40, "marks merge by union, not newest wins");
    assert!(mark.covers(Some((harmony_core_types::DeviceId([1; 16]), 5)), 0));
    assert!(mark.covers(Some((harmony_core_types::DeviceId([2; 16]), 7)), 0));
    assert!(
        !mark
            .devices
            .contains_key(&harmony_core_types::DeviceId([3; 16])),
        "only Alice's own marks count"
    );
    assert_eq!(
        personal.settings(),
        vec![volume_of(BOB, 1_500)],
        "the newest of Alice's own settings, and only hers"
    );
    for seed in 0..200 {
        let permuted = shuffled(&log, seed);
        assert_eq!(SpaceModel::build(&permuted), reference, "seed {seed}");
        assert_eq!(fold_personal(&permuted, &me), personal, "seed {seed}");
        assert_eq!(
            unread_after(&permuted, 1, &me),
            unread_after(&log, 1, &me),
            "seed {seed}"
        );
    }
    // Reversed is the adversarial order for "first claim wins" rules.
    let mut reversed = log.clone();
    reversed.reverse();
    assert_eq!(SpaceModel::build(&reversed), reference);
}

#[test]
fn applying_a_subset_twice_is_idempotent() {
    // A redelivered op (the same id twice) must not change any fold.
    let log = mixed_log();
    let mut doubled = log.clone();
    doubled.extend(log.iter().take(12).cloned());
    assert_eq!(SpaceModel::build(&doubled), SpaceModel::build(&log));
}

// === The incremental model ===

/// The batch folds over `ops`: the reference the incremental model must match.
type Views = (
    Revisions,
    Reactions,
    EmojiSet,
    CallFold,
    ChannelList,
    Pins,
    Polls,
    Threads,
    Departures,
    JoinRequests,
    SpacePolicy,
);

fn batch_views(ops: &[Message]) -> Views {
    (
        fold_revisions(ops),
        fold_reactions(ops),
        fold_custom_emoji(ops),
        fold_calls(ops),
        fold_channels(ops),
        fold_pins(ops),
        fold_polls(ops),
        fold_threads(ops),
        fold_departures(ops),
        fold_join_requests(ops),
        fold_policy(ops),
    )
}

fn views(model: &SpaceModel) -> Views {
    (
        model.revisions.clone(),
        model.reactions.clone(),
        model.emoji.clone(),
        model.calls.clone(),
        model.channels.clone(),
        model.pins.clone(),
        model.polls.clone(),
        model.threads.clone(),
        model.departures.clone(),
        model.join_requests.clone(),
        model.policy.clone(),
    )
}

#[test]
fn incremental_apply_and_erase_match_the_batch_folds_in_any_order() {
    let log = mixed_log();
    for seed in 0..200 {
        // Apply in a random order: equal to the batch folds over the whole log.
        let order = shuffled(&log, seed);
        let mut model = SpaceModel::default();
        for op in &order {
            model.apply(op);
        }
        assert_eq!(views(&model), batch_views(&log), "apply, seed {seed}");

        // Erase a random half in another random order: equal to the batch folds over
        // what is left, after every single erase.
        let mut remaining = log.clone();
        let erased: Vec<Message> = shuffled(&log, seed ^ 0xABCD)
            .into_iter()
            .take(log.len() / 2)
            .collect();
        for gone in &erased {
            model.erase(&gone.id);
            remaining.retain(|m| m.id != gone.id);
            assert_eq!(
                views(&model),
                batch_views(&remaining),
                "erase {:?}, seed {seed}",
                gone.id
            );
        }

        // Re-apply them: back to the whole log.
        for op in &erased {
            model.apply(op);
        }
        assert_eq!(views(&model), batch_views(&log), "reapply, seed {seed}");
    }
}

#[test]
fn deltas_name_what_changed() {
    let mut model = SpaceModel::default();
    // An edit whose post has not arrived changes nothing visible yet.
    assert!(model.apply(&edit(2, ALICE, 3, 1, "edited")).is_empty());
    // The post arrives: inserted, and its waiting edit now applies.
    assert_eq!(
        model.apply(&text(1, ALICE, 1, "hi")),
        vec![Delta::PostInserted(id(1))]
    );
    assert_eq!(
        model
            .revisions
            .current_text(&text(1, ALICE, 1, "hi"))
            .map(|(t, _)| t),
        Some("edited")
    );
    // A reaction changes the post; applying it again changes nothing.
    let like = react(3, BOB, 4, 1, "👍", true);
    assert_eq!(model.apply(&like), vec![Delta::PostChanged(id(1))]);
    assert!(model.apply(&like).is_empty());
    // A foreign delete changes nothing; the author's own delete does.
    assert!(model.apply(&delete(4, BOB, 5, 1)).is_empty());
    assert_eq!(
        model.apply(&delete(5, ALICE, 6, 1)),
        vec![Delta::PostChanged(id(1))]
    );
    // Emoji and call ops report their own deltas.
    assert_eq!(
        model.apply(&emoji(6, ALICE, 7, "parrot", image(1), true)),
        vec![Delta::EmojiSetChanged]
    );
    assert_eq!(
        model.apply(&create_voice(70, ALICE, 7, "lounge")),
        vec![Delta::ChannelsChanged]
    );
    assert_eq!(
        model.apply(&call(7, ALICE, 8, CallEvent::Join(ChannelId([70; 32])))),
        vec![Delta::CallsChanged]
    );
    assert_eq!(
        model.apply(&create(8, ALICE, 9, "design")),
        vec![Delta::ChannelsChanged]
    );
    assert_eq!(
        model.apply(&rename(9, BOB, 10, 8, "renamed")),
        vec![Delta::ChannelsChanged],
        "any logged rename counts"
    );
    // A moderator's removal hides someone else's post.
    assert_eq!(
        model.apply(&text(10, BOB, 11, "spam")),
        vec![Delta::PostInserted(id(10))]
    );
    let removal = |author: u8| {
        op(
            11,
            ALICE,
            12,
            Content::Moderate {
                target: id(10),
                author: who(author),
            },
        )
    };
    // One naming the wrong author counts for nothing, in either fold.
    let mut wrong = model.clone();
    assert!(wrong.apply(&removal(CAROL)).is_empty());
    assert!(!wrong.revisions.is_deleted(&id(10)));
    assert!(!fold_revisions(&[removal(CAROL), text(10, BOB, 11, "spam")]).is_deleted(&id(10)));
    assert_eq!(model.apply(&removal(BOB)), vec![Delta::PostChanged(id(10))]);
    assert!(model.revisions.is_deleted(&id(10)));
    assert!(fold_revisions(&[removal(BOB), text(10, BOB, 11, "spam")]).is_deleted(&id(10)));
    // Erasing the post removes it and everything that hung off it.
    assert_eq!(model.erase(&id(1)), vec![Delta::PostRemoved(id(1))]);
    assert!(model.reactions.is_empty() && !model.revisions.is_deleted(&id(1)));
    // Erasing something the model never held is a no-op.
    assert!(model.erase(&id(99)).is_empty());
}

#[test]
fn a_thread_reply_in_another_channel_does_not_count() {
    let design = ChannelId([7; 32]);
    let root = text(1, ALICE, 1, "root");
    let elsewhere = op(
        2,
        BOB,
        2,
        Content::Post(Post::text("x").in_thread(id(1)).in_channel(design)),
    );
    let model = SpaceModel::build(&[root, elsewhere]);
    assert!(model.threads.is_empty());
}

#[test]
fn pins_polls_and_threads_report_deltas_on_their_post() {
    let mut model = SpaceModel::default();
    model.apply(&text(1, ALICE, 1, "hi"));
    assert_eq!(
        model.apply(&pin(2, BOB, 2, 1, true)),
        vec![Delta::PostChanged(id(1))]
    );
    assert_eq!(
        model.apply(&reply_in(3, BOB, 3, 1, "re")),
        vec![Delta::PostInserted(id(3)), Delta::PostChanged(id(1))]
    );
    model.apply(&poll(4, ALICE, 4, &["x", "y"], true));
    assert_eq!(
        model.polls.get(&id(4)).map(|t| t.counts.clone()),
        Some(vec![0, 0])
    );
    assert_eq!(
        model.apply(&vote(5, BOB, 5, 4, &[0, 1])),
        vec![Delta::PostChanged(id(4))]
    );
    // Deleting the reply empties the thread and reports the root.
    assert_eq!(
        model.apply(&delete(6, BOB, 6, 3)),
        vec![Delta::PostChanged(id(3)), Delta::PostChanged(id(1))]
    );
    assert!(model.threads.is_empty());
}

#[test]
fn thread_replies_do_not_count_as_channel_unread_but_mentions_do() {
    let me = who(ALICE);
    let root = text(1, BOB, 1, "root");
    let reply = reply_in(2, BOB, 2, 1, "quiet");
    let ping = op(
        3,
        CAROL,
        3,
        Content::Post(
            Post::text("@alice")
                .in_thread(id(1))
                .with_mentions(vec![me.clone()]),
        ),
    );
    let ops = vec![root, reply, ping];
    assert_eq!(unread_in_channel(&ops, &ChannelId::GENERAL, 0, &me), 1);
    assert_eq!(mentions_in_channel(&ops, &ChannelId::GENERAL, 0, &me), 1);
}

// === Search ===

fn found(ops: &[Message], raw: &str) -> Vec<MessageId> {
    let model = SpaceModel::build(ops);
    let people = vec![
        (who(ALICE), "Alice".to_string()),
        (who(BOB), "Bob".to_string()),
        (who(CAROL), "Carol".to_string()),
    ];
    let query = SearchQuery::resolve(parse_query(raw), &model, &people, who(ALICE));
    search(ops, &model, &query, 50)
        .into_iter()
        .map(|m| m.id.clone())
        .collect()
}

#[test]
fn a_query_parses_words_phrases_and_filters() {
    let q = parse_query(r#"Lunch "at noon" from:Bob in:#Design has:file is:pinned @me has:wat"#);
    assert_eq!(q.terms, vec!["lunch", "at noon", "has:wat"]);
    assert_eq!(q.from, vec!["bob"]);
    assert_eq!(q.channels, vec!["design"]);
    assert_eq!(q.has, vec![Has::File]);
    assert!(q.pinned && q.mentions_me && !q.thread);
    assert!(parse_query("   ").is_empty());
    // An unterminated quote runs to the end.
    assert_eq!(parse_query(r#"a "b c"#).terms, vec!["a", "b c"]);
}

#[test]
fn search_finds_current_text_newest_first_and_skips_deleted_posts() {
    let design = create(10, ALICE, 1, "design");
    let in_design = op(
        13,
        CAROL,
        6,
        Content::Post(Post::text("Lunch in design").in_channel(ChannelId(id(10).0))),
    );
    let ops = vec![
        text(1, ALICE, 2, "lunch today?"),
        text(2, BOB, 3, "LUNCH at noon"),
        edit(3, BOB, 4, 2, "dinner at noon"),
        text(4, BOB, 5, "lunch for bob"),
        delete(5, BOB, 7, 4),
        file(6, CAROL, 8),
        reply_in(7, CAROL, 9, 1, "lunch reply"),
        pin(8, BOB, 10, 1, true),
        design,
        in_design,
        poll(14, ALICE, 11, &["pizza", "lunch box"], false),
    ];
    // Edits are searched as they read now; the deleted post is gone; newest first.
    assert_eq!(found(&ops, "lunch"), vec![id(14), id(7), id(13), id(1)]);
    assert_eq!(found(&ops, "dinner"), vec![id(2)]);
    assert_eq!(found(&ops, "\"at noon\" from:bo"), vec![id(2)]);
    assert_eq!(found(&ops, "lunch from:carol"), vec![id(7), id(13)]);
    assert_eq!(found(&ops, "lunch in:design"), vec![id(13)]);
    assert_eq!(found(&ops, "lunch in:nowhere"), Vec::<MessageId>::new());
    assert_eq!(found(&ops, "from:nobody"), Vec::<MessageId>::new());
    assert_eq!(found(&ops, "has:image"), vec![id(6)]);
    assert_eq!(found(&ops, "6.png"), vec![id(6)]);
    assert_eq!(found(&ops, "is:pinned"), vec![id(1)]);
    assert_eq!(found(&ops, "is:thread"), vec![id(7)]);
    assert_eq!(found(&ops, "has:poll pizza"), vec![id(14)]);
    assert_eq!(found(&ops, ""), Vec::<MessageId>::new());
    // Arrival order does not matter.
    let mut reversed = ops.clone();
    reversed.reverse();
    assert_eq!(found(&reversed, "lunch"), found(&ops, "lunch"));
}

#[test]
fn search_finds_mentions_of_me_and_skips_deleted_channels() {
    let mut mention = text(1, BOB, 1, "hey @Alice");
    if let Content::Post(post) = &mut mention.content {
        post.mentions = vec![who(ALICE)];
    }
    let gone = create(2, BOB, 2, "gone");
    let in_gone = op(
        3,
        BOB,
        3,
        Content::Post(Post::text("hey there").in_channel(ChannelId(id(2).0))),
    );
    let ops = vec![mention, gone, in_gone, drop_channel(4, BOB, 4, 2)];
    assert_eq!(found(&ops, "@me"), vec![id(1)]);
    assert_eq!(found(&ops, "hey"), vec![id(1)]);
}

// === Channel topics, categories and order ===

#[test]
fn the_newest_topic_and_arrangement_win_and_order_the_list() {
    let ops = vec![
        create(1, ALICE, 1, "a"),
        create(2, ALICE, 2, "b"),
        create(3, BOB, 3, "c"),
        create(4, BOB, 4, "d"),
        // b and c go into "Games" (c first), d into "Art".
        arrange(5, ALICE, 5, 2, "Games", 2),
        arrange(6, BOB, 6, 3, "  Games ", 1),
        arrange(7, BOB, 7, 4, "Art", 9),
        // An older arrangement loses, whoever sent it (the engine already
        // checked that each author may manage channels).
        arrange(8, ALICE, 6, 4, "", 0),
        topic(9, ALICE, 9, 1, "  first topic "),
        topic(10, ALICE, 10, 1, "second topic"),
        topic(11, BOB, 8, 1, "an older one"),
        // #general has a topic too; the newest wins.
        topic(12, BOB, 12, 0, "hi"),
        topic(13, CAROL, 13, 0, "hello"),
    ];
    let list = fold_channels(&ops);
    // #general, uncategorized a, then Games (its first channel c ranks 1 before
    // Art's d at 9), then Art.
    assert_eq!(names(&list), vec!["general", "a", "c", "b", "d"]);
    let a = list.get(&ChannelId(id(1).0)).expect("a");
    assert_eq!(a.topic, "second topic");
    let general = list.get(&ChannelId::GENERAL).expect("general");
    assert_eq!(general.topic, "hello");
    let c = list.get(&ChannelId(id(3).0)).expect("c");
    assert_eq!((c.category.as_str(), c.rank), ("Games", 1));
    let d = list.get(&ChannelId(id(4).0)).expect("d");
    assert_eq!(d.category, "Art");
    // #general cannot be arranged (the op is invalid).
    assert!(!is_valid(&arrange(14, ALICE, 14, 0, "x", 0)));
    // A topic over the cap is invalid.
    assert!(!is_valid(&topic(15, ALICE, 15, 1, &"x".repeat(121))));
}

// === Space policy ===

#[test]
fn history_sharing_is_on_until_any_member_switches_it_off_for_good() {
    use harmony_core_types::PolicyChange::ShareHistory;
    assert!(fold_policy(&[]).share_history);
    let on = op(1, ALICE, 5, Content::Policy(ShareHistory(true)));
    assert!(fold_policy(std::slice::from_ref(&on)).share_history);
    let off = op(2, BOB, 3, Content::Policy(ShareHistory(false)));
    let later_off = op(3, CAROL, 4, Content::Policy(ShareHistory(false)));
    let policy = fold_policy(&[on.clone(), later_off.clone(), off.clone()]);
    assert!(!policy.share_history);
    assert_eq!(policy.history_stopped_by, Some(who(BOB)));
    // Incrementally: erasing the first "off" hands the credit to the next one.
    let mut model = SpaceModel::build(&[on, off, later_off]);
    assert!(!model.policy.share_history);
    model.erase(&id(2));
    assert_eq!(model.policy.history_stopped_by, Some(who(CAROL)));
    model.erase(&id(3));
    assert!(model.policy.share_history);
}

// === Personal entries: newest change wins (R17) ===

/// Alex, 2026-12-30: a phone that was offline holds a stale Lamport clock, so a
/// volume it set AFTER the laptop's change (in real time) was ordered before it,
/// and the laptop's older value won on every device. The newest change must win,
/// in any arrival order.
#[test]
fn a_setting_changed_on_a_device_that_was_away_beats_an_older_one() {
    let mut laptop = setting(1, ALICE, 50, volume_of(BOB, 500));
    laptop.time.wall_clock_ms = 100_000;
    let mut phone = setting(2, ALICE, 20, volume_of(BOB, 1_500));
    phone.time.wall_clock_ms = 200_000;
    let me = who(ALICE);
    for list in [vec![laptop.clone(), phone.clone()], vec![phone, laptop]] {
        assert_eq!(
            fold_personal(&list, &me).settings(),
            vec![volume_of(BOB, 1_500)],
            "the phone's newer volume wins"
        );
    }
}

/// The same for the person's spaces (R12): leaving a space on a device that was
/// away must not be undone by an older "joined" from a sibling.
#[test]
fn a_space_left_on_a_device_that_was_away_stays_left() {
    let mut laptop = follow(1, ALICE, 50, 7, true);
    laptop.time.wall_clock_ms = 100_000;
    let mut phone = follow(2, ALICE, 20, 7, false);
    phone.time.wall_clock_ms = 200_000;
    let state = fold_personal(&[laptop, phone], &who(ALICE));
    assert_eq!(state.left_spaces(), vec![SpaceId([7; 32])]);
    assert!(state.joined_spaces().is_empty());
}

/// Clocks that disagree: with equal wall clocks the Lamport time decides, then
/// the id, so the order is total and the same on every device.
#[test]
fn equal_wall_clocks_fall_back_to_lamport_then_id() {
    let mut a = setting(1, ALICE, 5, volume_of(BOB, 500));
    let mut b = setting(2, ALICE, 6, volume_of(BOB, 900));
    a.time.wall_clock_ms = 7_000;
    b.time.wall_clock_ms = 7_000;
    let me = who(ALICE);
    assert_eq!(
        fold_personal(&[b.clone(), a.clone()], &me).settings(),
        vec![volume_of(BOB, 900)]
    );
    let mut c = setting(3, ALICE, 6, volume_of(BOB, 300));
    c.time.wall_clock_ms = 7_000;
    assert_eq!(
        fold_personal(&[c.clone(), b.clone()], &me),
        fold_personal(&[b, c], &me)
    );
}
