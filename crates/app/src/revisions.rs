//! Message edits and deletes, folded from a channel's ordered log.
//!
//! An author edits or deletes one of their own messages by sending a logged
//! [`Content::Edit`] / [`Content::Delete`]. Every peer folds the same log the same
//! way, so they converge without any conflict resolution:
//!
//! - an edit or delete only counts when its author is the target's author (the
//!   engine binds every message's author to its MLS sender, so nobody can revise
//!   someone else's message);
//! - of several edits of one target, the one with the highest Lamport clock wins
//!   (ties broken by message id). One author's clock only moves forward, so that is
//!   always their latest edit;
//! - a delete hides the target whatever order the two arrive in.
//!
//! The engine also erases a deleted target from the local log, so the fold mainly
//! covers a target that arrives after its delete (catch-up reordering) and the
//! moment between the two.

use std::collections::{HashMap, HashSet};

use harmony_core_types::{Content, IdentityId, Message, MessageId};

/// The winning edit of one message.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct EditView {
    /// The edit message's own id (its send status is the line's send status).
    pub(crate) edit_id: MessageId,
    /// The replacement text.
    pub(crate) text: String,
    /// The @-mention ids captured for the replacement text.
    pub(crate) mentions: Vec<IdentityId>,
    /// The edit's `(logical, id)` order key, so a later edit replaces it.
    order: (u64, [u8; 32]),
}

/// Every edit and delete that applies to a channel's messages.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Revisions {
    /// The newest valid edit of each edited message.
    pub(crate) edits: HashMap<MessageId, EditView>,
    /// The messages their authors deleted.
    pub(crate) deleted: HashSet<MessageId>,
}

impl Revisions {
    /// Whether `id` was deleted by its author.
    pub(crate) fn is_deleted(&self, id: &MessageId) -> bool {
        self.deleted.contains(id)
    }

    /// The `(text, mentions)` a person should read for `message`: its newest valid
    /// edit, else its own text. `None` for a message without text (a file, a call
    /// signal, …).
    pub(crate) fn current_text<'a>(
        &'a self,
        message: &'a Message,
    ) -> Option<(&'a str, &'a [IdentityId])> {
        match self.edits.get(&message.id) {
            Some(edit) => Some((edit.text.as_str(), edit.mentions.as_slice())),
            None => message.content.text_and_mentions(),
        }
    }
}

/// Fold `list` (one channel's messages, in any order) into its [`Revisions`]. Pure
/// and total: an edit or delete whose target is missing, belongs to someone else, or
/// (for an edit) has no text simply folds onto nothing.
pub(crate) fn fold_revisions(list: &[Message]) -> Revisions {
    // Who wrote each message a person reads as a line, and whether it is editable.
    let targets: HashMap<&MessageId, (&IdentityId, bool)> = list
        .iter()
        .filter(|m| m.content.is_chat_line())
        .map(|m| (&m.id, (&m.author, m.content.is_editable())))
        .collect();

    let mut out = Revisions::default();
    for message in list {
        match &message.content {
            Content::Delete { target } => {
                if targets
                    .get(target)
                    .is_some_and(|(author, _)| **author == message.author)
                {
                    out.deleted.insert(target.clone());
                }
            }
            Content::Edit {
                target,
                text,
                mentions,
            } => {
                let valid = targets
                    .get(target)
                    .is_some_and(|(author, editable)| **author == message.author && *editable);
                if !valid {
                    continue;
                }
                let order = (message.time.logical, message.id.0);
                let newer = out
                    .edits
                    .get(target)
                    .is_none_or(|current| order > current.order);
                if newer {
                    out.edits.insert(
                        target.clone(),
                        EditView {
                            edit_id: message.id.clone(),
                            text: text.clone(),
                            mentions: mentions.clone(),
                            order,
                        },
                    );
                }
            }
            _ => {}
        }
    }
    // A deleted message's edits no longer matter.
    out.edits.retain(|id, _| !out.deleted.contains(id));
    out
}

/// The newest message in `list` that `me` can still edit (their own, editable, not
/// deleted), for the Up-arrow shortcut in an empty composer. `list` is in display
/// order, so the newest is the last match.
pub(crate) fn last_editable<'a>(
    list: &'a [Message],
    revisions: &Revisions,
    me: &IdentityId,
) -> Option<&'a Message> {
    list.iter()
        .rev()
        .find(|m| &m.author == me && m.content.is_editable() && !revisions.is_deleted(&m.id))
}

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
    use harmony_core_types::{ChannelId, FileRef, SendTime};

    const ALICE: u8 = 1;
    const BOB: u8 = 2;

    fn msg(id: u8, author: u8, logical: u64, content: Content) -> Message {
        Message {
            id: MessageId([id; 32]),
            channel: ChannelId("c".to_string()),
            author: IdentityId([author; 32]),
            time: SendTime {
                logical,
                wall_clock_ms: logical * 1_000,
            },
            content,
            lifetime_ms: None,
        }
    }

    fn text(id: u8, author: u8, logical: u64, body: &str) -> Message {
        msg(id, author, logical, Content::Text(body.to_string()))
    }

    fn edit(id: u8, author: u8, logical: u64, target: u8, body: &str) -> Message {
        msg(
            id,
            author,
            logical,
            Content::Edit {
                target: MessageId([target; 32]),
                text: body.to_string(),
                mentions: Vec::new(),
            },
        )
    }

    fn delete(id: u8, author: u8, logical: u64, target: u8) -> Message {
        msg(
            id,
            author,
            logical,
            Content::Delete {
                target: MessageId([target; 32]),
            },
        )
    }

    #[test]
    fn newest_edit_by_the_author_wins_in_any_arrival_order() {
        let list = vec![
            edit(12, ALICE, 5, 1, "third"),
            text(1, ALICE, 1, "first"),
            edit(11, ALICE, 3, 1, "second"),
        ];
        let revisions = fold_revisions(&list);
        let current = revisions.current_text(&list[1]).map(|(t, _)| t);
        assert_eq!(current, Some("third"));
        assert_eq!(
            revisions
                .edits
                .get(&MessageId([1; 32]))
                .map(|e| e.edit_id.clone()),
            Some(MessageId([12; 32]))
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
    fn a_delete_hides_the_target_even_when_it_arrives_first_and_drops_its_edits() {
        let list = vec![
            delete(12, ALICE, 3, 1),
            edit(11, ALICE, 2, 1, "edited"),
            text(1, ALICE, 1, "gone"),
        ];
        let revisions = fold_revisions(&list);
        assert!(revisions.is_deleted(&MessageId([1; 32])));
        assert!(revisions.edits.is_empty());
    }

    #[test]
    fn edits_of_missing_or_file_messages_fold_onto_nothing() {
        let file = FileRef {
            hash: [3; 32],
            size: 1,
            name: "f".to_string(),
            mime: String::new(),
        };
        let list = vec![
            msg(1, ALICE, 1, Content::File(file)),
            edit(11, ALICE, 2, 1, "not a text"),
            edit(12, ALICE, 3, 9, "no such message"),
        ];
        assert!(fold_revisions(&list).edits.is_empty());
    }

    #[test]
    fn last_editable_skips_deleted_foreign_and_file_messages() {
        let file = FileRef {
            hash: [3; 32],
            size: 1,
            name: "f".to_string(),
            mime: String::new(),
        };
        let list = vec![
            text(1, ALICE, 1, "mine, older"),
            text(2, ALICE, 2, "mine, deleted"),
            delete(3, ALICE, 3, 2),
            text(4, BOB, 4, "bob's"),
            msg(5, ALICE, 5, Content::File(file)),
        ];
        let revisions = fold_revisions(&list);
        let me = IdentityId([ALICE; 32]);
        assert_eq!(
            last_editable(&list, &revisions, &me).map(|m| m.id.clone()),
            Some(MessageId([1; 32]))
        );
        assert!(last_editable(&list, &revisions, &IdentityId([9; 32])).is_none());
    }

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
