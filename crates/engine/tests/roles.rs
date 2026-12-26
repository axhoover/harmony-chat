//! Roles and permissions: the engine refuses an op we may not send, drops a
//! received op its author was not permitted to send, re-checks a queued send, and
//! lets a moderator remove someone else's message.
//!
//! Deterministic and offline: in-memory engines shuttle frames by hand.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use harmony_core_types::{
    ChannelChange, Content, ContextEdit, IdentityId, MessageId, Permissions, Post, RoleId,
    RoleTable, RolesEdit, SpaceId, SpaceMeta,
};
use harmony_engine::{
    Engine, EngineConfig, EngineError, EngineEvent, EngineStep, KeyExchange, RelayInstance,
};
use harmony_identity::Keystore;
use harmony_store::MemoryStore;
use tempfile::TempDir;

fn relay_instance() -> RelayInstance {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    RelayInstance(bytes)
}

fn config() -> EngineConfig {
    EngineConfig {
        settle_window_ms: 1_000,
        passive_settle_window_ms: 1,
        ttl_ms: 60_000,
        relay_enabled: true,
        ..EngineConfig::default()
    }
}

fn space() -> SpaceId {
    SpaceId([7u8; 32])
}

struct Dev {
    engine: Engine<MemoryStore>,
    id: IdentityId,
    _dir: TempDir,
}

fn new_account(name: &str) -> Dev {
    let dir = tempfile::tempdir().unwrap();
    let keystore = Keystore::create(dir.path().join("keystore.json"), name, "pw").unwrap();
    let id = keystore.identity();
    let engine = Engine::new(keystore, MemoryStore::new(), config(), relay_instance()).unwrap();
    Dev {
        engine,
        id,
        _dir: dir,
    }
}

fn deliver(step: &EngineStep, to: &mut Dev, from: &IdentityId, now: u64) -> EngineStep {
    let mut acc = EngineStep::default();
    for out in step.outbound() {
        let produced = to
            .engine
            .handle_inbound(&out.space, from, &out.frame, now)
            .unwrap();
        acc.append(produced);
    }
    acc
}

fn add_device(committer: &mut Dev, others: &mut [&mut Dev], joiner: &mut Dev, now: u64) {
    let ch = space();
    let kp = joiner
        .engine
        .publish_key_package(&ch)
        .unwrap()
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .expect("a key package");
    let commit = committer.engine.add_member(&ch, &kp, now).unwrap();
    let from = committer.id.clone();
    for other in others.iter_mut() {
        deliver(&commit, other, &from, now);
        other.engine.tick(now + 10).unwrap();
    }
    let finalized = committer.engine.tick(now + 5_000).unwrap();
    let welcome = finalized
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .expect("a welcome");
    joiner
        .engine
        .join_from_welcome(&ch, &welcome, now + 5_000)
        .unwrap();
}

/// `committer` stages a context edit, `others` apply it, and it finalizes.
fn edit(committer: &mut Dev, others: &mut [&mut Dev], edit: ContextEdit, now: u64) {
    let staged = committer
        .engine
        .edit_space_context(&space(), &edit, now)
        .unwrap();
    let from = committer.id.clone();
    for other in others.iter_mut() {
        deliver(&staged, other, &from, now);
        other.engine.tick(now + 10).unwrap();
    }
    committer.engine.tick(now + 5_000).unwrap();
}

/// Alice owns the space; Bob is a moderator (manage messages); Carol has no role
/// and `everyone` may only send messages. All three hold the same table.
fn alice_bob_carol() -> (Dev, Dev, Dev) {
    let ch = space();
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    let mut carol = new_account("carol");
    alice.engine.create_space(&ch, "general").unwrap();
    add_device(&mut alice, &mut [], &mut bob, 1_000);
    add_device(&mut alice, &mut [&mut bob], &mut carol, 10_000);
    let mut now = 20_000;
    for roles_edit in [
        RolesEdit::SetEveryone {
            permissions: Permissions::SEND_MESSAGES,
        },
        RolesEdit::CreateRole {
            name: "mod".into(),
            color: None,
            permissions: Permissions::MANAGE_MESSAGES,
        },
        RolesEdit::Grant {
            account: bob.id.clone(),
            role: RoleId(0),
        },
    ] {
        edit(
            &mut alice,
            &mut [&mut bob, &mut carol],
            ContextEdit::Roles(roles_edit),
            now,
        );
        now += 10_000;
    }
    let table = alice.engine.role_table(&ch);
    assert!(table.is_owner(&alice.id), "the founder owns the space");
    assert_eq!(bob.engine.role_table(&ch), table);
    assert_eq!(carol.engine.role_table(&ch), table);
    (alice, bob, carol)
}

fn post(text: &str) -> Content {
    Content::Post(Post::text(text))
}

fn ids(dev: &Dev) -> Vec<MessageId> {
    dev.engine
        .history(&space())
        .unwrap()
        .into_iter()
        .map(|m| m.id)
        .collect()
}

fn sent_id(step: &EngineStep) -> MessageId {
    step.events
        .iter()
        .find_map(|e| match e {
            EngineEvent::MessageReceived(m) => Some(m.id.clone()),
            _ => None,
        })
        .expect("a local echo")
}

#[test]
fn send_op_refuses_what_our_roles_do_not_allow() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let create = Content::Channel(ChannelChange::Create {
        name: "design".into(),
    });
    // Carol may post, but not manage channels; the refusal changes nothing.
    assert!(carol.engine.send_op(&ch, post("hi"), None, 100_000).is_ok());
    let before = ids(&carol);
    assert!(matches!(
        carol.engine.send_op(&ch, create.clone(), None, 100_001),
        Err(EngineError::NotPermitted { needed }) if needed == Permissions::MANAGE_CHANNELS
    ));
    assert_eq!(ids(&carol), before);
    // Bob moderates messages but does not manage channels either.
    assert!(matches!(
        bob.engine.send_op(&ch, create.clone(), None, 100_002),
        Err(EngineError::NotPermitted { .. })
    ));
    // The owner may.
    assert!(alice.engine.send_op(&ch, create, None, 100_003).is_ok());
    assert_eq!(alice.engine.permissions(&ch, &alice.id), Permissions::ALL);
    assert_eq!(
        alice.engine.permissions(&ch, &carol.id),
        Permissions::SEND_MESSAGES
    );
}

#[test]
fn a_received_op_its_author_may_not_send_is_never_stored() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    // A modified client: Carol's engine believes she may do anything.
    carol
        .engine
        .override_role_table_for_test(&ch, RoleTable::default());
    let create = carol
        .engine
        .send_op(
            &ch,
            Content::Channel(ChannelChange::Create {
                name: "mine".into(),
            }),
            None,
            100_000,
        )
        .unwrap();
    for peer in [&mut alice, &mut bob] {
        let before = ids(peer);
        let got = deliver(&create, peer, &carol.id, 100_010);
        assert!(
            !got.events
                .iter()
                .any(|e| matches!(e, EngineEvent::MessageReceived(_))),
            "an unpermitted op is not surfaced"
        );
        assert!(got
            .events
            .iter()
            .any(|e| matches!(e, EngineEvent::Warning(_))));
        assert_eq!(ids(peer), before, "nor stored");
    }
    // Her ordinary post still lands.
    let hello = carol
        .engine
        .send_op(&ch, post("hello"), None, 100_020)
        .unwrap();
    let got = deliver(&hello, &mut alice, &carol.id, 100_030);
    assert!(got
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::MessageReceived(_))));
}

#[test]
fn a_moderator_removes_someone_elses_message_for_everyone() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let spam = carol
        .engine
        .send_op(&ch, post("spam"), None, 100_000)
        .unwrap();
    let target = sent_id(&spam);
    deliver(&spam, &mut alice, &carol.id, 100_010);
    deliver(&spam, &mut bob, &carol.id, 100_010);

    // Carol cannot remove Bob's messages, and Bob cannot "moderate" his own.
    let bobs = bob
        .engine
        .send_op(&ch, post("mine"), None, 100_020)
        .unwrap();
    let bobs_id = sent_id(&bobs);
    deliver(&bobs, &mut carol, &bob.id, 100_030);
    assert!(matches!(
        carol.engine.send_op(
            &ch,
            Content::Moderate {
                target: bobs_id.clone(),
                author: bob.id.clone(),
            },
            None,
            100_040
        ),
        Err(EngineError::NotPermitted { .. })
    ));
    assert!(matches!(
        bob.engine.send_op(
            &ch,
            Content::Moderate {
                target: bobs_id,
                author: bob.id.clone(),
            },
            None,
            100_041
        ),
        Err(EngineError::NotPermitted { .. })
    ));
    // Naming the wrong author is refused too.
    assert!(matches!(
        bob.engine.send_op(
            &ch,
            Content::Moderate {
                target: target.clone(),
                author: alice.id.clone(),
            },
            None,
            100_042
        ),
        Err(EngineError::NotPermitted { .. }) | Err(EngineError::BadTarget { .. })
    ));

    // Bob removes Carol's post: gone from his log at once...
    let removal = bob
        .engine
        .send_op(
            &ch,
            Content::Moderate {
                target: target.clone(),
                author: carol.id.clone(),
            },
            None,
            100_050,
        )
        .unwrap();
    assert!(removal
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::MessageDeleted { message, .. } if *message == target)));
    assert!(!ids(&bob).contains(&target));
    // ...and from Alice's and Carol's when it arrives.
    for peer in [&mut alice, &mut carol] {
        let got = deliver(&removal, peer, &bob.id, 100_060);
        assert!(got.events.iter().any(
            |e| matches!(e, EngineEvent::MessageDeleted { message, .. } if *message == target)
        ));
        assert!(!ids(peer).contains(&target));
    }
}

#[test]
fn a_removal_that_arrives_first_keeps_the_message_out() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let spam = carol
        .engine
        .send_op(&ch, post("spam"), None, 100_000)
        .unwrap();
    let target = sent_id(&spam);
    deliver(&spam, &mut bob, &carol.id, 100_010);
    let removal = bob
        .engine
        .send_op(
            &ch,
            Content::Moderate {
                target: target.clone(),
                author: carol.id.clone(),
            },
            None,
            100_020,
        )
        .unwrap();
    // Alice sees the removal BEFORE the post.
    deliver(&removal, &mut alice, &bob.id, 100_030);
    let got = deliver(&spam, &mut alice, &carol.id, 100_040);
    assert!(!got
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::MessageReceived(_))));
    assert!(!ids(&alice).contains(&target));
}

/// A moderator removes only posts of members they OUTRANK: never the owner's or a
/// higher (or equal) role's. A modified client that sends such a removal anyway
/// is dropped by every peer, and the post stays.
#[test]
fn a_moderator_cannot_remove_a_higher_ranked_members_post() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let owners = alice
        .engine
        .send_op(&ch, post("from the owner"), None, 100_000)
        .unwrap();
    let target = sent_id(&owners);
    deliver(&owners, &mut bob, &alice.id, 100_010);
    deliver(&owners, &mut carol, &alice.id, 100_010);
    let removal = Content::Moderate {
        target: target.clone(),
        author: alice.id.clone(),
    };
    assert!(matches!(
        bob.engine.send_op(&ch, removal.clone(), None, 100_020),
        Err(EngineError::NotPermitted { .. })
    ));
    // Bob's client is modified to think he may.
    bob.engine
        .override_role_table_for_test(&ch, RoleTable::default());
    let forged = bob.engine.send_op(&ch, removal, None, 100_030).unwrap();
    deliver(&forged, &mut alice, &bob.id, 100_040);
    deliver(&forged, &mut carol, &bob.id, 100_040);
    assert!(ids(&alice).contains(&target));
    assert!(ids(&carol).contains(&target));
}

#[test]
fn a_removal_by_someone_without_the_permission_is_dropped() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let note = bob
        .engine
        .send_op(&ch, post("keep me"), None, 100_000)
        .unwrap();
    let target = sent_id(&note);
    deliver(&note, &mut alice, &bob.id, 100_010);
    deliver(&note, &mut carol, &bob.id, 100_010);
    // A modified client again.
    carol
        .engine
        .override_role_table_for_test(&ch, RoleTable::default());
    let forged = carol
        .engine
        .send_op(
            &ch,
            Content::Moderate {
                target: target.clone(),
                author: bob.id.clone(),
            },
            None,
            100_020,
        )
        .unwrap();
    deliver(&forged, &mut alice, &carol.id, 100_030);
    deliver(&forged, &mut bob, &carol.id, 100_030);
    assert!(ids(&alice).contains(&target));
    assert!(ids(&bob).contains(&target));
}

#[test]
fn a_joiner_gets_the_role_table_with_its_welcome() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let mut dave = new_account("dave");
    add_device(&mut alice, &mut [&mut bob, &mut carol], &mut dave, 100_000);
    assert_eq!(dave.engine.role_table(&ch), alice.engine.role_table(&ch));
    assert_eq!(
        dave.engine.permissions(&ch, &dave.id),
        Permissions::SEND_MESSAGES
    );
}

#[test]
fn context_changes_need_the_matching_permission() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let grant_self = ContextEdit::Roles(RolesEdit::Grant {
        account: carol.id.clone(),
        role: RoleId(0),
    });
    let rename = ContextEdit::SetMeta(SpaceMeta {
        name: "carols".into(),
        ..SpaceMeta::default()
    });
    // Our own engine refuses to stage either.
    for change in [&grant_self, &rename] {
        assert!(matches!(
            carol.engine.edit_space_context(&ch, change, 100_000),
            Err(EngineError::InvalidSpaceContext(_))
        ));
    }
    // The owner may do both, and the change reaches everyone.
    edit(
        &mut alice,
        &mut [&mut bob, &mut carol],
        ContextEdit::Roles(RolesEdit::CreateRole {
            name: "admin".into(),
            color: Some([200, 0, 0]),
            permissions: Permissions::MANAGE_ROLES | Permissions::MANAGE_SPACE,
        }),
        200_000,
    );
    assert_eq!(carol.engine.role_table(&ch).roles.len(), 2);
    edit(&mut alice, &mut [&mut bob, &mut carol], rename, 220_000);
    assert_eq!(bob.engine.space_context(&ch).unwrap().meta.name, "carols");
}

// === The context guard's rule, as the pure function every member runs ===

/// Kicking: a moderator without the kick permission is refused; the owner
/// removes Carol and every remaining member applies it.
#[test]
fn a_kick_needs_the_permission_and_removes_the_member_for_everyone() {
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let ch = space();
    assert!(matches!(
        bob.engine.remove_member(&ch, &carol.id, 60_000),
        Err(EngineError::NotPermitted { .. })
    ));
    assert!(matches!(
        carol.engine.remove_member(&ch, &alice.id, 60_000),
        Err(EngineError::NotPermitted { .. })
    ));
    let kick = alice.engine.remove_member(&ch, &carol.id, 61_000).unwrap();
    deliver(&kick, &mut bob, &alice.id, 61_000);
    bob.engine.tick(62_100).unwrap();
    alice.engine.tick(66_000).unwrap();
    let mut left = vec![alice.id.clone(), bob.id.clone()];
    left.sort();
    assert_eq!(alice.engine.members(&ch), left);
    assert_eq!(bob.engine.members(&ch), left);
    assert_eq!(alice.engine.epoch(&ch), bob.engine.epoch(&ch));
}

/// A private channel is a space of its own: linking it into the parent needs
/// Manage channels there, being named in the link admits nobody, and only an
/// account the private channel's own context approved gets in (with no invite).
#[test]
fn a_private_channel_admits_only_whom_its_own_context_approved() {
    use harmony_core_types::{Admission, InviteRefusal};
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let parent = space();
    let secret = SpaceId([8u8; 32]);
    alice.engine.create_space(&secret, "secret").unwrap();
    alice
        .engine
        .edit_space_context(&secret, &ContextEdit::Approve(bob.id.clone()), 60_000)
        .unwrap();
    alice.engine.tick(66_000).unwrap();

    // The link is an ordinary channel op in the parent: the owner may send it,
    // Carol (send messages only) may not, even naming herself.
    let link = |invited: &IdentityId| {
        Content::Channel(ChannelChange::Private {
            space: secret.clone(),
            invited: vec![invited.clone()],
            contacts: vec![vec![1, 2, 3]],
        })
    };
    let sent = alice
        .engine
        .send_op(&parent, link(&bob.id), None, 70_000)
        .unwrap();
    deliver(&sent, &mut bob, &alice.id, 70_000);
    deliver(&sent, &mut carol, &alice.id, 70_000);
    assert!(matches!(
        carol.engine.send_op(&parent, link(&carol.id), None, 71_000),
        Err(EngineError::NotPermitted { .. })
    ));

    let key_package = |dev: &mut Dev| {
        dev.engine
            .publish_key_package(&secret)
            .unwrap()
            .key_exchange()
            .iter()
            .find_map(|k| match k {
                KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .expect("a key package")
    };
    // Carol saw the link too, but nothing approved her.
    let carol_kp = key_package(&mut carol);
    let refused = alice
        .engine
        .admission(&secret, &carol_kp, None, 72_000)
        .unwrap();
    assert_eq!(
        refused.admission,
        Admission::Refused(InviteRefusal::Unknown)
    );
    // Bob was approved: admitted with no invite, and the approval is used up.
    let bob_kp = key_package(&mut bob);
    let check = alice
        .engine
        .admission(&secret, &bob_kp, None, 72_000)
        .unwrap();
    assert_eq!(check.account, bob.id);
    assert_eq!(check.admission, Admission::Admit { invite: None });
    alice
        .engine
        .add_member_admitted(&secret, &bob_kp, None, None, 73_000)
        .unwrap();
    let finalized = alice.engine.tick(79_000).unwrap();
    let welcome = finalized
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .expect("a welcome");
    bob.engine
        .join_from_welcome(&secret, &welcome, 79_000)
        .unwrap();
    assert!(alice
        .engine
        .space_context(&secret)
        .unwrap()
        .approved
        .is_empty());
    assert!(bob.engine.role_table(&secret).is_owner(&alice.id));

    // What is said in the private channel reaches its members only.
    let said = alice
        .engine
        .send_op(&secret, post("just us"), None, 80_000)
        .unwrap();
    deliver(&said, &mut bob, &alice.id, 80_000);
    assert_eq!(bob.engine.history(&secret).unwrap().len(), 1);
    let frame = &said.outbound()[0];
    // Carol (still asking to join) gets nothing out of the frame.
    let _ = carol
        .engine
        .handle_inbound(&frame.space, &alice.id, &frame.frame, 80_000);
    assert!(carol
        .engine
        .history(&secret)
        .map(|h| h.is_empty())
        .unwrap_or(true));
}

/// Banning: the moderator without Ban members is refused; the owner bans Carol in
/// ONE commit that removes her devices and lists her as banned for everyone; no
/// member may then admit her, by invite or otherwise; unbanning lets an invite
/// admit her again.
#[test]
fn a_ban_removes_the_member_and_keeps_them_out_until_lifted() {
    use harmony_core_types::{Admission, InviteEntry, InviteKey, InviteRefusal};
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let ch = space();
    assert!(matches!(
        bob.engine.ban_member(&ch, &carol.id, 60_000),
        Err(EngineError::NotPermitted { .. })
    ));
    assert!(matches!(
        alice.engine.ban_member(&ch, &alice.id, 60_000),
        Err(EngineError::NotPermitted { .. })
    ));
    let ban = alice.engine.ban_member(&ch, &carol.id, 61_000).unwrap();
    deliver(&ban, &mut bob, &alice.id, 61_000);
    deliver(&ban, &mut carol, &alice.id, 61_000);
    bob.engine.tick(62_100).unwrap();
    alice.engine.tick(66_000).unwrap();
    let mut left = vec![alice.id.clone(), bob.id.clone()];
    left.sort();
    assert_eq!(alice.engine.members(&ch), left);
    assert_eq!(bob.engine.members(&ch), left);
    assert_eq!(alice.engine.epoch(&ch), bob.engine.epoch(&ch));
    for dev in [&alice, &bob] {
        let context = dev.engine.space_context(&ch).unwrap();
        let entry = context.ban(&carol.id).expect("carol is banned");
        assert_eq!((entry.by.clone(), entry.at_ms), (alice.id.clone(), 61_000));
    }

    // An open invite admits anyone else, but never Carol, and nobody may approve
    // her.
    let key = InviteKey([0x42; 32]);
    let creator = alice.id.clone();
    edit(
        &mut alice,
        &mut [&mut bob],
        ContextEdit::CreateInvite(InviteEntry {
            key,
            creator,
            created_ms: 70_000,
            expires_ms: None,
            max_uses: None,
            uses: 0,
            approval: false,
            label: String::new(),
        }),
        70_000,
    );
    let context = bob.engine.space_context(&ch).unwrap();
    assert_eq!(
        context.admission(&carol.id, Some(&key), 80_000),
        Admission::Refused(InviteRefusal::Banned)
    );
    // Carol's device drops the space it was removed from, then asks to rejoin.
    carol.engine.leave_space(&ch).unwrap();
    let carol_kp = carol
        .engine
        .publish_key_package(&ch)
        .unwrap()
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .expect("a key package");
    let check = alice
        .engine
        .admission(&ch, &carol_kp, None, 80_000)
        .unwrap();
    assert_eq!(check.admission, Admission::Refused(InviteRefusal::Banned));
    // Even the owner's engine refuses to make the add.
    assert!(alice.engine.add_member(&ch, &carol_kp, 80_000).is_err());
    assert!(matches!(
        alice
            .engine
            .edit_space_context(&ch, &ContextEdit::Approve(carol.id.clone()), 80_000),
        Err(EngineError::InvalidSpaceContext(_))
    ));

    // Bob cannot lift it; the owner can, and then the invite admits Carol again.
    assert!(matches!(
        bob.engine.unban_member(&ch, &carol.id, 90_000),
        Err(EngineError::InvalidSpaceContext(_))
    ));
    edit(
        &mut alice,
        &mut [&mut bob],
        ContextEdit::Unban(carol.id.clone()),
        90_000,
    );
    assert!(!bob.engine.space_context(&ch).unwrap().is_banned(&carol.id));
    assert_eq!(
        bob.engine
            .space_context(&ch)
            .unwrap()
            .admission(&carol.id, Some(&key), 100_000),
        Admission::Admit { invite: Some(key) }
    );
}

mod guard {
    use harmony_core_types::{
        IdentityId, InviteEntry, InviteKey, Permissions, RoleId, RoleTable, RolesEdit,
        RolesRefusal, SpaceContext,
    };
    use harmony_engine::{authorize_context_change, encode_roles, ContextRefusal};

    fn who(n: u8) -> IdentityId {
        IdentityId([n; 32])
    }

    const OWNER: u8 = 1;
    const HELPER: u8 = 2;
    const NOBODY: u8 = 3;

    /// Owner 1; helper 2 holds a role with every invite/admission/space permission
    /// but not manage-roles; `everyone` may create invites.
    fn base() -> SpaceContext {
        let mut table = RoleTable::founded_by(who(OWNER));
        for edit in [
            RolesEdit::SetEveryone {
                permissions: Permissions::SEND_MESSAGES | Permissions::CREATE_INVITES,
            },
            RolesEdit::CreateRole {
                name: "helper".into(),
                color: None,
                permissions: Permissions::MANAGE_SPACE
                    | Permissions::MANAGE_INVITES
                    | Permissions::ADMIT_MEMBERS,
            },
            RolesEdit::Grant {
                account: who(HELPER),
                role: RoleId(0),
            },
        ] {
            table = table.apply(&edit).unwrap();
        }
        let mut context = SpaceContext::new("space".into());
        context.roles = encode_roles(&table).unwrap();
        context
    }

    fn invite(key: u8, creator: u8) -> InviteEntry {
        InviteEntry {
            key: InviteKey([key; 32]),
            creator: who(creator),
            created_ms: 0,
            expires_ms: None,
            max_uses: Some(2),
            uses: 0,
            approval: false,
            label: String::new(),
        }
    }

    fn check(old: &SpaceContext, new: &SpaceContext, by: u8) -> Result<(), ContextRefusal> {
        authorize_context_change(old, new, &who(by))
    }

    #[test]
    fn metadata_needs_manage_space() {
        let old = base();
        let mut new = old.clone();
        new.meta.description = "hello".into();
        assert_eq!(check(&old, &new, NOBODY), Err(ContextRefusal::Meta));
        assert_eq!(check(&old, &new, HELPER), Ok(()));
        assert_eq!(check(&old, &new, OWNER), Ok(()));
    }

    #[test]
    fn roles_follow_the_role_table_rules() {
        let old = base();
        let table = harmony_engine::decode_roles(&old.roles).unwrap();
        let mut new = old.clone();
        new.roles = encode_roles(
            &table
                .apply(&RolesEdit::Grant {
                    account: who(NOBODY),
                    role: RoleId(0),
                })
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            check(&old, &new, HELPER),
            Err(ContextRefusal::Roles(RolesRefusal::NotAllowed))
        );
        assert_eq!(check(&old, &new, OWNER), Ok(()));
        // Garbage, a non-canonical encoding, and an emptied slot are all refused.
        let mut garbage = old.clone();
        garbage.roles = vec![1, 2, 3];
        assert_eq!(
            check(&old, &garbage, OWNER),
            Err(ContextRefusal::RolesUnreadable)
        );
        let mut padded = new.clone();
        padded.roles.push(0);
        assert_eq!(
            check(&old, &padded, OWNER),
            Err(ContextRefusal::RolesUnreadable)
        );
        let mut emptied = old.clone();
        emptied.roles.clear();
        assert!(matches!(
            check(&old, &emptied, OWNER),
            Err(ContextRefusal::Roles(_))
        ));
    }

    #[test]
    fn a_new_invite_is_the_committers_own_and_unused() {
        let old = base();
        let mut new = old.clone();
        new.invites.push(invite(9, NOBODY));
        assert_eq!(check(&old, &new, NOBODY), Ok(()));
        // Not in someone else's name, and not pre-used.
        assert_eq!(check(&old, &new, HELPER), Err(ContextRefusal::Invites));
        new.invites[0].uses = 1;
        assert_eq!(check(&old, &new, NOBODY), Err(ContextRefusal::Invites));
        // Without the permission, not at all.
        let mut locked = old.clone();
        let table = harmony_engine::decode_roles(&old.roles)
            .unwrap()
            .apply(&RolesEdit::SetEveryone {
                permissions: Permissions::SEND_MESSAGES,
            })
            .unwrap();
        locked.roles = encode_roles(&table).unwrap();
        let mut new = locked.clone();
        new.invites.push(invite(9, NOBODY));
        assert_eq!(check(&locked, &new, NOBODY), Err(ContextRefusal::Invites));
    }

    #[test]
    fn an_invite_changes_only_by_one_use_and_is_revoked_by_its_creator_or_a_manager() {
        let mut old = base();
        old.invites.push(invite(8, OWNER));
        old.invites.push(invite(9, OWNER));
        // One use, by anyone (it rides the add commit).
        let mut used = old.clone();
        used.invites[0].uses = 1;
        assert_eq!(check(&old, &used, NOBODY), Ok(()));
        // Not two uses, not two invites at once, not any other field.
        let mut twice = old.clone();
        twice.invites[0].uses = 2;
        assert_eq!(check(&old, &twice, NOBODY), Err(ContextRefusal::Invites));
        let mut both = used.clone();
        both.invites[1].uses = 1;
        assert_eq!(check(&old, &both, HELPER), Err(ContextRefusal::Invites));
        let mut relabelled = old.clone();
        relabelled.invites[0].max_uses = None;
        assert_eq!(
            check(&old, &relabelled, HELPER),
            Err(ContextRefusal::Invites)
        );
        // Revoking: the creator or a manager, not a bystander...
        let mut revoked = old.clone();
        revoked.invites.remove(0);
        assert_eq!(check(&old, &revoked, NOBODY), Err(ContextRefusal::Invites));
        assert_eq!(check(&old, &revoked, HELPER), Ok(()));
        assert_eq!(check(&old, &revoked, OWNER), Ok(()));
        // ...unless it is used up (anyone prunes it).
        let mut spent = old.clone();
        spent.invites[0].uses = 2;
        let mut pruned = spent.clone();
        pruned.invites.remove(0);
        assert_eq!(check(&spent, &pruned, NOBODY), Ok(()));
    }

    #[test]
    fn approving_needs_admit_members_and_consuming_an_approval_does_not() {
        let old = base();
        let mut approved = old.clone();
        approved.approved.push(who(50));
        assert_eq!(
            check(&old, &approved, NOBODY),
            Err(ContextRefusal::Approvals)
        );
        assert_eq!(check(&old, &approved, HELPER), Ok(()));
        // The add commit of ANY member consumes it.
        assert_eq!(check(&approved, &old, NOBODY), Ok(()));
    }

    #[test]
    fn an_unreadable_old_table_seals_the_context() {
        let mut old = base();
        old.roles = vec![99];
        let mut new = old.clone();
        new.meta.description = "x".into();
        assert_eq!(check(&old, &new, OWNER), Err(ContextRefusal::Meta));
    }

    // ---- membership: who a commit adds and removes (`authorize_commit`) ----

    use harmony_crypto::AddedLeaf;
    use harmony_engine::authorize_commit;

    fn newcomer(n: u8) -> AddedLeaf {
        AddedLeaf {
            account: who(n),
            already_member: false,
        }
    }

    fn commit(
        old: &SpaceContext,
        new: &SpaceContext,
        by: u8,
        added: &[AddedLeaf],
        removed: &[u8],
    ) -> Result<(), ContextRefusal> {
        let removed: Vec<IdentityId> = removed.iter().map(|n| who(*n)).collect();
        // The removed accounts keep another leaf here, so no roles must go
        // (`logic_findings.rs` covers an account's last leaf).
        authorize_commit(old, new, &who(by), added, &removed, &removed)
    }

    #[test]
    fn a_used_up_or_approval_mode_invite_admits_nobody_by_itself() {
        // A use past the invite's limit is refused (max_uses is 2 in `invite`).
        let mut full = base();
        full.invites.push(invite(9, OWNER));
        full.invites[0].uses = 2;
        let mut over = full.clone();
        over.invites[0].uses = 3;
        assert_eq!(check(&full, &over, NOBODY), Err(ContextRefusal::Invites));
        assert_eq!(
            commit(&full, &over, NOBODY, &[newcomer(50)], &[]),
            Err(ContextRefusal::Invites)
        );

        // An approval-mode invite's use covers a newcomer only together with the
        // approval the same commit consumes.
        let mut old = base();
        let mut gated = invite(9, OWNER);
        gated.approval = true;
        old.invites.push(gated);
        let mut used = old.clone();
        used.invites[0].uses = 1;
        assert_eq!(
            commit(&old, &used, NOBODY, &[newcomer(50)], &[]),
            Err(ContextRefusal::Admission)
        );
        let mut approved = old.clone();
        approved.approved.push(who(50));
        assert_eq!(
            commit(&approved, &used, NOBODY, &[newcomer(50)], &[]),
            Ok(())
        );
    }

    #[test]
    fn a_new_member_needs_an_invite_use_an_approval_or_an_admitter() {
        let mut old = base();
        old.invites.push(invite(9, OWNER));
        // No invite, no approval, no permission: refused, whoever it is.
        assert_eq!(
            commit(&old, &old, NOBODY, &[newcomer(50)], &[]),
            Err(ContextRefusal::Admission)
        );
        // Someone who may admit members adds freely.
        assert_eq!(commit(&old, &old, HELPER, &[newcomer(50)], &[]), Ok(()));
        assert_eq!(commit(&old, &old, OWNER, &[newcomer(50)], &[]), Ok(()));
        // A new device of a member needs nothing.
        let device = AddedLeaf {
            account: who(NOBODY),
            already_member: true,
        };
        assert_eq!(commit(&old, &old, NOBODY, &[device], &[]), Ok(()));

        // One invite use covers ONE newcomer, not two.
        let mut used = old.clone();
        used.invites[0].uses = 1;
        assert_eq!(commit(&old, &used, NOBODY, &[newcomer(50)], &[]), Ok(()));
        assert_eq!(
            commit(&old, &used, NOBODY, &[newcomer(50), newcomer(51)], &[]),
            Err(ContextRefusal::Admission)
        );
        // Two devices of the same new account are one newcomer.
        assert_eq!(
            commit(&old, &used, NOBODY, &[newcomer(50), newcomer(50)], &[]),
            Ok(())
        );

        // A consumed approval covers exactly its account.
        let mut approved = old.clone();
        approved.approved.push(who(50));
        assert_eq!(
            commit(&approved, &old, NOBODY, &[newcomer(50)], &[]),
            Ok(())
        );
        assert_eq!(
            commit(&approved, &old, NOBODY, &[newcomer(51)], &[]),
            Err(ContextRefusal::Admission)
        );
        // An approval that is NOT consumed admits nobody yet.
        assert_eq!(
            commit(&approved, &approved, NOBODY, &[newcomer(51)], &[]),
            Err(ContextRefusal::Admission)
        );
    }

    #[test]
    fn invite_uses_and_approvals_change_only_with_the_matching_add() {
        let mut old = base();
        old.invites.push(invite(9, OWNER));
        // Counting a use with nobody added burns the invite: refused for everyone.
        let mut used = old.clone();
        used.invites[0].uses = 1;
        assert_eq!(
            commit(&old, &used, NOBODY, &[], &[]),
            Err(ContextRefusal::Unmatched)
        );
        assert_eq!(
            commit(&old, &used, OWNER, &[], &[]),
            Err(ContextRefusal::Unmatched)
        );
        // Dropping someone's approval without admitting them needs admit-members.
        let mut approved = old.clone();
        approved.approved.push(who(50));
        assert_eq!(
            commit(&approved, &old, NOBODY, &[], &[]),
            Err(ContextRefusal::Unmatched)
        );
        assert_eq!(commit(&approved, &old, HELPER, &[], &[]), Ok(()));
    }

    #[test]
    fn removing_a_member_needs_the_kick_permission_and_a_higher_rank() {
        const BOUNCER: u8 = 4;
        let mut old = base();
        let mut table = harmony_engine::decode_roles(&old.roles).unwrap();
        for edit in [
            RolesEdit::CreateRole {
                name: "bouncer".into(),
                color: None,
                permissions: Permissions::KICK_MEMBERS,
            },
            RolesEdit::Grant {
                account: who(BOUNCER),
                role: RoleId(1),
            },
        ] {
            table = table.apply(&edit).unwrap();
        }
        old.roles = encode_roles(&table).unwrap();
        let remove = |by: u8, target: u8| commit(&old, &old, by, &[], &[target]);

        // Without the permission: only one's own account's devices.
        assert_eq!(remove(NOBODY, NOBODY), Ok(()));
        assert_eq!(remove(NOBODY, 60), Err(ContextRefusal::Removal));
        assert_eq!(remove(HELPER, NOBODY), Err(ContextRefusal::Removal));
        // With it: members below, never an equal, a higher role or the owner.
        assert_eq!(remove(BOUNCER, NOBODY), Ok(()));
        assert_eq!(remove(BOUNCER, BOUNCER), Ok(()));
        assert_eq!(remove(BOUNCER, HELPER), Err(ContextRefusal::Removal));
        assert_eq!(remove(BOUNCER, OWNER), Err(ContextRefusal::Removal));
        // The owner removes anyone else; the owner's devices only by the owner.
        assert_eq!(remove(OWNER, HELPER), Ok(()));
        assert_eq!(remove(OWNER, BOUNCER), Ok(()));
        assert_eq!(remove(OWNER, OWNER), Ok(()));
        // One refused removal refuses the whole commit.
        assert_eq!(
            commit(&old, &old, BOUNCER, &[], &[NOBODY, HELPER]),
            Err(ContextRefusal::Removal)
        );
    }

    // ---- bans: in the context, refused on every add, removable by anyone ----

    use harmony_core_types::BanEntry;

    const BANNER: u8 = 5;

    /// `base()` plus a "banner" role (ban members) BELOW the helper, held by 5.
    fn with_banner() -> SpaceContext {
        let mut old = base();
        let mut table = harmony_engine::decode_roles(&old.roles).unwrap();
        for edit in [
            RolesEdit::CreateRole {
                name: "banner".into(),
                color: None,
                permissions: Permissions::BAN_MEMBERS,
            },
            RolesEdit::Grant {
                account: who(BANNER),
                role: RoleId(1),
            },
        ] {
            table = table.apply(&edit).unwrap();
        }
        old.roles = encode_roles(&table).unwrap();
        old
    }

    fn banned(old: &SpaceContext, target: u8, by: u8) -> SpaceContext {
        let mut new = old.clone();
        new.banned.push(BanEntry {
            account: who(target),
            by: who(by),
            at_ms: 1,
        });
        new
    }

    #[test]
    fn a_ban_needs_ban_members_a_higher_rank_and_the_banners_own_name() {
        let old = with_banner();
        // Below the banner's rank, in their own name, with the removal: allowed.
        assert_eq!(
            commit(&old, &banned(&old, NOBODY, BANNER), BANNER, &[], &[NOBODY]),
            Ok(())
        );
        // A ban alone (the account has no leaf) is a context change like any other.
        assert_eq!(check(&old, &banned(&old, 60, BANNER), BANNER), Ok(()));
        // Not in someone else's name.
        assert_eq!(
            check(&old, &banned(&old, NOBODY, OWNER), BANNER),
            Err(ContextRefusal::Ban)
        );
        // Without the permission (the helper lacks it), or at or above one's rank.
        assert_eq!(
            check(&old, &banned(&old, NOBODY, HELPER), HELPER),
            Err(ContextRefusal::Ban)
        );
        for target in [HELPER, BANNER, OWNER] {
            assert_eq!(
                check(&old, &banned(&old, target, BANNER), BANNER),
                Err(ContextRefusal::Ban),
                "banner may not ban {target}"
            );
        }
        // The owner bans anyone else.
        assert_eq!(check(&old, &banned(&old, HELPER, OWNER), OWNER), Ok(()));
        // A ban never changes in place (no rewriting who banned or when).
        let before = banned(&old, NOBODY, BANNER);
        let mut rewritten = before.clone();
        rewritten.banned[0].at_ms = 99;
        assert_eq!(check(&before, &rewritten, OWNER), Err(ContextRefusal::Ban));
    }

    #[test]
    fn lifting_a_ban_needs_ban_members() {
        let old = banned(&with_banner(), 60, OWNER);
        let lifted = with_banner();
        assert_eq!(check(&old, &lifted, NOBODY), Err(ContextRefusal::Unban));
        assert_eq!(check(&old, &lifted, HELPER), Err(ContextRefusal::Unban));
        assert_eq!(check(&old, &lifted, BANNER), Ok(()));
        assert_eq!(check(&old, &lifted, OWNER), Ok(()));
    }

    #[test]
    fn no_commit_adds_a_banned_account_by_any_path() {
        let mut old = banned(&with_banner(), 60, OWNER);
        old.invites.push(invite(9, OWNER));
        // Not through an invite use ...
        let mut used = old.clone();
        used.invites[0].uses = 1;
        assert_eq!(
            commit(&old, &used, NOBODY, &[newcomer(60)], &[]),
            Err(ContextRefusal::BannedAdd)
        );
        // ... nor by an admitter or the owner, nor as a "new device" of a seated
        // account. The ban in the OLD context still counts, so lifting it and
        // re-adding the account take two commits.
        assert_eq!(
            commit(&old, &old, OWNER, &[newcomer(60)], &[]),
            Err(ContextRefusal::BannedAdd)
        );
        let device = AddedLeaf {
            account: who(60),
            already_member: true,
        };
        assert_eq!(
            commit(&old, &old, OWNER, &[device], &[]),
            Err(ContextRefusal::BannedAdd)
        );
        let lifted = with_banner();
        assert_eq!(
            commit(&old, &lifted, OWNER, &[newcomer(60)], &[]),
            Err(ContextRefusal::BannedAdd)
        );
        // A ban and an add of the same account in one commit: refused too.
        let fresh = with_banner();
        assert_eq!(
            commit(
                &fresh,
                &banned(&fresh, 61, OWNER),
                OWNER,
                &[newcomer(61)],
                &[]
            ),
            Err(ContextRefusal::BannedAdd)
        );
        // Anyone may remove a leftover leaf of a banned account.
        assert_eq!(commit(&old, &old, NOBODY, &[], &[60]), Ok(()));
        // A ban stops nobody else.
        assert_eq!(commit(&old, &old, OWNER, &[newcomer(62)], &[]), Ok(()));
    }
}

// === Past-epoch keys (docs/sync-model.md D1) ===

fn received(step: &EngineStep) -> bool {
    step.events
        .iter()
        .any(|e| matches!(e, EngineEvent::MessageReceived(_)))
}

/// A post sent in epoch E that reaches members only after a roles commit moved
/// the space to E+1 is kept (F3: before D1 it was lost while its sender saw it
/// as sent), and it is judged by the roles of E, the epoch it was sent in: an op
/// E did not allow stays out even though E+1 allows it. (It must ALSO be allowed
/// now, L13: see `a_demoted_moderator_cannot_moderate_with_the_previous_epochs_keys`.)
#[test]
fn a_post_that_crosses_a_roles_commit_is_judged_by_its_own_epoch() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    // In E Carol may post but not create channels; her modified client sends both.
    let hello = carol
        .engine
        .send_op(&ch, post("sent during a commit"), None, 100_000)
        .unwrap();
    carol
        .engine
        .override_role_table_for_test(&ch, RoleTable::default());
    let create = carol
        .engine
        .send_op(
            &ch,
            Content::Channel(ChannelChange::Create {
                name: "mine".into(),
            }),
            None,
            100_001,
        )
        .unwrap();
    // E+1: everyone may also manage channels.
    edit(
        &mut alice,
        &mut [&mut bob],
        ContextEdit::Roles(RolesEdit::SetEveryone {
            permissions: Permissions::SEND_MESSAGES | Permissions::MANAGE_CHANNELS,
        }),
        100_010,
    );
    assert!(alice.engine.epoch(&ch) > carol.engine.epoch(&ch));
    for peer in [&mut alice, &mut bob] {
        let got = deliver(&hello, peer, &carol.id, 110_000);
        assert!(received(&got), "the post of E is kept after the commit");
        let got = deliver(&create, peer, &carol.id, 110_001);
        assert!(!received(&got), "E's roles did not allow the channel");
    }
    assert!(ids(&alice).contains(&sent_id(&hello)));
    assert!(ids(&bob).contains(&sent_id(&hello)));
}

/// The previous epoch's keys are dropped ten minutes (of this device's clock)
/// after it first saw the new epoch; a post of the old epoch is lost after that.
#[test]
fn the_previous_epoch_is_forgotten_after_ten_minutes() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let early = carol
        .engine
        .send_op(&ch, post("early"), None, 100_000)
        .unwrap();
    let late = carol
        .engine
        .send_op(&ch, post("late"), None, 100_001)
        .unwrap();
    edit(
        &mut alice,
        &mut [&mut bob],
        ContextEdit::SetMeta(SpaceMeta {
            name: "renamed".into(),
            ..SpaceMeta::default()
        }),
        100_010,
    );
    bob.engine.tick(200_000).unwrap();
    bob.engine
        .tick(200_000 + harmony_crypto::PAST_EPOCH_KEEP_MS - 1)
        .unwrap();
    assert!(received(&deliver(&early, &mut bob, &carol.id, 790_000)));
    bob.engine
        .tick(200_000 + harmony_crypto::PAST_EPOCH_KEEP_MS)
        .unwrap();
    assert!(!received(&deliver(&late, &mut bob, &carol.id, 800_001)));
}

/// A ban silences the previous epoch too: a post its target sent just before
/// the ban commit is dropped when it arrives after it.
#[test]
fn a_ban_drops_the_targets_posts_of_the_previous_epoch() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let hello = carol
        .engine
        .send_op(&ch, post("one last thing"), None, 100_000)
        .unwrap();
    let ban = alice.engine.ban_member(&ch, &carol.id, 100_010).unwrap();
    deliver(&ban, &mut bob, &alice.id, 100_010);
    bob.engine.tick(100_020).unwrap();
    alice.engine.tick(105_010).unwrap();
    let got = deliver(&hello, &mut bob, &carol.id, 106_000);
    assert!(!received(&got));
    assert!(got
        .events
        .iter()
        .any(|e| matches!(e, EngineEvent::Dropped { .. })));
}

/// Logic review L13: a member KICKED (not banned) keeps the previous epoch's
/// keys, so for ten minutes after the kick its client can still send ops
/// encrypted under them, and members judge them by the OLD roles. A moderator
/// removed for abuse can still erase other people's posts in that window. A
/// receiver cannot tell a late honest op from one sent after the kick, so a
/// kick takes effect at once, like a ban (`Engine::still_permitted`).
#[test]
fn a_kicked_moderator_cannot_moderate_with_the_previous_epochs_keys() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let post_step = carol
        .engine
        .send_op(&ch, post("mine"), None, 100_000)
        .unwrap();
    let target = sent_id(&post_step);
    deliver(&post_step, &mut alice, &carol.id, 100_010);
    deliver(&post_step, &mut bob, &carol.id, 100_010);
    // Alice kicks Bob; Carol applies the kick. Bob's client ignores it.
    let kick = alice.engine.remove_member(&ch, &bob.id, 101_000).unwrap();
    deliver(&kick, &mut carol, &alice.id, 101_000);
    carol.engine.tick(101_100).unwrap();
    alice.engine.tick(106_000).unwrap();
    assert!(!carol.engine.members(&ch).contains(&bob.id));
    // Bob, still in the old epoch, removes Carol's post.
    let removal = bob
        .engine
        .send_op(
            &ch,
            Content::Moderate {
                target: target.clone(),
                author: carol.id.clone(),
            },
            None,
            110_000,
        )
        .unwrap();
    let got = deliver(&removal, &mut carol, &bob.id, 110_000);
    assert!(!received(&got), "a kicked member's op is not taken");
    assert!(
        ids(&carol).contains(&target),
        "the post survives the kicked moderator"
    );
}

/// L13 for a demotion: a moderator whose role was taken away cannot use the
/// previous epoch's keys to keep moderating, but a plain post of that epoch
/// (still allowed under the new roles) is kept.
#[test]
fn a_demoted_moderator_cannot_moderate_with_the_previous_epochs_keys() {
    let ch = space();
    let (mut alice, mut bob, mut carol) = alice_bob_carol();
    let post_step = carol
        .engine
        .send_op(&ch, post("mine"), None, 100_000)
        .unwrap();
    let target = sent_id(&post_step);
    deliver(&post_step, &mut alice, &carol.id, 100_010);
    deliver(&post_step, &mut bob, &carol.id, 100_010);
    let removal = bob
        .engine
        .send_op(
            &ch,
            Content::Moderate {
                target: target.clone(),
                author: carol.id.clone(),
            },
            None,
            100_020,
        )
        .unwrap();
    let hello = bob
        .engine
        .send_op(&ch, post("still here"), None, 100_030)
        .unwrap();
    // Alice demotes Bob; Carol applies it before Bob's ops reach her.
    edit(
        &mut alice,
        &mut [&mut carol],
        ContextEdit::Roles(RolesEdit::Revoke {
            account: bob.id.clone(),
            role: RoleId(0),
        }),
        101_000,
    );
    assert!(carol.engine.epoch(&ch) > bob.engine.epoch(&ch));
    let got = deliver(&removal, &mut carol, &bob.id, 110_000);
    assert!(
        !received(&got),
        "the demoted moderator's removal is dropped"
    );
    assert!(ids(&carol).contains(&target));
    let got = deliver(&hello, &mut carol, &bob.id, 110_001);
    assert!(received(&got), "a post he may still send is kept");
}
