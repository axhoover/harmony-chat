//! Invites v2 (DEFERRED.md #117): the space CONTEXT in the MLS group context,
//! invite keys checked at admission, the use count bumped inside the add commit,
//! approval mode, expiry, and the joiner receiving the context in its Welcome.
//!
//! Deterministic and offline: in-memory engines shuttle frames by hand (the same
//! harness as `leave.rs`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use harmony_account::invite::InviteSecret;
use harmony_core_types::{
    Admission, ContextEdit, FileRef, IdentityId, InviteEntry, InviteRefusal, SpaceId, SpaceMeta,
    MAX_SPACE_ICON_BYTES,
};
use harmony_engine::RelayInstance;
use harmony_engine::{Engine, EngineConfig, EngineError, EngineEvent, EngineStep, KeyExchange};
use harmony_identity::{Keystore, PendingDevice};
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

fn key_package(dev: &mut Dev) -> Vec<u8> {
    dev.engine
        .publish_key_package(&space())
        .unwrap()
        .key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .expect("a key package")
}

fn welcome(step: &EngineStep) -> Vec<u8> {
    step.key_exchange()
        .iter()
        .find_map(|k| match k {
            KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .expect("a welcome")
}

fn context_changed(step: &EngineStep) -> bool {
    step.events
        .iter()
        .any(|e| matches!(e, EngineEvent::SpaceContextChanged { .. }))
}

/// `committer` stages a context edit, `others` receive it, and it finalizes.
fn edit(committer: &mut Dev, others: &mut [&mut Dev], edit: ContextEdit, now: u64) {
    let staged = committer
        .engine
        .edit_space_context(&space(), &edit, now)
        .unwrap();
    let from = committer.id.clone();
    for other in others.iter_mut() {
        let got = deliver(&staged, other, &from, now);
        let ticked = other.engine.tick(now + 10).unwrap();
        assert!(
            context_changed(&got) || context_changed(&ticked),
            "a member sees the context change"
        );
    }
    let done = committer.engine.tick(now + 5_000).unwrap();
    assert!(context_changed(&done), "the committer sees it on finalize");
}

fn invite_entry(secret: &InviteSecret, creator: &IdentityId) -> InviteEntry {
    InviteEntry {
        key: secret.public(),
        creator: creator.clone(),
        created_ms: 0,
        expires_ms: None,
        max_uses: None,
        uses: 0,
        approval: false,
        label: String::new(),
    }
}

/// Admit `joiner` through `committer` (who checks `secret`'s proof), delivering
/// the commit to `others` and the Welcome to `joiner`.
fn join_with(
    committer: &mut Dev,
    others: &mut [&mut Dev],
    joiner: &mut Dev,
    secret: &InviteSecret,
    now: u64,
) {
    let ch = space();
    let kp = key_package(joiner);
    let proof = secret.prove_join(&ch, &kp);
    let check = committer
        .engine
        .admission(&ch, &kp, Some(&proof), now)
        .unwrap();
    assert_eq!(check.account, joiner.id);
    let Admission::Admit { invite } = check.admission else {
        panic!("expected admission, got {:?}", check.admission);
    };
    let commit = committer
        .engine
        .add_member_admitted(&ch, &kp, None, invite, now)
        .unwrap();
    let from = committer.id.clone();
    for other in others.iter_mut() {
        deliver(&commit, other, &from, now);
        other.engine.tick(now + 10).unwrap();
    }
    let finalized = committer.engine.tick(now + 5_000).unwrap();
    joiner
        .engine
        .join_from_welcome(&ch, &welcome(&finalized), now + 5_000)
        .unwrap();
}

#[test]
fn the_founder_names_the_space_and_a_joiner_gets_the_context_in_its_welcome() {
    let ch = space();
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    alice.engine.create_space(&ch, "Rust Club").unwrap();
    let ctx = alice.engine.space_context(&ch).unwrap();
    assert_eq!(ctx.meta.name, "Rust Club");
    assert!(ctx.invites.is_empty());

    let secret = InviteSecret::from_seed([1; 32]);
    let entry = invite_entry(&secret, &alice.id);
    edit(&mut alice, &mut [], ContextEdit::CreateInvite(entry), 1_000);
    join_with(&mut alice, &mut [], &mut bob, &secret, 10_000);

    let at_bob = bob.engine.space_context(&ch).unwrap();
    assert_eq!(at_bob, alice.engine.space_context(&ch).unwrap());
    assert_eq!(at_bob.meta.name, "Rust Club");
    assert_eq!(at_bob.invites[0].uses, 1, "the add commit counted the use");
}

#[test]
fn a_space_icon_reaches_every_member_and_its_blob_is_kept() {
    let ch = space();
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    alice.engine.create_space(&ch, "Rust Club").unwrap();
    let secret = InviteSecret::from_seed([4; 32]);
    let entry = invite_entry(&secret, &alice.id);
    edit(&mut alice, &mut [], ContextEdit::CreateInvite(entry), 1_000);
    join_with(&mut alice, &mut [], &mut bob, &secret, 10_000);
    assert_eq!(bob.engine.space_icon(&ch), None);

    let icon = FileRef {
        hash: [0xAB; 32],
        size: 4_096,
        name: "space-icon.png".into(),
        mime: "image/png".into(),
    };
    let meta = SpaceMeta {
        icon: Some(icon.clone()),
        ..alice.engine.space_context(&ch).unwrap().meta
    };
    edit(
        &mut alice,
        &mut [&mut bob],
        ContextEdit::SetMeta(meta),
        20_000,
    );
    for dev in [&alice, &bob] {
        assert_eq!(dev.engine.space_icon(&ch), Some(icon.clone()));
        assert!(
            dev.engine.referenced_blob_hashes().contains(&icon.hash),
            "the blob GC keeps the icon"
        );
        assert!(
            dev.engine.space_blob_hashes(&ch).contains(&icon.hash),
            "the relay's file buffer may carry the icon"
        );
    }

    // An icon over the cap, or not a still image, is refused before staging.
    for bad in [
        FileRef {
            size: MAX_SPACE_ICON_BYTES + 1,
            ..icon.clone()
        },
        FileRef {
            mime: "image/svg+xml".into(),
            ..icon.clone()
        },
    ] {
        let meta = SpaceMeta {
            icon: Some(bad),
            ..alice.engine.space_context(&ch).unwrap().meta
        };
        let err = alice
            .engine
            .edit_space_context(&ch, &ContextEdit::SetMeta(meta), 30_000)
            .unwrap_err();
        assert!(matches!(err, EngineError::InvalidSpaceContext(_)));
        assert!(!alice.engine.has_pending_commit(&ch));
    }

    // Clearing it drops it from the keep-set.
    let meta = SpaceMeta {
        icon: None,
        ..alice.engine.space_context(&ch).unwrap().meta
    };
    edit(
        &mut alice,
        &mut [&mut bob],
        ContextEdit::SetMeta(meta),
        40_000,
    );
    assert_eq!(bob.engine.space_icon(&ch), None);
    assert!(!bob.engine.referenced_blob_hashes().contains(&icon.hash));
}

#[test]
fn a_used_up_invite_refuses_and_a_wrong_proof_or_no_invite_is_refused() {
    let ch = space();
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    let mut carol = new_account("carol");
    alice.engine.create_space(&ch, "test").unwrap();
    let secret = InviteSecret::from_seed([2; 32]);
    let mut entry = invite_entry(&secret, &alice.id);
    entry.max_uses = Some(1);
    edit(&mut alice, &mut [], ContextEdit::CreateInvite(entry), 1_000);
    join_with(&mut alice, &mut [], &mut bob, &secret, 10_000);

    // Bob holds the same context (uses = 1) and refuses Carol on the spent invite.
    let kp = key_package(&mut carol);
    let proof = secret.prove_join(&ch, &kp);
    for member in [&alice, &bob] {
        let check = member
            .engine
            .admission(&ch, &kp, Some(&proof), 20_000)
            .unwrap();
        assert_eq!(check.admission, Admission::Refused(InviteRefusal::UsedUp));
    }

    // A proof over a different KeyPackage does not verify.
    let other_kp = key_package(&mut new_account("dave"));
    let stolen = secret.prove_join(&ch, &other_kp);
    let check = alice
        .engine
        .admission(&ch, &kp, Some(&stolen), 20_000)
        .unwrap();
    assert_eq!(check.admission, Admission::Refused(InviteRefusal::BadProof));

    // A proof for another space does not verify either.
    let elsewhere = secret.prove_join(&SpaceId([9; 32]), &kp);
    let check = alice
        .engine
        .admission(&ch, &kp, Some(&elsewhere), 20_000)
        .unwrap();
    assert_eq!(check.admission, Admission::Refused(InviteRefusal::BadProof));

    // No invite at all.
    let check = alice.engine.admission(&ch, &kp, None, 20_000).unwrap();
    assert_eq!(check.admission, Admission::Refused(InviteRefusal::Unknown));
}

#[test]
fn an_expired_invite_refuses_and_a_revoked_one_is_unknown() {
    let ch = space();
    let mut alice = new_account("alice");
    let mut carol = new_account("carol");
    alice.engine.create_space(&ch, "test").unwrap();
    let expiring = InviteSecret::from_seed([3; 32]);
    let mut entry = invite_entry(&expiring, &alice.id);
    entry.expires_ms = Some(50_000);
    edit(&mut alice, &mut [], ContextEdit::CreateInvite(entry), 1_000);
    let revoked = InviteSecret::from_seed([4; 32]);
    let entry = invite_entry(&revoked, &alice.id);
    edit(
        &mut alice,
        &mut [],
        ContextEdit::CreateInvite(entry),
        10_000,
    );
    edit(
        &mut alice,
        &mut [],
        ContextEdit::RevokeInvite(revoked.public()),
        20_000,
    );

    let kp = key_package(&mut carol);
    let late = expiring.prove_join(&ch, &kp);
    let check = alice
        .engine
        .admission(&ch, &kp, Some(&late), 60_000)
        .unwrap();
    assert_eq!(check.admission, Admission::Refused(InviteRefusal::Expired));
    let check = alice
        .engine
        .admission(&ch, &kp, Some(&revoked.prove_join(&ch, &kp)), 30_000)
        .unwrap();
    assert_eq!(check.admission, Admission::Refused(InviteRefusal::Unknown));
}

#[test]
fn approval_mode_holds_a_joiner_until_a_member_approves_and_the_add_consumes_it() {
    let ch = space();
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    let mut carol = new_account("carol");
    alice.engine.create_space(&ch, "test").unwrap();
    let open = InviteSecret::from_seed([5; 32]);
    let entry = invite_entry(&open, &alice.id);
    edit(&mut alice, &mut [], ContextEdit::CreateInvite(entry), 1_000);
    join_with(&mut alice, &mut [], &mut bob, &open, 5_000);

    let gated = InviteSecret::from_seed([6; 32]);
    let mut entry = invite_entry(&gated, &alice.id);
    entry.approval = true;
    edit(
        &mut alice,
        &mut [&mut bob],
        ContextEdit::CreateInvite(entry),
        20_000,
    );

    let kp = key_package(&mut carol);
    let proof = gated.prove_join(&ch, &kp);
    let check = bob
        .engine
        .admission(&ch, &kp, Some(&proof), 30_000)
        .unwrap();
    assert_eq!(
        check.admission,
        Admission::NeedsApproval {
            invite: gated.public()
        }
    );

    // Bob has no role, so he may not approve (admit-members); the owner does.
    assert!(bob
        .engine
        .edit_space_context(&ch, &ContextEdit::Approve(carol.id.clone()), 39_000)
        .is_err());
    // Alice approves; any member (here Alice) then admits Carol on her next request.
    edit(
        &mut alice,
        &mut [&mut bob],
        ContextEdit::Approve(carol.id.clone()),
        40_000,
    );
    assert!(alice
        .engine
        .space_context(&ch)
        .unwrap()
        .is_approved(&carol.id));
    join_with(&mut alice, &mut [&mut bob], &mut carol, &gated, 50_000);

    for dev in [&alice, &bob, &carol] {
        let ctx = dev.engine.space_context(&ch).unwrap();
        assert!(!ctx.is_approved(&carol.id), "the approval was consumed");
        assert_eq!(ctx.invite(&gated.public()).unwrap().uses, 1);
    }
}

#[test]
fn an_existing_accounts_new_device_needs_no_invite_and_edits_are_validated() {
    let ch = space();
    let mut alice = new_account("alice");
    alice.engine.create_space(&ch, "test").unwrap();
    // A newly linked device of Alice's account asks with no invite: admitted.
    let pending = PendingDevice::generate();
    alice
        .engine
        .certify_device(pending.public_key(), "phone", 500)
        .unwrap();
    let record = alice.engine.keystore().account().to_record();
    let grant = alice.engine.keystore().grant_root();
    let dir = tempfile::tempdir().unwrap();
    let keystore = pending
        .finish(
            dir.path().join("keystore.json"),
            "alice",
            "pw",
            &record,
            grant,
        )
        .unwrap();
    let mut phone = Dev {
        engine: Engine::new(keystore, MemoryStore::new(), config(), relay_instance()).unwrap(),
        id: alice.id.clone(),
        _dir: dir,
    };
    let kp = key_package(&mut phone);
    let check = alice.engine.admission(&ch, &kp, None, 1_000).unwrap();
    assert_eq!(check.admission, Admission::Admit { invite: None });

    // An over-long name is refused before anything is staged.
    let meta = SpaceMeta {
        name: "x".repeat(200),
        ..SpaceMeta::default()
    };
    let err = alice
        .engine
        .edit_space_context(&ch, &ContextEdit::SetMeta(meta), 1_000)
        .unwrap_err();
    assert!(matches!(err, EngineError::InvalidSpaceContext(_)));
    assert!(!alice.engine.has_pending_commit(&ch));

    // A second edit while one is pending is refused (one commit in flight).
    let ok = SpaceMeta {
        name: "renamed".into(),
        ..SpaceMeta::default()
    };
    alice
        .engine
        .edit_space_context(&ch, &ContextEdit::SetMeta(ok.clone()), 2_000)
        .unwrap();
    let err = alice
        .engine
        .edit_space_context(&ch, &ContextEdit::SetMeta(ok), 2_001)
        .unwrap_err();
    assert!(matches!(err, EngineError::CommitInFlight(_)));
}

#[test]
fn an_invite_still_in_our_staged_commit_admits_and_the_add_waits_for_it() {
    let ch = space();
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    alice.engine.create_space(&ch, "test").unwrap();
    let secret = InviteSecret::from_seed([8; 32]);
    let entry = invite_entry(&secret, &alice.id);
    alice
        .engine
        .edit_space_context(&ch, &ContextEdit::CreateInvite(entry), 1_000)
        .unwrap();

    let kp = key_package(&mut bob);
    let proof = secret.prove_join(&ch, &kp);
    let check = alice
        .engine
        .admission(&ch, &kp, Some(&proof), 1_100)
        .unwrap();
    assert_eq!(
        check.admission,
        Admission::Admit {
            invite: Some(secret.public())
        }
    );
    let err = alice
        .engine
        .add_member_admitted(&ch, &kp, None, Some(secret.public()), 1_100)
        .unwrap_err();
    assert!(matches!(err, EngineError::CommitInFlight(_)));

    alice.engine.tick(6_000).unwrap();
    let commit = alice
        .engine
        .add_member_admitted(&ch, &kp, None, Some(secret.public()), 6_100)
        .unwrap();
    assert!(!commit.outbound().is_empty());
    let done = alice.engine.tick(12_000).unwrap();
    bob.engine
        .join_from_welcome(&ch, &welcome(&done), 12_000)
        .unwrap();
    assert_eq!(bob.engine.space_context(&ch).unwrap().invites[0].uses, 1);
}
