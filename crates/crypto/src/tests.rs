//! Deterministic, in-memory tests. No network, no persistence.
//!
//! Each test wires up two or three [`ChannelGroup`]s in the same process and
//! hand-delivers the opaque frames between them, exactly as the relay layer
//! eventually will — so we can prove ordering/conflict behavior with no I/O.

use super::*;
use harmony_core_types::{ChannelId, IdentityId};
use openmls::prelude::SignatureScheme;

/// A test peer: a harmony identity plus the caller-provided MLS signer. In
/// production the signer is derived from `harmony-identity`; here it is
/// ephemeral. The identity bytes are what end up in the MLS credential.
struct Peer {
    identity: IdentityId,
    signer: SignatureKeyPair,
}

impl Peer {
    /// `seed` makes the identity bytes deterministic and distinct per peer.
    fn new(seed: u8) -> Self {
        let signer =
            SignatureKeyPair::new(SignatureScheme::ED25519).expect("generate ed25519 signer");
        Self {
            identity: IdentityId([seed; 32]),
            signer,
        }
    }
}

fn channel() -> ChannelId {
    ChannelId("general".to_string())
}

/// Build a 2-member group: `a` creates the channel and adds `b` via its
/// published key package. Returns both live groups, in lock-step.
fn two_member_group(a: &Peer, b: &Peer) -> (ChannelGroup, ChannelGroup) {
    let ch = channel();
    let mut group_a = ChannelGroup::create(&ch, &a.signer, &a.identity).expect("create");

    let pending_b = PendingMember::new(&ch);
    let kp_b = pending_b
        .publish_key_package(&b.signer, &b.identity)
        .expect("publish key package");

    let (_commit, welcome) = group_a.add_member(&a.signer, &kp_b).expect("add member b");
    // add_member now stages a pending commit; the committer applies it
    // explicitly (it is the sole, uncontested commit for this epoch).
    group_a.merge_pending().expect("a merges the add");
    let group_b = pending_b.join_from_welcome(&welcome).expect("b joins");

    (group_a, group_b)
}

#[test]
fn add_member_join_and_roundtrip_both_directions() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);

    // After join, both are at the same epoch (lock-step).
    assert_eq!(group_a.epoch(), group_b.epoch());
    assert_eq!(group_a.epoch(), 1, "create=0, +1 for the add");

    // A -> B round-trips to identical plaintext.
    let frame = group_a
        .encrypt_app(&a.signer, b"hello from a")
        .expect("a encrypts");
    match group_b.process_incoming(&frame).expect("b processes") {
        Incoming::Application { plaintext, sender } => {
            assert_eq!(plaintext, b"hello from a");
            // The authenticated sender is A's harmony identity.
            assert_eq!(sender, a.identity);
        }
        other => panic!("expected application message, got {other:?}"),
    }

    // B -> A round-trips too.
    let frame = group_b
        .encrypt_app(&b.signer, b"hi back from b")
        .expect("b encrypts");
    match group_a.process_incoming(&frame).expect("a processes") {
        Incoming::Application { plaintext, sender } => {
            assert_eq!(plaintext, b"hi back from b");
            assert_eq!(sender, b.identity);
        }
        other => panic!("expected application message, got {other:?}"),
    }
}

#[test]
fn removed_member_cannot_decrypt_subsequent_message() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);

    // A removes B and applies the removal locally (remove_member now stages a
    // pending commit; A merges it explicitly as the uncontested committer).
    let commit = group_a
        .remove_member(&a.signer, &b.identity)
        .expect("remove b");
    group_a.merge_pending().expect("a merges the removal");

    // B applies the removal commit and learns it has been evicted.
    match group_b
        .process_incoming(&commit)
        .expect("b processes removal")
    {
        Incoming::MembershipChanged { committer } => assert_eq!(committer, a.identity),
        other => panic!("expected membership change, got {other:?}"),
    }

    // A sends a message in the new epoch. B, now evicted, cannot decrypt it —
    // it gets a *typed* error, never a panic.
    let frame = group_a
        .encrypt_app(&a.signer, b"members only")
        .expect("a encrypts post-removal");
    match group_b.process_incoming(&frame) {
        Err(CryptoError::NotAMember(ch)) => assert_eq!(ch, channel()),
        other => panic!("expected NotAMember, got {other:?}"),
    }
}

#[test]
fn concurrent_commits_detected_not_corrupting() {
    // Three members so we can show the *winning branch* still decrypts between
    // two members on it, while the loser surfaces the conflict.
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let ch = channel();

    // Build A + B.
    let (mut group_a, mut group_b) = two_member_group(&a, &b);

    // A adds C; B and C converge to the same epoch.
    let pending_c = PendingMember::new(&ch);
    let kp_c = pending_c
        .publish_key_package(&c.signer, &c.identity)
        .expect("publish c");
    let (commit_add_c, welcome_c) = group_a.add_member(&a.signer, &kp_c).expect("add c");
    group_a.merge_pending().expect("a merges the add-c");
    group_b
        .process_incoming(&commit_add_c)
        .expect("b applies add-c");
    let mut group_c = pending_c.join_from_welcome(&welcome_c).expect("c joins");

    let base_epoch = group_a.epoch();
    assert_eq!(base_epoch, group_b.epoch());
    assert_eq!(base_epoch, group_c.epoch());

    // CONCURRENT COMMITS: A and B each stage a self-update in the SAME epoch.
    // Neither merges yet (self_update leaves a pending commit).
    let commit_a = group_a.self_update(&a.signer).expect("a self-update");
    let commit_b = group_b.self_update(&b.signer).expect("b self-update");

    // The ordering layer will pick a single winner; here we designate A and
    // drive the outcome by hand to prove detection + non-corruption.

    // C has no commit of its own in flight, so it cleanly applies the winner's
    // (A's) commit and moves onto A's branch.
    match group_c
        .process_incoming(&commit_a)
        .expect("c applies a's commit")
    {
        Incoming::MembershipChanged { committer } => assert_eq!(committer, a.identity),
        other => panic!("expected membership change on winning branch, got {other:?}"),
    }

    // The LOSER (B) receives A's commit while its OWN commit is still pending.
    // This is a same-epoch concurrent collision: it MUST surface as
    // Incoming::Conflict carrying A's exact wire bytes (NOT an error), and B's
    // state must be left intact (not corrupted).
    match group_b
        .process_incoming(&commit_a)
        .expect("b surfaces a conflict, not an error")
    {
        Incoming::Conflict {
            foreign_commit,
            committer,
        } => {
            assert_eq!(foreign_commit, commit_a);
            assert_eq!(committer, a.identity);
        }
        other => panic!("loser must surface Incoming::Conflict, got {other:?}"),
    }

    // Symmetrically, A receiving B's competing commit also surfaces the conflict
    // (with B's wire bytes) instead of merging it.
    match group_a
        .process_incoming(&commit_b)
        .expect("a surfaces a conflict, not an error")
    {
        Incoming::Conflict {
            foreign_commit,
            committer,
        } => {
            assert_eq!(foreign_commit, commit_b);
            assert_eq!(committer, b.identity);
        }
        other => panic!("winner must also surface Incoming::Conflict, got {other:?}"),
    }

    // The winner (A) finalizes its branch by merging its own pending commit.
    group_a
        .merge_pending()
        .expect("a merges its winning commit");

    // Exactly one branch won: A and C advanced to the same new epoch together,
    // while B is held back (its pending commit was never merged).
    assert_eq!(group_a.epoch(), base_epoch + 1);
    assert_eq!(group_c.epoch(), base_epoch + 1);
    assert_eq!(group_a.epoch(), group_c.epoch());
    assert_eq!(group_b.epoch(), base_epoch, "loser's state is unchanged");

    // The winning branch's group state is intact and STILL DECRYPTS: A -> C.
    let frame = group_a
        .encrypt_app(&a.signer, b"winning branch lives")
        .expect("a encrypts on winning branch");
    match group_c
        .process_incoming(&frame)
        .expect("c decrypts on winning branch")
    {
        Incoming::Application { plaintext, sender } => {
            assert_eq!(plaintext, b"winning branch lives");
            assert_eq!(sender, a.identity);
        }
        other => panic!("expected application message, got {other:?}"),
    }
}

#[test]
fn is_member_reflects_group_membership() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let (group_a, group_b) = two_member_group(&a, &b);

    // A and B both see each other (and themselves) as members; an outsider isn't.
    assert!(group_a.is_member(&a.identity), "a sees itself");
    assert!(group_a.is_member(&b.identity), "a sees b");
    assert!(group_b.is_member(&a.identity), "b sees a");
    assert!(!group_a.is_member(&c.identity), "c is not a member yet");
    assert!(!group_b.is_member(&c.identity), "c is not a member yet");
}

#[test]
fn identity_in_key_package_reads_the_credential_identity() {
    let b = Peer::new(7);
    let pending = PendingMember::new(&channel());
    let kp = pending
        .publish_key_package(&b.signer, &b.identity)
        .expect("publish key package");

    // The unverified read recovers exactly the identity the package was built for.
    let read = identity_in_key_package(&kp).expect("read identity");
    assert_eq!(read, b.identity);

    // Garbage bytes are a typed error, never a panic.
    assert!(matches!(
        identity_in_key_package(b"not a key package"),
        Err(CryptoError::Mls(_))
    ));
}

#[test]
fn reprocessing_a_stale_commit_is_a_typed_error_and_changes_nothing() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);

    // Produce a broadcastable, already-applied commit by adding a fresh member.
    let c = Peer::new(3);
    let pending_c = PendingMember::new(&channel());
    let kp_c = pending_c
        .publish_key_package(&c.signer, &c.identity)
        .expect("publish c");
    let (commit, _welcome) = group_a.add_member(&a.signer, &kp_c).expect("add c");
    group_a.merge_pending().expect("a merges the add");

    // B applies the commit once: state advances.
    group_b.process_incoming(&commit).expect("b applies once");
    let epoch_after = group_b.epoch();

    // Feeding the SAME (now stale, already-applied) commit again is a wrong/old
    // epoch situation -> typed CommitConflict, and B's state is unchanged.
    match group_b.process_incoming(&commit) {
        Err(CryptoError::CommitConflict) => {}
        other => panic!("expected CommitConflict on stale replay, got {other:?}"),
    }
    assert_eq!(
        group_b.epoch(),
        epoch_after,
        "stale replay must not change state"
    );

    // And B still works afterwards: a fresh A -> B message round-trips.
    let frame = group_a
        .encrypt_app(&a.signer, b"still fine")
        .expect("a encrypts");
    match group_b.process_incoming(&frame).expect("b processes") {
        Incoming::Application { plaintext, sender } => {
            assert_eq!(plaintext, b"still fine");
            assert_eq!(sender, a.identity);
        }
        other => panic!("expected application message, got {other:?}"),
    }
}
