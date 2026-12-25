// Integration tests are test-only code; clippy's allow-*-in-tests does not reach
// `tests/` (rust-clippy#13981), so opt this file out of the panic-family denies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Integration tests for the commit-conflict resolver.
//!
//! Deterministic and fully in-memory: we wire up real `harmony-crypto`
//! `SpaceGroup`s in one process (exactly like crypto's own conflict test) and
//! hand-deliver the opaque commit bytes between them — no network, no store, no
//! timers. The point is to prove that two peers who committed CONCURRENTLY
//! CONVERGE to the same MLS group state once each runs the resolver.
//!
//! Ephemeral MLS signers are built the same way crypto's and store's tests do
//! (this is the sanctioned path — the resolver crate itself never touches
//! OpenMLS). They are caller-provided and random per peer.

use harmony_account::harmony_sig::SigningKey;
use harmony_core_types::{IdentityId, SpaceId};
use harmony_crypto::{
    signer_from_device, CryptoError, DeviceSigner, Incoming, PendingMember, SpaceGroup,
};
use harmony_relay::{resolve_epoch, winner, Outcome, RelayError};

/// 32 fresh random bytes (a signing-key seed).
fn random_seed() -> [u8; 32] {
    use rand_core::RngCore;
    let mut seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    seed
}

/// A test peer: one device of its own account (a fresh root + log), with an
/// ephemeral MLS signer certified as that device. The leaf's credential binds
/// the signer to the account, exactly as `harmony-identity` does in production.
struct Peer {
    identity: IdentityId,
    signer: DeviceSigner,
    cred: harmony_account::DeviceCredential,
}

impl Peer {
    /// `_seed` only keeps call sites readable/distinct.
    fn new(_seed: u8) -> Self {
        let root = SigningKey::from_seed(&random_seed());
        let log = harmony_account::AccountLog::create(&root, [0u8; 32]).expect("account");
        let signer = signer_from_device(&random_seed());
        let key = signer.public().clone();
        let cert = harmony_account::DeviceCert::issue(&log, &root, key, 0, "test").expect("cert");
        Self {
            identity: log.identity(),
            signer,
            cred: harmony_account::DeviceCredential { log, cert },
        }
    }
}

fn space() -> SpaceId {
    SpaceId::from_label("general")
}

/// Build an n-member group: `peers[0]` creates the space and adds the rest in
/// order. Every returned [`SpaceGroup`] is in lock-step at the same epoch, and
/// `groups[i]` belongs to `peers[i]`.
fn build_group(peers: &[&Peer]) -> Vec<SpaceGroup> {
    assert!(!peers.is_empty(), "need at least a creator");
    let ch = space();
    let mut groups: Vec<SpaceGroup> = Vec::with_capacity(peers.len());
    groups.push(
        SpaceGroup::create(&ch, &peers[0].signer, &peers[0].cred, b"ctx").expect("create channel"),
    );

    for newcomer in &peers[1..] {
        let pending = PendingMember::new(&ch);
        let kp = pending
            .publish_key_package(&newcomer.signer, &newcomer.cred)
            .expect("publish key package");

        // The creator performs every setup add and merges it immediately — each
        // is the sole, uncontested commit for that setup epoch.
        let (commit, welcome) = {
            let creator = &mut groups[0];
            let out = creator
                .add_member(&peers[0].signer, &kp)
                .expect("add member");
            creator.merge_pending().expect("creator merges the add");
            out
        };
        // Existing non-creator members apply the add commit too.
        for member in groups.iter_mut().skip(1) {
            match member.process_incoming(&commit).expect("apply add") {
                Incoming::MembershipChanged { .. } => {}
                other => panic!("expected membership change, got {other:?}"),
            }
        }
        // The newcomer joins from the welcome.
        groups.push(
            pending
                .join_from_welcome(&welcome)
                .expect("join from welcome"),
        );
    }
    groups
}

/// Encrypt `msg` from `sender` and assert `receiver` decrypts it verbatim.
fn assert_roundtrip(
    sender: &mut SpaceGroup,
    sender_peer: &Peer,
    receiver: &mut SpaceGroup,
    msg: &[u8],
) {
    let frame = sender
        .encrypt_app(&sender_peer.signer, msg)
        .expect("encrypt");
    match receiver.process_incoming(&frame).expect("decrypt") {
        Incoming::Application { plaintext, .. } => assert_eq!(plaintext, msg),
        other => panic!("expected application message, got {other:?}"),
    }
}

/// One of the two outcomes won and the other lost (a complementary pair).
fn assert_complementary(a: Outcome, b: Outcome) {
    assert!(
        matches!(
            (a, b),
            (Outcome::LocalWon, Outcome::LocalLost) | (Outcome::LocalLost, Outcome::LocalWon)
        ),
        "expected one LocalWon and one LocalLost, got {a:?} / {b:?}"
    );
}

// 2. CONVERGENCE: A and B each self_update at epoch E (both pending). Each
//    observes the other's commit and resolves. Both reach the SAME epoch E+1 via
//    the SAME winning commit, and can still encrypt/decrypt to each other.
#[test]
fn convergence_two_peers_self_update_concurrently() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let mut groups = build_group(&[&a, &b]);
    let mut group_b = groups.pop().expect("b group");
    let mut group_a = groups.pop().expect("a group");

    let base = group_a.epoch();
    assert_eq!(base, group_b.epoch());

    // Concurrent self-updates in the same epoch: each leaves a pending commit.
    let commit_a = group_a.self_update(&a.signer).expect("a self-update");
    let commit_b = group_b.self_update(&b.signer).expect("b self-update");
    assert!(group_a.has_pending_commit());
    assert!(group_b.has_pending_commit());

    // Each peer resolves the contested epoch against the other's commit.
    let outcome_a = resolve_epoch(
        &mut group_a,
        Some(commit_a.clone()),
        std::slice::from_ref(&commit_b),
    )
    .expect("a resolves");
    let outcome_b = resolve_epoch(
        &mut group_b,
        Some(commit_b.clone()),
        std::slice::from_ref(&commit_a),
    )
    .expect("b resolves");

    // Exactly one won. The winner matches the pure, coordinator-free tie-break.
    assert_complementary(outcome_a, outcome_b);
    let a_won = winner(&[commit_a, commit_b]).expect("non-empty") == 0;
    assert_eq!(outcome_a == Outcome::LocalWon, a_won);

    // CONVERGENCE: both advanced to the SAME new epoch.
    assert_eq!(group_a.epoch(), base + 1);
    assert_eq!(group_b.epoch(), base + 1);

    // And to identical state: they still encrypt/decrypt both directions.
    assert_roundtrip(&mut group_a, &a, &mut group_b, b"a->b after convergence");
    assert_roundtrip(&mut group_b, &b, &mut group_a, b"b->a after convergence");
}

// 3. ORDER INDEPENDENCE: deliver the two competing commits in OPPOSITE orders at
//    two passive peers -> they still converge to identical state.
#[test]
fn order_independence_opposite_delivery_orders_converge() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let d = Peer::new(4);
    let mut groups = build_group(&[&a, &b, &c, &d]);
    let mut group_d = groups.pop().expect("d");
    let mut group_c = groups.pop().expect("c");
    let mut group_b = groups.pop().expect("b");
    let mut group_a = groups.pop().expect("a");

    let base = group_a.epoch();

    // A and B self-update concurrently.
    let commit_a = group_a.self_update(&a.signer).expect("a self-update");
    let commit_b = group_b.self_update(&b.signer).expect("b self-update");

    // The two committers resolve against each other.
    resolve_epoch(
        &mut group_a,
        Some(commit_a.clone()),
        std::slice::from_ref(&commit_b),
    )
    .expect("a resolves");
    resolve_epoch(
        &mut group_b,
        Some(commit_b.clone()),
        std::slice::from_ref(&commit_a),
    )
    .expect("b resolves");

    // Two passive members observe the SAME contested set in OPPOSITE orders.
    let oc = resolve_epoch(&mut group_c, None, &[commit_a.clone(), commit_b.clone()]).expect("c");
    let od = resolve_epoch(&mut group_d, None, &[commit_b.clone(), commit_a.clone()]).expect("d");
    assert_eq!(oc, Outcome::NoConflict);
    assert_eq!(od, Outcome::NoConflict);

    // All four converged to the same epoch despite the opposite delivery orders.
    let epoch = base + 1;
    assert_eq!(group_a.epoch(), epoch);
    assert_eq!(group_b.epoch(), epoch);
    assert_eq!(group_c.epoch(), epoch);
    assert_eq!(group_d.epoch(), epoch);

    // ...and to identical state: one member's message decrypts for both C and D,
    // whose foreign sets differed only in order.
    let frame = group_a
        .encrypt_app(&a.signer, b"converged")
        .expect("encrypt");
    for observer in [&mut group_c, &mut group_d] {
        match observer.process_incoming(&frame).expect("decrypt") {
            Incoming::Application { plaintext, .. } => assert_eq!(plaintext, b"converged"),
            other => panic!("expected application message, got {other:?}"),
        }
    }
}

// 4. MEMBERSHIP CONFLICT: two admins A and B concurrently remove the same member
//    S at epoch E -> resolve -> converge to one removal, S is out, group
//    consistent for the remaining members.
#[test]
fn membership_conflict_two_admins_remove_same_member() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let s = Peer::new(9); // the member being removed
    let mut groups = build_group(&[&a, &b, &s]);
    let mut group_s = groups.pop().expect("s");
    let mut group_b = groups.pop().expect("b");
    let mut group_a = groups.pop().expect("a");

    let base = group_a.epoch();

    // Two admins concurrently remove S in the same epoch.
    let commit_a = group_a
        .remove_member(&a.signer, &s.identity)
        .expect("a removes s");
    let commit_b = group_b
        .remove_member(&b.signer, &s.identity)
        .expect("b removes s");

    let outcome_a = resolve_epoch(
        &mut group_a,
        Some(commit_a.clone()),
        std::slice::from_ref(&commit_b),
    )
    .expect("a resolves");
    let outcome_b = resolve_epoch(
        &mut group_b,
        Some(commit_b.clone()),
        std::slice::from_ref(&commit_a),
    )
    .expect("b resolves");
    // S, a passive member, applies whichever removal won and evicts itself.
    let outcome_s = resolve_epoch(&mut group_s, None, &[commit_a.clone(), commit_b.clone()])
        .expect("s resolves");

    assert_complementary(outcome_a, outcome_b);
    assert_eq!(outcome_s, Outcome::NoConflict);

    // A and B converged to ONE removal at the same new epoch.
    assert_eq!(group_a.epoch(), base + 1);
    assert_eq!(group_b.epoch(), base + 1);

    // The remaining members are consistent and still message each other.
    assert_roundtrip(&mut group_a, &a, &mut group_b, b"spammer gone");

    // S is out: a fresh message from A is undecryptable to the evicted S.
    let frame = group_a
        .encrypt_app(&a.signer, b"members only")
        .expect("encrypt");
    match group_s.process_incoming(&frame) {
        Err(CryptoError::NotAMember(ch)) => assert_eq!(ch, space()),
        other => panic!("expected NotAMember for evicted S, got {other:?}"),
    }
}

// 5. LOSER RE-ORIGINATES: A's commit loses to B's; after resolve A is on B's
//    epoch with A's change NOT applied; A then re-issues its intent as a fresh
//    commit on the new epoch and it now takes effect. Proves the resolver rolls
//    back the COMMIT (not the intent) and the caller retries the intent.
#[test]
fn loser_re_originates_its_intent_on_the_new_epoch() {
    // We want A's "remove S" to LOSE against B's concurrent self-update, so that
    // S survives the first round and A must re-issue. The tie-break is min-BLAKE3
    // over random signer keys (~50/50), so build fresh peers until the removal
    // loses; the bound just guarantees termination.
    let (mut group_a, mut group_b, mut group_s, a, _b, s, commit_remove, commit_su) = (0u32..256)
        .find_map(|_| {
            let a = Peer::new(1);
            let b = Peer::new(2);
            let s = Peer::new(9);
            let mut groups = build_group(&[&a, &b, &s]);
            let group_s = groups.pop().expect("s");
            let mut group_b = groups.pop().expect("b");
            let mut group_a = groups.pop().expect("a");

            let commit_remove = group_a
                .remove_member(&a.signer, &s.identity)
                .expect("a removes s");
            let commit_su = group_b.self_update(&b.signer).expect("b self-update");

            // Keep only the scenario where A's removal (index 0) is NOT the winner.
            if winner(&[commit_remove.clone(), commit_su.clone()]) == Some(1) {
                Some((group_a, group_b, group_s, a, b, s, commit_remove, commit_su))
            } else {
                None
            }
        })
        .expect("a scenario where the removal loses (≈certain within 256 tries)");

    let base = group_a.epoch();

    // Resolve: A's removal loses to B's self-update.
    let outcome_a = resolve_epoch(
        &mut group_a,
        Some(commit_remove.clone()),
        std::slice::from_ref(&commit_su),
    )
    .expect("a");
    let outcome_b = resolve_epoch(
        &mut group_b,
        Some(commit_su.clone()),
        std::slice::from_ref(&commit_remove),
    )
    .expect("b");
    // S is passive; it applies the winning self-update and remains a member.
    resolve_epoch(
        &mut group_s,
        None,
        &[commit_remove.clone(), commit_su.clone()],
    )
    .expect("s");

    assert_eq!(outcome_a, Outcome::LocalLost, "A's removal must have lost");
    assert_eq!(outcome_b, Outcome::LocalWon);

    // A is on B's epoch and its INTENT was rolled back with the commit: S is
    // still a member, so A <-> S still exchange messages.
    assert_eq!(group_a.epoch(), base + 1);
    assert_roundtrip(&mut group_a, &a, &mut group_s, b"s is still here");

    // RE-ORIGINATE: the caller (A) re-issues the same intent on the NEW epoch.
    let reissued = group_a
        .remove_member(&a.signer, &s.identity)
        .expect("a re-removes s");
    // Uncontested this time -> A's re-issued removal wins trivially.
    let outcome = resolve_epoch(&mut group_a, Some(reissued.clone()), &[]).expect("a re-resolves");
    assert_eq!(outcome, Outcome::LocalWon);
    resolve_epoch(&mut group_b, None, std::slice::from_ref(&reissued)).expect("b applies reissue");
    resolve_epoch(&mut group_s, None, std::slice::from_ref(&reissued)).expect("s applies reissue");

    // NOW the intent has taken effect: S is evicted on the latest epoch.
    assert_eq!(group_a.epoch(), base + 2);
    let frame = group_a
        .encrypt_app(&a.signer, b"finally private")
        .expect("encrypt");
    match group_s.process_incoming(&frame) {
        Err(CryptoError::NotAMember(_)) => {}
        other => panic!("expected S evicted after re-origination, got {other:?}"),
    }
    // A and B remain and still talk.
    assert_roundtrip(&mut group_a, &a, &mut group_b, b"just us now");
    let _ = s; // S is owned here only to keep its identity stable across the test.
}

// 6. POST-FINALIZE STALE: after a peer finalizes E->E+1, a LATE competing commit
//    for E is dropped as stale, state unchanged, group still works. Documents the
//    deferred boundary: we do NOT re-open a finalized epoch even if the late
//    commit had a lower hash (the unsolved multi-commit / partition-healing case).
#[test]
fn post_finalize_stale_commit_is_dropped() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let mut groups = build_group(&[&a, &b, &c]);
    let mut group_c = groups.pop().expect("c");
    let mut group_b = groups.pop().expect("b");
    let mut group_a = groups.pop().expect("a");

    let base = group_a.epoch();

    // A self-updates and FINALIZES the epoch (uncontested win) -> E+1.
    let commit_a = group_a.self_update(&a.signer).expect("a self-update");
    let outcome = resolve_epoch(&mut group_a, Some(commit_a.clone()), &[]).expect("a finalizes");
    assert_eq!(outcome, Outcome::LocalWon);
    assert_eq!(group_a.epoch(), base + 1);

    // C applies A's commit and joins A on E+1; A and C are now in lock-step.
    resolve_epoch(&mut group_c, None, &[commit_a]).expect("c applies a");
    assert_eq!(group_c.epoch(), base + 1);

    // B, still on E (it never saw A's commit), self-updates: a LATE competing
    // commit for the now-finalized epoch E.
    let commit_b_late = group_b.self_update(&b.signer).expect("b self-update");

    // Feeding the late E commit to A (already on E+1) is dropped as stale: the
    // resolver surfaces the wrong-epoch CommitConflict and changes nothing.
    let err = resolve_epoch(&mut group_a, None, &[commit_b_late]).expect_err("stale must error");
    assert!(
        matches!(err, RelayError::Crypto(CryptoError::CommitConflict)),
        "late E commit must be dropped as stale, got {err:?}"
    );
    assert_eq!(
        group_a.epoch(),
        base + 1,
        "the stale commit must not change state"
    );

    // The group still works: A <-> C round-trip on the finalized epoch.
    assert_roundtrip(&mut group_a, &a, &mut group_c, b"still converged");
}

/// D2 (docs/sync-model.md): when the relay folder sequences commits, a member
/// adopts the folder's winner even if its own pending commit has the LOWER
/// hash, so it converges with every other folder reader (the min-hash rule
/// would have kept its own and forked).
#[test]
fn a_sequenced_winner_is_adopted_even_against_a_lower_hash() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let mut groups = build_group(&[&a, &b, &c]);
    let commit_a = groups[0].self_update(&a.signer).expect("a commits");
    let commit_b = groups[1].self_update(&b.signer).expect("b commits");
    // Make the folder's winner the HIGHER hash of the two, the case the hash
    // rule gets wrong.
    let (_low, high, low_is_a) =
        if harmony_relay::CommitId::of(&commit_a) < harmony_relay::CommitId::of(&commit_b) {
            (commit_a, commit_b, true)
        } else {
            (commit_b, commit_a, false)
        };
    let (low_group, high_group) = if low_is_a { (0, 1) } else { (1, 0) };
    // The low committer reads the folder's winner (`high`) and yields.
    let outcome = harmony_relay::adopt_sequenced(&mut groups[low_group], &high).expect("adopt");
    assert_eq!(outcome, Outcome::LocalLost);
    // The high committer sees its own commit chosen and merges it.
    groups[high_group].merge_pending().expect("merge");
    // A passive member adopts the same winner.
    assert_eq!(
        harmony_relay::adopt_sequenced(&mut groups[2], &high).expect("adopt"),
        Outcome::NoConflict
    );
    let epoch = groups[0].epoch();
    assert!(groups.iter().all(|g| g.epoch() == epoch));
    let (first, rest) = groups.split_at_mut(1);
    assert_roundtrip(&mut first[0], &a, &mut rest[0], b"one chain");
    assert_roundtrip(&mut rest[1], &c, &mut first[0], b"one chain");
}
