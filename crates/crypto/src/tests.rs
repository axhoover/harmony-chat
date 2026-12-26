//! Deterministic, in-memory tests. No network, no persistence.
//!
//! Each test wires up two or three [`SpaceGroup`]s in the same process and
//! hand-delivers the opaque frames between them, exactly as the relay layer
//! eventually will — so we can prove ordering/conflict behavior with no I/O.

use super::*;
use harmony_account::DeviceCredential;
use harmony_core_types::{IdentityId, SignatureKey, SpaceId};
use harmony_sig::SigningKey;
use openmls::prelude::SignatureScheme;
use rand_core::RngCore;

fn random_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    seed
}

/// A test peer: one DEVICE of an account. Each peer gets its own random
/// account (root key) and device signer; `cred` is the device credential the
/// leaf carries. In production the keys come from `harmony-identity`.
struct Peer {
    identity: IdentityId,
    signer: DeviceSigner,
    cred: DeviceCredential,
    root: SigningKey,
}

impl Peer {
    /// `_seed` only keeps call sites readable and visually distinct.
    fn new(_seed: u8) -> Self {
        let root = SigningKey::from_seed(&random_seed());
        let log = harmony_account::AccountLog::create(&root, [0u8; 32]).expect("account");
        Self::device_of(root, log)
    }

    /// Another device of the SAME account as `self`.
    fn second_device(&self) -> Self {
        Self::device_of(self.root.clone(), self.cred.log.clone())
    }

    fn device_of(root: SigningKey, log: harmony_account::AccountLog) -> Self {
        let signer = signer_from_device(&random_seed());
        let key = signer.public().clone();
        let cert = harmony_account::DeviceCert::issue(&log, &root, key, 0, "test").expect("cert");
        let identity = log.identity();
        Self {
            identity,
            signer,
            cred: DeviceCredential { log, cert },
            root,
        }
    }

    fn device_key(&self) -> SignatureKey {
        self.cred.cert.body.device_key.clone()
    }
}

fn space() -> SpaceId {
    SpaceId::from_label("general")
}

/// Build a 2-member group: `a` creates the space and adds `b` via its
/// published key package. Returns both live groups, in lock-step.
fn two_member_group(a: &Peer, b: &Peer) -> (SpaceGroup, SpaceGroup) {
    let ch = space();
    let mut group_a = SpaceGroup::create(&ch, &a.signer, &a.cred, b"ctx").expect("create");

    let pending_b = PendingMember::new(&ch);
    let kp_b = pending_b
        .publish_key_package(&b.signer, &b.cred)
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
        Incoming::Application {
            plaintext, sender, ..
        } => {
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
        Incoming::Application {
            plaintext, sender, ..
        } => {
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
        Incoming::MembershipChanged { committer, .. } => assert_eq!(committer, a.identity),
        other => panic!("expected membership change, got {other:?}"),
    }

    // A sends a message in the new epoch. B, now evicted, cannot decrypt it —
    // it gets a *typed* error, never a panic.
    let frame = group_a
        .encrypt_app(&a.signer, b"members only")
        .expect("a encrypts post-removal");
    match group_b.process_incoming(&frame) {
        Err(CryptoError::NotAMember(ch)) => assert_eq!(ch, space()),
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
    let ch = space();

    // Build A + B.
    let (mut group_a, mut group_b) = two_member_group(&a, &b);

    // A adds C; B and C converge to the same epoch.
    let pending_c = PendingMember::new(&ch);
    let kp_c = pending_c
        .publish_key_package(&c.signer, &c.cred)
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
        Incoming::MembershipChanged { committer, .. } => assert_eq!(committer, a.identity),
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
        Incoming::Application {
            plaintext, sender, ..
        } => {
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
fn device_in_key_package_reads_the_credential_device() {
    let b = Peer::new(7);
    let pending = PendingMember::new(&space());
    let kp = pending
        .publish_key_package(&b.signer, &b.cred)
        .expect("publish key package");

    // The read recovers exactly the account and device the package was built for.
    let read = device_in_key_package(&kp).expect("read device");
    assert_eq!(read.identity, b.identity);
    assert_eq!(read.device_key, b.device_key());

    // Garbage bytes are a typed error, never a panic.
    assert!(matches!(
        device_in_key_package(b"not a key package"),
        Err(CryptoError::Mls(_))
    ));
}

// === SECURITY (#1): leaf-identity binding (credential == signature_key) ===

/// Craft a KeyPackage whose leaf carries the VICTIM's valid device credential
/// but is signed by the attacker's key — a well-formed, self-signed leaf that
/// impersonates another account. Exactly the modified-client attack #1 closes.
fn spoofed_key_package(attacker: &Peer, victim: &Peer) -> Vec<u8> {
    PendingMember::new(&space())
        .spoofed_key_package(&attacker.signer, &victim.cred)
        .expect("publish spoofed key package")
}

#[test]
fn verify_leaf_binding_requires_a_credential_certifying_the_key() {
    use openmls::prelude::{BasicCredential, Credential};

    let p = Peer::new(1);
    let credential: Credential = BasicCredential::new(p.cred.to_bytes().unwrap()).into();

    // The honest case: the credential certifies the leaf's key.
    let device = crate::wire::verify_leaf_binding(&credential, p.device_key().as_bytes()).unwrap();
    assert_eq!(device.identity, p.identity);

    // A different signature key -> rejected as an identity mismatch.
    assert!(matches!(
        crate::wire::verify_leaf_binding(&credential, &[6u8; 32]),
        Err(CryptoError::LeafIdentityMismatch)
    ));

    // A raw key as the credential (the v1 format) is not a device credential ->
    // typed error, never a panic.
    let v1: Credential = BasicCredential::new(p.device_key().as_bytes().to_vec()).into();
    assert!(matches!(
        crate::wire::verify_leaf_binding(&v1, p.device_key().as_bytes()),
        Err(CryptoError::InvalidCredential(_))
    ));

    // A cert re-pointed at another key breaks the root signature.
    let mut forged = p.cred.clone();
    let other = Peer::new(7).device_key();
    forged.cert.body.device_key = other.clone();
    let forged: Credential = BasicCredential::new(forged.to_bytes().unwrap()).into();
    assert!(matches!(
        crate::wire::verify_leaf_binding(&forged, other.as_bytes()),
        Err(CryptoError::InvalidCredential(_))
    ));
}

#[test]
fn add_member_rejects_credential_signature_key_mismatch() {
    let a = Peer::new(1);
    let attacker = Peer::new(9);
    let victim = Peer::new(2);
    let ch = space();
    let mut group_a = SpaceGroup::create(&ch, &a.signer, &a.cred, b"ctx").expect("create");

    // A KeyPackage that claims to be `victim` but is signed by the attacker's key.
    let kp_spoof = spoofed_key_package(&attacker, &victim);

    // The add MUST be refused with LeafIdentityMismatch, before any commit is made.
    match group_a.add_member(&a.signer, &kp_spoof) {
        Err(CryptoError::LeafIdentityMismatch) => {}
        other => panic!("expected LeafIdentityMismatch on spoofed add, got {other:?}"),
    }

    // The group is untouched: still just A, and an honest add still works.
    assert!(group_a.is_member(&a.identity));
    assert!(!group_a.is_member(&victim.identity));
    let kp_b = PendingMember::new(&ch)
        .publish_key_package(&victim.signer, &victim.cred)
        .expect("honest kp");
    group_a
        .add_member(&a.signer, &kp_b)
        .expect("honest add still works");
}

#[test]
fn processing_a_commit_that_seats_a_spoofed_leaf_is_rejected() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    let base_epoch = group_b.epoch();

    // A runs a MODIFIED client: it seats a spoofed leaf (credential = victim, key =
    // attacker), bypassing its own add gate, and broadcasts the resulting commit.
    let attacker = Peer::new(9);
    let victim = Peer::new(7);
    let kp_spoof = spoofed_key_package(&attacker, &victim);
    let commit = group_a
        .add_member_unchecked_for_test(&a.signer, &kp_spoof)
        .expect("malicious client seats the spoofed leaf");

    // The honest peer B must REJECT the commit (the spoofed leaf is an added-member
    // proposal the staged-commit scan rejects) and leave its state UNCHANGED — never
    // advancing onto the spoofed-identity epoch.
    match group_b.process_incoming(&commit) {
        Err(CryptoError::LeafIdentityMismatch) => {}
        other => panic!("expected LeafIdentityMismatch on spoofed commit, got {other:?}"),
    }
    assert_eq!(
        group_b.epoch(),
        base_epoch,
        "a rejected commit must not advance state"
    );
    assert!(
        !group_b.is_member(&victim.identity),
        "spoofed leaf never seated"
    );
}

#[test]
fn joining_a_welcome_that_carries_a_spoofed_leaf_is_rejected() {
    let a = Peer::new(1);
    let attacker = Peer::new(9);
    let victim = Peer::new(7);
    let b = Peer::new(2);
    let ch = space();
    let mut group_a = SpaceGroup::create(&ch, &a.signer, &a.cred, b"ctx").expect("create");

    // A (malicious) seats a spoofed leaf into its OWN tree.
    let kp_spoof = spoofed_key_package(&attacker, &victim);
    group_a
        .add_member_unchecked_for_test(&a.signer, &kp_spoof)
        .expect("malicious client seats the spoofed leaf");

    // A then adds an HONEST new member B the normal way; B's Welcome carries A's
    // ratchet tree, which now contains the spoofed leaf.
    let pending_b = PendingMember::new(&ch);
    let kp_b = pending_b
        .publish_key_package(&b.signer, &b.cred)
        .expect("honest kp b");
    let (_commit, welcome) = group_a.add_member(&a.signer, &kp_b).expect("add b");
    group_a.merge_pending().expect("a merges add-b");

    // B must REFUSE to join a roster that contains the impersonating leaf.
    match pending_b.join_from_welcome(&welcome) {
        Err(CryptoError::LeafIdentityMismatch) => {}
        Err(other) => panic!("expected LeafIdentityMismatch on spoofed welcome, got {other:?}"),
        Ok(_) => panic!("a Welcome carrying a spoofed leaf must be refused, not joined"),
    }
}

#[test]
fn reprocessing_a_stale_commit_is_a_typed_error_and_changes_nothing() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);

    // Produce a broadcastable, already-applied commit by adding a fresh member.
    let c = Peer::new(3);
    let pending_c = PendingMember::new(&space());
    let kp_c = pending_c
        .publish_key_package(&c.signer, &c.cred)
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
        Incoming::Application {
            plaintext, sender, ..
        } => {
            assert_eq!(plaintext, b"still fine");
            assert_eq!(sender, a.identity);
        }
        other => panic!("expected application message, got {other:?}"),
    }
}

/// MEDIUM-1 (crypto half): the persisted state INCLUDES a staged-but-unmerged pending
/// commit, and `load_state` revives it STILL pending. This pins the OpenMLS behavior
/// the engine's restart-time orphan reconciliation depends on: a peer that persists
/// its group inside the settle window (app closed / crashed after staging a commit
/// but before merge/discard) carries `has_pending_commit() == true` into the next
/// launch, where the engine must discard it to avoid wedging the space.
#[test]
fn persisted_state_round_trips_a_staged_pending_commit() {
    let a = Peer::new(1);
    let ch = space();
    let mut group = SpaceGroup::create(&ch, &a.signer, &a.cred, b"ctx").expect("create");

    // Stage a self-update WITHOUT merging it -> a pending commit now lives in the
    // provider storage that is persisted.
    let _commit = group.self_update(&a.signer).expect("stage self-update");
    assert!(
        group.has_pending_commit(),
        "self_update stages a pending commit"
    );
    assert_eq!(group.epoch(), 0, "un-merged: still at the base epoch E");

    // Persist + revive: the pending commit survives the snapshot round-trip (it is
    // NOT dropped), so a revived group reports it as pending — the orphan the engine
    // must reconcile on restart.
    let entries = group.state_entries().expect("state entries");
    let revived = SpaceGroup::load_state(&ch, entries).expect("load_state");
    assert!(
        revived.has_pending_commit(),
        "a persisted-while-pending blob revives WITH the pending commit"
    );
    assert_eq!(
        revived.epoch(),
        0,
        "revived at the clean base epoch E (the staged commit was never merged)"
    );

    // And the reconciliation the engine performs (discard) makes the revived group
    // usable again: after discard there is no pending commit and a fresh commit stages.
    let mut revived = revived;
    revived
        .discard_pending_commit()
        .expect("discard the orphan");
    assert!(
        !revived.has_pending_commit(),
        "discard clears the orphaned pending commit"
    );
    let _commit = revived
        .self_update(&a.signer)
        .expect("a fresh commit stages after discard -> the channel is not wedged");
}

/// DEFERRED.md #6c: our OWN commit replayed back to us (catch-up / relay echo) is a
/// typed [`CryptoError::OwnCommit`] — whether we still hold it staged or already
/// discarded it — and never mutates state. The engine relies on this to recognise
/// "the network applied the commit we staged before a restart" without aborting a
/// catch-up batch.
#[test]
fn own_commit_replayed_back_is_a_typed_own_commit_error() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, _group_b) = two_member_group(&a, &b);
    let epoch = group_a.epoch();

    let commit = group_a.self_update(&a.signer).expect("stage");
    match group_a.process_incoming(&commit) {
        Err(CryptoError::OwnCommit) => {}
        other => panic!("expected OwnCommit while staged, got {other:?}"),
    }
    assert!(group_a.has_pending_commit(), "still staged, untouched");
    assert_eq!(group_a.epoch(), epoch);

    group_a.discard_pending_commit().expect("discard");
    match group_a.process_incoming(&commit) {
        Err(CryptoError::OwnCommit) => {}
        other => panic!("expected OwnCommit after discard, got {other:?}"),
    }
    assert_eq!(group_a.epoch(), epoch);
}

// === Identity v2: several devices (leaves) per account ===

#[test]
fn two_devices_of_one_account_are_one_member_with_two_leaves() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let b2 = b.second_device();
    assert_eq!(b2.identity, b.identity);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);

    // A adds B's second device; both of B's devices end up in the group.
    let pending = PendingMember::new(&space());
    let kp = pending.publish_key_package(&b2.signer, &b2.cred).unwrap();
    assert_eq!(
        device_in_key_package(&kp).unwrap().device_key,
        b2.device_key()
    );
    let (commit, welcome) = group_a.add_member(&a.signer, &kp).unwrap();
    group_a.merge_pending().unwrap();
    group_b.process_incoming(&commit).unwrap();
    let mut group_b2 = pending.join_from_welcome(&welcome).unwrap();

    assert_eq!(group_a.members(), {
        let mut m = vec![a.identity.clone(), b.identity.clone()];
        m.sort();
        m
    });
    assert_eq!(group_a.group_size(), 3);
    assert_eq!(group_a.devices_by_account()[&b.identity].len(), 2);
    assert!(group_a.has_device(&b2.device_key()));
    let creds = group_a.device_credentials();
    assert_eq!(creds.len(), 3);
    assert!(creds
        .iter()
        .any(|(key, cred)| *key == b2.device_key() && cred == &b2.cred));

    // A message from the second device is attributed to B's account and
    // carries the second device's key.
    let frame = group_b2.encrypt_app(&b2.signer, b"from the phone").unwrap();
    match group_a.process_incoming(&frame).unwrap() {
        Incoming::Application {
            sender,
            sender_device,
            ..
        } => {
            assert_eq!(sender, b.identity);
            assert_eq!(sender_device, b2.device_key());
        }
        other => panic!("expected application, got {other:?}"),
    }

    // leaf -> device lookup.
    let leaf = group_a.leaf_index_of_device(&b2.device_key()).unwrap();
    assert_eq!(
        group_a.leaf_device(leaf).unwrap().device_key,
        b2.device_key()
    );

    // Revoking just the phone removes one leaf in one commit; B stays a member.
    let commit = group_a
        .remove_devices(&a.signer, &[b2.device_key()])
        .unwrap();
    group_a.merge_pending().unwrap();
    group_b.process_incoming(&commit).unwrap();
    assert!(group_a.is_member(&b.identity));
    assert!(!group_a.has_device(&b2.device_key()));
    assert_eq!(group_a.group_size(), 2);
    assert_eq!(group_a.epoch(), group_b.epoch());
}

#[test]
fn removing_an_account_removes_all_its_leaves_in_one_commit() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let b2 = b.second_device();
    let (mut group_a, _group_b) = two_member_group(&a, &b);
    let kp = PendingMember::new(&space())
        .publish_key_package(&b2.signer, &b2.cred)
        .unwrap();
    group_a.add_member(&a.signer, &kp).unwrap();
    group_a.merge_pending().unwrap();
    let before = group_a.epoch();

    group_a.remove_member(&a.signer, &b.identity).unwrap();
    group_a.merge_pending().unwrap();
    assert_eq!(group_a.epoch(), before + 1, "one commit");
    assert!(!group_a.is_member(&b.identity));
    assert_eq!(group_a.group_size(), 1);
    assert!(matches!(
        group_a.remove_member(&a.signer, &b.identity),
        Err(CryptoError::NotAMember(_))
    ));
}

#[test]
fn a_signer_that_does_not_match_the_credential_cannot_build_a_leaf() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    assert!(matches!(
        SpaceGroup::create(&space(), &a.signer, &b.cred, b"ctx"),
        Err(CryptoError::LeafIdentityMismatch)
    ));
}

/// The space ciphersuite is the post-quantum hybrid (X-Wing KEM) suite whose
/// signature code point harmony's provider verifies as hybrid Ed25519 + ML-DSA-44.
/// Pins the PQ choice so a refactor cannot silently fall back to a classical-only
/// KEM or signature.
#[test]
fn ciphersuite_is_the_post_quantum_hybrid() {
    use openmls::prelude::{Ciphersuite, HpkeKemType};
    assert_eq!(
        CIPHERSUITE,
        Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44
    );
    assert_eq!(
        CIPHERSUITE.hpke_kem_algorithm(),
        HpkeKemType::XWingKemDraft6
    );
    assert_eq!(CIPHERSUITE.signature_algorithm(), SignatureScheme::MLDSA44);

    // And the groups really run on it end to end (a KeyPackage carries an X-Wing
    // init key: 1 216-byte encapsulation key, far above a 32-byte X25519 key).
    let a = Peer::new(1);
    let kp = PendingMember::new(&space())
        .publish_key_package(&a.signer, &a.cred)
        .expect("key package");
    assert!(
        kp.len() > 2 * 1216,
        "KeyPackage holds two X-Wing keys: {}",
        kp.len()
    );
}

// === Signal lane ===

/// `a`, `b` and `c` in one group at the same epoch.
fn three_member_group(a: &Peer, b: &Peer, c: &Peer) -> (SpaceGroup, SpaceGroup, SpaceGroup) {
    let (mut group_a, mut group_b) = two_member_group(a, b);
    let pending_c = PendingMember::new(&space());
    let kp_c = pending_c
        .publish_key_package(&c.signer, &c.cred)
        .expect("publish c");
    let (commit, welcome) = group_a.add_member(&a.signer, &kp_c).expect("add c");
    group_a.merge_pending().expect("a merges");
    group_b.process_incoming(&commit).expect("b applies");
    let group_c = pending_c.join_from_welcome(&welcome).expect("c joins");
    (group_a, group_b, group_c)
}

/// Re-seal `frame`'s plaintext (signature included) under a different header, as a
/// member holding the shared signal key could. Only the signature can catch it.
fn reseal_with_leaf(group: &SpaceGroup, frame: &[u8], new_leaf: u32) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    let key = group
        .export_secret(SIGNAL_EXPORTER_LABEL, group.group_id(), 32)
        .expect("key");
    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    let aad = |leaf: u32| {
        let gid = group.group_id();
        let mut aad = b"harmony-signal-aad:v1".to_vec();
        aad.extend_from_slice(&(gid.len() as u64).to_be_bytes());
        aad.extend_from_slice(gid);
        aad.extend_from_slice(&frame[..8]);
        aad.extend_from_slice(&leaf.to_be_bytes());
        aad
    };
    let old_leaf = u32::from_be_bytes(frame[8..12].try_into().expect("leaf"));
    let nonce = XNonce::from_slice(&frame[12..36]);
    let plain = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &frame[36..],
                aad: &aad(old_leaf),
            },
        )
        .expect("decrypt");
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plain,
                aad: &aad(new_leaf),
            },
        )
        .expect("encrypt");
    let mut out = frame[..8].to_vec();
    out.extend_from_slice(&new_leaf.to_be_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    out
}

#[test]
fn signal_round_trips_and_names_the_sending_device() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    let frame = group_a.seal_signal(&a.signer, b"online").expect("seal");
    let opened = group_b.open_signal(&frame).expect("open");
    assert_eq!(opened.body, b"online");
    assert_eq!(opened.device.identity, a.identity);
    assert_eq!(opened.device.device_key, a.device_key());
    assert_eq!(opened.epoch, group_b.epoch());
    // A fresh random nonce per frame: the same body never repeats on the wire.
    let again = group_a.seal_signal(&a.signer, b"online").expect("seal");
    assert_ne!(frame, again);
}

#[test]
fn signal_does_not_touch_the_mls_ratchet_or_state() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    for group in [&mut group_a, &mut group_b] {
        let full = group.state_delta().expect("delta");
        group.mark_persisted(full);
    }
    let before = group_a.state_entries().expect("entries");
    for _ in 0..5 {
        let frame = group_a.seal_signal(&a.signer, b"beat").expect("seal");
        group_b.open_signal(&frame).expect("open");
    }
    assert_eq!(group_a.state_entries().expect("entries"), before);
    // Nothing to persist on either side: a signal costs no state write.
    assert!(group_a.state_delta().expect("delta").is_empty());
    assert!(group_b.state_delta().expect("delta").is_empty());
}

#[test]
fn tampered_signal_is_rejected() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    let frame = group_a.seal_signal(&a.signer, b"online").expect("seal");
    for i in [9, 20, frame.len() - 1] {
        let mut bad = frame.clone();
        bad[i] ^= 1;
        assert!(
            matches!(
                group_b.open_signal(&bad),
                Err(CryptoError::SignalRejected(_))
            ),
            "byte {i}"
        );
    }
    assert!(matches!(
        group_b.open_signal(&frame[..40]),
        Err(CryptoError::SignalRejected(_))
    ));
}

#[test]
fn a_member_cannot_forge_another_members_signal() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let (mut group_a, mut group_b, mut group_c) = three_member_group(&a, &b, &c);
    // C seals honestly, then re-seals the same bytes claiming A's leaf with the
    // shared key. Decryption succeeds, but C's signature is not A's.
    let frame = group_c.seal_signal(&c.signer, b"i am a").expect("seal");
    let forged = reseal_with_leaf(&group_c, &frame, group_a.own_leaf_index());
    assert!(matches!(
        group_b.open_signal(&forged),
        Err(CryptoError::SignalRejected(_))
    ));
    // The honest frame still opens as C's.
    assert_eq!(
        group_b.open_signal(&frame).expect("open").device.identity,
        c.identity
    );
    // Our own frames are never accepted back.
    let own = group_a.seal_signal(&a.signer, b"me").expect("seal");
    assert!(matches!(
        group_a.open_signal(&own),
        Err(CryptoError::SignalRejected(_))
    ));
}

#[test]
fn signal_for_an_unknown_epoch_is_benign() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    let mut frame = group_a.seal_signal(&a.signer, b"x").expect("seal");
    let ahead = group_b.epoch() + 5;
    frame[..8].copy_from_slice(&ahead.to_be_bytes());
    assert!(matches!(
        group_b.open_signal(&frame),
        Err(CryptoError::SignalEpochUnknown(e)) if e == ahead
    ));
}

#[test]
fn previous_epoch_signal_is_accepted_only_from_a_remaining_device() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let (mut group_a, mut group_b, mut group_c) = three_member_group(&a, &b, &c);
    // B and C seal at epoch E; then A removes C (epoch E+1) and B applies it.
    let from_b = group_b.seal_signal(&b.signer, b"b at E").expect("seal b");
    let from_c = group_c.seal_signal(&c.signer, b"c at E").expect("seal c");
    let commit = group_a
        .remove_member(&a.signer, &c.identity)
        .expect("remove");
    group_a.merge_pending().expect("merge");
    group_b.process_incoming(&commit).expect("b applies");
    assert_eq!(group_a.epoch(), group_b.epoch());

    // B is still a member: its epoch-E signal lands within the grace.
    let opened = group_a.open_signal(&from_b).expect("grace for b");
    assert_eq!(opened.device.identity, b.identity);
    assert_eq!(opened.epoch + 1, group_a.epoch());
    // C has left: nothing it sealed under the old key is accepted any more.
    assert!(matches!(
        group_a.open_signal(&from_c),
        Err(CryptoError::SignalRejected(_))
    ));
    assert!(matches!(
        group_b.open_signal(&from_c),
        Err(CryptoError::SignalRejected(_))
    ));
    // Two epochs on, the old key is gone entirely.
    let update = group_a.self_update(&a.signer).expect("update");
    group_a.merge_pending().expect("merge");
    group_b.process_incoming(&update).expect("b applies");
    assert!(matches!(
        group_a.open_signal(&from_b),
        Err(CryptoError::SignalEpochUnknown(_))
    ));
}

// === Per-entry persistence (state.rs) ===

/// A model of the store: applies each delta the way `harmony-store` does.
fn apply_delta(stored: &mut std::collections::BTreeMap<Vec<u8>, Vec<u8>>, delta: &StateDelta) {
    if delta.replace {
        stored.clear();
    }
    for key in &delta.delete {
        stored.remove(key);
    }
    for (key, value) in &delta.put {
        stored.insert(key.clone(), value.clone());
    }
}

/// Save `group` into `stored` the way the engine does: delta, write, mark.
fn persist(group: &mut SpaceGroup, stored: &mut std::collections::BTreeMap<Vec<u8>, Vec<u8>>) {
    let delta = group.state_delta().expect("delta");
    apply_delta(stored, &delta);
    group.mark_persisted(delta);
}

/// The core invariant of per-entry persistence: applying every delta in order
/// reproduces the group's whole state exactly, across creation, adds, messages
/// both ways, a self-update and a removal, and the reproduced entries revive a
/// group that keeps decrypting.
#[test]
fn applying_every_delta_reproduces_the_state() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let ch = space();
    let mut stored_a = std::collections::BTreeMap::new();
    let mut stored_b = std::collections::BTreeMap::new();
    let (mut group_a, mut group_b) = two_member_group(&a, &b);

    let first = group_a.state_delta().expect("delta");
    assert!(first.replace, "a group never saved is written in full");
    persist(&mut group_a, &mut stored_a);
    persist(&mut group_b, &mut stored_b);
    let check = |group: &SpaceGroup, stored: &std::collections::BTreeMap<Vec<u8>, Vec<u8>>| {
        let entries: Vec<_> = stored.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        assert_eq!(group.state_entries().expect("entries"), entries);
    };
    check(&group_a, &stored_a);

    // Application messages both ways.
    for i in 0..3u8 {
        let frame = group_a.encrypt_app(&a.signer, &[i]).expect("encrypt");
        persist(&mut group_a, &mut stored_a);
        group_b.process_incoming(&frame).expect("decrypt");
        persist(&mut group_b, &mut stored_b);
        let frame = group_b.encrypt_app(&b.signer, &[i]).expect("encrypt");
        persist(&mut group_b, &mut stored_b);
        group_a.process_incoming(&frame).expect("decrypt");
        persist(&mut group_a, &mut stored_a);
    }
    check(&group_a, &stored_a);
    check(&group_b, &stored_b);

    // Commits: add c, a self-update by b, then remove c.
    let pending_c = PendingMember::new(&ch);
    let kp_c = pending_c
        .publish_key_package(&c.signer, &c.cred)
        .expect("kp");
    let (commit, _welcome) = group_a.add_member(&a.signer, &kp_c).expect("add c");
    persist(&mut group_a, &mut stored_a);
    group_a.merge_pending().expect("merge");
    persist(&mut group_a, &mut stored_a);
    group_b.process_incoming(&commit).expect("apply add");
    persist(&mut group_b, &mut stored_b);
    let update = group_b.self_update(&b.signer).expect("self update");
    group_b.merge_pending().expect("merge");
    persist(&mut group_b, &mut stored_b);
    group_a.process_incoming(&update).expect("apply update");
    persist(&mut group_a, &mut stored_a);
    let remove = group_a
        .remove_devices(&a.signer, &[c.device_key()])
        .expect("remove c");
    group_a.merge_pending().expect("merge");
    persist(&mut group_a, &mut stored_a);
    group_b.process_incoming(&remove).expect("apply remove");
    persist(&mut group_b, &mut stored_b);
    check(&group_a, &stored_a);
    check(&group_b, &stored_b);

    // Revive b from its stored entries alone: it decrypts a's next message.
    let entries: Vec<_> = stored_b.into_iter().collect();
    let mut revived_b = SpaceGroup::load_state(&ch, entries).expect("revive b");
    assert!(
        revived_b.state_delta().expect("delta").is_empty(),
        "revived entries count as persisted"
    );
    let frame = group_a.encrypt_app(&a.signer, b"after").expect("encrypt");
    match revived_b.process_incoming(&frame).expect("decrypt") {
        Incoming::Application { plaintext, .. } => assert_eq!(plaintext, b"after"),
        other => panic!("expected application message, got {other:?}"),
    }
}

/// A message writes only the entries it changed: far less than the state, no
/// full rewrite. (At 2 members it is the message-secrets entry alone.)
#[test]
fn a_message_writes_a_small_delta() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, _group_b) = two_member_group(&a, &b);
    let full = group_a.state_delta().expect("delta");
    let state_bytes: usize = full.put.iter().map(|(k, v)| k.len() + v.len()).sum();
    group_a.mark_persisted(full);

    group_a.encrypt_app(&a.signer, b"hi").expect("encrypt");
    let delta = group_a.state_delta().expect("delta");
    assert!(!delta.replace);
    assert!(delta.delete.is_empty());
    assert!(!delta.put.is_empty(), "the ratchet step is persisted");
    let delta_bytes: usize = delta.put.iter().map(|(k, v)| k.len() + v.len()).sum();
    assert!(
        delta_bytes * 4 < state_bytes,
        "a message rewrote {delta_bytes} of {state_bytes} bytes"
    );
}

/// `mark_persisted` is what moves the baseline: an unmarked delta (its write
/// failed) is repeated by the next save, and `forget_persisted` makes the next
/// save a full one.
#[test]
fn unmarked_and_forgotten_saves_are_repeated() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, _group_b) = two_member_group(&a, &b);
    let full = group_a.state_delta().expect("delta");
    group_a.mark_persisted(full);

    group_a.encrypt_app(&a.signer, b"one").expect("encrypt");
    let lost = group_a.state_delta().expect("delta");
    // Not marked: the write "failed". The next delta still carries it.
    group_a.encrypt_app(&a.signer, b"two").expect("encrypt");
    let next = group_a.state_delta().expect("delta");
    let keys = |d: &StateDelta| d.put.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>();
    for key in keys(&lost) {
        assert!(keys(&next).contains(&key), "an unmarked change is re-sent");
    }
    group_a.mark_persisted(next);
    assert!(group_a.state_delta().expect("delta").is_empty());

    group_a.forget_persisted();
    let again = group_a.state_delta().expect("delta");
    assert!(again.replace, "after forget_persisted the save is full");
    assert_eq!(again.put, group_a.state_entries().expect("entries"));
}

#[test]
fn state_bundle_round_trips_and_names_the_sending_device() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    let body = vec![7u8; 100_000];
    let frame = group_a.seal_bundle(&a.signer, &body).expect("seal");
    let opened = group_b.open_bundle(&frame).expect("open");
    assert_eq!(opened.body, body);
    assert_eq!(opened.device.identity, a.identity);
    assert_eq!(opened.epoch, group_b.epoch());
    // Our own bundle is refused, and a bundle is never a signal or the reverse.
    assert!(group_a.open_bundle(&frame).is_err());
    assert!(group_b.open_signal(&frame).is_err());
    let signal = group_a.seal_signal(&a.signer, b"beat").expect("seal");
    assert!(group_b.open_bundle(&signal).is_err());
}

#[test]
fn tampered_or_oversized_state_bundle_is_rejected() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    let frame = group_a.seal_bundle(&a.signer, b"state").expect("seal");
    for i in [9, 20, frame.len() - 1] {
        let mut bad = frame.clone();
        bad[i] ^= 1;
        assert!(group_b.open_bundle(&bad).is_err(), "byte {i}");
    }
    assert!(group_a
        .seal_bundle(&a.signer, &vec![0u8; crate::MAX_BUNDLE_BODY + 1])
        .is_err());
}

#[test]
fn a_member_cannot_forge_another_members_state_bundle() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    let (group_a, mut group_b, mut group_c) = three_member_group(&a, &b, &c);
    let frame = group_c.seal_bundle(&c.signer, b"i am a").expect("seal");
    // Re-encrypt C's plaintext under the bundle key claiming A's leaf.
    let key = group_c
        .export_secret(crate::BUNDLE_EXPORTER_LABEL, group_c.group_id(), 32)
        .expect("key");
    let bind = |leaf: u32| {
        let gid = group_c.group_id();
        let mut v = b"harmony-bundle-aad:v1".to_vec();
        v.extend_from_slice(&(gid.len() as u64).to_be_bytes());
        v.extend_from_slice(gid);
        v.extend_from_slice(&frame[..8]);
        v.extend_from_slice(&leaf.to_be_bytes());
        v
    };
    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    let nonce = XNonce::from_slice(&frame[12..36]);
    let plain = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &frame[36..],
                aad: &bind(group_c.own_leaf_index()),
            },
        )
        .expect("decrypt");
    let a_leaf = group_a.own_leaf_index();
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plain,
                aad: &bind(a_leaf),
            },
        )
        .expect("encrypt");
    let mut forged = frame[..8].to_vec();
    forged.extend_from_slice(&a_leaf.to_be_bytes());
    forged.extend_from_slice(&frame[12..36]);
    forged.extend_from_slice(&ct);
    assert!(group_b.open_bundle(&forged).is_err());
    assert_eq!(
        group_b.open_bundle(&frame).expect("open").device.identity,
        c.identity
    );
}

/// The roster is cached per epoch: reading it while a commit is staged or after
/// one is discarded still shows the current members, and merging a commit (or
/// applying a foreign one) shows the new roster at once.
#[test]
fn the_cached_roster_follows_every_epoch_change() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    let ab = {
        let mut m = vec![a.identity.clone(), b.identity.clone()];
        m.sort();
        m
    };
    assert_eq!(group_a.members(), ab);
    assert_eq!(group_b.members(), ab);

    // Staging (then discarding) an add leaves the roster as it was.
    let pending = PendingMember::new(&space());
    let kp = pending.publish_key_package(&c.signer, &c.cred).unwrap();
    group_a.add_member(&a.signer, &kp).unwrap();
    assert_eq!(group_a.members(), ab);
    group_a.discard_pending_commit().unwrap();
    assert_eq!(group_a.members(), ab);
    assert!(!group_a.has_device(&c.device_key()));

    // Merging it, or applying it as a foreign commit, shows the new member.
    let (commit, _welcome) = group_a.add_member(&a.signer, &kp).unwrap();
    group_a.merge_pending().unwrap();
    group_b.process_incoming(&commit).unwrap();
    for group in [&group_a, &group_b] {
        assert!(group.is_member(&c.identity));
        assert!(group.has_device(&c.device_key()));
        assert_eq!(group.devices().len(), 3);
    }

    // A removal shrinks it again, for the committer and the receiver alike.
    let commit = group_a.remove_member(&a.signer, &c.identity).unwrap();
    group_a.merge_pending().unwrap();
    group_b.process_incoming(&commit).unwrap();
    assert_eq!(group_a.members(), ab);
    assert_eq!(group_b.members(), ab);

    // A reloaded group starts with no cache and reads the same roster.
    let reloaded = SpaceGroup::load_state(&space(), group_a.state_entries().unwrap()).unwrap();
    assert_eq!(reloaded.members(), ab);
}

/// The verified-credential cache follows the roster: once a member is removed,
/// the next roster read drops its credential, so churn does not grow memory.
#[test]
fn the_verified_cache_forgets_removed_members() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    let pending = PendingMember::new(&space());
    let kp = pending.publish_key_package(&c.signer, &c.cred).unwrap();
    let (commit, _welcome) = group_a.add_member(&a.signer, &kp).unwrap();
    group_a.merge_pending().unwrap();
    group_b.process_incoming(&commit).unwrap();
    assert_eq!(group_a.devices().len(), 3);
    assert_eq!(group_a.verified_cache_len(), 3);

    let commit = group_a.remove_member(&a.signer, &c.identity).unwrap();
    group_a.merge_pending().unwrap();
    group_b.process_incoming(&commit).unwrap();
    for group in [&group_a, &group_b] {
        assert_eq!(group.devices().len(), 2);
        assert_eq!(group.verified_cache_len(), 2);
    }
}

// === Hybrid signatures in MLS (DEFERRED.md #107) ===

#[test]
fn every_leaf_signature_key_is_a_hybrid_key() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (group_a, _group_b) = two_member_group(&a, &b);
    for (_, device) in group_a.devices() {
        assert_eq!(
            device.device_key.as_bytes().len(),
            harmony_core_types::SIGNATURE_KEY_LEN
        );
    }
    // An application message carries a full hybrid signature (2 484 B) inside
    // its ciphertext, so even a 1-byte message is larger than that.
    let mut group_a = group_a;
    let frame = group_a.encrypt_app(&a.signer, b"x").expect("encrypt");
    assert!(
        frame.len() > harmony_core_types::SIGNATURE_LEN,
        "{}",
        frame.len()
    );
}

#[test]
fn the_provider_accepts_only_full_hybrid_signatures() {
    use openmls::prelude::OpenMlsCrypto;
    let crypto = HybridCrypto::default();
    let key = SigningKey::from_seed(&[3u8; 32]);
    let sig = key.sign(b"payload").expect("sign");
    let pk = key.public().as_bytes();
    crypto
        .verify_signature(SignatureScheme::MLDSA44, b"payload", pk, &sig)
        .expect("a hybrid signature verifies under the suite scheme");
    // Any other scheme is refused outright, whatever the bytes.
    for other in [SignatureScheme::ED25519, SignatureScheme::MLDSA65] {
        assert!(crypto
            .verify_signature(other, b"payload", pk, &sig)
            .is_err());
    }
    // A broken ML-DSA half with a valid Ed25519 half fails (and vice versa):
    // a forger who can only break one of the two gets nowhere.
    let ed_len = harmony_core_types::ED25519_SIGNATURE_LEN;
    let mut ml_broken = sig.clone();
    ml_broken[ed_len + 10] ^= 1;
    let mut ed_broken = sig.clone();
    ed_broken[0] ^= 1;
    for bad in [&ml_broken, &ed_broken] {
        assert!(crypto
            .verify_signature(SignatureScheme::MLDSA44, b"payload", pk, bad)
            .is_err());
    }
    // A stock ML-DSA-44 key pair (what a standard client would present) is not a
    // harmony key: wrong length, refused.
    let ml_only = &pk[harmony_core_types::ED25519_PUBLIC_KEY_LEN..];
    assert!(crypto
        .verify_signature(
            SignatureScheme::MLDSA44,
            b"payload",
            ml_only,
            &sig[ed_len..]
        )
        .is_err());
    // The provider never signs or mints keys itself.
    assert!(crypto.signature_key_gen(SignatureScheme::MLDSA44).is_err());
    assert!(crypto
        .sign(SignatureScheme::MLDSA44, b"payload", &[0u8; 32])
        .is_err());
}

#[test]
fn the_space_context_travels_in_the_welcome_and_changes_by_commit() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    // The founder's context reached the joiner inside its Welcome.
    assert_eq!(group_a.space_context(), Some(&b"ctx"[..]));
    assert_eq!(group_b.space_context(), Some(&b"ctx"[..]));

    // A context change is a pending commit, applied by merge on the committer and
    // by processing on everyone else.
    let commit = group_a
        .update_space_context(&a.signer, b"ctx-2")
        .expect("stage context");
    assert!(group_a.has_pending_commit());
    assert_eq!(
        group_a.space_context(),
        Some(&b"ctx"[..]),
        "not before merge"
    );
    group_a.merge_pending().expect("merge");
    group_b.process_incoming(&commit).expect("b applies");
    assert_eq!(group_a.space_context(), Some(&b"ctx-2"[..]));
    assert_eq!(group_b.space_context(), Some(&b"ctx-2"[..]));
    assert_eq!(group_a.epoch(), group_b.epoch());
}

#[test]
fn an_add_can_carry_a_context_change_atomically() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    let pending_c = PendingMember::new(&space());
    let kp_c = pending_c
        .publish_key_package(&c.signer, &c.cred)
        .expect("kp");
    let (commit, welcome) = group_a
        .add_member_with_context(&a.signer, &kp_c, Some(b"ctx-uses-1"))
        .expect("add with context");
    group_a.merge_pending().expect("merge");
    group_b.process_incoming(&commit).expect("b applies");
    let group_c = pending_c.join_from_welcome(&welcome).expect("c joins");
    for g in [&group_a, &group_b, &group_c] {
        assert_eq!(g.space_context(), Some(&b"ctx-uses-1"[..]));
        assert_eq!(g.group_size(), 3);
    }
}

#[test]
fn a_context_change_the_guard_refuses_is_never_merged() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    group_b.set_context_guard(|change| {
        let new = change.new_context;
        if new == Some(&b"forbidden"[..]) {
            Err("no".into())
        } else {
            Ok(())
        }
    });
    let epoch = group_b.epoch();
    let commit = group_a
        .update_space_context(&a.signer, b"forbidden")
        .expect("stage");
    assert!(matches!(
        group_b.process_incoming(&commit),
        Err(CryptoError::ContextRefused(_))
    ));
    assert_eq!(group_b.epoch(), epoch, "not merged");
    assert_eq!(group_b.space_context(), Some(&b"ctx"[..]));
}

#[test]
fn a_refused_competitor_never_enters_the_tie_break() {
    // B has a valid commit in flight; A races a commit B's guard refuses. B must
    // reject A's commit outright (not hand it to the resolver as a Conflict, where
    // a lower hash would make B discard its own valid commit and then fail to apply
    // the refused one), and keep its own pending commit.
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    group_b.set_context_guard(|change| {
        let new = change.new_context;
        if new == Some(&b"forbidden"[..]) {
            Err("no".into())
        } else {
            Ok(())
        }
    });
    let epoch = group_b.epoch();
    let _own = group_b
        .update_space_context(&b.signer, b"ctx-b")
        .expect("b stages");
    let refused = group_a
        .update_space_context(&a.signer, b"forbidden")
        .expect("a stages");
    assert!(matches!(
        group_b.process_incoming(&refused),
        Err(CryptoError::ContextRefused(_))
    ));
    assert!(group_b.has_pending_commit(), "b's own commit survives");
    assert_eq!(group_b.epoch(), epoch);
    group_b.merge_pending().expect("b merges its own commit");
    assert_eq!(group_b.space_context(), Some(&b"ctx-b"[..]));
}

/// The guard is told whom a foreign commit adds (and whether the account is new)
/// and whose leaf it removes, and a refusal keeps the commit from merging.
#[test]
fn the_guard_sees_adds_and_removes_and_can_refuse_them() {
    // The guard is a plain `fn`, so the account it should see is kept here (only
    // this test uses it).
    static NEWCOMER: std::sync::Mutex<Option<IdentityId>> = std::sync::Mutex::new(None);
    fn newcomer() -> IdentityId {
        NEWCOMER
            .lock()
            .expect("lock")
            .clone()
            .expect("set by the test")
    }
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    *NEWCOMER.lock().expect("lock") = Some(c.identity.clone());
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    let pending_c = PendingMember::new(&space());
    let kp_c = pending_c
        .publish_key_package(&c.signer, &c.cred)
        .expect("kp");

    // Refuse a commit that adds a NEW account.
    group_b.set_context_guard(|change| {
        if change.added.iter().any(|leaf| !leaf.already_member) {
            Err("no newcomers".into())
        } else {
            Ok(())
        }
    });
    let epoch = group_b.epoch();
    let (add, _welcome) = group_a.add_member(&a.signer, &kp_c).expect("add c");
    assert!(matches!(
        group_b.process_incoming(&add),
        Err(CryptoError::ContextRefused(_))
    ));
    assert_eq!(group_b.epoch(), epoch, "the add was not merged");
    assert_eq!(group_b.group_size(), 2);

    // Let the add through, checking what the guard is shown.
    group_b.set_context_guard(|change| {
        let expected = [AddedLeaf {
            account: newcomer(),
            already_member: false,
        }];
        if change.added == expected && change.removed.is_empty() {
            Ok(())
        } else {
            Err(format!("unexpected change: {change:?}"))
        }
    });
    group_b.process_incoming(&add).expect("b applies the add");
    group_a.merge_pending().expect("a merges");
    assert_eq!(group_b.group_size(), 3);

    // Refuse a commit that removes C's leaf.
    group_b.set_context_guard(|change| {
        if change.removed == [newcomer()] && change.added.is_empty() {
            Err("c stays".into())
        } else {
            Ok(())
        }
    });
    let epoch = group_b.epoch();
    let remove = group_a
        .remove_member(&a.signer, &c.identity)
        .expect("remove c");
    assert!(matches!(
        group_b.process_incoming(&remove),
        Err(CryptoError::ContextRefused(_))
    ));
    assert_eq!(group_b.epoch(), epoch, "the removal was not merged");
    assert_eq!(group_b.group_size(), 3);
}

#[test]
fn newcomer_secret_opens_only_in_the_same_group_and_epoch() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let (mut group_a, group_b) = two_member_group(&a, &b);
    let secret = [9u8; 32];
    let sealed = group_a.seal_newcomer_secret(&secret).expect("seal");
    assert_eq!(sealed.len(), crate::NEWCOMER_SEALED_LEN);
    assert_eq!(
        *group_b.open_newcomer_secret(&sealed).expect("open"),
        secret
    );
    // Any flipped byte, a wrong length, or another group refuses it.
    for i in [0, 9, 40, sealed.len() - 1] {
        let mut bad = sealed.clone();
        bad[i] ^= 1;
        assert!(group_b.open_newcomer_secret(&bad).is_err(), "byte {i}");
    }
    assert!(group_b.open_newcomer_secret(&sealed[1..]).is_err());
    let (_, other_b, _) = three_member_group(&a, &b, &c);
    assert!(other_b.open_newcomer_secret(&sealed).is_err());
    // A later epoch can no longer open it (the key is per epoch).
    group_a.self_update(&a.signer).expect("stage");
    group_a.merge_pending().expect("merge");
    assert!(matches!(
        group_a.open_newcomer_secret(&sealed),
        Err(CryptoError::SignalEpochUnknown(_))
    ));
    // It is not a state bundle or a signal either.
    let mut group_b = group_b;
    assert!(group_b.open_bundle(&sealed).is_err());
    assert!(group_b.open_signal(&sealed).is_err());
}

/// RFC 9420 §5.3.1: when a commit's update path REPLACES a member's credential,
/// the application must check that the new credential is a valid successor of
/// the old one. Harmony never changes a leaf's account, so a member must not be
/// able to turn its leaf into ANOTHER account's leaf: that would seat an account
/// no add ever admitted (no invite, approval or Admit members), past the guard.
#[test]
fn a_commit_cannot_move_a_leaf_to_another_account() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    // C is a second account the same person controls; it was never admitted.
    let c = Peer::new(3);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    // Let A's guard allow everything, as the engine's would for a commit that
    // adds, removes and changes nothing it is shown.
    group_a.set_context_guard(|_| Ok(()));
    let epoch = group_a.epoch();

    let commit = group_b
        .credential_swap_commit_for_test(&b.signer, &c.signer, &c.cred)
        .expect("b stages a credential swap");

    assert!(
        matches!(
            group_a.process_incoming(&commit),
            Err(CryptoError::LeafIdentityMismatch)
        ),
        "a leaf must keep its account"
    );
    assert_eq!(group_a.epoch(), epoch, "not merged");
    assert!(!group_a.is_member(&c.identity));
}

// === Direct seal (docs/direct-messages.md) ===

fn opened_payload(group: &SpaceGroup, seal: &[u8]) -> Vec<u8> {
    group.open_direct(seal).expect("opens").payload
}

#[test]
fn direct_seal_opens_for_a_joiner_and_for_a_committer() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (group_a, group_b) = two_member_group(&a, &b);

    // B joined from a Welcome and never committed: its key is its KeyPackage's.
    let seal = group_a
        .seal_direct(&a.signer, &[b.device_key()], b"hello b")
        .expect("a seals");
    let opened = group_b.open_direct(&seal).expect("b opens");
    assert_eq!(opened.payload, b"hello b");
    assert_eq!(opened.sender.identity, a.identity);
    assert_eq!(opened.sender.device_key, a.device_key());

    // A created the group and committed the add with an UpdatePath.
    let seal = group_b
        .seal_direct(&b.signer, &[a.device_key()], b"hello a")
        .expect("b seals");
    assert_eq!(opened_payload(&group_a, &seal), b"hello a");
}

#[test]
fn direct_seal_survives_other_members_commits_and_a_reload() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let (group_a, group_b, group_c) = three_member_group(&a, &b, &c);

    // B's leaf key is unchanged by A's second commit; B is now two epochs on.
    let seal = group_c
        .seal_direct(&c.signer, &[a.device_key(), b.device_key()], b"to both")
        .expect("c seals");
    assert_eq!(opened_payload(&group_a, &seal), b"to both");
    assert_eq!(opened_payload(&group_b, &seal), b"to both");

    // A persisted and revived group still holds its leaf's private key.
    let entries = group_b.state_entries().expect("entries");
    let revived_b = SpaceGroup::load_state(&space(), entries).expect("revive b");
    assert_eq!(opened_payload(&revived_b, &seal), b"to both");
}

#[test]
fn direct_seal_to_a_replaced_leaf_key_is_not_for_us_and_a_reseal_works() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    let old = group_a
        .seal_direct(&a.signer, &[b.device_key()], b"before")
        .expect("seal");

    // B commits an update: its leaf gets a fresh key pair.
    let commit = group_b.self_update(&b.signer).expect("update");
    group_b.merge_pending().expect("merge");
    group_a.process_incoming(&commit).expect("a applies");

    assert!(matches!(
        group_b.open_direct(&old),
        Err(CryptoError::DirectNotForUs)
    ));
    let fresh = group_a
        .seal_direct(&a.signer, &[b.device_key()], b"after")
        .expect("reseal");
    assert_eq!(opened_payload(&group_b, &fresh), b"after");
}

#[test]
fn direct_seal_for_someone_else_is_not_for_us() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let (group_a, _group_b, group_c) = three_member_group(&a, &b, &c);
    let seal = group_a
        .seal_direct(&a.signer, &[b.device_key()], b"only b")
        .expect("seal");
    assert!(matches!(
        group_c.open_direct(&seal),
        Err(CryptoError::DirectNotForUs)
    ));
}

#[test]
fn direct_seal_rejects_tampering_and_forbidden_senders() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let (mut group_a, mut group_b, group_c) = three_member_group(&a, &b, &c);

    // Our own device cannot be a recipient.
    assert!(group_a
        .seal_direct(&a.signer, &[a.device_key()], b"me")
        .is_err());
    // A recipient must have a leaf here.
    let stranger = Peer::new(9);
    assert!(group_a
        .seal_direct(&a.signer, &[stranger.device_key()], b"x")
        .is_err());

    // Any flipped byte fails (a wrap, the nonce, the body, the epoch).
    let seal = group_a
        .seal_direct(&a.signer, &[b.device_key()], b"intact")
        .expect("seal");
    for i in [5, 20, seal.len() - 30, seal.len() - 1] {
        let mut bad = seal.clone();
        bad[i] ^= 1;
        assert!(group_b.open_direct(&bad).is_err(), "byte {i} flipped");
    }

    // A seal from a device that has since been removed is refused.
    let from_c = group_c
        .seal_direct(&c.signer, &[b.device_key()], b"from c")
        .expect("c seals");
    let commit = group_a
        .remove_member(&a.signer, &c.identity)
        .expect("remove c");
    group_a.merge_pending().expect("merge");
    group_b.process_incoming(&commit).expect("b applies");
    assert!(matches!(
        group_b.open_direct(&from_c),
        Err(CryptoError::DirectRejected(_))
    ));
}

#[test]
fn direct_seal_names_no_recipient_and_signs_the_recipient_list() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let (group_a, group_b, _group_c) = three_member_group(&a, &b, &c);
    let seal = group_a
        .seal_direct(&a.signer, &[b.device_key()], b"payload")
        .expect("seal");
    // No device key or leaf index of the recipient appears in the clear.
    let needle = b.device_key();
    assert!(!seal.windows(16).any(|w| w == &needle.as_bytes()[..16]));
    // A different epoch field breaks the binding (it is signed and in the AAD).
    let mut bad = seal.clone();
    bad[4 + 7] ^= 1;
    assert!(group_b.open_direct(&bad).is_err());
}

#[test]
fn carrier_key_is_shared_by_members_and_keeps_the_previous_epoch() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    let (epoch, key_a) = group_a.carrier_key().expect("a key");
    let (epoch_b, key_b) = group_b.carrier_key().expect("b key");
    assert_eq!(epoch, epoch_b);
    assert_eq!(*key_a, *key_b);

    // B commits: the key changes, and the previous epoch's is still known.
    let commit = group_b.self_update(&b.signer).expect("update");
    group_b.merge_pending().expect("merge");
    group_a.process_incoming(&commit).expect("a applies");
    let (next, fresh) = group_a.carrier_key().expect("fresh");
    assert_eq!(next, epoch + 1);
    assert_ne!(*fresh, *key_a);
    let old = group_a
        .carrier_key_at(epoch)
        .expect("lookup")
        .expect("kept");
    assert_eq!(*old, *key_a);
    assert!(group_a.carrier_key_at(epoch + 5).expect("lookup").is_none());
    // The carrier key differs from the signal key's label: distinct secrets.
    assert_ne!(CARRIER_EXPORTER_LABEL, crate::SIGNAL_EXPORTER_LABEL);
}

#[test]
fn carried_bodies_open_only_under_their_key_and_aad() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (group_a, _group_b) = two_member_group(&a, &b);
    let key = [7u8; 32];
    let one = group_a
        .seal_carried_body(&key, b"aad", b"hello")
        .expect("seal");
    let two = group_a
        .seal_carried_body(&key, b"aad", b"hello")
        .expect("seal");
    assert_ne!(one, two, "a fresh nonce each time");
    assert_eq!(
        open_carried_body(&key, b"aad", &one)
            .expect("open")
            .as_slice(),
        b"hello"
    );
    assert!(open_carried_body(&[8u8; 32], b"aad", &one).is_err());
    assert!(open_carried_body(&key, b"other", &one).is_err());
    let mut bad = one.clone();
    if let Some(last) = bad.last_mut() {
        *last ^= 1;
    }
    assert!(open_carried_body(&key, b"aad", &bad).is_err());
    assert!(open_carried_body(&key, b"aad", &one[..10]).is_err());
}

// === Past-epoch keys (docs/sync-model.md D1) ===

/// An application message sent in epoch E that reaches a member only after that
/// member applied the commit to E+1 still decrypts, names its sender and its
/// epoch (F3: before D1 it was lost while its sender saw it as sent).
#[test]
fn a_message_from_the_previous_epoch_still_decrypts() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    let base = group_b.epoch();
    // b sends at E; a self-update by a moves the group to E+1 before a sees it.
    let late = group_b
        .encrypt_app(&b.signer, b"sent during a commit")
        .expect("encrypt");
    let update = group_a.self_update(&a.signer).expect("update");
    group_a.merge_pending().expect("merge");
    group_b.process_incoming(&update).expect("b applies");
    assert_eq!(group_a.epoch(), base + 1);
    match group_a
        .process_incoming(&late)
        .expect("past-epoch message decrypts")
    {
        Incoming::Application {
            plaintext,
            sender,
            epoch,
            ..
        } => {
            assert_eq!(plaintext, b"sent during a commit");
            assert_eq!(sender, b.identity);
            assert_eq!(epoch, base);
        }
        other => panic!("expected application message, got {other:?}"),
    }
}

/// Only the previous epoch is kept, and only until `forget_past_epochs`.
#[test]
fn past_epoch_keys_are_bounded_and_can_be_forgotten() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (mut group_a, mut group_b) = two_member_group(&a, &b);
    let advance = |group_a: &mut SpaceGroup, group_b: &mut SpaceGroup| {
        let update = group_a.self_update(&a.signer).expect("update");
        group_a.merge_pending().expect("merge");
        group_b.process_incoming(&update).expect("b applies");
    };
    // Two epochs back: gone.
    let old = group_b
        .encrypt_app(&b.signer, b"two back")
        .expect("encrypt");
    advance(&mut group_a, &mut group_b);
    advance(&mut group_a, &mut group_b);
    assert!(matches!(
        group_a.process_incoming(&old),
        Err(CryptoError::DecryptFailed)
    ));
    // One epoch back, after forgetting: gone too.
    let late = group_b
        .encrypt_app(&b.signer, b"one back")
        .expect("encrypt");
    advance(&mut group_a, &mut group_b);
    group_a.forget_past_epochs();
    assert!(matches!(
        group_a.process_incoming(&late),
        Err(CryptoError::DecryptFailed)
    ));
}

/// A message of the previous epoch is attributed by that epoch's roster, so
/// every member reads it the same way whichever side of the commit it lands
/// on: also one from a device the commit removed (the engine drops it if the
/// account is banned). The previous context is available to judge it by.
#[test]
fn a_previous_epoch_message_is_bound_to_that_epochs_roster() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let (mut group_a, mut group_b, mut group_c) = three_member_group(&a, &b, &c);
    let base = group_b.epoch();
    let late = group_c
        .encrypt_app(&c.signer, b"just before my removal")
        .expect("encrypt");
    let remove = group_a
        .remove_devices(&a.signer, &[c.device_key()])
        .expect("remove c");
    group_a.merge_pending().expect("merge");
    group_b.process_incoming(&remove).expect("b applies");
    let (epoch, context) = group_b.previous_space_context().expect("previous kept");
    assert_eq!(epoch, base);
    assert_eq!(context, Some(&b"ctx"[..]));
    match group_b.process_incoming(&late).expect("decrypts") {
        Incoming::Application { sender, epoch, .. } => {
            assert_eq!(sender, c.identity);
            assert_eq!(epoch, base);
        }
        other => panic!("expected application message, got {other:?}"),
    }
}

/// The previous epoch is kept in memory only: a message right after a commit
/// writes no more than one long after it (keeping it in OpenMLS's own store
/// would add every leaf of that epoch, ~38 KB each, to every message's write).
#[test]
fn keeping_the_previous_epoch_costs_no_disk_writes() {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let c = Peer::new(3);
    let (mut group_a, mut group_b, _group_c) = three_member_group(&a, &b, &c);
    let full = group_a.state_delta().expect("delta");
    group_a.mark_persisted(full);
    let update = group_b.self_update(&b.signer).expect("update");
    group_b.merge_pending().expect("merge");
    group_a.process_incoming(&update).expect("apply");
    assert!(group_a.holds_past_epoch());
    let delta = group_a.state_delta().expect("delta");
    group_a.mark_persisted(delta);
    let size = |group: &mut SpaceGroup| {
        group.encrypt_app(&a.signer, b"hi").expect("encrypt");
        let delta = group.state_delta().expect("delta");
        let bytes: usize = delta.put.iter().map(|(k, v)| k.len() + v.len()).sum();
        group.mark_persisted(delta);
        bytes
    };
    let with_past = size(&mut group_a);
    group_a.forget_past_epochs();
    assert!(!group_a.holds_past_epoch());
    let without = size(&mut group_a);
    assert!(with_past <= without + 64, "{with_past} vs {without}");
}
