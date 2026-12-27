//! Deterministic persistence tests. No network.
//!
//! The message-log tests run against both the in-memory fake and the redb
//! backend (with a reopen-from-disk check). The group-state test is a real
//! restart round-trip driven through `harmony-crypto`: it persists actual MLS
//! provider state as per-entry deltas, drops every in-memory object, reopens the
//! store, and proves a member can still decrypt a message sent before the
//! "restart".

use super::*;
use harmony_core_types::{
    AvatarMime, AvatarRef, CallEvent, ChannelChange, ChannelId, Content, EmojiRef, IdentityId,
    Message, MessageId, Post, ProfileRecord, Reaction, ReactionOp, SendTime, SpaceId,
};

fn space() -> SpaceId {
    SpaceId::from_label("general")
}

/// Build a message with explicit logical timestamp and id; the id is what makes
/// the total order deterministic when logical timestamps tie.
fn msg(space: &SpaceId, author: u8, logical: u64, id: [u8; 32]) -> Message {
    Message {
        id: MessageId(id),
        space: space.clone(),
        author: IdentityId([author; 32]),
        time: SendTime {
            logical,
            wall_clock_ms: 0,
        },
        content: Content::Post(Post::text(format!("logical={logical}"))),
        lifetime_ms: None,
    }
}

fn ids(history: &[Message]) -> Vec<[u8; 32]> {
    history.iter().map(|m| m.id.0).collect()
}

/// A group state of one entry, `b"state" -> value`: a stand-in for real MLS
/// state in tests that only care which value was stored.
fn one_entry(value: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    vec![(b"state".to_vec(), value.to_vec())]
}

/// A full (replacing) group-state write of `put`.
fn full(put: &[(Vec<u8>, Vec<u8>)]) -> GroupStateWrite<'_> {
    GroupStateWrite {
        replace: true,
        put,
        delete: &[],
    }
}

/// Open a fresh redb store in a temp dir.
fn temp_store() -> (tempfile::TempDir, RedbStore) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = RedbStore::open(dir.path().join("store.redb")).expect("open store");
    (dir, store)
}

// 1. Out-of-order append -> history() returns the total order; reopen -> same.
#[test]
fn history_is_totally_ordered_and_survives_reopen() {
    let ch = space();
    // Append in a deliberately scrambled order.
    let appended = vec![
        msg(&ch, 1, 5, [5; 32]),
        msg(&ch, 1, 1, [1; 32]),
        msg(&ch, 1, 3, [3; 32]),
        msg(&ch, 1, 2, [2; 32]),
        msg(&ch, 1, 4, [4; 32]),
    ];
    let expected = vec![[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]];

    // In-memory fake.
    let mut mem = MemoryStore::new();
    for m in &appended {
        mem.append(m.clone()).expect("mem append");
    }
    assert_eq!(ids(&mem.history(&ch).expect("mem history")), expected);

    // redb, then reopen from disk.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    {
        let mut store = RedbStore::open(&path).expect("open");
        for m in &appended {
            store.append(m.clone()).expect("append");
        }
        assert_eq!(ids(&store.history(&ch).expect("history")), expected);
    }
    let reopened = RedbStore::open(&path).expect("reopen");
    assert_eq!(
        ids(&reopened.history(&ch).expect("history after reopen")),
        expected,
        "total order must survive restart"
    );
}

// 2. Idempotency: appending the same MessageId twice -> one entry, no error.
#[test]
fn append_is_idempotent_by_message_id() {
    let ch = space();
    let m = msg(&ch, 1, 7, [42; 32]);

    let mut mem = MemoryStore::new();
    mem.append(m.clone()).expect("first");
    mem.append(m.clone()).expect("redeliver");
    assert_eq!(mem.history(&ch).expect("history").len(), 1);

    let (_dir, mut store) = temp_store();
    store.append(m.clone()).expect("first");
    store.append(m.clone()).expect("redeliver");
    assert_eq!(store.history(&ch).expect("history").len(), 1);
}

// 3. Equal logical timestamps from two authors -> deterministic order by id.
#[test]
fn equal_logical_timestamps_break_ties_by_message_id() {
    let ch = space();
    let lower = msg(&ch, 1, 9, [0x10; 32]);
    let higher = msg(&ch, 2, 9, [0x20; 32]);

    // Append in both orders across the two backends; the result is identical and
    // sorted by MessageId, never by insertion order.
    for (first, second) in [(&lower, &higher), (&higher, &lower)] {
        let mut mem = MemoryStore::new();
        mem.append(first.clone()).expect("a");
        mem.append(second.clone()).expect("b");
        assert_eq!(
            ids(&mem.history(&ch).expect("history")),
            vec![[0x10; 32], [0x20; 32]]
        );

        let (_dir, mut store) = temp_store();
        store.append(first.clone()).expect("a");
        store.append(second.clone()).expect("b");
        assert_eq!(
            ids(&store.history(&ch).expect("history")),
            vec![[0x10; 32], [0x20; 32]]
        );
    }
}

// History is scoped to one space.
#[test]
fn history_is_scoped_per_space() {
    let general = SpaceId::from_label("general");
    let random = SpaceId::from_label("random");

    let (_dir, mut store) = temp_store();
    store
        .append(msg(&general, 1, 1, [1; 32]))
        .expect("append general");
    store
        .append(msg(&random, 1, 1, [2; 32]))
        .expect("append random");

    assert_eq!(
        ids(&store.history(&general).expect("general")),
        vec![[1; 32]]
    );
    assert_eq!(ids(&store.history(&random).expect("random")), vec![[2; 32]]);
    assert!(store
        .history(&SpaceId::from_label("empty"))
        .expect("empty")
        .is_empty());
}

// 4. RESTART ROUND-TRIP through harmony-crypto: B decrypts (after a simulated
//    restart) a message A encrypted before the restart.
#[test]
fn group_state_restart_roundtrip_b_still_decrypts() {
    use harmony_crypto::{
        signer_from_device, DeviceSigner, Incoming, PendingMember, SpaceGroup, StateDelta,
    };

    let ch = space();
    let a_signer = signer_from_device(&[101u8; 32]);
    let b_signer = signer_from_device(&[102u8; 32]);
    // Identity v2: each member is one device of an account; the credential is
    // the account log plus a root-signed cert for the signer's key.
    let device = |seed: u8, signer: &DeviceSigner| {
        use harmony_account::harmony_sig::SigningKey;
        let root = SigningKey::from_seed(&[seed; 32]);
        let log = harmony_account::AccountLog::create(&root, [0u8; 32]).expect("log");
        let key = signer.public().clone();
        let cert = harmony_account::DeviceCert::issue(&log, &root, key, 0, "test").expect("cert");
        harmony_crypto::DeviceCredential { log, cert }
    };
    let a_id = device(1, &a_signer);
    let b_id = device(2, &b_signer);

    // A creates the space and adds B.
    let mut group_a = SpaceGroup::create(&ch, &a_signer, &a_id, b"ctx").expect("create");
    let pending_b = PendingMember::new(&ch);
    let kp_b = pending_b
        .publish_key_package(&b_signer, &b_id)
        .expect("publish kp");
    let (_commit, welcome) = group_a.add_member(&a_signer, &kp_b).expect("add b");
    // add_member now stages a pending commit; the committer applies it
    // explicitly before encrypting at the new epoch.
    group_a.merge_pending().expect("a merges the add");
    let mut group_b = pending_b.join_from_welcome(&welcome).expect("b joins");

    // Persist B the way the engine does: the changed entries, then mark them.
    let persist = |store: &mut RedbStore, group: &mut SpaceGroup| -> StateDelta {
        let delta = group.state_delta().expect("delta");
        store
            .save_state(
                &ch,
                GroupStateWrite {
                    replace: delta.replace,
                    put: &delta.put,
                    delete: &delta.delete,
                },
                None,
            )
            .expect("persist");
        group.mark_persisted(delta.clone());
        delta
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    let frame = {
        let mut store = RedbStore::open(&path).expect("open");
        assert!(
            persist(&mut store, &mut group_b).replace,
            "first save is full"
        );

        // A message B receives changes a few entries; only those are written.
        let first = group_a.encrypt_app(&a_signer, b"first").expect("encrypt");
        group_b.process_incoming(&first).expect("b decrypts first");
        let delta = persist(&mut store, &mut group_b);
        assert!(!delta.replace && !delta.put.is_empty());
        assert!(delta.put.len() < group_b.state_entries().expect("entries").len());

        // A encrypts a message *before* the restart.
        group_a
            .encrypt_app(&a_signer, b"before the restart")
            .expect("encrypt")
    };
    let b_entries = group_b.state_entries().expect("entries");

    // SIMULATE RESTART: drop every in-memory crypto/provider object and the store
    // handle. Only the bytes on disk and `frame` survive.
    drop(group_a);
    drop(group_b);

    // Reopen the store and revive B's group from persisted bytes alone: the full
    // write plus the delta reproduce B's state exactly.
    let reopened = RedbStore::open(&path).expect("reopen");
    let stored = reopened.load_state(&ch).expect("load b state");
    assert_eq!(stored, b_entries);
    let mut revived_b = SpaceGroup::load_state(&ch, stored).expect("revive b");

    // B, reconstructed purely from disk, still decrypts A's pre-restart message.
    match revived_b.process_incoming(&frame).expect("b processes") {
        Incoming::Application { plaintext, .. } => assert_eq!(plaintext, b"before the restart"),
        other => panic!("expected application message, got {other:?}"),
    }

    // And the space is discoverable via the store index.
    assert_eq!(reopened.list_spaces().expect("list"), vec![ch]);
}

/// Build a profile record at a given version. The signature bytes are arbitrary
/// here — the store does NOT verify signatures (the engine does); it only does
/// LWW-by-version durable storage.
fn profile(identity: u8, version: u64, name: &str) -> ProfileRecord {
    ProfileRecord {
        identity: IdentityId([identity; 32]),
        device_key: harmony_core_types::SignatureKey::from_array(
            &[identity; harmony_core_types::SIGNATURE_KEY_LEN],
        ),
        version,
        display_name: name.to_string(),
        color: "#abcdef".to_string(),
        status: String::new(),
        updated_ms: version * 10,
        // An AvatarRef carries (hash, size, mime) but never bytes; the store
        // persists the ref opaquely as part of the record. Including one here
        // proves the new field round-trips through redb across a restart.
        avatar: Some(AvatarRef {
            hash: [identity; 32],
            size: version as u32,
            mime: AvatarMime::Webp,
        }),
        signature: vec![identity; harmony_core_types::SIGNATURE_LEN],
    }
}

// 6. Profiles: upsert is last-writer-wins by version, get/list read back, and
//    the cache survives a reopen-from-disk (the persistence the engine relies on).
#[test]
fn profiles_are_lww_by_version_and_survive_reopen() {
    let id = IdentityId([7; 32]);

    // In-memory fake: newer wins, older/equal is ignored.
    let mut mem = MemoryStore::new();
    mem.upsert_profile(profile(7, 2, "v2")).expect("v2");
    mem.upsert_profile(profile(7, 1, "v1-stale")).expect("v1");
    assert_eq!(
        mem.get_profile(&id).expect("get").map(|p| p.display_name),
        Some("v2".to_string()),
        "a stale (lower version) record must not overwrite"
    );
    mem.upsert_profile(profile(7, 3, "v3")).expect("v3");
    assert_eq!(
        mem.get_profile(&id).expect("get").map(|p| p.display_name),
        Some("v3".to_string()),
        "a newer record wins"
    );

    // redb, then reopen from disk: the cache (and LWW) persists.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    {
        let mut store = RedbStore::open(&path).expect("open");
        store.upsert_profile(profile(7, 2, "v2")).expect("v2");
        store
            .upsert_profile(profile(7, 1, "v1-stale"))
            .expect("v1 stale");
        store.upsert_profile(profile(9, 5, "other")).expect("other");
        let got = store.get_profile(&id).expect("get").expect("present");
        assert_eq!(got.display_name, "v2");
        assert_eq!(got.version, 2);
    }
    let reopened = RedbStore::open(&path).expect("reopen");
    let got = reopened.get_profile(&id).expect("get").expect("present");
    assert_eq!(got.display_name, "v2", "profile cache survives restart");
    assert_eq!(got.version, 2, "last-writer-wins version survives restart");
    assert_eq!(
        got.avatar,
        Some(AvatarRef {
            hash: [7; 32],
            size: 2,
            mime: AvatarMime::Webp,
        }),
        "the AvatarRef round-trips through redb across a restart"
    );
    let mut all = reopened.list_profiles().expect("list");
    all.sort_by_key(|p| p.identity.0);
    assert_eq!(all.len(), 2, "both identities' profiles are listed");
    assert_eq!(all[0].identity, id);
    assert_eq!(all[1].identity, IdentityId([9; 32]));

    // Unknown identity -> None, no error.
    assert!(reopened
        .get_profile(&IdentityId([255; 32]))
        .expect("get unknown")
        .is_none());
}

// 5. load_state for an unknown space -> typed NotFound, no panic.
#[test]
fn load_state_unknown_space_is_not_found() {
    let unknown = SpaceId::from_label("does-not-exist");

    let mem = MemoryStore::new();
    match mem.load_state(&unknown) {
        Err(StoreError::NotFound(ch)) => assert_eq!(ch, unknown),
        other => panic!("expected NotFound, got {other:?}"),
    }

    let (_dir, store) = temp_store();
    match store.load_state(&unknown) {
        Err(StoreError::NotFound(ch)) => assert_eq!(ch, unknown),
        other => panic!("expected NotFound, got {other:?}"),
    }
}

// 6. ChannelPeerStore: opaque per-space blob round-trips, overwrites, and an
//    absent space reads back `None` (no panic), on both backends + reopen.
#[test]
fn space_peers_roundtrip_overwrite_and_absent() {
    let ch = space();
    let other = SpaceId::from_label("random");

    // In-memory backend.
    let mut mem = MemoryStore::new();
    assert_eq!(mem.load_peers(&ch).expect("load absent"), None);
    mem.save_peers(&ch, b"peers-v1").expect("save");
    assert_eq!(
        mem.load_peers(&ch).expect("load").as_deref(),
        Some(&b"peers-v1"[..])
    );
    mem.save_peers(&ch, b"peers-v2").expect("overwrite");
    assert_eq!(
        mem.load_peers(&ch).expect("load").as_deref(),
        Some(&b"peers-v2"[..]),
        "save_peers overwrites the prior blob"
    );
    assert_eq!(mem.load_peers(&other).expect("load other"), None);

    // redb backend, persisted across a reopen.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    {
        let mut store = RedbStore::open(&path).expect("open");
        assert_eq!(store.load_peers(&ch).expect("load absent"), None);
        store.save_peers(&ch, b"on-disk").expect("save");
    }
    let reopened = RedbStore::open(&path).expect("reopen");
    assert_eq!(
        reopened.load_peers(&ch).expect("load").as_deref(),
        Some(&b"on-disk"[..]),
        "the learned-peers blob survives a restart"
    );
    assert_eq!(reopened.load_peers(&other).expect("load other"), None);
}

// 6b. ChannelTopicStore (#105): the per-space topic key round-trips,
//     overwrites, is scoped per space, deletes idempotently, and survives a
//     redb reopen; absent reads back `None`.
#[test]
fn space_topic_key_roundtrip_overwrite_delete_and_absent() {
    let ch = space();
    let other = SpaceId::from_label("random");

    let mut mem = MemoryStore::new();
    assert_eq!(mem.load_topic_key(&ch).expect("load absent"), None);
    mem.save_topic_key(&ch, &[1u8; 32]).expect("save");
    mem.save_topic_key(&ch, &[2u8; 32]).expect("overwrite");
    assert_eq!(mem.load_topic_key(&ch).expect("load"), Some([2u8; 32]));
    assert_eq!(mem.load_topic_key(&other).expect("load other"), None);
    mem.delete_topic_key(&ch).expect("delete");
    mem.delete_topic_key(&ch).expect("delete again is a no-op");
    assert_eq!(mem.load_topic_key(&ch).expect("load deleted"), None);

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    {
        let mut store = RedbStore::open(&path).expect("open");
        assert_eq!(store.load_topic_key(&ch).expect("load absent"), None);
        store.save_topic_key(&ch, &[1u8; 32]).expect("save");
        store.save_topic_key(&ch, &[3u8; 32]).expect("overwrite");
        store
            .save_topic_key(&other, &[4u8; 32])
            .expect("save other");
    }
    let mut reopened = RedbStore::open(&path).expect("reopen");
    assert_eq!(
        reopened.load_topic_key(&ch).expect("load"),
        Some([3u8; 32]),
        "the topic key survives a restart"
    );
    reopened.delete_topic_key(&ch).expect("delete");
    reopened
        .delete_topic_key(&ch)
        .expect("delete again is a no-op");
    assert_eq!(reopened.load_topic_key(&ch).expect("load deleted"), None);
    assert_eq!(
        reopened.load_topic_key(&other).expect("load other"),
        Some([4u8; 32]),
        "deleting one channel's key spares the others"
    );
}

/// The membership slots (DEFERRED.md #35 / #8): per `(slot, space)` blobs that
/// overwrite, list per slot in space order without leaking across slots, delete
/// idempotently, and survive a reopen.
fn exercise_membership<S: MembershipStore>(store: &mut S) {
    let a = SpaceId::from_label("alpha");
    let b = SpaceId::from_label("beta");
    assert_eq!(
        store
            .load_membership(MembershipSlot::Departures, &a)
            .expect("load absent"),
        None
    );
    store
        .save_membership(MembershipSlot::Departures, &b, b"b1")
        .expect("save");
    store
        .save_membership(MembershipSlot::Departures, &a, b"a1")
        .expect("save");
    store
        .save_membership(MembershipSlot::Departures, &a, b"a2")
        .expect("overwrite");
    store
        .save_membership(MembershipSlot::PendingJoin, &a, b"join")
        .expect("save other slot");
    store
        .save_membership(MembershipSlot::WelcomeMailbox, &b, b"mail")
        .expect("save third slot");
    assert_eq!(
        store
            .list_membership(MembershipSlot::Departures)
            .expect("list"),
        vec![(a.clone(), b"a2".to_vec()), (b.clone(), b"b1".to_vec())]
    );
    assert_eq!(
        store
            .list_membership(MembershipSlot::PendingJoin)
            .expect("list"),
        vec![(a.clone(), b"join".to_vec())]
    );
    store
        .delete_membership(MembershipSlot::Departures, &a)
        .expect("delete");
    store
        .delete_membership(MembershipSlot::Departures, &a)
        .expect("delete again is a no-op");
    assert_eq!(
        store
            .load_membership(MembershipSlot::Departures, &a)
            .expect("load deleted"),
        None
    );
    assert_eq!(
        store
            .load_membership(MembershipSlot::PendingJoin, &a)
            .expect("other slot kept"),
        Some(b"join".to_vec())
    );
}

#[test]
fn membership_slots_roundtrip_list_and_delete() {
    exercise_membership(&mut MemoryStore::new());
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    {
        let mut store = RedbStore::open(&path).expect("open");
        exercise_membership(&mut store);
    }
    let reopened = RedbStore::open(&path).expect("reopen");
    assert_eq!(
        reopened
            .list_membership(MembershipSlot::WelcomeMailbox)
            .expect("list after reopen"),
        vec![(SpaceId::from_label("beta"), b"mail".to_vec())],
        "membership rows survive a restart"
    );
}

// 6a. MediaCounterStore: the SFrame send-counter reservation round-trips per
//     `(space, epoch, kid)`, overwrites in place, is keyed independently across
//     epochs/kids/spaces, and an absent key reads back `None` (never an error) —
//     on both backends + a redb reopen. A legacy DB lacking the table is simulated by
//     a fresh store with no writes: load returns `None`, proving no-table => None.
#[test]
fn media_counter_roundtrip_overwrite_and_absent() {
    let ch = space();
    let other = SpaceId::from_label("random");

    // In-memory backend.
    let mut mem = MemoryStore::new();
    // Absent => None (the "no reservation yet / legacy DB" fallback signal).
    assert_eq!(mem.load_media_counter(&ch, 1, 7).expect("absent"), None);
    mem.save_media_counter(&ch, 1, 7, 1024).expect("save");
    assert_eq!(mem.load_media_counter(&ch, 1, 7).expect("load"), Some(1024));
    // Reserve-ahead overwrites the prior reservation in place.
    mem.save_media_counter(&ch, 1, 7, 2048).expect("overwrite");
    assert_eq!(
        mem.load_media_counter(&ch, 1, 7).expect("load"),
        Some(2048),
        "save_media_counter overwrites the prior reservation"
    );
    // Each (space, epoch, kid) is an independent slot.
    assert_eq!(
        mem.load_media_counter(&ch, 2, 7).expect("other epoch"),
        None
    );
    assert_eq!(mem.load_media_counter(&ch, 1, 8).expect("other kid"), None);
    assert_eq!(
        mem.load_media_counter(&other, 1, 7).expect("other channel"),
        None
    );

    // redb backend, persisted across a reopen (the restart the feature relies on).
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    {
        let mut store = RedbStore::open(&path).expect("open");
        assert_eq!(store.load_media_counter(&ch, 1, 7).expect("absent"), None);
        store.save_media_counter(&ch, 1, 7, 4096).expect("save");
        store
            .save_media_counter(&ch, 2, 7, 99)
            .expect("save other epoch");
    }
    let reopened = RedbStore::open(&path).expect("reopen");
    assert_eq!(
        reopened.load_media_counter(&ch, 1, 7).expect("load"),
        Some(4096),
        "the reservation survives a restart"
    );
    assert_eq!(
        reopened.load_media_counter(&ch, 2, 7).expect("load"),
        Some(99)
    );
    assert_eq!(
        reopened.load_media_counter(&ch, 1, 8).expect("absent kid"),
        None
    );
    assert_eq!(
        reopened
            .load_media_counter(&other, 1, 7)
            .expect("absent chan"),
        None
    );
}

/// A one-entry cursor for the relay-mark tests.
fn mark(seq: u64) -> RelayMark {
    RelayMark {
        instance: [9; 16],
        seq,
    }
}

// A space's catch-up cursor SET round-trips through redb in saved order,
// survives a reopen, is replaced wholesale by a later save, and is listed per
// space (trust-model F1: cursors are keyed by responder instance).
#[test]
fn relay_cursor_sets_round_trip_in_order_and_survive_reopen() {
    let ch = space();
    let other = SpaceId::from_label("other");
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    let first = vec![
        RelayMark {
            instance: [1; 16],
            seq: u64::MAX,
        },
        RelayMark {
            instance: [2; 16],
            seq: 0,
        },
        RelayMark {
            instance: [3; 16],
            seq: 300,
        },
    ];
    {
        let mut store = RedbStore::open(&path).expect("open");
        assert!(store.load_marks(&ch).expect("empty").is_empty());
        store.save_marks(&ch, &first).expect("save");
        store.save_marks(&other, &[mark(7)]).expect("save other");
        assert_eq!(store.load_marks(&ch).expect("load"), first);
    }
    let mut store = RedbStore::open(&path).expect("reopen");
    assert_eq!(store.load_marks(&ch).expect("reload"), first);
    // A later save REPLACES the set (it is not merged).
    store.save_marks(&ch, &[mark(5)]).expect("replace");
    assert_eq!(store.load_marks(&ch).expect("replaced"), vec![mark(5)]);
    let mut listed = store.list_marks().expect("list");
    listed.sort_by_key(|a| a.0 .0);
    assert_eq!(
        listed,
        vec![(ch.clone(), vec![mark(5)]), (other, vec![mark(7)])]
    );
    // An empty set is a valid value (distinct from "never saved" only in storage).
    store.save_marks(&ch, &[]).expect("save empty");
    assert!(store.load_marks(&ch).expect("empty set").is_empty());
}

// Leaving a space: the per-space deletes purge that space's messages, group
// state, relay mark, and peers — and leave a sibling space untouched. Verified to
// survive a reopen (it is a real on-disk delete, not just an in-memory drop).
#[test]
fn per_space_deletes_purge_one_space_and_spare_others() {
    let ch = space();
    let other = SpaceId::from_label("other");
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    {
        let mut store = RedbStore::open(&path).expect("open");
        // Populate BOTH spaces across all four per-space tables.
        for c in [&ch, &other] {
            store.append(msg(c, 1, 1, [1; 32])).expect("append a");
            store.append(msg(c, 1, 2, [2; 32])).expect("append b");
            store
                .save_state(c, full(&one_entry(b"group-state")), Some(b"pending"))
                .expect("state");
            store.save_marks(c, &[mark(42)]).expect("mark");
            store.save_peers(c, b"peers").expect("peers");
        }

        // Leave `ch`: purge everything for it.
        store.clear_space(&ch).expect("clear messages");
        store.delete_state(&ch).expect("delete state");
        store.delete_marks(&ch).expect("delete mark");
        store.delete_peers(&ch).expect("delete peers");

        assert!(store.history(&ch).expect("history").is_empty());
        assert!(matches!(
            store.load_state(&ch),
            Err(StoreError::NotFound(_))
        ));
        assert!(store.load_marks(&ch).expect("mark").is_empty());
        assert_eq!(store.load_peers(&ch).expect("peers"), None);
        assert_eq!(store.load_pending_commit(&ch).expect("pending"), None);
        // `list_spaces` no longer reports it (the durable "we left" signal).
        assert_eq!(store.list_spaces().expect("channels"), vec![other.clone()]);

        // Deletes are idempotent: a second leave of the same (now-absent) space
        // is a clean no-op, never an error.
        store.clear_space(&ch).expect("clear again");
        store.delete_state(&ch).expect("delete state again");
    }
    // The sibling space is fully intact across a reopen.
    let reopened = RedbStore::open(&path).expect("reopen");
    assert_eq!(reopened.history(&other).expect("history").len(), 2);
    assert_eq!(
        reopened.load_state(&other).expect("state"),
        one_entry(b"group-state")
    );
    assert_eq!(reopened.load_marks(&other).expect("mark"), vec![mark(42)]);
    assert_eq!(
        reopened
            .load_pending_commit(&other)
            .expect("pending")
            .as_deref(),
        Some(&b"pending"[..])
    );
    assert_eq!(
        reopened.load_peers(&other).expect("peers").as_deref(),
        Some(&b"peers"[..])
    );
    assert!(reopened.history(&ch).expect("history").is_empty());
}

// === Auto-deletion (lifetime) ===

/// A message with an explicit wall-clock stamp and auto-deletion window.
fn expiring(space: &SpaceId, id: u8, wall_ms: u64, lifetime_ms: Option<u64>) -> Message {
    Message {
        id: MessageId([id; 32]),
        space: space.clone(),
        author: IdentityId([1; 32]),
        time: SendTime {
            logical: u64::from(id),
            wall_clock_ms: wall_ms,
        },
        content: Content::Post(Post::text(format!("m{id}"))),
        lifetime_ms,
    }
}

/// `delete_expired` removes only messages past their window, returns each removed
/// `(space, id)`, and leaves live + forever messages intact. Runs on both stores.
#[test]
fn delete_expired_removes_only_past_deadline() {
    let ch = space();
    let forever = expiring(&ch, 1, 1_000, None);
    let live = expiring(&ch, 2, 1_000, Some(10_000)); // expires at 11_000
    let expired = expiring(&ch, 3, 1_000, Some(2_000)); // expires at 3_000

    let mut mem = MemoryStore::new();
    let (_dir, mut redb) = temp_store();
    for store in [&mut mem as &mut dyn MessageLog, &mut redb] {
        store.append(forever.clone()).expect("append forever");
        store.append(live.clone()).expect("append live");
        store.append(expired.clone()).expect("append expired");

        // At now=5_000 only the 2_000-lifetime message is past its deadline.
        let removed = store.delete_expired(5_000).expect("sweep");
        assert_eq!(removed, vec![(ch.clone(), MessageId([3; 32]))]);

        let remaining = ids(&store.history(&ch).expect("history"));
        assert_eq!(remaining, vec![[1; 32], [2; 32]]);

        // Idempotent: nothing else expired yet -> empty, no change.
        assert!(store.delete_expired(5_000).expect("sweep again").is_empty());

        // Later, the 10_000-lifetime message also expires; forever survives.
        let removed = store.delete_expired(20_000).expect("late sweep");
        assert_eq!(removed, vec![(ch.clone(), MessageId([2; 32]))]);
        assert_eq!(ids(&store.history(&ch).expect("history")), vec![[1; 32]]);
    }
}

// === Auto-deletion: the redb expiry INDEX (#33) ===
//
// The trait behavior is identical to the full-scan (covered above on both backends);
// these pin the redb-only secondary index: only finite-lifetime messages are indexed,
// the range bound is exclusive at `now+1`, the index drains exactly the due set and is
// left with no stale entries.

/// The expiry index holds an entry iff a message has a finite lifetime; the sweep
/// range-scans it for `expires_at <= now`, removes exactly the due rows (returning the
/// right pairs), and never leaves a stale entry — keep-forever rows are untouched.
#[test]
fn delete_expired_uses_index_and_keeps_it_consistent() {
    let ch = space();
    let forever = expiring(&ch, 1, 1_000, None); // never expires, never indexed
    let live = expiring(&ch, 2, 1_000, Some(10_000)); // expires at 11_000
    let early = expiring(&ch, 3, 1_000, Some(2_000)); // expires at 3_000
    let mid = expiring(&ch, 4, 1_000, Some(3_000)); // expires at 4_000

    let (_dir, mut store) = temp_store();
    store.append(forever.clone()).expect("forever");
    // A keep-forever (None-lifetime) message is NEVER indexed.
    assert_eq!(store.test_expiry_index_len().expect("len"), 0);

    store.append(live.clone()).expect("live");
    store.append(early.clone()).expect("early");
    store.append(mid.clone()).expect("mid");
    // Exactly the three finite-lifetime messages are indexed.
    assert_eq!(store.test_expiry_index_len().expect("len"), 3);

    // Sweep at now=3_500: only `early` (exp 3_000) is due; `mid` (exp 4_000) is NOT.
    // Pins the EXCLUSIVE `now+1` upper bound — a row expiring above `now` is spared.
    let removed = store.delete_expired(3_500).expect("sweep");
    assert_eq!(removed, vec![(ch.clone(), MessageId([3; 32]))]);
    assert_eq!(
        ids(&store.history(&ch).expect("hist")),
        vec![[1; 32], [2; 32], [4; 32]]
    );
    // One index entry consumed; no stale entry left behind.
    assert_eq!(store.test_expiry_index_len().expect("len"), 2);

    // Idempotent re-sweep at the same now -> empty, index unchanged (no stale re-fire).
    assert!(store.delete_expired(3_500).expect("again").is_empty());
    assert_eq!(store.test_expiry_index_len().expect("len"), 2);

    // Boundary: at now == expires_at the row IS due (is_expired uses `now >= at`).
    let removed = store.delete_expired(4_000).expect("sweep mid");
    assert_eq!(removed, vec![(ch.clone(), MessageId([4; 32]))]);

    // A much later sweep takes `live`; `forever` survives every sweep.
    let removed = store.delete_expired(50_000).expect("sweep live");
    assert_eq!(removed, vec![(ch.clone(), MessageId([2; 32]))]);
    assert_eq!(ids(&store.history(&ch).expect("hist")), vec![[1; 32]]);
    // Index fully drained; the forever message was never in it.
    assert_eq!(store.test_expiry_index_len().expect("len"), 0);
}

/// Every NON-sweep path that removes a MESSAGES row also cleans its index entry, so the
/// index never points at a gone row: single-message `remove` and `clear_space`, with a
/// sibling space's entry left intact.
#[test]
fn remove_and_clear_space_keep_the_expiry_index_consistent() {
    let ch = space();
    let other = SpaceId::from_label("other");
    let (_dir, mut store) = temp_store();
    store
        .append(expiring(&ch, 3, 1_000, Some(2_000)))
        .expect("a"); // indexed
    store.append(expiring(&ch, 4, 1_000, None)).expect("b"); // forever, not indexed
    store
        .append(expiring(&other, 5, 1_000, Some(9_000)))
        .expect("c"); // indexed
    assert_eq!(store.test_expiry_index_len().expect("len"), 2);

    // Single-message delete (Engine::delete_message) drops the row AND its index entry.
    store.remove(&ch, &MessageId([3; 32])).expect("remove");
    assert_eq!(store.test_expiry_index_len().expect("len"), 1);
    // Removing a forever (never-indexed) row leaves the index alone, no error.
    store
        .remove(&ch, &MessageId([4; 32]))
        .expect("remove forever");
    assert_eq!(store.test_expiry_index_len().expect("len"), 1);

    // clear_channel (leave) drops every row in the space and their index entries; the
    // sibling space's entry is untouched.
    store
        .append(expiring(&ch, 6, 1_000, Some(7_000)))
        .expect("d"); // re-add indexed in ch
    assert_eq!(store.test_expiry_index_len().expect("len"), 2);
    store.clear_space(&ch).expect("clear");
    assert_eq!(
        store.test_expiry_index_len().expect("len"),
        1,
        "only the sibling channel's index entry remains"
    );

    // The surviving entry still drives a correct sweep; no stale `ch` entry fires.
    let removed = store.delete_expired(50_000).expect("sweep");
    assert_eq!(removed, vec![(other.clone(), MessageId([5; 32]))]);
    assert_eq!(store.test_expiry_index_len().expect("len"), 0);
}

// === Schema version gate ===

/// A new database is stamped with the current schema and reopens cleanly.
#[test]
fn new_store_is_stamped_and_reopens() {
    let ch = space();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    {
        let mut store = RedbStore::open(&path).expect("open");
        store.append(expiring(&ch, 1, 1_000, None)).expect("append");
    }
    let reopened = RedbStore::open(&path).expect("reopen");
    assert_eq!(reopened.history(&ch).expect("hist").len(), 1);
}

/// A database written with another schema version is refused with a typed error,
/// never read.
#[test]
fn other_schema_version_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    {
        let store = RedbStore::open(&path).expect("open");
        store
            .test_set_schema_version(Some(SCHEMA_VERSION + 1))
            .expect("set");
    }
    assert!(matches!(
        RedbStore::open(&path),
        Err(StoreError::SchemaMismatch { found, expected })
            if found == SCHEMA_VERSION + 1 && expected == SCHEMA_VERSION
    ));
}

/// A database with data but no version predates the gate and is refused; an empty
/// one without a version is simply stamped.
#[test]
fn unversioned_database_is_refused_only_when_it_holds_data() {
    let ch = space();
    let dir = tempfile::tempdir().expect("tempdir");
    let empty = dir.path().join("empty.redb");
    {
        let store = RedbStore::open(&empty).expect("open");
        store.test_set_schema_version(None).expect("clear");
    }
    RedbStore::open(&empty).expect("an empty unversioned database is stamped");

    let old = dir.path().join("old.redb");
    {
        let mut store = RedbStore::open(&old).expect("open");
        store.append(expiring(&ch, 1, 1_000, None)).expect("append");
        store.test_set_schema_version(None).expect("clear");
    }
    assert!(matches!(
        RedbStore::open(&old),
        Err(StoreError::SchemaMismatch { found: 0, .. })
    ));
}

// === get: one message by id ===

/// `get` returns exactly the row with that id (decoding only it), `None` for an
/// absent id or the same id asked of another space, on both backends — and the
/// redb answer survives a reopen.
#[test]
fn get_finds_one_message_by_id_on_both_backends() {
    let ch = space();
    let other = SpaceId::from_label("other");
    let rows = vec![
        msg(&ch, 1, 1, [1; 32]),
        msg(&ch, 2, 2, [2; 32]),
        msg(&ch, 1, 3, [3; 32]),
        // Same logical time as a `ch` row but in another space.
        msg(&other, 1, 2, [9; 32]),
    ];
    // `Message` has no `PartialEq`; compare the identifying fields.
    let key = |m: Option<Message>| m.map(|m| (m.space.0, m.id.0, m.time.logical));
    let want = |m: &Message| Some((m.space.0, m.id.0, m.time.logical));
    let check = |store: &dyn MessageLog| {
        let get = |c: &SpaceId, id: u8| key(store.get(c, &MessageId([id; 32])).expect("get"));
        assert_eq!(get(&ch, 2), want(&rows[1]));
        assert_eq!(get(&ch, 3), want(&rows[2]));
        assert_eq!(get(&ch, 1), want(&rows[0]));
        assert_eq!(get(&ch, 7), None);
        // An id that exists only in ANOTHER space is not found here.
        assert_eq!(get(&ch, 9), None);
        assert_eq!(get(&other, 9), want(&rows[3]));
    };

    let mut mem = MemoryStore::new();
    for m in &rows {
        mem.append(m.clone()).expect("append");
    }
    check(&mem);

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    {
        let mut store = RedbStore::open(&path).expect("open");
        for m in &rows {
            store.append(m.clone()).expect("append");
        }
        check(&store);
    }
    check(&RedbStore::open(&path).expect("reopen"));
}

/// A message in `space` that targets `target` with `content(target)`.
fn dependant(
    space: &SpaceId,
    logical: u64,
    id: u8,
    content: Content,
    lifetime_ms: Option<u64>,
) -> Message {
    Message {
        id: MessageId([id; 32]),
        space: space.clone(),
        author: IdentityId([1; 32]),
        time: SendTime {
            logical,
            wall_clock_ms: 0,
        },
        content,
        lifetime_ms,
    }
}

/// `targeting` lists exactly the edits, deletes and reactions of one message, in
/// `(logical, id)` order and scoped to its space, on both backends; a reply is not
/// a dependant. On redb, every removal path (remove, expiry sweep, clear) drops the
/// id and targets index entries with the row.
#[test]
fn targeting_lists_dependants_and_every_removal_cleans_the_indexes() {
    let ch = space();
    let other = SpaceId::from_label("other");
    let target = MessageId([1; 32]);
    let edit = |text: &str| Content::Edit {
        target: target.clone(),
        text: text.to_string(),
        mentions: Vec::new(),
    };
    let rows = vec![
        msg(&ch, 1, 1, [1; 32]),
        dependant(&ch, 5, 5, edit("b"), None),
        dependant(&ch, 3, 3, edit("a"), Some(10)),
        dependant(
            &ch,
            4,
            4,
            Content::Reaction(Reaction {
                target: target.clone(),
                emoji: EmojiRef::Unicode("👍".to_string()),
                op: ReactionOp::Add,
            }),
            None,
        ),
        dependant(
            &ch,
            6,
            6,
            Content::Post(Post::text("re").replying_to(target.clone())),
            None,
        ),
        // Same target id, another space: not a dependant here.
        dependant(&other, 2, 2, edit("x"), None),
    ];
    let dependants = |store: &dyn MessageLog| -> Vec<u8> {
        store
            .targeting(&ch, &target)
            .expect("targeting")
            .iter()
            .map(|m| m.id.0[0])
            .collect()
    };

    let mut mem = MemoryStore::new();
    for m in &rows {
        mem.append(m.clone()).expect("append");
    }
    assert_eq!(dependants(&mem), vec![3, 4, 5]);

    let (_dir, mut store) = temp_store();
    for m in &rows {
        store.append(m.clone()).expect("append");
    }
    assert_eq!(dependants(&store), vec![3, 4, 5]);
    // 6 rows; 4 of them (3 here, 1 in `other`) have a target.
    assert_eq!(store.test_index_lens().expect("lens"), (6, 4));
    // A redelivery adds nothing.
    store.append(rows[1].clone()).expect("append");
    assert_eq!(store.test_index_lens().expect("lens"), (6, 4));

    store.remove(&ch, &MessageId([5; 32])).expect("remove");
    assert_eq!(dependants(&store), vec![3, 4]);
    assert_eq!(store.test_index_lens().expect("lens"), (5, 3));
    assert!(store.get(&ch, &MessageId([5; 32])).expect("get").is_none());

    // The edit at logical 3 expires at wall 0 + 10 ms.
    let swept = store.delete_expired(10).expect("sweep");
    assert_eq!(swept, vec![(ch.clone(), MessageId([3; 32]))]);
    assert_eq!(dependants(&store), vec![4]);
    assert_eq!(store.test_index_lens().expect("lens"), (4, 2));

    store.clear_space(&ch).expect("clear");
    assert!(dependants(&store).is_empty());
    assert_eq!(store.test_index_lens().expect("lens"), (1, 1));
    assert_eq!(store.test_expiry_index_len().expect("len"), 0);
}

// === WriteBatch: one durable sync per batch ===

/// Outside a batch every trait write is its own durable commit; inside one, the
/// writes cost NOTHING durable until the outermost `end_batch`, which makes them
/// all durable with ONE commit. Batched writes are visible to reads immediately,
/// and survive a reopen once the batch ended.
#[test]
fn write_batch_coalesces_into_one_durable_commit() {
    use std::sync::atomic::Ordering;
    let ch = space();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    {
        let mut store = RedbStore::open(&path).expect("open");
        let commits = store.durable_commit_counter();

        store.append(msg(&ch, 1, 1, [1; 32])).expect("append");
        store
            .save_state(&ch, full(&one_entry(b"state-1")), None)
            .expect("save");
        assert_eq!(commits.load(Ordering::Relaxed), 2, "unbatched: one each");

        store.begin_batch();
        store.append(msg(&ch, 1, 2, [2; 32])).expect("append");
        store
            .save_state(&ch, full(&one_entry(b"state-2")), None)
            .expect("save");
        store
            .save_marks(
                &ch,
                &[RelayMark {
                    instance: [3; 16],
                    seq: 7,
                }],
            )
            .expect("mark");
        // Visible to reads inside the batch, with no durable commit yet.
        assert_eq!(ids(&store.history(&ch).expect("history")).len(), 2);
        assert_eq!(store.load_state(&ch).expect("load"), one_entry(b"state-2"));
        assert_eq!(commits.load(Ordering::Relaxed), 2);
        store.end_batch().expect("end");
        assert_eq!(commits.load(Ordering::Relaxed), 3, "the batch synced once");

        // An empty batch (or one whose only write was a duplicate append, which
        // aborts) owes no sync.
        store.begin_batch();
        store.append(msg(&ch, 1, 2, [2; 32])).expect("dup append");
        store.end_batch().expect("end");
        assert_eq!(commits.load(Ordering::Relaxed), 3);
    }
    let reopened = RedbStore::open(&path).expect("reopen");
    assert_eq!(
        ids(&reopened.history(&ch).expect("history")),
        vec![[1; 32], [2; 32]]
    );
    assert_eq!(
        reopened.load_state(&ch).expect("load"),
        one_entry(b"state-2")
    );
    assert_eq!(
        reopened.load_marks(&ch).expect("mark"),
        vec![RelayMark {
            instance: [3; 16],
            seq: 7
        }]
    );
}

/// Batches nest: only the OUTERMOST `end_batch` syncs, and an unbalanced extra
/// `end_batch` is a harmless no-op (writes after it are durable individually).
#[test]
fn write_batch_nests_and_tolerates_unbalanced_end() {
    use std::sync::atomic::Ordering;
    let ch = space();
    let (_dir, mut store) = temp_store();
    let commits = store.durable_commit_counter();

    store.begin_batch();
    store.begin_batch();
    store
        .save_state(&ch, full(&one_entry(b"a")), None)
        .expect("save");
    store.end_batch().expect("inner end");
    assert_eq!(
        commits.load(Ordering::Relaxed),
        0,
        "inner end does not sync"
    );
    store
        .save_state(&ch, full(&one_entry(b"b")), None)
        .expect("save");
    store.end_batch().expect("outer end");
    assert_eq!(commits.load(Ordering::Relaxed), 1);

    store.end_batch().expect("unbalanced end is a no-op");
    store
        .save_state(&ch, full(&one_entry(b"c")), None)
        .expect("save");
    assert_eq!(
        commits.load(Ordering::Relaxed),
        2,
        "back to per-write durability"
    );
    assert_eq!(store.load_state(&ch).expect("load"), one_entry(b"c"));
}

/// The pending-commit record travels WITH the group-state blob: it survives a
/// reopen, and a save without one clears it, so the record on disk always
/// describes the blob saved with it (DEFERRED.md #6c). Both stores agree.
#[test]
fn pending_commit_record_is_saved_and_cleared_with_the_group_state() {
    let ch = space();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    {
        let mut store = RedbStore::open(&path).expect("open");
        assert_eq!(store.load_pending_commit(&ch).expect("none yet"), None);
        store
            .save_state(&ch, full(&one_entry(b"staged")), Some(b"record"))
            .expect("save with record");
    }
    let mut reopened = RedbStore::open(&path).expect("reopen");
    assert_eq!(
        reopened.load_state(&ch).expect("state"),
        one_entry(b"staged")
    );
    assert_eq!(
        reopened
            .load_pending_commit(&ch)
            .expect("record")
            .as_deref(),
        Some(&b"record"[..])
    );
    reopened
        .save_state(&ch, full(&one_entry(b"merged")), None)
        .expect("save without record");
    assert_eq!(reopened.load_pending_commit(&ch).expect("cleared"), None);

    let mut mem = MemoryStore::new();
    mem.save_state(&ch, full(&one_entry(b"staged")), Some(b"record"))
        .expect("mem save");
    assert_eq!(
        mem.load_pending_commit(&ch).expect("mem record").as_deref(),
        Some(&b"record"[..])
    );
    mem.save_state(&ch, full(&one_entry(b"merged")), None)
        .expect("mem clear");
    assert_eq!(mem.load_pending_commit(&ch).expect("mem cleared"), None);
}

// Account records (identity v2) are an opaque overwrite cache that survives reopen.
#[test]
fn account_records_overwrite_and_survive_reopen() {
    let a = IdentityId([1; 32]);
    let b = IdentityId([2; 32]);

    let mut mem = MemoryStore::new();
    mem.put_account(&a, b"old").expect("put");
    mem.put_account(&a, b"new").expect("overwrite");
    mem.put_account(&b, b"other").expect("put b");
    assert_eq!(
        mem.list_accounts().expect("list"),
        vec![(a.clone(), b"new".to_vec()), (b.clone(), b"other".to_vec())]
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    {
        let mut store = RedbStore::open(&path).expect("open");
        store.put_account(&a, b"old").expect("put");
        store.put_account(&a, b"new").expect("overwrite");
        store.put_account(&b, b"other").expect("put b");
    }
    let reopened = RedbStore::open(&path).expect("reopen");
    assert_eq!(
        reopened.list_accounts().expect("list"),
        vec![(a, b"new".to_vec()), (b, b"other".to_vec())]
    );
}

// `max_logical` reads only the space's last row: highest logical time, scoped
// per space, `None` for an empty space; same answer on both backends.
#[test]
fn max_logical_is_the_highest_logical_time_per_space() {
    let ch = space();
    let other = SpaceId::from_label("other");
    // A space name that sorts right after "general" must not leak into it.
    let neighbour = SpaceId::from_label("generalx");
    let appended = vec![
        msg(&ch, 1, 7, [7; 32]),
        msg(&ch, 1, 42, [1; 32]),
        msg(&ch, 1, 3, [9; 32]),
        msg(&other, 1, 100, [2; 32]),
        msg(&neighbour, 1, 500, [3; 32]),
    ];
    let mut mem = MemoryStore::new();
    let (_dir, mut redb) = temp_store();
    assert_eq!(mem.max_logical(&ch).expect("mem"), None);
    assert_eq!(redb.max_logical(&ch).expect("redb"), None);
    for m in &appended {
        mem.append(m.clone()).expect("mem append");
        redb.append(m.clone()).expect("redb append");
    }
    for store in [&mem as &dyn MessageLog, &redb as &dyn MessageLog] {
        assert_eq!(store.max_logical(&ch).expect("max"), Some(42));
        assert_eq!(store.max_logical(&other).expect("max"), Some(100));
        assert_eq!(store.max_logical(&neighbour).expect("max"), Some(500));
        assert_eq!(
            store
                .max_logical(&SpaceId::from_label("empty"))
                .expect("max"),
            None
        );
    }
}

// === Per-entry group state ===

/// A partial write touches only the entries it names; `replace` drops the rest;
/// each space's entries are separate (a space name that is a prefix of
/// another included); `delete_state` removes them all. Both stores agree.
#[test]
fn group_state_entries_apply_per_key_on_both_stores() {
    let (_dir, mut redb) = temp_store();
    let mut mem = MemoryStore::new();
    let ch = SpaceId::from_label("ab");
    let short = SpaceId::from_label("a");
    fn e(k: &str, v: &str) -> (Vec<u8>, Vec<u8>) {
        (k.as_bytes().to_vec(), v.as_bytes().to_vec())
    }

    fn exercise(store: &mut (impl GroupStateStore + ?Sized), ch: &SpaceId, short: &SpaceId) {
        store
            .save_state(
                ch,
                full(&[e("k1", "v1"), e("k2", "v2"), e("k3", "v3")]),
                None,
            )
            .expect("full");
        store
            .save_state(short, full(&[e("k1", "short")]), None)
            .expect("short");
        // Partial: change k2, delete k3, add k4; k1 untouched.
        store
            .save_state(
                ch,
                GroupStateWrite {
                    replace: false,
                    put: &[e("k2", "v2b"), e("k4", "v4")],
                    delete: &[b"k3".to_vec(), b"absent".to_vec()],
                },
                None,
            )
            .expect("partial");
        assert_eq!(
            store.load_state(ch).expect("load"),
            vec![e("k1", "v1"), e("k2", "v2b"), e("k4", "v4")]
        );
        assert_eq!(
            store.load_state(short).expect("load"),
            vec![e("k1", "short")]
        );
        // Replace drops every old entry.
        store
            .save_state(ch, full(&[e("k9", "v9")]), None)
            .expect("replace");
        assert_eq!(store.load_state(ch).expect("load"), vec![e("k9", "v9")]);
        // An empty state is still a saved state.
        store.save_state(ch, full(&[]), None).expect("empty");
        assert_eq!(store.load_state(ch).expect("load"), vec![]);
        assert_eq!(store.list_spaces().expect("list").len(), 2);
        store.delete_state(ch).expect("delete");
        assert!(matches!(store.load_state(ch), Err(StoreError::NotFound(_))));
        assert_eq!(
            store.load_state(short).expect("load"),
            vec![e("k1", "short")]
        );
        assert_eq!(store.list_spaces().expect("list"), vec![short.clone()]);
    }
    exercise(&mut redb, &ch, &short);
    exercise(&mut mem, &ch, &short);
}

// === One transaction per batch ===

/// A batch is ONE transaction: dropping the store before `end_batch` (a crash)
/// leaves nothing of the batch on disk, while writes before it stay.
#[test]
fn a_batch_not_ended_leaves_nothing_on_disk() {
    let ch = space();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    {
        let mut store = RedbStore::open(&path).expect("open");
        store.append(msg(&ch, 1, 1, [1; 32])).expect("append");
        store.begin_batch();
        store.append(msg(&ch, 1, 2, [2; 32])).expect("append");
        store
            .save_state(&ch, full(&one_entry(b"batched")), None)
            .expect("save");
        assert_eq!(store.history(&ch).expect("history").len(), 2);
        // No end_batch: the process "crashes" here.
    }
    let reopened = RedbStore::open(&path).expect("reopen");
    assert_eq!(ids(&reopened.history(&ch).expect("history")), vec![[1; 32]]);
    assert!(matches!(
        reopened.load_state(&ch),
        Err(StoreError::NotFound(_))
    ));
}

/// A write that failed in the backend inside a batch rolls the WHOLE batch back:
/// `end_batch` reports it and nothing of the batch is stored. The store then
/// works normally again.
#[test]
fn a_failed_write_rolls_the_batch_back() {
    let ch = space();
    let (_dir, mut store) = temp_store();
    store.append(msg(&ch, 1, 1, [1; 32])).expect("append");
    store.begin_batch();
    store.append(msg(&ch, 1, 2, [2; 32])).expect("append");
    store.test_fail_batch();
    assert!(store.end_batch().is_err(), "the batch reports the failure");
    assert_eq!(ids(&store.history(&ch).expect("history")), vec![[1; 32]]);

    store.begin_batch();
    store.append(msg(&ch, 1, 3, [3; 32])).expect("append");
    store.end_batch().expect("a later batch commits");
    assert_eq!(
        ids(&store.history(&ch).expect("history")),
        vec![[1; 32], [3; 32]]
    );
}

/// Reads inside a batch see the batch's own writes, for every read path the
/// engine uses mid-call (get, targeting, max_logical, blob hashes, profiles,
/// pending-commit record), and a removal inside the batch is seen too.
#[test]
fn reads_inside_a_batch_see_its_writes() {
    let ch = space();
    let (_dir, mut store) = temp_store();
    store.begin_batch();
    let file = file_ref(7);
    let mut post = msg(&ch, 1, 5, [5; 32]);
    post.content = Content::Post(Post::file(file.clone()));
    store.append(post.clone()).expect("append");
    store
        .append(dependant(
            &ch,
            6,
            6,
            Content::Delete {
                target: MessageId([5; 32]),
            },
            None,
        ))
        .expect("append dependant");
    store
        .save_state(&ch, full(&one_entry(b"s")), Some(b"record"))
        .expect("save");
    store.upsert_profile(profile(1, 1, "one")).expect("profile");

    assert_eq!(
        store.get(&ch, &MessageId([5; 32])).expect("get"),
        Some(post)
    );
    assert_eq!(
        store
            .targeting(&ch, &MessageId([5; 32]))
            .expect("targeting")
            .len(),
        1
    );
    assert_eq!(store.max_logical(&ch).expect("max"), Some(6));
    assert_eq!(store.blob_hashes(&ch).expect("blobs"), vec![file.hash]);
    assert!(store
        .get_profile(&IdentityId([1; 32]))
        .expect("p")
        .is_some());
    assert_eq!(
        store.load_pending_commit(&ch).expect("record").as_deref(),
        Some(&b"record"[..])
    );
    assert_eq!(store.list_spaces().expect("list"), vec![ch.clone()]);
    store.remove(&ch, &MessageId([5; 32])).expect("remove");
    assert_eq!(store.get(&ch, &MessageId([5; 32])).expect("get"), None);
    assert!(store.blob_hashes(&ch).expect("blobs").is_empty());
    store.end_batch().expect("end");
    assert_eq!(store.max_logical(&ch).expect("max"), Some(6));
}

// === Blob-reference index ===

fn file_ref(n: u8) -> harmony_core_types::FileRef {
    harmony_core_types::FileRef {
        hash: [n; 32],
        size: 10,
        name: format!("f{n}.bin"),
        mime: "application/octet-stream".into(),
    }
}

/// A post carrying `files` (duplicates allowed), with an optional lifetime.
fn post_with(space: &SpaceId, id: u8, files: &[u8], lifetime_ms: Option<u64>) -> Message {
    Message {
        id: MessageId([id; 32]),
        space: space.clone(),
        author: IdentityId([1; 32]),
        time: SendTime {
            logical: u64::from(id),
            wall_clock_ms: 1_000,
        },
        content: Content::Post(Post {
            attachments: files.iter().map(|n| file_ref(*n)).collect(),
            ..Post::default()
        }),
        lifetime_ms,
    }
}

/// `blob_hashes` lists each blob a stored message references, once, and keeps
/// it exactly while at least one referencing message remains, through every
/// removal path (remove, expiry sweep, clear). Per space; both stores agree.
#[test]
fn blob_hashes_track_every_insert_and_removal() {
    fn exercise(store: &mut (impl MessageLog + ?Sized)) {
        let ch = space();
        let other = SpaceId::from_label("other");
        // Blob 1 in two messages (twice in the first), blob 2 in an expiring one.
        store.append(post_with(&ch, 1, &[1, 1], None)).expect("a");
        store.append(post_with(&ch, 2, &[1, 3], None)).expect("b");
        store.append(post_with(&ch, 3, &[2], Some(500))).expect("c");
        store.append(post_with(&other, 4, &[9], None)).expect("d");
        // A redelivery changes nothing.
        store.append(post_with(&ch, 1, &[1, 1], None)).expect("dup");
        assert_eq!(
            store.blob_hashes(&ch).expect("blobs"),
            vec![[1; 32], [2; 32], [3; 32]]
        );

        store.remove(&ch, &MessageId([1; 32])).expect("remove a");
        assert_eq!(
            store.blob_hashes(&ch).expect("blobs"),
            vec![[1; 32], [2; 32], [3; 32]],
            "blob 1 is still referenced by b"
        );
        store
            .remove(&ch, &MessageId([1; 32]))
            .expect("remove a again");
        store.delete_expired(2_000).expect("sweep");
        assert_eq!(
            store.blob_hashes(&ch).expect("blobs"),
            vec![[1; 32], [3; 32]],
            "the expired message's blob is dropped"
        );
        store.clear_space(&ch).expect("clear");
        assert!(store.blob_hashes(&ch).expect("blobs").is_empty());
        assert_eq!(store.blob_hashes(&other).expect("blobs"), vec![[9; 32]]);
    }
    let (_dir, mut redb) = temp_store();
    exercise(&mut redb);
    exercise(&mut MemoryStore::new());
}

// === Windowed reads: channel lines and space-wide ops ===

/// A mixed log: posts in #general and in another channel, their reactions, a
/// channel create, a call line and an unsupported placeholder, plus a post in
/// another space. Ids are `[logical; 32]` so they read back as their clocks.
fn window_rows(ch: &SpaceId, other_space: &SpaceId, design: ChannelId) -> Vec<Message> {
    let at =
        |logical: u8, content: Content| dependant(ch, u64::from(logical), logical, content, None);
    let mut rows = Vec::new();
    rows.push(at(
        1,
        Content::Channel(ChannelChange::Create {
            name: "design".into(),
        }),
    ));
    for logical in 2..=40u8 {
        let channel = if logical % 3 == 0 {
            design
        } else {
            ChannelId::GENERAL
        };
        rows.push(at(
            logical,
            Content::Post(Post::text(format!("post {logical}")).in_channel(channel)),
        ));
    }
    rows.push(at(
        41,
        Content::Reaction(Reaction {
            target: MessageId([40; 32]),
            emoji: EmojiRef::Unicode("👍".into()),
            op: ReactionOp::Add,
        }),
    ));
    // A call line is a line of the channel whose call it is about (the store
    // does not know channel kinds; voice-only is the engine's and the fold's rule).
    rows.push(at(42, Content::Call(CallEvent::Join(design))));
    assert_eq!(
        feed_channel(&Content::Call(CallEvent::Leave(ChannelId([7; 32])))),
        Some(ChannelId([7; 32]))
    );
    rows.push(at(
        43,
        Content::Unknown {
            kind: 99,
            raw: vec![1, 2, 3],
        },
    ));
    rows.push(dependant(
        other_space,
        44,
        44,
        Content::Post(Post::text("elsewhere")),
        None,
    ));
    rows
}

fn clocks(messages: &[Message]) -> Vec<u64> {
    messages.iter().map(|m| m.time.logical).collect()
}

/// Every windowed read returns the same thing on redb (index-served) as the
/// trait's reference implementation (a history scan, used by `MemoryStore`), and
/// pages tile a channel's lines exactly, newest page first.
#[test]
fn windowed_reads_agree_with_the_reference_scan_and_tile_the_channel() {
    let ch = space();
    let other_space = SpaceId([0x0e; 32]);
    let design = ChannelId::created_by(&MessageId([1; 32]));
    let rows = window_rows(&ch, &other_space, design);
    let mut mem = MemoryStore::new();
    let (_dir, mut redb) = temp_store();
    for m in &rows {
        mem.append(m.clone()).expect("append");
        redb.append(m.clone()).expect("append");
    }
    for store in [&mem as &dyn MessageLog, &redb as &dyn MessageLog] {
        // #general: posts not divisible by 3, then the placeholder.
        let general: Vec<u64> = (2..=40).filter(|n| n % 3 != 0).chain([43]).collect();
        let mut paged = Vec::new();
        let mut before: Option<Message> = None;
        loop {
            let page = store
                .channel_lines(
                    &ch,
                    &ChannelId::GENERAL,
                    before.as_ref().map(|m| (m.time.logical, &m.id)),
                    7,
                )
                .expect("page");
            assert!(page.len() <= 7);
            let mut next = clocks(&page);
            next.append(&mut paged);
            paged = next;
            if page.len() < 7 {
                break;
            }
            before = page.first().cloned();
        }
        assert_eq!(paged, general);
        assert_eq!(
            clocks(&store.channel_lines(&ch, &design, None, 3).expect("design")),
            vec![36, 39, 42]
        );
        assert_eq!(
            clocks(
                &store
                    .channel_lines_after(&ch, &design, 30, 100)
                    .expect("after")
            ),
            vec![33, 36, 39, 42]
        );
        assert_eq!(
            clocks(
                &store
                    .channel_lines_after(&ch, &ChannelId::GENERAL, 38, 2)
                    .expect("after")
            ),
            vec![40, 43]
        );
        assert!(store
            .channel_lines_after(&ch, &design, u64::MAX, 10)
            .expect("after max")
            .is_empty());
        assert_eq!(clocks(&store.space_meta(&ch).expect("meta")), vec![1, 42]);
        assert_eq!(
            clocks(
                &store
                    .channel_lines(&other_space, &ChannelId::GENERAL, None, 10)
                    .expect("other")
            ),
            vec![44]
        );
    }
}

/// On redb every removal path (remove, expiry sweep, clear) drops a message's
/// channel-lines and space-meta entries with its row.
#[test]
fn every_removal_cleans_the_window_indexes() {
    let ch = space();
    let other_space = SpaceId([0x0e; 32]);
    let design = ChannelId::created_by(&MessageId([1; 32]));
    let (_dir, mut store) = temp_store();
    let mut rows = window_rows(&ch, &other_space, design);
    // One expiring #general post.
    rows.push(dependant(
        &ch,
        45,
        45,
        Content::Post(Post::text("brief")),
        Some(10),
    ));
    for m in &rows {
        store.append(m.clone()).expect("append");
    }
    // Lines: 39 posts + call + placeholder + other space's post + the brief one.
    // Meta: the channel create and the call.
    assert_eq!(store.test_window_index_lens().expect("lens"), (43, 2));
    store.append(rows[5].clone()).expect("redeliver");
    assert_eq!(store.test_window_index_lens().expect("lens"), (43, 2));

    store
        .remove(&ch, &MessageId([42; 32]))
        .expect("remove call");
    assert_eq!(store.test_window_index_lens().expect("lens"), (42, 1));
    let swept = store.delete_expired(10).expect("sweep");
    assert_eq!(swept, vec![(ch.clone(), MessageId([45; 32]))]);
    assert_eq!(store.test_window_index_lens().expect("lens"), (41, 1));
    store.clear_space(&ch).expect("clear");
    assert_eq!(store.test_window_index_lens().expect("lens"), (1, 0));
}

/// The durable commit buffer (DEFERRED.md #119): commits list per space in append
/// order, trimming keeps the NEWEST, appending after a trim continues the order,
/// and `keep == 0` empties a space without touching another.
fn exercise_relay_commits<S: RelayMarkStore>(store: &mut S) {
    let a = SpaceId::from_label("alpha");
    let b = SpaceId::from_label("beta");
    assert!(store.list_relay_commits().expect("empty").is_empty());
    for i in 0..4u8 {
        store
            .append_relay_commit(&a, 100 + u64::from(i), &[i; 3])
            .expect("append");
    }
    store.append_relay_commit(&b, 7, b"b").expect("append b");
    store.trim_relay_commits(&a, 2).expect("trim");
    store
        .append_relay_commit(&a, 200, b"new")
        .expect("append after trim");
    let listed = store.list_relay_commits().expect("list");
    let get = |space: &SpaceId| {
        listed
            .iter()
            .find(|(s, _)| s == space)
            .map(|(_, c)| c.clone())
            .unwrap_or_default()
    };
    assert_eq!(
        get(&a),
        vec![
            (102, vec![2u8; 3]),
            (103, vec![3u8; 3]),
            (200, b"new".to_vec())
        ]
    );
    assert_eq!(get(&b), vec![(7, b"b".to_vec())]);
    // Keeping more than there are is a no-op.
    store.trim_relay_commits(&b, 10).expect("trim none");
    store.trim_relay_commits(&a, 0).expect("empty a");
    let listed = store.list_relay_commits().expect("list");
    assert_eq!(listed, vec![(b.clone(), vec![(7, b"b".to_vec())])]);
}

#[test]
fn relay_commits_append_trim_and_survive_reopen() {
    exercise_relay_commits(&mut MemoryStore::new());
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    {
        let mut store = RedbStore::open(&path).expect("open");
        exercise_relay_commits(&mut store);
    }
    let reopened = RedbStore::open(&path).expect("reopen");
    assert_eq!(
        reopened.list_relay_commits().expect("list after reopen"),
        vec![(SpaceId::from_label("beta"), vec![(7, b"b".to_vec())])]
    );
}

/// A store that has never held a message answers the lazy-window reads with
/// nothing (the bug: `CHANNEL_LINES` and `SPACE_META` were created only by the
/// first write, so a read before it failed with "table does not exist").
#[test]
fn a_fresh_store_answers_window_reads_before_any_write() {
    let (_dir, store) = temp_store();
    let ch = space();
    assert!(store.space_meta(&ch).expect("space meta").is_empty());
}

/// Op links (rule R16) survive a reopen, are kept per space, device and number,
/// and leaving a space deletes only that space's links.
#[test]
fn op_links_survive_reopen_and_are_deleted_per_space() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    let (a, b) = (SpaceId([1; 32]), SpaceId([2; 32]));
    let (d1, d2) = (
        harmony_core_types::DeviceId([7; 16]),
        harmony_core_types::DeviceId([8; 16]),
    );
    {
        let mut store = RedbStore::open(&path).expect("open");
        store.save_op_link(&a, &d1, 1, b"a-1-1").expect("save");
        store.save_op_link(&a, &d1, 2, b"a-1-2").expect("save");
        store.save_op_link(&a, &d2, 1, b"a-2-1").expect("save");
        store.save_op_link(&b, &d1, 1, b"b-1-1").expect("save");
        store
            .save_op_number(&a, &MessageId([3; 32]), &d1, 2)
            .expect("save");
        store
            .save_op_number(&b, &MessageId([3; 32]), &d2, 9)
            .expect("save");
    }
    let mut store = RedbStore::open(&path).expect("reopen");
    assert_eq!(
        store.load_op_link(&a, &d1, 2).expect("load").as_deref(),
        Some(&b"a-1-2"[..])
    );
    assert_eq!(
        store.load_op_link(&a, &d2, 1).expect("load").as_deref(),
        Some(&b"a-2-1"[..])
    );
    assert_eq!(store.load_op_link(&a, &d2, 2).expect("load"), None);
    assert_eq!(
        store.load_op_number(&a, &MessageId([3; 32])).expect("load"),
        Some((d1, 2))
    );
    store.delete_op_links(&a).expect("delete");
    assert_eq!(
        store.load_op_number(&a, &MessageId([3; 32])).expect("load"),
        None
    );
    assert_eq!(
        store.load_op_number(&b, &MessageId([3; 32])).expect("load"),
        Some((d2, 9))
    );
    assert_eq!(store.load_op_link(&a, &d1, 1).expect("load"), None);
    assert_eq!(store.load_op_link(&a, &d2, 1).expect("load"), None);
    assert_eq!(
        store.load_op_link(&b, &d1, 1).expect("load").as_deref(),
        Some(&b"b-1-1"[..])
    );

    let mut memory = MemoryStore::new();
    memory.save_op_link(&a, &d1, 1, b"x").expect("save");
    memory.save_op_link(&b, &d1, 1, b"y").expect("save");
    memory.delete_op_links(&a).expect("delete");
    assert_eq!(memory.load_op_link(&a, &d1, 1).expect("load"), None);
    assert_eq!(
        memory.load_op_link(&b, &d1, 1).expect("load").as_deref(),
        Some(&b"y"[..])
    );
}

fn exercise_fork_points<S: ForkPointStore>(store: &mut S, reopen: impl FnOnce(&mut S)) {
    let (a, b) = (SpaceId([1; 32]), SpaceId([2; 32]));
    store.save_fork_point(&a, 9, b"a-9").expect("save");
    store.save_fork_point(&a, 3, b"a-3").expect("save");
    store.save_fork_point(&a, u64::MAX, b"a-max").expect("save");
    store.save_fork_point(&b, 4, b"b-4").expect("save");
    store
        .save_fork_point(&a, 3, b"a-3 again")
        .expect("overwrite");
    reopen(store);
    assert_eq!(
        store.fork_point_epochs(&a).expect("epochs"),
        vec![3, 9, u64::MAX]
    );
    assert_eq!(
        store.load_fork_point(&a, 3).expect("load").as_deref(),
        Some(&b"a-3 again"[..])
    );
    assert_eq!(store.load_fork_point(&a, 4).expect("load"), None);
    store.delete_fork_point(&a, 9).expect("delete one");
    store.delete_fork_point(&a, 9).expect("idempotent");
    assert_eq!(
        store.fork_point_epochs(&a).expect("epochs"),
        vec![3, u64::MAX]
    );
    store.delete_fork_points(&a).expect("delete space");
    assert!(store.fork_point_epochs(&a).expect("epochs").is_empty());
    assert_eq!(store.fork_point_epochs(&b).expect("epochs"), vec![4]);
}

/// Fork points (rule R18) are kept per space in epoch order, survive a
/// reopen, and leaving a space deletes only that space's.
#[test]
fn fork_points_are_kept_per_space_in_epoch_order_and_survive_reopen() {
    exercise_fork_points(&mut MemoryStore::new(), |_| {});
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    let mut store = RedbStore::open(&path).expect("open");
    exercise_fork_points(&mut store, |store| {
        let fresh = RedbStore::open(dir.path().join("other.redb")).expect("open other");
        let old = std::mem::replace(store, fresh);
        drop(old);
        *store = RedbStore::open(&path).expect("reopen");
    });
}

/// Sent-op records (D4) survive a reopen, load in sequence order per space
/// (seq 256 after 2, so the key order is numeric), and delete one at a time or
/// per space, never touching another space's. Both stores agree.
#[test]
fn sent_ops_survive_reopen_and_are_kept_per_space() {
    fn check(store: &mut dyn SentOpStore, a: &SpaceId, b: &SpaceId) {
        assert_eq!(
            store.load_sent_ops(a).expect("load"),
            vec![(2, b"a-2".to_vec()), (256, b"a-256".to_vec())]
        );
        store.delete_sent_op(a, 2).expect("delete one");
        store.delete_sent_op(a, 2).expect("delete again");
        assert_eq!(
            store.load_sent_ops(a).expect("load"),
            vec![(256, b"a-256".to_vec())]
        );
        store.delete_sent_ops(a).expect("delete all");
        assert!(store.load_sent_ops(a).expect("load").is_empty());
        assert_eq!(
            store.load_sent_ops(b).expect("load"),
            vec![(1, b"b-1".to_vec())]
        );
    }
    fn fill(store: &mut dyn SentOpStore, a: &SpaceId, b: &SpaceId) {
        store.save_sent_op(a, 256, b"old").expect("save");
        store.save_sent_op(a, 256, b"a-256").expect("overwrite");
        store.save_sent_op(a, 2, b"a-2").expect("save");
        store.save_sent_op(b, 1, b"b-1").expect("save");
    }
    let (a, b) = (SpaceId([1; 32]), SpaceId([2; 32]));
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.redb");
    {
        let mut store = RedbStore::open(&path).expect("open");
        fill(&mut store, &a, &b);
    }
    let mut store = RedbStore::open(&path).expect("reopen");
    check(&mut store, &a, &b);

    let mut memory = MemoryStore::new();
    fill(&mut memory, &a, &b);
    check(&mut memory, &a, &b);
}
