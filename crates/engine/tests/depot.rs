//! Frames read from a space's relay (depot): `Engine::apply_depot_frames` orders
//! them by epoch, applies an epoch's commit only once its competitors' window has
//! closed on the relay's clock, picks the min-hash commit among the candidates,
//! and holds frames of an epoch not reached yet.
//!
//! Deterministic and offline: in-memory engines, frames shuttled by hand.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use harmony_account::invite::InviteSecret;
use harmony_core_types::{
    Admission, Content, ContextEdit, IdentityId, InviteEntry, Post, SpaceId, SpaceMeta,
};
use harmony_engine::{
    depot_frame_is_commit, DepotFrame, Engine, EngineConfig, EngineEvent, EngineStep, KeyExchange,
    RelayInstance, DEPOT_COMMIT_WINDOW_MS, TAG_LIVE,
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
        ttl_ms: 600_000,
        relay_enabled: true,
        ..EngineConfig::default()
    }
}

fn space() -> SpaceId {
    SpaceId([5u8; 32])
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

/// The opaque MLS frames (no tag) a step would broadcast.
fn live_frames(step: &EngineStep) -> Vec<Vec<u8>> {
    step.outbound()
        .iter()
        .filter_map(|o| match o.frame.split_first() {
            Some((&TAG_LIVE, mls)) => Some(mls.to_vec()),
            _ => None,
        })
        .collect()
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

/// Alice founds the space and admits each of `others` (who all see every add).
fn found_with(alice: &mut Dev, others: &mut [&mut Dev]) {
    let ch = space();
    alice.engine.create_space(&ch, "relay").unwrap();
    let secret = InviteSecret::from_seed([1; 32]);
    let entry = InviteEntry {
        key: secret.public(),
        creator: alice.id.clone(),
        created_ms: 0,
        expires_ms: None,
        max_uses: None,
        uses: 0,
        approval: false,
        label: String::new(),
    };
    alice
        .engine
        .edit_space_context(&ch, &ContextEdit::CreateInvite(entry), 1_000)
        .unwrap();
    alice.engine.tick(5_000).unwrap();
    let mut now = 10_000;
    for i in 0..others.len() {
        let kp = key_package(others[i]);
        let proof = secret.prove_join(&ch, &kp);
        let check = alice.engine.admission(&ch, &kp, Some(&proof), now).unwrap();
        let Admission::Admit { invite } = check.admission else {
            panic!("not admitted");
        };
        let commit = alice
            .engine
            .add_member_admitted(&ch, &kp, None, invite, now)
            .unwrap();
        for (j, other) in others.iter_mut().enumerate() {
            if j < i {
                for out in commit.outbound() {
                    other
                        .engine
                        .handle_inbound(&ch, &alice.id, &out.frame, now)
                        .unwrap();
                }
                other.engine.tick(now + 10).unwrap();
            }
        }
        let finalized = alice.engine.tick(now + 5_000).unwrap();
        let welcome = finalized
            .key_exchange()
            .iter()
            .find_map(|k| match k {
                KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .expect("welcome");
        others[i]
            .engine
            .join_from_welcome(&ch, &welcome, now + 5_000)
            .unwrap();
        now += 10_000;
    }
}

fn rename(dev: &mut Dev, name: &str, now: u64) -> Vec<u8> {
    let mut meta: SpaceMeta = dev.engine.space_context(&space()).unwrap().meta;
    meta.name = name.into();
    let step = dev
        .engine
        .edit_space_context(&space(), &ContextEdit::SetMeta(meta), now)
        .unwrap();
    live_frames(&step).pop().expect("a commit")
}

fn post(dev: &mut Dev, text: &str, now: u64) -> Vec<u8> {
    let step = dev
        .engine
        .send_op(&space(), Content::Post(Post::text(text)), None, now)
        .unwrap();
    live_frames(&step).pop().expect("a post")
}

fn got_text(step: &EngineStep, want: &str) -> bool {
    step.events.iter().any(|e| {
        matches!(e, EngineEvent::MessageReceived(m)
            if m.content.text_and_mentions().is_some_and(|(t, _)| t == want))
    })
}

fn frame(mls: &[u8], stored_ms: u64) -> DepotFrame {
    DepotFrame {
        mls: mls.to_vec(),
        stored_ms,
    }
}

#[test]
fn a_commit_and_the_post_after_it_apply_in_epoch_order_whatever_order_they_arrive_in() {
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    found_with(&mut alice, &mut [&mut bob]);
    let before = bob.engine.epoch(&space()).unwrap();

    let commit = rename(&mut alice, "renamed", 100_000);
    alice.engine.tick(200_000).unwrap(); // finalized
    let post_bytes = post(&mut alice, "after", 200_001);
    // Pruning tells them apart from the cleartext framing alone.
    assert!(depot_frame_is_commit(&commit));
    assert!(!depot_frame_is_commit(&post_bytes));
    assert!(!depot_frame_is_commit(b"garbage"));

    // The relay lists the post first; its clock is past the commit's window.
    let frames = [frame(&post_bytes, 300_000), frame(&commit, 200_000)];
    let applied = bob
        .engine
        .apply_depot_frames(&space(), &frames, 200_000 + DEPOT_COMMIT_WINDOW_MS, 1)
        .unwrap();
    assert_eq!(applied.settled, vec![true, true]);
    assert_eq!(bob.engine.epoch(&space()), Some(before + 1));
    assert_eq!(
        bob.engine.space_context(&space()).unwrap().meta.name,
        "renamed"
    );
    assert!(got_text(&applied.step, "after"));

    // Offered again (a re-fetch): everything is stale now, settled, nothing new.
    let again = bob
        .engine
        .apply_depot_frames(&space(), &frames, u64::MAX, 2)
        .unwrap();
    assert_eq!(again.settled, vec![true, true]);
    assert!(!got_text(&again.step, "after"));
}

#[test]
fn a_commit_waits_for_its_window_and_holds_the_later_epoch_behind_it() {
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    found_with(&mut alice, &mut [&mut bob]);
    let before = bob.engine.epoch(&space()).unwrap();
    let early = post(&mut alice, "before", 50_000);
    let commit = rename(&mut alice, "renamed", 100_000);
    alice.engine.tick(200_000).unwrap();
    let late = post(&mut alice, "after", 200_001);

    let frames = [
        frame(&early, 1_000),
        frame(&commit, 1_000),
        frame(&late, 2_000),
    ];
    // Inside the window: the post of the current epoch applies, the commit and
    // the post after it are held.
    let held = bob
        .engine
        .apply_depot_frames(&space(), &frames, 1_000 + DEPOT_COMMIT_WINDOW_MS - 1, 1)
        .unwrap();
    assert_eq!(held.settled, vec![true, false, false]);
    assert!(got_text(&held.step, "before"));
    assert_eq!(bob.engine.epoch(&space()), Some(before));

    // Once the window has closed, the rest follows.
    let rest = [frame(&commit, 1_000), frame(&late, 2_000)];
    let applied = bob
        .engine
        .apply_depot_frames(&space(), &rest, 1_000 + DEPOT_COMMIT_WINDOW_MS, 2)
        .unwrap();
    assert_eq!(applied.settled, vec![true, true]);
    assert!(got_text(&applied.step, "after"));
    assert_eq!(bob.engine.epoch(&space()), Some(before + 1));
}

#[test]
fn of_two_competing_commits_every_reader_applies_the_one_the_committers_converge_on() {
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    let mut carol = new_account("carol");
    let mut dave = new_account("dave");
    found_with(&mut alice, &mut [&mut bob, &mut carol, &mut dave]);
    let ch = space();

    // Alice and Carol commit at the same epoch without seeing each other.
    let a_commit = rename(&mut alice, "alice wins", 100_000);
    let c_step = carol.engine.self_update(&ch, 100_000).unwrap();
    let c_commit = live_frames(&c_step).pop().expect("carol's commit");

    // The committers meet live and resolve by the min-hash tie-break.
    alice
        .engine
        .handle_inbound(
            &ch,
            &carol.id,
            &[&[TAG_LIVE][..], &c_commit].concat(),
            100_001,
        )
        .unwrap();
    carol
        .engine
        .handle_inbound(
            &ch,
            &alice.id,
            &[&[TAG_LIVE][..], &a_commit].concat(),
            100_001,
        )
        .unwrap();
    alice.engine.tick(200_000).unwrap();
    carol.engine.tick(200_000).unwrap();
    let agreed = alice.engine.space_context(&ch).unwrap();
    assert_eq!(agreed, carol.engine.space_context(&ch).unwrap());

    // Bob and Dave only ever see the relay: in either listing order, with either
    // commit stored first (within the window), both apply the agreed winner.
    let bob_frames = [frame(&a_commit, 10_000), frame(&c_commit, 15_000)];
    let dave_frames = [frame(&c_commit, 10_000), frame(&a_commit, 15_000)];
    for (reader, frames) in [(&mut bob, &bob_frames), (&mut dave, &dave_frames)] {
        let applied = reader
            .engine
            .apply_depot_frames(&ch, frames, 10_000 + DEPOT_COMMIT_WINDOW_MS, 1)
            .unwrap();
        assert_eq!(applied.settled, vec![true, true]);
        assert_eq!(reader.engine.space_context(&ch).unwrap(), agreed);
        assert_eq!(reader.engine.epoch(&ch), alice.engine.epoch(&ch));
    }

    // After the resolution, a post at the agreed epoch decrypts on Bob.
    let p = post(&mut alice, "agreed", 300_000);
    let applied = bob
        .engine
        .apply_depot_frames(&ch, &[frame(&p, 20_000)], 40_000, 2)
        .unwrap();
    assert!(got_text(&applied.step, "agreed"));
}

#[test]
fn a_competitor_stored_after_the_window_is_stale_even_with_a_lower_hash() {
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    let mut carol = new_account("carol");
    found_with(&mut alice, &mut [&mut bob, &mut carol]);
    let ch = space();
    let a_commit = rename(&mut alice, "first", 100_000);
    alice.engine.tick(200_000).unwrap();
    let c_step = carol.engine.self_update(&ch, 100_000).unwrap();
    let c_commit = live_frames(&c_step).pop().expect("carol's commit");

    // Carol's arrives long after Alice's (it never met Alice's in time): the
    // relay reader applies Alice's, as the live members did, whatever the hashes.
    let frames = [
        frame(&c_commit, 10_000 + DEPOT_COMMIT_WINDOW_MS + 1),
        frame(&a_commit, 10_000),
    ];
    let applied = bob
        .engine
        .apply_depot_frames(&ch, &frames, u64::MAX / 2, 1)
        .unwrap();
    assert_eq!(applied.settled, vec![true, true]);
    assert_eq!(bob.engine.space_context(&ch).unwrap().meta.name, "first");
    assert_eq!(
        bob.engine.space_context(&ch),
        alice.engine.space_context(&ch)
    );
    assert_eq!(bob.engine.epoch(&ch), alice.engine.epoch(&ch));
}

#[test]
fn our_own_staged_commit_read_back_from_the_relay_is_not_taken_as_applied() {
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    found_with(&mut alice, &mut [&mut bob]);
    let ch = space();
    let commit = rename(&mut alice, "mine", 100_000);
    assert!(alice.engine.has_pending_commit(&ch));
    let applied = alice
        .engine
        .apply_depot_frames(&ch, &[frame(&commit, 0)], u64::MAX / 2, 100_001)
        .unwrap();
    assert_eq!(applied.settled, vec![true]);
    // Still pending: only the settle window (or a peer's catch-up) finalizes it.
    assert!(alice.engine.has_pending_commit(&ch));
}

#[test]
fn garbage_and_another_spaces_frames_settle_without_harm() {
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    found_with(&mut alice, &mut [&mut bob]);
    let before = bob.engine.epoch(&space());
    let applied = bob
        .engine
        .apply_depot_frames(&space(), &[frame(b"not mls", 0), frame(&[], 0)], 0, 1)
        .unwrap();
    assert_eq!(applied.settled, vec![true, true]);
    assert_eq!(bob.engine.epoch(&space()), before);
}

/// Anyone who can write to the folder and seal for it (a member, or a former
/// member: the seal key comes from the space's topic key, which never changes)
/// can store a frame whose cleartext framing claims to be a commit at the
/// current epoch but that fails authentication. That frame must not open a
/// window that then discards the REAL commit stored after it: if no commit of
/// the window applies, later commits stay candidates.
#[test]
fn a_forged_commit_cannot_make_a_reader_discard_the_real_one() {
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    found_with(&mut alice, &mut [&mut bob]);
    let ch = space();
    let before = bob.engine.epoch(&ch).unwrap();
    let commit = rename(&mut alice, "real", 100_000);
    alice.engine.tick(200_000).unwrap();

    // Same framing (group id, epoch, commit content type), broken signature.
    let mut forged = commit.clone();
    let last = forged.len() - 1;
    forged[last] ^= 0x01;
    assert!(depot_frame_is_commit(&forged));

    let frames = [
        frame(&forged, 10_000),
        frame(&commit, 10_000 + DEPOT_COMMIT_WINDOW_MS + 1),
    ];
    let first = bob
        .engine
        .apply_depot_frames(&ch, &frames, 10_000 + 2 * DEPOT_COMMIT_WINDOW_MS + 2, 1)
        .unwrap();
    // The forged frame is settled (tried, refused); the real one is either
    // applied now or still held for its own window, never thrown away.
    assert!(first.settled[0]);
    let applied = if bob.engine.epoch(&ch) == Some(before + 1) {
        assert!(first.settled[1]);
        true
    } else {
        assert!(!first.settled[1], "the real commit was discarded");
        let again = bob
            .engine
            .apply_depot_frames(&ch, &frames[1..], u64::MAX / 2, 2)
            .unwrap();
        assert_eq!(again.settled, vec![true]);
        true
    };
    assert!(applied);
    assert_eq!(bob.engine.epoch(&ch), Some(before + 1));
    assert_eq!(bob.engine.space_context(&ch).unwrap().meta.name, "real");
}

// === The relay folder as commit sequencer (docs/sync-model.md D2) ===

fn wire(mls: &[u8]) -> Vec<u8> {
    [&[TAG_LIVE][..], mls].concat()
}

/// Two members commit at once; the LOWER-hash commit reaches the folder late
/// (after the window). The committers also meet live. Returns, per device in
/// [alice, bob, carol], its space context after everyone settled.
fn race(sequenced: bool) -> Vec<harmony_core_types::SpaceContext> {
    race_then(sequenced, false)
}

/// [`race`]; with `relay_fails`, the folder then stops working for everyone
/// (no sequencer) and the lower-hash commit the folder did not pick reaches
/// every member live, late.
fn race_then(sequenced: bool, relay_fails: bool) -> Vec<harmony_core_types::SpaceContext> {
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    let mut carol = new_account("carol");
    found_with(&mut alice, &mut [&mut bob, &mut carol]);
    let ch = space();
    for dev in [&mut alice, &mut bob, &mut carol] {
        dev.engine.set_commit_sequencer(&ch, sequenced);
    }
    let a_commit = rename(&mut alice, "alice", 100_000);
    let c_step = carol.engine.self_update(&ch, 100_000).unwrap();
    let c_commit = live_frames(&c_step).pop().expect("carol's commit");
    let a_low = harmony_relay::CommitId::of(&a_commit) < harmony_relay::CommitId::of(&c_commit);
    // The higher-hash commit is stored first; the lower one after the window.
    let (a_stored, c_stored) = if a_low {
        (10_000 + DEPOT_COMMIT_WINDOW_MS + 1, 10_000)
    } else {
        (10_000, 10_000 + DEPOT_COMMIT_WINDOW_MS + 1)
    };
    // The committers meet live.
    alice
        .engine
        .handle_inbound(&ch, &carol.id, &wire(&c_commit), 100_001)
        .unwrap();
    carol
        .engine
        .handle_inbound(&ch, &alice.id, &wire(&a_commit), 100_001)
        .unwrap();
    alice.engine.tick(200_000).unwrap();
    carol.engine.tick(200_000).unwrap();
    // Everyone reads the folder. A reader never fetches its own files; while
    // the folder sequences, the runner hands its own commit back.
    let server_now = 10_000 + 2 * DEPOT_COMMIT_WINDOW_MS + 10;
    let all = [frame(&a_commit, a_stored), frame(&c_commit, c_stored)];
    for (dev, own) in [(&mut alice, 0usize), (&mut bob, 2), (&mut carol, 1)] {
        let frames: Vec<DepotFrame> = all
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != own || sequenced)
            .map(|(_, f)| f.clone())
            .collect();
        dev.engine
            .apply_depot_frames(&ch, &frames, server_now, 200_100)
            .unwrap();
        dev.engine.tick(300_000).unwrap();
    }
    if relay_fails {
        let picked = alice.engine.space_context(&ch).unwrap();
        let (low, from) = if a_low {
            (&a_commit, alice.id.clone())
        } else {
            (&c_commit, carol.id.clone())
        };
        for dev in [&mut alice, &mut bob, &mut carol] {
            dev.engine.set_commit_sequencer(&ch, false);
            dev.engine
                .handle_inbound(&ch, &from, &wire(low), 400_000)
                .unwrap();
            dev.engine.tick(500_000).unwrap();
            assert_eq!(
                dev.engine.space_context(&ch).unwrap(),
                picked,
                "the folder's winner stands"
            );
        }
    }
    [&alice, &bob, &carol]
        .iter()
        .map(|d| d.engine.space_context(&ch).unwrap())
        .collect()
}

/// F9, kept as the residual of members on different rules: without the folder
/// as sequencer, the committers settle live on the lower hash while a reader
/// of the folder applies the one stored in the window, and the space forks.
#[test]
fn without_the_sequencer_a_late_lower_hash_forks_the_space() {
    let contexts = race(false);
    assert_eq!(
        contexts[0], contexts[2],
        "the committers agree with each other"
    );
    assert_ne!(contexts[0], contexts[1], "but not with the folder's reader");
}

/// D2: with the folder sequencing commits, every member applies the folder's
/// winner (the commit stored within the window), even the committer whose own
/// commit has the lower hash.
#[test]
fn with_the_sequencer_everyone_applies_the_folders_winner() {
    let contexts = race(true);
    assert_eq!(contexts[0], contexts[1]);
    assert_eq!(contexts[1], contexts[2]);
}

/// R18 never overturns a commit the folder picked: once the relay fails, the
/// lower-hash commit it did not pick reaches everyone late, and nobody rolls
/// back to it (a member still following the folder would not, and the space
/// would split).
#[test]
fn a_commit_the_folder_picked_is_not_rolled_back_when_the_relay_fails() {
    let after = race_then(true, true);
    assert_eq!(after[0], after[1]);
    assert_eq!(after[1], after[2]);
}

/// While the folder sequences commits the settle timer never finalizes our
/// own commit: only the folder does, once its window closes on it.
#[test]
fn with_the_sequencer_only_the_folder_finalizes_our_commit() {
    let mut alice = new_account("alice");
    let mut bob = new_account("bob");
    found_with(&mut alice, &mut [&mut bob]);
    let ch = space();
    alice.engine.set_commit_sequencer(&ch, true);
    let before = alice.engine.epoch(&ch).unwrap();
    let commit = rename(&mut alice, "mine", 100_000);
    alice.engine.tick(1_000_000).unwrap();
    assert!(alice.engine.has_pending_commit(&ch), "no timer finalize");
    let held = alice
        .engine
        .apply_depot_frames(&ch, &[frame(&commit, 50_000)], 50_000, 1_000_001)
        .unwrap();
    assert_eq!(held.settled, vec![false], "inside the window: held");
    assert!(alice.engine.has_pending_commit(&ch));
    alice
        .engine
        .apply_depot_frames(
            &ch,
            &[frame(&commit, 50_000)],
            50_000 + DEPOT_COMMIT_WINDOW_MS,
            1_000_002,
        )
        .unwrap();
    assert!(!alice.engine.has_pending_commit(&ch));
    assert_eq!(alice.engine.epoch(&ch), Some(before + 1));
    // A commit from gossip is left for the folder.
    bob.engine.set_commit_sequencer(&ch, true);
    bob.engine
        .handle_inbound(&ch, &alice.id, &wire(&commit), 1_000_003)
        .unwrap();
    bob.engine.tick(2_000_000).unwrap();
    assert_eq!(bob.engine.epoch(&ch), Some(before));
}
