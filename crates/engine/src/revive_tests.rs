//! In-crate restart-revival tests (MEDIUM-1): the engine reconciles an orphaned
//! crypto pending commit on `Engine::new` so a peer that closed/crashed inside the
//! commit settle window does NOT come back with a wedged channel.
//!
//! These live in-crate (not in `tests/engine.rs`) because manufacturing a
//! persisted-while-pending group blob needs the crypto layer directly
//! (`ChannelGroup` + `signer_from_device`) seeded into a `MemoryStore` so
//! `Engine::new`'s revive loop reads it back. Deterministic + offline: the OpenMLS
//! material is random per run, but every assertion is on a deterministic OUTCOME
//! (pending-commit flag, and whether a fresh commit can stage).

use harmony_core_types::ChannelId;
use harmony_crypto::{signer_from_device, ChannelGroup};
use harmony_identity::Keystore;
use harmony_store::{GroupStateStore, MemoryStore};

use crate::{Engine, EngineConfig};

fn channel() -> ChannelId {
    ChannelId("revive".to_string())
}

/// Build a `MemoryStore` already holding a group blob for `channel` that carries a
/// STAGED-but-unmerged pending commit — exactly the on-disk state a peer leaves if
/// it persists during the settle window. Built from `keystore`'s OWN identity/signer
/// (mirroring `Engine::new`) so the revived member is real (its leaf identity ==
/// the engine's `me`, satisfying the leaf-binding rule).
fn store_with_orphaned_pending(keystore: &Keystore, channel: &ChannelId) -> MemoryStore {
    let seed = keystore.export_device_seed();
    let signer = signer_from_device(&seed, &keystore.device_key());
    let credential = keystore.credential().expect("credential");

    let mut group = ChannelGroup::create(channel, &signer, &credential).expect("create group");
    // Stage a self-update without merging it -> the provider storage (which is
    // what gets persisted) now carries a pending commit.
    let _commit = group.self_update(&signer).expect("stage pending commit");
    assert!(
        group.has_pending_commit(),
        "precondition: the persisted state carries a pending commit"
    );
    let entries = group.state_entries().expect("state entries");
    // Round-trip the state: prove OpenMLS actually PERSISTS the staged commit (so the
    // engine's discard-on-revive is meaningful, not a vacuous no-op). If this ever
    // regresses — a future OpenMLS dropping the pending commit on save/load — this
    // assertion fails loudly instead of the un-wedge test passing for the wrong reason.
    assert!(
        ChannelGroup::load_state(channel, entries.clone())
            .expect("reload state")
            .has_pending_commit(),
        "state_entries/load_state must round-trip the staged pending commit"
    );

    let mut store = MemoryStore::new();
    store
        .save_state(
            channel,
            harmony_store::GroupStateWrite {
                replace: true,
                put: &entries,
                delete: &[],
            },
            None,
        )
        .expect("seed group state");
    store
}

/// FALLBACK path (a staged commit WITHOUT its pending-commit record, which the engine
/// always saves alongside — so only a corrupt store gets here; the normal path
/// RESUMES the commit, see `restart_mid_commit_*` in `tests/engine.rs`).
/// On revive, the engine discards the orphaned crypto pending commit so the channel
/// is NOT wedged: `has_pending_commit` is false AND a fresh `self_update` succeeds
/// (before the fix, OpenMLS would refuse the second pending commit forever).
#[test]
fn revive_discards_orphaned_pending_commit_and_unwedges() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keystore.json");
    let keystore = Keystore::create(&path, "reviver", "correct horse").expect("create keystore");
    let ch = channel();

    let store = store_with_orphaned_pending(&keystore, &ch);

    // Revive. The reconciliation runs inside `Engine::new`.
    let mut engine = Engine::new(
        keystore,
        store,
        EngineConfig::default(),
        crate::test_relay_instance(),
    )
    .expect("engine revives");

    // (a) The orphan was reconciled: no pending commit remains.
    assert!(
        !engine.has_pending_commit(&ch),
        "revive must discard the orphaned crypto pending commit"
    );

    // (b) The channel is USABLE again: a fresh commit stages without error. Before
    // the fix this returned a crypto error (OpenMLS refusing a second pending commit)
    // — the wedge.
    engine
        .self_update(&ch, 1_000)
        .expect("a fresh self_update succeeds -> the channel is not wedged");
    assert!(
        engine.has_pending_commit(&ch),
        "the fresh self_update is now the (engine-tracked) pending commit"
    );
}
