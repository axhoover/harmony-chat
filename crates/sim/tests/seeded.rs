// Integration tests are test-only code; clippy's allow-*-in-tests does not reach
// `tests/` (rust-clippy#13981), so opt this file out of the panic-family denies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Seeded runs (docs/simulator.md). CI runs a few seeds of the configuration
//! that must hold today; `SIM_SEEDS=1..200 cargo test -p harmony-sim --release
//! -- --ignored` explores more, with any dimension switched on.

use harmony_sim::{run, Config, Weights};

/// Seeds from `SIM_SEEDS` ("a..b", inclusive) or the default.
fn seeds(default: std::ops::RangeInclusive<u64>) -> std::ops::RangeInclusive<u64> {
    std::env::var("SIM_SEEDS")
        .ok()
        .and_then(|s| {
            let (a, b) = s.split_once("..")?;
            Some(a.trim().parse().ok()?..=b.trim().parse().ok()?)
        })
        .unwrap_or(default)
}

/// What must hold TODAY: concurrent posting on interleaved links, catch-ups,
/// time passing, and a linked device. Each open gap keeps a dimension out, and
/// the PR that closes it switches that dimension on here:
/// - lost frames and offline gaps: the MLS out-of-order window
///   (`known_gaps.rs`; one lost post followed by five more from the same person);
/// - posting before catching up: F2b (`catch_up_before_send`);
/// - restarts: F10, peer buffers live in memory only (D4);
/// - commits: the F3 residual (a post two epochs old) and forks when a
///   competing commit is lost (DEFERRED.md #6).
fn must_hold() -> Config {
    Config {
        drop_permille: 0,
        catch_up_before_send: true,
        weights: Weights {
            offline: 0,
            online: 0,
            restart: 0,
            commit: 0,
            ..Weights::default()
        },
        ..Config::default()
    }
}

#[test]
fn seeded_runs_deliver_every_post_to_every_device_today() {
    for seed in seeds(1..=3) {
        let report = run(&must_hold(), seed).unwrap();
        assert!(report.passed(), "{report}");
    }
}

/// Every dimension on, the known gaps included: reports what fails. Never
/// fails itself; read its output.
#[test]
#[ignore]
fn explore_every_dimension() {
    let mut config = Config {
        drop_permille: 50,
        ..Config::default()
    };
    config.reorder = std::env::var_os("SIM_REORDER").is_some();
    config.catch_up_before_send = std::env::var_os("SIM_NO_F2B").is_some();
    let mut failed = 0;
    for seed in seeds(1..=20) {
        let report = run(&config, seed).unwrap();
        if report.passed() {
            println!("seed {seed}: ok ({} posts)", report.sent);
        } else {
            failed += 1;
            println!("{report}");
        }
    }
    println!("{failed} seed(s) failed");
}

#[test]
#[ignore]
/// Replay one seed of the must-hold configuration with its trace:
/// `SIM_SEED=8 SIM_FULL_TRACE=1 cargo test -p harmony-sim --test seeded replay -- --ignored --nocapture`.
fn replay_must_hold_seed() {
    let seed: u64 = std::env::var("SIM_SEED").unwrap().parse().unwrap();
    println!("{}", run(&must_hold(), seed).unwrap());
}
