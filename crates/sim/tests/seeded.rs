// Integration tests are test-only code; clippy's allow-*-in-tests does not reach
// `tests/` (rust-clippy#13981), so opt this file out of the panic-family denies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Seeded runs (docs/simulator.md). CI runs a few seeds of the configuration
//! that must hold today; `SIM_SEEDS=1..200 cargo test -p harmony-sim --release
//! -- --ignored` explores more, with any dimension switched on.

use harmony_sim::{run, Config};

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

/// What must hold TODAY: concurrent posting on interleaved links, lost
/// frames, offline gaps, restarts, posting before catching up, time passing, a
/// linked device and competing self-update commits (since rule R18 heals the
/// splits they cause): what `explore_every_dimension` runs without
/// `SIM_REORDER`.
fn must_hold() -> Config {
    Config {
        drop_permille: 50,
        catch_up_before_send: false,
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
    if let Some(d) = std::env::var("SIM_DROP").ok().and_then(|d| d.parse().ok()) {
        config.drop_permille = d;
    }
    config.reorder = std::env::var_os("SIM_REORDER").is_some();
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
/// `SIM_SEED=8 SIM_FULL_TRACE=1 cargo test -p harmony-sim --test seeded replay -- --ignored --nocapture`
/// (`SIM_EXPLORE=1` replays `explore_every_dimension`'s configuration instead).
fn replay_must_hold_seed() {
    let seed: u64 = std::env::var("SIM_SEED").unwrap().parse().unwrap();
    let config = if std::env::var_os("SIM_EXPLORE").is_some() {
        Config {
            drop_permille: 50,
            ..Config::default()
        }
    } else {
        must_hold()
    };
    println!("{}", run(&config, seed).unwrap());
}
