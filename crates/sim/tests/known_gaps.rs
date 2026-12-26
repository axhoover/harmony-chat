// Integration tests are test-only code; clippy's allow-*-in-tests does not reach
// `tests/` (rust-clippy#13981), so opt this file out of the panic-family denies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Gaps the simulator found (docs/simulator.md), in the style of
//! `spec/tla/check.sh`. A gap that is open today is a test that reproduces the
//! loss on real engines and asserts that it STILL happens; the PR that closes
//! it flips the assertion, so the test then guards the fix. F2b and F11 were
//! closed by D4 + D5 (protocol 30), forks when a competing commit is lost by
//! R18 (guarded in `directed.rs`); no gap the simulator can reach is open now,
//! and `seeded.rs`'s `must_hold()` switches every dimension on.

use harmony_sim::{Config, Sim};

fn print_trace(sim: &Sim) {
    for line in sim.trace() {
        println!("{line}");
    }
}

/// F2b (docs/sync-model.md), fixed by D4 + D5 (explicit acknowledgements):
/// device 1 loses a post of device 0, then posts itself. Before, that post
/// acknowledged everything the holders buffered, they pruned the lost post and
/// device 1 never saw it. Now a device acknowledges only what it decrypted.
#[test]
fn a_post_lost_before_you_post_still_reaches_you() {
    let mut sim = Sim::new(
        Config {
            accounts: 3,
            linked: 0,
            ..Config::default()
        },
        7,
    )
    .unwrap();
    let lost = sim.send(0).unwrap().unwrap();
    sim.lose_where(|_, to| to == 1);
    sim.deliver_where(|_, _| true).unwrap();
    for d in [1, 2, 0] {
        sim.send(d).unwrap().unwrap();
        sim.deliver_where(|_, _| true).unwrap();
    }
    let violations = sim.settle_and_check().unwrap();
    print_trace(&sim);
    assert!(sim.holds(1, &lost).unwrap());
    assert!(violations.is_empty(), "{violations:?}");
}

/// F11 (found by the simulator, 2026-12-25): OpenMLS keeps a receiver's key
/// for a skipped message only while it has read fewer than 5 newer ones from
/// that sender (`SenderRatchetConfiguration` default out_of_order_tolerance =
/// 5; crypto leaves it at the default). Device 1 loses ONE post of device 0
/// and hears the next five live, so a catch-up of the original frame can never
/// be decrypted. The author's resend (D4: re-encrypted as a new generation once
/// device 1's acknowledgement shows the op missing) repairs it.
#[test]
fn one_lost_post_followed_by_five_more_is_repaired_by_a_resend() {
    let mut sim = Sim::new(
        Config {
            accounts: 2,
            linked: 0,
            ..Config::default()
        },
        7,
    )
    .unwrap();
    let lost = sim.send(0).unwrap().unwrap();
    sim.lose_where(|_, to| to == 1);
    for _ in 0..5 {
        sim.send(0).unwrap().unwrap();
        sim.deliver_where(|_, _| true).unwrap();
    }
    sim.catch_up_from_all(1).unwrap();
    sim.deliver_where(|_, _| true).unwrap();
    assert!(
        !sim.holds(1, &lost).unwrap(),
        "the catch-up alone now repairs F11: the out-of-order window changed"
    );
    let violations = sim.settle_and_check().unwrap();
    print_trace(&sim);
    assert!(sim.holds(1, &lost).unwrap());
    assert!(violations.is_empty(), "{violations:?}");
}

/// The edge of the same window: with FOUR newer posts heard live the lost one
/// is still readable from the catch-up, no resend needed.
#[test]
fn one_lost_post_followed_by_four_more_is_seen_after_catch_up() {
    let mut sim = Sim::new(
        Config {
            accounts: 2,
            linked: 0,
            ..Config::default()
        },
        7,
    )
    .unwrap();
    let lost = sim.send(0).unwrap().unwrap();
    sim.lose_where(|_, to| to == 1);
    for _ in 0..4 {
        sim.send(0).unwrap().unwrap();
        sim.deliver_where(|_, _| true).unwrap();
    }
    sim.catch_up_from_all(1).unwrap();
    sim.deliver_where(|_, _| true).unwrap();
    print_trace(&sim);
    assert!(sim.holds(1, &lost).unwrap());
}
