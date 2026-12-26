// Integration tests are test-only code; clippy's allow-*-in-tests does not reach
// `tests/` (rust-clippy#13981), so opt this file out of the panic-family denies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! EXPECTED OUTCOMES for gaps that are open today (docs/simulator.md), in the
//! style of `spec/tla/check.sh`: each test reproduces the loss on real engines
//! and asserts that it STILL happens. The PR that closes a gap makes its test
//! fail; flip the assertion there, so the test then guards the fix.

use harmony_sim::{Config, Sim};

fn print_trace(sim: &Sim) {
    for line in sim.trace() {
        println!("{line}");
    }
}

/// F2b (docs/sync-model.md): acknowledgements are implicit. Device 1 loses a
/// post of device 0, then posts itself, which acknowledges everything the
/// holders buffered; they prune the post and device 1's catch-up has nothing
/// left to give. The person on device 1 never sees the post.
#[test]
fn known_gap_f2b_a_post_lost_before_you_post_is_never_seen() {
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
    assert!(
        !sim.holds(1, &lost).unwrap(),
        "F2b looks fixed: device 1 now gets the post. Flip this test into a guard."
    );
    assert!(!violations.is_empty());
}

/// NEW (found by the simulator, 2026-12-25): OpenMLS keeps a receiver's key for
/// a skipped message while it has read fewer than 5 newer ones from that sender
/// (`SenderRatchetConfiguration` default out_of_order_tolerance = 5; crypto
/// leaves it at the default). Device 1 loses ONE post of device 0, hears the
/// next five live, then catches up: every holder still serves the lost post, but
/// device 1 can never decrypt it, and its person never sees it.
#[test]
fn known_gap_one_lost_post_followed_by_five_more_is_never_seen() {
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
    print_trace(&sim);
    assert!(
        !sim.holds(1, &lost).unwrap(),
        "the out-of-order gap looks fixed: device 1 now reads the post. Flip this test into a guard."
    );
}

/// The same window, the edge: with FOUR newer posts heard live the lost one is
/// still readable after the catch-up.
#[test]
fn one_lost_post_followed_by_four_more_is_still_seen_after_catch_up() {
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
