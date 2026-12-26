// Integration tests are test-only code; clippy's allow-*-in-tests does not reach
// `tests/` (rust-clippy#13981), so opt this file out of the panic-family denies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Directed situations on real engines (docs/simulator.md): each drives a
//! [`Sim`] step by step into one situation the seeded runs found or that a
//! commit makes delicate, and checks what the person would see.

use harmony_sim::{Config, Sim};

/// Two accounts, one device each, no linked devices, no loss.
fn two_accounts() -> Config {
    Config {
        accounts: 2,
        linked: 0,
        ..Config::default()
    }
}

fn print_trace(sim: &Sim) {
    for line in sim.trace() {
        println!("{line}");
    }
}

/// Device 0 stages a self-update; device 1 still posts at the old epoch while
/// the commit settles. Device 0 must hold the post.
#[test]
fn committer_gets_posts_made_during_its_settle_window() {
    let mut sim = Sim::new(two_accounts(), 7).unwrap();
    sim.self_update(0).unwrap();
    sim.deliver_where(|_, _| true).unwrap();
    let post = sim.send(1).unwrap().unwrap();
    sim.deliver_where(|_, _| true).unwrap();
    let w = sim.settle_window_ms();
    sim.advance(w + 1).unwrap();
    sim.deliver_where(|_, _| true).unwrap();
    print_trace(&sim);
    assert!(sim.holds(0, &post).unwrap(), "committer never got the post");
}

/// The real settle windows: the committer waits 30 s, everyone else applies a
/// foreign commit after 3 s. A post made in between is at an epoch the
/// committer has not reached; the runner answers "behind" with a catch-up.
#[test]
fn committer_gets_posts_made_after_others_applied_its_commit() {
    let mut c = two_accounts();
    c.engine.settle_window_ms = 30_000;
    c.engine.passive_settle_window_ms = 3_000;
    let mut sim = Sim::new(c, 7).unwrap();
    sim.self_update(0).unwrap();
    sim.deliver_where(|_, _| true).unwrap();
    sim.advance(3_001).unwrap();
    sim.deliver_where(|_, _| true).unwrap();
    let post = sim.send(1).unwrap().unwrap();
    sim.deliver_where(|_, _| true).unwrap();
    // The runner's answer to BehindDetected.
    sim.catch_up_from_all(0).unwrap();
    sim.deliver_where(|_, _| true).unwrap();
    sim.advance(30_000).unwrap();
    sim.deliver_where(|_, _| true).unwrap();
    print_trace(&sim);
    assert!(sim.holds(0, &post).unwrap(), "committer never got the post");
}

/// A post from the epoch the committer just left arrives after its commit
/// finalized: the previous epoch is kept (D1), so it is read.
#[test]
fn committer_reads_a_post_from_the_epoch_it_just_left() {
    let mut sim = Sim::new(two_accounts(), 7).unwrap();
    sim.self_update(0).unwrap();
    let post = sim.send(1).unwrap().unwrap();
    let w = sim.settle_window_ms();
    sim.advance(w + 1).unwrap();
    sim.deliver_where(|from, _| from == 1).unwrap();
    sim.deliver_where(|_, _| true).unwrap();
    print_trace(&sim);
    assert!(
        sim.holds(0, &post).unwrap(),
        "committer dropped a post from the epoch it just left"
    );
}

/// The committer goes offline before its commit settles; a post is made at the
/// old epoch. Back online, the committer finalizes, catches up and reads it.
#[test]
fn committer_back_from_offline_reads_a_post_from_the_old_epoch() {
    let mut sim = Sim::new(two_accounts(), 7).unwrap();
    sim.self_update(0).unwrap();
    sim.set_online(0, false).unwrap();
    let post = sim.send(1).unwrap().unwrap();
    sim.deliver_where(|_, _| true).unwrap();
    sim.advance(2_000).unwrap();
    let violations = sim.settle_and_check().unwrap();
    print_trace(&sim);
    assert!(violations.is_empty(), "{violations:?}");
    assert!(sim.holds(0, &post).unwrap());
}

/// A post made while our own commit is in flight waits for the commit to
/// settle (it would be dropped at the old epoch). If the app restarts before
/// then, the post is still on our screen, so it must still go out.
#[test]
fn a_post_waiting_for_our_commit_is_sent_after_a_restart() {
    let mut sim = Sim::new(two_accounts(), 7).unwrap();
    sim.self_update(0).unwrap();
    let post = sim.send(0).unwrap().unwrap();
    sim.restart_device(0).unwrap();
    let violations = sim.settle_and_check().unwrap();
    print_trace(&sim);
    assert!(violations.is_empty(), "{violations:?}");
    assert!(sim.holds(1, &post).unwrap(), "the waiting post was lost");
}

/// Two members self-update in the same epoch and their commits never reach
/// each other before the settle window ends: both finalize, the space splits,
/// and each side posts. Once the commits cross (catch-up), the losing side
/// rolls back to the fork point and takes the winner (rule R18), and every
/// post reaches every device.
#[test]
fn a_split_from_lost_competing_commits_heals_and_loses_no_post() {
    let mut sim = Sim::new(
        Config {
            accounts: 3,
            linked: 0,
            ..Config::default()
        },
        7,
    )
    .unwrap();
    sim.self_update(0).unwrap();
    sim.self_update(1).unwrap();
    sim.lose_where(|from, to| (from == 0 && to == 1) || (from == 1 && to == 0));
    sim.deliver_where(|_, _| true).unwrap();
    let w = sim.settle_window_ms();
    sim.advance(w + 1).unwrap();
    sim.deliver_where(|_, _| true).unwrap();
    assert!(sim.groups().unwrap() > 1, "the space did not split");
    let a = sim.send(0).unwrap().unwrap();
    let b = sim.send(1).unwrap().unwrap();
    sim.deliver_where(|_, _| true).unwrap();
    let violations = sim.settle_and_check().unwrap();
    print_trace(&sim);
    assert!(violations.is_empty(), "{violations:?}");
    for d in 0..3 {
        assert!(sim.holds(d, &a).unwrap() && sim.holds(d, &b).unwrap());
    }
}

/// The same split, but both committers restart before they hear each other:
/// the fork points are on disk, so the split still heals.
#[test]
fn a_split_heals_after_the_committers_restart() {
    let mut sim = Sim::new(
        Config {
            accounts: 3,
            linked: 0,
            ..Config::default()
        },
        7,
    )
    .unwrap();
    sim.self_update(0).unwrap();
    sim.self_update(1).unwrap();
    sim.lose_where(|from, to| (from == 0 && to == 1) || (from == 1 && to == 0));
    sim.deliver_where(|_, _| true).unwrap();
    let w = sim.settle_window_ms();
    sim.advance(w + 1).unwrap();
    sim.deliver_where(|_, _| true).unwrap();
    assert!(sim.groups().unwrap() > 1, "the space did not split");
    sim.restart_device(0).unwrap();
    sim.restart_device(1).unwrap();
    let violations = sim.settle_and_check().unwrap();
    print_trace(&sim);
    assert!(violations.is_empty(), "{violations:?}");
}
