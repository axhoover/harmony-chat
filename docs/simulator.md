# The multi-device simulator (`crates/sim`)

Started 2026-12-25 as the first part of option 1 in [preventing-bugs.md](preventing-bugs.md)
and of the simulator plan in [sync-model.md](sync-model.md) §7. The TLA+ modules check
the sync RULES on a small abstract model; the simulator checks the CODE: it runs real
engines and looks for a schedule that breaks a property.

## What it runs

- **Devices.** `Config::accounts` accounts with one device each, plus
  `Config::linked` extra devices of the first account (linked through the same
  certify and keystore steps as the app). Each device is a real `Engine` over a
  `MemoryStore`, with real MLS (the post-quantum suite), the real relay buffer and
  catch-up, and its own keystore file in a temp dir.
- **Space.** Device 0 founds one space and adds every other device by KeyPackage and
  Welcome over a lossless network; the run starts once every device is at one epoch.
- **Network.** A broadcast becomes one packet per other online device. A device that
  is offline misses it (as on gossip); while the schedule runs each copy is lost with
  `drop_permille`. Links interleave freely; each link is first in, first out (one
  QUIC connection) unless `reorder` is set.
- **Schedule.** Each step advances time 50 to 450 ms and picks one action by weight
  (`Weights`): post, deliver one packet, go offline, come back, catch up from every
  online device, restart (the engine is rebuilt from its store with a fresh relay
  run: memory lost, store kept), stage a self-update commit, or let time pass and
  tick everyone. Like the runner, a device that reports "behind" or comes back
  online schedules a catch-up, which runs at a random later step.
- **Heal and check.** After `steps` actions every device comes back, nothing is lost
  any more, and rounds of tick, deliver and catch-up-from-everyone run until a round
  changes nothing. Then:
  - **P1 agreement:** one epoch, one group (the same MLS epoch authenticator, RFC 9420
    §8.7, so two sides at the same epoch NUMBER count as a split, `Violation::Forked`)
    and one space context everywhere, no commit pending;
  - **P3 delivery:** every post a device sent (and saw echoed) is held by every device;
  - **P4 convergence:** every device holds the same set of ops.

  A failure prints the seed, the violations and the trace (the last 80 lines, or
  all with `SIM_FULL_TRACE=1`): actions, the epoch of each post, commits applied and
  finalized, "behind", and every warning an engine raised.

The schedule is a pure function of the seed. The engines use the OS random number
generator for key material, so commit hashes (and the winner of a commit conflict)
can differ between two runs of one seed: a failing seed is very likely, not certain,
to fail again. Directed tests (below) do not depend on it.

## Three kinds of test

| File | What it holds | When it changes |
|---|---|---|
| `tests/seeded.rs` | `seeded_runs_deliver_every_post_to_every_device_today`: seeds 1 to 3 (more with `SIM_SEEDS=a..b`) of the configuration that must hold now. `explore_every_dimension` (ignored) runs everything and reports | A PR that closes a gap switches its dimension on in `must_hold()` |
| `tests/known_gaps.rs` | One test per gap the simulator found. While a gap is open its test asserts the loss STILL happens (as `spec/tla/check.sh` expects a failing configuration); F2b and F11 are closed and their tests now guard the fix | The PR that closes a gap makes its test fail: flip it into a guard |
| `tests/directed.rs` | Situations driven step by step with `Sim` (`send`, `lose_where`, `deliver_where`, `self_update`, `advance`, `set_online`, `restart_device`, `catch_up_from_all`, `settle_and_check`) | Add one with every sync bug fix: the failing test it starts from |

Commands:

```
cargo test -p harmony-sim                                    # what CI runs (about a minute in debug)
SIM_SEEDS=1..50 cargo test -p harmony-sim --test seeded -- --ignored --nocapture
SIM_SEED=8 SIM_FULL_TRACE=1 cargo test -p harmony-sim --test seeded replay -- --ignored --nocapture
```

`explore_every_dimension` also takes `SIM_REORDER=1` (any delivery order) and
`SIM_DROP=n` (loss in per mille, default 50); `replay` takes `SIM_EXPLORE=1` to replay a
seed of the exploration rather than of `must_hold()`. `Config::
catch_up_before_send` (a device receives what is in flight to it and catches up before
it posts) is still there for keeping posting-before-catch-up out of a directed run.

The heal runs at least `HEAL_MIN_MS` (3 minutes) of simulated time, so that repairs
driven by acknowledgements and resends (D4: an ack 2 s after a change, a resend once an
ack made 30 s after the send still lacks the op) get their turn.

## What the runs found (2026-12-25, rerun on D4 + D5 2026-12-26)

Every loss in roughly 60 runs was traced to one of these. Single-dimension runs first
(drops only, offline only, restarts only, commits only), then everything at once.

| Finding | How it shows | Status |
|---|---|---|
| **F11 (new)**: OpenMLS keeps a skipped message's key only until the receiver has read 5 newer messages from that sender (`out_of_order_tolerance`, default 5; `crypto` never sets it) | One lost frame, then five live posts from the same person, then catch-up: the holders serve the frame but it can never be decrypted. Also after an offline gap when live frames beat the catch-up. Raising the tolerance in a local experiment made every such loss go away | **fixed** by D4 + D5 (PR 82, protocol 30): the author resends an op a device's acknowledgement lacks, as a new MLS generation; the tolerance stays 5. `known_gaps.rs` guards it |
| **F2b** (known) | A device posts after losing a frame: its post acknowledges the frame, holders prune it. Also when the frame was still in flight to it, or arrived at an epoch it had not reached yet | **fixed** by explicit acknowledgements (a device acknowledges only what it decrypted); `known_gaps.rs` guards it |
| **F3 residual** (known) | A member two commits behind posts; members two epochs ahead cannot read it (one past epoch is kept, D1) | D1 keeps one past epoch; the D4 resend repairs it while the author keeps the op |
| **Queued post lost on restart (new, 2026-12-26)** | A post sent while our own commit is pending waits in memory; it had no op number yet, so a restart before the commit finished lost it for good (nothing to resend) | **fixed**: a queued post is numbered and linked when queued, so the D4 resend covers it. `directed.rs` guards it |
| **F10** (known) | Peer buffers are memory only: when every holder of a post restarts before the device that missed it comes back, catch-up has nothing to serve | the D4 resend repairs it while the author keeps the op (up to 5 resends in 3 days) |
| **F8 / DEFERRED #6** (known) | Two members self-update at one epoch and one competing commit is lost during the settle window: each finalizes its own and the space forks ("Membership tag is invalid" on every later catch-up). Reached with 5% loss | **fixed** by R18 (roll back to the fork point and replay the winner); `directed.rs` guards it, also across restarts. Seeds 1 to 400 pass with commits, 5% loss, offline gaps and restarts; 1 to 200 also with any delivery order, and with 15% loss |

Since R18 (2026-12-26), `must_hold()` (what CI runs) has every dimension the simulator
models switched on: lost frames, offline gaps, restarts, posting before catching up and
concurrent self-update commits.

What did NOT fail before D4: lossless runs with interleaved links, linked devices and catch-ups;
a committer's settle window against posts made before, during and after others applied
its commit (`directed.rs`, four situations, including the real 30 s / 3 s windows and
a committer that goes offline mid-commit).

## Not modelled yet

- Runner services (downloads, the relay folder, private-channel follow, linked spaces,
  calls): they need a transport seam in the runner first.
- Carriers other than live gossip and peer catch-up: the relay folder, newcomer
  bundles, link history, direct routes.
- Membership changes (adds, removes, leaves, bans), roles and space-context edits;
  an older build; P2 and P5 to P9.
- The engine's own randomness: a seeded `OsRng` replacement would make every run
  replay exactly.
