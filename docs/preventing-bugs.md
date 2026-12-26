# Preventing bugs: what went wrong and what catches it

This is a study of the bugs Harmony actually had from December 2026 (protocol 8 to 28),
grouped by root cause, with the check that would have caught each group before merge.
It is the reason behind the "Preventing bugs" rules in `CLAUDE.md` and the questions in
`.github/pull_request_template.md`. Update the table when a bug of a new kind turns up.

Sources: the fix PRs (#5, #11, #22, #44, #45, #49, #52, #56, #61, #63, #68, #72, #74, #78),
the sync-model findings F1 to F10 (`docs/sync-model.md` §6), the logic review L1 to L12,
the security audit A1 to A4 (`docs/security-audit-2026-12.md`) and the GUI test rounds.

## What found the bugs

Almost none were caught by CI at the time they were written. They were found after merge by
four things: the multi-user GUI rig (PRs #56, #63 and two later rounds), reading code against
a model (sync F1 to F10, logic L1 to L12), the security audit (A1 to A4), and Alex using the
app (the iPhone photo, #68; the keychain prompt, #49; screen recording after an update, #61).
More example tests of the same shape would not have helped: the suite already had about
1,100 tests. What was missing were the *situations* the tests never set up.

## Root causes

| Group | Bugs | Situation the tests never set up | What would have caught it |
|---|---|---|---|
| **A. Account vs device** | #68 own-account files skipped; F2 buffer acks per account; F4 presence/share per account; F6 profile ties across devices; L5 one device leaving ends the person's call; L11 linked device misses new spaces; L12 linked device not dialled for voice; F7 settings stay on one device | One person with **two devices**. Identity v2 changed "author" from a device to an account; code keyed by `IdentityId` kept working with one device per person | Every multi-party scenario run with one person as two linked devices (simulator dimension) |
| **B. One carrier** | F1 downloads only on live gossip; #56 profiles not relayed; #56 quiet member's frames pruned; #56 calls dial only invite-learned peers; F2b implicit acks; F3 op after a commit lost; F5 delivery mark never revised; #56 "Not sent" after a bundle delivered it | The same op arriving by **another carrier** (catch-up, relay folder, bundle, link history, direct route) or **late** | Level-triggered rule (already in the sync model) + a simulator that varies the carrier |
| **C. Lifecycle** | #11 restart mid-commit forks; #63 quitting sent no goodbye; #56 removed member never told; #56 pending join showed a fake space; #22 shutdown hang; fresh store missing two tables; L10 member offline past a deletion keeps a zombie space; restart within 11 min reads "unknown" | **Quit, restart, crash, remove, leave, rejoin, or be offline** in the middle of a flow; a fresh store vs a reopened one | Restart and offline faults injected at every step (simulator); one fresh-vs-reopened store test |
| **D. Rule not checked by every receiver, or off by one** | A1 commit moves a leaf to another account; A3/L1 op at exactly `MAX_LOGICAL` pins every clock; A4 percent-encoded URL bypass; L3 roles survive a kick; L8 ownership to a non-member; L7 op judged by today's roles; L9 bans miss private channels; Moderate without rank check; #121 backdated emoji | A **hostile member** sending what an honest client never sends; values **at** the limit | Adversarial review on every protocol change; tests at limit−1, limit, limit+1 and from a hostile peer |
| **E. Other builds** | L4 older build re-encodes the space context and drops newer fields; L6 old viewers never get shares; v0.2.2 data refused after update | A peer **one version older or newer** | The question "what does an older build do with this?"; byte-exact re-encode check for anything a peer decodes and writes back |
| **F. App shell** | Edit, Delete for everyone and (earlier) the share picker cancelled by Dioxus because `spawn` ran in the component being closed; two CSS rules missing `}`; voice channels titled with `#`; private channel header | The **real GUI**: unit tests never mount a component and close it | Rule: a command that must reach the runner uses `spawn_forever`; source checks like the CSS one (#56); a scripted GUI smoke run |
| **G. Release only** | #44 licence page; #45 macOS strip step; #46 bundle not published; Linux build needed glibc 2.43; iOS 27 SDK trap at launch | Release builds run only on release day | A release **dry run** (build jobs, no publish) before release day |
| **H. Flaky tests** | #5 catch-up order assumed; #22 Windows shutdown hang; parallel iroh tests time out | Real network timing | Tests assert outcomes, not arrival order; every wait is bounded |

## What the repository already does

- Sync model + TLA+ (`docs/sync-model.md`, `spec/tla`, CI job `tla`): covers the *rules* of
  group B and part of A (per device, level-triggered, ties by hash).
- Order-independence test for every `harmony-model` fold; a11y and CSS source checks;
  panic family denied by clippy; cross-OS and iOS CI; `cargo deny`.
- Version bump rules (`PROTOCOL_VERSION`, `SCHEMA_VERSION`), and since #78 a refusal to edit
  a space context this build cannot re-encode exactly.
- "Reproduce with a failing test before the fix", until now only for sync bugs.

What was missing is now in `CLAUDE.md` ("Preventing bugs") and the PR template: the
failing-test-first rule for every bug, and one question per group above, asked when the
change is written rather than after a test round.

## Larger options (Alex decides; the first is started)

1. **A deterministic multi-device simulator** (also the sync model's plan, §7): real engines
   and runner services over an in-memory network, driven by a seeded schedule that varies
   linked devices, carriers, restarts mid-step, offline windows, relay on or off and an
   older build, checking P1 to P9 and that every member authorizes the same ops. It covers
   groups A, B and C (over half of the bugs above), and lets many scenario tests be retired
   in favour of a few properties. **The engine level is built** (`crates/sim`,
   docs/simulator.md, 2026-12-25): linked devices, drops, delays, offline gaps, restarts,
   catch-up and commits, checking P1, P3 and P4. Its first runs found a new loss (F11) and
   reproduced F2b, F3, F10 and F8 on real engines. Next: runner services behind a transport
   seam, the relay folder, bundles and link history as carriers, and an older build.
2. **A nightly scripted GUI smoke run** on the Linux rig (three instances: create, invite,
   join, send, edit, delete, react, call with a test tone, quit and relaunch). Covers group F
   and the quit/goodbye part of C. About a day to script, 15 to 20 minutes a night.
3. **A release dry run**: the release build jobs without `publish`, on PRs that touch the
   release workflow or packaging, or weekly. Covers group G except the iOS trap.
4. **Mutation testing** (`cargo-mutants`) once on the pure crates (`model`, `ordering`,
   `relay`, `core-types`), to find tests that assert nothing; a guide for keeping fewer,
   stronger tests. No CI change.
