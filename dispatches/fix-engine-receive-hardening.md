DISPATCH — SECURITY FIX (engine receive-path hardening): MessageId integrity, epoch-trust, graceful drops

== AUTOMATION NOTE (read first) ==
Fresh headless instance, ON THE `main` BRANCH (do NOT switch). Implement, run `cargo xtask ci` to
GREEN, then STOP — no commit/push/git. File-edit + cargo tools only. WebSearch/WebFetch available
(OpenMLS 0.8.1 API for the group_id access). SHIPPED-code security fixes; an independent audit will
re-review. Implement exactly the four items below; don't change unrelated behavior. These all live in
`crates/engine/src/engine.rs` `process_live` and neighbors (CRITICAL-1, the leaf-binding fix, already
landed in `crypto` — build on it).

== Item A (HIGH engine-2) — recompute MessageId on receive; drop on mismatch ==
`MessageId` = `blake3("harmony-message-id:v1" ‖ author ‖ channel ‖ logical ‖ postcard(content))` on
send (`engine.rs` `message_id`), but on receive the id is taken VERBATIM from the wire header and never
re-derived (`process_live` Chat arm ~2384-2405 + framed arm ~3222-3232). So content-addressing is
unenforced: a malicious member can mint `id ≠ hash(content)`, duplicate ids (hijacking reply/reaction
targets), and CENSOR-AND-REPLACE a peer's message (store key `(channel, logical, id)` excludes author +
append is first-writer-wins → forge the same `(logical, id)` to occupy the slot).
FIX: in BOTH the Chat and framed-content arms, recompute `message_id(&message.author, &message.channel,
message.time.logical, &message.content)` and if it ≠ `message.id`, DROP the frame (treat as
`LiveAction::Nothing` + a `Warning`/`Dropped` event, like a decrypt failure — the receive ratchet has
already advanced, so just don't store it). Because `author` is bound to the (now leaf-bound) MLS sender,
this makes the store key unforgeable and restores id uniqueness + content-addressing unconditionally.
(`Content::Unknown` placeholders: recompute over the rebuilt content as stored — keep them working;
if the id can't match for a legitimately-unknown variant, exempt only that decode-only case + document.)

== Item B (HIGH engine-1) — don't let an unauthenticated cleartext epoch poison witnessed_epoch ==
`process_live` peeks the epoch via `frame_meta(&mls)` (`engine.rs` ~2259-2268) — a pure TLS-deserialize
with NO signature/MAC/membership check AND no check that the frame's MLS group_id matches the channel.
A frame with `epoch = u64::MAX` (group_id need not even be the real group) is max-folded into
`witnessed_epoch`, making `is_behind`/`is_syncing` true forever → `dispatch_send` defers ALL sends into
`pending_sends` indefinitely + broadcasts a catch-up request per injected frame. Remote, cheap, works
for a NON-member.
FIX (both):
  (1) **group_id gate:** before trusting the peeked epoch (for witnessed_epoch / Behind / catch-up),
      require the frame's MLS group_id to equal the channel's group_id. Surface the group_id from
      `crypto` (extend `frame_meta` to also return the group_id, or add a `crypto` accessor for the
      channel's group_id to compare) — a frame whose group_id ≠ the channel's MUST NOT affect
      witnessed_epoch or trigger catch-up (drop/ignore for epoch purposes). This stops all non-members.
  (2) **self-healing (a malicious MEMBER can still send a high in-group cleartext epoch):** make the
      behind/deferral state RECOVERABLE without a restart — e.g. only trust a witnessed epoch within a
      bounded look-ahead of `current` (a few epochs), OR add a timeout so if no AUTHENTICATED applied
      commit reaches the witnessed epoch within a window, the witnessed value decays / is_behind clears
      and queued sends flush at the real epoch. The invariant to restore: a crafted/never-real epoch
      cannot permanently stall a peer's sends or wedge the syncing UI. Keep the legit case (a real peer
      genuinely ahead) working — catch-up still triggers, sends still flush once the real commit lands.
Pick the minimal correct mechanism; document it. Don't break the M4 deferred-send-on-real-behind path.

== Item C (LOW, from the CRITICAL-1 audit) — graceful drop of LeafIdentityMismatch ==
A spoofed commit now returns `CryptoError::LeafIdentityMismatch` from `crypto`. In `process_live` it
hits the catch-all `Err(e) => Err(EngineError::Crypto(e))`, which `?`-aborts a catch-up batch
(`engine.rs` ~2066-2070) and propagates. Classify `LeafIdentityMismatch` ALONGSIDE
`CommitConflict`/`DecryptFailed` → `LiveAction::Nothing` + a `Warning`/`Dropped` event, so one spoofed
frame can't abort an honest catch-up batch. (Live broadcast is already caught by the runner; this fixes
the batch path.)

== Item D (LOW, audit #3) — re-validate inbound StatusBeat.custom ==
`validate_status_custom` (length + control-char caps, `core-types`) runs only on SEND; `apply_status`
stores `beat.custom` verbatim (`engine.rs` ~2451-2467). A malicious member can ship control chars /
over-cap text rendered under their name. FIX: call `validate_status_custom` in the `AppPayload::Status`
receive arm; on failure drop the beat (or truncate + strip) rather than store it.

== Tests (deterministic, REQUIRED) ==
- A (engine-2): an inbound chat frame with `id ≠ hash(content)` is NOT stored (dropped); a forged frame
  reusing a real message's `(channel, logical, id)` with different content does NOT overwrite/censor the
  real message. Honest frames (correct id) still store.
- B (engine-1): a frame whose group_id ≠ the channel's does NOT change `witnessed_epoch` / does NOT set
  is_behind / does NOT trigger catch-up; a crafted high-epoch frame does NOT permanently stall sends
  (assert recovery via the self-heal mechanism); a GENUINE behind (real higher epoch, right group) still
  defers + flushes when the real commit applies (don't regress M4).
- C: a spoofed-commit (LeafIdentityMismatch) inside a catch-up batch → the batch continues, that frame
  dropped + a Warning; no EngineError out.
- D: an inbound StatusBeat with an over-cap / control-char custom is rejected/sanitized, not stored raw.

== Standards ==
Primarily `engine` (+ a small `crypto` accessor for group_id if needed). No wire-format change (all are
receive-side checks/derivations; honest peers already conform — no cross-version break). No
unwrap/expect/panic in non-test. `cargo deny` green. Run `cargo xtask ci` (tests `--test-threads=1`)
until GREEN, then STOP — leave UNCOMMITTED (no git). Stay on `main`.

== Final summary to print ==
Each item (A/B/C/D) with file:line; for B, the exact mechanism (group_id gate + the self-heal choice)
and how it preserves the legit M4 behind path; the crypto accessor added (if any); test names + the
`cargo xtask ci` result; and a security self-review: forged ids can no longer censor/hijack; an
unauthenticated/wrong-group epoch can't stall sends; a spoofed commit can't abort a batch; inbound
status is validated. Plus any conservative choice to double-check.
