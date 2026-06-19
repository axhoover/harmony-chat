DISPATCH — Refinement phase, #33/#74: auto-delete expiry INDEX (replace the full-scan sweep)

== AUTOMATION NOTE (read first) ==
Fresh headless instance run by an orchestrator. Implement + run `cargo xtask ci` to GREEN, then
STOP — no commit/push/git. File-edit + cargo tools only. Deterministic STORE tests (no GUI). If
ambiguous, choose conservatively, implement, and note it in the final summary.

== Context ==
harmony-chat is a P2P E2E Rust group chat; channel == MLS group. Read CLAUDE.md + DEFERRED.md
#33 (the auto-delete sweep "doing a full scan ... a sub-minute lifetime or huge log would want
an expiry index"). STUDY `crates/store/src/redb_store.rs` first: the table-definition pattern
(`MESSAGES: TableDefinition<&[u8],&[u8]>` etc., all created up front in `new()`), the MESSAGES
KEY encoding (how append builds its key), and the current `delete_expired` impl. Also
`crates/store/src/{traits.rs,memory.rs,tests.rs}`. Grep symbols (lines drift).

THE PROBLEM (#33): `delete_expired(now)` on the redb backend FULL-SCANS the MESSAGES table every
sweep (EXPIRY_SWEEP_INTERVAL_MS = 30s) to find expired messages. That is O(all messages) per
sweep — fine at prototype scale, wasteful for a large log / short lifetimes. Add a secondary
EXPIRY INDEX so the sweep does a bounded range scan instead. STORE-ONLY: the `delete_expired`
trait signature is UNCHANGED; engine/runner/app are untouched. Behavior is IDENTICAL (same
messages deleted) — only faster.

== Settled design (build exactly this; redb backend only) ==
- New table: `const EXPIRY_INDEX: TableDefinition<&[u8], ()> = TableDefinition::new("expiry_index");`
  created up front in `new()` alongside the others. KEY = `expires_at_ms.to_be_bytes()` (8 bytes,
  BIG-ENDIAN so redb's ordered keys sort by expiry time) CONCATENATED with the message's EXISTING
  MESSAGES key bytes (for uniqueness + to locate/delete the row). Value = `()`. Use
  `Message::expires_at()` for the expiry ms (it's `Some` iff `lifetime_ms` is `Some`).
- MAINTAIN the index:
  * append(message): if `message.expires_at()` is `Some(exp)`, also insert the EXPIRY_INDEX entry
    (`exp.to_be_bytes() ++ message_key`). A `None`-lifetime (keep-forever) message is NOT indexed.
  * delete_expired(now): RANGE-SCAN EXPIRY_INDEX over keys with `expires_at <= now` (i.e. keys
    strictly less than `(now + 1).to_be_bytes()` as the high prefix — collect matches), then for
    each: delete the MESSAGES row (recover its channel+id for the return Vec, as today) AND the
    index entry. Return the same `Vec<(ChannelId, MessageId)>` as before. NO full MESSAGES scan.
  * ANY OTHER path that removes a MESSAGES row (e.g. a single-message delete used by
    `Engine::delete_message`, if the store exposes one — grep for it) MUST also remove that
    message's EXPIRY_INDEX entry, so the index never points at a gone row. If no such store path
    exists, note it.
- ONE-TIME BACKFILL (migration for pre-index DBs): existing expiring messages written before this
  table won't be indexed. Guard a one-time backfill with a marker so it runs EXACTLY ONCE per DB
  (not every open): on `new()`, if the marker is absent, full-scan MESSAGES once and insert an
  index entry for every message with `expires_at() = Some`, then set the marker (a sentinel key in
  a small meta table, or reuse an existing single-value table — pick the simplest consistent with
  the existing table style; document it). After the marker is set, never full-scan again.
- The MEMORY backend (`memory.rs`) keeps its simple scan — it is the in-memory test fake; the
  index is a redb-only optimization. The trait behavior stays identical across both backends.

== Tests (deterministic; run against the redb backend) ==
- delete_expired via the index deletes exactly the expired set and leaves non-expired +
  keep-forever messages, returning the right (channel, id) pairs (mirror/extend the existing
  delete_expired test, but on a mix of expiring + None-lifetime messages).
- A `None`-lifetime message is never indexed / never deleted.
- Backfill/migration: build a redb store, insert expiring messages "as if" pre-index (or simulate
  an empty index with populated MESSAGES), reopen, and assert the one-time backfill makes
  delete_expired find them; assert the backfill does NOT re-run on a second reopen (marker set).
- Index stays consistent: after delete_expired, the index has no stale entries (a subsequent
  sweep at a later `now` doesn't re-return or error on already-deleted rows).

== Docs ==
- DEFERRED.md #33: note the expiry-INDEX half is DONE (redb backend range-scans an expiry index;
  the 30s sweep is no longer a full MESSAGES scan; one-time backfill migrates old DBs). The
  wire/stored-compat + granularity notes in #33 otherwise stand.
- CLAUDE.md: a one-line note if useful (redb auto-delete uses an expiry_index range scan).

== Standards ==
No unwrap/expect/panic in non-test code — typed StoreError, `?`. STORE-ONLY: do not change the
`delete_expired` trait signature or touch engine/runner/app. No new dependency. Keep every write
one redb transaction (match the existing "one committed txn per logical write" discipline). Run
`cargo xtask ci` until GREEN, then STOP — leave everything UNCOMMITTED for the orchestrator (no
git).

== Final summary to print ==
Files changed; new symbols (EXPIRY_INDEX, the marker, any helper); test names; the `cargo xtask
ci` result; the MESSAGES key format you mirrored; how the one-time backfill marker is stored; and
any conservative choice to double-check (esp. the range-scan bound + the single-message-delete
index cleanup).
