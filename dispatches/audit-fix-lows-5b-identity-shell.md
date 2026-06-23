SECURITY RE-AUDIT (READ-ONLY) — fix #5b (LOWs): keystore at-rest/durability + attestation doc + version-beat clamp

== Your role ==
Independent reviewer verifying a JUST-LANDED LOW-severity hardening batch (uncommitted on `main`).
READ-ONLY: no file changes, no git. Read code, run `cargo test`/`cargo xtask ci`, web-search.
Deliverable = a findings report as your FINAL message. Adversarial; cite `file:line`. Confirm each fix
does what it claims with no regression to keystore round-trip, no panic, and no cross-platform breakage.

== The fixes ==
1. identity L2+L3+L4 (`crates/identity/src/lib.rs`): the keystore write path is now durable (fsync the
   temp file + the parent dir), owner-only (`0o600` on unix), and `create` is atomically exclusive
   (`create_new`/O_EXCL — no TOCTOU overwrite).
2. attestation L2 (`crates/attestation/src/lib.rs`): the module doc no longer calls the live media-plane
   wiring "deferred"; the "bespoke + UNAUDITED" caveat is kept.
3. engine (`crates/engine/src/engine.rs` `apply_peer_version`): a peer is treated as AHEAD only within
   `PROTOCOL_VERSION < protocol <= PROTOCOL_VERSION + MAX_VERSION_LOOKAHEAD`; an absurd value (u64::MAX-ish)
   no longer fires `PeerVersionAhead`.

== Verify (at least) ==
1. **Durability (L3):** is the temp file `sync_all()`'d BEFORE the rename, and the parent DIR fsync'd
   AFTER, so a crash can't lose the write or leave the rename non-durable? Is the dir-fsync best-effort on
   non-unix without panicking (no `unwrap`/`expect`)? Does the atomic tmp→rename invariant still hold for
   the normal relock/persist path (which intentionally REPLACES)?
2. **Perms (L2):** is `0o600` applied to the TEMP file BEFORE the rename (so the final keystore is never
   briefly world-readable), gated `#[cfg(unix)]`, with a sane/no-op non-unix path? Does the mode actually
   land on the final file after rename (rename preserves the inode's mode)?
3. **Create exclusivity (L4):** does `create` now FAIL atomically (`AlreadyExists`) if the keystore
   exists, with NO window where a concurrent create clobbers it? Trace the create_new + tmp/rename
   interaction: can create still leave a partial/0-byte file on a crash, or double-create? Does it still
   produce a durable 0600 file on success? Is the `open`/relock path unaffected?
4. **No round-trip regression:** create → open returns the same identity; a relock persists and re-opens;
   existing identity tests still pass (esp. any that re-create over an existing path — they must now expect
   `AlreadyExists`, not silently overwrite). Any test or caller (runner/app) that relied on create
   overwriting?
5. **Attestation doc (L2):** is the corrected paragraph accurate (the handshake IS run live by
   `transport`'s `MediaProtocol`/`connect_media`, populating `VerifiedBindings`, §7.2 enforced on receive)
   and is the UNAUDITED caveat retained? Doc-only — no code touched?
6. **Version clamp (L3 engine):** does `apply_peer_version` now ignore an out-of-bound advertised version
   for the "ahead"/banner signal while still firing on a legit `+1`? Is the bound (`MAX_VERSION_LOOKAHEAD`)
   sane? Is the residual (a member can still falsely claim `+1`) honestly noted, and is the banner still
   dismissible/non-blocking? No flip-guard regression (still emits once per ahead-transition)?
7. **Scope / panic / deps:** only `identity` + `attestation` + `engine` touched; no wire change /
   `PROTOCOL_VERSION` bump; no new deps (`cargo deny` green); no `unwrap`/`expect`/`panic!` in non-test
   code (esp. the fs/permissions/fsync calls — all `?`-propagated or best-effort-without-panic).
8. **Test quality:** L4 (create-over-existing → AlreadyExists, original intact), L2 (unix mode == 0o600),
   version clamp (u64::MAX → no event; +1 → event) are present and deterministic; L3 fsync is asserted as
   best it can be (round-trip).

== Deliverable ==
VERDICT: do the keystore hardenings hold (durable + 0600 + exclusive) with no round-trip regression, is
the attestation doc now accurate, and does the version clamp bound the forged-beat banner — all with no
panic and honest residuals? Findings ranked Critical/High/Medium/Low/Nit — title · file:line · why · fix.
Be explicit on #3 (create exclusivity + no partial/clobber) and #4 (no round-trip/caller regression). If
clean, say so plainly so it can be committed. Do not modify files.
