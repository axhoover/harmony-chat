DISPATCH — SECURITY FIX #5b (LOWs, shell crates): keystore at-rest/durability + attestation doc + version-beat clamp

== AUTOMATION NOTE (read first) ==
Fresh headless instance, ON THE `main` BRANCH (do NOT switch). Working tree is CLEAN (fixes #1–#5a
committed). Implement the items below, run `cargo xtask ci` (tests `--test-threads=1`) to GREEN, then
STOP — no commit/push/git. File-edit + cargo tools only. WebSearch/WebFetch available. An independent
audit re-reviews before commit. All LOW severity — keep each minimal; no behavior change beyond what's
described.

Read first: `crates/identity/src/lib.rs` (`Keystore::create` ~112, `persist` ~349, `tmp_path` ~362),
`crates/attestation/src/lib.rs` (the module doc ~48-53), `crates/engine/src/engine.rs`
(`apply_peer_version` ~1838, `PROTOCOL_VERSION` ~103, `EPOCH_BEHIND_LOOKAHEAD` ~62 for the pattern).

(Excluded on purpose — do NOT touch: identity L1 `StoredCredential` zeroize — that type is on the
multi-device BRANCH, not main; attestation L1 binding cross-erase — LATENT, its consumers
`identity_for`/`endpoint_for` are TEST-ONLY so there is no live impact, and it will be handled with the
deferred datagram rail. Leave both for DEFERRED.md, which the orchestrator will record.)

=================================================================================
== FIX 1 — identity L2+L3+L4: write the keystore at-rest-private, durable, and create-exclusive ==
=================================================================================
The keystore file (`keystore.json`) holds the password/passkey-wrapped long-term identity key. Three
hardenings to its on-disk write path (`crates/identity/src/lib.rs`):

L3 (durability) — `persist` (~349) claims "fsync via rename" in its doc but does NEITHER fsync: it
`std::fs::write(&tmp, ..)` then `std::fs::rename(&tmp, path)` with no `sync_all`. A crash can lose the
write or leave the rename non-durable. FIX: write the temp via an explicit `File` + `write_all` +
`file.sync_all()` (fsync the data) BEFORE the rename, and after the rename `fsync the PARENT DIRECTORY`
(open the dir and `sync_all()` it on unix so the rename itself is durable; on non-unix, best-effort —
`File::open(dir).and_then(|d| d.sync_all())` is a no-op-ish/err-ignored fallback). Keep the atomic
tmp→rename pattern. Make the doc match what the code now actually does.

L2 (at-rest perms) — the file is created with the umask default (typically 0644, world-readable). FIX:
set permissions `0o600` on the TEMP file (owner-only) BEFORE the rename, so the final keystore is never
briefly world-readable. Unix-only: `#[cfg(unix)] use std::os::unix::fs::PermissionsExt;` +
`std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?` (or open with `OpenOptions`
`.mode(0o600)`). No-op on non-unix (Windows ACLs are out of scope — note it).

L4 (create TOCTOU) — `Keystore::create` (~112) does `if path.exists() { return Err(AlreadyExists) }` then
later `persist` (which RENAMES over the target) — a race window between the check and the write can
clobber a keystore created by another process in between. FIX: make create ATOMICALLY exclusive — claim
the final path with `OpenOptions::new().write(true).create_new(true)` (O_EXCL: errors if it exists →
map to `IdentityError::AlreadyExists`) so two concurrent creates can't both win and an existing keystore
is never overwritten. Recommended shape: create_new-claim the final path (atomic exclusivity), then write
the bytes durably + 0600 to it (sync_all + dir fsync), OR create_new the final path as an empty claim and
then tmp→rename your durable content over it. Whichever you pick, the OUTCOME must be: create fails
cleanly if the keystore already exists (no overwrite), and on success the file is durable + 0600. The
normal `open`/relock `persist` path keeps tmp→rename (it intentionally REPLACES). Factor a shared
durable-write helper if it reduces duplication.

TESTS: (L4) `create` on an existing path returns `AlreadyExists` and does NOT modify the existing file;
(L2, unix) after create the file mode is `0o600` (assert via `metadata().permissions().mode() & 0o777`);
(L3) is hard to test directly (fsync) — at minimum assert create + a subsequent relock/persist still
round-trip (open returns the same identity), and that the helper is on the persist path. Keep existing
identity tests green (several construct keystores in tempdirs — confirm 0600 + create_new don't break
them; a test that re-creates over an existing path must now expect `AlreadyExists`).

=================================================================================
== FIX 2 — attestation L2: correct the stale "deferred/unaudited wiring" module doc ==
=================================================================================
`crates/attestation/src/lib.rs` (~48-53) still says the live wiring — running the handshake on each
direct/media connection, populating `VerifiedBindings`, gating media inbound on a verified binding — is
"DEFERRED to the datagram milestone." That is NO LONGER TRUE: it is LIVE over `MEDIA_ALPN` and is the
sole sender-auth for every call (and was just timeout-hardened in fix #4). FIX: update that paragraph to
state the wiring is LIVE on the media plane (`transport`'s `MediaProtocol`/`connect_media` run
`AttestationHandshake`, populate a live `VerifiedBindings`, and the receive path enforces the §7.2
sender↔KID binding). KEEP the "bespoke + UNAUDITED — review before real use" caveat (still true — this
sweep is read-only audit, not a formal one). Doc-only; no code change.

=================================================================================
== FIX 3 — engine: bound the trusted advertised protocol version (forged VersionBeat) ==
=================================================================================
(Lowest-priority item — the existing FLIP-ONLY guard + the app's banner being dismissible already limit
the impact; this is hygiene. If you find it adds any risk, implement minimally and flag it.)
`apply_peer_version` (~1838) records a peer's advertised `protocol` and emits the flip-only
`EngineEvent::PeerVersionAhead` whenever `protocol > PROTOCOL_VERSION`. A malicious member can advertise
`protocol = u32::MAX` → the victim shows an "update to version 4294967295" banner for an impossible
version. FIX (mirror the `EPOCH_BEHIND_LOOKAHEAD` bounded-trust pattern from fix #2): add
`const MAX_VERSION_LOOKAHEAD: u32 = 16;` and treat a peer as AHEAD only when
`PROTOCOL_VERSION < protocol <= PROTOCOL_VERSION + MAX_VERSION_LOOKAHEAD` — an advertised version beyond
that bound is implausible (you don't jump 16 wire generations at once) and is IGNORED for the
"ahead"/banner signal (still record the raw value if you like, but do NOT emit `PeerVersionAhead` for an
out-of-bound value). This caps the absurd-version griefing to a believable window. (Note in a comment
that this does NOT stop a member from falsely claiming `+1` — that's an accepted residual; the banner is
non-blocking + dismissible, DEFERRED.md #93.)

TEST: a VersionBeat with `protocol = u32::MAX` (or `PROTOCOL_VERSION + 100`) does NOT emit
`PeerVersionAhead`; a beat at `PROTOCOL_VERSION + 1` still does (the legit case). Keep the existing
version-beat tests green.

=================================================================================
== Standards ==
=================================================================================
Crates touched: `identity` (Fix 1), `attestation` (Fix 2, doc-only), `engine` (Fix 3). No wire-format
change, no `PROTOCOL_VERSION` bump. No `unwrap`/`expect`/`panic!` in non-test code (typed errors + `?`;
the dir-fsync fallback must not panic on non-unix). `cargo deny` stays green (no new deps — `std::fs`/
`std::os::unix` only). Run `cargo xtask ci` until GREEN, then STOP — leave UNCOMMITTED (no git). Stay on
`main`.

== Final summary to print ==
Each fix with file:line: the durable-write helper (sync_all + dir fsync + 0600) and the create_new
exclusivity (Fix 1); the corrected attestation doc (Fix 2); the version lookahead bound + residual note
(Fix 3). Test names, `cargo xtask ci` result, and a security self-review (keystore is owner-only +
durable + not clobberable; the attestation doc no longer misleads; a forged version can't show an absurd
update banner). Plus any conservative choice to double-check (esp. the create_new + tmp/rename
interaction on the create path, and the non-unix fsync/permissions fallbacks).
