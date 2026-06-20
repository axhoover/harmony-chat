DISPATCH — Perf #24: ranged/streamed blob reads (stop buffering whole files in RAM)

== AUTOMATION NOTE (read first) ==
Fresh headless instance run by an orchestrator. Implement + run `cargo xtask ci` to GREEN, then
STOP — no commit/push/git. File-edit + cargo tools only. The webview render is build-and-run; the
transport ranged-read is unit-testable. IMPORTANT HONESTY RULE: the WHOLE POINT is to AVOID
loading a whole blob into memory. Do NOT "read the whole blob and slice it" and call it
streaming — that defeats the goal and the orchestrator will reject it. If you cannot do a genuine
ranged read, say so in the summary and make no fake change.

== Context ==
harmony-chat streams inline media via the `harmony-file` custom asset protocol (#38). Read
DEFERRED.md #24 + #38 and CLAUDE.md. STUDY:
- `crates/app/src/file_asset.rs`: the `harmony-file` handler — it currently gets the WHOLE blob
  (via the runner's file_bytes / ReadBlob) into a bounded in-memory cache and slices it for HTTP
  Range requests. THIS is the 300 MiB-in-RAM cost (a large video held whole per file).
- `crates/transport/src/iroh.rs`: `BlobStore`, `serve_blob` / `fetch_*` / `read_blob` — all read
  via `get_bytes(hash)` (WHOLE blob). iroh-blobs 0.103 EXPOSES ranged reads:
  `store.blobs().reader(hash) -> BlobReader` (an async reader you can seek + read a range from)
  and `store.blobs().export_ranges(hash, ranges) -> ExportRangesProgress`. Use one of these.
- `crates/runner/src/lib.rs`: the `Command`/`RunnerHandle` pattern (e.g. ReadBlob) + how
  file_asset's handler reaches the store.

GOAL: a large media file (esp. a Range-seeking `<video>`) reads ONLY the requested byte range
off disk, never the whole blob into RAM. Removes the 300 MiB-in-RAM render cost (#24, the #38
follow-up).

== Settled design ==
- transport: add `pub async fn read_blob_range(&self, hash: [u8;32], offset: u64, len: u64) ->
  Result<Option<Vec<u8>>, TransportError>` that reads JUST `[offset, offset+len)` via
  `blobs().reader(hash)` (seek + read_exact-bounded) or `export_ranges` — NOT get_bytes. Clamp to
  the blob's size; return None if absent. Add a transport TEST: serve a multi-KiB blob, read
  several ranges (start, middle, tail, past-EOF clamp) → exact bytes (this is the deterministic
  proof the read is genuinely ranged + correct).
- runner: expose it (Command::ReadBlobRange + RunnerHandle::read_blob_range), mirroring ReadBlob.
- app/file_asset.rs: rework the handler so a Range request reads ONLY that range via
  read_blob_range (drop the whole-blob cache, or shrink it to a tiny recent-range cache — do NOT
  hold whole large files). Keep the existing Content-Type / Accept-Ranges / 206 Content-Range
  behavior. For a FULL request with no Range (e.g. an `<img>`), reading the whole is acceptable
  (images are small) — but a `<video>` MUST go through ranged reads. The blob still needs to be
  LOCAL first (have_bytes gating stays); this only changes HOW the bytes are served, not the
  fetch/availability flow.
- (Optional, only if clean) the SAVE-to-disk path can also stream range-by-range instead of
  get_bytes; if not trivial, leave it and note it.

== Tests ==
- transport read_blob_range: ranges return exact bytes; past-EOF clamps; absent → None
  (deterministic — the proof it's a real ranged read).
- The handler Range wiring is build-and-run (note the live check: a large video previews + seeks
  without RAM ballooning).

== Docs ==
- DEFERRED.md #24/#38: ranged disk reads done — the harmony-file handler serves Range requests
  from the store without buffering the whole blob; the 300 MiB-in-RAM render cost is gone. Note
  the full-`<img>` (no-Range) path still reads whole (small images) + the save path if unchanged.
- CLAUDE.md: a one-line note if useful.

== Standards ==
No unwrap/expect/panic in non-test code — typed errors, `?` (the reader/seek must not panic).
No new dependency (iroh-blobs already present). Run `cargo xtask ci` until GREEN, then STOP —
leave everything UNCOMMITTED (no git).

== Final summary to print ==
Files changed; new symbols (read_blob_range, Command::ReadBlobRange); test names; the `cargo xtask
ci` result; CONFIRM whether the handler now does genuine ranged reads (not whole+slice) and where
any whole-read remains (img / save); the live check owed; and any conservative choice to double-
check. If iroh-blobs' ranged API turned out unusable, SAY SO and make no fake change.
