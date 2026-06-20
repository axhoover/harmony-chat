DISPATCH — Perf (#24 follow-on): stream "Save…" to disk instead of buffering whole

== AUTOMATION NOTE (read first) ==
Fresh headless instance run by an orchestrator. Implement + run `cargo xtask ci` to GREEN, then
STOP — no commit/push/git. File-edit + cargo tools only. The actual file write is build-and-run
(needs a live save to confirm the saved file is byte-correct) — so FACTOR the chunk-stepping
logic into a PURE helper and unit-test it; the rest is a careful, simple read→write loop. If
ambiguous, choose conservatively, implement, note it. HONESTY RULE (as in #24): do NOT read the
whole blob and write it — that defeats the point; stream it in bounded chunks.

== Context ==
harmony-chat got ranged blob reads in #24 (`RunnerHandle::read_blob_range(hash, offset, len)` →
only the covering chunks off disk, via iroh-blobs export_ranges; never the whole blob). Read
DEFERRED.md #24. STUDY:
- `crates/app/src/main.rs`: `save_file_to_disk(ui, hash, name)` — it currently does
  `session.handle.file_bytes(hash).await` (WHOLE blob into RAM) then `handle.write(&bytes)`. So
  saving a 300 MiB file buffers 300 MiB. Its caller is `FileAttachment` (has the `FileRef`, incl.
  `file.size`).
- `RunnerHandle::read_blob_range` (added in #24) + `read_blob` (whole) for reference.
- `rfd::AsyncFileDialog` (already used here + in the composer attach).

GOAL: stream the save — read the blob in bounded chunks via read_blob_range and write each chunk
to the destination incrementally, so a large save never holds the whole file in RAM.

== Settled design ==
- Pass the file SIZE into save_file_to_disk (update its signature + the call site; the caller has
  `file.size`) so the loop knows the total length.
- Open the destination via `rfd::AsyncFileDialog::save_file()` (as today) to get the FileHandle,
  then stream: for `offset` in `0..size` stepping by a `SAVE_CHUNK_BYTES` const (e.g. 4 MiB),
  read `read_blob_range(hash, offset, chunk_len)` and WRITE that chunk to the file incrementally.
  On desktop, `rfd::FileHandle` exposes `.path()` — open a `tokio::fs::File` (or std::fs) at that
  path and `write_all` each chunk in order (truncate/create first). Do NOT accumulate all chunks
  into one Vec. Flush at the end. A read returning fewer bytes / None before `size` is a typed
  error → surface the existing "Could not save" notice (don't write a truncated file silently —
  or note clearly if a partial file is left).
- Keep the existing UX: cancel → no-op; success/failure → the existing show_notice toasts. No new
  dependency (rfd + tokio::fs are present).
- PURE HELPER to unit-test: a `save_chunks(size, chunk) -> Vec<(offset, len)>` (or an iterator)
  that yields the (offset, len) plan covering [0, size) with a final short chunk — test it for
  exact tiling (sums to size, last chunk = remainder, size 0 → empty, size < chunk → one chunk).

== Tests ==
- Pure: the chunk-plan helper (exact tiling; remainder; zero; sub-chunk). 
- The read→write loop + rfd are build-and-run (note the live check: save a large file, confirm
  it's byte-identical to the original and RAM doesn't balloon).

== Docs ==
- DEFERRED.md #24: note the Save… path now streams in chunks (read_blob_range → incremental
  write); no longer buffers the whole file in RAM. The remaining whole-read is the no-Range
  <img> render (small images).
- CLAUDE.md: a one-line note if useful.

== Standards ==
No unwrap/expect/panic in non-test code — typed errors, `?`. No new dependency. Run `cargo xtask
ci` until GREEN, then STOP — leave everything UNCOMMITTED (no git).

== Final summary to print ==
Files changed; new symbols (SAVE_CHUNK_BYTES, the chunk-plan helper, the updated save_file_to_disk
signature); test names; the `cargo xtask ci` result; CONFIRM it streams (no whole-blob read in the
save path); the live check owed (byte-correct save of a large file); and any conservative choice
to double-check (esp. the partial-file-on-error behavior + the rfd path/write mechanism).
