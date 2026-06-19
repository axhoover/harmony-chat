DISPATCH — Refinement phase, #38: stream inline media via a custom asset protocol (+ Range)

== AUTOMATION NOTE (read first) ==
You are a fresh, headless instance run by an orchestrator. Scope: implement this dispatch and
run `cargo xtask ci` until GREEN, then STOP. Do NOT commit, do NOT push, do NOT touch git — the
orchestrator reviews, re-runs the gates, and commits. File-edit + cargo tools only. The webview
runtime behavior is BUILD-AND-RUN validated (DEFERRED #16) — you cannot exercise the actual
streaming headlessly; get it COMPILING + clippy-clean + the pure bits tested, and note anything
the orchestrator/human should verify live. If a design point is ambiguous, make the
conservative choice, implement it, and note it in your final summary (do not block).

== Context ==
harmony-chat is a P2P, E2E-encrypted Rust group chat; a channel == an MLS group. Read CLAUDE.md
+ DEFERRED.md #38 first. CRITICAL: STUDY the existing precedent before writing anything —
`crates/app/src/screen.rs` (the `harmony-screen` custom asset protocol: `ScreenStore`,
`serve()` using `wry::http` + `AssetRequest`/`RequestAsyncResponder`) and its registration in
`crates/app/src/main.rs` (`use_asset_handler("harmony-screen", ...)` ~L182, with the store
created via `use_hook(ScreenStore::new)` ~L177 and captured by the handler closure). Mirror that
pattern. Grep symbols; line numbers drift.

THE PROBLEM (#38): inline images/videos render from a `data:{mime};base64,…` URI
(`profile::file_data_uri`) that is cloned PER RENDER, so inline preview is capped at 16 MiB
(`INLINE_RENDER_MAX_BYTES`) while the send cap is 150 MiB. SETTLED fix = (a) FULL: a custom
asset protocol serving blob bytes by hash, with HTTP Range support — removes the per-render
base64 clone AND the inline cap, and lets large video stream/seek.

== Design (build exactly this) ==
- Register a NEW custom asset protocol `harmony-file` via `use_asset_handler("harmony-file",
  ...)` in the root component, RIGHT NEXT TO the existing `harmony-screen` one. URL shape:
  `harmony-file://<anything>/<hex-hash>` (mirror how screen builds `harmony-screen://…/frame/<id>`
  — copy its host/path convention). The `<img>`/`<video>` `src` points at this URL.
- The handler resolves the 32-byte hash from the URL, reads the blob bytes, and responds with
  `wry::http::Response`: status 200 (full) or 206 Partial Content when the request carries a
  `Range: bytes=…` header; set `Content-Type` (the file's mime), `Accept-Ranges: bytes`,
  `Content-Length`, and (for 206) `Content-Range`. Parse a single `bytes=start-[end]` range;
  ignore/clamp malformed ranges to the full body (never panic).
- BYTE SOURCE — stream from the blob store, not the DOM: the handler needs to read a blob by
  hash off the webview thread, so it CANNOT read a Dioxus `Signal`. Capture a THREAD-SAFE handle
  instead — create a shared slot (e.g. `Arc<std::sync::Mutex<Option<RunnerHandle>>>`, or an
  `Arc<tokio::sync::watch::*>`) via `use_hook` at the root, populate it when the session unlocks
  (where the `Session`/`RunnerHandle` is created), and capture the Arc in the handler closure.
  `RequestAsyncResponder` lets you respond from a spawned task: on a request, lock+clone the
  `RunnerHandle` if present, `spawn` a task that calls `handle.file_bytes(hash).await` (the
  existing `Command::ReadBlob` path), then `responder.respond(...)`. If no session yet / not
  found → 404.
- SEEK COST: a `<video>` issues many Range requests; reading the whole blob per request is
  wasteful. Add a SMALL BOUNDED in-handler cache (e.g. `Arc<Mutex<...>>` holding the last 1–2
  hashes' bytes, evicting to a size budget like ~64 MiB) so repeat/range requests for the same
  file serve from memory. Keep the cache bounded — never hold many large files at once. (A true
  ranged DISK read via iroh-blobs is a deeper optimization; note it as a follow-up if a single
  file exceeds the budget — the whole-file-once-then-cache approach is the v1.)
- RENDER (FileAttachment in main.rs): for image/video content, render
  `src: "harmony-file://…/<hex-hash>"` INSTEAD of `profile::file_data_uri(...)`. Remove the
  `INLINE_RENDER_MAX_BYTES` gate for image/video (no data URI now → large media previews).
  Keep the download card for non-previewable types. Keep `file_data_uri` only where still used
  (avatars are tiny — leaving them as data URIs is fine; do NOT churn the avatar path unless
  trivial). Note: the app no longer needs to hold full file bytes in `file_bytes` purely for
  rendering — but DON'T rip out the existing fetch/`file_bytes` flow in this milestone (the
  protocol reads via the runner; keep the download/"available" UX working). Minimize churn.

== Tests (pure bits; runtime is build-and-run) ==
- A pure unit test for the Range-header parse + the 206/Content-Range math (start/end/len,
  malformed → full body). Factor that parsing into a pure helper so it's testable without wry.
- A pure unit test for the URL→hash parse (hex → [u8;32], reject bad).
- `cargo xtask ci` GREEN (fmt, clippy --all-targets -D warnings, test, deny). The webview
  streaming itself is validated by a human build-and-run (note it).

== Docs ==
- DEFERRED.md #38: mark DONE (custom `harmony-file` asset protocol + Range; per-render base64
  clone and the 16 MiB inline cap removed for image/video). Record limits: the v1 caches the
  whole file once per hash (bounded) rather than a true ranged disk read (follow-up if a file
  exceeds the budget); avatars still use data URIs (tiny); runtime streaming is human-verified.
- CLAUDE.md: a one-line note that inline image/video render via the `harmony-file` custom asset
  protocol (streamed by hash from the blob store, Range-capable), alongside `harmony-screen`.

== Standards ==
No unwrap/expect/panic in non-test code — typed errors, `?`, and the asset handler must NEVER
panic (a bad request → a 4xx/5xx response). No new dependency unless unavoidable (wry/base64 are
already present; prefer reusing them). Mirror screen.rs's patterns closely. Run `cargo xtask ci`
until GREEN, then STOP — leave everything UNCOMMITTED for the orchestrator (no git).

== Final summary to print ==
Files changed; the new symbols (the asset handler, the shared runner-handle slot, the
Range-parse + url→hash helpers, any cache type); the test names; the `cargo xtask ci` result;
and EXACTLY what a human must verify live (image preview, large-video stream/seek, the
no-session and bad-hash 404 paths) + any conservative choice to double-check (esp. the URL
shape, the shared-handle wiring, and the cache budget).
