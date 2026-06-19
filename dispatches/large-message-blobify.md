DISPATCH — Refinement phase, #7: blob-ify large messages (gossip ~4 KiB cap)

== AUTOMATION NOTE (read first) ==
You are a fresh, headless instance run by an orchestrator. Scope: implement this dispatch and
run `cargo xtask ci` until GREEN, then STOP. Do NOT commit, do NOT push, do NOT touch git — the
orchestrator reviews your working-tree changes, re-runs the gates, and commits. You have
file-edit + cargo tools only. If you hit a genuine design ambiguity the dispatch doesn't
resolve, make the most conservative choice, implement it, and note it in your final summary (do
not block).

== Context ==
harmony-chat is a P2P, E2E-encrypted, serverless group chat in Rust. A channel == an MLS group.
Read CLAUDE.md (house rules; the AppPayload rail; the file/blob rail) and DEFERRED.md #7 first.
Verify every symbol against the actual tree before editing (grep; line numbers drift).

THE PROBLEM (#7): the message-plane GOSSIP broadcast caps at ~4 KiB (iroh-gossip's per-message
limit), so a chat message whose framed bytes exceed that FAILS to broadcast online. (The direct
/catch-up path carries up to 1 MB, but the live send fails first.) Large FILES already sidestep
this via the iroh-blobs rail. This bites on big pastes (long logs / code ≳ ~4000 chars).

SETTLED design = A3 (blob-ify, Discord-style), chosen for LOW RISK: do NOT add a
fragmentation/reassembly protocol to the (unaudited, security-sensitive) transport. Instead cap
inline message size and send an over-cap message as a `.txt` attachment on the EXISTING blob
rail (reuses the proven send_file / FileRef / on-demand fetch path; ~zero new protocol surface).
A long paste becomes a downloadable `message.txt` — expected behavior.

== Work items (by crate) ==

1) core-types (crates/core-types/src/message.rs)
   - Add `pub const MAX_MESSAGE_CONTENT_BYTES: usize = 3072;` (3 KiB) with a doc: the max
     postcard size of a `Content` we will broadcast inline, kept CONSERVATIVELY under the ~4 KiB
     gossip frame cap (#7) to leave headroom for MLS + AppEnvelope + relay framing overhead. An
     over-cap message is sent as a file attachment instead (app-side).

2) engine (crates/engine/src/engine.rs + types.rs) — the hard guard (defense in depth)
   - Add `EngineError::MessageTooLarge { len: usize, max: usize }` (typed).
   - In `send_content` (the shared body), BEFORE `self.clock.tick()` / local echo / encrypt:
     compute `postcard::to_allocvec(&content)?.len()` and if it exceeds MAX_MESSAGE_CONTENT_BYTES,
     return `Err(EngineError::MessageTooLarge{..})` — consuming NO logical clock tick, NO ratchet
     generation, NO local echo. This GUARANTEES the engine never tries to broadcast an oversize
     frame (closes #7 even for the rare mention-heavy case the app's proactive cap might miss).
   - Deterministic tests: a Content::Text just over the cap is rejected with MessageTooLarge and
     mutates nothing (clock/log unchanged); one just under is accepted normally.

3) app (crates/app/src/main.rs) — proactive blob-ify in the composer
   - In the Composer `send` callback: compute the message's UTF-8 byte length. If it exceeds
     MAX_MESSAGE_CONTENT_BYTES (conservatively — text bytes ≈ the content's postcard size), send
     it as a `.txt` ATTACHMENT instead of send_text/send_mention: build a RawFile { bytes:
     text.into_bytes(), name: "message.txt" } and call `session.handle.send_file(channel, raw,
     lifetime)` (the SAME path the 📎 attach button uses). Show a subtle, non-blocking notice via
     `show_notice` (e.g. "Long message sent as a file."). Clear the draft as usual.
   - Under-cap messages are UNCHANGED (send_text / send_mention as today, including the @-mention
     id capture). A mention-heavy message that is somehow still over-cap is the rare edge: it
     goes out as a .txt (mentions not carried) — acceptable; note it in your summary.
   - The receiver already renders a .txt via the existing FileAttachment (a download card). Do
     NOT build inline-text-file rendering — out of scope (note it as a possible enhancement).

== Tests (deterministic engine tests REQUIRED; GUI is build-and-run) ==
- engine: MessageTooLarge rejection (just-over rejected + no state mutation; just-under accepted).
  Reuse the existing send-path test patterns.
- core-types: a trivial assert that MAX_MESSAGE_CONTENT_BYTES is < 4096 (pins the headroom
  intent) is fine if cheap; otherwise skip.

== Acceptance (build + run) ==
A normal message sends inline as before; a very long paste (> ~3 KiB) is delivered as a
`message.txt` attachment both ends with a subtle notice; nothing fails to send.

== Docs ==
- DEFERRED.md #7: mark A3 (blob-ify) DONE — large messages now ride the blob rail like files via
  an app-side cap + an engine MessageTooLarge guard. Record the limits: a long message becomes a
  download (no inline-text-file rendering yet), and a mention-heavy over-cap message loses its
  structured mentions (sent as a file). Note that transport-level fragmentation (A1) was the
  considered alternative, deliberately not taken (avoids new protocol in the unaudited transport).
- CLAUDE.md: a one-line note if useful (messages over MAX_MESSAGE_CONTENT_BYTES are sent as
  .txt blobs; the engine hard-guards with MessageTooLarge).

== Standards ==
No unwrap/expect/panic in non-test code — typed thiserror, bubble with `?`. Engine stays sans-io
+ pure (new tests need no network/clock/crypto). Reuse the existing send_file / blob path; add NO
new dependency and NO new transport protocol. Run `cargo xtask ci` until GREEN, then STOP —
leave everything UNCOMMITTED for the orchestrator (no git).

== Final summary to print ==
Files changed, new symbols (MAX_MESSAGE_CONTENT_BYTES, EngineError::MessageTooLarge), the
test names added, the `cargo xtask ci` result, and any conservative choice the orchestrator
should double-check (esp. the exact cap value and the app's over-cap detection).
