DISPATCH — Feature: reply-to-message (Content::Reply on the Compat-M2 framed path)

== AUTOMATION NOTE (read first) ==
Fresh headless instance run by an orchestrator. Implement + run `cargo xtask ci` to GREEN, then
STOP — no commit/push/git. File-edit + cargo tools only. The webview compose/render/jump is
build-and-run validated (DEFERRED #16) — get it compiling + clippy-clean + the pure bits tested,
and note what a human must verify live. If a point is ambiguous, choose conservatively,
implement, and note it in the final summary.

== Context ==
harmony-chat is a P2P E2E Rust group chat; channel == MLS group. Read CLAUDE.md (esp. the
Content frozen-index rule + the cross-version compat ladder: AppEnvelope / KIND_CHAT_EXT framed
path / Content::Unknown placeholder) and DEFERRED.md #93. STUDY the existing code first:
- `crates/engine/src/engine.rs`: the AppEnvelope codec — `encode_payload`/`decode_payload`,
  `decode_envelope`, the kind registry (KIND_CHAT=0/PROFILE=1/PRESENCE=2/CHAT_EXT=3/VERSION=4),
  the framed `WireMessage` struct, the EMPTY `decode_framed_content` registry, and the test-only
  `encrypt_framed_content_for_test` (your reference for how to ENCODE a framed message).
- `crates/core-types/src/message.rs`: `Content` (Text=0/File=1/Call=2/Mention=3/Reaction=4/
  Unknown=5), `send_content`/`send_mention` pattern.
- `crates/app/src/main.rs`: the Composer (mention autocomplete + `inserted_mentions` + send
  routing), `build_feed`/`MsgLine` (incl. the hover ☺ react button as the affordance model and
  the `Content::Unknown` placeholder), `state.rs` Ui signals.

GOAL: reply to a message (Signal/Discord-style) — a quoted preview of the target above the
reply, clickable to JUMP to it, with `‹message deleted›` when the target is gone. This is the
FIRST production use of the Compat-M2 framed path, so an older (pre-Reply) peer renders a Reply
as the existing `Content::Unknown` "unsupported message" placeholder instead of dropping it.

== Settled design (build exactly this) ==

1) core-types (message.rs)
   - Append `Content::Reply { reply_to: MessageId, text: String, mentions: Vec<IdentityId> }` as
     the LAST variant (postcard index 6). Update the frozen-index doc list. A reply is text (with
     optional @mentions) that references a target message. Tests: postcard tag == 6 + round-trip.

2) engine (engine.rs) — route Reply through the FRAMED path (the crux)
   - Reply is a NEW content variant, so per the Compat-M2 contract it MUST ride KIND_CHAT_EXT
     (framed), NOT the legacy KIND_CHAT — so older peers placeholder it. Add a framed-content kind
     `const CONTENT_KIND_REPLY: u32 = 0;` (the first entry in what was the empty framed registry;
     document it append-only).
   - ENCODE: `encode_payload` (or a helper it calls) must branch by content variant — the current
     set (Text/File/Call/Mention/Reaction) stays on legacy KIND_CHAT = postcard(Message); a Reply
     emits KIND_CHAT_EXT with a `WireMessage { <header from the Message>, content_kind:
     CONTENT_KIND_REPLY, content_body: postcard(<the reply payload: reply_to + text + mentions>) }`.
     Mirror `encrypt_framed_content_for_test`'s framing. (`Content::Unknown` must still never be
     sent — keep the existing UnsendableContent guard.)
   - DECODE: in `decode_framed_content`, map CONTENT_KIND_REPLY → decode the content_body back
     into `Content::Reply { .. }`; an UNKNOWN/undecodable framed kind still → `Content::Unknown`
     (unchanged). The reconstructed Message keeps its real header id/author/time/lifetime (no
     MessageId recompute) and flows through the existing process_live Chat arm — author binding,
     store, relay all unchanged.
   - `pub fn send_reply(&mut self, channel, reply_to: MessageId, text: &str, mentions:
     Vec<IdentityId>, lifetime_ms, now_ms) -> Result<EngineStep, EngineError>` → send_content(
     Content::Reply{..}). Mirror send_mention.
   - TESTS (deterministic): a Reply round-trips through encode_payload/decode_payload as a framed
     KIND_CHAT_EXT (assert the wire kind is CHAT_EXT, not CHAT) and reconstructs identically;
     send_reply propagates reply_to/text/mentions; a forged-author Reply frame is dropped; an
     unknown framed content_kind still decodes to Content::Unknown (no regression).

3) runner (lib.rs + loop_state.rs)
   - `Command::SendReply { channel, reply_to, text, mentions, lifetime_ms, reply }` +
     `RunnerHandle::send_reply(...)` + the handler (mirror SendMention: engine.send_reply, set
     last_self_msg_ms, drain).

4) app (main.rs + state.rs + render + css)
   - COMPOSE: add a hover "reply" affordance on each message (a ↩ button beside the ☺ react
     button — same hover pattern). Clicking it sets a Ui state `replying_to: Option<ReplyTarget>`
     (target id + a cached author-name + text snippet for the banner). The Composer shows a
     "Replying to <author>: <snippet>  ✕" banner above the textarea (✕ clears it). On SEND: if
     `replying_to` is set, call `send_reply(reply_to, text, mentions)` (mentions from the existing
     `inserted_mentions` capture) instead of send_text/send_mention, then clear `replying_to`.
     Esc in the composer clears `replying_to` too. (A reply with no text is rejected like an empty
     text send.) AVOID the Dioxus scope footgun (DEFERRED #86a): spawn the send, don't unmount the
     spawning scope before it runs (the Composer persists, so this is fine — just don't tie the
     send to a transient popover).
   - RENDER (build_feed/MsgLine): a `Content::Reply` line renders, ABOVE the reply text, a quoted
     preview: resolve `reply_to` in the channel's message list → "<author name> · <one-line
     snippet>" (snippet = the target's text/file-name/etc., truncated); if `reply_to` is NOT
     present → `‹message deleted›`. The reply's own text renders with mention highlighting (reuse
     the Mention render: build MentionTargets from its `mentions`, set `mentions_me`). Classify
     Content::Reply as a chat message for unread + mentions (mentions_me from its mentions) — it
     can also be reacted to (it's a chat target in fold_reactions: add Content::Reply to the
     reactable set alongside Text/File/Mention).
   - JUMP-TO: give each rendered message an anchor (e.g. id="msg-<hexid>"); clicking the quoted
     preview scrolls to the target via `document::eval` (`scrollIntoView({behavior:'smooth',
     block:'center'})`) — there's eval precedent in the app (global key listener / screen JS).
     A brief highlight flash on the target is a nice-to-have, optional. If the target isn't in the
     loaded list, the preview is the `‹message deleted›` form (not clickable).
   - CSS: the reply banner in the composer, the quoted-preview block, and the ↩ affordance
     (mirror .react-btn's hover styling).

== Tests ==
- core-types: Content::Reply tag==6 + round-trip.
- engine: the framed encode/decode + send_reply + forged-author drop + unknown-kind still
  Content::Unknown (above) — deterministic, no network/clock/crypto.
- app: a pure helper for the quoted-preview snippet (resolve target → snippet | "‹message
  deleted›") if cleanly factorable; otherwise covered by build-and-run.

== Acceptance (build + run) ==
Reply to a message → recipients see the quoted preview + the reply text; clicking the preview
jumps to the target; deleting/aging-out the target shows ‹message deleted›; a reply can @mention
and be reacted to; a pre-Reply peer (older build) shows the reply as the "unsupported message"
placeholder rather than dropping it.

== Docs ==
- CLAUDE.md: note Content::Reply (=6) rides the framed KIND_CHAT_EXT path (CONTENT_KIND_REPLY) —
  the first production use of the Compat-M2 framed path; older peers placeholder it.
- DEFERRED.md: a reply-to-message section — shipped; note limits (jump only works if the target is
  in the loaded window; ‹message deleted› covers gone/unsynced targets; the framed-content
  registry is now non-empty).

== Standards ==
No unwrap/expect/panic in non-test code — typed thiserror, `?`. Engine stays sans-io + pure for
the new tests. MessageId unchanged (rides the header). No new dependency. Run `cargo xtask ci`
until GREEN, then STOP — leave everything UNCOMMITTED for the orchestrator (no git).

== Final summary to print ==
Files changed; new symbols (Content::Reply, CONTENT_KIND_REPLY, send_reply, Command::SendReply,
the replying_to Ui state, the preview/jump helpers); test names; the `cargo xtask ci` result;
what a human must verify live (reply send, quoted preview, jump-to, ‹message deleted›, old-peer
placeholder); and any conservative choice to double-check (esp. the framed encode branch + the
jump anchor mechanism).
