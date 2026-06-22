DISPATCH — Messaging UX polish: mentions inbox/badge (#89) + mid-message autocomplete (#87) + markdown footnotes (#18)

== AUTOMATION NOTE (read first) ==
Fresh headless instance run by an orchestrator. Implement all three parts, run `cargo xtask ci` to
GREEN, then STOP — no commit/push/git. File-edit + cargo tools only (no web). This is APP-SIDE
(`crates/app`) work, single-machine verifiable but NOT headlessly (webview rendering / caret
behavior). So: make every PURE helper deterministically unit-tested, keep it compiling +
clippy-clean (`-D warnings`), and write a crisp "what a human MUST verify live" list. If a design
point is ambiguous, choose conservatively, implement, note it. The three parts are INDEPENDENT —
keep their changes separable.

== Context ==
harmony-chat's GUI is Dioxus (`crates/app`). Read CLAUDE.md (the composer-autocomplete + markdown
+ unread bullets) and DEFERRED.md (#18, #87, #89, plus #74 unread for the watermark pattern).
STUDY these existing seams (anchors approximate — confirm by reading):
- Composer autocomplete — pure helpers in `crates/app/src/main.rs`: `active_mention_query` (~4756),
  `active_emoji_query` (~4871), `filter_mention_candidates` (~4778), `filter_emoji_candidates`
  (~4920); the ONE shared two-trigger `AcItem` menu is built at ~3071 + ~3340; helper tests at
  ~5532. Both `active_*_query` are TRAILING-TOKEN ONLY today (detect `@x` / `:x` at the END of the
  draft).
- Mentions — `build_feed` (`main.rs` ~5067) sets a per-line `mentions_me: bool` (~5153-5213) by
  checking `Content::Mention { mentions }` / `Content::Reply { mentions }` for `me`; the feed line
  carries `mentions_me` (~2317) and renders the `mentioned-me` CSS class (~2626).
- Unread — `crates/app/src/helpers.rs`: `unread_after(messages, last_read_logical, me) -> u32`
  (~51, the rail badge: chat Text/File/Mention/Reply, not-own, logical > marker) + `seed_unread`
  (~114); persisted watermark is `Settings.last_read: BTreeMap<String,u64>` (#74), advanced when a
  channel is VIEWED. The rail badge is recomputed from it.
- Markdown — `crates/app/src/render/markdown.rs`: a PURE, panic-free `text -> Block` tree mapped to
  TYPED rsx (NEVER `dangerous_inner_html`). `Options` set at ~122-125 (STRIKETHROUGH/TABLES/
  TASKLISTS). The `Block`/`Inline` enums + the pulldown-cmark event loop are here.

== Part A — Markdown footnotes (#18) ==
GOAL: render GFM-style footnotes (display-only; wire stays plain `Content::Text`).
- Add `Options::ENABLE_FOOTNOTES` and handle the `FootnoteReference(name)` event + the
  `FootnoteDefinition(name)` tag (start/end) in the existing event loop.
- Render: a footnote REFERENCE becomes a superscript numbered link (e.g. `¹` / `[1]`) anchored to
  its definition; collect DEFINITIONS and render them as an ordered "footnotes" block at the END of
  the message (after the main blocks), each prefixed with its number. Number footnotes by order of
  first reference. A reference with NO matching definition (or vice-versa) must degrade to readable
  text — the transform stays TOTAL (no panic, no drop). Keep it ELEMENT-ONLY (extend `Block`/
  `Inline` as needed; map to typed rsx; no HTML string).
- Optional polish (only if clean): clicking a ref scrolls to the definition and back (reuse the
  existing `scrollIntoView` JS pattern used by reply-jump). If fiddly, render plain anchors and note
  it.
- TESTS (pure, REQUIRED): footnote input -> a Block tree containing the numbered reference inline
  AND a trailing definitions block; a dangling reference and a dangling definition each degrade to
  text without panic; ordering is by first reference.

== Part B — Mentions inbox + per-channel badge (#89) ==
GOAL: a persisted per-channel mention badge + an aggregated "your mentions" view. Reuse the #74
last-read watermark (a mention is "unread" iff its logical clock is ABOVE `Settings.last_read` for
its channel — so VIEWING a channel clears its mention badge too; no new persistence needed).
- PURE helper in `helpers.rs`, mirroring `unread_after`:
  `mentions_after(messages, last_read_logical, me) -> u32` = count messages that mention `me` and
  are NOT authored by `me` with logical clock > marker. "Mentions me" = the SAME check `build_feed`
  uses (`Content::Mention { mentions }` or `Content::Reply { mentions }` contains `me`). Factor that
  check into a shared `fn message_mentions(msg, me) -> bool` reused by both `build_feed` and here so
  they never diverge.
- PURE aggregation helper: collect recent mentions across ALL channels from the in-memory channel
  logs into a sorted (newest-first by logical clock, then MessageId) list of
  `{ channel, message_id, author, snippet, logical, unread }` for the inbox. Cap the list (e.g. most
  recent 50) so it is bounded.
- UI: (1) a per-channel rail MENTION badge — visually DISTINCT from the existing unread count (e.g.
  an `@` chip / accent dot) shown when `mentions_after > 0`, recomputed on startup from the marker
  (so it survives restart, like the unread badge) and live. (2) An inbox SURFACE — an `@`/bell
  control (header or rail) opening a panel listing the aggregated mentions (channel · author ·
  one-line snippet, unread ones highlighted), each row clickable to JUMP (select that channel +
  `scrollIntoView('#msg-<hex>')`, reusing the reply-jump path). Keep it simple — a popover/panel,
  not a new route.
- SCOPE: explicit @-mentions only (the `mentions` list). A reply whose `reply_to` targets MY message
  but does NOT @-mention me is NOT counted this version (note it). No notifications/sound.
- TESTS (pure, REQUIRED): `mentions_after` (mirror the `unread_after` tests — counts only OTHERS'
  mentions-of-me above the marker; own mentions and non-mention chat don't count; empty history = 0);
  the aggregation helper (collects across channels, newest-first, capped, `unread` flag correct vs a
  marker).

== Part C — Mid-message caret-aware autocomplete (#87) ==
GOAL: pop the @/: autocomplete around the CARET, not only at the end of the draft (today it is
trailing-token only).
- Make the pure helpers caret-aware: `active_mention_query(draft, caret_byte_idx) -> Option<Query>`
  and `active_emoji_query(draft, caret_byte_idx)` find the trigger token whose span CONTAINS the
  caret — scan back from the caret to the trigger char (`@`/`:`) at a WORD BOUNDARY (keep the
  existing boundary rules: `:` must not fire inside `http://`, `12:30`, `word:x`), with the token
  chars running from the trigger up to the caret. Return the query AND the byte range to replace.
  The trailing case (caret at end) must keep behaving exactly as today (don't regress the existing
  helper tests — update them to pass `draft.len()` as the caret, and ADD mid-string cases).
- Insertion replaces the token's byte RANGE (not append) and positions the caret right after the
  inserted text. Today insertion appends to the end; change it to splice at the range and restore
  the caret (set `selectionStart`/`selectionEnd` via the existing JS-eval pattern).
- Caret read: track the textarea's `selectionStart` in a signal — read it via `document::eval` on
  the composer's input/keyup/click/select events (a small JS that returns the active element's
  selectionStart). Feed it into the `active_*_query` calls (~3071 / ~3340) and the insertion path.
- TESTS (pure, REQUIRED): a trigger token in the MIDDLE of a draft with the caret at the token end
  is detected with the right query + replace-range; a caret OUTSIDE any trigger token -> None; the
  trailing-token cases still pass; the boundary rules (`http://`, `12:30`) still don't fire.

== Standards ==
App-side only (`crates/app`); no `core-types`/`engine`/`runner`/wire/protocol changes (the wire
stays plain — mentions already ride `Content::Mention`/`Reply`). No unwrap/expect/panic in non-test
code — typed errors / `?`. The markdown transform stays TOTAL + ELEMENT-ONLY (no
`dangerous_inner_html`). Reuse existing patterns (the `unread_after` watermark, the reply-jump
`scrollIntoView`, the user-CSS `document::eval`). Run `cargo xtask ci` until GREEN, then STOP —
leave everything UNCOMMITTED for the orchestrator (no git).

== Final summary to print ==
Files changed; new symbols (the footnote Block/Inline additions, `message_mentions`,
`mentions_after`, the inbox aggregation helper, the caret-aware query signature); test names + the
`cargo xtask ci` result; and a CRISP live-check list: (A) footnotes render with numbered refs + a
definitions block (and a dangling ref degrades to text); (B) a per-channel mention badge appears,
clears when the channel is viewed, and survives a restart; the inbox lists cross-channel mentions
and a row jumps to the message; (C) typing `@`/`:` in the MIDDLE of a draft pops the menu and a
selection splices at the caret (trailing-token still works). Plus any conservative choice to
double-check (esp. the caret read/restore JS and the footnote numbering).
