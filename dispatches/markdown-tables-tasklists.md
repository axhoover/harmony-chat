DISPATCH — Feature #18: markdown tables + task lists (display-only render)

== AUTOMATION NOTE (read first) ==
Fresh headless instance run by an orchestrator. Implement + run `cargo xtask ci` to GREEN, then
STOP — no commit/push/git. File-edit + cargo tools only. The render MODEL is PURE + unit-tested;
the rsx mapping is build-and-run (DEFERRED #16). If ambiguous, choose conservatively, implement,
note it. The transform MUST stay TOTAL/panic-free on any input (there are existing
`robustness_never_panics` / `arbitrary_garbage_never_panics` tests — keep them green).

== Context ==
harmony-chat is a P2P E2E Rust group chat; chat messages render markdown display-only (the wire
stays plain `Content::Text`). Read DEFERRED.md #18 ("tables / tasklists / footnotes —
pulldown-cmark options left disabled; such input degrades to readable text"). STUDY:
- `crates/app/src/render/markdown.rs`: the PURE transform — `render()` (sets
  `Options::ENABLE_STRIKETHROUGH` only), the frame-stack builder (`Frame`, `FrameKind`,
  `frame_kind_for`, `push_block`/`close_top`/`flush_paragraph`), the `Block` + `Inline` enums,
  `on_text`/`on_html`, and the existing tests.
- `crates/app/src/render/mod.rs`: the typed rsx mapping (`render_block`/`render_inline`) — builds
  ELEMENTS only, never an HTML string / dangerous_inner_html.

GOAL: enable + render GitHub-flavored TABLES and TASK LISTS (the other pulldown-cmark options
named in #18). Footnotes stay deferred (note it). Display-only — no wire/protocol change.

== Settled design ==
- markdown.rs: add `Options::ENABLE_TABLES` and `Options::ENABLE_TASKLISTS` to `render()`.
- TABLES: pulldown-cmark emits `Start/End(Tag::Table(alignments))`, `TableHead`, `TableRow`,
  `TableCell`. Add a `Block::Table { aligns: Vec<Alignment>, head: Vec<Vec<Inline>>, rows:
  Vec<Vec<Vec<Inline>>> }` (a header row of cells, then body rows of cells; each cell is inline
  content). Extend the frame builder with table/row/cell frames so cells collect inlines and rows
  collect cells (mirror how list items are built). Map pulldown-cmark `Alignment` to your own
  small enum (None/Left/Center/Right) so the view doesn't depend on the cmark type.
- TASK LISTS: pulldown-cmark emits `Event::TaskListMarker(checked: bool)` as the first inline of a
  list item. Capture it — e.g. an `Inline::TaskMarker(bool)` pushed at the item start (or a
  per-item flag) — so the view renders a DISABLED checkbox (checked/unchecked) before the item
  text. Read-only (chat is display-only; clicking does nothing).
- render/mod.rs: render `Block::Table` as a typed `<table>` (`<thead>/<tbody>/<tr>/<th>/<td>`)
  with per-column text-align from `aligns`; render `Inline::TaskMarker(b)` as a disabled
  `<input type=checkbox checked=b disabled>`. Elements only — NO html string.
- main.css: minimal table styling (borders, header weight, cell padding, scroll-x on overflow)
  and the task checkbox spacing. Keep it compact for chat.

== Tests (pure, in markdown.rs) — REQUIRED ==
- A GFM table (`| a | b |\n|---|---|\n| 1 | 2 |`) parses to a `Block::Table` with the right
  head cells, body rows, and column alignments (test `:---`, `:--:`, `---:`).
- A task list (`- [ ] todo\n- [x] done`) parses to list items each carrying a TaskMarker with the
  right checked bool + the item text.
- Degradation/robustness: a malformed/ragged table still yields a (possibly imperfect) Vec<Block>
  WITHOUT panicking; keep the existing `robustness_never_panics` / `arbitrary_garbage` tests
  green; non-table/non-tasklist markdown is unchanged.

== Docs ==
- DEFERRED.md #18: tables + task lists now render (display-only); footnotes still deferred.
- CLAUDE.md: a one-line note if useful (markdown now renders GFM tables + read-only task lists).

== Standards ==
No unwrap/expect/panic in non-test code — the transform is TOTAL. The view builds typed elements
only (no `dangerous_inner_html`, no raw HTML string), matching render/mod.rs's safety model. No
new dependency (pulldown-cmark already present; just enable the options). Run `cargo xtask ci`
until GREEN, then STOP — leave everything UNCOMMITTED (no git).

== Final summary to print ==
Files changed; new symbols (Block::Table + your Alignment enum, Inline::TaskMarker, the new frame
kinds); test names; the `cargo xtask ci` result; and any conservative choice to double-check
(esp. ragged-table handling + the task-marker placement).
