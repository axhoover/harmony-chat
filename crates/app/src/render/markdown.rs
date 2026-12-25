//! Pure, panic-free Markdown + emoji-shortcode render model for chat messages.
//!
//! This module is the UNIT-TESTED surface of the markdown milestone. It is a
//! pure transform: text in, an intermediate [`Block`] tree out. There is NO I/O,
//! NO Dioxus, and NO `Result` — rendering is infallible (worst case the input
//! degrades to a single text node). The Dioxus side ([`super`]) maps this model
//! to typed rsx elements; it NEVER builds HTML and never uses
//! `dangerous_inner_html`.
//!
//! # Wire format is untouched
//! Messages still travel as plain post text ([`harmony_core_types::Post`]). We only
//! reinterpret that text at view time, here.
//!
//! # Safety invariants enforced here (so the view layer can stay dumb)
//! - **Link scheme allowlist.** Only `http`, `https`, `mailto` links survive as
//!   [`Inline::Link`]. Any other scheme (`javascript:`, `data:`, `file:`, …) is
//!   dropped and its text rendered as plain [`Inline::Text`] — no clickable node
//!   ever reaches the view for a disallowed scheme.
//! - **No image fetch.** An image `![alt](url)` becomes the plain text `alt`. We
//!   never emit an image node and never reference the url.
//! - **Raw HTML is literal.** `Html` / `InlineHtml` events render as their literal
//!   characters (e.g. `<b>` shows as `<b>`); HTML is never interpreted.
//! - **Emoji shortcodes only in text runs.** `:rocket:` → 🚀 inside ordinary text,
//!   but NEVER inside inline code or a code block (a `:smile:` in code stays
//!   literal).

use pulldown_cmark::{Alignment, CodeBlockKind, Event, Options, Parser, Tag};

/// An inline (within-a-line) render node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inline {
    /// A literal text run (already emoji-substituted; see [`Inline::Emoji`]).
    Text(String),
    /// Inline `code`. Verbatim — never emoji-substituted.
    Code(String),
    /// A substituted emoji. Holds the FULL unicode string (may be multi-codepoint,
    /// e.g. a flag or a ZWJ sequence) — never truncated to one `char`.
    Emoji(String),
    /// `**bold**`.
    Strong(Vec<Inline>),
    /// `*italic*`.
    Emphasis(Vec<Inline>),
    /// `~~strikethrough~~`.
    Strike(Vec<Inline>),
    /// A link with an ALREADY-VALIDATED scheme (http/https/mailto only).
    Link { href: String, children: Vec<Inline> },
    /// A soft line break (single newline in source).
    SoftBreak,
    /// A hard line break (two trailing spaces or a trailing backslash).
    HardBreak,
    /// An @-mention of a space member, produced by the [`split_mentions`]
    /// post-pass (NOT by pulldown-cmark). `name` is the member's CURRENT display
    /// name (resolved at view time, so a rename desyncs the highlight but never the
    /// underlying notification); `me` is set when the mention targets the local
    /// identity (rendered more prominently).
    Mention { name: String, me: bool },
    /// A GFM task-list marker (`- [ ]` / `- [x]`), captured as the FIRST inline of
    /// a list item. The view renders a DISABLED checkbox (checked = the bool);
    /// chat is display-only, so it never toggles.
    TaskMarker(bool),
    /// A GFM footnote REFERENCE (`[^name]`). `number` is the 1-based display number
    /// assigned by ORDER OF FIRST REFERENCE in [`resolve`](Footnotes::resolve), and
    /// links to the matching definition in the trailing [`Block::FootnoteDefs`]. A
    /// reference with NO matching definition never survives as this node — the
    /// resolve pass degrades it to plain `[^name]` text — so a rendered `FootnoteRef`
    /// always points at a real definition.
    FootnoteRef { number: usize, name: String },
    /// A space CUSTOM emoji (DEFERRED.md #90), produced by the
    /// [`apply_custom_emoji`] post-pass from a literal `:name:` in a text run. `src`
    /// is the image URL the caller resolved (the local `harmony-file` path); the view
    /// renders an `<img>` with `:name:` as its alt/title.
    CustomEmoji { name: String, src: String },
    /// A Discord-style `||spoiler||`: its content stays hidden until the reader
    /// reveals it. Produced by the [`apply_spoilers`] pass, which pairs `||` markers
    /// left to right among the inlines of ONE level (so a spoiler may wrap bold text,
    /// links or emoji, but never crosses a block, and code spans stay literal).
    /// Display-only: the wire carries the plain `||…||` text.
    Spoiler(Vec<Inline>),
}

/// Per-column text alignment for a [`Block::Table`]. A view-local mirror of
/// pulldown-cmark's `Alignment`, so the view layer never depends on the cmark
/// type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Align {
    /// Default (no explicit alignment).
    None,
    Left,
    Center,
    Right,
}

/// A resolved mention target for the display-time [`split_mentions`] pass: a
/// member's CURRENT display name plus whether it is the local identity (`is_me`).
/// The caller resolves each captured `IdentityId` -> name just before rendering,
/// so the highlight always reflects the latest known name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MentionTarget {
    pub name: String,
    pub is_me: bool,
}

/// A space custom emoji the [`apply_custom_emoji`] pass may substitute for a
/// literal `:name:` (DEFERRED.md #90). The caller lists only emoji it can render now
/// (image held locally), with `src` already resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomEmojiTarget {
    pub name: String,
    pub src: String,
}

/// A block (line-or-more) render node.
// `CodeBlock` / `BlockQuote` repeat the enum name, but these are the standard
// markdown terms (and the milestone's named model); `Code` / `Quote` would read
// worse and collide conceptually with `Inline::Code`.
#[allow(clippy::enum_variant_names)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Block {
    /// A paragraph of inline content.
    Paragraph(Vec<Inline>),
    /// A fenced or indented code block. `text` is verbatim (trailing newline
    /// included as pulldown-cmark emits it). `lang` is the fence info word, if any.
    CodeBlock { lang: Option<String>, text: String },
    /// A blockquote wrapping further blocks.
    BlockQuote(Vec<Block>),
    /// An ordered or unordered list; each item is its own block sequence.
    List {
        ordered: bool,
        items: Vec<Vec<Block>>,
    },
    /// A heading. Rendered by the view as BOLD inline text (no large block
    /// heading) to protect chat layout — see milestone notes.
    Heading(Vec<Inline>),
    /// A GFM table: a header row of cells, then body rows of cells; each cell is
    /// inline content. `aligns[col]` is the per-column text alignment (shorter than
    /// or absent for a column ⇒ [`Align::None`]).
    Table {
        aligns: Vec<Align>,
        head: Vec<Vec<Inline>>,
        rows: Vec<Vec<Vec<Inline>>>,
    },
    /// The trailing FOOTNOTES block — the collected GFM footnote definitions,
    /// appended AFTER every other block by [`resolve`](Footnotes::resolve). Each
    /// [`FootnoteDef`] carries its display number and its own (block) content.
    /// Numbered by order of first reference (defined-but-unreferenced definitions
    /// follow, in source order, so nothing is dropped). Empty ⇒ the block is never
    /// emitted.
    FootnoteDefs(Vec<FootnoteDef>),
}

/// One footnote definition in the trailing [`Block::FootnoteDefs`] block: its 1-based
/// display `number` (the anchor the matching [`Inline::FootnoteRef`] links to) and its
/// rendered block content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FootnoteDef {
    pub number: usize,
    pub blocks: Vec<Block>,
}

/// Transform message text into the render model.
///
/// TOTAL and panic-free: any input — empty, whitespace, unbalanced markup, huge,
/// or arbitrary garbage — yields a (possibly empty) `Vec<Block>` without panicking.
pub fn render(input: &str) -> Vec<Block> {
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    opts.insert(Options::ENABLE_TABLES);
    opts.insert(Options::ENABLE_TASKLISTS);
    opts.insert(Options::ENABLE_FOOTNOTES);

    let parser = Parser::new_ext(input, opts);

    // A builder stack. The bottom frame ([`FrameKind::Document`]) is the root and
    // is NEVER popped by an `End` event; popping bottoms out at length 1.
    let mut stack: Vec<Frame> = vec![Frame::new(FrameKind::Document)];
    // Side-channel for GFM footnotes: references (in first-reference order) and the
    // collected definitions, resolved into numbers + a trailing block at the end.
    let mut footnotes = Footnotes::default();

    for event in parser {
        match event {
            Event::Start(tag) => stack.push(Frame::new(frame_kind_for(&tag))),
            Event::End(_) => close_top(&mut stack, &mut footnotes),
            Event::Text(s) => on_text(&mut stack, &s),
            // Inline code: verbatim, NO emoji substitution.
            Event::Code(s) => push_inline(&mut stack, Inline::Code(s.into_string())),
            // Raw HTML (block or inline): render the literal characters; never
            // interpret. Inside a code block / image alt it routes to raw text.
            Event::Html(s) | Event::InlineHtml(s) => on_html(&mut stack, &s),
            Event::SoftBreak => push_inline(&mut stack, Inline::SoftBreak),
            Event::HardBreak => push_inline(&mut stack, Inline::HardBreak),
            // A GFM task-list checkbox: the first inline of its list item. Capture
            // it so the view can render a disabled (read-only) checkbox.
            Event::TaskListMarker(checked) => push_inline(&mut stack, Inline::TaskMarker(checked)),
            // A GFM footnote REFERENCE. Record it (for numbering by first reference)
            // and drop a placeholder inline; the resolve pass fills in the number or
            // degrades it to plain text when no definition exists.
            Event::FootnoteReference(name) => {
                footnotes.note_reference(&name);
                push_inline(
                    &mut stack,
                    Inline::FootnoteRef {
                        number: 0,
                        name: name.into_string(),
                    },
                );
            }
            // Out of scope for this milestone; degrade silently to nothing rather
            // than render something misleading.
            Event::Rule | Event::InlineMath(_) | Event::DisplayMath(_) => {}
        }
    }

    // Drain the stack in case the input left tags unbalanced (it shouldn't, but
    // we never trust that). Everything collapses into the root's blocks.
    while stack.len() > 1 {
        close_top(&mut stack, &mut footnotes);
    }
    let mut root = stack
        .pop()
        .unwrap_or_else(|| Frame::new(FrameKind::Document));
    flush_paragraph(&mut root);
    let mut blocks = root.blocks;
    // Resolve footnote numbering, degrade dangling references to text, and append
    // the trailing definitions block. A no-op when the message had no footnotes.
    footnotes.resolve(&mut blocks);
    // Pair `||spoiler||` markers last, so the footnote definitions get them too.
    apply_spoilers(&mut blocks);
    blocks
}

// ----------------------------------------------------------------------------
// Spoilers (`||hidden||`, Discord-style)
// ----------------------------------------------------------------------------

/// The spoiler delimiter.
const SPOILER_MARK: &str = "||";

/// Wrap every `||…||` span of `blocks` in an [`Inline::Spoiler`]. PURE and total:
/// markers pair left to right within one inline level; an unpaired marker, and an
/// empty pair (`||||`), stay literal text. Code blocks and code spans are untouched.
pub fn apply_spoilers(blocks: &mut [Block]) {
    for block in blocks {
        match block {
            Block::Paragraph(inlines) | Block::Heading(inlines) => spoiler_inlines(inlines),
            Block::CodeBlock { .. } => {}
            Block::BlockQuote(inner) => apply_spoilers(inner),
            Block::List { items, .. } => {
                for item in items {
                    apply_spoilers(item);
                }
            }
            Block::Table { head, rows, .. } => {
                for cell in head {
                    spoiler_inlines(cell);
                }
                for row in rows {
                    for cell in row {
                        spoiler_inlines(cell);
                    }
                }
            }
            Block::FootnoteDefs(defs) => {
                for def in defs {
                    apply_spoilers(&mut def.blocks);
                }
            }
        }
    }
}

fn spoiler_inlines(inlines: &mut Vec<Inline>) {
    let mut out: Vec<Inline> = Vec::with_capacity(inlines.len());
    // Where the open spoiler's content starts in `out`, while one is open.
    let mut open: Option<usize> = None;
    // Whether this level held a marker at all: only then are its text runs merged,
    // so a message with no spoiler keeps exactly the shape the parser gave it.
    let mut marked = false;
    for inline in std::mem::take(inlines) {
        match inline {
            Inline::Text(text) if text.contains(SPOILER_MARK) => {
                marked = true;
                for (n, piece) in text.split(SPOILER_MARK).enumerate() {
                    if n > 0 {
                        spoiler_marker(&mut out, &mut open);
                    }
                    if !piece.is_empty() {
                        out.push(Inline::Text(piece.to_string()));
                    }
                }
            }
            Inline::Strong(mut c) => {
                spoiler_inlines(&mut c);
                out.push(Inline::Strong(c));
            }
            Inline::Emphasis(mut c) => {
                spoiler_inlines(&mut c);
                out.push(Inline::Emphasis(c));
            }
            Inline::Strike(mut c) => {
                spoiler_inlines(&mut c);
                out.push(Inline::Strike(c));
            }
            Inline::Link { href, mut children } => {
                spoiler_inlines(&mut children);
                out.push(Inline::Link { href, children });
            }
            other => out.push(other),
        }
    }
    // An unclosed marker is literal text where it stood.
    if let Some(start) = open {
        out.insert(start, Inline::Text(SPOILER_MARK.to_string()));
    }
    if marked {
        merge_text_runs(&mut out);
    }
    *inlines = out;
}

/// `text` with each `||spoiler||` replaced by `(spoiler)`, for the places that show
/// a message as one plain line (notifications, reply quotes, the inbox, the screen
/// reader's announcement), so a preview never gives the secret away. Pairs markers
/// left to right over the RAW text (code spans are not special here, which can
/// only hide more, never less); an unpaired or empty pair stays as it was.
pub fn hide_spoilers(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find(SPOILER_MARK) {
        let after = &rest[open + SPOILER_MARK.len()..];
        match after.find(SPOILER_MARK) {
            Some(close) if close > 0 => {
                out.push_str(&rest[..open]);
                out.push_str("(spoiler)");
                rest = &after[close + SPOILER_MARK.len()..];
            }
            // `||||`: keep it, and carry on after it.
            Some(_) => {
                let end = open + SPOILER_MARK.len() * 2;
                out.push_str(&rest[..end]);
                rest = &rest[end..];
            }
            None => break,
        }
    }
    out.push_str(rest);
    out
}

/// One `||`: open a spoiler, or close the open one around what came since.
fn spoiler_marker(out: &mut Vec<Inline>, open: &mut Option<usize>) {
    match open.take() {
        None => *open = Some(out.len()),
        Some(start) => {
            let hidden = out.split_off(start);
            if hidden.is_empty() {
                out.push(Inline::Text(SPOILER_MARK.repeat(2)));
            } else {
                out.push(Inline::Spoiler(hidden));
            }
        }
    }
}

/// Join neighbouring [`Inline::Text`] runs into one (one level, not recursive).
fn merge_text_runs(inlines: &mut Vec<Inline>) {
    let mut out: Vec<Inline> = Vec::with_capacity(inlines.len());
    for inline in std::mem::take(inlines) {
        match (out.last_mut(), inline) {
            (Some(Inline::Text(prev)), Inline::Text(next)) => prev.push_str(&next),
            (_, inline) => out.push(inline),
        }
    }
    *inlines = out;
}

// ----------------------------------------------------------------------------
// Footnotes (GFM)
// ----------------------------------------------------------------------------

/// The footnote side-channel collected while walking the event stream. References
/// and definitions may appear in any order (and a reference may precede its
/// definition), so numbering + dangling-handling are deferred to [`resolve`] after
/// the whole document is parsed.
#[derive(Default)]
struct Footnotes {
    /// Footnote names in ORDER OF FIRST REFERENCE (deduped). Drives the display
    /// numbering: the first referenced name that also has a definition is `1`, etc.
    ref_order: Vec<String>,
    /// Collected definitions, in SOURCE order, as `(name, blocks)`. A duplicate
    /// definition for a name replaces the earlier content but keeps its position.
    defs: Vec<(String, Vec<Block>)>,
}

impl Footnotes {
    /// Record a reference to `name` (first-occurrence order; later repeats are no-ops).
    fn note_reference(&mut self, name: &str) {
        if !self.ref_order.iter().any(|n| n == name) {
            self.ref_order.push(name.to_string());
        }
    }

    /// Stash a definition's block content. Last write wins for a duplicate name,
    /// keeping the original source position.
    fn add_definition(&mut self, name: String, blocks: Vec<Block>) {
        if let Some(slot) = self.defs.iter_mut().find(|(n, _)| n == &name) {
            slot.1 = blocks;
        } else {
            self.defs.push((name, blocks));
        }
    }

    /// Assign display numbers, rewrite the placeholder references in `blocks`, and
    /// append the trailing [`Block::FootnoteDefs`]. TOTAL:
    /// - A reference WITH a definition keeps its [`Inline::FootnoteRef`] (numbered).
    /// - A reference with NO definition degrades to plain `[^name]` text.
    /// - Every definition survives in the trailing block (numbered) so a
    ///   defined-but-unreferenced footnote is never dropped — it just sorts after
    ///   the referenced ones, in source order.
    fn resolve(self, blocks: &mut Vec<Block>) {
        if self.ref_order.is_empty() && self.defs.is_empty() {
            return;
        }
        // name -> 1-based display number. Referenced+defined names come first (by
        // first-reference order); then any defined-but-unreferenced names (source
        // order), so all definitions get a number and nothing is dropped.
        let mut number_of: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        let mut next = 1usize;
        for name in &self.ref_order {
            let defined = self.defs.iter().any(|(n, _)| n == name);
            if defined && !number_of.contains_key(name) {
                number_of.insert(name.clone(), next);
                next += 1;
            }
        }
        for (name, _) in &self.defs {
            if !number_of.contains_key(name) {
                number_of.insert(name.clone(), next);
                next += 1;
            }
        }

        // Rewrite references in the body: a defined name gets its number, an
        // undefined one degrades to literal text.
        resolve_footnote_refs(blocks, &number_of);

        // Build the trailing definitions block, in number order, resolving any
        // footnote references inside a definition's own text too.
        let mut entries: Vec<FootnoteDef> = self
            .defs
            .into_iter()
            .map(|(name, mut def_blocks)| {
                resolve_footnote_refs(&mut def_blocks, &number_of);
                FootnoteDef {
                    number: number_of.get(&name).copied().unwrap_or(0),
                    blocks: def_blocks,
                }
            })
            .collect();
        entries.sort_by_key(|e| e.number);
        if !entries.is_empty() {
            blocks.push(Block::FootnoteDefs(entries));
        }
    }
}

/// Walk a block tree and resolve every placeholder [`Inline::FootnoteRef`]: a name in
/// `number_of` gets its display number; an unknown name degrades to plain `[^name]`
/// text. Recurses through every inline container and block.
fn resolve_footnote_refs(
    blocks: &mut [Block],
    number_of: &std::collections::HashMap<String, usize>,
) {
    for block in blocks {
        match block {
            Block::Paragraph(inlines) | Block::Heading(inlines) => {
                resolve_footnote_refs_inlines(inlines, number_of)
            }
            Block::CodeBlock { .. } => {}
            Block::BlockQuote(inner) => resolve_footnote_refs(inner, number_of),
            Block::List { items, .. } => {
                for item in items {
                    resolve_footnote_refs(item, number_of);
                }
            }
            Block::Table { head, rows, .. } => {
                for cell in head {
                    resolve_footnote_refs_inlines(cell, number_of);
                }
                for row in rows {
                    for cell in row {
                        resolve_footnote_refs_inlines(cell, number_of);
                    }
                }
            }
            Block::FootnoteDefs(defs) => {
                for def in defs {
                    resolve_footnote_refs(&mut def.blocks, number_of);
                }
            }
        }
    }
}

fn resolve_footnote_refs_inlines(
    inlines: &mut Vec<Inline>,
    number_of: &std::collections::HashMap<String, usize>,
) {
    let mut out: Vec<Inline> = Vec::with_capacity(inlines.len());
    for inline in std::mem::take(inlines) {
        match inline {
            Inline::FootnoteRef { name, .. } => match number_of.get(&name) {
                Some(&number) => out.push(Inline::FootnoteRef { number, name }),
                // Dangling reference: render the literal source so nothing is lost.
                None => out.push(Inline::Text(format!("[^{name}]"))),
            },
            Inline::Strong(mut c) => {
                resolve_footnote_refs_inlines(&mut c, number_of);
                out.push(Inline::Strong(c));
            }
            Inline::Emphasis(mut c) => {
                resolve_footnote_refs_inlines(&mut c, number_of);
                out.push(Inline::Emphasis(c));
            }
            Inline::Strike(mut c) => {
                resolve_footnote_refs_inlines(&mut c, number_of);
                out.push(Inline::Strike(c));
            }
            Inline::Link { href, mut children } => {
                resolve_footnote_refs_inlines(&mut children, number_of);
                out.push(Inline::Link { href, children });
            }
            Inline::Spoiler(mut c) => {
                resolve_footnote_refs_inlines(&mut c, number_of);
                out.push(Inline::Spoiler(c));
            }
            other => out.push(other),
        }
    }
    *inlines = out;
}

// ----------------------------------------------------------------------------
// Builder internals
// ----------------------------------------------------------------------------

/// What a [`Frame`] is building. Drives how it finalizes on `close_top`.
enum FrameKind {
    Document,
    Paragraph,
    Heading,
    BlockQuote,
    List {
        ordered: bool,
    },
    Item,
    CodeBlock {
        lang: Option<String>,
    },
    Strong,
    Emphasis,
    Strike,
    /// `href: Some` => an allowed scheme (emit a real link); `None` => a dropped
    /// scheme (render children as plain text).
    Link {
        href: Option<String>,
    },
    Image,
    /// A GFM table. `aligns` is captured up front from the `Table` tag; the head
    /// row and body rows accumulate in the frame's `head` / `rows` fields.
    Table {
        aligns: Vec<Align>,
    },
    /// The header section of a table: collects cells into the frame's `cells`,
    /// folded into the parent table's `head` on close.
    TableHead,
    /// One body row of a table: collects cells into the frame's `cells`, pushed
    /// onto the parent table's `rows` on close.
    TableRow,
    /// One table cell: an inline container, folded into its parent row's `cells`.
    TableCell,
    /// A GFM footnote DEFINITION (`[^name]: …`). A block container; on close its
    /// blocks are diverted into the [`Footnotes`] side-channel (NOT pushed inline),
    /// keyed by `name`, for the trailing definitions block.
    FootnoteDef {
        name: String,
    },
}

/// One in-progress container on the builder stack.
struct Frame {
    kind: FrameKind,
    /// Inline children accumulated so far (paragraphs, headings, emphasis, …).
    inlines: Vec<Inline>,
    /// Block children accumulated so far (document, blockquote, list item).
    blocks: Vec<Block>,
    /// Finished items, for `FrameKind::List` only.
    items: Vec<Vec<Block>>,
    /// Verbatim text, for `FrameKind::CodeBlock` and `FrameKind::Image` (alt).
    text: String,
    /// Cells collected for the current row, for `FrameKind::TableHead` /
    /// `FrameKind::TableRow`.
    cells: Vec<Vec<Inline>>,
    /// The finished header row, for `FrameKind::Table`.
    head: Vec<Vec<Inline>>,
    /// Finished body rows, for `FrameKind::Table`.
    rows: Vec<Vec<Vec<Inline>>>,
}

impl Frame {
    fn new(kind: FrameKind) -> Self {
        Frame {
            kind,
            inlines: Vec::new(),
            blocks: Vec::new(),
            items: Vec::new(),
            text: String::new(),
            cells: Vec::new(),
            head: Vec::new(),
            rows: Vec::new(),
        }
    }

    /// Block-level containers may receive "loose" inline events directly (e.g. a
    /// tight list item, where pulldown-cmark omits the `Paragraph` wrapper). Such
    /// inlines must be flushed into an implicit paragraph before/at finalize.
    fn is_block_container(&self) -> bool {
        matches!(
            self.kind,
            FrameKind::Document
                | FrameKind::BlockQuote
                | FrameKind::Item
                | FrameKind::FootnoteDef { .. }
        )
    }
}

fn frame_kind_for(tag: &Tag) -> FrameKind {
    match tag {
        Tag::Paragraph => FrameKind::Paragraph,
        Tag::Heading { .. } => FrameKind::Heading,
        Tag::BlockQuote(_) => FrameKind::BlockQuote,
        Tag::CodeBlock(kind) => {
            let lang = match kind {
                CodeBlockKind::Indented => None,
                CodeBlockKind::Fenced(info) => info
                    .split_whitespace()
                    .next()
                    .filter(|w| !w.is_empty())
                    .map(|w| w.to_string()),
            };
            FrameKind::CodeBlock { lang }
        }
        Tag::List(start) => FrameKind::List {
            ordered: start.is_some(),
        },
        Tag::Item => FrameKind::Item,
        Tag::Emphasis => FrameKind::Emphasis,
        Tag::Strong => FrameKind::Strong,
        Tag::Strikethrough => FrameKind::Strike,
        Tag::Link { dest_url, .. } => FrameKind::Link {
            href: sanitize_href(dest_url),
        },
        Tag::Image { .. } => FrameKind::Image,
        Tag::Table(aligns) => FrameKind::Table {
            aligns: aligns.iter().map(map_alignment).collect(),
        },
        Tag::TableHead => FrameKind::TableHead,
        Tag::TableRow => FrameKind::TableRow,
        Tag::TableCell => FrameKind::TableCell,
        Tag::FootnoteDefinition(name) => FrameKind::FootnoteDef {
            name: name.to_string(),
        },
        // Math / metadata blocks are out of scope and their options are disabled; if
        // one ever appears, treat it as a neutral block container so its inner text
        // still survives.
        _ => FrameKind::BlockQuote,
    }
}

/// Map pulldown-cmark's `Alignment` to our view-local [`Align`], so the view
/// never depends on the cmark type.
fn map_alignment(a: &Alignment) -> Align {
    match a {
        Alignment::None => Align::None,
        Alignment::Left => Align::Left,
        Alignment::Center => Align::Center,
        Alignment::Right => Align::Right,
    }
}

/// A `Text` event: scan into inline nodes (emoji substitution + bare-URL
/// autolinking), UNLESS the innermost frame is a code block or image-alt (which
/// collect verbatim text). Bare-URL autolinking is suppressed inside an existing
/// link so we never nest a link inside a link.
fn on_text(stack: &mut [Frame], s: &str) {
    let in_link = stack
        .iter()
        .any(|f| matches!(f.kind, FrameKind::Link { .. }));
    if let Some(top) = stack.last_mut() {
        match top.kind {
            FrameKind::CodeBlock { .. } | FrameKind::Image => top.text.push_str(s),
            _ => scan_text_run(s, &mut top.inlines, !in_link),
        }
    }
}

/// Raw HTML: literal characters, never interpreted, never emoji-substituted.
fn on_html(stack: &mut [Frame], s: &str) {
    if let Some(top) = stack.last_mut() {
        match top.kind {
            FrameKind::CodeBlock { .. } | FrameKind::Image => top.text.push_str(s),
            _ => top.inlines.push(Inline::Text(s.to_string())),
        }
    }
}

fn push_inline(stack: &mut [Frame], inline: Inline) {
    if let Some(top) = stack.last_mut() {
        top.inlines.push(inline);
    }
}

/// Wrap any pending loose inlines on a block container into an implicit paragraph.
fn flush_paragraph(frame: &mut Frame) {
    if frame.is_block_container() && !frame.inlines.is_empty() {
        let inlines = std::mem::take(&mut frame.inlines);
        frame.blocks.push(Block::Paragraph(inlines));
    }
}

/// Push a finished block into a parent, flushing the parent's loose inlines first
/// so source order is preserved.
fn push_block(parent: &mut Frame, block: Block) {
    flush_paragraph(parent);
    parent.blocks.push(block);
}

/// Finalize the innermost frame and fold its result into its parent. Bottoms out
/// at the root document (length 1), which is never popped here. A footnote
/// definition is diverted into `footnotes` instead of its parent.
fn close_top(stack: &mut Vec<Frame>, footnotes: &mut Footnotes) {
    if stack.len() <= 1 {
        return;
    }
    let Some(mut top) = stack.pop() else {
        return;
    };
    // A footnote definition does not fold into its parent — it is collected into the
    // side-channel for the trailing block. Handled before borrowing the parent so a
    // definition at the document root needs no parent. Clone the name first so the
    // borrow of `top.kind` is released before flushing/moving `top`.
    if let FrameKind::FootnoteDef { name } = &top.kind {
        let name = name.clone();
        flush_paragraph(&mut top);
        footnotes.add_definition(name, top.blocks);
        return;
    }
    let Some(parent) = stack.last_mut() else {
        return;
    };

    match top.kind {
        FrameKind::Strong => parent.inlines.push(Inline::Strong(top.inlines)),
        FrameKind::Emphasis => parent.inlines.push(Inline::Emphasis(top.inlines)),
        FrameKind::Strike => parent.inlines.push(Inline::Strike(top.inlines)),
        FrameKind::Link { href } => match href {
            Some(href) => {
                // If the visible text is just the url itself (an `<autolink>` or a
                // `[url](url)`), shorten the display to `host/…` while keeping the
                // full href as the target.
                let children = shorten_if_bare(&href, top.inlines);
                parent.inlines.push(Inline::Link { href, children });
            }
            // Dropped scheme: degrade to the link text as plain inlines.
            None => parent.inlines.extend(top.inlines),
        },
        // Image: render alt text as plain text. No node, no url, no fetch.
        FrameKind::Image => parent.inlines.push(Inline::Text(top.text)),
        FrameKind::Paragraph => push_block(parent, Block::Paragraph(top.inlines)),
        FrameKind::Heading => push_block(parent, Block::Heading(top.inlines)),
        FrameKind::CodeBlock { lang } => push_block(
            parent,
            Block::CodeBlock {
                lang,
                text: top.text,
            },
        ),
        FrameKind::BlockQuote => {
            flush_paragraph(&mut top);
            push_block(parent, Block::BlockQuote(top.blocks));
        }
        FrameKind::List { ordered } => push_block(
            parent,
            Block::List {
                ordered,
                items: top.items,
            },
        ),
        FrameKind::Item => {
            flush_paragraph(&mut top);
            // An item's content joins its parent list. If the parent somehow isn't
            // a list (malformed stream), degrade by appending the blocks inline.
            if matches!(parent.kind, FrameKind::List { .. }) {
                parent.items.push(top.blocks);
            } else {
                for block in top.blocks {
                    push_block(parent, block);
                }
            }
        }
        FrameKind::Table { aligns } => push_block(
            parent,
            Block::Table {
                aligns,
                head: top.head,
                rows: top.rows,
            },
        ),
        // A header section's cells become the parent table's head row. If the
        // parent somehow isn't a table (malformed stream), degrade by spilling the
        // cell inlines so their text still survives.
        FrameKind::TableHead => {
            if matches!(parent.kind, FrameKind::Table { .. }) {
                parent.head = top.cells;
            } else {
                for cell in top.cells {
                    parent.inlines.extend(cell);
                }
            }
        }
        // A body row's cells become one row of the parent table.
        FrameKind::TableRow => {
            if matches!(parent.kind, FrameKind::Table { .. }) {
                parent.rows.push(top.cells);
            } else {
                for cell in top.cells {
                    parent.inlines.extend(cell);
                }
            }
        }
        // A cell's inline content joins its parent row's cells. If the parent isn't
        // a head/row (malformed), degrade by spilling the inlines.
        FrameKind::TableCell => {
            if matches!(parent.kind, FrameKind::TableHead | FrameKind::TableRow) {
                parent.cells.push(top.inlines);
            } else {
                parent.inlines.extend(top.inlines);
            }
        }
        // Handled by the early return above (diverted to `footnotes`); this arm
        // exists only for match exhaustiveness and is never reached.
        FrameKind::FootnoteDef { .. } => {}
        // The document root is never closed via an End event.
        FrameKind::Document => {}
    }
}

// ----------------------------------------------------------------------------
// Link scheme allowlist
// ----------------------------------------------------------------------------

/// Return `Some(url)` only for an allowed scheme (`http`, `https`, `mailto`); else
/// `None`. Scheme-relative (`//host`) and relative urls have no scheme and are
/// dropped (we have nothing to resolve them against in a chat client).
fn sanitize_href(url: &str) -> Option<String> {
    let scheme = url.split_once(':').map(|(s, _)| s)?;
    if scheme.eq_ignore_ascii_case("http")
        || scheme.eq_ignore_ascii_case("https")
        || scheme.eq_ignore_ascii_case("mailto")
    {
        Some(url.to_string())
    } else {
        None
    }
}

// ----------------------------------------------------------------------------
// Bare-URL shortening
// ----------------------------------------------------------------------------

/// If the link's visible content is exactly its url (a single `Text` equal to the
/// href — i.e. an `<autolink>` or `[url](url)`), replace it with a shortened
/// `host/…` display. Otherwise keep the author's label untouched.
fn shorten_if_bare(href: &str, children: Vec<Inline>) -> Vec<Inline> {
    if let [Inline::Text(text)] = children.as_slice() {
        if text == href {
            return vec![Inline::Text(shorten_url(href))];
        }
    }
    children
}

/// Compact a url for display: `host` (sans a leading `www.`), plus `/…` when there
/// is any path/query/fragment. `mailto:` shows the bare address. Used both for
/// autolinked bare urls and for `<url>` / `[url](url)` links.
fn shorten_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once(':') else {
        return url.to_string();
    };
    if scheme.eq_ignore_ascii_case("mailto") {
        return rest.to_string();
    }
    let after = rest.strip_prefix("//").unwrap_or(rest);
    let host_end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let host = after[..host_end]
        .strip_prefix("www.")
        .unwrap_or(&after[..host_end]);
    let tail = &after[host_end..];
    if tail.is_empty() || tail == "/" {
        host.to_string()
    } else {
        format!("{host}/…")
    }
}

// ----------------------------------------------------------------------------
// Text-run scan: emoji shortcodes + bare-URL autolinking
// ----------------------------------------------------------------------------

/// Scan a text run into inline nodes:
/// - `:shortcode:` tokens (charset `[a-z0-9_+-]`, covering `:+1:` / `:-1:`) become
///   [`Inline::Emoji`] via [`emojis::get_by_shortcode`]; unknown shortcodes and
///   lone/ambiguous colons (`:)`) pass through literally.
/// - When `linkify` is set, a bare `http(s)://…` url at a word boundary becomes an
///   [`Inline::Link`] (full url as the target, shortened `host/…` as the display).
///   `linkify` is off inside an existing link so links never nest.
fn scan_text_run(input: &str, out: &mut Vec<Inline>, linkify: bool) {
    let chars: Vec<char> = input.chars().collect();
    let mut text = String::new();
    let mut i = 0;
    while i < chars.len() {
        // Bare-URL autolink, only at a word boundary (so we don't glue onto a
        // preceding word like `xhttp://…`).
        let boundary = i == 0 || !chars[i - 1].is_alphanumeric();
        if linkify && boundary {
            if let Some(len) = url_at(&chars, i) {
                if !text.is_empty() {
                    out.push(Inline::Text(std::mem::take(&mut text)));
                }
                let url: String = chars[i..i + len].iter().collect();
                let display = shorten_url(&url);
                out.push(Inline::Link {
                    href: url,
                    children: vec![Inline::Text(display)],
                });
                i += len;
                continue;
            }
        }

        if chars[i] == ':' {
            // Try to read a shortcode: `:` token `:`.
            let mut j = i + 1;
            while j < chars.len() && is_shortcode_char(chars[j]) {
                j += 1;
            }
            // Require a non-empty token closed by a second colon.
            if j > i + 1 && j < chars.len() && chars[j] == ':' {
                let code: String = chars[i + 1..j].iter().collect();
                if let Some(emoji) = emojis::get_by_shortcode(&code) {
                    if !text.is_empty() {
                        out.push(Inline::Text(std::mem::take(&mut text)));
                    }
                    out.push(Inline::Emoji(emoji.as_str().to_string()));
                    i = j + 1;
                    continue;
                }
            }
            // Not a shortcode: the colon is literal.
            text.push(':');
            i += 1;
        } else {
            text.push(chars[i]);
            i += 1;
        }
    }
    if !text.is_empty() {
        out.push(Inline::Text(text));
    }
}

/// The emoji-shortcode charset `[a-z0-9_+-]` (covering `:+1:` / `:-1:`). Shared
/// with the composer's `:`-trigger emoji picker so the render-time and
/// insertion-time notions of a shortcode token stay in lockstep.
pub(crate) fn is_shortcode_char(c: char) -> bool {
    matches!(c, 'a'..='z' | '0'..='9' | '_' | '+' | '-')
}

/// If a bare `http://` / `https://` url starts at `chars[i]`, return its length in
/// chars; else `None`. The url runs to the next whitespace or delimiter, with
/// trailing sentence punctuation trimmed back (so `(see https://e.com/a).` keeps
/// the trailing `).` out of the link). Requires at least one host char after the
/// scheme.
fn url_at(chars: &[char], i: usize) -> Option<usize> {
    let rest = &chars[i..];
    let scheme = if slice_starts_with_ci(rest, "https://") {
        8
    } else if slice_starts_with_ci(rest, "http://") {
        7
    } else {
        return None;
    };
    let host_start = i + scheme;
    let mut end = host_start;
    while end < chars.len() && !chars[end].is_whitespace() && !is_url_delimiter(chars[end]) {
        end += 1;
    }
    // Trim trailing punctuation that reads as prose, not part of the url.
    while end > host_start && is_url_trailing_trim(chars[end - 1]) {
        end -= 1;
    }
    if end > host_start {
        Some(end - host_start + scheme)
    } else {
        None
    }
}

/// Characters that always terminate a bare url (never part of it).
fn is_url_delimiter(c: char) -> bool {
    matches!(c, '<' | '>' | '"' | '`' | '\\' | '{' | '}' | '|' | '^')
}

/// Trailing characters trimmed off a bare url (more likely prose punctuation).
fn is_url_trailing_trim(c: char) -> bool {
    matches!(
        c,
        '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}' | '\'' | '"'
    )
}

/// ASCII-case-insensitive prefix test for a `char` slice.
fn slice_starts_with_ci(s: &[char], pat: &str) -> bool {
    let mut it = s.iter();
    pat.chars().all(|pc| match it.next() {
        Some(c) => c.eq_ignore_ascii_case(&pc),
        None => false,
    })
}

// ----------------------------------------------------------------------------
// Mention post-pass (@-mentions)
// ----------------------------------------------------------------------------

/// Apply the @-mention pass across a whole block tree IN PLACE: every
/// [`Inline::Text`] run is re-split on `@<name>` matches (see [`split_mentions`]).
/// pulldown-cmark parsing is left UNTOUCHED — this only reinterprets the produced
/// text runs, and never code (inline or block), which stays verbatim. A no-op when
/// `targets` is empty (a plain message with no mentions).
pub fn apply_mentions(blocks: &mut [Block], targets: &[MentionTarget]) {
    if targets.is_empty() {
        return;
    }
    for block in blocks {
        apply_mentions_block(block, targets);
    }
}

fn apply_mentions_block(block: &mut Block, targets: &[MentionTarget]) {
    match block {
        Block::Paragraph(inlines) | Block::Heading(inlines) => {
            apply_mentions_inlines(inlines, targets)
        }
        // Code is verbatim: a `@name` inside a code block/span is NEVER a mention.
        Block::CodeBlock { .. } => {}
        Block::BlockQuote(inner) => apply_mentions(inner, targets),
        Block::List { items, .. } => {
            for item in items {
                apply_mentions(item, targets);
            }
        }
        Block::Table { head, rows, .. } => {
            for cell in head {
                apply_mentions_inlines(cell, targets);
            }
            for row in rows {
                for cell in row {
                    apply_mentions_inlines(cell, targets);
                }
            }
        }
        // @-mentions are highlighted inside footnote definition text too.
        Block::FootnoteDefs(defs) => {
            for def in defs {
                apply_mentions(&mut def.blocks, targets);
            }
        }
    }
}

fn apply_mentions_inlines(inlines: &mut Vec<Inline>, targets: &[MentionTarget]) {
    let mut out: Vec<Inline> = Vec::with_capacity(inlines.len());
    for inline in std::mem::take(inlines) {
        match inline {
            Inline::Text(t) => out.extend(split_mentions(&t, targets)),
            Inline::Strong(mut c) => {
                apply_mentions_inlines(&mut c, targets);
                out.push(Inline::Strong(c));
            }
            Inline::Emphasis(mut c) => {
                apply_mentions_inlines(&mut c, targets);
                out.push(Inline::Emphasis(c));
            }
            Inline::Strike(mut c) => {
                apply_mentions_inlines(&mut c, targets);
                out.push(Inline::Strike(c));
            }
            Inline::Link { href, mut children } => {
                apply_mentions_inlines(&mut children, targets);
                out.push(Inline::Link { href, children });
            }
            Inline::Spoiler(mut c) => {
                apply_mentions_inlines(&mut c, targets);
                out.push(Inline::Spoiler(c));
            }
            // Code / Emoji / breaks / an already-split Mention pass through.
            other => out.push(other),
        }
    }
    *inlines = out;
}

/// Split one text run into [`Inline::Text`] and [`Inline::Mention`] nodes on
/// `@<name>` matches. PURE and total. A match must begin at a WORD BOUNDARY (the
/// `@` is at the start or preceded by a non-alphanumeric char, so `a@b.com` is not
/// a mention) and uses LONGEST-MATCH across `targets` (so "Bob" never shadows a
/// longer "Bobby"). The matched `name` comes from the target (the current display
/// name), and `me` from its `is_me`. Returns a single `Text` when nothing matches.
pub fn split_mentions(text: &str, targets: &[MentionTarget]) -> Vec<Inline> {
    if targets.is_empty() {
        return vec![Inline::Text(text.to_string())];
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out: Vec<Inline> = Vec::new();
    let mut buf = String::new();
    let mut i = 0;
    while i < chars.len() {
        let boundary = i == 0 || !chars[i - 1].is_alphanumeric();
        if boundary && chars[i] == '@' {
            if let Some(target) = longest_mention_at(&chars, i + 1, targets) {
                if !buf.is_empty() {
                    out.push(Inline::Text(std::mem::take(&mut buf)));
                }
                out.push(Inline::Mention {
                    name: target.name.clone(),
                    me: target.is_me,
                });
                // Advance past `@` + the matched name.
                i += 1 + target.name.chars().count();
                continue;
            }
        }
        buf.push(chars[i]);
        i += 1;
    }
    if !buf.is_empty() {
        out.push(Inline::Text(buf));
    }
    out
}

/// The LONGEST target whose name matches `chars[start..]` exactly (by char), or
/// `None`. Empty target names never match.
fn longest_mention_at<'a>(
    chars: &[char],
    start: usize,
    targets: &'a [MentionTarget],
) -> Option<&'a MentionTarget> {
    let mut best: Option<(&MentionTarget, usize)> = None;
    for t in targets {
        let name: Vec<char> = t.name.chars().collect();
        if name.is_empty() || start + name.len() > chars.len() {
            continue;
        }
        if chars[start..start + name.len()] == name[..] && best.is_none_or(|(_, n)| n < name.len())
        {
            best = Some((t, name.len()));
        }
    }
    best.map(|(t, _)| t)
}

// ----------------------------------------------------------------------------
// Custom-emoji post-pass (`:name:` → a space's uploaded emoji, #90)
// ----------------------------------------------------------------------------

/// Apply the custom-emoji pass across a whole block tree IN PLACE: every
/// [`Inline::Text`] run is re-split on `:name:` tokens naming one of `targets` (see
/// [`split_custom_emoji`]). Like [`apply_mentions`] it never touches code (inline or
/// block), which stays verbatim. Built-in shortcodes were already substituted by the
/// text-run scan, so a custom emoji that reuses a built-in name never replaces it. A
/// no-op when `targets` is empty.
pub fn apply_custom_emoji(blocks: &mut [Block], targets: &[CustomEmojiTarget]) {
    if targets.is_empty() {
        return;
    }
    for block in blocks {
        apply_custom_emoji_block(block, targets);
    }
}

fn apply_custom_emoji_block(block: &mut Block, targets: &[CustomEmojiTarget]) {
    match block {
        Block::Paragraph(inlines) | Block::Heading(inlines) => {
            apply_custom_emoji_inlines(inlines, targets)
        }
        Block::CodeBlock { .. } => {}
        Block::BlockQuote(inner) => apply_custom_emoji(inner, targets),
        Block::List { items, .. } => {
            for item in items {
                apply_custom_emoji(item, targets);
            }
        }
        Block::Table { head, rows, .. } => {
            for cell in head {
                apply_custom_emoji_inlines(cell, targets);
            }
            for row in rows {
                for cell in row {
                    apply_custom_emoji_inlines(cell, targets);
                }
            }
        }
        Block::FootnoteDefs(defs) => {
            for def in defs {
                apply_custom_emoji(&mut def.blocks, targets);
            }
        }
    }
}

fn apply_custom_emoji_inlines(inlines: &mut Vec<Inline>, targets: &[CustomEmojiTarget]) {
    let mut out: Vec<Inline> = Vec::with_capacity(inlines.len());
    for inline in std::mem::take(inlines) {
        match inline {
            Inline::Text(t) => out.extend(split_custom_emoji(&t, targets)),
            Inline::Strong(mut c) => {
                apply_custom_emoji_inlines(&mut c, targets);
                out.push(Inline::Strong(c));
            }
            Inline::Emphasis(mut c) => {
                apply_custom_emoji_inlines(&mut c, targets);
                out.push(Inline::Emphasis(c));
            }
            Inline::Strike(mut c) => {
                apply_custom_emoji_inlines(&mut c, targets);
                out.push(Inline::Strike(c));
            }
            Inline::Link { href, mut children } => {
                apply_custom_emoji_inlines(&mut children, targets);
                out.push(Inline::Link { href, children });
            }
            Inline::Spoiler(mut c) => {
                apply_custom_emoji_inlines(&mut c, targets);
                out.push(Inline::Spoiler(c));
            }
            other => out.push(other),
        }
    }
    *inlines = out;
}

/// Split one text run into [`Inline::Text`] and [`Inline::CustomEmoji`] nodes on
/// `:name:` tokens whose `name` is one of `targets`. PURE and total. A token is a
/// `:`, then one or more shortcode chars ([`is_shortcode_char`]), then `:`; a token
/// naming no target stays literal text, and its closing `:` may open the next token
/// (so `:a::b:` finds both). Returns a single `Text` when nothing matches.
pub fn split_custom_emoji(text: &str, targets: &[CustomEmojiTarget]) -> Vec<Inline> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut literal = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == ':' {
            let mut j = i + 1;
            while j < chars.len() && is_shortcode_char(chars[j]) {
                j += 1;
            }
            if j > i + 1 && j < chars.len() && chars[j] == ':' {
                let name: String = chars[i + 1..j].iter().collect();
                if let Some(target) = targets.iter().find(|t| t.name == name) {
                    if !literal.is_empty() {
                        out.push(Inline::Text(std::mem::take(&mut literal)));
                    }
                    out.push(Inline::CustomEmoji {
                        name,
                        src: target.src.clone(),
                    });
                    i = j + 1;
                    continue;
                }
            }
        }
        literal.push(chars[i]);
        i += 1;
    }
    if !literal.is_empty() || out.is_empty() {
        out.push(Inline::Text(literal));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Collapse a `Vec<Block>` we expect to be a single paragraph down to its
    /// inline children, to keep inline-focused assertions terse.
    fn para(input: &str) -> Vec<Inline> {
        let blocks = render(input);
        match blocks.into_iter().next() {
            Some(Block::Paragraph(inlines)) => inlines,
            other => panic!("expected a single paragraph, got {other:?}"),
        }
    }

    // (1) bold / italic / strike / inline code, and a fenced code block verbatim.
    #[test]
    fn basic_inline_formatting() {
        assert_eq!(
            para("**bold**"),
            vec![Inline::Strong(vec![Inline::Text("bold".into())])]
        );
        assert_eq!(
            para("*italic*"),
            vec![Inline::Emphasis(vec![Inline::Text("italic".into())])]
        );
        assert_eq!(
            para("~~strike~~"),
            vec![Inline::Strike(vec![Inline::Text("strike".into())])]
        );
        assert_eq!(para("`code`"), vec![Inline::Code("code".into())]);
    }

    #[test]
    fn fenced_code_block_is_verbatim() {
        let blocks = render("```rust\nlet x = 1;\n```");
        assert_eq!(
            blocks,
            vec![Block::CodeBlock {
                lang: Some("rust".into()),
                text: "let x = 1;\n".into(),
            }]
        );
    }

    // (2) known / unknown shortcodes, ambiguous colon, +1.
    #[test]
    fn emoji_shortcodes() {
        assert_eq!(para(":rocket:"), vec![Inline::Emoji("🚀".into())]);
        assert_eq!(
            para(":notarealcode:"),
            vec![Inline::Text(":notarealcode:".into())]
        );
        assert_eq!(para(":)"), vec![Inline::Text(":)".into())]);
        // `:+1:` resolves to the thumbs-up emoji (charset must include `+`).
        let plus_one = emojis::get_by_shortcode("+1").map(|e| e.as_str().to_string());
        assert_eq!(para(":+1:"), vec![Inline::Emoji(plus_one.unwrap())]);
        // Surrounding text splits cleanly around the emoji.
        assert_eq!(
            para("hi :rocket: bye"),
            vec![
                Inline::Text("hi ".into()),
                Inline::Emoji("🚀".into()),
                Inline::Text(" bye".into()),
            ]
        );
    }

    // Discord-style `||spoilers||`: paired per inline level, literal otherwise.
    #[test]
    fn spoilers_wrap_what_their_markers_enclose() {
        let t = |s: &str| Inline::Text(s.into());
        assert_eq!(
            para("the end: ||he was a ghost|| ok"),
            vec![
                t("the end: "),
                Inline::Spoiler(vec![t("he was a ghost")]),
                t(" ok")
            ]
        );
        // Two spoilers on one line, and one wrapping formatting and an emoji.
        assert_eq!(
            para("||a|| and ||**b** :rocket:||"),
            vec![
                Inline::Spoiler(vec![t("a")]),
                t(" and "),
                Inline::Spoiler(vec![
                    Inline::Strong(vec![t("b")]),
                    t(" "),
                    Inline::Emoji("🚀".into()),
                ]),
            ]
        );
        // Inside formatting: the pair is found at that level.
        assert_eq!(
            para("**x ||y||**"),
            vec![Inline::Strong(vec![t("x "), Inline::Spoiler(vec![t("y")])])]
        );
        // A bare link inside a spoiler ends at the marker (`|` ends a url).
        assert_eq!(
            para("||https://example.com||"),
            vec![Inline::Spoiler(vec![Inline::Link {
                href: "https://example.com".into(),
                children: vec![t("example.com")],
            }])]
        );
    }

    #[test]
    fn unpaired_or_empty_spoiler_markers_stay_literal() {
        let t = |s: &str| Inline::Text(s.into());
        assert_eq!(para("a || b"), vec![t("a || b")]);
        assert_eq!(para("||||"), vec![t("||||")]);
        // Three markers: the first two pair, the third is literal.
        assert_eq!(
            para("||a|| b ||c"),
            vec![Inline::Spoiler(vec![t("a")]), t(" b ||c")]
        );
        // Code is never a spoiler, inline or fenced.
        assert_eq!(para("`||x||`"), vec![Inline::Code("||x||".into())]);
        assert_eq!(
            render("```\n||x||\n```"),
            vec![Block::CodeBlock {
                lang: None,
                text: "||x||\n".into()
            }]
        );
        // A message without markers keeps the parser's shape.
        assert_eq!(para("plain"), vec![t("plain")]);
    }

    #[test]
    fn previews_hide_spoilers() {
        assert_eq!(
            hide_spoilers("it was ||Bob|| all along"),
            "it was (spoiler) all along"
        );
        assert_eq!(hide_spoilers("||a|| and ||b||"), "(spoiler) and (spoiler)");
        assert_eq!(hide_spoilers("a || b"), "a || b");
        assert_eq!(hide_spoilers("|||| x ||y||"), "|||| x (spoiler)");
        assert_eq!(hide_spoilers("||é|| ünï"), "(spoiler) ünï");
        assert_eq!(hide_spoilers(""), "");
    }

    #[test]
    fn mentions_and_custom_emoji_reach_inside_spoilers() {
        let mut blocks = render("||hi @Ann :party:||");
        apply_mentions(
            &mut blocks,
            &[MentionTarget {
                name: "Ann".into(),
                is_me: false,
            }],
        );
        apply_custom_emoji(
            &mut blocks,
            &[CustomEmojiTarget {
                name: "party".into(),
                src: "s".into(),
            }],
        );
        let Some(Block::Paragraph(inlines)) = blocks.first() else {
            panic!("expected a paragraph");
        };
        let Some(Inline::Spoiler(inner)) = inlines.first() else {
            panic!("expected a spoiler, got {inlines:?}");
        };
        assert!(inner
            .iter()
            .any(|i| matches!(i, Inline::Mention { name, .. } if name == "Ann")));
        assert!(inner
            .iter()
            .any(|i| matches!(i, Inline::CustomEmoji { name, .. } if name == "party")));
    }

    // (3) shortcodes inside inline code AND inside a code block are NOT substituted.
    #[test]
    fn no_emoji_in_code() {
        assert_eq!(para("`:smile:`"), vec![Inline::Code(":smile:".into())]);
        let blocks = render("```\n:smile:\n```");
        assert_eq!(
            blocks,
            vec![Block::CodeBlock {
                lang: None,
                text: ":smile:\n".into(),
            }]
        );
    }

    // (4) a multi-codepoint emoji round-trips as ONE Emoji node, no truncation.
    #[test]
    fn multi_codepoint_emoji_is_one_node() {
        // Pick a known multi-codepoint shortcode and assert we keep the whole
        // string. `:flag_us:` is a regional-indicator pair; ZWJ families also work.
        let Some(emoji) = emojis::get_by_shortcode("flag_us") else {
            // If the dataset lacks this code, the test is vacuous rather than wrong.
            return;
        };
        let full = emoji.as_str().to_string();
        assert!(
            full.chars().count() > 1,
            "expected a multi-codepoint emoji, got {full:?}"
        );
        assert_eq!(para(":flag_us:"), vec![Inline::Emoji(full)]);
    }

    // (5) link scheme allowlist.
    #[test]
    fn link_scheme_allowlist() {
        for url in ["https://e.com", "http://e.com", "mailto:a@b.com"] {
            let md = format!("[x]({url})");
            assert_eq!(
                para(&md),
                vec![Inline::Link {
                    href: url.to_string(),
                    children: vec![Inline::Text("x".into())],
                }],
                "{url} should be an allowed link",
            );
        }
        for url in ["javascript:alert(1)", "data:text/html,x", "file:///etc"] {
            let md = format!("[x]({url})");
            assert_eq!(
                para(&md),
                vec![Inline::Text("x".into())],
                "{url} should degrade to plain text",
            );
        }
    }

    // A custom label is preserved; a url-as-label / autolink is shortened.
    #[test]
    fn link_display_shortening() {
        // Explicit label untouched.
        assert_eq!(
            para("[my site](https://github.com/a/b)"),
            vec![Inline::Link {
                href: "https://github.com/a/b".into(),
                children: vec![Inline::Text("my site".into())],
            }]
        );
        // `<autolink>` shows shortened host/… but targets the full url.
        assert_eq!(
            para("<https://github.com/a/b?x=1>"),
            vec![Inline::Link {
                href: "https://github.com/a/b?x=1".into(),
                children: vec![Inline::Text("github.com/…".into())],
            }]
        );
        // Bare host, no path -> just the host (www. stripped).
        assert_eq!(shorten_url("https://www.example.com"), "example.com");
        assert_eq!(shorten_url("https://example.com/"), "example.com");
        assert_eq!(shorten_url("https://example.com/a/b"), "example.com/…");
        assert_eq!(shorten_url("mailto:a@b.com"), "a@b.com");
    }

    // A bare url in prose becomes a clickable, shortened link; the full url is the
    // target. Trailing prose punctuation stays out of the link.
    #[test]
    fn bare_url_autolinking() {
        let inlines = para("see https://github.com/a/b, ok");
        assert_eq!(
            inlines,
            vec![
                Inline::Text("see ".into()),
                Inline::Link {
                    href: "https://github.com/a/b".into(),
                    children: vec![Inline::Text("github.com/…".into())],
                },
                Inline::Text(", ok".into()),
            ]
        );
        // Not glued onto a preceding word, and only http(s).
        assert!(para("xhttps://e.com")
            .iter()
            .all(|i| matches!(i, Inline::Text(_))));
        assert_eq!(
            para("ftp://e.com/x"),
            vec![Inline::Text("ftp://e.com/x".into())]
        );
        // A bare url inside a code span is NOT linkified.
        assert_eq!(
            para("`https://e.com`"),
            vec![Inline::Code("https://e.com".into())]
        );
        // A bare url used as an explicit link label does NOT nest a link.
        assert_eq!(
            para("[https://e.com](https://e.com/path)"),
            vec![Inline::Link {
                href: "https://e.com/path".into(),
                // Label text equals neither nothing special; it is shortened only
                // when it equals the href, which it doesn't here, so kept as typed
                // (and crucially NOT re-linkified into a nested link).
                children: vec![Inline::Text("https://e.com".into())],
            }]
        );
    }

    // (6) an image becomes plain alt text — no link, no fetch.
    #[test]
    fn image_renders_alt_text_only() {
        assert_eq!(
            para("![alt](https://e.com/a.png)"),
            vec![Inline::Text("alt".into())]
        );
    }

    // (7) raw HTML, block and inline, is literal text — never interpreted.
    #[test]
    fn raw_html_is_literal() {
        // Block-level HTML.
        let blocks = render("<script>x</script>");
        let flat: String = collect_text(&blocks);
        assert!(flat.contains("<script>"), "got {flat:?}");
        assert!(flat.contains("</script>"), "got {flat:?}");
        // Inline HTML inside a paragraph.
        let inlines = para("a <b> c");
        let joined: String = inlines
            .iter()
            .map(|i| match i {
                Inline::Text(t) => t.clone(),
                _ => String::new(),
            })
            .collect();
        assert!(joined.contains("<b>"), "got {joined:?}");
        // No element ever interprets it: there is no Strong/Emphasis/Link here.
        assert!(inlines
            .iter()
            .all(|i| matches!(i, Inline::Text(_) | Inline::SoftBreak)));
    }

    // (8) a heading is a Heading node (bold inlines), NOT a large block element.
    #[test]
    fn heading_is_bold_inline_model() {
        let blocks = render("# Title");
        assert_eq!(
            blocks,
            vec![Block::Heading(vec![Inline::Text("Title".into())])]
        );
        // Explicitly assert the model carries no large-heading block variant: the
        // only block variants are the five we defined, and this is `Heading`.
        assert!(matches!(blocks.first(), Some(Block::Heading(_))));
    }

    // (9) robustness: nothing panics on degenerate or huge input.
    #[test]
    fn robustness_never_panics() {
        let _ = render("");
        let _ = render("   \n\t  \n");
        let _ = render("*unclosed");
        let _ = render("```still open\nstuff");
        let _ = render("`stray backtick");
        let _ = render("> > > nested quote\n>\n> tail");
        let _ = render("- a\n  - b\n    - c\n1. d\n2. e");
        let _ = render("| a | b |\n|---|---|\n| 1 | 2 |\n| ragged |");
        let _ = render("- [ ] open\n- [x] done\n- plain");
        let big = "x ".repeat(50_000); // ~100k chars
        let _ = render(&big);
    }

    #[test]
    fn arbitrary_garbage_never_panics() {
        let garbage = "::]][[##~~**``<>&;:rocket::+1::smile:][(]\u{0}\u{1f600}\\\n\r\t][";
        let _ = render(garbage);
        // A pile of unbalanced markers of every kind.
        let mut soup = String::new();
        for c in "*_~`#>-[]()!:<>".chars() {
            soup.extend(std::iter::repeat_n(c, 500));
        }
        let _ = render(&soup);
    }

    // (10) plain multi-line text yields sensible soft / hard breaks.
    #[test]
    fn soft_and_hard_breaks() {
        // A single newline between lines is a soft break.
        let inlines = para("line one\nline two");
        assert!(
            inlines.contains(&Inline::SoftBreak),
            "expected a soft break, got {inlines:?}"
        );
        // Two trailing spaces force a hard break.
        let inlines = para("line one  \nline two");
        assert!(
            inlines.contains(&Inline::HardBreak),
            "expected a hard break, got {inlines:?}"
        );
    }

    #[test]
    fn lists_and_blockquotes_round_trip() {
        let blocks = render("> quoted");
        assert!(
            matches!(blocks.first(), Some(Block::BlockQuote(_))),
            "got {blocks:?}"
        );

        let blocks = render("- a\n- b");
        match blocks.first() {
            Some(Block::List { ordered, items }) => {
                assert!(!ordered);
                assert_eq!(items.len(), 2);
            }
            other => panic!("expected an unordered list, got {other:?}"),
        }

        let blocks = render("1. a\n2. b");
        match blocks.first() {
            Some(Block::List { ordered, items }) => {
                assert!(ordered);
                assert_eq!(items.len(), 2);
            }
            other => panic!("expected an ordered list, got {other:?}"),
        }
    }

    // === GFM tables ===

    // A basic GFM table parses to one `Block::Table` with the right header cells,
    // body rows, and (here default) column alignments.
    #[test]
    fn gfm_table_basic() {
        let blocks = render("| a | b |\n|---|---|\n| 1 | 2 |");
        assert_eq!(blocks.len(), 1);
        match blocks.into_iter().next() {
            Some(Block::Table { aligns, head, rows }) => {
                assert_eq!(aligns, vec![Align::None, Align::None]);
                assert_eq!(
                    head,
                    vec![
                        vec![Inline::Text("a".into())],
                        vec![Inline::Text("b".into())],
                    ]
                );
                assert_eq!(
                    rows,
                    vec![vec![
                        vec![Inline::Text("1".into())],
                        vec![Inline::Text("2".into())],
                    ]]
                );
            }
            other => panic!("expected a table, got {other:?}"),
        }
    }

    // The `:---` / `:--:` / `---:` delimiter syntax maps to Left / Center / Right.
    #[test]
    fn gfm_table_column_alignments() {
        let blocks = render("| l | c | r |\n|:---|:--:|---:|\n| 1 | 2 | 3 |");
        match blocks.into_iter().next() {
            Some(Block::Table { aligns, .. }) => {
                assert_eq!(aligns, vec![Align::Left, Align::Center, Align::Right]);
            }
            other => panic!("expected a table, got {other:?}"),
        }
    }

    // Inline formatting inside a cell still parses (a cell is an inline container).
    #[test]
    fn gfm_table_cell_inline_formatting() {
        let blocks = render("| h |\n|---|\n| **b** |");
        match blocks.into_iter().next() {
            Some(Block::Table { head, rows, .. }) => {
                assert_eq!(head, vec![vec![Inline::Text("h".into())]]);
                assert_eq!(
                    rows,
                    vec![vec![vec![Inline::Strong(vec![Inline::Text("b".into())])]]]
                );
            }
            other => panic!("expected a table, got {other:?}"),
        }
    }

    // A ragged table (body rows with too many / too few cells) still yields a
    // `Vec<Block>` WITHOUT panicking; GFM pads/truncates body rows to the header
    // width, so we assert it stays total rather than pin an exact shape.
    #[test]
    fn gfm_table_ragged_degrades_without_panic() {
        let blocks = render("| a | b |\n|---|---|\n| 1 | 2 | 3 |\n| 4 |");
        assert!(matches!(blocks.first(), Some(Block::Table { .. })));
        // A header-only table, a malformed delimiter row, and an empty-ish table
        // must all be total (no panic, some Vec<Block> out).
        let _ = render("| a | b |\n|---|---|");
        let _ = render("| a |\n| - |\n");
        let _ = render("|||\n|--\n|");
    }

    // === GFM task lists ===

    // `- [ ] todo` / `- [x] done` parse to list items each carrying a leading
    // TaskMarker with the right checked bool, followed by the item text.
    #[test]
    fn gfm_task_list() {
        let blocks = render("- [ ] todo\n- [x] done");
        match blocks.into_iter().next() {
            Some(Block::List { ordered, items }) => {
                assert!(!ordered);
                assert_eq!(items.len(), 2);
                assert_eq!(task_item(&items[0]), (false, "todo".to_string()));
                assert_eq!(task_item(&items[1]), (true, "done".to_string()));
            }
            other => panic!("expected a task list, got {other:?}"),
        }
    }

    /// Pull a `(checked, text)` pair out of a task-list item: its single paragraph
    /// must lead with a `TaskMarker`, then carry the item text. Robust to whether
    /// pulldown-cmark keeps a leading space after the marker.
    fn task_item(item: &[Block]) -> (bool, String) {
        match item.first() {
            Some(Block::Paragraph(inlines)) => {
                let checked = match inlines.first() {
                    Some(Inline::TaskMarker(c)) => *c,
                    other => panic!("expected a leading TaskMarker, got {other:?}"),
                };
                let mut text = String::new();
                collect_inline_text(&inlines[1..], &mut text);
                (checked, text.trim().to_string())
            }
            other => panic!("expected a paragraph in the item, got {other:?}"),
        }
    }

    // === Mention post-pass (@-mentions) ===

    fn target(name: &str, is_me: bool) -> MentionTarget {
        MentionTarget {
            name: name.to_string(),
            is_me,
        }
    }

    /// A single `@name` at a word boundary becomes a Mention; surrounding text
    /// splits cleanly around it, and `me` reflects the target.
    #[test]
    fn split_mentions_basic_match() {
        let targets = [target("Ada", false)];
        assert_eq!(
            split_mentions("hi @Ada !", &targets),
            vec![
                Inline::Text("hi ".into()),
                Inline::Mention {
                    name: "Ada".into(),
                    me: false,
                },
                Inline::Text(" !".into()),
            ]
        );
        // `me` propagates from the target.
        assert_eq!(
            split_mentions("@Ada", &[target("Ada", true)]),
            vec![Inline::Mention {
                name: "Ada".into(),
                me: true,
            }]
        );
    }

    /// No target, an unknown `@name`, or empty targets all degrade to plain text.
    #[test]
    fn split_mentions_no_match() {
        assert_eq!(
            split_mentions("hello world", &[target("Ada", false)]),
            vec![Inline::Text("hello world".into())]
        );
        // A name that isn't a target stays literal.
        assert_eq!(
            split_mentions("hi @Bob", &[target("Ada", false)]),
            vec![Inline::Text("hi @Bob".into())]
        );
        // Empty target set: no mention nodes at all.
        assert_eq!(
            split_mentions("hi @Ada", &[]),
            vec![Inline::Text("hi @Ada".into())]
        );
    }

    /// Longest-match: an overlapping shorter name never shadows a longer one,
    /// regardless of target order.
    #[test]
    fn split_mentions_longest_match() {
        let targets = [target("Bob", false), target("Bobby", true)];
        assert_eq!(
            split_mentions("yo @Bobby", &targets),
            vec![
                Inline::Text("yo ".into()),
                Inline::Mention {
                    name: "Bobby".into(),
                    me: true,
                },
            ]
        );
        // Reversed order picks the same (longest) winner.
        let rev = [target("Bobby", true), target("Bob", false)];
        assert_eq!(
            split_mentions("yo @Bobby", &rev),
            vec![
                Inline::Text("yo ".into()),
                Inline::Mention {
                    name: "Bobby".into(),
                    me: true,
                },
            ]
        );
    }

    /// The `@` must sit at a WORD BOUNDARY: an `@` glued onto a preceding
    /// alphanumeric (e.g. an email) is never a mention.
    #[test]
    fn split_mentions_word_boundary() {
        let targets = [target("b.com", false), target("Ada", false)];
        // `a@b.com` — the `@` is preceded by `a`, so no mention.
        assert_eq!(
            split_mentions("mail a@b.com", &targets),
            vec![Inline::Text("mail a@b.com".into())]
        );
        // Boundary after punctuation IS a mention.
        assert_eq!(
            split_mentions("(@Ada)", &targets),
            vec![
                Inline::Text("(".into()),
                Inline::Mention {
                    name: "Ada".into(),
                    me: false,
                },
                Inline::Text(")".into()),
            ]
        );
    }

    /// The tree pass rewrites Text runs (including inside emphasis) but leaves code
    /// verbatim — a `@name` inside inline code is never a mention.
    #[test]
    fn apply_mentions_walks_tree_but_not_code() {
        let targets = [target("Ada", false)];
        let mut blocks = render("**hi @Ada** `@Ada`");
        apply_mentions(&mut blocks, &targets);
        // The bold run contains a Mention; the code span stays literal text.
        let flat = collect_text(&blocks);
        assert!(
            flat.contains("@Ada"),
            "code span keeps the literal, got {flat:?}"
        );
        // Exactly one Mention node exists across the tree (from the bold run).
        assert_eq!(count_mentions(&blocks), 1);
    }

    // === GFM footnotes ===

    /// The trailing [`Block::FootnoteDefs`] entries, if any (test helper).
    fn footnote_defs(blocks: &[Block]) -> Option<&[FootnoteDef]> {
        blocks.iter().find_map(|b| match b {
            Block::FootnoteDefs(defs) => Some(defs.as_slice()),
            _ => None,
        })
    }

    /// Every [`Inline::FootnoteRef`] `(number, name)` across a block tree, in order
    /// (test helper).
    fn footnote_refs(blocks: &[Block]) -> Vec<(usize, String)> {
        fn in_inlines(inlines: &[Inline], out: &mut Vec<(usize, String)>) {
            for i in inlines {
                match i {
                    Inline::FootnoteRef { number, name } => out.push((*number, name.clone())),
                    Inline::Strong(c)
                    | Inline::Emphasis(c)
                    | Inline::Strike(c)
                    | Inline::Spoiler(c) => in_inlines(c, out),
                    Inline::Link { children, .. } => in_inlines(children, out),
                    _ => {}
                }
            }
        }
        fn walk(blocks: &[Block], out: &mut Vec<(usize, String)>) {
            for b in blocks {
                match b {
                    Block::Paragraph(i) | Block::Heading(i) => in_inlines(i, out),
                    Block::BlockQuote(inner) => walk(inner, out),
                    Block::List { items, .. } => items.iter().for_each(|it| walk(it, out)),
                    Block::Table { head, rows, .. } => {
                        head.iter().for_each(|c| in_inlines(c, out));
                        rows.iter()
                            .for_each(|r| r.iter().for_each(|c| in_inlines(c, out)));
                    }
                    Block::FootnoteDefs(defs) => defs.iter().for_each(|d| walk(&d.blocks, out)),
                    Block::CodeBlock { .. } => {}
                }
            }
        }
        let mut out = Vec::new();
        walk(blocks, &mut out);
        out
    }

    // A reference + matching definition: the body carries a numbered FootnoteRef and a
    // trailing definitions block holds the (numbered) definition text.
    #[test]
    fn footnotes_numbered_reference_and_definitions_block() {
        let blocks = render("Here is a note[^1].\n\n[^1]: The note text.");
        assert_eq!(footnote_refs(&blocks), vec![(1, "1".to_string())]);
        let defs = footnote_defs(&blocks).expect("a trailing footnotes block");
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0].number, 1);
        assert!(collect_text(&defs[0].blocks).contains("The note text."));
    }

    // Numbering follows ORDER OF FIRST REFERENCE, not definition order: `b` is
    // referenced before `a`, so b=1 and a=2 even though `a` is defined first.
    #[test]
    fn footnotes_numbered_by_first_reference() {
        let blocks = render("First[^b] then[^a].\n\n[^a]: Note A.\n[^b]: Note B.");
        assert_eq!(
            footnote_refs(&blocks),
            vec![(1, "b".to_string()), (2, "a".to_string())]
        );
        let defs = footnote_defs(&blocks).expect("a trailing footnotes block");
        assert_eq!(defs.len(), 2);
        // Sorted by number: #1 is `b` (Note B), #2 is `a` (Note A).
        assert_eq!(defs[0].number, 1);
        assert!(collect_text(&defs[0].blocks).contains("Note B."));
        assert_eq!(defs[1].number, 2);
        assert!(collect_text(&defs[1].blocks).contains("Note A."));
    }

    // A reference with NO matching definition degrades to literal `[^name]` text: no
    // FootnoteRef node, no trailing block, no panic.
    #[test]
    fn footnotes_dangling_reference_degrades_to_text() {
        let blocks = render("A dangling ref[^x].");
        assert!(
            footnote_refs(&blocks).is_empty(),
            "no resolved footnote ref"
        );
        assert!(footnote_defs(&blocks).is_none(), "no footnotes block");
        assert!(
            collect_text(&blocks).contains("[^x]"),
            "literal text survives, got {:?}",
            collect_text(&blocks)
        );
    }

    // A definition that is never referenced is NOT dropped: its text survives in the
    // trailing footnotes block, with no body reference.
    #[test]
    fn footnotes_dangling_definition_survives() {
        let blocks = render("[^x]: orphan note.");
        assert!(footnote_refs(&blocks).is_empty(), "nothing references it");
        let defs = footnote_defs(&blocks).expect("the orphan definition still renders");
        assert_eq!(defs.len(), 1);
        assert!(
            collect_text(&defs[0].blocks).contains("orphan note."),
            "got {:?}",
            collect_text(&defs[0].blocks)
        );
    }

    // Garbled / mixed footnote inputs never panic (the transform stays total).
    #[test]
    fn footnotes_never_panic_on_garbled() {
        let _ = render("[^]: empty name");
        let _ = render("ref[^1][^1][^2] and [^missing]\n\n[^1]: one\n[^2]: two");
        let _ = render("[^a]: defines [^b]\n\n[^b]: and back [^a]");
        let _ = render("[^1]:\n");
        let _ = render("text[^1] more[^1]\n\n[^1]: reused twice");
    }

    /// Count `Inline::Mention` nodes anywhere in a block tree (test helper).
    fn count_mentions(blocks: &[Block]) -> usize {
        fn in_inlines(inlines: &[Inline]) -> usize {
            inlines
                .iter()
                .map(|i| match i {
                    Inline::Mention { .. } => 1,
                    Inline::Strong(c)
                    | Inline::Emphasis(c)
                    | Inline::Strike(c)
                    | Inline::Spoiler(c) => in_inlines(c),
                    Inline::Link { children, .. } => in_inlines(children),
                    _ => 0,
                })
                .sum()
        }
        blocks
            .iter()
            .map(|b| match b {
                Block::Paragraph(i) | Block::Heading(i) => in_inlines(i),
                Block::BlockQuote(inner) => count_mentions(inner),
                Block::List { items, .. } => items.iter().map(|it| count_mentions(it)).sum(),
                Block::CodeBlock { .. } => 0,
                Block::Table { head, rows, .. } => {
                    let h: usize = head.iter().map(|c| in_inlines(c)).sum();
                    let r: usize = rows
                        .iter()
                        .map(|row| row.iter().map(|c| in_inlines(c)).sum::<usize>())
                        .sum();
                    h + r
                }
                Block::FootnoteDefs(defs) => defs.iter().map(|d| count_mentions(&d.blocks)).sum(),
            })
            .sum()
    }

    /// Recursively gather all literal text out of a block tree (test helper).
    fn collect_text(blocks: &[Block]) -> String {
        let mut out = String::new();
        for block in blocks {
            match block {
                Block::Paragraph(inlines) | Block::Heading(inlines) => {
                    collect_inline_text(inlines, &mut out)
                }
                Block::CodeBlock { text, .. } => out.push_str(text),
                Block::BlockQuote(inner) => out.push_str(&collect_text(inner)),
                Block::List { items, .. } => {
                    for item in items {
                        out.push_str(&collect_text(item));
                    }
                }
                Block::Table { head, rows, .. } => {
                    for cell in head {
                        collect_inline_text(cell, &mut out);
                    }
                    for row in rows {
                        for cell in row {
                            collect_inline_text(cell, &mut out);
                        }
                    }
                }
                Block::FootnoteDefs(defs) => {
                    for def in defs {
                        out.push_str(&collect_text(&def.blocks));
                    }
                }
            }
        }
        out
    }

    fn collect_inline_text(inlines: &[Inline], out: &mut String) {
        for inline in inlines {
            match inline {
                Inline::Text(t) | Inline::Code(t) | Inline::Emoji(t) => out.push_str(t),
                Inline::Strong(c)
                | Inline::Emphasis(c)
                | Inline::Strike(c)
                | Inline::Spoiler(c) => collect_inline_text(c, out),
                Inline::Link { children, .. } => collect_inline_text(children, out),
                Inline::Mention { name, .. } => {
                    out.push('@');
                    out.push_str(name);
                }
                Inline::TaskMarker(checked) => out.push_str(if *checked { "[x] " } else { "[ ] " }),
                Inline::FootnoteRef { number, .. } => out.push_str(&format!("[{number}]")),
                Inline::SoftBreak | Inline::HardBreak => out.push(' '),
                Inline::CustomEmoji { name, .. } => out.push_str(&format!(":{name}:")),
            }
        }
    }

    // (#90) custom emoji: a held space emoji replaces its `:name:` in text, but
    // never inside code, never an unknown name, and never a built-in shortcode.
    fn party() -> Vec<CustomEmojiTarget> {
        vec![CustomEmojiTarget {
            name: "party_parrot".to_string(),
            src: "/harmony-file/x/1/ab".to_string(),
        }]
    }

    #[test]
    fn custom_emoji_split_finds_known_tokens_only() {
        let got = split_custom_emoji("hi :party_parrot: and :nope: ok", &party());
        assert_eq!(
            got,
            vec![
                Inline::Text("hi ".to_string()),
                Inline::CustomEmoji {
                    name: "party_parrot".to_string(),
                    src: "/harmony-file/x/1/ab".to_string()
                },
                Inline::Text(" and :nope: ok".to_string()),
            ]
        );
        // Adjacent tokens share no colon problem; an empty input stays one Text.
        let twice = split_custom_emoji(":party_parrot::party_parrot:", &party());
        assert_eq!(twice.len(), 2);
        assert_eq!(
            split_custom_emoji("", &party()),
            vec![Inline::Text(String::new())]
        );
        assert_eq!(
            split_custom_emoji("::", &party()),
            vec![Inline::Text("::".to_string())]
        );
    }

    #[test]
    fn custom_emoji_pass_skips_code_and_builtins() {
        let mut blocks = render("`:party_parrot:` and :party_parrot: and :rocket:");
        apply_custom_emoji(&mut blocks, &party());
        let Some(Block::Paragraph(inlines)) = blocks.first() else {
            panic!("expected a paragraph, got {blocks:?}");
        };
        assert!(matches!(&inlines[0], Inline::Code(c) if c == ":party_parrot:"));
        assert_eq!(
            inlines
                .iter()
                .filter(|i| matches!(i, Inline::CustomEmoji { .. }))
                .count(),
            1,
            "only the text-run token is substituted: {inlines:?}"
        );
        assert!(
            inlines.iter().any(|i| matches!(i, Inline::Emoji(_))),
            "the built-in :rocket: stays a unicode emoji: {inlines:?}"
        );
    }
}
