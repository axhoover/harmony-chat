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
//! Messages still travel as plain [`harmony_core_types::Content::Text`]. We only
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

use pulldown_cmark::{CodeBlockKind, Event, Options, Parser, Tag};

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
}

/// Transform message text into the render model.
///
/// TOTAL and panic-free: any input — empty, whitespace, unbalanced markup, huge,
/// or arbitrary garbage — yields a (possibly empty) `Vec<Block>` without panicking.
pub fn render(input: &str) -> Vec<Block> {
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_STRIKETHROUGH);

    let parser = Parser::new_ext(input, opts);

    // A builder stack. The bottom frame ([`FrameKind::Document`]) is the root and
    // is NEVER popped by an `End` event; popping bottoms out at length 1.
    let mut stack: Vec<Frame> = vec![Frame::new(FrameKind::Document)];

    for event in parser {
        match event {
            Event::Start(tag) => stack.push(Frame::new(frame_kind_for(&tag))),
            Event::End(_) => close_top(&mut stack),
            Event::Text(s) => on_text(&mut stack, &s),
            // Inline code: verbatim, NO emoji substitution.
            Event::Code(s) => push_inline(&mut stack, Inline::Code(s.into_string())),
            // Raw HTML (block or inline): render the literal characters; never
            // interpret. Inside a code block / image alt it routes to raw text.
            Event::Html(s) | Event::InlineHtml(s) => on_html(&mut stack, &s),
            Event::SoftBreak => push_inline(&mut stack, Inline::SoftBreak),
            Event::HardBreak => push_inline(&mut stack, Inline::HardBreak),
            // Out of scope for this milestone; degrade silently to nothing rather
            // than render something misleading.
            Event::Rule
            | Event::FootnoteReference(_)
            | Event::TaskListMarker(_)
            | Event::InlineMath(_)
            | Event::DisplayMath(_) => {}
        }
    }

    // Drain the stack in case the input left tags unbalanced (it shouldn't, but
    // we never trust that). Everything collapses into the root's blocks.
    while stack.len() > 1 {
        close_top(&mut stack);
    }
    let mut root = stack
        .pop()
        .unwrap_or_else(|| Frame::new(FrameKind::Document));
    flush_paragraph(&mut root);
    root.blocks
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
}

impl Frame {
    fn new(kind: FrameKind) -> Self {
        Frame {
            kind,
            inlines: Vec::new(),
            blocks: Vec::new(),
            items: Vec::new(),
            text: String::new(),
        }
    }

    /// Block-level containers may receive "loose" inline events directly (e.g. a
    /// tight list item, where pulldown-cmark omits the `Paragraph` wrapper). Such
    /// inlines must be flushed into an implicit paragraph before/at finalize.
    fn is_block_container(&self) -> bool {
        matches!(
            self.kind,
            FrameKind::Document | FrameKind::BlockQuote | FrameKind::Item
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
        // Tables / footnote defs / math / metadata blocks are out of scope and
        // their options are disabled; if one ever appears, treat it as a neutral
        // block container so its inner text still survives.
        _ => FrameKind::BlockQuote,
    }
}

/// A `Text` event: emoji-substitute into inline nodes, UNLESS the innermost frame
/// is a code block or image-alt (which collect verbatim text).
fn on_text(stack: &mut [Frame], s: &str) {
    if let Some(top) = stack.last_mut() {
        match top.kind {
            FrameKind::CodeBlock { .. } | FrameKind::Image => top.text.push_str(s),
            _ => substitute_emoji(s, &mut top.inlines),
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
/// at the root document (length 1), which is never popped here.
fn close_top(stack: &mut Vec<Frame>) {
    if stack.len() <= 1 {
        return;
    }
    let Some(mut top) = stack.pop() else {
        return;
    };
    let Some(parent) = stack.last_mut() else {
        return;
    };

    match top.kind {
        FrameKind::Strong => parent.inlines.push(Inline::Strong(top.inlines)),
        FrameKind::Emphasis => parent.inlines.push(Inline::Emphasis(top.inlines)),
        FrameKind::Strike => parent.inlines.push(Inline::Strike(top.inlines)),
        FrameKind::Link { href } => match href {
            Some(href) => parent.inlines.push(Inline::Link {
                href,
                children: top.inlines,
            }),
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
// Emoji shortcode substitution
// ----------------------------------------------------------------------------

/// Scan a text run and emit interleaved [`Inline::Text`] / [`Inline::Emoji`] nodes,
/// substituting `:shortcode:` tokens (charset `[a-z0-9_+-]`, covering `:+1:` /
/// `:-1:`) via [`emojis::get_by_shortcode`]. Unknown shortcodes and lone/ambiguous
/// colons (`:)`, `http://`) pass through literally.
fn substitute_emoji(input: &str, out: &mut Vec<Inline>) {
    let chars: Vec<char> = input.chars().collect();
    let mut text = String::new();
    let mut i = 0;
    while i < chars.len() {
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

fn is_shortcode_char(c: char) -> bool {
    matches!(c, 'a'..='z' | '0'..='9' | '_' | '+' | '-')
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
            }
        }
        out
    }

    fn collect_inline_text(inlines: &[Inline], out: &mut String) {
        for inline in inlines {
            match inline {
                Inline::Text(t) | Inline::Code(t) | Inline::Emoji(t) => out.push_str(t),
                Inline::Strong(c) | Inline::Emphasis(c) | Inline::Strike(c) => {
                    collect_inline_text(c, out)
                }
                Inline::Link { children, .. } => collect_inline_text(children, out),
                Inline::SoftBreak | Inline::HardBreak => out.push(' '),
            }
        }
    }
}
