//! View layer for the markdown render model.
//!
//! [`markdown`] is the PURE, unit-tested transform (text -> [`markdown::Block`]
//! tree). This module is the thin Dioxus mapping from that model to TYPED rsx
//! elements. It builds elements only — NEVER an HTML string, NEVER
//! `dangerous_inner_html`. The safety decisions (link scheme allowlist, no image
//! fetch, literal raw HTML, emoji-only-in-text) all live in [`markdown`]; here we
//! just render what the model already vetted.
//!
//! Links are rendered as click-handled `span`s (NOT `<a href>`), so the webview
//! has nothing to navigate to: a click opens the url in the SYSTEM browser via
//! [`open::that`], and a failure is logged, never panicked.

pub mod markdown;

use dioxus::prelude::*;

use markdown::{Align, Block, Inline, MentionTarget};

/// Render a message body (plain wire text) as a typed markdown subtree.
///
/// `mentions` are the resolved @-mention targets (id -> current name) for this
/// message; an empty vec (the common case — a plain `Content::Text`) skips the
/// mention pass entirely. Resolving at render time means a rename desyncs the
/// highlight but never the notification (the captured ids live on the wire).
#[component]
pub fn Markdown(text: String, mentions: Vec<MentionTarget>) -> Element {
    let mut blocks = markdown::render(&text);
    markdown::apply_mentions(&mut blocks, &mentions);
    rsx! {
        div { class: "msg-text md",
            { render_blocks(&blocks) }
        }
    }
}

fn render_blocks(blocks: &[Block]) -> Element {
    rsx! {
        for (i, block) in blocks.iter().enumerate() {
            { render_block(i, block) }
        }
    }
}

fn render_block(key: usize, block: &Block) -> Element {
    match block {
        Block::Paragraph(inlines) => rsx! {
            div { key: "{key}", class: "md-p", { render_inlines(inlines) } }
        },
        // A heading renders as BOLD inline text inside a normal line — no large
        // heading block, to protect chat layout.
        Block::Heading(inlines) => rsx! {
            div { key: "{key}", class: "md-p",
                strong { class: "md-heading", { render_inlines(inlines) } }
            }
        },
        Block::CodeBlock { lang, text } => rsx! {
            pre { key: "{key}", class: "md-pre", "data-lang": lang.clone().unwrap_or_default(),
                code { class: "md-codeblock", "{text}" }
            }
        },
        Block::BlockQuote(inner) => rsx! {
            blockquote { key: "{key}", class: "md-quote", { render_blocks(inner) } }
        },
        Block::List { ordered, items } if *ordered => rsx! {
            ol { key: "{key}", class: "md-list",
                for (j, item) in items.iter().enumerate() {
                    li { key: "{j}", { render_blocks(item) } }
                }
            }
        },
        Block::List { items, .. } => rsx! {
            ul { key: "{key}", class: "md-list",
                for (j, item) in items.iter().enumerate() {
                    li { key: "{j}", { render_blocks(item) } }
                }
            }
        },
        Block::Table { aligns, head, rows } => render_table(key, aligns, head, rows),
    }
}

/// Render a [`Block::Table`] as a typed `<table>` (`thead`/`tbody`/`tr`/`th`/`td`),
/// with per-column text alignment from `aligns`. Elements only — no HTML string.
fn render_table(
    key: usize,
    aligns: &[Align],
    head: &[Vec<Inline>],
    rows: &[Vec<Vec<Inline>>],
) -> Element {
    rsx! {
        div { key: "{key}", class: "md-table-wrap",
            table { class: "md-table",
                thead {
                    tr {
                        for (c, cell) in head.iter().enumerate() {
                            th { key: "{c}", style: cell_align_style(aligns, c),
                                { render_inlines(cell) }
                            }
                        }
                    }
                }
                tbody {
                    for (r, row) in rows.iter().enumerate() {
                        tr { key: "{r}",
                            for (c, cell) in row.iter().enumerate() {
                                td { key: "{c}", style: cell_align_style(aligns, c),
                                    { render_inlines(cell) }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The `text-align` style for column `col`, or empty when the column has no
/// explicit alignment (or `aligns` is shorter than the table is wide).
fn cell_align_style(aligns: &[Align], col: usize) -> &'static str {
    match aligns.get(col) {
        Some(Align::Left) => "text-align:left",
        Some(Align::Center) => "text-align:center",
        Some(Align::Right) => "text-align:right",
        Some(Align::None) | None => "",
    }
}

fn render_inlines(inlines: &[Inline]) -> Element {
    rsx! {
        for inline in inlines.iter() {
            { render_inline(inline) }
        }
    }
}

fn render_inline(inline: &Inline) -> Element {
    match inline {
        Inline::Text(s) => rsx! { "{s}" },
        Inline::Emoji(s) => rsx! { span { class: "md-emoji", "{s}" } },
        Inline::Code(s) => rsx! { code { class: "md-code", "{s}" } },
        Inline::Strong(children) => rsx! { strong { { render_inlines(children) } } },
        Inline::Emphasis(children) => rsx! { em { { render_inlines(children) } } },
        Inline::Strike(children) => rsx! { del { { render_inlines(children) } } },
        Inline::Link { href, children } => {
            let href = href.clone();
            rsx! {
                span {
                    class: "md-link",
                    role: "link",
                    // Hover shows the full destination even when the display is
                    // shortened to `host/…`.
                    title: "{href}",
                    onclick: move |_| {
                        // Open in the system default handler; the webview never
                        // navigates (this is a span, not an <a href>). No panic.
                        if let Err(e) = open::that(&href) {
                            tracing::warn!("failed to open link {href}: {e}");
                        }
                    },
                    { render_inlines(children) }
                }
            }
        }
        // An @-mention: a highlighted chip. `.me` styles a mention of the local
        // identity more prominently. The leading `@` is part of the chip.
        Inline::Mention { name, me } => {
            let class = if *me { "md-mention me" } else { "md-mention" };
            rsx! { span { class: "{class}", "@{name}" } }
        }
        // A GFM task-list marker: a DISABLED (read-only) checkbox. Chat is
        // display-only, so it never toggles.
        Inline::TaskMarker(checked) => rsx! {
            input { class: "md-task", r#type: "checkbox", checked: *checked, disabled: true }
        },
        // Render both breaks as a real line break: chat users expect their newlines
        // (typed with Shift+Enter) preserved, not collapsed to a space. `.md-p` is
        // `white-space: pre-wrap`, so a literal newline wraps the line.
        Inline::SoftBreak => rsx! { "\n" },
        Inline::HardBreak => rsx! { br {} },
    }
}
