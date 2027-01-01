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

use markdown::{Align, Block, CustomEmojiTarget, Inline, MentionTarget};

/// Render a message body (plain wire text) as a typed markdown subtree.
///
/// `mentions` are the resolved @-mention targets (id -> current name) for this
/// message; an empty vec (the common case — a plain post) skips the
/// mention pass entirely. Resolving at render time means a rename desyncs the
/// highlight but never the notification (the captured ids live on the wire).
/// `emoji` are the space custom emoji (#90) this text names and that can render
/// now; empty skips that pass.
#[component]
pub fn Markdown(
    text: String,
    mentions: Vec<MentionTarget>,
    emoji: Vec<CustomEmojiTarget>,
) -> Element {
    let mut blocks = markdown::render(&text);
    markdown::apply_mentions(&mut blocks, &mentions);
    markdown::apply_custom_emoji(&mut blocks, &emoji);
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
        Block::FootnoteDefs(defs) => render_footnotes(key, defs),
    }
}

/// Render the trailing FOOTNOTES block: a labelled divider, then each numbered
/// definition. Each definition is anchored at `fndef-{n}` (the target a
/// [`Inline::FootnoteRef`] scrolls to) and carries a `↩` back-link to the first
/// reference (`fnref-{n}`). Elements only — anchors use the numeric id, so there is
/// nothing user-controlled to escape.
fn render_footnotes(key: usize, defs: &[markdown::FootnoteDef]) -> Element {
    rsx! {
        div { key: "{key}", class: "md-footnotes",
            div { class: "md-footnotes-label", "Footnotes" }
            for def in defs.iter() {
                div { key: "{def.number}", id: "fndef-{def.number}", class: "md-fndef",
                    span { class: "md-fndef-num", "{def.number}." }
                    div { class: "md-fndef-body", { render_blocks(&def.blocks) } }
                    span {
                        class: "md-fndef-back",
                        role: "link",
                        tabindex: "0",
                        title: "Back to reference",
                        "aria-label": "Back to footnote reference {def.number}",
                        onclick: {
                            let anchor = format!("fnref-{}", def.number);
                            move |_| jump_to_anchor(anchor.clone())
                        },
                        onkeydown: {
                            let anchor = format!("fnref-{}", def.number);
                            move |e: KeyboardEvent| {
                                if e.key() == Key::Enter {
                                    jump_to_anchor(anchor.clone());
                                }
                            }
                        },
                        "↩"
                    }
                }
            }
        }
    }
}

/// Scroll the webview to the element with DOM id `anchor` and flash it, via
/// `document::eval` (the webview owns the scroll; same pattern as the reply-jump in
/// `main`). `anchor` is `fndef-<n>` / `fnref-<n>` with `n` a `usize`, so there is
/// nothing user-controlled to escape. A no-op in JS if the target is not mounted.
fn jump_to_anchor(anchor: String) {
    spawn(async move {
        let js = format!(
            "(() => {{ const el = document.getElementById('{anchor}'); if (el) {{ \
             el.scrollIntoView({{ behavior: 'smooth', block: 'center' }}); \
             el.classList.add('md-fn-flash'); \
             setTimeout(() => el.classList.remove('md-fn-flash'), 1200); }} }})()"
        );
        let _ = document::eval(&js).await;
    });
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
        // A space custom emoji (#90): the image, with `:name:` as its alt + tooltip.
        Inline::CustomEmoji { name, src } => rsx! {
            img { class: "md-custom-emoji", src: "{src}", alt: ":{name}:", title: ":{name}:" }
        },
        Inline::Code(s) => rsx! { code { class: "md-code", "{s}" } },
        Inline::Strong(children) => rsx! { strong { { render_inlines(children) } } },
        Inline::Emphasis(children) => rsx! { em { { render_inlines(children) } } },
        Inline::Strike(children) => rsx! { del { { render_inlines(children) } } },
        Inline::Link { href, children } => {
            let href = href.clone();
            let key_href = href.clone();
            rsx! {
                // A span with link semantics (the webview must never navigate), made
                // keyboard-operable: focusable, and Enter opens it like a click.
                span {
                    class: "md-link",
                    role: "link",
                    tabindex: "0",
                    onkeydown: move |e: KeyboardEvent| {
                        if e.key() == Key::Enter {
                            if let Err(err) = open::that(&key_href) {
                                // The link and the error (which repeats it) stay out of the log.
                                tracing::warn!(kind = ?err.kind(), "could not open a link from a message");
                            }
                        }
                    },
                    // Hover shows the full destination even when the display is
                    // shortened to `host/…`.
                    title: "{href}",
                    onclick: move |_| {
                        // Open in the system default handler; the webview never
                        // navigates (this is a span, not an <a href>). No panic.
                        if let Err(e) = open::that(&href) {
                            tracing::warn!(kind = ?e.kind(), "could not open a link from a message");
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
        // A footnote REFERENCE: a small superscript `[n]` link that scrolls to its
        // definition in the trailing footnotes block. Anchored at `fnref-{n}` so the
        // definition's `↩` can scroll back. The resolve pass guarantees `number` is a
        // real definition (a dangling reference never reaches this node — it was
        // degraded to text), so the jump always has a target.
        Inline::FootnoteRef { number, name } => {
            let anchor = format!("fndef-{number}");
            rsx! {
                sup { id: "fnref-{number}", class: "md-fnref",
                    span {
                        role: "link",
                        tabindex: "0",
                        title: "Footnote {name}",
                        "aria-label": "Footnote {number}",
                        onkeydown: {
                            let anchor = anchor.clone();
                            move |e: KeyboardEvent| {
                                if e.key() == Key::Enter {
                                    jump_to_anchor(anchor.clone());
                                }
                            }
                        },
                        onclick: move |_| jump_to_anchor(anchor.clone()),
                        "[{number}]"
                    }
                }
            }
        }
        // Render both breaks as a real line break: chat users expect their newlines
        // (typed with Shift+Enter) preserved, not collapsed to a space. `.md-p` is
        // `white-space: pre-wrap`, so a literal newline wraps the line.
        Inline::SoftBreak => rsx! { "\n" },
        Inline::HardBreak => rsx! { br {} },
        Inline::Spoiler(inlines) => rsx! { Spoiler { inlines: inlines.clone() } },
    }
}

/// A `||spoiler||`: a dark bar until the reader clicks it (or presses Enter or
/// Space on it), then its content, for the rest of this view. While hidden the
/// content is `inert`, so a link inside can be neither clicked nor focused and a
/// screen reader hears only "Spoiler".
#[component]
fn Spoiler(inlines: Vec<Inline>) -> Element {
    let mut shown = use_signal(|| false);
    if shown() {
        return rsx! {
            span { class: "md-spoiler shown", { render_inlines(&inlines) } }
        };
    }
    rsx! {
        span {
            class: "md-spoiler",
            role: "button",
            tabindex: "0",
            title: "Spoiler: click to show",
            "aria-label": "Spoiler, press to show",
            onclick: move |e: MouseEvent| {
                // Not the message line's own click handling.
                e.stop_propagation();
                shown.set(true);
            },
            onkeydown: move |e: KeyboardEvent| {
                let space = matches!(e.key(), Key::Character(ref c) if c == " ");
                if e.key() == Key::Enter || space {
                    e.prevent_default();
                    e.stop_propagation();
                    shown.set(true);
                }
            },
            span { class: "md-spoiler-content", "inert": "true", "aria-hidden": "true",
                { render_inlines(&inlines) }
            }
        }
    }
}
