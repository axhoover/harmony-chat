//! Local message search over one space's ops. Everything is local: the log is
//! already on this device, decrypted, so nothing about a search leaves it.
//!
//! A query is free text plus filters, Discord-style:
//!
//! | token              | meaning                                             |
//! |--------------------|-----------------------------------------------------|
//! | `word`             | the post's current text or a file name contains it  |
//! | `"two words"`      | that exact phrase                                   |
//! | `from:name`        | written by a member whose name contains `name`      |
//! | `in:name`          | in a channel whose name contains `name`             |
//! | `has:file` / `has:image` / `has:link` / `has:poll` | carries one         |
//! | `is:pinned`        | currently pinned                                    |
//! | `is:thread`        | a reply in a thread                                 |
//! | `mentions:me` / `@me` | mentions the local user                          |
//!
//! Matching is case-insensitive. Every word, phrase and filter must hold (AND);
//! several `from:` (or several `in:`) are alternatives (OR). Edits are searched
//! as they read now, deleted posts are never found, and posts in a deleted or
//! unknown channel are skipped like the feed skips them.

use harmony_core_types::{ChannelId, Content, IdentityId, Message};

use crate::{is_valid, order_key, SpaceModel};

/// A parsed query: words and phrases plus filters whose names are not yet
/// resolved to ids (see [`SearchQuery::resolve`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedQuery {
    /// Lower-cased words and phrases that must all appear.
    pub terms: Vec<String>,
    /// Lower-cased `from:` names.
    pub from: Vec<String>,
    /// Lower-cased `in:` channel names.
    pub channels: Vec<String>,
    /// `has:` requirements.
    pub has: Vec<Has>,
    /// `is:pinned`.
    pub pinned: bool,
    /// `is:thread`.
    pub thread: bool,
    /// `mentions:me` / `@me`.
    pub mentions_me: bool,
}

/// What a `has:` filter asks a post to carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Has {
    /// Any attachment.
    File,
    /// An image or video attachment.
    Image,
    /// An `http(s)://` link in the text.
    Link,
    /// A poll.
    Poll,
}

impl ParsedQuery {
    /// Whether the query asks for nothing (an empty box shows no results).
    pub fn is_empty(&self) -> bool {
        *self == ParsedQuery::default()
    }
}

/// Parse `raw`. Total: an unknown `key:value` is searched as a plain word, and an
/// unterminated quote runs to the end.
pub fn parse_query(raw: &str) -> ParsedQuery {
    let mut q = ParsedQuery::default();
    for token in tokens(raw) {
        let (quoted, token) = token;
        let lower = token.to_lowercase();
        if lower.is_empty() {
            continue;
        }
        if quoted {
            q.terms.push(lower);
            continue;
        }
        match lower.split_once(':') {
            Some(("from", name)) if !name.is_empty() => q.from.push(name.to_string()),
            Some(("in", name)) if !name.is_empty() => {
                q.channels.push(name.trim_start_matches('#').to_string())
            }
            Some(("has", what)) => match what {
                "file" | "files" | "attachment" => q.has.push(Has::File),
                "image" | "images" | "video" | "media" => q.has.push(Has::Image),
                "link" | "links" => q.has.push(Has::Link),
                "poll" | "polls" => q.has.push(Has::Poll),
                _ => q.terms.push(lower),
            },
            Some(("is", "pinned")) => q.pinned = true,
            Some(("is", "thread")) => q.thread = true,
            Some(("mentions", "me")) => q.mentions_me = true,
            _ if lower == "@me" => q.mentions_me = true,
            _ => q.terms.push(lower),
        }
    }
    q
}

/// Split on whitespace, keeping `"quoted phrases"` whole. Each token says whether
/// it was quoted.
fn tokens(raw: &str) -> Vec<(bool, String)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quote = false;
    for c in raw.chars() {
        match c {
            '"' => {
                if in_quote || !current.is_empty() {
                    out.push((in_quote, std::mem::take(&mut current)));
                }
                in_quote = !in_quote;
            }
            c if c.is_whitespace() && !in_quote => {
                if !current.is_empty() {
                    out.push((false, std::mem::take(&mut current)));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        out.push((in_quote, current));
    }
    out
}

/// A query with its names resolved to ids, ready to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchQuery {
    pub parsed: ParsedQuery,
    /// Authors `from:` matched; `None` when there was no `from:`.
    pub from: Option<Vec<IdentityId>>,
    /// Channels `in:` matched; `None` when there was no `in:`.
    pub channels: Option<Vec<ChannelId>>,
    /// The local user, for `mentions:me`.
    pub me: IdentityId,
}

impl SearchQuery {
    /// Resolve `parsed`'s names: `from:` against `people` (id, display name) and
    /// `in:` against `model`'s channels, both by case-insensitive substring. A
    /// filter that matches nobody matches no post.
    pub fn resolve(
        parsed: ParsedQuery,
        model: &SpaceModel,
        people: &[(IdentityId, String)],
        me: IdentityId,
    ) -> Self {
        let from = (!parsed.from.is_empty()).then(|| {
            people
                .iter()
                .filter(|(_, name)| {
                    let name = name.to_lowercase();
                    parsed.from.iter().any(|want| name.contains(want.as_str()))
                })
                .map(|(id, _)| id.clone())
                .collect()
        });
        let channels = (!parsed.channels.is_empty()).then(|| {
            model
                .channels
                .iter()
                .filter(|c| {
                    let name = c.name.to_lowercase();
                    parsed
                        .channels
                        .iter()
                        .any(|want| name.contains(want.as_str()))
                })
                .map(|c| c.id)
                .collect()
        });
        SearchQuery {
            parsed,
            from,
            channels,
            me,
        }
    }
}

/// Up to `limit` posts in `ops` matching `query`, newest first (by
/// [`OrderKey`](crate::OrderKey)). `model` is the space's model folded from the
/// same ops (for edits, deletes, pins and the channel list). PURE.
pub fn search<'a>(
    ops: &'a [Message],
    model: &SpaceModel,
    query: &SearchQuery,
    limit: usize,
) -> Vec<&'a Message> {
    if query.parsed.is_empty() {
        return Vec::new();
    }
    let mut hits: Vec<&Message> = ops.iter().filter(|op| matches(op, model, query)).collect();
    hits.sort_by_key(|op| std::cmp::Reverse(order_key(op)));
    hits.truncate(limit);
    hits
}

fn matches(op: &Message, model: &SpaceModel, query: &SearchQuery) -> bool {
    let Content::Post(post) = &op.content else {
        return false;
    };
    if !is_valid(op) || model.revisions.is_deleted(&op.id) {
        return false;
    }
    if model.channels.get(&post.channel).is_none() {
        return false;
    }
    let q = &query.parsed;
    if let Some(from) = &query.from {
        if !from.contains(&op.author) {
            return false;
        }
    }
    if let Some(channels) = &query.channels {
        if !channels.contains(&post.channel) {
            return false;
        }
    }
    if q.pinned && !model.pins.contains_key(&op.id) {
        return false;
    }
    if q.thread && post.thread.is_none() {
        return false;
    }
    let (text, mentions) = model
        .revisions
        .current_text(op)
        .unwrap_or((post.text.as_str(), post.mentions.as_slice()));
    if q.mentions_me && !mentions.contains(&query.me) {
        return false;
    }
    let text = text.to_lowercase();
    for has in &q.has {
        let ok = match has {
            Has::File => !post.attachments.is_empty(),
            Has::Image => post
                .attachments
                .iter()
                .any(|f| f.mime.starts_with("image/") || f.mime.starts_with("video/")),
            Has::Link => text.contains("http://") || text.contains("https://"),
            Has::Poll => post.poll.is_some(),
        };
        if !ok {
            return false;
        }
    }
    q.terms.iter().all(|term| {
        text.contains(term.as_str())
            || post
                .attachments
                .iter()
                .any(|f| f.name.to_lowercase().contains(term.as_str()))
            || post.poll.as_ref().is_some_and(|p| {
                p.options
                    .iter()
                    .any(|o| o.to_lowercase().contains(term.as_str()))
            })
    })
}
