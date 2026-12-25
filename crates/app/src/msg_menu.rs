//! The RIGHT-CLICK MENU on a message (Discord-style): the hover toolbar's actions
//! plus Copy text, in one list at the pointer. Shift+F10 or the Menu key opens it on
//! a focused message line (see `keyboard`). Display-only: every item does exactly
//! what the matching toolbar button does, and the engine still checks each op.
//!
//! The webview's own menu stays off (a release build turns it off: it offers to open
//! links inside the app window). What it was good for is here instead: with text
//! selected the menu starts with Copy, and on a link it offers Copy link
//! ([`CONTEXT_PROBE_JS`] notes both as the right-click happens).

use dioxus::prelude::*;
use harmony_core_types::{Content, MessageId, PinChange, PinOp, SpaceId};

use crate::a11y;
use crate::helpers::show_notice;
use crate::icons::{Icon, IconName};
use crate::state::{EditDraft, ReactPicker, ReplyTarget, Ui};

/// An open message menu: which message, where (viewport client coordinates), and
/// what the person may do with it (decided where the line is drawn).
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct MsgMenu {
    pub(crate) space: SpaceId,
    pub(crate) id: MessageId,
    pub(crate) x: f64,
    pub(crate) y: f64,
    /// The author's display name and a snippet, for a reply's banner.
    pub(crate) author_name: String,
    pub(crate) snippet: String,
    /// The message's text as it reads now (empty for a file-only post).
    pub(crate) text: String,
    pub(crate) own: bool,
    /// Our own post whose kind can be edited.
    pub(crate) can_edit: bool,
    /// Ours, or someone else's that we may remove as a moderator.
    pub(crate) can_delete: bool,
    pub(crate) can_pin: bool,
    pub(crate) pinned: bool,
    pub(crate) threadable: bool,
    /// Text selected inside the message list when the menu opened.
    pub(crate) selection: String,
    /// The link right-clicked on, if any.
    pub(crate) link: String,
}

/// What the menu lists, in order. Pure, so the rules are tested without a webview.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Item {
    CopySelection,
    React,
    Reply,
    Edit,
    Thread,
    Pin,
    CopyText,
    CopyLink,
    Delete,
}

/// The items of `menu`, in display order.
pub(crate) fn items(menu: &MsgMenu) -> Vec<Item> {
    let mut list = Vec::new();
    if !menu.selection.trim().is_empty() {
        list.push(Item::CopySelection);
    }
    list.extend([Item::React, Item::Reply]);
    if menu.can_edit {
        list.push(Item::Edit);
    }
    if menu.threadable {
        list.push(Item::Thread);
    }
    if menu.can_pin {
        list.push(Item::Pin);
    }
    if !menu.text.trim().is_empty() {
        list.push(Item::CopyText);
    }
    if !menu.link.is_empty() {
        list.push(Item::CopyLink);
    }
    if menu.can_delete {
        list.push(Item::Delete);
    }
    list
}

/// A window-level capture listener that notes, as a right-click happens inside the
/// message list, the selected text and the link under the pointer, for
/// [`read_context`] to pick up.
pub(crate) const CONTEXT_PROBE_JS: &str = r#"
(() => {
  if (window.__harmonyCtxProbe) return; window.__harmonyCtxProbe = true;
  window.addEventListener('contextmenu', (e) => {
    const t = e.target;
    const feed = document.getElementById('message-feed');
    if (!(t instanceof Element) || !feed || !feed.contains(t)) { window.__harmonyCtx = null; return; }
    const s = window.getSelection ? window.getSelection() : null;
    const inFeed = s && s.rangeCount && feed.contains(s.getRangeAt(0).commonAncestorContainer);
    const a = t.closest('a[href]');
    window.__harmonyCtx = { selection: inFeed ? String(s) : '', link: a ? a.href : '' };
  }, true);
})()
"#;

/// What [`CONTEXT_PROBE_JS`] noted for the latest right-click: (selection, link).
pub(crate) async fn read_context() -> (String, String) {
    let js = "const c = window.__harmonyCtx || {}; window.__harmonyCtx = null; \
              return [String(c.selection || ''), String(c.link || '')];";
    match document::eval(js).await {
        Ok(v) => {
            let field = |i: usize| {
                v.get(i)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_string()
            };
            (field(0), field(1))
        }
        Err(_) => (String::new(), String::new()),
    }
}

/// Open the menu `menu` at the pointer, then add Copy / Copy link once the probe's
/// note is read (a moment later; the menu is open meanwhile).
pub(crate) fn open(ui: Ui, menu: MsgMenu) {
    let id = menu.id.clone();
    ui.msg_menu.clone().set(Some(menu));
    dioxus::core::spawn_forever(async move {
        let (selection, link) = read_context().await;
        if selection.trim().is_empty() && link.is_empty() {
            return;
        }
        let mut open = ui.msg_menu;
        let mut current = open.write();
        if let Some(m) = current.as_mut().filter(|m| m.id == id) {
            m.selection = selection;
            m.link = link;
        }
    });
}

fn close(ui: Ui) {
    ui.msg_menu.clone().set(None);
}

/// The open message menu, anchored at the pointer and kept inside the window.
#[component]
pub(crate) fn MsgMenuOverlay() -> Element {
    let ui = use_context::<Ui>();
    let Some(menu) = ui.msg_menu.read().clone() else {
        return rsx! {};
    };
    let (x, y) = (menu.x, menu.y);
    let list = items(&menu);
    rsx! {
        div {
            class: "context-menu-scrim",
            onclick: move |_| close(ui),
            oncontextmenu: move |e| {
                e.prevent_default();
                close(ui);
            },
            div {
                class: "context-menu msg-menu",
                id: "msg-menu",
                role: "menu",
                "aria-label": "Message from {menu.author_name}",
                style: "left: max(8px, min({x}px, calc(100vw - 230px))); top: max(8px, min({y}px, calc(100vh - 300px)))",
                onclick: move |e| e.stop_propagation(),
                onkeydown: move |e| {
                    if a11y::is_escape(&e) {
                        close(ui);
                    }
                },
                a11y::FocusScope { id: "msg-menu", kind: a11y::ScopeKind::Menu }
                for item in list {
                    MenuItem { key: "{item:?}", item, menu: menu.clone() }
                }
            }
        }
    }
}

#[component]
fn MenuItem(item: Item, menu: MsgMenu) -> Element {
    let ui = use_context::<Ui>();
    let (icon, label) = match item {
        Item::CopySelection => (IconName::Copy, "Copy"),
        Item::React => (IconName::Smile, "Add reaction"),
        Item::Reply => (IconName::Reply, "Reply"),
        Item::Edit => (IconName::Pencil, "Edit message"),
        Item::Thread => (IconName::MessageSquare, "Open thread"),
        Item::Pin if menu.pinned => (IconName::Pin, "Unpin"),
        Item::Pin => (IconName::Pin, "Pin to this channel"),
        Item::CopyText => (IconName::Copy, "Copy text"),
        Item::CopyLink => (IconName::Link, "Copy link"),
        Item::Delete if menu.own => (IconName::Trash, "Delete message"),
        Item::Delete => (IconName::Trash, "Remove message"),
    };
    let class = if item == Item::Delete {
        "context-menu-item danger"
    } else {
        "context-menu-item"
    };
    rsx! {
        button {
            class: "{class}",
            role: "menuitem",
            onclick: move |_| act(ui, item, menu.clone()),
            Icon { name: icon, size: 16 }
            "{label}"
        }
    }
}

/// Do what `item` says for `menu`'s message, then close the menu.
fn act(ui: Ui, item: Item, menu: MsgMenu) {
    close(ui);
    match item {
        Item::React => ui.react_picker.clone().set(Some(ReactPicker {
            space: menu.space,
            target: menu.id,
            x: menu.x,
            y: menu.y,
        })),
        Item::Reply => {
            ui.replying_to.clone().set(Some(ReplyTarget {
                space: menu.space,
                id: menu.id,
                author: menu.author_name,
                snippet: menu.snippet,
            }));
            crate::focus_composer();
        }
        Item::Edit => ui.editing.clone().set(Some(EditDraft {
            space: menu.space,
            id: menu.id,
            text: menu.text,
        })),
        Item::Thread => {
            let mut panels = ui.community;
            panels.write().thread = Some((menu.space, menu.id));
        }
        Item::Pin => {
            let op = if menu.pinned {
                PinOp::Remove
            } else {
                PinOp::Add
            };
            let Some(session) = ui.session.peek().clone() else {
                return;
            };
            let content = Content::Pin(PinChange {
                target: menu.id,
                op,
            });
            // Not tied to the menu, which has just closed.
            dioxus::core::spawn_forever(async move {
                if let Err(e) = session.handle.send_op(menu.space, content, None).await {
                    tracing::warn!("pin change failed: {e}");
                    show_notice(ui, "Couldn't change the pin.".to_string());
                }
            });
        }
        Item::CopySelection => crate::copy_to_clipboard(menu.selection),
        Item::CopyText => crate::copy_to_clipboard(menu.text),
        Item::CopyLink => crate::copy_to_clipboard(menu.link),
        Item::Delete => ui.delete_confirm.clone().set(Some(menu.id)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn menu() -> MsgMenu {
        MsgMenu {
            space: SpaceId::from_label("s"),
            id: MessageId([1; 32]),
            x: 0.0,
            y: 0.0,
            author_name: "Alex".into(),
            snippet: "hi".into(),
            text: "hi".into(),
            own: false,
            can_edit: false,
            can_delete: false,
            can_pin: false,
            pinned: false,
            threadable: false,
            selection: String::new(),
            link: String::new(),
        }
    }

    #[test]
    fn someone_elses_message_offers_react_reply_and_copy() {
        assert_eq!(items(&menu()), [Item::React, Item::Reply, Item::CopyText]);
    }

    #[test]
    fn own_message_adds_edit_and_delete_and_a_file_post_has_no_copy() {
        let m = MsgMenu {
            own: true,
            can_edit: true,
            can_delete: true,
            can_pin: true,
            threadable: true,
            text: "  ".into(),
            ..menu()
        };
        assert_eq!(
            items(&m),
            [
                Item::React,
                Item::Reply,
                Item::Edit,
                Item::Thread,
                Item::Pin,
                Item::Delete
            ]
        );
    }

    #[test]
    fn a_selection_puts_copy_first_and_a_link_adds_copy_link() {
        let m = MsgMenu {
            selection: "part".into(),
            link: "https://example.org/".into(),
            ..menu()
        };
        assert_eq!(
            items(&m),
            [
                Item::CopySelection,
                Item::React,
                Item::Reply,
                Item::CopyText,
                Item::CopyLink
            ]
        );
        assert!(CONTEXT_PROBE_JS.contains("message-feed"));
        assert!(CONTEXT_PROBE_JS.contains(", true);"));
    }
}
