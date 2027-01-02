//! The interface's icon set: small inline SVG line icons, drawn on a 24-unit grid
//! with a 2-unit round stroke in `currentColor` (so an icon takes its button's text
//! colour, hover state and forced-colours mapping for free).
//!
//! These replace the emoji the controls used to wear: an emoji renders differently
//! on every OS, carries its own colours (so it ignores the theme and High Contrast),
//! and is wider than the text around it. Emoji people SEND (messages, reactions,
//! custom emoji) are content and stay emoji.
//!
//! An icon is always decorative (`aria-hidden`): the control that holds it carries
//! the accessible name (`aria-label`, or visible text beside the icon).
//!
//! The shapes follow the Lucide icon style (<https://lucide.dev>, ISC License,
//! Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of
//! Feather (MIT); all other copyright (c) for Lucide are held by Lucide
//! Contributors 2022), and several paths are taken from it.

use dioxus::prelude::*;

/// Every icon the interface uses.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum IconName {
    AlertTriangle,
    ArrowDown,
    ArrowUp,
    ArrowUpCircle,
    BarChart,
    Bug,
    Check,
    ChevronDown,
    ChevronRight,
    Compass,
    Copy,
    File,
    Film,
    Fullscreen,
    /// Corners pointing in: leave full screen.
    FullscreenExit,
    Hash,
    Headphones,
    /// Headphones struck through: deafened.
    HeadphonesOff,
    Image,
    Inbox,
    Info,
    /// Four squares: the call's grid layout.
    LayoutGrid,
    /// One big pane over a strip of small ones: the call's focus layout.
    LayoutFocus,
    Link,
    Lock,
    Menu,
    MessageSquare,
    Mic,
    MicOff,
    Monitor,
    MonitorOff,
    /// Three dots in a row: a menu of more actions.
    More,
    PanelLeft,
    PanelRight,
    Pencil,
    /// A small window in the corner of a big one: open the call (from the mini player).
    PictureInPicture,
    Phone,
    PhoneOff,
    Pin,
    Plus,
    PlusCircle,
    Reply,
    Search,
    Send,
    Settings,
    Smile,
    Trash,
    Upload,
    User,
    Users,
    Volume,
    VolumeOff,
    X,
}

impl IconName {
    /// The path data of the icon, in drawing order.
    pub(crate) fn paths(self) -> &'static [&'static str] {
        // Circles and rounded rectangles are written as paths so every shape is one
        // kind of element.
        match self {
            IconName::AlertTriangle => &[
                "M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z",
                "M12 9v4",
                "M12 17h.01",
            ],
            IconName::ArrowDown => &["M12 5v14", "m19 12-7 7-7-7"],
            IconName::ArrowUp => &["M12 19V5", "m5 12 7-7 7 7"],
            IconName::ArrowUpCircle => &[
                "M2 12a10 10 0 1 0 20 0a10 10 0 1 0-20 0",
                "m16 12-4-4-4 4",
                "M12 16V8",
            ],
            IconName::BarChart => &["M3 3v18h18", "M8 17v-6", "M13 17V7", "M18 17v-3"],
            IconName::Bug => &[
                "M8 10a4 4 0 0 1 8 0v5a4 4 0 0 1-8 0z",
                "M12 11v8",
                "M8 13H4",
                "M20 13h-4",
                "M9.5 6.5 7.5 4",
                "M14.5 6.5l2-2.5",
                "m8.5 17.5-3 2",
                "m15.5 17.5 3 2",
                "M8 10 5 8.5",
                "m16 10 3-1.5",
            ],
            IconName::Check => &["M20 6 9 17l-5-5"],
            IconName::ChevronDown => &["m6 9 6 6 6-6"],
            IconName::ChevronRight => &["m9 18 6-6-6-6"],
            IconName::Copy => &[
                "M10 8h10a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H10a2 2 0 0 1-2-2V10a2 2 0 0 1 2-2z",
                "M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2",
            ],
            IconName::Compass => &[
                "M2 12a10 10 0 1 0 20 0a10 10 0 1 0-20 0",
                "m16.24 7.76-2.12 6.36-6.36 2.12 2.12-6.36z",
            ],
            IconName::File => &[
                "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z",
                "M14 2v6h6",
            ],
            IconName::Film => &[
                "M4 2h16a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2z",
                "M7 2v20",
                "M17 2v20",
                "M2 12h20",
                "M2 7h5",
                "M2 17h5",
                "M17 7h5",
                "M17 17h5",
            ],
            IconName::Fullscreen => &[
                "M8 3H5a2 2 0 0 0-2 2v3",
                "M21 8V5a2 2 0 0 0-2-2h-3",
                "M3 16v3a2 2 0 0 0 2 2h3",
                "M16 21h3a2 2 0 0 0 2-2v-3",
            ],
            IconName::Hash => &["M4 9h16", "M4 15h16", "M10 3 8 21", "M16 3l-2 18"],
            IconName::Image => &[
                "M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z",
                "M7 9a2 2 0 1 0 4 0a2 2 0 1 0-4 0",
                "m21 15-3.09-3.09a2 2 0 0 0-2.82 0L6 21",
            ],
            IconName::Inbox => &[
                "M22 12h-6l-2 3h-4l-2-3H2",
                "M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z",
            ],
            IconName::Info => &[
                "M2 12a10 10 0 1 0 20 0a10 10 0 1 0-20 0",
                "M12 16v-4",
                "M12 8h.01",
            ],
            IconName::Link => &[
                "M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71",
                "M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71",
            ],
            IconName::Lock => &[
                "M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2z",
                "M7 11V7a5 5 0 0 1 10 0v4",
            ],
            IconName::Headphones => &[
                "M3 14h3a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a9 9 0 0 1 18 0v7a2 2 0 0 1-2 2h-1a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2h3",
            ],
            IconName::HeadphonesOff => &[
                "M21 14h-1.343",
                "M9.128 3.47A9 9 0 0 1 21 12v3.343",
                "M2 2l20 20",
                "M20.414 20.414A2 2 0 0 1 19 21h-1a2 2 0 0 1-2-2v-3",
                "M3 14h3a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a9 9 0 0 1 2.636-6.364",
            ],
            IconName::LayoutGrid => &[
                "M4 3h6a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z",
                "M14 3h6a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-6a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z",
                "M4 13h6a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1z",
                "M14 13h6a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-6a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1z",
            ],
            IconName::LayoutFocus => &[
                "M5 3h14a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z",
                "M3 19h4v2H3z",
                "M10 19h4v2h-4z",
                "M17 19h4v2h-4z",
            ],
            IconName::FullscreenExit => &[
                "M8 3v3a2 2 0 0 1-2 2H3",
                "M21 8h-3a2 2 0 0 1-2-2V3",
                "M3 16h3a2 2 0 0 1 2 2v3",
                "M16 21v-3a2 2 0 0 1 2-2h3",
            ],
            IconName::PictureInPicture => &[
                "M21 9V6a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h4",
                "M14 13h7a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-7a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1z",
            ],
            IconName::Menu => &["M4 6h16", "M4 12h16", "M4 18h16"],
            IconName::MessageSquare => &[
                "M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z",
            ],
            IconName::Mic => &[
                "M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3z",
                "M19 10v2a7 7 0 0 1-14 0v-2",
                "M12 19v3",
            ],
            IconName::MicOff => &[
                "M2 2l20 20",
                "M18.89 13.23A7 7 0 0 0 19 12v-2",
                "M5 10v2a7 7 0 0 0 12 5",
                "M15 9.34V5a3 3 0 0 0-5.68-1.33",
                "M9 9v3a3 3 0 0 0 5.12 2.12",
                "M12 19v3",
            ],
            IconName::More => &[
                "M12 11a1 1 0 1 0 0 2a1 1 0 1 0 0-2z",
                "M19 11a1 1 0 1 0 0 2a1 1 0 1 0 0-2z",
                "M5 11a1 1 0 1 0 0 2a1 1 0 1 0 0-2z",
            ],
            IconName::Monitor => &[
                "M4 3h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z",
                "M8 21h8",
                "M12 17v4",
            ],
            IconName::MonitorOff => &[
                "M17 17H4a2 2 0 0 1-2-2V5c0-1.5 1-2 1-2",
                "M22 15V5a2 2 0 0 0-2-2H9",
                "M8 21h8",
                "M12 17v4",
                "M2 2l20 20",
            ],
            IconName::PanelLeft => &[
                "M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z",
                "M9 3v18",
            ],
            IconName::PanelRight => &[
                "M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z",
                "M15 3v18",
            ],
            IconName::Pencil => &[
                "M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5z",
                "m15 5 4 4",
            ],
            IconName::Phone | IconName::PhoneOff => &[
                "M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72 12.84 12.84 0 0 0 .7 2.81 2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45 12.84 12.84 0 0 0 2.81.7A2 2 0 0 1 22 16.92z",
            ],
            IconName::Pin => &["M9 3h6", "M10 3v6l-3 4v2h10v-2l-3-4V3", "M12 15v6"],
            IconName::Plus => &["M12 5v14", "M5 12h14"],
            IconName::PlusCircle => &[
                "M2 12a10 10 0 1 0 20 0a10 10 0 1 0-20 0",
                "M12 8v8",
                "M8 12h8",
            ],
            IconName::Reply => &["m9 17-5-5 5-5", "M20 18v-2a4 4 0 0 0-4-4H4"],
            IconName::Search => &["M3 11a8 8 0 1 0 16 0a8 8 0 1 0-16 0", "m21 21-4.35-4.35"],
            IconName::Send => &["m22 2-7 20-4-9-9-4z", "M22 2 11 13"],
            IconName::Settings => &[
                "M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z",
                "M9 12a3 3 0 1 0 6 0a3 3 0 1 0-6 0",
            ],
            IconName::Smile => &[
                "M2 12a10 10 0 1 0 20 0a10 10 0 1 0-20 0",
                "M8 14s1.5 2 4 2 4-2 4-2",
                "M9 9h.01",
                "M15 9h.01",
            ],
            IconName::Trash => &[
                "M3 6h18",
                "M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6",
                "M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2",
            ],
            IconName::Upload => &[
                "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4",
                "m17 8-5-5-5 5",
                "M12 3v12",
            ],
            IconName::User => &[
                "M8 7a4 4 0 1 0 8 0a4 4 0 1 0-8 0",
                "M6 21v-2a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v2",
            ],
            IconName::Users => &[
                "M5 7a4 4 0 1 0 8 0a4 4 0 1 0-8 0",
                "M3 21v-2a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v2",
                "M16 3.13a4 4 0 0 1 0 7.75",
                "M21 21v-2a4 4 0 0 0-3-3.85",
            ],
            IconName::Volume => &[
                "M11 5 6 9H2v6h4l5 4z",
                "M15.54 8.46a5 5 0 0 1 0 7.07",
                "M19.07 4.93a10 10 0 0 1 0 14.14",
            ],
            IconName::VolumeOff => &["M11 5 6 9H2v6h4l5 4z", "m22 9-6 6", "m16 9 6 6"],
            IconName::X => &["M18 6 6 18", "m6 6 12 12"],
        }
    }

    /// A rotation (degrees, about the centre) applied to the whole icon.
    fn rotation(self) -> Option<u16> {
        match self {
            // The hang-up handset: the phone turned face down.
            IconName::PhoneOff => Some(135),
            _ => None,
        }
    }
}

/// One icon. `size` is in px of the 1rem-scaled layout (default 18); the stroke
/// scales with it.
#[component]
pub(crate) fn Icon(name: IconName, #[props(default = 18)] size: u32) -> Element {
    let transform = name
        .rotation()
        .map(|deg| format!("rotate({deg} 12 12)"))
        .unwrap_or_default();
    rsx! {
        svg {
            class: "icon",
            width: "{size}",
            height: "{size}",
            view_box: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "2",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            "aria-hidden": "true",
            "focusable": "false",
            g { transform: "{transform}",
                for (i, d) in name.paths().iter().enumerate() {
                    path { key: "{i}", d: "{d}" }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &[IconName] = &[
        IconName::AlertTriangle,
        IconName::ArrowDown,
        IconName::ArrowUp,
        IconName::ArrowUpCircle,
        IconName::BarChart,
        IconName::Bug,
        IconName::Check,
        IconName::ChevronDown,
        IconName::ChevronRight,
        IconName::Compass,
        IconName::Copy,
        IconName::File,
        IconName::Film,
        IconName::Fullscreen,
        IconName::FullscreenExit,
        IconName::Hash,
        IconName::Headphones,
        IconName::HeadphonesOff,
        IconName::Image,
        IconName::Inbox,
        IconName::Info,
        IconName::LayoutGrid,
        IconName::LayoutFocus,
        IconName::Link,
        IconName::Lock,
        IconName::Menu,
        IconName::MessageSquare,
        IconName::Mic,
        IconName::MicOff,
        IconName::Monitor,
        IconName::MonitorOff,
        IconName::More,
        IconName::PanelLeft,
        IconName::PanelRight,
        IconName::Pencil,
        IconName::PictureInPicture,
        IconName::Phone,
        IconName::PhoneOff,
        IconName::Pin,
        IconName::Plus,
        IconName::PlusCircle,
        IconName::Reply,
        IconName::Search,
        IconName::Send,
        IconName::Settings,
        IconName::Smile,
        IconName::Trash,
        IconName::Upload,
        IconName::User,
        IconName::Users,
        IconName::Volume,
        IconName::VolumeOff,
        IconName::X,
    ];

    #[test]
    fn every_icon_has_well_formed_paths() {
        for icon in ALL {
            let paths = icon.paths();
            assert!(!paths.is_empty(), "{icon:?} draws nothing");
            for d in paths {
                // A path starts with a move-to, and holds only path-data characters
                // (no quote or angle bracket could ever leave the attribute).
                assert!(d.starts_with(['M', 'm']), "{icon:?}: {d}");
                assert!(
                    d.chars()
                        .all(|c| c.is_ascii_alphanumeric() || " .,-".contains(c)),
                    "{icon:?}: {d}"
                );
            }
        }
    }
}
