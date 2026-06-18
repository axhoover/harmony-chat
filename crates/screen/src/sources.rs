//! What to capture — the whole screen, or one specific window/app (milestone
//! screen-share, the share-target picker enhancement). Pure data types so the app's picker
//! can name them on any OS; the actual enumeration ([`crate::list_sources`]) and capture are
//! macOS-only (ScreenCaptureKit) in M1.

/// The chosen capture source.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ShareSourceId {
    /// The entire primary display (the default).
    #[default]
    EntireScreen,
    /// One on-screen window, identified by its window id (CGWindowID).
    Window(u32),
}

/// A pickable capture source: its id plus a human label for the picker UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareSource {
    pub id: ShareSourceId,
    pub label: String,
}
