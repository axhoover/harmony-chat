//! The native open/save file dialog.
//!
//! On the desktop this is `rfd`'s async dialog, used as `file_dialog::AsyncFileDialog`.
//! `rfd` has no iOS backend, so the iPhone build gets a stand-in with the same calls
//! whose `pick_file` / `save_file` always come back empty: to the caller it looks like a
//! dialog the person closed. Phase 2 of the iPhone plan replaces it with the system
//! photo and document picker (docs/ios.md).

#[cfg(not(target_os = "ios"))]
pub(crate) use rfd::AsyncFileDialog;

#[cfg(target_os = "ios")]
pub(crate) use ios::AsyncFileDialog;

#[cfg(target_os = "ios")]
mod ios {
    use std::path::Path;

    /// Same builder calls as `rfd::AsyncFileDialog`; the picks always come back empty.
    pub(crate) struct AsyncFileDialog;

    impl AsyncFileDialog {
        pub(crate) fn new() -> Self {
            Self
        }

        pub(crate) fn set_title(self, _title: impl Into<String>) -> Self {
            self
        }

        pub(crate) fn set_file_name(self, _name: impl Into<String>) -> Self {
            self
        }

        pub(crate) fn add_filter(self, _name: impl Into<String>, _extensions: &[&str]) -> Self {
            self
        }

        pub(crate) async fn pick_file(self) -> Option<FileHandle> {
            tracing::info!("file picking is not available on iPhone yet");
            None
        }

        pub(crate) async fn pick_files(self) -> Option<Vec<FileHandle>> {
            tracing::info!("file picking is not available on iPhone yet");
            None
        }

        pub(crate) async fn save_file(self) -> Option<FileHandle> {
            tracing::info!("saving files is not available on iPhone yet");
            None
        }
    }

    /// A picked file. No value of it can exist on iOS yet, since nothing is ever picked.
    pub(crate) enum FileHandle {}

    impl FileHandle {
        pub(crate) fn file_name(&self) -> String {
            match *self {}
        }

        pub(crate) fn path(&self) -> &Path {
            match *self {}
        }

        pub(crate) async fn read(&self) -> Vec<u8> {
            match *self {}
        }

        pub(crate) async fn write(&self, _data: &[u8]) -> std::io::Result<()> {
            match *self {}
        }
    }
}
