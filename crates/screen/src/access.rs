//! May this app record the screen? macOS gates screen capture behind a privacy permission
//! (TCC, System Settings → Privacy & Security → Screen & System Audio Recording); Windows
//! and other systems have no such gate.
//!
//! macOS remembers the permission against the app's CODE SIGNATURE, not its name. A build
//! sealed ad hoc (no certificate, as Harmony's releases are) is identified by the hash of
//! its own code, so every update is a "different" app to macOS: System Settings still
//! shows Harmony switched on, but the new build is refused, and switching it off and on or
//! restarting does not help. [`capture_access`] detects that state without starting a
//! capture, and [`request_capture_access`] clears the stale entry and asks macOS to prompt
//! again, so a person can fix it from the app.

/// Whether screen capture is allowed right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureAccess {
    /// Capture may start (or this system has no permission gate).
    Granted,
    /// macOS has not granted screen recording to THIS build of the app.
    Missing,
}

/// Ask the system, without prompting and without starting a capture. On macOS this is
/// `CGPreflightScreenCaptureAccess`; macOS caches the answer per process, so a grant made
/// while the app runs shows here only after a relaunch. Everywhere else: [`CaptureAccess::Granted`].
pub fn capture_access() -> CaptureAccess {
    #[cfg(target_os = "macos")]
    {
        if objc2_core_graphics::CGPreflightScreenCaptureAccess() {
            CaptureAccess::Granted
        } else {
            CaptureAccess::Missing
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        CaptureAccess::Granted
    }
}

/// What [`request_capture_access`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessRequest {
    /// The old (stale) permission entry was removed, so System Settings lists this build
    /// afresh. False if no bundle identifier was given or `tccutil` failed.
    pub reset: bool,
    /// The system already reports access as granted (no relaunch needed).
    pub granted: bool,
}

/// Ask macOS for screen-recording permission again. Blocking (it runs `tccutil`), so call
/// it off the UI thread.
///
/// With `bundle_identifier` (only pass the app's OWN identifier, and only when it runs
/// from its bundle), the stale entry left by an earlier build is removed first with
/// `tccutil reset ScreenCapture <id>`: that touches this one app's screen-recording entry
/// and nothing else, and it needs no administrator rights. Then
/// `CGRequestScreenCaptureAccess` makes macOS show its prompt and list the app in System
/// Settings, switched off, for the person to switch on. macOS then offers to quit and
/// reopen the app, which is when the grant takes effect.
///
/// Elsewhere it does nothing and reports access as granted.
pub fn request_capture_access(bundle_identifier: Option<&str>) -> AccessRequest {
    #[cfg(target_os = "macos")]
    {
        let reset = bundle_identifier.is_some_and(reset_screen_capture);
        let granted = objc2_core_graphics::CGRequestScreenCaptureAccess();
        AccessRequest { reset, granted }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = bundle_identifier;
        AccessRequest {
            reset: false,
            granted: true,
        }
    }
}

/// `tccutil reset ScreenCapture <id>`. True if it succeeded.
#[cfg(target_os = "macos")]
fn reset_screen_capture(bundle_identifier: &str) -> bool {
    if !is_bundle_identifier(bundle_identifier) {
        return false;
    }
    match std::process::Command::new("/usr/bin/tccutil")
        .args(["reset", "ScreenCapture", bundle_identifier])
        .output()
    {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            tracing::warn!(
                status = %out.status,
                stderr = %String::from_utf8_lossy(&out.stderr),
                "tccutil reset ScreenCapture failed"
            );
            false
        }
        Err(error) => {
            tracing::warn!(%error, "could not run tccutil");
            false
        }
    }
}

/// A plausible reverse-DNS bundle identifier (`[A-Za-z0-9.-]`, with a dot, not starting
/// with `-`), so nothing that could read as a `tccutil` option or reset ALL apps reaches
/// the command line.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn is_bundle_identifier(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && !id.starts_with(['-', '.'])
        && id.contains('.')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_identifier_check() {
        assert!(is_bundle_identifier("chat.harmony.app"));
        assert!(is_bundle_identifier("com.example.My-App2"));
        assert!(!is_bundle_identifier(""));
        assert!(!is_bundle_identifier("harmony"));
        assert!(!is_bundle_identifier("-h.x"));
        assert!(!is_bundle_identifier(".x.y"));
        assert!(!is_bundle_identifier("chat.harmony.app all"));
        assert!(!is_bundle_identifier("chat/harmony.app"));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn no_gate_off_macos() {
        assert_eq!(capture_access(), CaptureAccess::Granted);
        assert_eq!(
            request_capture_access(Some("chat.harmony.app")),
            AccessRequest {
                reset: false,
                granted: true
            }
        );
    }
}
