//! The platforms a release has an in-place update asset for, and what each asset is called.

use crate::Version;

/// macOS on Apple silicon: a zip of `Harmony.app`.
pub const MACOS_AARCH64: &str = "macos-aarch64";
/// macOS on Intel: a zip of `Harmony.app`.
pub const MACOS_X86_64: &str = "macos-x86_64";
/// Windows on x86-64: the MSI installer.
pub const WINDOWS_X86_64: &str = "windows-x86_64";
/// Linux on x86-64: the AppImage.
pub const LINUX_X86_64: &str = "linux-x86_64";

/// Every target this build knows, in the order the release workflow builds them.
pub const KNOWN_TARGETS: &[&str] = &[MACOS_AARCH64, MACOS_X86_64, WINDOWS_X86_64, LINUX_X86_64];

/// The update target for an OS and CPU, as `std::env::consts::{OS, ARCH}` spell them.
/// `None` where no in-place update is published (the app then links to the release page).
pub fn target_for(os: &str, arch: &str) -> Option<&'static str> {
    match (os, arch) {
        ("macos", "aarch64") => Some(MACOS_AARCH64),
        ("macos", "x86_64") => Some(MACOS_X86_64),
        ("windows", "x86_64") => Some(WINDOWS_X86_64),
        ("linux", "x86_64") => Some(LINUX_X86_64),
        _ => None,
    }
}

/// The update target of the running build.
pub fn current_target() -> Option<&'static str> {
    target_for(std::env::consts::OS, std::env::consts::ARCH)
}

/// The FIXED file name of `target`'s update asset in release `version`. The release
/// workflow uploads under exactly these names and a manifest that names a known target
/// with any other file is refused, so the name (and with it the download URL) is fully
/// determined by the signed version. `None` for a target this build does not know.
pub fn asset_name(version: &Version, target: &str) -> Option<String> {
    let extension = match target {
        MACOS_AARCH64 | MACOS_X86_64 => "zip",
        WINDOWS_X86_64 => "msi",
        LINUX_X86_64 => "AppImage",
        _ => return None,
    };
    Some(format!("Harmony-{version}-{target}.{extension}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_known_target_has_an_asset_name() {
        let version = Version {
            major: 1,
            minor: 2,
            patch: 3,
        };
        for target in KNOWN_TARGETS {
            assert!(asset_name(&version, target).is_some(), "{target}");
        }
        assert_eq!(
            asset_name(&version, MACOS_AARCH64).as_deref(),
            Some("Harmony-1.2.3-macos-aarch64.zip")
        );
        assert_eq!(
            asset_name(&version, WINDOWS_X86_64).as_deref(),
            Some("Harmony-1.2.3-windows-x86_64.msi")
        );
        assert_eq!(
            asset_name(&version, LINUX_X86_64).as_deref(),
            Some("Harmony-1.2.3-linux-x86_64.AppImage")
        );
        assert_eq!(asset_name(&version, "plan9-mips"), None);
    }

    #[test]
    fn maps_os_and_arch_to_a_target() {
        assert_eq!(target_for("macos", "aarch64"), Some(MACOS_AARCH64));
        assert_eq!(target_for("macos", "x86_64"), Some(MACOS_X86_64));
        assert_eq!(target_for("windows", "x86_64"), Some(WINDOWS_X86_64));
        assert_eq!(target_for("linux", "x86_64"), Some(LINUX_X86_64));
        assert_eq!(target_for("linux", "aarch64"), None);
        assert_eq!(target_for("windows", "aarch64"), None);
    }
}
