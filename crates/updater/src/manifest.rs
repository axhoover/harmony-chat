//! The update manifest: what a release says about itself.
//!
//! The manifest is NOT signed (Alex's call, 2026-12-08, matching the FreeTube fork): it is
//! trusted because it is fetched over HTTPS from a fixed URL on github.com, from the
//! repository's own release. See `docs/releasing.md`, "What this trusts".

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{target, UpdateError, Version};

/// The manifest layout this build reads and writes.
pub const MANIFEST_FORMAT: u32 = 1;
/// The manifest's file name among a release's assets.
pub const MANIFEST_NAME: &str = "harmony-update.json";
/// A manifest is a few hundred bytes; anything past this is not ours.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// The largest asset a manifest may promise (1 GiB). Bounds what the app will download.
pub const MAX_ASSET_BYTES: u64 = 1 << 30;
/// The most assets a manifest may list.
pub const MAX_ASSETS: usize = 32;

/// What a release says about itself. Serialized as JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// [`MANIFEST_FORMAT`]. A build refuses any other value.
    pub format: u32,
    /// The release's version, `major.minor.patch` (the tag without its `v`).
    pub version: String,
    /// One asset per platform that can update in place.
    pub assets: Vec<Asset>,
}

/// One downloadable file of a release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    /// The platform this file is for (see [`crate::target`]).
    pub target: String,
    /// The file's name among the release's assets.
    pub name: String,
    /// The file's exact size in bytes.
    pub size: u64,
    /// The file's SHA-256, 64 lowercase hex characters.
    pub sha256: String,
}

impl Asset {
    /// The digest as bytes. `None` only for an asset that did not pass
    /// [`Manifest::validate`].
    pub fn sha256_bytes(&self) -> Option<[u8; 32]> {
        if !is_lower_hex_digest(&self.sha256) {
            return None;
        }
        hex::decode(&self.sha256).ok()?.try_into().ok()
    }
}

fn is_lower_hex_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_target_name(text: &str) -> bool {
    (1..=32).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// A plain file name: no path separator, no leading dot, nothing a shell, a URL or a file
/// system could read as anything but a name.
fn is_file_name(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && !text.starts_with('.')
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

impl Manifest {
    /// The release's version. `None` only for a manifest that did not pass
    /// [`Manifest::validate`].
    pub fn version(&self) -> Option<Version> {
        Version::parse(&self.version)
    }

    /// The asset for `target`, if the release has one.
    pub fn asset_for(&self, target: &str) -> Option<&Asset> {
        self.assets.iter().find(|asset| asset.target == target)
    }

    /// Check every field. Run by [`parse_manifest`] on what it accepts and by the release
    /// tooling on what it is about to publish, so both ends agree on what a manifest is.
    pub fn validate(&self) -> Result<(), UpdateError> {
        let invalid = |why: String| Err(UpdateError::InvalidManifest(why));
        if self.format != MANIFEST_FORMAT {
            return Err(UpdateError::UnsupportedFormat {
                found: self.format,
                expected: MANIFEST_FORMAT,
            });
        }
        let Some(version) = self.version() else {
            return invalid(format!(
                "version {:?} is not major.minor.patch",
                self.version
            ));
        };
        if self.assets.len() > MAX_ASSETS {
            return invalid(format!("more than {MAX_ASSETS} assets"));
        }
        let mut targets = BTreeSet::new();
        let mut names = BTreeSet::new();
        for asset in &self.assets {
            if !is_target_name(&asset.target) {
                return invalid(format!("target {:?} is not a target name", asset.target));
            }
            if !targets.insert(asset.target.as_str()) {
                return invalid(format!("target {:?} is listed twice", asset.target));
            }
            if !is_file_name(&asset.name) {
                return invalid(format!(
                    "asset name {:?} is not a plain file name",
                    asset.name
                ));
            }
            if !names.insert(asset.name.as_str()) {
                return invalid(format!("asset {:?} is listed twice", asset.name));
            }
            // A target this build knows has ONE possible file name for a version. A target
            // it does not know (added by a later release) only needs a plain file name.
            if let Some(expected) = target::asset_name(&version, &asset.target) {
                if asset.name != expected {
                    return invalid(format!(
                        "target {:?} names {:?}, not {expected:?}",
                        asset.target, asset.name
                    ));
                }
            }
            if asset.size == 0 || asset.size > MAX_ASSET_BYTES {
                return invalid(format!("asset {:?} has size {}", asset.name, asset.size));
            }
            if !is_lower_hex_digest(&asset.sha256) {
                return invalid(format!("asset {:?} has a malformed sha256", asset.name));
            }
        }
        Ok(())
    }
}

/// Parse and validate a manifest file. The size cap is checked before anything is parsed.
pub fn parse_manifest(manifest_bytes: &[u8]) -> Result<Manifest, UpdateError> {
    if manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(UpdateError::ManifestTooLarge {
            max: MAX_MANIFEST_BYTES,
        });
    }
    // Read `format` alone first, so a FUTURE layout is reported as such rather than as a
    // parse error against today's fields.
    #[derive(Deserialize)]
    struct FormatOnly {
        format: u32,
    }
    let probe: FormatOnly = serde_json::from_slice(manifest_bytes)
        .map_err(|e| UpdateError::MalformedManifest(e.to_string()))?;
    if probe.format != MANIFEST_FORMAT {
        return Err(UpdateError::UnsupportedFormat {
            found: probe.format,
            expected: MANIFEST_FORMAT,
        });
    }
    let manifest: Manifest = serde_json::from_slice(manifest_bytes)
        .map_err(|e| UpdateError::MalformedManifest(e.to_string()))?;
    manifest.validate()?;
    Ok(manifest)
}

/// What a parsed manifest means for the running build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// The release is the running version or older. Nothing to do: an update never moves
    /// backwards and never reinstalls the same version.
    UpToDate,
    /// The release is newer. `asset` is the file for this platform, or `None` when the
    /// release has none (the app then links to the release page).
    Available {
        version: Version,
        asset: Option<Asset>,
    },
}

/// Compare a parsed manifest with the running build.
pub fn decide(manifest: &Manifest, running: &Version, target: Option<&str>) -> Decision {
    match manifest.version() {
        Some(version) if version > *running => Decision::Available {
            version,
            asset: target.and_then(|t| manifest.asset_for(t)).cloned(),
        },
        _ => Decision::UpToDate,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::{LINUX_X86_64, MACOS_AARCH64};

    fn sample() -> Manifest {
        Manifest {
            format: MANIFEST_FORMAT,
            version: "1.2.3".to_string(),
            assets: vec![
                Asset {
                    target: MACOS_AARCH64.to_string(),
                    name: "Harmony-1.2.3-macos-aarch64.zip".to_string(),
                    size: 10,
                    sha256: "ab".repeat(32),
                },
                Asset {
                    target: LINUX_X86_64.to_string(),
                    name: "Harmony-1.2.3-linux-x86_64.AppImage".to_string(),
                    size: 20,
                    sha256: "cd".repeat(32),
                },
            ],
        }
    }

    fn bytes(manifest: &Manifest) -> Vec<u8> {
        serde_json::to_vec_pretty(manifest).unwrap_or_default()
    }

    #[test]
    fn a_manifest_round_trips() {
        let raw = bytes(&sample());
        assert_eq!(parse_manifest(&raw).ok(), Some(sample()));
    }

    #[test]
    fn an_oversized_manifest_is_refused_before_anything_else() {
        let raw = vec![b' '; MAX_MANIFEST_BYTES + 1];
        let got = parse_manifest(&raw);
        assert!(
            matches!(got, Err(UpdateError::ManifestTooLarge { .. })),
            "{got:?}"
        );
    }

    #[test]
    fn a_future_format_is_reported_as_unsupported() {
        let raw = br#"{"format": 2, "release": {"anything": true}}"#;
        let got = parse_manifest(raw);
        assert!(
            matches!(
                got,
                Err(UpdateError::UnsupportedFormat {
                    found: 2,
                    expected: 1
                })
            ),
            "{got:?}"
        );
    }

    #[test]
    fn garbage_is_refused() {
        for raw in [&b"not json"[..], b"{}", b"[]", br#"{"format": 1}"#] {
            let got = parse_manifest(raw);
            assert!(
                matches!(got, Err(UpdateError::MalformedManifest(_))),
                "{got:?}"
            );
        }
    }

    #[test]
    fn unknown_fields_are_ignored_so_a_later_release_can_add_some() {
        let raw = br#"{"format": 1, "version": "2.0.0", "assets": [], "notes": "hi"}"#;
        assert!(parse_manifest(raw).is_ok());
    }

    #[test]
    fn validate_refuses_every_malformed_field() {
        type Change = Box<dyn Fn(&mut Manifest)>;
        let cases: Vec<(&str, Change)> = vec![
            ("v prefix", Box::new(|m| m.version = "v1.2.3".into())),
            ("pre-release", Box::new(|m| m.version = "1.2.3-rc1".into())),
            (
                "path in version",
                Box::new(|m| m.version = "1.2.3/../x".into()),
            ),
            (
                "empty target",
                Box::new(|m| m.assets[0].target = String::new()),
            ),
            (
                "upper target",
                Box::new(|m| m.assets[0].target = "MacOS".into()),
            ),
            (
                "duplicate target",
                Box::new(|m| {
                    m.assets[1].target = m.assets[0].target.clone();
                    m.assets[1].name = "Other-file.zip".into();
                }),
            ),
            (
                "duplicate name",
                Box::new(|m| {
                    m.assets[0].target = "other-a".into();
                    m.assets[1].target = "other-b".into();
                    m.assets[0].name = "same.bin".into();
                    m.assets[1].name = "same.bin".into();
                }),
            ),
            (
                "wrong name for a known target",
                Box::new(|m| m.assets[0].name = "Harmony-9.9.9-macos-aarch64.zip".into()),
            ),
            (
                "path separator",
                Box::new(|m| {
                    m.assets[0].target = "other".into();
                    m.assets[0].name = "../evil".into();
                }),
            ),
            (
                "backslash",
                Box::new(|m| {
                    m.assets[0].target = "other".into();
                    m.assets[0].name = "a\\b".into();
                }),
            ),
            (
                "hidden file",
                Box::new(|m| {
                    m.assets[0].target = "other".into();
                    m.assets[0].name = ".profile".into();
                }),
            ),
            (
                "url characters",
                Box::new(|m| {
                    m.assets[0].target = "other".into();
                    m.assets[0].name = "a?b=c#d".into();
                }),
            ),
            ("zero size", Box::new(|m| m.assets[0].size = 0)),
            (
                "huge size",
                Box::new(|m| m.assets[0].size = MAX_ASSET_BYTES + 1),
            ),
            (
                "short digest",
                Box::new(|m| m.assets[0].sha256 = "ab".repeat(31)),
            ),
            (
                "upper digest",
                Box::new(|m| m.assets[0].sha256 = "AB".repeat(32)),
            ),
            (
                "non-hex digest",
                Box::new(|m| m.assets[0].sha256 = "zz".repeat(32)),
            ),
            (
                "too many assets",
                Box::new(|m| {
                    m.assets = (0..=MAX_ASSETS)
                        .map(|i| Asset {
                            target: format!("t{i}"),
                            name: format!("f{i}"),
                            size: 1,
                            sha256: "00".repeat(32),
                        })
                        .collect();
                }),
            ),
        ];
        assert!(sample().validate().is_ok());
        for (label, change) in cases {
            let mut manifest = sample();
            change(&mut manifest);
            let got = manifest.validate();
            assert!(
                matches!(got, Err(UpdateError::InvalidManifest(_))),
                "{label}: {got:?}"
            );
            // And the same manifest, as a file, is refused.
            assert!(parse_manifest(&bytes(&manifest)).is_err(), "{label}");
        }
    }

    #[test]
    fn an_unknown_target_needs_only_a_plain_file_name() {
        let mut manifest = sample();
        manifest.assets.push(Asset {
            target: "linux-aarch64".into(),
            name: "Harmony-1.2.3-linux-aarch64.AppImage".into(),
            size: 5,
            sha256: "ef".repeat(32),
        });
        assert!(manifest.validate().is_ok());
    }

    #[test]
    fn decide_only_ever_moves_forward() {
        let manifest = sample();
        let v = |major, minor, patch| Version {
            major,
            minor,
            patch,
        };
        // Older running build: available, with this platform's asset.
        assert_eq!(
            decide(&manifest, &v(1, 2, 2), Some(LINUX_X86_64)),
            Decision::Available {
                version: v(1, 2, 3),
                asset: Some(manifest.assets[1].clone()),
            }
        );
        // The same version: nothing to do (no reinstall).
        assert_eq!(
            decide(&manifest, &v(1, 2, 3), Some(LINUX_X86_64)),
            Decision::UpToDate
        );
        // A NEWER running build than the manifest: never a downgrade.
        assert_eq!(
            decide(&manifest, &v(1, 3, 0), Some(LINUX_X86_64)),
            Decision::UpToDate
        );
        // Newer release with no asset for this platform, or no known platform.
        assert_eq!(
            decide(&manifest, &v(1, 0, 0), Some("windows-x86_64")),
            Decision::Available {
                version: v(1, 2, 3),
                asset: None,
            }
        );
        assert_eq!(
            decide(&manifest, &v(1, 0, 0), None),
            Decision::Available {
                version: v(1, 2, 3),
                asset: None,
            }
        );
    }
}
