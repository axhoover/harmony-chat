//! Putting a verified download where the running app is, and starting it.
//!
//! No paid signing certificate is involved on any OS, and none is needed for an update:
//! the download must match the size and SHA-256 that the release's manifest (fetched over
//! HTTPS from GitHub) names for it (see the crate docs). Per OS:
//!
//! - **macOS**: the asset is a zip of `Harmony.app`. It is unpacked NEXT TO the installed
//!   bundle (same volume), checked (bundle identifier, version, code seal), and exchanged
//!   with the installed bundle by two renames that undo themselves on failure. A running
//!   bundle can be renamed away: the process keeps its open files. Gatekeeper only
//!   assesses files carrying the quarantine attribute, which a browser adds to ITS
//!   downloads and this app does not add to its own.
//! - **Linux**: the asset is the AppImage. It is copied beside the running AppImage
//!   (`$APPIMAGE`), re-verified there, and renamed over it (atomic on one file system).
//! - **Windows**: the asset is the MSI. A running program cannot be replaced, so a small
//!   helper script is started that waits for Harmony's process to exit, runs the installer
//!   (`msiexec /passive`, which shows Windows' own elevation prompt) and reopens Harmony.
//!
//! Everything here uses `std` and the OS's own tools only, and every function compiles on
//! every OS (only the tiny permission / process-flag bits are `cfg`-gated), so the logic
//! is unit-tested on whatever machine runs the tests.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::{stage, Asset, UpdateError, Version};

/// The bundle identifier of the Harmony app (`crates/app/Dioxus.toml`, `[bundle]`). A
/// downloaded macOS bundle with any other identifier is refused.
pub const BUNDLE_IDENTIFIER: &str = "chat.harmony.app";

/// The Windows helper script's file name in the staging directory.
pub const WINDOWS_SCRIPT_NAME: &str = "apply-update.cmd";

/// How this copy of Harmony can be replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallKind {
    /// macOS: swap the `.app` bundle at this path.
    MacBundle { bundle: PathBuf },
    /// Linux: replace the AppImage file at this path.
    AppImage { path: PathBuf },
    /// Windows: run the MSI, then start this executable again.
    WindowsMsi { exe: PathBuf },
}

/// Whether this copy of Harmony can update itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallSupport {
    /// Yes, this way.
    InPlace(InstallKind),
    /// No; the string says why, in words a person can act on. The app then only links to
    /// the release page.
    Manual(String),
}

/// How the running copy can be updated. `release_build` is whether this binary was built
/// by the release workflow: a development build (`cargo run`) is somebody's work in
/// progress and never replaces itself.
pub fn install_support(release_build: bool) -> InstallSupport {
    classify(
        std::env::consts::OS,
        std::env::current_exe().ok().as_deref(),
        std::env::var_os("APPIMAGE").map(PathBuf::from).as_deref(),
        release_build,
    )
}

/// [`install_support`] with every input explicit, so it can be tested on any OS.
pub fn classify(
    os: &str,
    exe: Option<&Path>,
    appimage: Option<&Path>,
    release_build: bool,
) -> InstallSupport {
    let manual = |why: &str| InstallSupport::Manual(why.to_string());
    if !release_build {
        return manual("Development builds do not update themselves.");
    }
    match os {
        "macos" => {
            let Some(bundle) = exe.and_then(mac_bundle_of) else {
                return manual("Harmony is not running from an app bundle.");
            };
            let text = bundle.to_string_lossy();
            if text.contains("/AppTranslocation/") {
                return manual(
                    "macOS is running Harmony from a read-only location because it was opened \
                     where it was unzipped. Move Harmony to Applications and open it from there.",
                );
            }
            if text.contains("/.Trash/") {
                return manual("This copy of Harmony is in the Trash.");
            }
            match bundle.parent() {
                Some(parent) if dir_is_writable(parent) => {
                    InstallSupport::InPlace(InstallKind::MacBundle { bundle })
                }
                _ => manual("Harmony cannot write to the folder it is installed in."),
            }
        }
        "linux" => {
            let Some(path) = appimage.filter(|path| path.is_file()) else {
                return manual(
                    "Only the AppImage updates itself. A package (.deb) is updated by \
                     installing the new package.",
                );
            };
            match path.parent() {
                Some(parent) if dir_is_writable(parent) => {
                    InstallSupport::InPlace(InstallKind::AppImage {
                        path: path.to_path_buf(),
                    })
                }
                _ => manual("Harmony cannot write to the folder its AppImage is in."),
            }
        }
        "windows" => match exe {
            Some(exe) => InstallSupport::InPlace(InstallKind::WindowsMsi {
                exe: exe.to_path_buf(),
            }),
            None => manual("Harmony could not find its own program file."),
        },
        _ => manual("No in-place update is published for this system."),
    }
}

/// `<bundle>.app/Contents/MacOS/<executable>` → `<bundle>.app`.
fn mac_bundle_of(exe: &Path) -> Option<PathBuf> {
    let macos = exe.parent()?;
    let contents = macos.parent()?;
    let bundle = contents.parent()?;
    let shaped = macos.file_name() == Some(OsStr::new("MacOS"))
        && contents.file_name() == Some(OsStr::new("Contents"))
        && bundle.extension() == Some(OsStr::new("app"));
    shaped.then(|| bundle.to_path_buf())
}

/// Whether a file can be created in `dir`, found out by creating one.
fn dir_is_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".harmony-write-test-{}", std::process::id()));
    match fs::File::create(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// How to start the new version once [`install`] has returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Relaunch {
    /// macOS: `open -n <bundle>`.
    OpenBundle(PathBuf),
    /// Linux: run the file.
    Run(PathBuf),
    /// Windows: start the helper script, which installs AFTER this process exits and then
    /// starts Harmony.
    WindowsScript(PathBuf),
}

/// Put the staged download in place. `staged` is the file [`stage::StagedDownload`]
/// produced for `asset`; it is verified against `asset` AGAIN here. `scratch` is a
/// directory this app owns (the staging directory).
///
/// On success the caller runs [`Relaunch::launch`] and then exits. On macOS and Linux the
/// new version is already in place when this returns; on Windows it is installed by the
/// helper script after the app exits.
pub fn install(
    kind: &InstallKind,
    staged: &Path,
    asset: &Asset,
    version: &Version,
    scratch: &Path,
) -> Result<Relaunch, UpdateError> {
    stage::verify_file(staged, asset)?;
    match kind {
        InstallKind::MacBundle { bundle } => {
            install_mac_bundle(bundle, staged, version)?;
            Ok(Relaunch::OpenBundle(bundle.clone()))
        }
        InstallKind::AppImage { path } => {
            install_appimage(path, staged, asset)?;
            Ok(Relaunch::Run(path.clone()))
        }
        InstallKind::WindowsMsi { exe } => {
            let script = scratch.join(WINDOWS_SCRIPT_NAME);
            let content = windows_script(staged, exe, std::process::id())?;
            fs::write(&script, content)
                .map_err(|e| UpdateError::io(format!("could not write {}", script.display()), e))?;
            Ok(Relaunch::WindowsScript(script))
        }
    }
}

impl Relaunch {
    /// Start the new version (on Windows: the helper that installs and then starts it).
    /// The caller exits right after an `Ok`; on an `Err` it keeps running, so a failed
    /// launch never leaves the person with no app on screen.
    pub fn launch(&self) -> Result<(), UpdateError> {
        match self {
            Relaunch::OpenBundle(bundle) => run_tool(
                "open",
                "/usr/bin/open",
                &[OsStr::new("-n"), bundle.as_os_str()],
            )
            .map(|_| ())
            .map_err(|e| UpdateError::Relaunch(e.to_string())),
            Relaunch::Run(path) => {
                let mut command = Command::new(path);
                // The running AppImage's runtime set these for ITS mount, which goes away
                // when this process exits; the new one sets its own.
                for name in ["APPDIR", "APPIMAGE", "ARGV0", "OWD"] {
                    command.env_remove(name);
                }
                spawn_detached(command)
            }
            Relaunch::WindowsScript(script) => spawn_detached(Command::new(script)),
        }
    }
}

fn spawn_detached(mut command: Command) -> Result<(), UpdateError> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW: the helper script runs without flashing a console.
        command.creation_flags(0x0800_0000);
    }
    command
        .spawn()
        .map(|_| ())
        .map_err(|e| UpdateError::Relaunch(e.to_string()))
}

/// Run one of the OS's own tools to completion. `Ok` carries its standard output.
fn run_tool(tool: &'static str, program: &str, args: &[&OsStr]) -> Result<String, UpdateError> {
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| UpdateError::Tool {
            tool,
            detail: e.to_string(),
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(UpdateError::Tool {
            tool,
            detail: format!("{} {}", output.status, stderr.trim()),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

// ---------------------------------------------------------------------------------------
// macOS
// ---------------------------------------------------------------------------------------

fn install_mac_bundle(bundle: &Path, zip: &Path, version: &Version) -> Result<(), UpdateError> {
    let parent = bundle
        .parent()
        .ok_or_else(|| UpdateError::NotReplaceable("the app has no parent folder".to_string()))?;
    // Staged on the installed bundle's own volume, so the swap is renames, never a copy.
    let staging = parent.join(format!(".harmony-update-{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging);
    let unpacked = staging.join("new");
    fs::create_dir_all(&unpacked)
        .map_err(|e| UpdateError::io(format!("could not create {}", unpacked.display()), e))?;

    let result = (|| {
        // `ditto` keeps the bundle's structure, symlinks and code seal intact.
        run_tool(
            "ditto",
            "/usr/bin/ditto",
            &[
                OsStr::new("-x"),
                OsStr::new("-k"),
                zip.as_os_str(),
                unpacked.as_os_str(),
            ],
        )?;
        let new_bundle = single_app_in(&unpacked)?;
        let plist = new_bundle.join("Contents").join("Info.plist");
        let identifier = plist_value(&plist, "CFBundleIdentifier")?;
        if identifier != BUNDLE_IDENTIFIER {
            return Err(UpdateError::WrongBundle { found: identifier });
        }
        let found = plist_value(&plist, "CFBundleShortVersionString")?;
        if found != version.to_string() {
            return Err(UpdateError::WrongBundleVersion {
                expected: version.to_string(),
                found,
            });
        }
        // Nothing we unpack ourselves is quarantined, but make sure (best effort).
        let _ = run_tool(
            "xattr",
            "/usr/bin/xattr",
            &[
                OsStr::new("-dr"),
                OsStr::new("com.apple.quarantine"),
                new_bundle.as_os_str(),
            ],
        );
        // The bundle's own seal, as macOS will check it at launch.
        run_tool(
            "codesign",
            "/usr/bin/codesign",
            &[
                OsStr::new("--verify"),
                OsStr::new("--deep"),
                OsStr::new("--strict"),
                new_bundle.as_os_str(),
            ],
        )?;
        swap_into_place(bundle, &new_bundle, &staging.join("old.app"))
    })();

    // The staging folder goes, with the old bundle in it after a successful swap. The one
    // case it must stay: a swap that failed AND could not be undone, where it holds the
    // only copy of the installed app (the error says where).
    if result.is_ok() || bundle.exists() {
        let _ = fs::remove_dir_all(&staging);
    }
    result
}

/// The one `.app` directly inside `dir`.
fn single_app_in(dir: &Path) -> Result<PathBuf, UpdateError> {
    let entries = fs::read_dir(dir)
        .map_err(|e| UpdateError::io(format!("could not list {}", dir.display()), e))?;
    let mut apps = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension() == Some(OsStr::new("app")) && path.is_dir());
    match (apps.next(), apps.next()) {
        (Some(app), None) => Ok(app),
        _ => Err(UpdateError::NoBundle),
    }
}

/// One string value of an `Info.plist`, read with the system's `plutil`.
fn plist_value(plist: &Path, key: &str) -> Result<String, UpdateError> {
    let value = run_tool(
        "plutil",
        "/usr/bin/plutil",
        &[
            OsStr::new("-extract"),
            OsStr::new(key),
            OsStr::new("raw"),
            OsStr::new("-o"),
            OsStr::new("-"),
            plist.as_os_str(),
        ],
    )?;
    Ok(value.trim().to_string())
}

/// Exchange the directory at `current` for the one at `new`, keeping the old one at
/// `backup`. All three are on one volume, so each step is a rename. If the new directory
/// cannot be moved in, the old one is moved back; `current` is missing only if that
/// second rename fails too, and then the error names where the old one is.
fn swap_into_place(current: &Path, new: &Path, backup: &Path) -> Result<(), UpdateError> {
    fs::rename(current, backup).map_err(|e| UpdateError::Swap {
        path: current.to_path_buf(),
        detail: format!("the installed version could not be moved aside ({e}); nothing changed"),
    })?;
    if let Err(e) = fs::rename(new, current) {
        return Err(match fs::rename(backup, current) {
            Ok(()) => UpdateError::Swap {
                path: current.to_path_buf(),
                detail: format!("{e}; the installed version was put back"),
            },
            Err(undo) => UpdateError::Swap {
                path: current.to_path_buf(),
                detail: format!(
                    "{e}; and the installed version could not be put back ({undo}). It is at {}",
                    backup.display()
                ),
            },
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Linux (AppImage)
// ---------------------------------------------------------------------------------------

fn install_appimage(current: &Path, staged: &Path, asset: &Asset) -> Result<(), UpdateError> {
    let not_replaceable =
        || UpdateError::NotReplaceable("the AppImage path has no file name".to_string());
    let parent = current.parent().ok_or_else(not_replaceable)?;
    let name = current
        .file_name()
        .ok_or_else(not_replaceable)?
        .to_string_lossy();
    // Copied next to the AppImage first (the staging directory may be on another file
    // system), so the final step is one atomic rename.
    let temporary = parent.join(format!(".{name}.update-{}", std::process::id()));
    let result = (|| {
        fs::copy(staged, &temporary)
            .map_err(|e| UpdateError::io(format!("could not write {}", temporary.display()), e))?;
        // Verify the COPY: it is the file that is about to run.
        stage::verify_file(&temporary, asset)?;
        make_executable(&temporary)?;
        fs::rename(&temporary, current).map_err(|e| UpdateError::Swap {
            path: current.to_path_buf(),
            detail: format!("{e}; nothing changed"),
        })
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(unix)]
fn make_executable(path: &Path) -> Result<(), UpdateError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .map_err(|e| UpdateError::io(format!("could not mark {} executable", path.display()), e))
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) -> Result<(), UpdateError> {
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Windows (MSI)
// ---------------------------------------------------------------------------------------

/// How many one-second waits the helper script allows Harmony (process `pid`) to exit
/// before it runs the installer anyway.
const WINDOWS_EXIT_WAIT_SECONDS: u32 = 60;

/// The helper script: wait for Harmony (process `pid`) to exit, run the installer, start
/// Harmony. The two paths are written INTO the script (it takes no arguments), quoted,
/// with `%` doubled so the batch interpreter reads them literally. If the installer fails
/// or its elevation prompt is declined, the installed (old) Harmony is started all the
/// same and offers the update again.
///
/// It waits for the PROCESS to be gone, not for a fixed time: an MSI that finds
/// `harmony.exe` still running asks to close it or, with `/norestart`, schedules the file
/// for the next reboot, and the relaunch below would then start the OLD version. The wait
/// is bounded, so a reused PID cannot keep the script waiting forever.
fn windows_script(msi: &Path, exe: &Path, pid: u32) -> Result<String, UpdateError> {
    let msi = batch_quoted(msi)?;
    let exe = batch_quoted(exe)?;
    Ok([
        "@echo off".to_string(),
        "rem Written by Harmony to install an update. Safe to delete.".to_string(),
        // The paths below are UTF-8.
        "chcp 65001 >nul".to_string(),
        "set /a tries=0".to_string(),
        ":wait".to_string(),
        // `find` succeeds only while a process with this PID is listed. `ping` is the
        // one-second sleep (`timeout` needs a console; ping does not).
        format!("tasklist /FI \"PID eq {pid}\" /NH 2>nul | find \" {pid} \" >nul"),
        "if errorlevel 1 goto install".to_string(),
        "set /a tries+=1".to_string(),
        format!("if %tries% geq {WINDOWS_EXIT_WAIT_SECONDS} goto install"),
        "ping -n 2 127.0.0.1 >nul".to_string(),
        "goto wait".to_string(),
        ":install".to_string(),
        format!("start \"\" /wait msiexec.exe /i {msi} /passive /norestart"),
        format!("start \"\" {exe}"),
        String::new(),
    ]
    .join("\r\n"))
}

/// A path as a double-quoted batch-file word.
fn batch_quoted(path: &Path) -> Result<String, UpdateError> {
    let refuse = || {
        UpdateError::NotReplaceable(format!(
            "the path {} cannot be written into an install script",
            path.display()
        ))
    };
    let text = path.to_str().ok_or_else(refuse)?;
    // A Windows path cannot contain a double quote or a line break; refuse rather than
    // write one into a script.
    if text.is_empty() || text.contains(['"', '\r', '\n']) {
        return Err(refuse());
    }
    Ok(format!("\"{}\"", text.replace('%', "%%")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stage::sha256_hex;

    fn asset_for(bytes: &[u8], name: &str) -> Asset {
        Asset {
            target: "other".to_string(),
            name: name.to_string(),
            size: bytes.len() as u64,
            sha256: sha256_hex(bytes),
        }
    }

    const V: Version = Version {
        major: 1,
        minor: 2,
        patch: 3,
    };

    #[test]
    fn a_development_build_never_updates_itself() {
        for os in ["macos", "linux", "windows"] {
            let got = classify(os, Some(Path::new("/x/harmony")), None, false);
            assert!(matches!(got, InstallSupport::Manual(_)), "{os}: {got:?}");
        }
    }

    #[test]
    fn macos_needs_a_writable_bundle_outside_translocation_and_trash() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("Harmony.app");
        let exe = bundle.join("Contents").join("MacOS").join("harmony");
        assert_eq!(
            classify("macos", Some(&exe), None, true),
            InstallSupport::InPlace(InstallKind::MacBundle {
                bundle: bundle.clone()
            })
        );
        for bad in [
            "/usr/local/bin/harmony",
            "/Applications/Harmony.app/harmony",
            "/private/var/folders/x/AppTranslocation/ABC/d/Harmony.app/Contents/MacOS/harmony",
            "/Users/a/.Trash/Harmony.app/Contents/MacOS/harmony",
            "/no/such/folder/Harmony.app/Contents/MacOS/harmony",
        ] {
            let got = classify("macos", Some(Path::new(bad)), None, true);
            assert!(matches!(got, InstallSupport::Manual(_)), "{bad}: {got:?}");
        }
        assert!(matches!(
            classify("macos", None, None, true),
            InstallSupport::Manual(_)
        ));
    }

    #[test]
    fn linux_updates_only_an_appimage_in_a_writable_folder() {
        let dir = tempfile::tempdir().unwrap();
        let appimage = dir.path().join("Harmony.AppImage");
        let exe = Path::new("/tmp/.mount_x/usr/bin/harmony");
        // No $APPIMAGE (a .deb install, or `cargo run`).
        assert!(matches!(
            classify("linux", Some(exe), None, true),
            InstallSupport::Manual(_)
        ));
        // $APPIMAGE names a file that is not there.
        assert!(matches!(
            classify("linux", Some(exe), Some(&appimage), true),
            InstallSupport::Manual(_)
        ));
        fs::write(&appimage, b"x").unwrap();
        assert_eq!(
            classify("linux", Some(exe), Some(&appimage), true),
            InstallSupport::InPlace(InstallKind::AppImage {
                path: appimage.clone()
            })
        );
    }

    #[test]
    fn windows_and_unknown_systems() {
        let exe = Path::new("C:\\Program Files\\harmony\\harmony.exe");
        assert_eq!(
            classify("windows", Some(exe), None, true),
            InstallSupport::InPlace(InstallKind::WindowsMsi {
                exe: exe.to_path_buf()
            })
        );
        assert!(matches!(
            classify("windows", None, None, true),
            InstallSupport::Manual(_)
        ));
        assert!(matches!(
            classify("freebsd", Some(exe), None, true),
            InstallSupport::Manual(_)
        ));
    }

    #[test]
    fn swap_exchanges_two_directories_and_keeps_the_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let (current, new, backup) = (
            dir.path().join("Harmony.app"),
            dir.path().join("new.app"),
            dir.path().join("old.app"),
        );
        fs::create_dir(&current).unwrap();
        fs::write(current.join("v"), b"old").unwrap();
        fs::create_dir(&new).unwrap();
        fs::write(new.join("v"), b"new").unwrap();
        swap_into_place(&current, &new, &backup).unwrap();
        assert_eq!(fs::read(current.join("v")).unwrap(), b"new");
        assert_eq!(fs::read(backup.join("v")).unwrap(), b"old");
        assert!(!new.exists());
    }

    #[test]
    fn a_failed_swap_puts_the_old_directory_back() {
        let dir = tempfile::tempdir().unwrap();
        let (current, missing, backup) = (
            dir.path().join("Harmony.app"),
            dir.path().join("never-unpacked.app"),
            dir.path().join("old.app"),
        );
        fs::create_dir(&current).unwrap();
        fs::write(current.join("v"), b"old").unwrap();
        let got = swap_into_place(&current, &missing, &backup);
        assert!(matches!(got, Err(UpdateError::Swap { .. })), "{got:?}");
        assert_eq!(fs::read(current.join("v")).unwrap(), b"old");
        assert!(!backup.exists());
    }

    #[test]
    fn single_app_in_wants_exactly_one_bundle() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            single_app_in(dir.path()),
            Err(UpdateError::NoBundle)
        ));
        fs::write(dir.path().join("File.app"), b"a file, not a bundle").unwrap();
        fs::create_dir(dir.path().join("notes")).unwrap();
        assert!(matches!(
            single_app_in(dir.path()),
            Err(UpdateError::NoBundle)
        ));
        fs::create_dir(dir.path().join("Harmony.app")).unwrap();
        assert_eq!(
            single_app_in(dir.path()).unwrap(),
            dir.path().join("Harmony.app")
        );
        fs::create_dir(dir.path().join("Other.app")).unwrap();
        assert!(matches!(
            single_app_in(dir.path()),
            Err(UpdateError::NoBundle)
        ));
    }

    #[test]
    fn an_appimage_is_replaced_by_the_verified_download() {
        let dir = tempfile::tempdir().unwrap();
        let installed = dir.path().join("apps").join("Harmony.AppImage");
        fs::create_dir_all(installed.parent().unwrap()).unwrap();
        fs::write(&installed, b"old appimage").unwrap();
        let scratch = dir.path().join("updates");
        fs::create_dir_all(&scratch).unwrap();
        let payload = b"new appimage";
        let asset = asset_for(payload, "Harmony-1.2.3-linux-x86_64.AppImage");
        let staged = scratch.join(&asset.name);
        fs::write(&staged, payload).unwrap();

        let kind = InstallKind::AppImage {
            path: installed.clone(),
        };
        let relaunch = install(&kind, &staged, &asset, &V, &scratch).unwrap();
        assert_eq!(relaunch, Relaunch::Run(installed.clone()));
        assert_eq!(fs::read(&installed).unwrap(), payload);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&installed).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755);
        }
        // Only the AppImage is in its folder: no temporary file left behind.
        assert_eq!(
            fs::read_dir(installed.parent().unwrap()).unwrap().count(),
            1
        );
    }

    #[test]
    fn a_staged_file_changed_after_download_is_never_installed() {
        let dir = tempfile::tempdir().unwrap();
        let installed = dir.path().join("Harmony.AppImage");
        fs::write(&installed, b"old appimage").unwrap();
        let scratch = dir.path().join("updates");
        fs::create_dir_all(&scratch).unwrap();
        let asset = asset_for(b"new appimage", "Harmony-1.2.3-linux-x86_64.AppImage");
        let staged = scratch.join(&asset.name);
        fs::write(&staged, b"EVIL appimage").unwrap();

        for kind in [
            InstallKind::AppImage {
                path: installed.clone(),
            },
            InstallKind::MacBundle {
                bundle: dir.path().join("Harmony.app"),
            },
            InstallKind::WindowsMsi {
                exe: dir.path().join("harmony.exe"),
            },
        ] {
            let got = install(&kind, &staged, &asset, &V, &scratch);
            assert!(got.is_err(), "{kind:?}: {got:?}");
        }
        assert_eq!(fs::read(&installed).unwrap(), b"old appimage");
        assert!(!scratch.join(WINDOWS_SCRIPT_NAME).exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    /// The Linux relaunch really starts the file, without the old AppImage's variables.
    #[cfg(unix)]
    #[test]
    fn relaunch_runs_the_new_file_without_the_old_appimage_environment() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("started");
        let program = dir.path().join("Harmony.AppImage");
        fs::write(
            &program,
            format!(
                "#!/bin/sh\nprintf '%s' \"${{APPDIR:-unset}}\" > '{}'\n",
                marker.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();

        // What `Relaunch::Run` builds, with a stale APPDIR in the environment it starts from.
        let mut command = Command::new(&program);
        command.env("APPDIR", "/tmp/.mount_old");
        for name in ["APPDIR", "APPIMAGE", "ARGV0", "OWD"] {
            command.env_remove(name);
        }
        spawn_detached(command).unwrap();
        let mut content = None;
        for _ in 0..100 {
            if let Ok(text) = fs::read_to_string(&marker) {
                if !text.is_empty() {
                    content = Some(text);
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert_eq!(content.as_deref(), Some("unset"));
        // A file that is not there is an error, not a silent success.
        assert!(Relaunch::Run(dir.path().join("missing")).launch().is_err());
    }

    #[test]
    fn the_windows_script_installs_then_reopens() {
        let dir = tempfile::tempdir().unwrap();
        let payload = b"msi bytes";
        let asset = asset_for(payload, "Harmony-1.2.3-windows-x86_64.msi");
        let staged = dir.path().join(&asset.name);
        fs::write(&staged, payload).unwrap();
        let exe = PathBuf::from("C:\\Program Files\\harmony\\harmony.exe");
        let kind = InstallKind::WindowsMsi { exe: exe.clone() };
        let relaunch = install(&kind, &staged, &asset, &V, dir.path()).unwrap();
        let script = dir.path().join(WINDOWS_SCRIPT_NAME);
        assert_eq!(relaunch, Relaunch::WindowsScript(script.clone()));

        let content = fs::read_to_string(&script).unwrap();
        let lines: Vec<&str> = content.split("\r\n").collect();
        assert_eq!(lines.first(), Some(&"@echo off"));
        let install_line = format!(
            "start \"\" /wait msiexec.exe /i \"{}\" /passive /norestart",
            staged.display()
        );
        let install_at = lines.iter().position(|l| *l == install_line);
        let reopen_at = lines
            .iter()
            .position(|l| *l == "start \"\" \"C:\\Program Files\\harmony\\harmony.exe\"");
        assert!(install_at.is_some(), "{content}");
        assert!(reopen_at.is_some(), "{content}");
        assert!(install_at < reopen_at, "install first, then reopen");
        // It waits for THIS process to exit before installing.
        let wait_line = format!(
            "tasklist /FI \"PID eq {pid}\" /NH 2>nul | find \" {pid} \" >nul",
            pid = std::process::id()
        );
        let wait_at = lines.iter().position(|l| *l == wait_line);
        assert!(wait_at.is_some(), "{content}");
        assert!(wait_at < install_at, "wait first, then install");
        assert!(lines.contains(&"if errorlevel 1 goto install"), "{content}");
    }

    #[test]
    fn script_paths_are_quoted_and_percent_is_literal() {
        assert_eq!(
            batch_quoted(Path::new("C:\\Users\\A & B (x)\\100%\\h.exe")).unwrap(),
            "\"C:\\Users\\A & B (x)\\100%%\\h.exe\""
        );
        for bad in ["", "C:\\a\"b", "C:\\a\nb", "C:\\a\rb"] {
            assert!(batch_quoted(Path::new(bad)).is_err(), "{bad:?}");
        }
    }
}
