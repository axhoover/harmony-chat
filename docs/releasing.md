# Releases and in-app updates

How a new version of Harmony is built, published and installed, and what each step trusts.
Code references: the release workflow is `.github/workflows/release.yml`; the release
tooling is `xtask/src/release.rs`; everything that decides what an app may install is in
`crates/updater` (`harmony-updater`); the app's network half and UI are
`crates/app/src/updates.rs` and the `UpdateBanner` / Settings → Updates in
`crates/app/src/main.rs`.

## No setup needed

There is no signing key and no secret to configure (Alex, 2026-12-08). Releases work the
same way as in Alex's FreeTube fork: the builds are not signed with a paid certificate,
the update manifest is not signed, and a person approves Harmony once on first launch.
See "What this trusts" below for what that gives up.

## Making a release

Releases are made by hand, when you want one (Alex, 2026-12-10: not on every merge, so
macOS and Windows build minutes go only to versions people will install):

1. On GitHub: **Actions → release → Run workflow**, branch `main`.
2. Pick the bump: **patch** (the default: `0.2.0` → `0.2.1`, for everyday releases),
   **minor** (`0.2.3` → `0.3.0`) or **major** (`0.9.1` → `1.0.0`).
3. Run it. About 1¾ hours later (the Intel Mac build is the slowest) the release is
   published and installed copies offer the update.

The version is the newest PUBLISHED release moved up by the bump you picked
(`cargo xtask release-next`; strict `v<major.minor.patch>` tags only, drafts ignored).
Nothing is committed for it: `main` only takes pull requests, so the number lives in the
release's tag, and each build job writes it into `[workspace.package] version` just
before it builds (so the app, the macOS bundle and the MSI all carry it).

Two ways to choose an exact number instead:

- Set `[workspace.package] version` in `Cargo.toml` higher than every release (a normal
  PR), then run the workflow: a hand-set version that is higher than the bump wins. A
  version at or below the newest release is ignored, so `Cargo.toml` never has to be
  kept in step. (It is also the version a local `cargo run` build reports.)
- Push a `v<major.minor.patch>` tag on a commit of `main`: that version is released.

```mermaid
flowchart TD
  W[Run workflow on main: patch / minor / major] --> P
  P[prepare, Linux: newest release + bump = version] -->|version already released| S[stop, a few seconds]
  P -->|new version| D[create DRAFT release v&lt;version&gt;]
  D --> B1[build: stamp the version, then Linux AppImage + deb]
  D --> B2[build: macOS Apple silicon]
  D --> B3[build: macOS Intel]
  D --> B4[build: Windows MSI]
  B1 & B2 & B3 & B4 --> U[hand files to publish as workflow artifacts]
  U --> M[publish, Linux: hash, write harmony-update.json, upload all to the draft]
  M --> R[un-draft, mark as latest]
```

- `prepare` picks the version and stops in seconds if a published release `v<version>`
  already exists (only possible for a pushed tag).
- The build jobs run the most third-party code (build scripts, `dx`, `cargo-binstall`), so
  they get a READ-ONLY token; they hand their files to `publish` as workflow artifacts, and
  only `publish` hashes and uploads to the release.
- A release is built only from a commit on `main`: a `v*` tag on any other commit is refused.
- The release stays a draft until every platform is uploaded and the manifest is written.
  An app never sees a half-published release, and a failed run leaves only a draft (the
  next run deletes it and starts over).

To check a published release by hand: download its assets into a folder and run
`cargo xtask release-verify <folder>` (the manifest and every asset it lists), or
`sha256sum --check SHA256SUMS`.

## Release notes

A release's description is written from a file in the repository, so nobody pastes notes
into GitHub. Add `docs/release-notes/v<version>.md` (for example `v0.3.4.md`) in a normal
pull request: plain Markdown, no title (the release is already named "Harmony <version>").
`scripts/release-body.sh` puts the fixed download and first-launch text above it.

- Merged BEFORE the release workflow runs: the draft is created with the notes.
- Merged WHILE the builds run: the `publish` job reads the file from `main` just before it
  un-drafts the release, so the release goes out with the notes.
- Merged AFTER the release is out, or changed later: the `release-notes` workflow
  (`.github/workflows/release-notes.yml`) rewrites the description of every release that
  has a notes file, as soon as the change lands on `main`. It can also be run by hand
  (Actions → release-notes → Run workflow).
- No file: the description is the fixed text plus GitHub's list of merged pull requests.

The file on `main` is the source of truth: a description edited by hand on GitHub is
replaced whenever the `release-notes` workflow runs. Descriptions are only text for
people; the app never reads them (it reads `harmony-update.json`).

## What a release contains

| Asset | For |
|---|---|
| `Harmony-<v>-macos-aarch64.zip`, `Harmony-<v>-macos-x86_64.zip` | macOS: a zip of the app bundle (ad-hoc sealed) |
| `Harmony-<v>-windows-x86_64.msi` | Windows installer |
| `Harmony-<v>-linux-x86_64.AppImage` | Linux, updates itself |
| `Harmony-<v>-linux-amd64.deb` | Linux package, updated by installing the next package |
| `harmony-update.json` | the update manifest the app reads |
| `SHA256SUMS`, `THIRD-PARTY-LICENSES.html` | checksums, attribution |

The Linux build runs on a PINNED `ubuntu-24.04` runner, never `ubuntu-latest`: the binary needs the glibc of the machine that built it, and v0.2.2 (built on 26.04) needed glibc 2.43, so it would not start on Ubuntu 24.04 LTS or Debian 13 (a 24.04 build needs glibc 2.39: Debian 12, with 2.36, still cannot run it). Raise the pin only when the oldest Linux we support has the newer glibc (check with `objdump -T usr/bin/harmony | grep -o "GLIBC_[0-9.]*" | sort -V | tail -1` inside the AppImage).

The manifest (`crates/updater/src/manifest.rs`):

```json
{
  "format": 1,
  "version": "0.2.0",
  "assets": [
    { "target": "macos-aarch64", "name": "Harmony-0.2.0-macos-aarch64.zip",
      "size": 31457280, "sha256": "<64 hex characters>" }
  ]
}
```

## What the app does

Once a session is open, and then every 6 hours, the app:

1. Fetches `harmony-update.json` over HTTPS from
   `github.com/axhoover/harmony-chat/releases/latest/download/` (a fixed URL; every request
   and redirect must stay on HTTPS to `github.com`, `api.github.com` or a
   `*.githubusercontent.com` host, or it is refused).
2. Parses and validates it (size cap, strict field formats).
3. Stops unless the manifest's version is strictly newer than its own.
4. With Settings → Updates → "Download updates automatically" on (the default), in a
   release build that can replace itself: downloads this platform's asset from a URL it
   builds itself from the manifest's version and file name, cuts the download off at the
   promised size, and keeps it only if size and SHA-256 match.
5. Shows "Harmony X is ready to install — Restart to update". On click it verifies the
   file again, puts it in place, shuts the session down, starts the new version and exits.

Per platform (`crates/updater/src/install.rs`):

| Platform | Install step |
|---|---|
| macOS | Unzip next to the installed bundle; check bundle identifier, version and code seal; swap the two bundles by rename (undone on failure); `open -n`. |
| Linux AppImage | Copy next to the running AppImage, verify the copy, rename over it; run it. |
| Windows | A helper script waits for Harmony to exit, runs `msiexec /i … /passive` (Windows shows its elevation prompt) and reopens Harmony. |
| Linux `.deb`, development builds, anything else | No in-place update: the banner links to the release page. |

Where a step fails, the installed app is left as it was and the banner falls back to the
link.

## What this trusts, and what it does not

Alex chose (2026-12-08) to drop the release signing key and do it the way their FreeTube
fork does: unsigned builds, approved once on first launch, with the GitHub release as the
source of truth. That is a real trade-off, written down here so it is a decision and not an
accident.

- **Trusted: HTTPS to github.com, and everyone who can publish a release on
  `axhoover/harmony-chat`.** That is Alex's GitHub account (and its sessions and tokens),
  the release workflow, and anything that can push to `main` or change a workflow. Any of
  those can ship code that every installed Harmony downloads and runs at the next restart.
  The SHA-256 in the manifest only proves the download is the file the manifest names; the
  same publisher writes both.
- **What a release key would have added:** a second factor that lives outside GitHub. With
  it, a compromised account, token or workflow could publish a release, but installed apps
  would refuse it without the key. Without it, GitHub account security IS update security:
  use two-factor authentication (a hardware key if possible), keep branch protection on
  `main`, and keep the number of tokens and apps with write access small.
- **What it still blocks:** a network attacker without a trusted TLS certificate for
  github.com (requests and redirects are held to GitHub's hosts over HTTPS), a corrupted
  or truncated download (size + SHA-256), a downgrade or reinstall (strictly newer only),
  a manifest that points elsewhere (URLs are built from the version and a validated file
  name, never read from the manifest), a build from an unreviewed branch (releases are
  built only from `main`), and the third-party code in the build jobs writing the release
  (read-only token).
- **Freshness is NOT guaranteed.** A party that can block GitHub can keep an app on an old
  version. Accepted.
- **No paid code-signing certificate.** macOS Gatekeeper and Windows SmartScreen warn on
  the FIRST install from a browser download (right-click → Open; "More info" → "Run
  anyway"). Updates the app installs itself do not go through that check: macOS only
  assesses quarantined files, and the app does not quarantine its own downloads.
- **Keeping macOS permissions across updates (optional, no paid account).** macOS keeps
  screen recording and the microphone against an app's code identity. An ad-hoc seal's
  identity is the hash of that build, so after every update System Settings still shows
  Harmony switched on while the new build is refused (switching it off and on does not
  help). The share picker detects this (`harmony_screen::capture_access`) and offers "Ask
  macOS for permission", which clears that one stale entry (`tccutil reset ScreenCapture
  chat.harmony.app`) and prompts again; the grant takes effect after Quit & Reopen. To stop
  it happening at all, sign every release with the SAME self-signed certificate: run
  `scripts/macos-signing-cert.sh` once and store its output as the Actions secrets
  `MACOS_SIGNING_P12` and `MACOS_SIGNING_P12_PASSWORD`. The release job then signs with it
  (and fails if the bundle's designated requirement does not name the certificate), so the
  identity is "chat.harmony.app + this certificate" for every build. It is NOT a Developer
  ID (Gatekeeper still asks on first install) and NOT an update key (the updater trusts
  nothing about it). A leak lets someone make an app macOS treats as Harmony for these
  permissions, which still has to get onto the Mac; a lost certificate costs one more
  permission prompt after the next update. The first release signed this way asks once
  more, since it is a new identity.
- The staging folder (`<data dir>/updates`) is writable by the user's other programs. The
  staged file is checked again right before it is installed; a program that can win that
  race could already replace the app itself.
- **If you want the key back later:** it is a contained change (a detached signature next
  to the manifest, a public key compiled into the app, a secret in the workflow; see PR #33
  for a working version). Builds released before it would need one more unsigned update to
  learn the key.

## Hand test (CI cannot do this)

CI has no GUI, cannot run an installer and cannot verify a real GitHub release, so each
platform needs one pass by hand after the first release made by this workflow, and again
after any change to `crates/updater/src/install.rs`. It needs two consecutive releases
(`A`, then `B`).

1. Install release `A` from the release page. Open it; Settings → Updates shows
   "Harmony A is up to date."
2. Publish `B`. In the running app press "Check for updates" (or wait): the status shows
   the download, then the banner "Harmony B is ready to install".
3. Press "Restart to update". The app closes and reopens as `B` (Settings → Updates shows
   `B`), signed in as before with its spaces and history.
   - **macOS:** run it from `/Applications`. A copy opened straight from Downloads is
     translocated and says so instead of updating. The reopened app keeps its microphone
     and screen-recording permissions when both releases were signed with the self-signed
     identity (above). Without it (an ad-hoc seal changes with each build), the share
     picker says screen recording is off for this version and "Ask macOS for permission"
     brings the prompt back; after Quit & Reopen, sharing works. Note which.
   - **Windows:** the elevation prompt appears; accept it. Decline it on a second try:
     the old version reopens and offers the update again.
   - **Linux:** the AppImage file's modification time changes and it stays executable. A
     `.deb` install shows the link instead.
4. Turn "Download updates automatically" off, publish `C`: the banner links to the release
   page and nothing is downloaded (`<data dir>/updates` stays empty).
5. `cargo run -p harmony-app` (a development build) with `B` published: at most the link,
   never a download.
6. **App icon** (the chord ring, made by `scripts/app-icon/generate.py`): it shows centred
   and crisp in the Dock, Finder and Cmd+Tab on macOS (inset like the other icons, not
   larger); on the taskbar, Start menu, Explorer and Settings → Apps on Windows; and in the
   launcher and window switcher on Linux. After an update the Dock or Explorer can keep the
   old icon cached until the app (or the Dock, `killall Dock`) restarts. The MSI's entry in
   Settings → Apps may show a generic icon: dx sets that one only from
   `[bundle.windows] icon_path`, which this repo leaves unset.

Note: an instance started with `HARMONY_DATA_DIR` set restarts with it on Linux and
Windows; on macOS `open` does not pass the environment, so the restarted app uses the
default data folder.
