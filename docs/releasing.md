# Releases and in-app updates

How a new version of Harmony is built, published and installed, and what each step trusts.
Code references: the release workflow is `.github/workflows/release.yml`; the release
tooling is `xtask/src/release.rs`; everything that decides what an app may install is in
`crates/updater` (`harmony-updater`); the app's network half and UI are
`crates/app/src/updates.rs` and the `UpdateBanner` / Settings → Updates in
`crates/app/src/main.rs`.

## One-time setup (maintainer)

Releases are signed with a **release key**: a `harmony-sig` hybrid Ed25519 + ML-DSA-44 key
(the same signature scheme as everything else in Harmony, DEFERRED #107), derived from one
32-byte seed. The private key (the seed) never enters the repository.

1. Make the key (once):

   ```bash
   cargo xtask release-keygen
   ```

   This writes the private key to `~/.config/harmony/release-key` (mode 0600; 64 hex
   characters, the seed) and adds the public key (2 688 hex characters) to
   `crates/updater/src/release_key.rs`.
2. Commit `crates/updater/src/release_key.rs`.
3. Add the content of `~/.config/harmony/release-key` as the repository secret
   `HARMONY_RELEASE_KEY` (GitHub: Settings → Secrets and variables → Actions). Better: an
   ENVIRONMENT secret of an environment named `release` whose deployment branches are
   limited to `main` and `v*` tags, so a workflow edited on another branch cannot read it.
4. Back the key file up somewhere offline. Whoever holds it can make every installed
   Harmony install a build; if it is lost, installed apps can never be updated in place
   again (people would reinstall by hand from the release page).

Until steps 1 to 3 are done, the app only links to the release page (it has no key to
verify anything with) and the release workflow refuses to publish.

## Making a release

1. Bump `version` under `[workspace.package]` in `Cargo.toml` (and let `Cargo.lock`
   follow, e.g. `cargo check`). Versions are exactly `major.minor.patch`.
2. Merge to `main`.

That is all. The workflow runs on every push to `main` that touches `Cargo.toml`:

```mermaid
flowchart TD
  P[prepare, Linux] -->|version already released| S[stop, a few seconds]
  P -->|new version| K[check HARMONY_RELEASE_KEY against release_key.rs]
  K --> D[create DRAFT release v&lt;version&gt;]
  D --> B1[build: Linux AppImage + deb]
  D --> B2[build: macOS Apple silicon]
  D --> B3[build: macOS Intel]
  D --> B4[build: Windows MSI]
  B1 & B2 & B3 & B4 --> U[hand files to publish as workflow artifacts]
  U --> M[publish, Linux: hash, write + sign harmony-update.json, upload all to the draft]
  M --> R[un-draft, mark as latest]
```

- `prepare` stops in seconds when a published release `v<version>` exists, so the macOS
  and Windows builds run only for a new version. It checks the key before any build starts.
- The build jobs run the most third-party code (build scripts, `dx`, `cargo-binstall`), so
  they get a READ-ONLY token and never see the release key; they hand their files to
  `publish` as workflow artifacts, and `publish` hashes, signs and uploads everything.
- The key is only ever in the environment of a step that RUNS an already-built `xtask`
  binary, never one that compiles (a dependency's build script or proc macro never sees it).
- A release is built only from a commit on `main`: a `v*` tag on any other commit is refused.
- The release stays a draft until every platform is uploaded and the manifest is signed.
  An app never sees a half-published release, and a failed run leaves only a draft (the
  next run deletes it and starts over).
- It can also be started by hand (Actions → release → Run workflow), or by pushing a
  `v<version>` tag on the commit whose `Cargo.toml` carries that version.

To check a published release by hand: download its assets into a folder and run
`cargo xtask release-verify <folder>` (the manifest signature and every listed asset), or
`sha256sum --check SHA256SUMS` (integrity only).

## What a release contains

| Asset | For |
|---|---|
| `Harmony-<v>-macos-aarch64.zip`, `Harmony-<v>-macos-x86_64.zip` | macOS: a zip of the app bundle (ad-hoc sealed) |
| `Harmony-<v>-windows-x86_64.msi` | Windows installer |
| `Harmony-<v>-linux-x86_64.AppImage` | Linux, updates itself |
| `Harmony-<v>-linux-amd64.deb` | Linux package, updated by installing the next package |
| `harmony-update.json`, `harmony-update.json.sig` | the signed update manifest |
| `SHA256SUMS`, `THIRD-PARTY-LICENSES.html` | checksums, attribution |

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

The signature file is the hex of `harmony_sig::SigningKey::sign("harmony-update-manifest:v1\0" ‖ M)`
(Ed25519 ‖ ML-DSA-44, 2 484 bytes; BOTH halves must verify), where `M` is the exact bytes
of `harmony-update.json` and the key is the release key.

## What the app does

Once a session is open, and then every 6 hours, the app:

1. Fetches `harmony-update.json` and its `.sig` from
   `github.com/axhoover/harmony-chat/releases/latest/download/`.
2. Verifies the signature under a public key compiled into the build, BEFORE parsing.
3. Stops unless the manifest's version is strictly newer than its own.
4. With Settings → Updates → "Download updates automatically" on (the default), in a
   release build that can replace itself: downloads this platform's asset from a URL it
   builds itself from the verified version and file name, cuts the download off at the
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

- **Trusted:** the release key, and the build that the workflow produced from `main`.
- **Not trusted:** TLS, GitHub's servers, the network. Whoever serves the bytes, an app
  installs only a manifest signed by the release key and only a file with the SHA-256 that
  manifest names. A manifest cannot name a URL or a path.
- **No downgrade, no reinstall:** an app only ever moves to a strictly newer version.
- **Freshness is NOT guaranteed.** A party that can block or replay GitHub's answers can
  keep an app on an old version (a freeze attack). It cannot move the app to anything the
  key did not sign. Closing this needs signed expiry timestamps (as in
  [TUF](https://theupdateframework.io/); Samuel et al., "Survivable Key Compromise in
  Software Update Systems", CCS 2010) and is left for later.
- **One key, online in CI.** The release key is a repository secret, so a compromise of
  the repository's Actions (or of a maintainer account) is a compromise of updates. TUF
  splits this into offline root and online signing roles; here rotation is manual
  (`release_key.rs` explains the order).
- **Post-quantum from the first key.** The release key is a long-lived trust anchor baked
  into every installed copy (CNSA 2.0 puts software signing first in its transition), so it
  uses `harmony-sig`'s hybrid from the start: a forger must break both Ed25519 and
  ML-DSA-44.
- **No paid code-signing certificate.** macOS Gatekeeper and Windows SmartScreen warn on
  the FIRST install from a browser download (right-click → Open; "More info" → "Run
  anyway"). Updates the app installs itself do not go through that check: macOS only
  assesses quarantined files, and the app does not quarantine its own downloads. A
  Developer ID / Authenticode certificate would remove the first-install warning and is
  independent of the update signature.
- The staging folder (`<data dir>/updates`) is writable by the user's other programs. The
  staged file is verified again right before it is installed; a program that can win that
  race could already replace the app itself.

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
     and screen-recording permissions, or asks once more (an ad-hoc seal changes with each
     build); note which.
   - **Windows:** the elevation prompt appears; accept it. Decline it on a second try:
     the old version reopens and offers the update again.
   - **Linux:** the AppImage file's modification time changes and it stays executable. A
     `.deb` install shows the link instead.
4. Turn "Download updates automatically" off, publish `C`: the banner links to the release
   page and nothing is downloaded (`<data dir>/updates` stays empty).
5. `cargo run -p harmony-app` (a development build) with `B` published: at most the link,
   never a download.

Note: an instance started with `HARMONY_DATA_DIR` set restarts with it on Linux and
Windows; on macOS `open` does not pass the environment, so the restarted app uses the
default data folder.
