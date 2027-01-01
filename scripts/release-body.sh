#!/usr/bin/env bash
# Prints the description of a GitHub release: the fixed download and first-launch text,
# then the hand-written notes for that version if there are any.
#
#   scripts/release-body.sh <notes file or ""> > body.md
#
# Used by .github/workflows/release.yml (when it creates the draft and again just before it
# publishes) and by .github/workflows/release-notes.yml (when the notes change on main), so
# every path writes the same description. The notes live in docs/release-notes/v<version>.md
# (docs/releasing.md, "Release notes").
set -euo pipefail

notes="${1:-}"

echo 'Downloads: `macos-aarch64` for Apple silicon Macs, `macos-x86_64` for Intel Macs, `windows-x86_64` for Windows, and the `.AppImage` or `.deb` for Linux.'
echo
echo 'An installed Harmony updates itself from this release: it checks each download against the size and SHA-256 in `harmony-update.json` before it installs anything. Only the AppImage updates itself on Linux.'
echo
echo 'These builds are not signed with a paid certificate. On first launch macOS asks you to right-click > Open (or allow the app under System Settings > Privacy & Security) and Windows SmartScreen asks you to choose "More info" > "Run anyway".'

if [[ -n "$notes" && -s "$notes" ]]; then
  echo
  cat "$notes"
fi
