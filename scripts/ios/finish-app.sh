#!/bin/bash
# Finish the iPhone app that `dx build --platform ios --device --release` made, then
# optionally install it (docs/ios.md). Run from the repository root:
#
#   scripts/ios/finish-app.sh [device-identifier]
#
# 1. App icon. dx 0.7 puts no icon in an iOS app, so the phone shows a blank one. This
#    compiles crates/app/assets/icon-ios-1024.png (made by scripts/app-icon/generate.py)
#    into an asset catalog (Assets.car) with Xcode's actool and adds the keys it asks for
#    to Info.plist.
# 2. iOS 27 SDK stopgap. UIKit refuses to start an app built with the iOS 27 SDK that has
#    no scene life cycle, and tao 0.34 has none, so the binary is marked as built with the
#    iOS 26 SDK.
# 3. Re-sign with the identity and entitlements dx signed with (both steps changed the app).
# 4. With a device identifier (`xcrun devicectl list devices`), install it there.
set -euo pipefail

export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
APP="${HARMONY_IOS_APP:-$ROOT/target/dx/harmony/release/ios/Harmony.app}"
ICON="$ROOT/crates/app/assets/icon-ios-1024.png"
DEVICE="${1:-}"

[ -d "$APP" ] || { echo "no app at $APP: run dx build --platform ios --device --release first" >&2; exit 1; }
[ -f "$ICON" ] || { echo "no icon at $ICON" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# The identity and entitlements dx signed with, read before anything changes.
codesign -d --entitlements - --xml "$APP" > "$WORK/entitlements.plist"
IDENTITY="$(codesign -dvv "$APP" 2>&1 | sed -n 's/^Authority=//p' | head -1)"
[ -n "$IDENTITY" ] || { echo "could not read the signing identity of $APP" >&2; exit 1; }

# 1. The icon: one 1024 px image, from which actool makes every size the phone needs.
SET="$WORK/Assets.xcassets/AppIcon.appiconset"
mkdir -p "$SET"
cp "$ICON" "$SET/icon-1024.png"
printf '{"info":{"author":"xcode","version":1}}\n' > "$WORK/Assets.xcassets/Contents.json"
cat > "$SET/Contents.json" <<'JSON'
{
  "images" : [
    { "filename" : "icon-1024.png", "idiom" : "universal", "platform" : "ios", "size" : "1024x1024" }
  ],
  "info" : { "author" : "xcode", "version" : 1 }
}
JSON
xcrun actool "$WORK/Assets.xcassets" --compile "$APP" \
  --platform iphoneos --minimum-deployment-target 17.0 \
  --target-device iphone --target-device ipad \
  --app-icon AppIcon --output-partial-info-plist "$WORK/icon-info.plist" \
  --output-format human-readable-text --notices --warnings --errors > "$WORK/actool.log" \
  || { cat "$WORK/actool.log" >&2; exit 1; }
# Add CFBundleIcons / CFBundleIcons~ipad / CFBundleIconName from actool's partial plist.
for key in $(plutil -convert json -o - "$WORK/icon-info.plist" | python3 -c 'import json,sys; print(" ".join(json.load(sys.stdin)))'); do
  plutil -remove "$key" "$APP/Info.plist" 2>/dev/null || true
  plutil -insert "$key" -json "$(plutil -extract "$key" json -o - "$WORK/icon-info.plist")" "$APP/Info.plist"
done

# 2. Mark the binary as built with the iOS 26 SDK (minimum stays iOS 17).
vtool -set-build-version ios 17.0 26.0 -replace -output "$WORK/harmony" "$APP/harmony"
mv "$WORK/harmony" "$APP/harmony"

# 3. Sign again.
codesign --force --sign "$IDENTITY" --entitlements "$WORK/entitlements.plist" --generate-entitlement-der "$APP"
echo "ready: $APP"

# 4. Install.
if [ -n "$DEVICE" ]; then
  xcrun devicectl device install app --device "$DEVICE" "$APP"
fi
