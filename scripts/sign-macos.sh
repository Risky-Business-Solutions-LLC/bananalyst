#!/usr/bin/env bash
# Local macOS Developer ID signing, DMG packaging, and optional Apple Notarization
# for Bananalyst.
#
# Usage:
#   ./scripts/sign-macos.sh                 # Sign current arch binary + DMG with local Keychain cert
#   UNIVERSAL=1 ./scripts/sign-macos.sh     # Build arm64 + x86_64 universal binary
#   NOTARY_PROFILE=bananalyst-notary ./scripts/sign-macos.sh  # Also notarize & staple using a stored notarytool profile
#
# One-time setup for local notarization profile (optional):
#   xcrun notarytool store-credentials "bananalyst-notary" \
#     --key /path/to/AuthKey_XXXXXXXXXX.p8 \
#     --key-id XXXXXXXXXX \
#     --issuer XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

VER="${VERSION:-$(grep '^version =' Cargo.toml | head -n1 | cut -d'"' -f2)}"
IDENTITY="${APPLE_SIGNING_IDENTITY:-Developer ID Application: Risky Business Solutions LLC (LKJ9C4SY7P)}"
STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/bananalyst-sign.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT
APP_DIR="${STAGE_DIR}/dmg/Bananalyst.app"
OUT_DIR="dist/out"

echo "==> Building Bananalyst ${VER}"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources" "$OUT_DIR"

if [[ "${UNIVERSAL:-0}" == "1" ]]; then
  cargo build --release -p bananalyst --target aarch64-apple-darwin
  cargo build --release -p bananalyst --target x86_64-apple-darwin
  lipo -create \
    target/aarch64-apple-darwin/release/bananalyst \
    target/x86_64-apple-darwin/release/bananalyst \
    -output "$APP_DIR/Contents/MacOS/bananalyst"
  ARCH_SUFFIX="universal"
else
  cargo build --release -p bananalyst
  cp target/release/bananalyst "$APP_DIR/Contents/MacOS/bananalyst"
  ARCH_SUFFIX="$(uname -m)"
fi
chmod +x "$APP_DIR/Contents/MacOS/bananalyst"

# Build .icns icon
ICONSET="${STAGE_DIR}/Bananalyst.iconset"
mkdir -p "$ICONSET"
SRC="crates/app/assets/bananalyst-app-icon.png"
for sz in 16 32 128 256 512; do
  sips -z "$sz" "$sz" "$SRC" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
  sz2=$((sz * 2))
  sips -z "$sz2" "$sz2" "$SRC" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$APP_DIR/Contents/Resources/AppIcon.icns"

cat > "$APP_DIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>Bananalyst</string>
  <key>CFBundleDisplayName</key>
  <string>Bananalyst</string>
  <key>CFBundleIdentifier</key>
  <string>org.bananalyst.desktop</string>
  <key>CFBundleVersion</key>
  <string>${VER}</string>
  <key>CFBundleShortVersionString</key>
  <string>${VER}</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleExecutable</key>
  <string>bananalyst</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>LSMinimumSystemVersion</key>
  <string>11.0</string>
  <key>LSApplicationCategoryType</key>
  <string>public.app-category.utilities</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSHumanReadableCopyright</key>
  <string>Built by Risky Business Solutions LLC. GNU AGPL-3.0-or-later.</string>
  <key>CFBundleDocumentTypes</key>
  <array>
    <dict>
      <key>CFBundleTypeName</key>
      <string>Bananalyst Case</string>
      <key>CFBundleTypeRole</key>
      <string>Editor</string>
      <key>CFBundleTypeIconFile</key>
      <string>AppIcon</string>
      <key>LSHandlerRank</key>
      <string>Owner</string>
      <key>LSItemContentTypes</key>
      <array>
        <string>org.bananalyst.case</string>
      </array>
    </dict>
  </array>
  <key>UTExportedTypeDeclarations</key>
  <array>
    <dict>
      <key>UTTypeIdentifier</key>
      <string>org.bananalyst.case</string>
      <key>UTTypeDescription</key>
      <string>Bananalyst Case File</string>
      <key>UTTypeConformsTo</key>
      <array>
        <string>public.data</string>
      </array>
      <key>UTTypeTagSpecification</key>
      <dict>
        <key>public.filename-extension</key>
        <array>
          <string>bcase</string>
        </array>
        <key>public.mime-type</key>
        <array>
          <string>application/x-bananalyst-case</string>
        </array>
      </dict>
    </dict>
  </array>
</dict>
</plist>
EOF

echo "==> Signing .app with: ${IDENTITY}"
xattr -cr "$APP_DIR"
codesign --force --options runtime --timestamp --sign "$IDENTITY" "$APP_DIR/Contents/MacOS/bananalyst"
codesign --force --options runtime --timestamp --sign "$IDENTITY" "$APP_DIR"
codesign --verify --deep --strict --verbose=2 "$APP_DIR"

ln -s /Applications "${STAGE_DIR}/dmg/Applications"
cp LICENSE README.md "${STAGE_DIR}/dmg/"

DMG_STAGE="${STAGE_DIR}/Bananalyst-${VER}-macos-${ARCH_SUFFIX}.dmg"
DMG_PATH="${OUT_DIR}/Bananalyst-${VER}-macos-${ARCH_SUFFIX}.dmg"
echo "==> Creating DMG: ${DMG_PATH}"
hdiutil create \
  -volname "Bananalyst ${VER}" \
  -srcfolder "${STAGE_DIR}/dmg" \
  -ov -format UDZO \
  "$DMG_STAGE"

xattr -cr "$DMG_STAGE"
codesign --force --timestamp --sign "$IDENTITY" "$DMG_STAGE"

if [[ -n "${NOTARY_PROFILE:-}" ]]; then
  echo "==> Submitting to Apple Notary Service using profile '${NOTARY_PROFILE}'..."
  xcrun notarytool submit "$DMG_STAGE" --keychain-profile "$NOTARY_PROFILE" --wait
  echo "==> Stapling notarization ticket..."
  xcrun stapler staple "$DMG_STAGE"
  xcrun stapler validate "$DMG_STAGE"
  spctl --assess --type open --context context:primary-signature --verbose=2 "$DMG_STAGE"
fi

cp -f "$DMG_STAGE" "$DMG_PATH"
if [[ -z "${NOTARY_PROFILE:-}" ]]; then
  echo "==> Signed DMG ready at: ${DMG_PATH}"
  echo "    (Set NOTARY_PROFILE=<profile> to also notarize & staple locally.)"
fi
