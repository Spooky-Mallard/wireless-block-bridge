#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
GUI_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CLIENT_DIR="$(cd "$GUI_DIR/.." && pwd)"
DIST_DIR="$GUI_DIR/dist"
APP_NAME="Wireless Block Bridge.app"
APP_DIR="$DIST_DIR/$APP_NAME"

echo "==> 1. Ensuring Rust release binaries exist..."
(cd "$CLIENT_DIR" && cargo build --release)

echo "==> 2. Building SwiftUI macOS GUI (release)..."
(cd "$GUI_DIR" && swift build -c release)
SWIFT_BIN="$GUI_DIR/.build/release/WblkApp"

echo "==> 3. Generating AppIcon.icns..."
mkdir -p "$DIST_DIR"
ICON_PATH="$DIST_DIR/AppIcon.icns"
swift "$SCRIPT_DIR/generate_icon.swift" "$ICON_PATH"

echo "==> 4. Assembling $APP_DIR..."
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources/bin"

cp "$SWIFT_BIN" "$APP_DIR/Contents/MacOS/WblkApp"
cp "$ICON_PATH" "$APP_DIR/Contents/Resources/AppIcon.icns"
cp "$CLIENT_DIR/target/release/wblk-bench" "$APP_DIR/Contents/Resources/bin/wblk-bench"
cp "$CLIENT_DIR/target/release/wblk-mount" "$APP_DIR/Contents/Resources/bin/wblk-mount"
cp "$CLIENT_DIR/target/release/wblk-server-mac" "$APP_DIR/Contents/Resources/bin/wblk-server-mac"
chmod +x "$APP_DIR/Contents/MacOS/WblkApp" \
         "$APP_DIR/Contents/Resources/bin/wblk-bench" \
         "$APP_DIR/Contents/Resources/bin/wblk-mount" \
         "$APP_DIR/Contents/Resources/bin/wblk-server-mac"

cat > "$APP_DIR/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>WblkApp</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>com.spookymallard.wblk-bridge</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Wireless Block Bridge</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>1.2.0</string>
  <key>CFBundleVersion</key>
  <string>3</string>
  <key>LSMinimumSystemVersion</key>
  <string>14.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
PLIST

rm -f "$ICON_PATH"
codesign --force --deep --sign - "$APP_DIR"

echo "==> Built: $APP_DIR"
