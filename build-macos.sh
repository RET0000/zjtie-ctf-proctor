#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/scripts/build-common.sh"
DIST_DIR="$ROOT_DIR/dist-macos"
APP_NAME="经院杯监考客户端.app"
APP_DIR="$DIST_DIR/$APP_NAME"
check_output "$DIST_DIR"
check_output "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/MacOS/config.json"
build_rust "${1:-}" --workspace
VERSION="$(package_version exam-client-rs)"

mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

cp "$RELEASE_DIR/exam-client-rs" "$APP_DIR/Contents/MacOS/exam-client-rs"
cp "$CLIENT_CONFIG" "$APP_DIR/Contents/MacOS/config.json"
cp "$RELEASE_DIR/exam-server-rs" "$DIST_DIR/exam-server-rs"
chmod +x "$APP_DIR/Contents/MacOS/exam-client-rs" "$DIST_DIR/exam-server-rs"

# Generate AppIcon.icns from school logo.png when iconutil + sips are available (native macOS)
if command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1; then
  ICON_TMP="$(mktemp -d "$DIST_DIR/.icons-XXXXXXXX")"
  trap 'rm -rf -- "$ICON_TMP"' EXIT
  ICONSET="$ICON_TMP/AppIcon.iconset"
  mkdir -p "$ICONSET"
  SRC_PNG="$ROOT_DIR/assets/logo.png"
  for sz in 16 32 64 128 256; do
    sips -z "$sz" "$sz" "$SRC_PNG" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    if [ "$sz2" -le 1024 ]; then
      sips -z "$sz2" "$sz2" "$SRC_PNG" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
    fi
  done
  iconutil -c icns "$ICONSET" -o "$APP_DIR/Contents/Resources/AppIcon.icns"
  rm -rf -- "$ICON_TMP"
  trap - EXIT
fi

cat > "$APP_DIR/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>经院杯监考客户端</string>
  <key>CFBundleDisplayName</key>
  <string>浙江经济职业技术学院 · 经院杯监考客户端</string>
  <key>CFBundleIdentifier</key>
  <string>cn.edu.zjtie.exam-client-rs</string>
  <key>CFBundleVersion</key>
  <string>$VERSION</string>
  <key>CFBundleShortVersionString</key>
  <string>$VERSION</string>
  <key>CFBundleExecutable</key>
  <string>exam-client-rs</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSScreenCaptureUsageDescription</key>
  <string>考试实时监考需要获取屏幕录制权限以采集监考画面。</string>
</dict>
</plist>
PLIST

(
  cd "$DIST_DIR"
  shasum -a 256 exam-server-rs "$APP_NAME/Contents/MacOS/exam-client-rs" > SHA256SUMS.txt
)

echo "=== Build finished! Artifacts in $DIST_DIR ==="
ls -lh "$DIST_DIR"
echo "=== macOS SHA-256 Checksums ==="
cat "$DIST_DIR/SHA256SUMS.txt"
