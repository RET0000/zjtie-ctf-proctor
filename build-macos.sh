#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
TARGET="${1:-}"
DIST_DIR="$ROOT_DIR/dist-macos"
APP_NAME="经院杯监考客户端.app"
APP_DIR="$DIST_DIR/$APP_NAME"

if [ -n "$TARGET" ]; then
  echo "=== 1. Checking & building exam-server-rs for macOS target $TARGET ==="
  cargo clippy --all-targets --target "$TARGET" --manifest-path "$ROOT_DIR/exam-server-rs/Cargo.toml"
  cargo build --release --target "$TARGET" --manifest-path "$ROOT_DIR/exam-server-rs/Cargo.toml"
  echo "=== 2. Checking & building exam-client-rs for macOS target $TARGET ==="
  cargo clippy --all-targets --target "$TARGET" --manifest-path "$ROOT_DIR/exam-client-rs/Cargo.toml"
  cargo build --release --target "$TARGET" --manifest-path "$ROOT_DIR/exam-client-rs/Cargo.toml"
  SERVER_BIN="$ROOT_DIR/exam-server-rs/target/$TARGET/release/exam-server-rs"
  CLIENT_BIN="$ROOT_DIR/exam-client-rs/target/$TARGET/release/exam-client-rs"
else
  echo "=== 1. Running exam-server-rs clippy, tests & macOS release build ==="
  cargo clippy --all-targets --manifest-path "$ROOT_DIR/exam-server-rs/Cargo.toml"
  cargo test --manifest-path "$ROOT_DIR/exam-server-rs/Cargo.toml"
  cargo build --release --manifest-path "$ROOT_DIR/exam-server-rs/Cargo.toml"
  echo "=== 2. Running exam-client-rs clippy, tests & macOS release build ==="
  cargo clippy --all-targets --manifest-path "$ROOT_DIR/exam-client-rs/Cargo.toml"
  cargo test --manifest-path "$ROOT_DIR/exam-client-rs/Cargo.toml"
  cargo build --release --manifest-path "$ROOT_DIR/exam-client-rs/Cargo.toml"
  SERVER_BIN="$ROOT_DIR/exam-server-rs/target/release/exam-server-rs"
  CLIENT_BIN="$ROOT_DIR/exam-client-rs/target/release/exam-client-rs"
fi

echo "=== 3. Packaging macOS .app bundle ==="
rm -rf "$DIST_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

cp "$CLIENT_BIN" "$APP_DIR/Contents/MacOS/exam-client-rs"
cp "$ROOT_DIR/exam-client-rs/config.default.json" "$APP_DIR/Contents/MacOS/config.json"
cp "$SERVER_BIN" "$DIST_DIR/exam-server-rs"
chmod +x "$APP_DIR/Contents/MacOS/exam-client-rs" "$DIST_DIR/exam-server-rs"

# Generate AppIcon.icns from school logo.png when iconutil + sips are available (native macOS)
if command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1; then
  ICONSET="$DIST_DIR/AppIcon.iconset"
  mkdir -p "$ICONSET"
  SRC_PNG="$ROOT_DIR/exam-client-rs/assets/logo.png"
  for sz in 16 32 64 128 256; do
    sips -z "$sz" "$sz" "$SRC_PNG" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    if [ "$sz2" -le 512 ]; then
      sips -z "$sz2" "$sz2" "$SRC_PNG" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
    fi
  done
  iconutil -c icns "$ICONSET" -o "$APP_DIR/Contents/Resources/AppIcon.icns"
  rm -rf "$ICONSET"
fi

cat > "$APP_DIR/Contents/Info.plist" <<'PLIST'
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
  <string>1.5.0</string>
  <key>CFBundleShortVersionString</key>
  <string>1.5.0</string>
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
