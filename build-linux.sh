#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/scripts/build-common.sh"
DIST_DIR="$ROOT_DIR/dist/linux"
check_output "$DIST_DIR" "$DIST_DIR/config.json"
check_output "$ROOT_DIR/dist/debian"
build_rust "" --workspace

mkdir -p "$DIST_DIR"
cp "$RELEASE_DIR/exam-server-rs" "$DIST_DIR/exam-server-rs"
cp "$RELEASE_DIR/exam-client-rs" "$DIST_DIR/exam-client-rs"
cp "$CLIENT_CONFIG" "$DIST_DIR/config.json"
cp "$ROOT_DIR/assets/logo.png" "$DIST_DIR/logo.png"

cat > "$DIST_DIR/zjtie-exam-client.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=浙江经济职业技术学院 · 经院杯监考客户端
Exec=./exam-client-rs
Icon=./logo.png
Categories=Education;Utility;
Terminal=false
DESKTOP

(
  cd "$DIST_DIR"
  sha256sum exam-server-rs exam-client-rs > SHA256SUMS.txt
)

# Reuse the exact server binary from the Linux release.
source "$ROOT_DIR/build-debian.sh"

echo "=== Linux build finished! ==="
ls -lh "$DIST_DIR"
echo "=== Linux SHA-256 Checksums ==="
cat "$DIST_DIR/SHA256SUMS.txt"
