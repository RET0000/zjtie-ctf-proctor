#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
DIST_DIR="$ROOT_DIR/dist/linux"

echo "=== 1. Running exam-server-rs clippy, tests & Linux release build ==="
cargo clippy --all-targets --manifest-path "$ROOT_DIR/exam-server-rs/Cargo.toml"
cargo test --manifest-path "$ROOT_DIR/exam-server-rs/Cargo.toml"
cargo build --release --manifest-path "$ROOT_DIR/exam-server-rs/Cargo.toml"

echo "=== 2. Running exam-client-rs clippy, tests & Linux release build ==="
cargo clippy --all-targets --manifest-path "$ROOT_DIR/exam-client-rs/Cargo.toml"
cargo test --manifest-path "$ROOT_DIR/exam-client-rs/Cargo.toml"
cargo build --release --manifest-path "$ROOT_DIR/exam-client-rs/Cargo.toml"

echo "=== 3. Packaging Linux artifacts into $DIST_DIR ==="
rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"
cp "$ROOT_DIR/exam-server-rs/target/release/exam-server-rs" "$DIST_DIR/exam-server-rs"
cp "$ROOT_DIR/exam-client-rs/target/release/exam-client-rs" "$DIST_DIR/exam-client-rs"
cp "$ROOT_DIR/exam-client-rs/config.default.json" "$DIST_DIR/config.json"
cp "$ROOT_DIR/exam-client-rs/assets/logo.png" "$DIST_DIR/logo.png"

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

if [ -x "$ROOT_DIR/build-debian.sh" ]; then
  echo "=== 4. Also packaging Debian server (.deb) ==="
  "$ROOT_DIR/build-debian.sh"
fi

echo "=== Linux build finished! ==="
ls -lh "$DIST_DIR"
echo "=== Linux SHA-256 Checksums ==="
cat "$DIST_DIR/SHA256SUMS.txt"
