#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
DIST_DEB="$ROOT_DIR/dist/debian"
VERSION="1.5.0"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
PKG_DIR="$DIST_DEB/pkg-root"
DEB_FILE="$DIST_DEB/exam-server-rs_${VERSION}_${ARCH}.deb"

echo "=== 1. Running exam-server-rs clippy, tests & Debian release build ==="
cargo clippy --all-targets --manifest-path "$ROOT_DIR/exam-server-rs/Cargo.toml"
cargo test --manifest-path "$ROOT_DIR/exam-server-rs/Cargo.toml"
cargo build --release --manifest-path "$ROOT_DIR/exam-server-rs/Cargo.toml"

echo "=== 2. Packaging Debian server binary & .deb into $DIST_DEB ==="
rm -rf "$DIST_DEB"
mkdir -p "$DIST_DEB"
cp "$ROOT_DIR/exam-server-rs/target/release/exam-server-rs" "$DIST_DEB/exam-server-rs"
chmod 755 "$DIST_DEB/exam-server-rs"

if command -v dpkg-deb >/dev/null 2>&1; then
  mkdir -p "$PKG_DIR/DEBIAN" "$PKG_DIR/usr/local/bin" "$PKG_DIR/etc/systemd/system" "$PKG_DIR/var/lib/exam-server-rs"
  cp "$DIST_DEB/exam-server-rs" "$PKG_DIR/usr/local/bin/exam-server-rs"
  chmod 755 "$PKG_DIR/usr/local/bin/exam-server-rs"

  cat > "$PKG_DIR/DEBIAN/control" <<CONTROL
Package: exam-server-rs
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: ZJTIE CTF Proctoring <proctor@zjtie.edu.cn>
Description: ZJTIE CTF Real-Time Proctoring Server (Rust)
 High-performance CTF proctoring server with AI/stealth detection,
 automatic client SHA-256 anti-tamper verification, and admin console.
CONTROL

  cat > "$PKG_DIR/etc/systemd/system/exam-server-rs.service" <<'UNIT'
[Unit]
Description=ZJTIE CTF Proctoring Server (Rust)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/var/lib/exam-server-rs
Environment=DATA_DIR=/var/lib/exam-server-rs/data
ExecStart=/usr/local/bin/exam-server-rs
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT

  dpkg-deb --build --root-owner-group "$PKG_DIR" "$DEB_FILE"
  rm -rf "$PKG_DIR"
fi

(
  cd "$DIST_DEB"
  if [ -f "$(basename "$DEB_FILE")" ]; then
    sha256sum exam-server-rs "$(basename "$DEB_FILE")" > SHA256SUMS.txt
  else
    sha256sum exam-server-rs > SHA256SUMS.txt
  fi
)

echo "=== Debian server build finished! ==="
ls -lh "$DIST_DEB"
cat "$DIST_DEB/SHA256SUMS.txt"
