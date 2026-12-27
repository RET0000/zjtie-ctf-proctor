# Shared by the Linux, macOS and standalone Debian entry points.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
CLIENT_CONFIG="$ROOT_DIR/exam-client-rs/config.default.json"

check_output() {
  local dir="$1" config="${2:-}"
  if [[ -L "$dir" || -e "$dir/data" || -e "$dir/proctor.db" || -e "$dir/admin.json" ]]; then
    echo "Save runtime data outside $dir before packaging." >&2
    return 1
  fi
  if [[ -n "$config" && -e "$config" ]] && ! cmp -s "$config" "$CLIENT_CONFIG"; then
    echo "Save your customized $config outside the release directory before packaging." >&2
    return 1
  fi
}

build_rust() {
  local target="$1"
  shift
  local args=(--locked --target-dir "$TARGET_DIR" "$@")
  if command -v node >/dev/null 2>&1; then
    node "$ROOT_DIR/scripts/check-js.cjs"
  fi
  RELEASE_DIR="$TARGET_DIR/release"
  if [[ -n "$target" ]]; then
    args+=(--target "$target")
    RELEASE_DIR="$TARGET_DIR/$target/release"
  fi
  cargo clippy --all-targets "${args[@]}"
  if [[ -z "$target" ]]; then
    cargo test "${args[@]}"
  fi
  cargo build --release "${args[@]}"
}

package_version() {
  local spec
  spec="$(cargo pkgid --locked -p "$1")"
  printf '%s\n' "${spec##*[@#]}"
}
