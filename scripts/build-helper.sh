#!/bin/sh
# Build the privileged helper for the same target as the desktop package and
# stage it where the Tauri Debian bundle expects it.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TARGET=${1:-${TAURI_ENV_TARGET_TRIPLE:-${CARGO_BUILD_TARGET:-}}}

if [ -n "$TARGET" ]; then
    cargo build --manifest-path "$ROOT/crates/security-hub-daemon/Cargo.toml" \
        --release --target "$TARGET"
    BUILT="$ROOT/crates/security-hub-daemon/target/$TARGET/release/linux-security-hubd"
else
    cargo build --manifest-path "$ROOT/crates/security-hub-daemon/Cargo.toml" --release
    BUILT="$ROOT/crates/security-hub-daemon/target/release/linux-security-hubd"
fi

if [ ! -x "$BUILT" ]; then
    echo "build-helper: expected helper at $BUILT" >&2
    exit 1
fi

mkdir -p "$ROOT/packaging/build"
install -m 0755 "$BUILT" "$ROOT/packaging/build/linux-security-hubd"
echo "build-helper: staged packaging/build/linux-security-hubd"
