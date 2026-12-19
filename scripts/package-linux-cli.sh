#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"

if [[ -z "${TARGET:-}" ]]; then
  if [[ "$HOST_OS" != "Linux" ]]; then
    echo "Error: Default Linux CLI packaging runs on Linux. Specify TARGET=<triple> explicitly to cross-compile." >&2
    exit 1
  fi
  case "$HOST_ARCH" in
    x86_64)  TARGET="x86_64-unknown-linux-musl" ;;
    aarch64) TARGET="aarch64-unknown-linux-musl" ;;
    *)
      echo "Error: Unsupported Linux architecture: $HOST_ARCH" >&2
      exit 1
      ;;
  esac
fi

VERSION="$(awk '
  /^\[workspace\.package\]/ { in_ws = 1; next }
  /^\[/ { in_ws = 0 }
  in_ws && /^version[[:space:]]*=/ {
    gsub(/.*=[[:space:]]*"/, "", $0)
    gsub(/".*/, "", $0)
    print $0
    exit
  }
' Cargo.toml)"

if [[ -z "$VERSION" ]]; then
  echo "Error: Unable to read workspace version from Cargo.toml" >&2
  exit 1
fi

echo "==> Packaging Workport Linux CLI"
echo "    Version: $VERSION"
echo "    Target:  $TARGET"

# Configure musl-gcc automatically when building native musl static binaries on Linux
if [[ "$TARGET" == *-unknown-linux-musl && "$HOST_OS" == "Linux" ]]; then
  if command -v musl-gcc >/dev/null 2>&1; then
    TARGET_UNDERSCORE="${TARGET//-/_}"
    TARGET_UPPER="$(echo "$TARGET_UNDERSCORE" | tr '[:lower:]' '[:upper:]')"
    export "CC_${TARGET_UNDERSCORE}=${CC_OVERRIDE:-musl-gcc}"
    export "CARGO_TARGET_${TARGET_UPPER}_LINKER=${LINKER_OVERRIDE:-musl-gcc}"
  else
    echo "Warning: musl-gcc not found (install musl-tools on Debian/Ubuntu or musl-gcc on RHEL/Fedora for static C deps)." >&2
  fi
fi

cargo build --release --locked --target "$TARGET" -p workport-cli --bin workport

BIN_PATH="$ROOT_DIR/target/$TARGET/release/workport"
if [[ ! -f "$BIN_PATH" ]]; then
  echo "Error: Built binary not found at $BIN_PATH" >&2
  exit 1
fi

if command -v strip >/dev/null 2>&1 && [[ "${NO_STRIP:-false}" != "true" ]]; then
  strip "$BIN_PATH" || true
fi

OUT_DIR="$ROOT_DIR/target/$TARGET/release/bundle/cli"
STAGE_NAME="workport-cli-${VERSION}-${TARGET}"
STAGE_DIR="$OUT_DIR/$STAGE_NAME"
ARCHIVE_PATH="$OUT_DIR/${STAGE_NAME}.tar.gz"

rm -rf "$STAGE_DIR" "$ARCHIVE_PATH"
mkdir -p "$STAGE_DIR"

cp "$BIN_PATH" "$STAGE_DIR/workport"
chmod 0755 "$STAGE_DIR/workport"
cp "$ROOT_DIR/LICENSE" "$STAGE_DIR/LICENSE"
cp "$ROOT_DIR/README.md" "$STAGE_DIR/README.md"

tar -C "$OUT_DIR" -czf "$ARCHIVE_PATH" "$STAGE_NAME"
rm -rf "$STAGE_DIR"

echo "==> Packaging complete"
echo "    Artifact: $ARCHIVE_PATH"
echo "      Size:   $(du -h "$ARCHIVE_PATH" | awk '{print $1}')"
if command -v sha256sum >/dev/null 2>&1; then
  echo "      SHA256: $(sha256sum "$ARCHIVE_PATH" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  echo "      SHA256: $(shasum -a 256 "$ARCHIVE_PATH" | awk '{print $1}')"
fi
