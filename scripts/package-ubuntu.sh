#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "Error: Ubuntu packaging must run on Linux." >&2
  exit 1
fi

ARCH="$(uname -m)"
if [[ -z "${TARGET:-}" ]]; then
  case "$ARCH" in
    x86_64)  TARGET="x86_64-unknown-linux-gnu" ;;
    aarch64) TARGET="aarch64-unknown-linux-gnu" ;;
    *)
      echo "Error: Unsupported Linux architecture: $ARCH" >&2
      exit 1
      ;;
  esac
fi

BUNDLES="${BUNDLES:-deb,appimage}"
# Avoid linuxdeploy strip failures on newer Ubuntu/glibc toolchains when building AppImages
export NO_STRIP="${NO_STRIP:-true}"

echo "==> Packaging Workport for Ubuntu / Linux"
echo "    Target:  $TARGET"
echo "    Bundles: $BUNDLES"

BUNDLE_DIR="$ROOT_DIR/target/$TARGET/release/bundle"
rm -rf "$BUNDLE_DIR/deb" "$BUNDLE_DIR/appimage"

pnpm tauri build --bundles "$BUNDLES" --target "$TARGET"

echo "==> Packaging complete"
found_any=0
for ext in deb AppImage; do
  while IFS= read -r file; do
    [[ -z "$file" ]] && continue
    found_any=1
    echo "    Artifact: $file"
    echo "      Size:   $(du -h "$file" | awk '{print $1}')"
    echo "      SHA256: $(sha256sum "$file" | awk '{print $1}')"
  done < <(find "$BUNDLE_DIR" -maxdepth 2 -type f -name "*.$ext" 2>/dev/null | sort)
done

if [[ "$found_any" -eq 0 ]]; then
  echo "Error: No Ubuntu bundle artifacts (.deb / .AppImage) found under $BUNDLE_DIR" >&2
  exit 1
fi
