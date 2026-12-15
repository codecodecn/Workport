#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: macOS DMG packaging must run on macOS." >&2
  exit 1
fi

ARCH="$(uname -m)"
if [[ -z "${TARGET:-}" ]]; then
  case "$ARCH" in
    arm64)  TARGET="aarch64-apple-darwin" ;;
    x86_64) TARGET="x86_64-apple-darwin" ;;
    *)
      echo "Error: Unsupported macOS architecture: $ARCH" >&2
      exit 1
      ;;
  esac
fi

ALLOW_ADHOC="${ALLOW_ADHOC:-0}"
SIGNING_IDENTITY="${APPLE_SIGNING_IDENTITY:-}"

if [[ -z "$SIGNING_IDENTITY" ]]; then
  DETECTED_IDENTITIES="$(security find-identity -v -p codesigning 2>/dev/null | sed -n 's/.*"\(Developer ID Application: [^"]*\)".*/\1/p' || true)"
  if [[ -n "$DETECTED_IDENTITIES" ]]; then
    SIGNING_IDENTITY="$(printf '%s\n' "$DETECTED_IDENTITIES" | head -n 1)"
    IDENTITY_COUNT="$(printf '%s\n' "$DETECTED_IDENTITIES" | wc -l | tr -d ' ')"
    if [[ "$IDENTITY_COUNT" -gt 1 ]]; then
      echo "Multiple Developer ID Application certificates found; using the first one:"
      echo "  $SIGNING_IDENTITY"
      echo "Set APPLE_SIGNING_IDENTITY to override."
    fi
  elif [[ "$ALLOW_ADHOC" == "1" ]]; then
    echo "Warning: No 'Developer ID Application' certificate found; proceeding with ad-hoc signing (ALLOW_ADHOC=1)."
  else
    echo "Error: No 'Developer ID Application' signing identity found in Keychain." >&2
    echo "Run 'security find-identity -v -p codesigning' to inspect available identities," >&2
    echo "or pass APPLE_SIGNING_IDENTITY='Developer ID Application: ...' explicitly." >&2
    echo "To build without Developer ID signing, pass ALLOW_ADHOC=1." >&2
    exit 1
  fi
fi

echo "==> Packaging Workport for macOS"
echo "    Target:   $TARGET"
if [[ -n "$SIGNING_IDENTITY" ]]; then
  echo "    Identity: $SIGNING_IDENTITY"
  export APPLE_SIGNING_IDENTITY="$SIGNING_IDENTITY"
else
  echo "    Identity: (ad-hoc)"
  unset APPLE_SIGNING_IDENTITY || true
fi

# Unset empty Apple notarization env vars (e.g. unset GitHub Actions secrets)
# so Tauri bundler selects the configured notarization method cleanly.
for var in APPLE_ID APPLE_PASSWORD APPLE_TEAM_ID APPLE_API_ISSUER APPLE_API_KEY APPLE_API_KEY_PATH; do
  if [[ -z "${!var:-}" ]]; then
    unset "$var"
  fi
done

BUNDLE_DIR="$ROOT_DIR/target/$TARGET/release/bundle"
# Clean stale DMGs for this target so we always pick up the freshly built one
rm -rf "$BUNDLE_DIR/dmg"

pnpm tauri build --bundles app,dmg --target "$TARGET"

APP_PATH="$(find "$BUNDLE_DIR/macos" -maxdepth 1 -name '*.app' -print | head -n 1 || true)"
DMG_PATH="$(find "$BUNDLE_DIR/dmg" -maxdepth 1 -name '*.dmg' -print | head -n 1 || true)"

if [[ -z "$APP_PATH" || ! -d "$APP_PATH" ]]; then
  echo "Error: Built .app bundle not found under $BUNDLE_DIR/macos" >&2
  exit 1
fi

if [[ -z "$DMG_PATH" || ! -f "$DMG_PATH" ]]; then
  echo "Error: Built .dmg image not found under $BUNDLE_DIR/dmg" >&2
  exit 1
fi

if [[ -n "$SIGNING_IDENTITY" ]]; then
  echo "==> Verifying .app code signature"
  codesign --verify --deep --strict --verbose=2 "$APP_PATH"

  if ! codesign --verify "$DMG_PATH" >/dev/null 2>&1; then
    echo "==> Signing .dmg image with Developer ID"
    codesign --force --timestamp --sign "$SIGNING_IDENTITY" "$DMG_PATH"
  fi

  echo "==> Verifying .dmg code signature"
  codesign --verify --verbose=2 "$DMG_PATH"
fi

echo "==> Packaging complete"
echo "    App: $APP_PATH"
echo "    DMG: $DMG_PATH"
echo "    Size: $(du -h "$DMG_PATH" | awk '{print $1}')"
echo "    SHA256: $(shasum -a 256 "$DMG_PATH" | awk '{print $1}')"
