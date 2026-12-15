.PHONY: dev ui frontend test check build dmg package clean help

# Override via env if needed (e.g. CARGO_ENV='CARGO_HTTP_PROXY=""')
CARGO_ENV ?=
# Optional macOS packaging overrides:
#   TARGET=aarch64-apple-darwin | x86_64-apple-darwin | universal-apple-darwin
#   APPLE_SIGNING_IDENTITY="Developer ID Application: ..."
TARGET ?=
APPLE_SIGNING_IDENTITY ?=

help:
	@echo "Workport common development commands:"
	@echo "  make dev       Launch full Tauri desktop app from source (Rust backend + Vue HMR)"
	@echo "  make ui        Alias for make dev"
	@echo "  make frontend  Start Vue frontend preview only (http://localhost:1420)"
	@echo "  make test      Run all workport-core unit, E2E, and adversarial tests"
	@echo "  make check     Run Rust workspace check and frontend TypeScript build"
	@echo "  make dmg       Build and Developer ID sign macOS .app and drag-to-Applications .dmg"
	@echo "  make package   Alias for make dmg"
	@echo "  make build     Bundle macOS Release (.app and .dmg) without requiring signing"
	@echo "  make clean     Remove target and dist build artifacts"

dev:
	$(CARGO_ENV) pnpm tauri dev

ui: dev

frontend:
	pnpm dev

test:
	$(CARGO_ENV) cargo test -p workport-core

check:
	$(CARGO_ENV) cargo check --workspace
	pnpm build

dmg:
	$(CARGO_ENV) TARGET="$(TARGET)" APPLE_SIGNING_IDENTITY="$(APPLE_SIGNING_IDENTITY)" ./scripts/package-macos-dmg.sh

package: dmg

build:
	$(CARGO_ENV) pnpm tauri build --bundles app,dmg

clean:
	rm -rf target dist
