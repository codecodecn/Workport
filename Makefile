.PHONY: dev ui frontend test check build cli cli-dev linux-cli dmg ubuntu linux deb package clean help

# Override via env if needed (e.g. CARGO_ENV='CARGO_HTTP_PROXY=""')
CARGO_ENV ?=
# Optional packaging overrides:
#   macOS:  TARGET=aarch64-apple-darwin | x86_64-apple-darwin | universal-apple-darwin
#           APPLE_SIGNING_IDENTITY="Developer ID Application: ..."
#   Ubuntu: TARGET=x86_64-unknown-linux-gnu | aarch64-unknown-linux-gnu
#           BUNDLES=deb,appimage
TARGET ?=
BUNDLES ?=
APPLE_SIGNING_IDENTITY ?=
ARGS ?= serve

help:
	@echo "Workport common development commands:"
	@echo "  make dev       Launch full Tauri desktop app from source (Rust backend + Vue HMR)"
	@echo "  make ui        Alias for make dev"
	@echo "  make frontend  Start Vue frontend preview only (http://localhost:1420)"
	@echo "  make test      Run all workport-core and workport-cli tests"
	@echo "  make check     Run Rust workspace check and frontend TypeScript build"
	@echo "  make cli       Build Workport CLI release binary for the current platform"
	@echo "  make cli-dev   Run Workport CLI from source (default: serve; override via ARGS='...')"
	@echo "  make linux-cli Build universal static Linux CLI tarball (.tar.gz, run on Linux)"
	@echo "  make dmg       Build and Developer ID sign macOS .app and drag-to-Applications .dmg"
	@echo "  make ubuntu    Build Ubuntu/Linux .deb and .AppImage packages (run on Linux)"
	@echo "  make linux     Alias for make ubuntu"
	@echo "  make deb       Build Ubuntu/Linux .deb package only (run on Linux)"
	@echo "  make package   Alias for make dmg"
	@echo "  make build     Bundle desktop release for the current platform without signing"
	@echo "  make clean     Remove target and dist build artifacts"

dev:
	$(CARGO_ENV) pnpm tauri dev

ui: dev

frontend:
	pnpm dev

test:
	$(CARGO_ENV) cargo test -p workport-core
	$(CARGO_ENV) cargo test -p workport-cli

cli:
	$(CARGO_ENV) cargo build --release -p workport-cli --bin workport

cli-dev:
	$(CARGO_ENV) cargo run -p workport-cli --bin workport -- $(ARGS)

linux-cli:
	$(CARGO_ENV) TARGET="$(TARGET)" ./scripts/package-linux-cli.sh

check:
	$(CARGO_ENV) cargo check --workspace
	pnpm build

dmg:
	$(CARGO_ENV) TARGET="$(TARGET)" APPLE_SIGNING_IDENTITY="$(APPLE_SIGNING_IDENTITY)" ./scripts/package-macos-dmg.sh

ubuntu:
	$(CARGO_ENV) TARGET="$(TARGET)" BUNDLES="$(or $(BUNDLES),deb,appimage)" ./scripts/package-ubuntu.sh

linux: ubuntu

deb:
	$(CARGO_ENV) TARGET="$(TARGET)" BUNDLES="deb" ./scripts/package-ubuntu.sh

package: dmg

build:
	$(CARGO_ENV) pnpm tauri build

clean:
	rm -rf target dist
