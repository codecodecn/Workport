<p align="left">
  <img src="public/workport-logo.svg" alt="Workport" height="56" />
</p>

# Workport

**Workport** decouples AI Agents from development environments—letting any remote or local agent inspect code, edit files, run commands, and manage background services in any workspace you own, under your direct approval.

- **Agent ↔ Workspace Decoupling**: Your AI Agent and your development environment don't have to live on the same machine.
- **Direct Connection Only (Zero Relay)**: By design, Workport includes **no traffic relay or cloud forwarding service**—all traffic stays strictly between your own endpoints. Bring your own network setup (e.g. a public server with reverse proxy / `frp`, [Tailscale Funnel](docs/guides/tailscale-funnel.md), Cloudflare Tunnel, or `ngrok`).
- **Architecture & Threat Model**: See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Key Features

- **MCP Streamable HTTP (`/mcp`)**: Identity-bound `Mcp-Session-Id`, protocol version negotiation, and SSE keep-alive (`notifications/progress` / `: ping`).
- **Dual Authentication**:
  - **OAuth 2.1**: `/.well-known/*` discovery, RFC 7591 DCR, PKCE `S256`, RFC 8707 `resource` binding, refresh token rotation, **6-digit desktop pairing code** approval, and a toggle to pause new pairing requests.
  - **Bearer Tokens**: Fine-grained scopes, instant revocation, stored as Keychain-keyed **HMAC-SHA256** digests.
- **Defense-in-Depth Security**:
  - Path whitelist (component matching, case/NFC normalization, `O_NOFOLLOW_ANY` symlink guard, ancestor-move prevention, hard-locked `~/.workport/`).
  - `Deny > Ask > Allow` policy engine: shell metacharacter downgrade, direct `argv` `exec`, `PATH` hijack detection, and forced one-time approval for protected files (e.g. `.git/**`).
  - Keychain HMAC config integrity check, global **Kill Switch**, and sanitized SQLite WAL audit logs.
- **18 Built-in MCP Tools**:
  - **Files & Search (7)**: `list_directory`, `search_code`, `find_files`, `read_file`, `edit_file`, `write_file`, `manage_file` (trash deletion).
  - **Commands & Processes (5)**: `run_command`, `start_background_process`, `list_processes`, `read_process_logs`, `stop_process`.
  - **Environment & HTTP (2)**: `get_environment_info`, `http_request` (blocks self-port, public base URL, and `169.254.0.0/16` metadata while allowing local dev servers).
  - **Development Memory (4)**: `memory_list`, `memory_read`, `memory_write`, `memory_delete` (`~/.workport/memory/*.md`).

---

## Integration Guides

- [Gemini Integration Guide](docs/guides/gemini.md) — Connect Gemini (Web / App) to your local dev environment via OAuth 2.1.
- [ChatGPT Integration Guide](docs/guides/chatgpt.md) — Connect ChatGPT (Web / App) to your local dev environment via OAuth 2.1.
- More client guides coming soon (PRs welcome).

---

## Quick Start

### Requirements
- Rust >= 1.85 (Edition 2024)
- Node.js >= 20 & `pnpm`
- Supported Desktop Platforms:
  - **macOS** >= 11.0 (Apple Silicon & Intel)
  - **Windows** 10 / 11 (x64, WebView2 Runtime)
  - **Ubuntu** 22.04 / 24.04 (x64, GTK3 / WebKitGTK 4.1)

#### Ubuntu Build Dependencies
```bash
sudo apt-get update
sudo apt-get install -y \
  libwebkit2gtk-4.1-dev \
  libayatana-appindicator3-dev \
  librsvg2-dev \
  patchelf \
  libssl-dev \
  libxdo-dev \
  libsecret-1-dev \
  build-essential \
  curl \
  wget \
  file
```

### Development
```bash
pnpm install
pnpm tauri dev
```

### Testing
```bash
cargo test -p workport-core
cargo test -p workport-cli
cargo check --workspace
pnpm build
```

### Bundling & Packaging

#### macOS (`.app` / `.dmg`)
```bash
# Build and sign .app + drag-to-Applications .dmg with your local Developer ID certificate
make dmg

# Optional overrides:
# make dmg TARGET=universal-apple-darwin
# make dmg APPLE_SIGNING_IDENTITY="Developer ID Application: Your Name (TEAMID)"
```

#### Windows (`.exe` NSIS / `.msi`)
```powershell
# Run in PowerShell on Windows 10/11
.\scripts\package-windows.ps1

# Optional overrides:
# .\scripts\package-windows.ps1 -Target x86_64-pc-windows-msvc -Bundles nsis
```

#### Ubuntu / Linux (`.deb` / `.AppImage`)
```bash
# Run on Ubuntu 22.04 / 24.04 (builds both .deb and .AppImage)
make ubuntu

# Build .deb only:
make deb
```

#### Universal Linux CLI (`.tar.gz`, static `musl` binary)
Runs on any Linux distribution (Ubuntu, Debian, CentOS, Rocky, Fedora, Arch, Alpine, Docker, SSH servers) with **zero desktop or system library dependencies** (`x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`):
```bash
# Run CLI directly from source (defaults to `workport serve`; override via ARGS="...")
make cli-dev
# make cli-dev ARGS="config"
# make cli-dev ARGS="serve -c /path/to/config.json"

# Build release CLI binary for the current host
make cli

# Build static universal Linux CLI tarball (requires musl-tools on Linux)
make linux-cli

# Optional target override:
# make linux-cli TARGET=aarch64-unknown-linux-musl
```

> Tagging a release (`vX.Y.Z`) automatically builds macOS (`.dmg`), Windows (`.exe`, `.msi`), Ubuntu Desktop (`.deb`, `.AppImage`), and universal Linux CLI (`.tar.gz` for `x86_64` and `aarch64`) packages via GitHub Actions and publishes them with `SHA256SUMS.txt`.

---

## Linux Universal CLI Usage

```bash
# 1. Interactively generate/edit the config file (defaults to ~/.workport/config.json)
workport config
# Or target a custom config file path:
# workport config -c /etc/workport/config.json

# 2. Start the MCP server (uses ~/.workport/config.json by default)
workport serve
# Or specify a custom config file:
# workport serve -c /etc/workport/config.json

# 3. (Optional) Create a scoped Bearer token
workport token create --name my-agent --scope tools:read,tools:write

# 4. Run headlessly (e.g. systemd / Docker)
workport serve --non-interactive

# 5. Generate a systemd service unit file
workport systemd > ~/.config/systemd/user/workport.service
systemctl --user enable --now workport
```

Common management commands (all accept `-c /path/to/config.json`):
- `workport config` (interactive wizard) / `workport config show` / `workport config set ...`
- `workport config path add <dir>` / `remove <dir>` / `list`
- `workport token list` / `revoke <id>`
- `workport oauth list` / `revoke <client_id>` / `pairing <on|off>`
- `workport rules show` / `export <file>` / `import <file>` / `reset`
- `workport memory list` / `read <name>` / `write <name> --title ...` / `delete <name>`
- `workport audit --limit 50`

---

## Network & Setup Overview

1. Add allowed project directories in Workport Desktop under **Allowed Paths**.
2. Set up direct network reachability to `127.0.0.1:18765` using your own infrastructure:
   - **Public HTTPS**: reverse proxy + `frp`, `tailscale funnel 18765`, Cloudflare Tunnel, or `ngrok http 18765`.
   - **Private mesh**: **Tailscale** direct peer-to-peer connection between your own devices.
3. Set `Public Base URL` (e.g. `https://your-domain.example.com`) in **Network** when exposing over HTTPS, save, and click **Start**.
4. Connect your agent to `<base-url>/mcp` via OAuth 2.1 (browser confirmation) or a scoped Bearer Token.
5. *(Optional)* Copy the `SKILL.md` template from **Skill** (see [docs/CLIENT_INSTRUCTIONS.md](docs/CLIENT_INSTRUCTIONS.md)) into your agent instructions.

---

## License

Licensed under the [MIT License](LICENSE).
