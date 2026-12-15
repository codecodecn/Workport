# Workport

**Workport** decouples AI Agents from development environments—letting any remote or local agent inspect code, edit files, run commands, and manage background services in any workspace you own, under your direct approval.

- **Agent ↔ Workspace Decoupling**: Your AI Agent and your development environment don't have to live on the same machine.
- **Direct Connection Only (Zero Relay)**: Workport includes **no traffic relay or cloud forwarding service**. All traffic stays strictly between your own endpoints for data security—bring your own network setup (e.g. a public server with reverse proxy / `frp`, **Tailscale**, Cloudflare Tunnel, or `ngrok`).
- **Architecture & Threat Model**: See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Key Features

- **MCP Streamable HTTP (`/mcp`)**: Identity-bound `Mcp-Session-Id`, protocol version negotiation, and SSE keep-alive (`notifications/progress` / `: ping`).
- **Dual Authentication**:
  - **OAuth 2.1**: `/.well-known/*` discovery, RFC 7591 DCR, PKCE `S256`, RFC 8707 `resource` binding, refresh token rotation, and **in-browser confirmation** (with optional master passphrase protection).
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
- More client guides coming soon (PRs welcome).

---

## Quick Start

### Requirements
- Rust >= 1.85 (Edition 2024)
- Node.js >= 20 & `pnpm`
- macOS >= 11.0 (Phase 1 target; architecture natively supports Windows / Ubuntu)

### Development
```bash
pnpm install
pnpm tauri dev
```

### Testing
```bash
cargo test -p workport-core
cargo check --workspace
pnpm build
```

### Bundling & Signing macOS DMG (`.app` / `.dmg`)
```bash
# Build and sign .app + drag-to-Applications .dmg with your local Developer ID certificate
make dmg

# Optional overrides:
# make dmg TARGET=universal-apple-darwin
# make dmg APPLE_SIGNING_IDENTITY="Developer ID Application: Your Name (TEAMID)"
```

### Automated Releases (GitHub Actions)
Pushing a version tag matching `v*.*.*` (e.g. `git tag v0.1.0 && git push origin v0.1.0`) triggers [`.github/workflows/release.yml`](.github/workflows/release.yml) to build macOS DMGs (`aarch64-apple-darwin` & `x86_64-apple-darwin`), generate `SHA256SUMS.txt`, and publish them to GitHub Releases.

To enable Developer ID signing (and optional Apple notarization) in CI, configure these repository secrets:
- `APPLE_CERTIFICATE`: Base64-encoded `.p12` Developer ID Application certificate (`base64 -i cert.p12 | pbcopy`)
- `APPLE_CERTIFICATE_PASSWORD`: Password for the `.p12` certificate
- `APPLE_SIGNING_IDENTITY`: *(Optional)* Signing identity name (auto-detected from the imported certificate if omitted)
- *(Optional Notarization)* `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID` (or `APPLE_API_ISSUER`, `APPLE_API_KEY`, `APPLE_API_KEY_PRIVATE_KEY` base64-encoded `.p8`)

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
