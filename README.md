# Workport

**Workport** is a cross-platform desktop application and local MCP (Model Context Protocol) server built with **Tauri v2 (Rust + Vue 3)** to expose your local development environment safely and controllably to remote AI Agents (such as ChatGPT, Claude.ai, Gemini, and other remote-MCP clients).

For detailed architecture and threat modeling, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Key Features

- **MCP Streamable HTTP (`/mcp`)**: Supports identity-bound `Mcp-Session-Id`, protocol version negotiation, and SSE keep-alive (`notifications/progress` / `: ping`).
- **Dual Authentication**:
  - **OAuth 2.1 (for remote web MCP clients)**: Full `/.well-known/*` discovery, RFC 7591 DCR, PKCE `S256`, RFC 8707 `resource = <base>/mcp`, mandatory Refresh Token rotation, and **desktop 6-digit pairing code verification** to prevent public phishing and popup fatigue.
  - **Bearer Tokens**: Fine-grained scope issuance and instant revocation; all tokens are stored as **HMAC-SHA256** digests keyed from the OS Keychain.
- **Defense-in-Depth Security**:
  - Disk path whitelist (component-level matching, case-insensitive + Unicode NFC normalization on macOS/Windows, `O_NOFOLLOW_ANY` symlink TOCTOU protection, ancestor-move prevention, and hard-locked `~/.workport/`).
  - `Deny > Ask > Allow` policy engine: automatic downgrade to `Ask` for shell metacharacters, direct `argv` `exec` for simple `Allow` commands, `PATH` hijacking detection, and forced one-time approval for protected persistence paths (e.g. `.git/**`).
  - Keychain HMAC integrity verification for static config files, global Kill Switch, and sanitized audit logs (SQLite WAL).
- **18 Built-in MCP Tools**:
  - **Files & Search (7)**: `list_directory`, `search_code` (ripgrep-based), `find_files`, `read_file`, `edit_file` (Search/Replace + Unified Diff), `write_file`, `manage_file` (trash deletion).
  - **Commands & Background Processes (5)**: `run_command` (cached login shell env + isolated process group + head/tail truncation), `start_background_process`, `list_processes`, `read_process_logs`, `stop_process`.
  - **Environment & HTTP Self-Test (2)**: `get_environment_info`, `http_request` (custom DNS resolver blocking Workport's own port, Public Base URL, and cloud metadata `169.254.0.0/16` while allowing local dev servers like `localhost:3000`).
  - **Development Memory (4)**: `memory_list`, `memory_read`, `memory_write`, `memory_delete` (`~/.workport/memory/*.md`, editable in the desktop UI with `Agent` vs. `User` source labels).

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

### Bundling macOS App (`.app` / `.dmg`)
```bash
pnpm tauri build --bundles app,dmg
```

---

## Remote Setup Guide (with Tunneling)

1. Add allowed project directories in Workport Desktop under **Allowed Paths**.
2. Expose local `127.0.0.1:18765` over HTTPS using your preferred tunneling tool (e.g. `ngrok http 18765`, `frp`, or `tailscale funnel 18765`).
3. Enter your `Public Base URL` (e.g. `https://your-domain.example.com`) in **Network**, save, and click **Start** in the top bar.
4. Connect from a remote MCP client (ChatGPT, Claude.ai, Gemini, etc.) using `https://your-domain.example.com/mcp`, then enter the 6-digit pairing code in the local Workport popup to authorize. You can copy the `SKILL.md` template from **Skill** to anchor session bootstrap and memory hygiene rules.
