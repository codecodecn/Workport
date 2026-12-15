# Workport

**Workport** is a cross-platform desktop application and local MCP (Model Context Protocol) server built with **Tauri v2 (Rust + Vue 3)** that **decouples AI Agents from development environments**—letting any agent connect safely and controllably to any workspace you own.

For detailed architecture and threat modeling, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Design Philosophy & Use Cases

Workport is built around a simple idea: **your AI Agent and your development environment don't have to live on the same machine.**

By exposing a security-hardened, human-in-the-loop MCP bridge over standard Streamable HTTP, Workport supports two primary workflows:

1. **Remote Agent → Local Dev Environment**
   Connect cloud or web-based agents (such as **Gemini**, **ChatGPT**, **Claude.ai**, etc.) directly to your local laptop/workstation codebase, toolchains, and local dev servers—with path whitelists, command policies, and desktop approval popups.
2. **Local Agent → Remote Dev Environment**
   Connect a local agent (such as a local CLI or IDE agent) to a remote development environment—such as a **cloud VM**, **home workstation**, or **dedicated build machine**—without giving the agent unrestricted SSH access.

> **Direct Connection Only — Zero Relay:**
> For data security and privacy, **Workport does not include any traffic relay or cloud forwarding service.** All traffic flows directly between your own endpoints. You are responsible for preparing your own network connectivity—for example, a **public server** (with reverse proxy / `frp` / TLS), **Tailscale** (private tailnet or Tailscale Funnel), Cloudflare Tunnel, or `ngrok`.

---

## Integration Guides

- [Gemini Integration Guide](docs/guides/gemini.md) — Connect Gemini (Gemini CLI / remote MCP clients) to Workport via Bearer Token or OAuth 2.1.

> More client and remote-host integration guides are coming soon. Contributions are welcome!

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

## Network & Setup Overview

Because Workport has **no built-in relay**, you connect your agent and Workport directly over your own network:

1. Add allowed project directories in Workport Desktop under **Allowed Paths**.
2. Set up direct network reachability to `127.0.0.1:18765` using your own infrastructure:
   - **Public server / HTTPS tunnel**: reverse proxy + `frp`, `tailscale funnel 18765`, Cloudflare Tunnel, or `ngrok http 18765`.
   - **Private mesh network**: `Tailscale` direct peer-to-peer connection between your devices (e.g. local agent → home machine or cloud VM).
3. Enter your `Public Base URL` (e.g. `https://your-domain.example.com`) in **Network** if exposing over HTTPS, save, and click **Start** in the top bar.
4. Connect your agent to `<base-url>/mcp` using OAuth 2.1 (6-digit desktop pairing code) or a scoped Bearer Token. Optionally copy the `SKILL.md` template from **Skill** (see [docs/CLIENT_INSTRUCTIONS.md](docs/CLIENT_INSTRUCTIONS.md)) to anchor session bootstrap and memory hygiene rules.

---

## License

Licensed under the [MIT License](LICENSE).
