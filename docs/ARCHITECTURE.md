# Workport Architecture Design

> **Workport** is a cross-platform desktop application and local MCP (Model Context Protocol) server designed to expose a local development environment safely and controllably to remote AI Agents (such as ChatGPT, Claude.ai, Gemini, and other remote-MCP clients).

---

## 1. Goals, Threat Model & Trust Boundaries

### 1.1 Protected Assets & Assumed Adversaries
1. **Public scanners & unauthorized callers**: Attackers who discover the user's tunnel domain and attempt to probe `/mcp`, brute-force the master passphrase, phish `/oauth/authorize`, or cause desktop approval popup fatigue.
2. **Malicious web pages (same-host browser)**: Malicious sites open in the user's browser attempting DNS Rebinding / CSRF against `localhost:PORT` or clickjacking the authorization page inside an iframe.
3. **Prompt-injected or misbehaving remote agents**: Remote LLMs compromised by untrusted code/web content attempting to exfiltrate secrets, tamper with Workport's own configuration for permanent privilege escalation, inject shell metacharacters to bypass command allowlists, move directories to escape blacklists, or abuse `http_request` to probe local services or cloud metadata.

### 1.2 Explicit Security Boundaries & Non-Goals
- **Path whitelists and blacklists only constrain file tools, memory tools, and command `cwd` arguments.** Once `run_command` or `start_background_process` is approved, OS child processes are **not** restricted by application-level path whitelists—the true security boundary for command execution is **human approval** (Phase 2 optional enhancement: OS sandboxing via macOS Seatbelt / Linux Landlock).
- **Preventing config/credential tampering via command execution**: Static configuration is held in memory as the source of truth with no disk hot-reloading; core config files are protected by **HMAC integrity verification** keyed from the OS Keychain (external tampering triggers a startup rejection and UI alert); Bearer Tokens and OAuth Tokens in SQLite are stored as **HMAC-SHA256** digests with the same Keychain key to prevent forged tokens via `sqlite3 INSERT`.
- **Dangerous command `Deny` patterns** are a safety net against mistakes, not an unbypassable sandbox.
- **Combined risk notice**: Allowing both file writes and build/test commands (e.g. `pnpm test`, `cargo test`) is equivalent to indirect code execution. Therefore, persistence and auto-exec paths enforce strict protection by default (see §4.2).
- **Non-goal**: Workport does not defend against local malware already running as the same OS user with access to the OS Keychain.

---

## 2. System Architecture

```mermaid
flowchart LR
    Remote["Remote Agent (ChatGPT / Claude.ai / Gemini)"] -->|"HTTPS (ngrok / frp / Tailscale)"| Guard["HTTP Guard (Origin / Host / CSP / Rate Limit)"]

    subgraph Workport ["Workport Desktop App (Tauri v2 Single Process)"]
        Guard --> Auth["Auth Layer (Bearer Token / OAuth 2.1 + Scopes)"]
        Auth --> MCP["MCP Streamable HTTP Router (/mcp + Session)"]
        MCP --> Policy["Policy & Approval Engine (Whitelist / Rules / Modal Queue)"]
        Policy --> Tools["Tool Executor (18 Tools)"]
        Tools --> FS["Filesystem & Ripgrep Engine"]
        Tools --> Proc["Cached Login Shell Env & Process Group Manager"]
        Tools --> Mem["Dev Memory Store (~/.workport/memory/)"]
        Tools --> Net["HTTP Client (Self-Port / Metadata Guard)"]
        Policy -.->|"Tauri Event / IPC"| UI["Vue 3 Desktop UI & Menu Bar Tray"]
        Proc -.->|"Live Logs / Status"| UI
    end
```

### 2.1 Workspace Layout

Structured as a **Rust Cargo Workspace** decoupling core MCP server logic from the Tauri desktop shell:

```text
Workport/
├── docs/
│   └── ARCHITECTURE.md          # Architecture design document
├── crates/
│   └── workport-core/           # Core library (pure Rust, no UI deps, unit & adversarial tests)
│       ├── src/
│       │   ├── config.rs        # Static config persistence (0600 atomic write + Keychain HMAC)
│       │   ├── db.rs            # SQLite (WAL): Auth Tokens/Clients & audit logs
│       │   ├── auth/            # Bearer Token + OAuth 2.1 (PKCE / DCR / RFC 8707 / Web Consent)
│       │   ├── security/        # Path escape guard, blacklist/ancestor checks, policy engine, approval queue
│       │   ├── mcp/             # Streamable HTTP JSON-RPC 2.0, Sessions, SSE keep-alive
│       │   ├── tools/           # 18 MCP tools with explicit Tool Annotations
│       │   ├── process/         # Login shell env cache, direct exec & process group management
│       │   ├── memory/          # ~/.workport/memory Markdown store
│       │   └── secret.rs        # Keychain secret provider & HMAC utilities
├── src-tauri/                   # Tauri v2 desktop shell (tray, window, IPC, event bridge)
└── src/                         # Vue 3 + TypeScript + Vite + UnoCSS frontend UI
```

---

## 3. Networking, Protocol & Authentication

### 3.1 Local Listener & HTTP Hardening
- Defaults to listening on `127.0.0.1:18765` (configurable in UI), exposed over HTTPS by the user's tunnel (`ngrok`, `frp`, `Tailscale Funnel`).
- **Public Base URL** (e.g. `https://dev.example.com`) drives OAuth metadata, `WWW-Authenticate`, `aud` validation, and endpoint copy buttons. Changing it invalidates previously issued OAuth tokens.
- **DNS Rebinding & Clickjacking protection**:
  - `Host` validation: accepts only `localhost:<port>`, `127.0.0.1:<port>`, or the configured `Public Base URL` host (otherwise 403). Optional toggle to trust `X-Forwarded-Host` (off by default).
  - `Origin` validation (per MCP Streamable HTTP spec): when present, allows only same-origin with `Public Base URL` or known safe origins.
  - `/oauth/authorize` responses set `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'`.

### 3.2 MCP Protocol Layer (Streamable HTTP)
- Single `/mcp` endpoint:
  - `POST /mcp`: JSON-RPC 2.0. Fast calls return `application/json`; long-running or approval-blocked `tools/call` requests upgrade to `text/event-stream` (SSE) with `notifications/progress` (when `progressToken` is supplied) or SSE comment heartbeats (`: ping\n\n`).
  - `GET /mcp`: Server-initiated SSE stream (`405 Method Not Allowed` when unsupported or without a session).
  - `DELETE /mcp`: Explicitly terminates an MCP session.
- **Sessions & Versioning**:
  - `initialize` issues a high-entropy `Mcp-Session-Id` bound to the authenticated identity (Token ID / OAuth Client ID) with an idle TTL (30d).
  - Negotiates `MCP-Protocol-Version` headers.
  - `initialize` returns concise `instructions` (~200 tokens) guiding agents to call `get_environment_info`, load memories selectively, and respect desktop approvals.

### 3.3 Scopes & Dual Authentication

#### A. Unified Scopes
Both Bearer Tokens and OAuth Tokens enforce:
- `tools:read`: Read-only file/search/env/process listing (`list_directory`, `search_code`, `find_files`, `read_file`, `get_environment_info`, `list_processes`)
- `tools:write`: Create/edit/move/delete files (`edit_file`, `write_file`, `manage_file`)
- `tools:exec`: Execute commands and read/stop process logs (`run_command`, `start_background_process`, `read_process_logs`, `stop_process`)
- `tools:network`: `http_request`
- `memory:read` / `memory:write`: Development memory access (`get_environment_info` includes the memory index only when `memory:read` is granted)

#### B. Bearer Tokens
- Format: `Authorization: Bearer wp_live_<random_32_bytes_hex>`.
- Stored in SQLite as Keychain-keyed **HMAC-SHA256** digests with prefix preview, scopes, name, and last-used timestamp; revocable at any time.

#### C. OAuth 2.1 (MCP Authorization 2025-06-18)
- Unauthenticated `/mcp` returns `401 Unauthorized` with `WWW-Authenticate: Bearer resource_metadata="<public_base_url>/.well-known/oauth-protected-resource"`.
- `GET /.well-known/oauth-protected-resource` (`resource = "<public_base_url>/mcp"`) and `GET /.well-known/oauth-authorization-server` (`scopes_supported`).
- `POST /oauth/register` (RFC 7591 DCR): allows only `https://` `redirect_uris` (except `http://localhost` / `http://127.0.0.1`), rate-limited, auto-pruning idle/unauthorized clients; rejected with `403` when new pairing requests are paused.
- `GET /oauth/authorize` & `POST /oauth/authorize/approve` / `POST /oauth/authorize/deny`: exact `redirect_uri` match, minimal default scope (`tools:read`) with in-browser scope narrowing, single-use authorization codes (60s TTL) bound to `client_id`, `redirect_uri`, `code_challenge`, and `resource`; rejected with `403` when new pairing requests are paused.
- `POST /oauth/token`: `authorization_code` + PKCE `S256` + RFC 8707 `resource` (`aud` check) + reusable sliding-renewal `refresh_token` (365d TTL, 24h `access_token`) for resilient distributed client refreshes.
- **Anti-phishing, anti-clickjacking & anti-bruteforce**:
  1. **Desktop-Displayed Pairing Code + Browser Confirmation**: `/oauth/authorize` triggers a local Workport Desktop popup displaying a 6-digit pairing code (never sent to the browser page). The user enters that code in the browser (`X-Frame-Options: DENY`, `CSP: frame-ancestors 'none'`, `HttpOnly` cookie + CSRF token) to approve; 5 wrong attempts invalidate the request immediately.
  2. **Pairing Switch (on by default)**: Users can pause accepting new OAuth pairing requests from Workport Desktop at any time while keeping existing paired clients active.
  3. **Global Rate Limiting** on `/oauth/register` and `/oauth/authorize`.

---

## 4. Security & Permission Model

### 4.1 Path Whitelist, Blacklist & Escape Prevention
Users configure allowed directories in the UI (e.g. `["/Users/dev/workspace"]`). Broad paths like `/` or `~` trigger a prominent risk indicator.

**Strict path resolution pipeline** (applied to all file tools and command `cwd`):
1. **Relative path resolution**: Resolved against the configured default working directory.
2. **Lexical normalization & non-existent suffix guard**: Rejects any `..` component in non-existent path suffixes; canonicalizes the nearest existing ancestor before joining the suffix.
3. **Component-level matching**: Uses `Path::starts_with` to prevent prefix collisions (e.g. `/Workspace2` matching `/Workspace`).
4. **Cross-platform case & Unicode NFC normalization** on macOS and Windows.
5. **Ancestor-move prevention**: `manage_file` rejects moving, renaming, or deleting any directory that is an ancestor of a blacklisted path.
6. **Symlink TOCTOU & traversal protection**:
   - File open and atomic write use no-symlink-follow flags (`O_NOFOLLOW_ANY` on macOS 11+, `O_NOFOLLOW` on other Unix).
   - Traversal tools (`list_directory`, `search_code`, `find_files`) enforce `follow_links(false)` with real-time blacklist pruning.

**Default sensitive path blacklist**:
- **Hard-locked (cannot be removed)**: `~/.workport/` (memories are only accessible via dedicated `memory_*` tools).
- **Default editable blacklist**: `**/.env`, `**/.env.*` (excluding `*.example`, `*.sample`, `*.template`), `~/.ssh/**`, `~/.gnupg/**`, `~/.aws/**`, `~/.config/gcloud/**`, `~/.kube/**`, `~/.docker/config.json`, `~/.config/gh/**`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`, `~/.git-credentials`, `~/.zsh_history`, `~/.bash_history`, `~/Library/Keychains/**`.

### 4.2 Global Modes & Policy Engine
- **Global modes**:
  - `RuleBased` (default): Strictly enforces the policy engine.
  - `AutoApprove`: Skips routine `Ask` prompts while still enforcing path whitelists, blacklists, `Deny` rules, and forced one-time approval for protected persistence paths.
  - **Kill Switch**: Instantly blocks all new tool calls, rejects queued approvals, and terminates active command/background process groups.
- **Precedence**: **`Deny > Ask > Allow`**, breaking ties by rule specificity.
- **Shell metacharacter & PATH hijack protection**:
  - `Allow` command rules apply **only** to simple commands with no shell metacharacters (`` ; & | $ ` > < ( ) { } ! # ~ * ? [ ] \n \r ``), executed directly via `exec(argv)` with cached environment variables (bypassing the shell).
  - Executables resolved from relative `PATH` entries or inside agent-writable whitelisted directories are downgraded to `Ask`.
- **Protected persistence / auto-exec paths** (always force one-time `Ask`, disabling session/permanent grants): `.git/**`, `~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.bashrc`, `~/.profile`, `~/.gitconfig`, `~/Library/LaunchAgents/**`, `**/build.rs`, `**/package.json`, `**/Makefile`, `**/.envrc`, `**/.cargo/config.toml`, `**/.vscode/tasks.json`, `**/.husky/**`, `**/conftest.py`, `**/setup.py`, `**/pyproject.toml`.

---

## 5. Built-in MCP Tools (18 Total)

All tools explicitly declare MCP Tool **Annotations** (`readOnlyHint / destructiveHint / idempotentHint / openWorldHint`, abbreviated `RO / Destr / Idemp / OpenW`).

### 5.1 Core Tools (8)
| Tool | Annotations (`RO / Destr / Idemp / OpenW`) | Key Parameters & Constraints |
| :--- | :--- | :--- |
| `list_directory` | `true / false / true / false` | `path`, `max_depth?` (default 3, max 10), `max_entries?` (default 200, max 1000), `include_hidden?`. Uses `ignore`, live blacklist pruning, `follow_links(false)`. |
| `search_code` | `true / false / true / false` | `path`, `query`, `is_regex?`, `glob?`, `context_lines?`, `max_results?` (max 500). Uses `grep-searcher`, skips binaries, live blacklist pruning. |
| `find_files` | `true / false / true / false` | `path`, `pattern`, `max_results?` (max 500). Glob matching with ignore & blacklist filtering. |
| `read_file` | `true / false / true / false` | `path`, `start_line?`, `end_line?`. Rejects binaries; truncates long lines and caps response size at 64KB. |
| `edit_file` | `false / true / false / false` | `path`, `edits: [{ old_text, new_text, replace_all? }]`. Validates all edits atomically (unique match by default), atomic write preserving permissions & CRLF/LF, returns Unified Diff. |
| `write_file` | `false / true / true / false` | `path`, `content`, `overwrite?` (explicit `true` required for existing files). Auto-creates parent dirs, atomic write. |
| `manage_file` | `false / true / false / false` | `action` (`move`/`rename`/`delete`), `source_path`, `destination_path?`, `recursive?`. Blocks blacklisted paths and their ancestors; checks protected destination paths; moves deletions to OS trash. |
| `run_command` | `false / true / false / true` | `command`, `cwd?`, `timeout_secs?` (default 30s, max 120s). Uses cached login shell env; direct `exec` for simple `Allow` commands; sets `CI=1`, `GIT_TERMINAL_PROMPT=0`, `PAGER=cat`; isolated process group; head/tail output truncation (4KB + 12KB). |

### 5.2 Productivity & Diagnostics (6)
| Tool | Annotations (`RO / Destr / Idemp / OpenW`) | Key Parameters & Constraints |
| :--- | :--- | :--- |
| `start_background_process` | `false / true / false / true` | `command`, `cwd?`, `label?`. Isolated process group, ring-buffered stdout/stderr, concurrency cap (default 10), cleaned up on app exit. |
| `list_processes` | `true / false / true / false` | Lists all managed background processes with status, PID, exit code, and command. |
| `read_process_logs` | `true / false / true / false` | `process_id`, `tail_lines?`, `since_seq?`. Requires `tools:exec`. |
| `stop_process` | `false / true / true / false` | `process_id`. Sends `SIGTERM` to the process group, escalating to `SIGKILL` after timeout. |
| `get_environment_info` | `true / false / true / false` | `cwd?`, `include_playbook?` (default `false`). Returns OS/arch, allowed paths, toolchains, Git status, running process count, memory index (when `memory:read` is granted), and scope-filtered playbook. |
| `http_request` | `false / true / false / true` | `method`, `url`, `headers?`, `body?`, `timeout_secs?`. Custom DNS-level guard blocking loopback Workport port, `Public Base URL` host, and link-local/cloud metadata (`169.254.0.0/16`) while allowing local dev servers (`localhost:3000`). |

### 5.3 Development Memory (4)
Stored in `~/.workport/memory/` as Markdown files with YAML frontmatter (`title`, `tags`, `source: user | agent`, `updated_at`). `memory_write` and `memory_delete` default to `Ask`.

| Tool | Annotations (`RO / Destr / Idemp / OpenW`) | Key Parameters & Behavior |
| :--- | :--- | :--- |
| `memory_list` | `true / false / true / false` | `tag?`. Lists memory metadata summaries and source tags. |
| `memory_read` | `true / false / true / false` | `name`. Reads the full Markdown body of a memory entry. |
| `memory_write` | `false / true / true / false` | `name`, `title`, `content`, `tags?`. Validates filename against traversal, writes atomically with `source: agent`. |
| `memory_delete` | `false / true / true / false` | `name`. Removes a stale memory file. |

---

## 6. Persistent Data Directory (`~/.workport/`)

Directory mode `0700`, sensitive files mode `0600`:

```text
~/.workport/
├── config.json          # Static config (atomic write + Keychain HMAC integrity check)
├── rules.json           # Policy rules & blacklists (atomic write + Keychain HMAC integrity check)
├── workport.db          # SQLite (WAL): HMAC-SHA256 Bearer/OAuth tokens & sanitized audit logs
└── memory/              # Development memory Markdown store
```
