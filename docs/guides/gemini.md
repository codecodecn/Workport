# Connecting Gemini to Workport

This guide walks through connecting **Gemini** (such as **Gemini CLI** or any Gemini client supporting **MCP Streamable HTTP**) to a running **Workport** instance.

> **Direct connection only (no relay):** Workport does not include any traffic relay or cloud forwarding service. Your Gemini client connects directly to your Workport instance over your own network (e.g., your own public server + reverse proxy / `frp`, or `Tailscale`).

---

## Prerequisites

1. **Workport Desktop** is installed and running on the machine that hosts your target development environment (your laptop, home workstation, or remote server).
2. **Direct network reachability** is ready between Gemini and Workport:
   - **Remote Gemini → Local Dev Environment**: Expose local `127.0.0.1:18765` over HTTPS using your own infrastructure (for example, `tailscale funnel 18765`, `frp` + Nginx/Caddy with TLS, Cloudflare Tunnel, or `ngrok http 18765`).
   - **Local Gemini CLI → Remote Dev Environment**: Connect over a private **Tailscale** network (`http://<tailscale-ip>:18765/mcp` or HTTPS via Tailscale) or your own public HTTPS domain.

---

## Step 1: Configure Workport

1. Open **Workport Desktop** and go to **Allowed Paths**.
   - Add the project directories you want Gemini to access.
2. Go to **Network**:
   - Confirm the listen port (default: `18765`).
   - If connecting over a public HTTPS domain, set **Public Base URL** to your exact public origin (for example, `https://workport.example.com`, without a trailing `/mcp`).
   - Click **Save**, then click **Start** in the top bar to start the MCP server.
3. Choose an authentication method:
   - **OAuth 2.1 (recommended for public HTTPS / interactive clients)**: Works out of the box once `Public Base URL` is set. You will verify authorization with a 6-digit pairing code in the Workport desktop popup.
   - **Static Bearer Token (recommended for CLI & private Tailscale networks)**: Open the authentication section in Workport, click **New Bearer Token**, select only the scopes you need (e.g., `tools:read`, `tools:write`, `tools:exec`, `memory:read`, `memory:write`), and copy the generated `wp_live_...` token.

---

## Step 2: Connect Gemini

### Option A: Gemini CLI

You can connect Gemini CLI to Workport over MCP Streamable HTTP using either a **Bearer Token** or **OAuth 2.1**.

#### Using a Static Bearer Token (recommended for CLI / Tailscale)

Add Workport to your `~/.gemini/settings.json`:

```json
{
  "mcpServers": {
    "workport": {
      "httpUrl": "https://workport.example.com/mcp",
      "headers": {
        "Authorization": "Bearer wp_live_YOUR_TOKEN_HERE"
      }
    }
  }
}
```

> If you are connecting locally or over a private Tailscale tailnet without a public domain, replace `https://workport.example.com/mcp` with `http://127.0.0.1:18765/mcp` (or your Tailscale HTTPS/HTTP endpoint). Note that Workport validates the `Host` header against `localhost`, `127.0.0.1`, or your configured `Public Base URL`.

#### Using OAuth 2.1

If your Gemini CLI version supports MCP OAuth 2.1 discovery, configure the HTTPS endpoint without a static header:

```json
{
  "mcpServers": {
    "workport": {
      "httpUrl": "https://workport.example.com/mcp"
    }
  }
}
```

When Gemini CLI initiates OAuth:
1. It discovers `/.well-known/oauth-protected-resource` and opens the Workport authorization page in your browser.
2. Note the **6-digit pairing code** shown in the browser.
3. Enter that 6-digit code in the **Workport Desktop** approval modal, review/narrow the requested scopes, and click **Approve**.

### Option B: Remote Gemini / Web MCP Clients

For remote web clients that support custom **Streamable HTTP MCP** servers with OAuth 2.1:

1. Add a new MCP server with the URL:
   ```text
   https://workport.example.com/mcp
   ```
2. Complete the OAuth 2.1 flow when prompted:
   - Review the client `redirect_uri` host on the Workport browser page.
   - Copy the **6-digit pairing code** and confirm it inside the **Workport Desktop** approval modal.
   - *(Optional)* If you are away from the desktop machine, you can enable the Master Passphrase fallback in Workport's authentication settings beforehand.

---

## Step 3: Add Workport Instructions (Recommended)

To help Gemini bootstrap each session cleanly (calling `get_environment_info` first, loading workspace memories selectively, and respecting desktop approvals):

1. Open **Workport Desktop → Skill** and copy the `SKILL.md` template (also available in [docs/CLIENT_INSTRUCTIONS.md](../CLIENT_INSTRUCTIONS.md)).
2. Paste it into your Gemini client's Skills directory, system instructions, or project `GEMINI.md`.

---

## Step 4: Verify the Connection

Start a new Gemini session and send a quick read-only prompt:

> "Use Workport to call `get_environment_info` and show me the allowed workspace paths and current Git status."

Expected behavior:
- Gemini calls `get_environment_info` and returns your allowed directories, toolchains, and Git status.
- Subsequent write actions (`edit_file`, `write_file`, `manage_file`) or command executions (`run_command`, `start_background_process`) will trigger real-time approval modals in Workport Desktop according to your rules.

---

## Troubleshooting

- **`403 Forbidden` on `/mcp`**: Workport blocks unrecognized `Host` headers to prevent DNS rebinding. Make sure **Public Base URL** in **Network** matches the exact hostname you are connecting to (and enable *Trust `X-Forwarded-Host`* only if your reverse proxy rewrites the host header).
- **OAuth tokens stop working after changing domain/tunnel URL**: Changing `Public Base URL` intentionally invalidates previously issued OAuth tokens (`aud` binding). Re-authorize the client from Gemini.
- **Non-local OAuth `redirect_uri` rejected**: Workport enforces HTTPS for all non-localhost OAuth redirect URIs per MCP OAuth 2.1 security requirements.
