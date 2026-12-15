# Connecting Gemini to Workport

This guide walks through connecting **Gemini Web** or **Gemini CLI** to a running **Workport** instance over MCP Streamable HTTP.

> **Direct connection only (no relay):** Workport does not include any traffic relay or cloud forwarding service. Your Gemini client connects directly to your Workport instance over your own network (e.g., a public server with reverse proxy / `frp`, **Tailscale**, Cloudflare Tunnel, or `ngrok`).

---

## Prerequisites

1. **Workport Desktop** is running on the machine hosting your target development environment.
2. **Direct network reachability** is ready:
   - **Gemini Web → Local Dev Environment**: Expose local `127.0.0.1:18765` over HTTPS using your own infrastructure (e.g., `tailscale funnel 18765`, `frp` + Nginx/Caddy with TLS, Cloudflare Tunnel, or `ngrok http 18765`).
   - **Gemini CLI → Remote Dev Environment**: Connect over a private **Tailscale** tailnet or your own public HTTPS domain.

---

## Step 1: Configure Workport Desktop

1. **Add Allowed Paths**: Open **Paths** in the left sidebar and click **Choose Folder** or **+ Add Path** to add the project directories MCP is allowed to access.

   ![Configure allowed paths in Workport](images/gemini/00-allowed-paths.png)

2. **Configure Network & Start**:
   - Open **Network** in the left sidebar.
   - Set **Listen Host** (e.g. `127.0.0.1` for local tunnel, or `0.0.0.0` for LAN / Tailscale) and **Listen Port** (default `18765`).
   - Enter your **Public Base URL** (your public HTTPS domain or IP, without a trailing `/mcp`).
   - Click **Save**, then click **Start** in the top-left bar to start the MCP server.

   ![Configure network and start Workport](images/gemini/00-network-start.jpg)

3. **Authentication**:
   - **Gemini Web**: Uses **OAuth 2.1** automatically—no manual token creation needed.
   - **Gemini CLI / private Tailscale**: Optionally create a scoped **Bearer Token** (`wp_live_...`) under **Credentials**, or use OAuth 2.1.

---

## Step 2: Connect Gemini

### Option A: Gemini Web (Step-by-Step)

1. In Gemini, open the left sidebar and click **More → Customize**.

   ![Open Customize in Gemini](images/gemini/01-customize.jpg)

2. Switch to the **Connectors** tab, click **+ Custom** in the top-right corner, enter your **MCP Server URL** (`https://your-domain.example.com/mcp`), and click **Next**.

   ![Add custom MCP server in Gemini Connectors](images/gemini/02-add-connector.png)

3. On the **Workport MCP Authorization** page:
   - Confirm the redirect host is `oauth-redirect.googleusercontent.com`.
   - Select the permissions you want to grant (and enter your master passphrase if enabled), then click **Approve**.

   ![Approve Workport MCP permissions](images/gemini/03-oauth-approve.png)

4. Back in Gemini, name your custom app (e.g. `Workport`), confirm that all **18 actions** are synced, and click **Connect**.

   ![Save and connect Workport custom app](images/gemini/04-save-connect.png)

5. Start a new chat and mention **Workport** in your prompt (for example, `use Workport, list my projects`).

   ![Use Workport in Gemini chat](images/gemini/05-start-using.jpg)

---

### Option B: Gemini CLI

#### Using a Static Bearer Token (recommended for CLI / Tailscale)

Add Workport to `~/.gemini/settings.json`:

```json
{
  "mcpServers": {
    "workport": {
      "httpUrl": "https://your-domain.example.com/mcp",
      "headers": {
        "Authorization": "Bearer wp_live_YOUR_TOKEN_HERE"
      }
    }
  }
}
```

> For local or private Tailscale connections without a public domain, replace the URL with `http://127.0.0.1:18765/mcp` (or your Tailscale endpoint). Workport validates the `Host` header against `localhost`, `127.0.0.1`, or your configured `Public Base URL`.

#### Using OAuth 2.1

```json
{
  "mcpServers": {
    "workport": {
      "httpUrl": "https://your-domain.example.com/mcp"
    }
  }
}
```

When prompted in the browser, review the requested permissions (and enter your master passphrase if enabled) and click **Approve**.

---

## Step 3: Add Workport Skill / Instructions (Recommended)

To anchor session bootstrap (`get_environment_info`), memory hygiene, and approval etiquette:

1. Open **Workport Desktop → Skill** and copy the `SKILL.md` template (also available in [docs/CLIENT_INSTRUCTIONS.md](../CLIENT_INSTRUCTIONS.md)).
2. Add it to Gemini's **Customize → Skills** tab (for Gemini Web) or your project's `GEMINI.md` (for Gemini CLI).

---

## Troubleshooting

- **`403 Forbidden` on `/mcp`**: Ensure **Public Base URL** in **Network** matches the exact hostname you are connecting to (enable *Trust `X-Forwarded-Host`* only if your reverse proxy rewrites the host header).
- **OAuth stops working after changing domain/tunnel URL**: Changing `Public Base URL` intentionally invalidates existing OAuth tokens (`aud` binding); re-connect from Gemini.
- **Non-local OAuth `redirect_uri` rejected**: Workport enforces HTTPS for all non-localhost redirect URIs per MCP OAuth 2.1 requirements.
