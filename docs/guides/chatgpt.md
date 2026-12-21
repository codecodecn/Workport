# Connecting ChatGPT to Workport

Connect **ChatGPT** to your **Workport** instance via ChatGPT's custom MCP server support (OAuth 2.1).

---

## Prerequisites

1. **Workport Desktop** is running on the machine hosting your target development environment.
2. **Public HTTPS reachability** is ready: expose local `127.0.0.1:18765` over HTTPS using your own infrastructure (e.g., [Tailscale Funnel](tailscale-funnel.md), `frp` + Nginx/Caddy with TLS, Cloudflare Tunnel, or `ngrok http 18765`).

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

---

## Step 2: Connect in ChatGPT

1. In ChatGPT, open **Plugins** in the left sidebar, click **Add ⌄** in the top-right corner, and select **Add custom MCP server**.

   ![Add custom MCP server in ChatGPT Plugins](images/chatgpt/01-plugins-add.png)

2. Fill in the custom MCP server form:
   - **Name**: `Workport`
   - **Connection** (`Server URL`): `https://workport.example.com/mcp`
   - **Authentication**: `OAuth`
   - Check **I understand and want to continue**, then click **Create as a plugin**.

   ![Configure Workport MCP plugin in ChatGPT](images/chatgpt/02-create-plugin.jpg)

3. When the **Workport** prompt appears, click **Continue to Workport ↗** to start OAuth 2.1 authorization.

   ![Continue to Workport authorization](images/chatgpt/03-continue-workport.png)

4. On the **Workport MCP Authorization** page:
   - Confirm the redirect host is `chatgpt.com`.
   - Select the permissions you want to grant, enter the 6-digit verification code shown in the **Workport** desktop popup, and click **Approve**.

   ![Approve Workport MCP permissions for ChatGPT](images/chatgpt/04-oauth-approve.png)

5. Back in ChatGPT, start a new chat, select **Workport** in the composer, and send your first prompt (for example, `Workport list my projects`).

   ![Use Workport in ChatGPT](images/chatgpt/05-start-using.png)

---

## Step 3: Add Workport Skill (Recommended)

To anchor session bootstrap (`get_environment_info`), memory hygiene, and approval etiquette:

1. Open **Workport Desktop → Skill** and copy the `SKILL.md` template (also available in [docs/CLIENT_INSTRUCTIONS.md](../CLIENT_INSTRUCTIONS.md)).
2. Add it to ChatGPT under **Plugins → Skills** (or your Custom Instructions).

---

## Troubleshooting

- **`403 Forbidden` on `/mcp`**: Ensure **Public Base URL** in **Network** matches the exact hostname you are connecting to (enable *Trust `X-Forwarded-Host`* only if your reverse proxy rewrites the host header).
- **OAuth stops working after changing domain/tunnel URL**: Changing `Public Base URL` intentionally invalidates existing OAuth tokens (`aud` binding); re-connect from ChatGPT.
- **Non-local OAuth `redirect_uri` rejected**: Workport enforces HTTPS for all non-localhost redirect URIs per MCP OAuth 2.1 requirements.
