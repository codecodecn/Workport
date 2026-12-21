# Connecting Gemini to Workport

This is the most direct and fully compliant way to use your **Gemini app** quota for local development via Gemini's official MCP connector:

1. **No reverse engineering or traffic forwarding**: Unlike unofficial reverse-engineered proxies that violate Google's Terms of Service, Workport uses the official MCP Streamable HTTP protocol.
2. **No cross-app bridging or context loss**: You develop directly inside the native Gemini web/app interface without shuttling prompts across separate apps—preserving full conversation context and native features.
3. **Direct connection only (no relay)**: Workport includes no traffic relay or cloud forwarding service. Your Gemini client connects directly to your Workport instance over your own network (e.g., a public server with reverse proxy / `frp`, [Tailscale Funnel](tailscale-funnel.md), Cloudflare Tunnel, or `ngrok`).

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

## Step 2: Connect in Gemini

1. In Gemini, open the left sidebar and click **More → Customize**.

   ![Open Customize in Gemini](images/gemini/01-customize.jpg)

2. Switch to the **Connectors** tab, click **+ Custom** in the top-right corner, enter your **MCP Server URL** (`https://your-domain.example.com/mcp`), and click **Next**.

   ![Add custom MCP server in Gemini Connectors](images/gemini/02-add-connector.png)

3. On the **Workport MCP Authorization** page:
   - Confirm the redirect host is `oauth-redirect.googleusercontent.com`.
   - Select the permissions you want to grant, enter the 6-digit verification code shown in the **Workport** desktop popup, and click **Approve**.

   ![Approve Workport MCP permissions](images/gemini/03-oauth-approve.png)

4. Back in Gemini, name your custom app (e.g. `Workport`), confirm that all **18 actions** are synced, and click **Connect**.

   ![Save and connect Workport custom app](images/gemini/04-save-connect.png)

5. Start a new chat and mention **Workport** in your prompt (for example, `use Workport, list my projects`).

   ![Use Workport in Gemini chat](images/gemini/05-start-using.jpg)

---

## Step 3: Add Workport Skill (Recommended)

To anchor session bootstrap (`get_environment_info`), memory hygiene, and approval etiquette:

1. Open **Workport Desktop → Skill** and copy the `SKILL.md` template (also available in [docs/CLIENT_INSTRUCTIONS.md](../CLIENT_INSTRUCTIONS.md)).
2. Add it to Gemini under **Customize → Skills**.

---

## Troubleshooting

- **`403 Forbidden` on `/mcp`**: Ensure **Public Base URL** in **Network** matches the exact hostname you are connecting to (enable *Trust `X-Forwarded-Host`* only if your reverse proxy rewrites the host header).
- **OAuth stops working after changing domain/tunnel URL**: Changing `Public Base URL` intentionally invalidates existing OAuth tokens (`aud` binding); re-connect from Gemini.
- **Non-local OAuth `redirect_uri` rejected**: Workport enforces HTTPS for all non-localhost redirect URIs per MCP OAuth 2.1 requirements.
