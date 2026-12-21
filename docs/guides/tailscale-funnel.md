# Exposing Workport via Tailscale Funnel

**Tailscale Funnel** is the simplest way to expose your local Workport MCP server (`127.0.0.1:18765`) over public HTTPS—no public IP, no reverse proxy (`nginx`/`caddy`), no manual TLS certificates, and no port forwarding required.

## Why Tailscale Funnel?

1. **Zero infrastructure setup**: Automatic valid HTTPS certificates and a stable `https://<machine>.<tailnet>.ts.net` domain out of the box.
2. **Reliable global DNS**: `*.ts.net` uses globally distributed DNS, avoiding overseas DNS lookup timeouts when remote AI clients (Gemini, ChatGPT, Claude) connect to machines behind residential or regional networks.
3. **Single-port exposure**: Funnel forwards **only** the local port you explicitly specify (e.g., `127.0.0.1:18765`). Other local services (SSH, databases, dev servers) remain completely unreachable from the public internet.
4. **Persistent across restarts**: Running with `--bg` persists the rule in the Tailscale daemon so it automatically resumes after reboots.

---

## Prerequisites

1. **Tailscale** installed and signed in on the machine running Workport (macOS, Linux, or Windows).
2. **Workport** (Desktop or Linux CLI) installed and listening on `127.0.0.1:18765` (the default).

---

## Step 1: Enable MagicDNS & HTTPS (One-Time Setup)

1. Open the [Tailscale Admin Console → DNS](https://login.tailscale.com/admin/dns).
2. Ensure **MagicDNS** is enabled.
3. Scroll down to **HTTPS Certificates** and click **Enable HTTPS**.

---

## Step 2: Start Tailscale Funnel

Run the following command on the machine hosting Workport to expose local port `18765` on public HTTPS (`443`) in persistent background mode (`--bg`):

### macOS (including the macOS Desktop / UI App)

The macOS Tailscale menu bar UI does not include a toggle for Funnel, but the CLI shares the exact same background service as the UI app. Run this once in Terminal:

```bash
tailscale funnel --bg 18765
```

> If `tailscale` is not in your `PATH`, invoke the CLI bundled inside the macOS app directly:
> ```bash
> /Applications/Tailscale.app/Contents/MacOS/Tailscale funnel --bg 18765
> ```

### Linux

```bash
sudo tailscale funnel --bg 18765
```

### Windows (PowerShell)

```powershell
tailscale funnel --bg 18765
```

### First-Time Funnel Authorization

If Funnel has not been enabled on your tailnet yet, the command will print an authorization link such as:

```text
Funnel is not enabled on your tailnet.
To enable, visit:
  https://login.tailscale.com/f/funnel?node=...
```

Open that URL in your browser, click **Enable**, and re-run `tailscale funnel --bg 18765`.

### Verify Public Reachability

Check the active Funnel status and confirm your `*.ts.net` domain:

```bash
tailscale funnel status
```

You should see output similar to:

```text
https://my-machine.tail12345.ts.net (Funnel on)
|-- / proxy http://127.0.0.1:18765
```

Test the public health endpoint (the first request may take a few seconds while Tailscale provisions the TLS certificate):

```bash
curl https://my-machine.tail12345.ts.net/health
# Expected: {"service":"workport","status":"ok"}
```

---

## Step 3: Configure Workport

Set your Funnel domain as Workport's **Public Base URL** (without a trailing `/mcp`).

### Workport Desktop
1. Open **Network** in the left sidebar.
2. Configure:
   - **Listen Host**: `127.0.0.1` *(recommended—since Funnel proxies via loopback, you do not need to bind `0.0.0.0`)*
   - **Listen Port**: `18765`
   - **Public Base URL**: `https://my-machine.tail12345.ts.net`
3. Click **Save**, then restart the server (**Stop → Start**).

### Workport Linux CLI
1. Run `workport config` and set:
   - **Listen host**: `127.0.0.1`
   - **Listen port**: `18765`
   - **Public base URL**: `https://my-machine.tail12345.ts.net`
2. Start or restart the server with `workport serve`.

---

## Step 4: Connect Your Remote AI Client

Use your Funnel MCP endpoint when adding the connector in your AI client:

```text
https://my-machine.tail12345.ts.net/mcp
```

- For Gemini setup, see [Gemini Integration Guide](gemini.md).
- For ChatGPT setup, see [ChatGPT Integration Guide](chatgpt.md).

---

## Managing & Disabling Funnel

```bash
# Inspect all active Funnel rules
tailscale funnel status

# Disable only port 443 (Workport)
tailscale funnel --https=443 off

# Disable and clear all Funnel rules on this machine
tailscale funnel reset
```

---

## Security Notes & Troubleshooting

- **Defense in depth**: Funnel only handles public HTTPS ingress to `127.0.0.1:18765`. Every request still passes through Workport's `Host`/`Origin` validation, OAuth 2.1 (6-digit pairing code) or scoped Bearer authentication, path whitelist/blacklist, and tool approval rules.
- **`403 Forbidden` on `/mcp` or `/health`**: Confirm **Public Base URL** in Workport matches `https://<your-machine>.<tailnet>.ts.net` exactly (no trailing slash or `/mcp`) and restart Workport after saving.
- **Changing from another domain to `*.ts.net`**: Changing `Public Base URL` intentionally invalidates previously issued OAuth tokens (`aud` binding). Re-connect the connector in Gemini / ChatGPT after switching.
- **First HTTPS request is slow or times out**: Tailscale provisions a Let's Encrypt certificate on the first TLS handshake; retry after 5–10 seconds.
