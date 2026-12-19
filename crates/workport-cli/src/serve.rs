use std::collections::VecDeque;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use chrono::Utc;
use tokio::sync::mpsc;
use tracing::{info, warn};
use workport_core::{
    ApprovalDecision, PendingOAuthApproval, PendingToolApproval, SecurityMode, start_http_server,
};

use crate::cli::ServeArgs;
use crate::state::{
    CliContext, clean_public_base_url, format_security_mode, mcp_endpoint_url,
    normalize_allowed_path, validate_listen_host, validate_listen_port,
};

enum ServerUiEvent {
    OAuthPending(PendingOAuthApproval),
    OAuthResolved(String),
    ToolPending(PendingToolApproval),
}

pub async fn handle_serve(data_dir: Option<&Path>, args: ServeArgs) -> Result<()> {
    let ctx = CliContext::open(data_dir)?;

    // Apply ephemeral per-run overrides in memory without mutating config.json.
    {
        let mut cfg = ctx.config.write().expect("config lock poisoned");
        if let Some(ref host) = args.host {
            cfg.listen_host = validate_listen_host(host)?;
        }
        if let Some(port) = args.port {
            cfg.listen_port = validate_listen_port(port)?;
        }
        if let Some(ref public_url) = args.public_base_url {
            cfg.public_base_url = Some(clean_public_base_url(public_url)?);
        }
        if let Some(trust) = args.trust_forwarded_host {
            cfg.trust_forwarded_host = trust;
        }
        for raw_path in &args.allow_paths {
            let normalized = normalize_allowed_path(raw_path)?;
            if !cfg.allowed_paths.iter().any(|p| p == &normalized) {
                cfg.allowed_paths.push(normalized);
            }
        }
        if let Some(mode) = args.mode {
            cfg.security_mode = mode.into();
        }
        if args.no_oauth_pairing {
            cfg.oauth_pairing_enabled = false;
        }
    }

    let interactive = !args.non_interactive && io::stdin().is_terminal();

    let (ui_tx, mut ui_rx) = mpsc::unbounded_channel::<ServerUiEvent>();

    {
        let tx = ui_tx.clone();
        ctx.auth.set_on_pending_callback(Arc::new(move |pending| {
            let _ = tx.send(ServerUiEvent::OAuthPending(pending));
        }));
    }
    {
        let tx = ui_tx.clone();
        ctx.auth
            .set_on_resolved_callback(Arc::new(move |approval_id| {
                let _ = tx.send(ServerUiEvent::OAuthResolved(approval_id));
            }));
    }
    {
        let tx = ui_tx.clone();
        ctx.approval_queue
            .set_on_pending_callback(Arc::new(move |pending| {
                let _ = tx.send(ServerUiEvent::ToolPending(pending));
            }));
    }

    let mut server_handle = start_http_server(
        ctx.config.clone(),
        ctx.rules.clone(),
        ctx.paths.clone(),
        ctx.db.clone(),
        ctx.auth.clone(),
        ctx.process_manager.clone(),
        ctx.approval_queue.clone(),
    )
    .await
    .context("Failed to start Workport MCP HTTP server")?;

    let cfg_snap = ctx.config_snapshot();
    print_startup_banner(&ctx, &cfg_snap, server_handle.bound_addr, interactive);

    // Spawn a dedicated stdin reader thread when running interactively so tokio tasks never block.
    let mut stdin_rx = if interactive {
        let (line_tx, line_rx) = mpsc::unbounded_channel::<String>();
        std::thread::Builder::new()
            .name("workport-stdin".into())
            .spawn(move || {
                let stdin = io::stdin();
                let mut reader = stdin.lock();
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) => break, // EOF
                        Ok(_) => {
                            if line_tx.send(line.trim().to_string()).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            })
            .ok();
        Some(line_rx)
    } else {
        None
    };

    let mut pending_tools: VecDeque<PendingToolApproval> = VecDeque::new();
    let mut active_tool: Option<PendingToolApproval> = None;

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                info!("Shutdown signal received; cleaning up...");
                break;
            }
            Some(event) = ui_rx.recv() => {
                match event {
                    ServerUiEvent::OAuthPending(pending) => {
                        print_oauth_pending(&pending, interactive);
                        if active_tool.is_some() {
                            print_tool_prompt(active_tool.as_ref().unwrap());
                        }
                    }
                    ServerUiEvent::OAuthResolved(approval_id) => {
                        info!(approval_id = %approval_id, "OAuth pairing request resolved");
                    }
                    ServerUiEvent::ToolPending(pending) => {
                        if interactive {
                            if active_tool.is_none() {
                                print_tool_pending(&pending);
                                print_tool_prompt(&pending);
                                active_tool = Some(pending);
                            } else {
                                pending_tools.push_back(pending);
                                eprintln!(
                                    "\n[Workport] Queued another tool approval request ({} waiting).",
                                    pending_tools.len()
                                );
                            }
                        } else {
                            warn!(
                                approval_id = %pending.approval_id,
                                tool = %pending.tool_name,
                                summary = %pending.summary,
                                reason = %pending.reason,
                                "Tool call requires approval, but running in non-interactive mode (will time out and reject; use interactive mode or `--mode auto-approve`)"
                            );
                        }
                    }
                }
            }
            line_opt = async {
                match stdin_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending::<Option<String>>().await,
                }
            } => {
                let Some(line) = line_opt else {
                    // stdin reached EOF
                    stdin_rx = None;
                    continue;
                };

                if line.is_empty() {
                    if let Some(ref current) = active_tool {
                        print_tool_prompt(current);
                    }
                    continue;
                }

                // If a tool approval is currently active, try to interpret the input as a decision first.
                if let Some(current) = active_tool.clone() {
                    if Utc::now() >= current.expires_at {
                        eprintln!("[Workport] Previous approval request ({}) has already expired.", current.tool_name);
                        active_tool = advance_next_tool(&mut pending_tools);
                        continue;
                    }
                    if let Some(decision) = parse_approval_input(&line, &current) {
                        match ctx.approval_queue.resolve_approval(&current.approval_id, decision) {
                            Ok(_) => {
                                eprintln!("[Workport] Decision recorded for `{}`: {:?}", current.tool_name, decision);
                            }
                            Err(err) => {
                                eprintln!("[Workport] Could not resolve `{}`: {err}", current.tool_name);
                            }
                        }
                        active_tool = advance_next_tool(&mut pending_tools);
                        continue;
                    }
                }

                // Otherwise handle interactive management commands.
                if handle_interactive_command(&ctx, &line).await {
                    break;
                }

                if let Some(ref current) = active_tool {
                    print_tool_prompt(current);
                }
            }
        }
    }

    // Graceful shutdown: reject pending approvals, stop active commands and background processes.
    let rejected = ctx.approval_queue.reject_all_pending();
    if rejected > 0 {
        info!("Rejected {rejected} pending tool approval request(s) on shutdown");
    }
    ctx.process_manager.kill_all_active_commands().await;
    let stopped_bg = ctx.process_manager.stop_all_processes().await;
    if stopped_bg > 0 {
        info!("Stopped {stopped_bg} managed background process(es)");
    }
    server_handle.shutdown();
    info!("Workport MCP server stopped.");

    Ok(())
}

fn advance_next_tool(queue: &mut VecDeque<PendingToolApproval>) -> Option<PendingToolApproval> {
    let now = Utc::now();
    while let Some(next) = queue.pop_front() {
        if next.expires_at > now {
            print_tool_pending(&next);
            print_tool_prompt(&next);
            return Some(next);
        }
    }
    None
}

fn parse_approval_input(input: &str, req: &PendingToolApproval) -> Option<ApprovalDecision> {
    match input.trim().to_ascii_lowercase().as_str() {
        "a" | "allow" | "once" | "y" | "yes" => Some(ApprovalDecision::AllowOnce),
        "s" | "session" => {
            if req.allow_session_grant {
                Some(ApprovalDecision::AllowSession)
            } else {
                eprintln!("[Workport] Session grant is disabled for this protected action; use [a] Allow once or [r] Reject.");
                None
            }
        }
        "p" | "permanent" => {
            if req.allow_permanent_grant {
                Some(ApprovalDecision::AllowPermanent)
            } else {
                eprintln!("[Workport] Permanent grant is disabled for this action; use [a] Allow once or [r] Reject.");
                None
            }
        }
        "r" | "reject" | "d" | "deny" | "n" | "no" => Some(ApprovalDecision::Reject),
        _ => None,
    }
}

/// Returns `true` if the user requested to quit.
async fn handle_interactive_command(ctx: &CliContext, line: &str) -> bool {
    let parts: Vec<&str> = line.split_whitespace().collect();
    match parts.as_slice() {
        ["quit"] | ["exit"] | ["q"] => {
            eprintln!("[Workport] Shutting down...");
            return true;
        }
        ["help"] | ["?"] => {
            eprintln!("Interactive commands:");
            eprintln!("  status                 Show server status and counters");
            eprintln!("  mode rule | mode auto  Switch security mode for this session");
            eprintln!("  kill                   Activate Kill Switch (block all calls & kill active commands)");
            eprintln!("  unlock                 Deactivate Kill Switch");
            eprintln!("  procs                  List managed background processes");
            eprintln!("  deny-oauth [id]        Reject a pending OAuth pairing request");
            eprintln!("  quit                   Gracefully stop the server");
        }
        ["status"] => {
            let cfg = ctx.config_snapshot();
            let pending_oauth = ctx.auth.list_pending_oauth_approvals().len();
            let pending_tools = ctx.approval_queue.list_pending().len();
            let running_procs = ctx
                .process_manager
                .list_processes()
                .into_iter()
                .filter(|p| p.running)
                .count();
            eprintln!(
                "[Workport] mode={} kill_switch={} oauth_pairing={} endpoint={} pending_oauth={} pending_tools={} running_procs={}",
                format_security_mode(cfg.security_mode),
                cfg.kill_switch_active,
                cfg.oauth_pairing_enabled,
                mcp_endpoint_url(&cfg),
                pending_oauth,
                pending_tools,
                running_procs
            );
        }
        ["mode", "rule"] | ["mode", "rule-based"] => {
            ctx.config.write().expect("config lock poisoned").security_mode =
                SecurityMode::RuleBased;
            eprintln!("[Workport] Security mode switched to rule-based (in-memory for this run).");
        }
        ["mode", "auto"] | ["mode", "auto-approve"] => {
            ctx.config.write().expect("config lock poisoned").security_mode =
                SecurityMode::AutoApprove;
            eprintln!("[Workport] Security mode switched to auto-approve (in-memory for this run).");
        }
        ["kill"] => {
            ctx.config.write().expect("config lock poisoned").kill_switch_active = true;
            let rejected = ctx.approval_queue.reject_all_pending();
            ctx.process_manager.kill_all_active_commands().await;
            eprintln!(
                "[Workport] KILL SWITCH ACTIVATED (rejected {rejected} pending approvals, terminated active commands)."
            );
        }
        ["unlock"] => {
            ctx.config.write().expect("config lock poisoned").kill_switch_active = false;
            eprintln!("[Workport] Kill Switch deactivated.");
        }
        ["procs"] => {
            let procs = ctx.process_manager.list_processes();
            if procs.is_empty() {
                eprintln!("[Workport] No managed background processes.");
            } else {
                for p in procs {
                    eprintln!(
                        "  {} | running={} | pid={:?} | exit={:?} | {} ({})",
                        p.process_id,
                        p.running,
                        p.pid,
                        p.exit_code,
                        if p.label.is_empty() { "-" } else { p.label.as_str() },
                        p.command
                    );
                }
            }
        }
        ["deny-oauth"] => {
            let pending = ctx.auth.list_pending_oauth_approvals();
            if let Some(first) = pending.first() {
                match ctx.auth.reject_oauth_by_desktop(&first.approval_id) {
                    Ok(()) => eprintln!(
                        "[Workport] Rejected OAuth request {} ({}).",
                        first.approval_id, first.client_name
                    ),
                    Err(e) => eprintln!("[Workport] Failed to reject OAuth request: {e}"),
                }
            } else {
                eprintln!("[Workport] No pending OAuth pairing requests.");
            }
        }
        ["deny-oauth", id] => match ctx.auth.reject_oauth_by_desktop(id) {
            Ok(()) => eprintln!("[Workport] Rejected OAuth request {id}."),
            Err(e) => eprintln!("[Workport] Failed to reject OAuth request {id}: {e}"),
        },
        _ => {
            eprintln!("[Workport] Unknown command `{line}`. Type `help` for available commands.");
        }
    }
    false
}

fn print_startup_banner(
    ctx: &CliContext,
    cfg: &workport_core::AppConfig,
    bound_addr: std::net::SocketAddr,
    interactive: bool,
) {
    eprintln!("============================================================");
    eprintln!("  Workport CLI v{} — MCP Streamable HTTP Server", env!("CARGO_PKG_VERSION"));
    eprintln!("============================================================");
    eprintln!("  Listen Address : http://{bound_addr}");
    eprintln!("  MCP Endpoint   : {}", mcp_endpoint_url(cfg));
    eprintln!("  Data Directory : {}", ctx.paths.root.display());
    eprintln!("  Security Mode  : {}", format_security_mode(cfg.security_mode));
    eprintln!("  OAuth Pairing  : {}", if cfg.oauth_pairing_enabled { "enabled" } else { "paused" });
    eprintln!("  Interactive    : {}", if interactive { "yes (type `help` for commands)" } else { "no (headless)" });
    if cfg.allowed_paths.is_empty() {
        eprintln!("  Allowed Paths  : (none — add with `workport config path add <dir>` or `--allow <dir>`)");
    } else {
        eprintln!("  Allowed Paths  :");
        for p in &cfg.allowed_paths {
            eprintln!("    - {p}");
        }
    }
    if cfg.kill_switch_active {
        eprintln!("  WARNING        : Kill Switch is ACTIVE — all remote tool calls will be blocked!");
    }
    eprintln!("============================================================");
}

fn print_oauth_pending(pending: &PendingOAuthApproval, interactive: bool) {
    let ttl = (pending.expires_at - Utc::now()).num_seconds().max(0);
    eprintln!("\n+---------------- OAuth 2.1 Pairing Request ----------------+");
    eprintln!("| Client       : {}", pending.client_name);
    eprintln!("| Redirect URI : {}", pending.redirect_uri);
    eprintln!("| Scopes       : {}", pending.requested_scopes.join(", "));
    eprintln!("| Approval ID  : {}", pending.approval_id);
    eprintln!("| Pairing Code : >>> {} <<<  (expires in {}s)", pending.pairing_code, ttl);
    eprintln!("+-----------------------------------------------------------+");
    if interactive {
        eprintln!("Enter the 6-digit Pairing Code in your browser to approve, or type `deny-oauth` to reject.");
    } else {
        eprintln!("Enter the 6-digit Pairing Code above in your browser to approve.");
    }
}

fn print_tool_pending(pending: &PendingToolApproval) {
    let ttl = (pending.expires_at - Utc::now()).num_seconds().max(0);
    eprintln!("\n+------------------ Tool Approval Request ------------------+");
    eprintln!("| Tool    : {}", pending.tool_name);
    eprintln!("| Actor   : {}:{}", pending.actor_type, pending.actor_id);
    eprintln!("| Summary : {}", pending.summary);
    eprintln!("| Reason  : {}", pending.reason);
    eprintln!("| Args    : {}", pending.sanitized_args);
    eprintln!("| Expires : in {}s", ttl);
    eprintln!("+-----------------------------------------------------------+");
}

fn print_tool_prompt(pending: &PendingToolApproval) {
    let mut opts = vec!["[a] Allow once"];
    if pending.allow_session_grant {
        opts.push("[s] Allow session");
    }
    if pending.allow_permanent_grant {
        opts.push("[p] Allow permanent");
    }
    opts.push("[r] Reject");
    eprint!("Approve `{}`? {} > ", pending.tool_name, opts.join(" / "));
    let _ = io::stderr().flush();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
