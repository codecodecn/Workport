use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use workport_core::{AppConfig, RulesConfig, SecurityMode, memory};

use crate::cli::{
    AuditArgs, ConfigCommands, ConfigSetArgs, MemoryCommands, OauthCommands, PathCommands,
    RulesCommands, SystemdArgs, TokenCommands,
};
use crate::state::{
    CliContext, clean_public_base_url, format_security_mode, mcp_endpoint_url,
    normalize_allowed_path, parse_scopes, validate_listen_host, validate_listen_port,
};

fn prompt_line<R: BufRead, W: Write>(reader: &mut R, out: &mut W, prompt: &str) -> Result<String> {
    write!(out, "{prompt}")?;
    out.flush()?;
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        bail!("Input aborted (EOF)");
    }
    Ok(line.trim().to_string())
}

fn prompt_yes_no<R: BufRead, W: Write>(
    reader: &mut R,
    out: &mut W,
    label: &str,
    default: bool,
) -> Result<bool> {
    let hint = if default { "Y/n" } else { "y/N" };
    loop {
        let raw = prompt_line(reader, out, &format!("{label} [{hint}]: "))?;
        if raw.is_empty() {
            return Ok(default);
        }
        match raw.to_ascii_lowercase().as_str() {
            "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => writeln!(out, "  Please enter y or n.")?,
        }
    }
}

/// Interactive configuration wizard (`workport config`).
pub fn handle_config_wizard(config_path: Option<&Path>) -> Result<()> {
    let (paths, storage) = CliContext::open_storage_only(config_path)?;
    let existed = paths.config_file.exists();

    let mut cfg = if existed {
        match storage.load_or_init_config() {
            Ok(existing) => existing,
            Err(err) => {
                eprintln!(
                    "Warning: existing config at {} could not be loaded ({err}); starting from defaults.",
                    paths.config_file.display()
                );
                AppConfig::default()
            }
        }
    } else {
        AppConfig::default()
    };

    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    writeln!(out, "============================================================")?;
    writeln!(out, "  Workport Interactive Configuration Wizard")?;
    writeln!(out, "============================================================")?;
    writeln!(
        out,
        "  Config file: {} ({})",
        paths.config_file.display(),
        if existed { "updating existing" } else { "creating new" }
    )?;
    writeln!(out, "  Press Enter to keep the default value shown in [brackets].")?;
    writeln!(out)?;

    // 1. Allowed workspace paths
    loop {
        let current_display = if cfg.allowed_paths.is_empty() {
            "none".to_string()
        } else {
            cfg.allowed_paths.join(", ")
        };
        let raw = prompt_line(
            &mut reader,
            &mut out,
            &format!(
                "1. Allowed workspace paths (comma-separated, '-' to clear) [{current_display}]: "
            ),
        )?;
        if raw.is_empty() {
            break;
        }
        if raw == "-" {
            cfg.allowed_paths.clear();
            break;
        }
        let mut parsed = Vec::new();
        let mut valid = true;
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            match normalize_allowed_path(trimmed) {
                Ok(p) => {
                    if !parsed.iter().any(|x| x == &p) {
                        parsed.push(p);
                    }
                }
                Err(e) => {
                    writeln!(out, "  Invalid path '{trimmed}': {e}")?;
                    valid = false;
                    break;
                }
            }
        }
        if valid {
            cfg.allowed_paths = parsed;
            break;
        }
    }

    // 2. Default working directory
    if !cfg.allowed_paths.is_empty() {
        let default_cwd = cfg
            .default_working_dir
            .clone()
            .filter(|d| cfg.allowed_paths.iter().any(|p| p == d))
            .unwrap_or_else(|| cfg.allowed_paths[0].clone());
        loop {
            let raw = prompt_line(
                &mut reader,
                &mut out,
                &format!("2. Default working directory [{default_cwd}]: "),
            )?;
            if raw.is_empty() {
                cfg.default_working_dir = Some(default_cwd);
                break;
            }
            match normalize_allowed_path(&raw) {
                Ok(p) => {
                    cfg.default_working_dir = Some(p);
                    break;
                }
                Err(e) => writeln!(out, "  Invalid path: {e}")?,
            }
        }
    } else {
        cfg.default_working_dir = None;
    }

    // 3. Listen host
    loop {
        let raw = prompt_line(
            &mut reader,
            &mut out,
            &format!(
                "3. Listen host IP (e.g. 127.0.0.1, 0.0.0.0, Tailscale IP) [{}]: ",
                cfg.listen_host
            ),
        )?;
        if raw.is_empty() {
            break;
        }
        match validate_listen_host(&raw) {
            Ok(host) => {
                cfg.listen_host = host;
                break;
            }
            Err(e) => writeln!(out, "  {e}")?,
        }
    }

    // 4. Listen port
    loop {
        let raw = prompt_line(
            &mut reader,
            &mut out,
            &format!("4. Listen port (>= 1024) [{}]: ", cfg.listen_port),
        )?;
        if raw.is_empty() {
            break;
        }
        match raw.parse::<u16>().ok().and_then(|p| validate_listen_port(p).ok()) {
            Some(port) => {
                cfg.listen_port = port;
                break;
            }
            None => writeln!(out, "  Invalid port: must be an integer between 1024 and 65535.")?,
        }
    }

    // 5. Public Base URL
    loop {
        let current = cfg.public_base_url.as_deref().unwrap_or("none");
        let raw = prompt_line(
            &mut reader,
            &mut out,
            &format!(
                "5. Public Base URL (optional, e.g. https://dev.example.com, '-' to clear) [{current}]: "
            ),
        )?;
        if raw.is_empty() {
            break;
        }
        if raw == "-" || raw.eq_ignore_ascii_case("none") {
            cfg.public_base_url = None;
            cfg.trust_forwarded_host = false;
            break;
        }
        match clean_public_base_url(&raw) {
            Ok(url) => {
                cfg.public_base_url = Some(url);
                break;
            }
            Err(e) => writeln!(out, "  {e}")?,
        }
    }

    // 6. Trust X-Forwarded-Host (only relevant when behind a reverse proxy / public URL)
    if cfg.public_base_url.is_some() {
        cfg.trust_forwarded_host = prompt_yes_no(
            &mut reader,
            &mut out,
            "6. Trust X-Forwarded-Host header from reverse proxy?",
            cfg.trust_forwarded_host,
        )?;
    }

    // 7. Security mode
    loop {
        let default_choice = match cfg.security_mode {
            SecurityMode::RuleBased => "1",
            SecurityMode::AutoApprove => "2",
        };
        let raw = prompt_line(
            &mut reader,
            &mut out,
            &format!(
                "7. Security mode (1 = rule-based [ask before writes/exec], 2 = auto-approve) [{default_choice}]: "
            ),
        )?;
        let choice = if raw.is_empty() { default_choice } else { raw.as_str() };
        match choice.to_ascii_lowercase().as_str() {
            "1" | "rule" | "rule-based" | "rule_based" => {
                cfg.security_mode = SecurityMode::RuleBased;
                break;
            }
            "2" | "auto" | "auto-approve" | "auto_approve" => {
                cfg.security_mode = SecurityMode::AutoApprove;
                break;
            }
            _ => writeln!(out, "  Please enter 1 (rule-based) or 2 (auto-approve).")?,
        }
    }

    // 8. OAuth pairing enabled
    cfg.oauth_pairing_enabled = prompt_yes_no(
        &mut reader,
        &mut out,
        "8. Allow new OAuth 2.1 client pairing requests?",
        cfg.oauth_pairing_enabled,
    )?;

    // Summary & confirmation
    writeln!(out)?;
    writeln!(out, "Configuration summary:")?;
    writeln!(out, "  Config File      : {}", paths.config_file.display())?;
    writeln!(out, "  Listen Address   : {}:{}", cfg.listen_host, cfg.listen_port)?;
    writeln!(
        out,
        "  Public Base URL  : {}",
        cfg.public_base_url.as_deref().unwrap_or("(unset)")
    )?;
    writeln!(out, "  Trust X-Fwd-Host : {}", cfg.trust_forwarded_host)?;
    writeln!(out, "  MCP Endpoint     : {}", mcp_endpoint_url(&cfg))?;
    writeln!(out, "  Security Mode    : {}", format_security_mode(cfg.security_mode))?;
    writeln!(out, "  OAuth Pairing    : {}", cfg.oauth_pairing_enabled)?;
    writeln!(
        out,
        "  Allowed Paths    : {}",
        if cfg.allowed_paths.is_empty() {
            "(none)".to_string()
        } else {
            cfg.allowed_paths.join(", ")
        }
    )?;
    writeln!(out)?;

    let confirmed = prompt_yes_no(&mut reader, &mut out, "Save configuration?", true)?;
    if !confirmed {
        writeln!(out, "Cancelled. No changes were written.")?;
        return Ok(());
    }

    storage
        .save_config(&cfg)
        .context("Failed to sign and save config file")?;
    if !paths.rules_file.exists() {
        storage
            .save_rules(&RulesConfig::default())
            .context("Failed to initialize default rules.json")?;
    }

    writeln!(out, "Saved signed configuration to {}.", paths.config_file.display())?;
    writeln!(out)?;
    if let Some(custom) = config_path {
        writeln!(out, "Start the server with:")?;
        writeln!(out, "  workport serve -c {}", custom.display())?;
    } else {
        writeln!(out, "Start the server with:")?;
        writeln!(out, "  workport serve")?;
    }
    Ok(())
}

pub fn handle_config(data_dir: Option<&Path>, command: ConfigCommands) -> Result<()> {
    let ctx = CliContext::open(data_dir)?;
    match command {
        ConfigCommands::Show { json } => {
            let cfg = ctx.config_snapshot();
            if json {
                let output = serde_json::json!({
                    "config_file": ctx.paths.config_file.display().to_string(),
                    "data_dir": ctx.paths.root.display().to_string(),
                    "mcp_endpoint": mcp_endpoint_url(&cfg),
                    "config": cfg,
                });
                println!("{}", serde_json::to_string_pretty(&output)?);
            } else {
                println!("Config File        : {}", ctx.paths.config_file.display());
                println!("Data Directory     : {}", ctx.paths.root.display());
                println!("Listen Address     : {}:{}", cfg.listen_host, cfg.listen_port);
                println!(
                    "Public Base URL    : {}",
                    cfg.public_base_url.as_deref().unwrap_or("(unset)")
                );
                println!("Trust X-Fwd-Host   : {}", cfg.trust_forwarded_host);
                println!("MCP Endpoint       : {}", mcp_endpoint_url(&cfg));
                println!("Security Mode      : {}", format_security_mode(cfg.security_mode));
                println!("Kill Switch        : {}", cfg.kill_switch_active);
                println!("OAuth Pairing      : {}", cfg.oauth_pairing_enabled);
                println!(
                    "Default Workdir    : {}",
                    cfg.default_working_dir.as_deref().unwrap_or("(unset)")
                );
                println!("Approval Timeout   : {}s", cfg.approval_timeout_secs);
                println!("Max Bg Processes   : {}", cfg.max_background_processes);
                if cfg.allowed_paths.is_empty() {
                    println!("Allowed Paths      : (none)");
                } else {
                    println!("Allowed Paths      :");
                    for p in &cfg.allowed_paths {
                        println!("  - {p}");
                    }
                }
            }
            Ok(())
        }
        ConfigCommands::Set(args) => handle_config_set(&ctx, args),
        ConfigCommands::Path { command } => handle_config_path(&ctx, command),
    }
}

fn handle_config_set(ctx: &CliContext, args: ConfigSetArgs) -> Result<()> {
    let mut cfg = ctx.config_snapshot();
    let mut changed = false;

    if let Some(ref host) = args.host {
        cfg.listen_host = validate_listen_host(host)?;
        changed = true;
    }
    if let Some(port) = args.port {
        cfg.listen_port = validate_listen_port(port)?;
        changed = true;
    }
    if let Some(ref public_url) = args.public_base_url {
        cfg.public_base_url = Some(clean_public_base_url(public_url)?);
        changed = true;
    } else if args.clear_public_base_url {
        cfg.public_base_url = None;
        changed = true;
    }
    if let Some(trust) = args.trust_forwarded_host {
        cfg.trust_forwarded_host = trust;
        changed = true;
    }
    if let Some(mode) = args.mode {
        cfg.security_mode = mode.into();
        changed = true;
    }
    if let Some(pairing) = args.oauth_pairing {
        cfg.oauth_pairing_enabled = pairing.into();
        changed = true;
    }
    if let Some(kill) = args.kill_switch {
        cfg.kill_switch_active = kill.into();
        changed = true;
    }
    if let Some(ref cwd) = args.default_cwd {
        cfg.default_working_dir = Some(normalize_allowed_path(cwd)?);
        changed = true;
    } else if args.clear_default_cwd {
        cfg.default_working_dir = None;
        changed = true;
    }
    if let Some(timeout) = args.approval_timeout_secs {
        if !(10..=600).contains(&timeout) {
            bail!("approval_timeout_secs must be between 10 and 600");
        }
        cfg.approval_timeout_secs = timeout;
        changed = true;
    }
    if let Some(max_procs) = args.max_background_processes {
        if !(1..=100).contains(&max_procs) {
            bail!("max_background_processes must be between 1 and 100");
        }
        cfg.max_background_processes = max_procs;
        changed = true;
    }

    if !changed {
        bail!("No configuration fields specified; run `workport config set --help` for options");
    }

    ctx.save_config(&cfg)?;
    println!("Configuration updated (signed and saved to {}).", ctx.paths.config_file.display());
    Ok(())
}

fn handle_config_path(ctx: &CliContext, command: PathCommands) -> Result<()> {
    let mut cfg = ctx.config_snapshot();
    match command {
        PathCommands::List { json } => {
            if json {
                println!("{}", serde_json::to_string_pretty(&cfg.allowed_paths)?);
            } else if cfg.allowed_paths.is_empty() {
                println!("(no allowed paths configured)");
            } else {
                for p in &cfg.allowed_paths {
                    println!("{p}");
                }
            }
            Ok(())
        }
        PathCommands::Add { paths } => {
            let mut added = 0usize;
            for raw in paths {
                let normalized = normalize_allowed_path(&raw)?;
                if !cfg.allowed_paths.iter().any(|p| p == &normalized) {
                    cfg.allowed_paths.push(normalized.clone());
                    println!("Added: {normalized}");
                    added += 1;
                } else {
                    println!("Already allowed: {normalized}");
                }
            }
            if cfg.default_working_dir.is_none() {
                cfg.default_working_dir = cfg.allowed_paths.first().cloned();
            }
            if added > 0 {
                ctx.save_config(&cfg)?;
            }
            Ok(())
        }
        PathCommands::Remove { paths } => {
            let mut removed = 0usize;
            for raw in paths {
                let normalized = normalize_allowed_path(&raw).unwrap_or_else(|_| raw.clone());
                let before = cfg.allowed_paths.len();
                cfg.allowed_paths
                    .retain(|p| p != &raw && p != &normalized);
                let diff = before - cfg.allowed_paths.len();
                if diff > 0 {
                    println!("Removed: {normalized}");
                    removed += diff;
                } else {
                    println!("Not found: {raw}");
                }
            }
            if removed > 0 {
                ctx.save_config(&cfg)?;
            }
            Ok(())
        }
    }
}

pub fn handle_token(data_dir: Option<&Path>, command: TokenCommands) -> Result<()> {
    let ctx = CliContext::open(data_dir)?;
    match command {
        TokenCommands::Create {
            name,
            scopes,
            all_scopes,
            json,
        } => {
            let resolved_scopes = parse_scopes(&scopes, all_scopes)?;
            let created = ctx
                .auth
                .create_bearer_token(&name, resolved_scopes)
                .context("Failed to create Bearer token")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&created)?);
            } else {
                let cfg = ctx.config_snapshot();
                println!("Bearer token created (save this now; it will NOT be shown again):");
                println!("  ID     : {}", created.record.id);
                println!("  Name   : {}", created.record.name);
                println!("  Scopes : {}", created.record.scopes.join(", "));
                println!("  Token  : {}", created.raw_token);
                println!();
                println!("Example header:");
                println!("  Authorization: Bearer {}", created.raw_token);
                println!("  MCP Endpoint: {}", mcp_endpoint_url(&cfg));
            }
            Ok(())
        }
        TokenCommands::List { json } => {
            let tokens = ctx
                .auth
                .list_bearer_tokens()
                .context("Failed to list Bearer tokens")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&tokens)?);
            } else if tokens.is_empty() {
                println!("(no Bearer tokens)");
            } else {
                for t in tokens {
                    println!(
                        "{} | name={} | prefix={}... | scopes=[{}] | created={} | last_used={}",
                        t.id,
                        t.name,
                        t.token_prefix,
                        t.scopes.join(","),
                        t.created_at,
                        t.last_used_at
                            .map(|dt| dt.to_rfc3339())
                            .unwrap_or_else(|| "-".to_string())
                    );
                }
            }
            Ok(())
        }
        TokenCommands::Revoke { id } => {
            let revoked = ctx
                .auth
                .revoke_bearer_token(&id)
                .context("Failed to revoke Bearer token")?;
            if revoked {
                println!("Revoked Bearer token: {id}");
            } else {
                bail!("Bearer token not found: {id}");
            }
            Ok(())
        }
    }
}

pub fn handle_oauth(data_dir: Option<&Path>, command: OauthCommands) -> Result<()> {
    let ctx = CliContext::open(data_dir)?;
    match command {
        OauthCommands::List { json } => {
            let clients = ctx
                .auth
                .list_oauth_clients()
                .context("Failed to list OAuth clients")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&clients)?);
            } else if clients.is_empty() {
                println!("(no paired OAuth clients)");
            } else {
                for c in clients {
                    println!(
                        "{} | name={} | redirects=[{}] | created={} | last_used={}",
                        c.client_id,
                        c.client_name,
                        c.redirect_uris.join(","),
                        c.created_at,
                        c.last_used_at
                            .map(|dt| dt.to_rfc3339())
                            .unwrap_or_else(|| "-".to_string())
                    );
                }
            }
            Ok(())
        }
        OauthCommands::Revoke { client_id } => {
            let revoked = ctx
                .auth
                .revoke_oauth_client(&client_id)
                .context("Failed to revoke OAuth client")?;
            if revoked {
                println!("Revoked OAuth client and its tokens: {client_id}");
            } else {
                bail!("OAuth client not found: {client_id}");
            }
            Ok(())
        }
        OauthCommands::Pairing { state } => {
            let enabled: bool = state.into();
            let mut cfg = ctx.config_snapshot();
            cfg.oauth_pairing_enabled = enabled;
            ctx.save_config(&cfg)?;
            println!(
                "New OAuth pairing requests: {}",
                if enabled { "enabled" } else { "paused" }
            );
            Ok(())
        }
    }
}

pub fn handle_rules(data_dir: Option<&Path>, command: RulesCommands) -> Result<()> {
    match command {
        RulesCommands::Reset => {
            let (paths, storage) = CliContext::open_storage_only(data_dir)?;
            let defaults = RulesConfig::default();
            storage
                .save_rules(&defaults)
                .context("Failed to reset rules.json")?;
            println!("Reset rules.json to defaults at {}.", paths.rules_file.display());
            Ok(())
        }
        RulesCommands::Show { json } => {
            let ctx = CliContext::open(data_dir)?;
            let rules = ctx.rules_snapshot();
            if json {
                println!("{}", serde_json::to_string_pretty(&rules)?);
            } else {
                println!("Permission Rules ({}):", rules.rules.len());
                for r in &rules.rules {
                    println!(
                        "  [{}] {} | tool={} | action={:?} | {}",
                        if r.enabled { "on" } else { "off" },
                        r.id,
                        r.tool,
                        r.action,
                        r.description
                    );
                }
                println!(
                    "\nSensitive Blacklist ({}): {}",
                    rules.sensitive_path_blacklist.len(),
                    rules.sensitive_path_blacklist.join(", ")
                );
                println!(
                    "Protected Write Paths ({}): {}",
                    rules.protected_write_paths.len(),
                    rules.protected_write_paths.join(", ")
                );
                println!(
                    "Dangerous Command Patterns ({}): {}",
                    rules.dangerous_command_patterns.len(),
                    rules.dangerous_command_patterns.join(", ")
                );
            }
            Ok(())
        }
        RulesCommands::Export { file } => {
            let ctx = CliContext::open(data_dir)?;
            let rules = ctx.rules_snapshot();
            let serialized = serde_json::to_string_pretty(&rules)?;
            if file.as_os_str() == "-" {
                println!("{serialized}");
            } else {
                fs::write(&file, format!("{serialized}\n"))
                    .with_context(|| format!("Failed to write {}", file.display()))?;
                println!("Exported rules to {}.", file.display());
            }
            Ok(())
        }
        RulesCommands::Import { file } => {
            let raw = fs::read_to_string(&file)
                .with_context(|| format!("Failed to read {}", file.display()))?;
            let parsed: RulesConfig = serde_json::from_str(&raw)
                .with_context(|| format!("Invalid RulesConfig JSON in {}", file.display()))?;
            let (paths, storage) = CliContext::open_storage_only(data_dir)?;
            storage
                .save_rules(&parsed)
                .context("Failed to sign and save imported rules.json")?;
            println!(
                "Imported and signed {} rule(s) into {}.",
                parsed.rules.len(),
                paths.rules_file.display()
            );
            Ok(())
        }
    }
}

pub fn handle_memory(data_dir: Option<&Path>, command: MemoryCommands) -> Result<()> {
    let ctx = CliContext::open(data_dir)?;
    let mem_dir = &ctx.paths.memory_dir;
    match command {
        MemoryCommands::List { tag, json } => {
            let items = memory::list_memories(mem_dir, tag.as_deref());
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if items.is_empty() {
                println!("(no memory entries)");
            } else {
                for m in items {
                    println!(
                        "{} | title={} | tags=[{}] | source={} | updated={}",
                        m.name,
                        m.title,
                        m.tags.join(","),
                        m.source,
                        m.updated_at
                    );
                }
            }
            Ok(())
        }
        MemoryCommands::Read { name, json } => {
            let doc = memory::read_memory(mem_dir, &name)
                .map_err(|e| anyhow::anyhow!("Failed to read memory '{name}': {e}"))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&doc)?);
            } else {
                println!("# {} ({})", doc.meta.title, doc.meta.name);
                if !doc.meta.tags.is_empty() {
                    println!("Tags: {}", doc.meta.tags.join(", "));
                }
                println!("Source: {} | Updated: {}", doc.meta.source, doc.meta.updated_at);
                println!("\n{}", doc.content);
            }
            Ok(())
        }
        MemoryCommands::Write {
            name,
            title,
            content,
            file,
            tags,
        } => {
            let body = match (content, file) {
                (Some(text), None) => text,
                (None, Some(path)) => fs::read_to_string(&path)
                    .with_context(|| format!("Failed to read {}", path.display()))?,
                (None, None) => bail!("Provide either --content <TEXT> or --file <PATH>"),
                (Some(_), Some(_)) => unreachable!("clap enforces conflicts_with"),
            };
            let parsed_tags: Vec<String> = tags
                .iter()
                .flat_map(|t| t.split(','))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let doc = memory::write_memory(mem_dir, &name, &title, &body, &parsed_tags, "user")
                .map_err(|e| anyhow::anyhow!("Failed to write memory '{name}': {e}"))?;
            println!("Saved memory '{}' ({}).", doc.meta.name, doc.meta.title);
            Ok(())
        }
        MemoryCommands::Delete { name } => {
            memory::delete_memory(mem_dir, &name)
                .map_err(|e| anyhow::anyhow!("Failed to delete memory '{name}': {e}"))?;
            println!("Deleted memory '{name}'.");
            Ok(())
        }
    }
}

pub fn handle_audit(data_dir: Option<&Path>, args: AuditArgs) -> Result<()> {
    let ctx = CliContext::open(data_dir)?;
    let limit = args.limit.clamp(1, 500);
    let logs = ctx
        .db
        .list_audit_logs_page(limit, args.before_id)
        .context("Failed to read audit logs")?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&logs)?);
    } else if logs.is_empty() {
        println!("(no audit logs)");
    } else {
        for entry in logs {
            let duration = entry
                .duration_ms
                .map(|ms| format!("{ms}ms"))
                .unwrap_or_else(|| "-".to_string());
            let detail = entry
                .error_summary
                .as_deref()
                .unwrap_or(entry.sanitized_args.as_str());
            println!(
                "#{} | {} | {}:{} | {} | {} | {} | {} | {}",
                entry.id,
                entry.timestamp.to_rfc3339(),
                entry.actor_type,
                entry.actor_id,
                entry.tool_name,
                entry.decision,
                entry.status,
                duration,
                detail
            );
        }
    }
    Ok(())
}

pub fn handle_systemd(config_path: Option<&Path>, args: SystemdArgs) -> Result<()> {
    let mut exec = format!("{} serve --non-interactive", args.binary);
    if let Some(cfg_path) = config_path {
        exec.push_str(&format!(" -c {}", cfg_path.display()));
    }

    if args.system {
        let user = args.user.as_deref().unwrap_or("workport");
        println!(
            r#"[Unit]
Description=Workport MCP Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User={user}
ExecStart={exec}
Restart=on-failure
RestartSec=3
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target"#
        );
    } else {
        println!(
            r#"[Unit]
Description=Workport MCP Server (User Service)
After=network-online.target

[Service]
Type=simple
ExecStart={exec}
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target"#
        );
    }
    Ok(())
}
