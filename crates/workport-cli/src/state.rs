use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, bail};
use workport_core::{
    ALL_SCOPES, AppConfig, AuthManager, Database, FileSecretProvider, ProcessManager, RulesConfig,
    SecretProvider, SecurityMode, ToolApprovalQueue, WorkportPaths, WorkportStorage,
};

/// Shared runtime state for CLI commands and the MCP server.
pub struct CliContext {
    pub paths: WorkportPaths,
    pub storage: WorkportStorage,
    pub db: Arc<Database>,
    pub config: Arc<RwLock<AppConfig>>,
    pub rules: Arc<RwLock<RulesConfig>>,
    pub auth: Arc<AuthManager>,
    pub process_manager: Arc<ProcessManager>,
    pub approval_queue: Arc<ToolApprovalQueue>,
}

impl CliContext {
    /// Resolve Workport paths from `-c/--config` (`WORKPORT_CONFIG`) or default `~/.workport/config.json`.
    ///
    /// If the provided path points to an existing directory, `<dir>/config.json` is used.
    /// Otherwise, the path is used as the config file and its parent directory holds `master.key`,
    /// `rules.json`, `workport.db`, and `memory/`.
    pub fn resolve_paths(config_path: Option<&Path>) -> Result<WorkportPaths> {
        match config_path {
            Some(path) => {
                let expanded = expand_tilde_path(path)?;
                let abs = if expanded.is_absolute() {
                    expanded
                } else {
                    std::env::current_dir()
                        .context("Failed to resolve current working directory")?
                        .join(expanded)
                };
                if abs.is_dir() {
                    Ok(WorkportPaths::from_root(abs))
                } else {
                    let parent = abs.parent().with_context(|| {
                        format!("Invalid config file path: {}", abs.display())
                    })?;
                    let mut paths = WorkportPaths::from_root(parent.to_path_buf());
                    paths.config_file = abs;
                    Ok(paths)
                }
            }
            None => WorkportPaths::default_home().context("Failed to locate home directory"),
        }
    }

    /// Open storage, SQLite database, and load HMAC-verified config & rules.
    pub fn open(config_path: Option<&Path>) -> Result<Self> {
        let paths = Self::resolve_paths(config_path)?;
        paths
            .ensure_dirs()
            .with_context(|| format!("Failed to initialize data directory {}", paths.root.display()))?;

        let file_provider = Arc::new(FileSecretProvider::new(&paths.master_key_file));
        let legacy_dev_key = paths.root.join("dev-hmac.key");
        let hmac_key = file_provider
            .load_or_migrate_hmac_key(Some(&legacy_dev_key), false, || Ok(None))
            .with_context(|| {
                format!(
                    "Failed to load or initialize master HMAC key at {}",
                    paths.master_key_file.display()
                )
            })?;

        let provider: Arc<dyn SecretProvider> = file_provider;
        let storage = WorkportStorage::new(paths.clone(), provider)
            .context("Failed to initialize Workport storage")?;
        let db = Arc::new(
            Database::open(&paths.db_file)
                .with_context(|| format!("Failed to open database {}", paths.db_file.display()))?,
        );

        let config_val = storage.load_or_init_config().with_context(|| {
            format!(
                "Failed to load config at {} (if tampered or key changed, verify master.key)",
                paths.config_file.display()
            )
        })?;
        let rules_val = storage.load_or_init_rules().with_context(|| {
            format!(
                "Failed to load rules.json at {} (run `workport rules reset` to restore defaults)",
                paths.rules_file.display()
            )
        })?;

        let config = Arc::new(RwLock::new(config_val));
        let rules = Arc::new(RwLock::new(rules_val));
        let auth = Arc::new(AuthManager::new(db.clone(), hmac_key, config.clone()));
        let process_manager = Arc::new(ProcessManager::new());
        let approval_queue = Arc::new(ToolApprovalQueue::new());

        Ok(Self {
            paths,
            storage,
            db,
            config,
            rules,
            auth,
            process_manager,
            approval_queue,
        })
    }

    /// Open storage only (used by `rules reset` / `config` wizard when files may not exist yet).
    pub fn open_storage_only(config_path: Option<&Path>) -> Result<(WorkportPaths, WorkportStorage)> {
        let paths = Self::resolve_paths(config_path)?;
        paths.ensure_dirs()?;
        let file_provider = Arc::new(FileSecretProvider::new(&paths.master_key_file));
        let legacy_dev_key = paths.root.join("dev-hmac.key");
        let _ = file_provider.load_or_migrate_hmac_key(Some(&legacy_dev_key), false, || Ok(None))?;
        let storage = WorkportStorage::new(paths.clone(), file_provider)?;
        Ok((paths, storage))
    }

    pub fn config_snapshot(&self) -> AppConfig {
        self.config.read().expect("config lock poisoned").clone()
    }

    pub fn save_config(&self, cfg: &AppConfig) -> Result<()> {
        self.storage
            .save_config(cfg)
            .context("Failed to persist config.json")?;
        *self.config.write().expect("config lock poisoned") = cfg.clone();
        Ok(())
    }

    pub fn rules_snapshot(&self) -> RulesConfig {
        self.rules.read().expect("rules lock poisoned").clone()
    }
}

pub fn expand_tilde_path(path: &Path) -> Result<PathBuf> {
    let raw = path.to_string_lossy();
    if raw == "~" || raw.starts_with("~/") {
        let home = dirs::home_dir().context("Unable to locate user home directory")?;
        if raw == "~" {
            return Ok(home);
        }
        return Ok(home.join(raw.trim_start_matches("~/")));
    }
    Ok(path.to_path_buf())
}

pub fn normalize_allowed_path(input: &str) -> Result<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        bail!("Allowed path cannot be empty");
    }
    let expanded = expand_tilde_path(Path::new(trimmed))?;
    let abs = if expanded.is_absolute() {
        expanded
    } else {
        std::env::current_dir()
            .context("Failed to resolve current working directory")?
            .join(expanded)
    };
    let final_path = std::fs::canonicalize(&abs).unwrap_or(abs);
    Ok(final_path.display().to_string())
}

pub fn validate_listen_host(host: &str) -> Result<String> {
    let clean = host.trim();
    if clean.is_empty() || clean.parse::<IpAddr>().is_err() {
        bail!(
            "Invalid listen host '{}': must be a valid IP address (e.g. 127.0.0.1, 0.0.0.0, or a Tailscale IP)",
            host
        );
    }
    Ok(clean.to_string())
}

pub fn validate_listen_port(port: u16) -> Result<u16> {
    if port < 1024 {
        bail!("Invalid listen port {port}: must be >= 1024");
    }
    Ok(port)
}

pub fn clean_public_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        bail!("Public Base URL cannot be empty (use --clear-public-base-url to unset)");
    }
    let parsed = url::Url::parse(trimmed)
        .with_context(|| format!("Invalid Public Base URL '{trimmed}'"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => bail!("Public Base URL must use http or https scheme, got '{other}'"),
    }
    if parsed.host_str().is_none() {
        bail!("Public Base URL must include a host");
    }
    Ok(trimmed.to_string())
}

pub fn mcp_endpoint_url(cfg: &AppConfig) -> String {
    if let Some(base) = cfg
        .public_base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        format!("{}/mcp", base.trim_end_matches('/'))
    } else {
        let host = if cfg.listen_host == "0.0.0.0" {
            "127.0.0.1"
        } else {
            cfg.listen_host.as_str()
        };
        format!("http://{}:{}/mcp", host, cfg.listen_port)
    }
}

pub fn parse_scopes(raw_list: &[String], all: bool) -> Result<Vec<String>> {
    if all {
        return Ok(ALL_SCOPES.iter().map(|s| (*s).to_string()).collect());
    }
    if raw_list.is_empty() {
        return Ok(vec!["tools:read".to_string()]);
    }

    let mut result = Vec::new();
    for item in raw_list {
        for part in item.split(',') {
            let scope = part.trim();
            if scope.is_empty() {
                continue;
            }
            if !ALL_SCOPES.contains(&scope) {
                bail!(
                    "Unknown scope '{}'. Valid scopes: {}",
                    scope,
                    ALL_SCOPES.join(", ")
                );
            }
            if !result.iter().any(|s| s == scope) {
                result.push(scope.to_string());
            }
        }
    }
    if result.is_empty() {
        bail!("At least one valid scope is required");
    }
    Ok(result)
}

pub fn format_security_mode(mode: SecurityMode) -> &'static str {
    match mode {
        SecurityMode::RuleBased => "rule-based",
        SecurityMode::AutoApprove => "auto-approve",
    }
}
