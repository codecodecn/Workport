use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tempfile::NamedTempFile;

use crate::error::{Result, WorkportError};
use crate::secret::{SecretProvider, hmac_sha256_hex, verify_hmac_sha256_hex};

pub const DEFAULT_LISTEN_PORT: u16 = 18765;

/// Security approval mode
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityMode {
    /// Policy engine + desktop approval modal (default)
    RuleBased,
    /// Auto-approve routine Ask prompts (still enforces whitelist/blacklist/Deny/protected paths)
    AutoApprove,
}

impl Default for SecurityMode {
    fn default() -> Self {
        Self::RuleBased
    }
}

fn default_true() -> bool {
    true
}

/// Static application configuration (~/.workport/config.json)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    pub listen_host: String,
    pub listen_port: u16,
    pub public_base_url: Option<String>,
    pub trust_forwarded_host: bool,
    pub allowed_paths: Vec<String>,
    pub default_working_dir: Option<String>,
    pub security_mode: SecurityMode,
    pub kill_switch_active: bool,
    #[serde(default = "default_true")]
    pub oauth_pairing_enabled: bool,
    #[serde(default)]
    pub auto_start_server: bool,
    pub approval_timeout_secs: u64,
    pub max_background_processes: usize,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            listen_host: "127.0.0.1".to_string(),
            listen_port: DEFAULT_LISTEN_PORT,
            public_base_url: None,
            trust_forwarded_host: false,
            allowed_paths: Vec::new(),
            default_working_dir: None,
            security_mode: SecurityMode::RuleBased,
            kill_switch_active: false,
            oauth_pairing_enabled: true,
            auto_start_server: false,
            approval_timeout_secs: 60,
            max_background_processes: 10,
        }
    }
}

/// Policy rule action
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    Ask,
    Deny,
}

/// Command matching mode
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandMatchMode {
    ExactArgv,
    PrefixArgv,
}

/// Fine-grained permission rule
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRule {
    pub id: String,
    pub description: String,
    pub tool: String,
    pub path_glob: Option<String>,
    pub command_pattern: Option<Vec<String>>,
    pub command_match_mode: Option<CommandMatchMode>,
    pub action: RuleAction,
    pub enabled: bool,
}

/// Rules and path-guard configuration (~/.workport/rules.json)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesConfig {
    /// Editable sensitive path blacklist (~/.workport is always hard-locked in code)
    pub sensitive_path_blacklist: Vec<String>,
    /// Sensitive path exceptions (e.g. .env.example / .env.sample)
    pub sensitive_path_exceptions: Vec<String>,
    /// Protected persistence / auto-exec paths (always force one-time Ask)
    pub protected_write_paths: Vec<String>,
    /// Fallback dangerous command patterns
    pub dangerous_command_patterns: Vec<String>,
    /// Fine-grained permission rules
    pub rules: Vec<PermissionRule>,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            sensitive_path_blacklist: vec![
                "**/.env".into(),
                "**/.env.*".into(),
                "~/.ssh/**".into(),
                "~/.gnupg/**".into(),
                "~/.aws/**".into(),
                "~/.config/gcloud/**".into(),
                "~/.kube/**".into(),
                "~/.docker/config.json".into(),
                "~/.config/gh/**".into(),
                "~/.netrc".into(),
                "~/.npmrc".into(),
                "~/.pypirc".into(),
                "~/.git-credentials".into(),
                "~/.zsh_history".into(),
                "~/.bash_history".into(),
                "~/Library/Keychains/**".into(),
                "~/.local/share/keyrings/**".into(),
                "~/AppData/Roaming/Microsoft/Credentials/**".into(),
                "~/AppData/Local/Microsoft/Credentials/**".into(),
            ],
            sensitive_path_exceptions: vec![
                "**/*.example".into(),
                "**/*.sample".into(),
                "**/*.template".into(),
            ],
            protected_write_paths: vec![
                "**/.git/**".into(),
                "~/.zshrc".into(),
                "~/.zshenv".into(),
                "~/.zprofile".into(),
                "~/.bashrc".into(),
                "~/.profile".into(),
                "~/.gitconfig".into(),
                "~/Library/LaunchAgents/**".into(),
                "~/.config/systemd/**".into(),
                "~/.config/autostart/**".into(),
                "~/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/**".into(),
                "**/build.rs".into(),
                "**/package.json".into(),
                "**/Makefile".into(),
                "**/.envrc".into(),
                "**/.cargo/config.toml".into(),
                "**/.vscode/tasks.json".into(),
                "**/.husky/**".into(),
                "**/conftest.py".into(),
                "**/setup.py".into(),
                "**/pyproject.toml".into(),
            ],
            dangerous_command_patterns: vec![
                "rm -rf /".into(),
                "sudo".into(),
                "mkfs".into(),
                "dd if=".into(),
            ],
            rules: default_permission_rules(),
        }
    }
}

fn default_permission_rules() -> Vec<PermissionRule> {
    vec![
        PermissionRule {
            id: "default-read-only-allow".into(),
            description: "Allow read-only tools by default".into(),
            tool: "group:read_only".into(),
            path_glob: None,
            command_pattern: None,
            command_match_mode: None,
            action: RuleAction::Allow,
            enabled: true,
        },
        PermissionRule {
            id: "default-write-ask".into(),
            description: "Ask before modifying files".into(),
            tool: "group:file_write".into(),
            path_glob: None,
            command_pattern: None,
            command_match_mode: None,
            action: RuleAction::Ask,
            enabled: true,
        },
        PermissionRule {
            id: "default-exec-ask".into(),
            description: "Ask before running commands or reading process logs".into(),
            tool: "group:exec".into(),
            path_glob: None,
            command_pattern: None,
            command_match_mode: None,
            action: RuleAction::Ask,
            enabled: true,
        },
        PermissionRule {
            id: "default-network-ask".into(),
            description: "Ask before making HTTP requests".into(),
            tool: "http_request".into(),
            path_glob: None,
            command_pattern: None,
            command_match_mode: None,
            action: RuleAction::Ask,
            enabled: true,
        },
        PermissionRule {
            id: "default-memory-write-ask".into(),
            description: "Ask before modifying development memory".into(),
            tool: "group:memory_write".into(),
            path_glob: None,
            command_pattern: None,
            command_match_mode: None,
            action: RuleAction::Ask,
            enabled: true,
        },
    ]
}

/// Config envelope signed with HMAC-SHA256
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedEnvelope {
    version: u32,
    payload: String,
    hmac_sha256: String,
}

/// ~/.workport directory layout manager
#[derive(Debug, Clone)]
pub struct WorkportPaths {
    pub root: PathBuf,
    pub config_file: PathBuf,
    pub rules_file: PathBuf,
    pub db_file: PathBuf,
    pub memory_dir: PathBuf,
    pub master_key_file: PathBuf,
}

impl WorkportPaths {
    pub fn default_home() -> Result<Self> {
        let home = dirs::home_dir()
            .ok_or_else(|| WorkportError::InvalidConfig("Unable to locate user home directory".into()))?;
        Ok(Self::from_root(home.join(".workport")))
    }

    pub fn from_root(root: PathBuf) -> Self {
        Self {
            config_file: root.join("config.json"),
            rules_file: root.join("rules.json"),
            db_file: root.join("workport.db"),
            memory_dir: root.join("memory"),
            master_key_file: root.join("master.key"),
            root,
        }
    }

    /// Returns true if any persisted config, rules, or database file already exists.
    pub fn has_existing_state(&self) -> bool {
        self.config_file.exists() || self.rules_file.exists() || self.db_file.exists()
    }

    /// Ensure ~/.workport and its memory directory exist with 0700 permissions on Unix.
    pub fn ensure_dirs(&self) -> Result<()> {
        fs::create_dir_all(&self.root)?;
        fs::create_dir_all(&self.memory_dir)?;
        set_dir_permissions_0700(&self.root)?;
        set_dir_permissions_0700(&self.memory_dir)?;
        Ok(())
    }
}

/// Single-writer config persistence manager (0600 atomic writes + HMAC integrity).
pub struct WorkportStorage {
    paths: WorkportPaths,
    secret_provider: Arc<dyn SecretProvider>,
}

impl WorkportStorage {
    pub fn new(paths: WorkportPaths, secret_provider: Arc<dyn SecretProvider>) -> Result<Self> {
        paths.ensure_dirs()?;
        Ok(Self {
            paths,
            secret_provider,
        })
    }

    pub fn paths(&self) -> &WorkportPaths {
        &self.paths
    }

    pub fn hmac_key(&self) -> Result<[u8; 32]> {
        self.secret_provider.get_or_create_hmac_key()
    }

    pub fn load_or_init_config(&self) -> Result<AppConfig> {
        if !self.paths.config_file.exists() {
            let default_cfg = AppConfig::default();
            self.save_config(&default_cfg)?;
            return Ok(default_cfg);
        }
        self.load_signed(&self.paths.config_file)
    }

    pub fn save_config(&self, config: &AppConfig) -> Result<()> {
        self.save_signed(&self.paths.config_file, config)
    }

    pub fn load_or_init_rules(&self) -> Result<RulesConfig> {
        if !self.paths.rules_file.exists() {
            let default_rules = RulesConfig::default();
            self.save_rules(&default_rules)?;
            return Ok(default_rules);
        }
        self.load_signed(&self.paths.rules_file)
    }

    pub fn save_rules(&self, rules: &RulesConfig) -> Result<()> {
        self.save_signed(&self.paths.rules_file, rules)
    }

    fn save_signed<T: Serialize>(&self, path: &Path, value: &T) -> Result<()> {
        let key = self.hmac_key()?;
        let payload = serde_json::to_string_pretty(value)?;
        let signature = hmac_sha256_hex(&key, payload.as_bytes());
        let envelope = SignedEnvelope {
            version: 1,
            payload,
            hmac_sha256: signature,
        };
        let content = serde_json::to_vec_pretty(&envelope)?;
        atomic_write_0600(path, &content)
    }

    fn load_signed<T: DeserializeOwned>(&self, path: &Path) -> Result<T> {
        let key = self.hmac_key()?;
        let raw = fs::read(path)?;
        let envelope: SignedEnvelope = serde_json::from_slice(&raw)?;
        if !verify_hmac_sha256_hex(&key, envelope.payload.as_bytes(), &envelope.hmac_sha256) {
            return Err(WorkportError::IntegrityMismatch {
                path: path.display().to_string(),
            });
        }
        let parsed = serde_json::from_str(&envelope.payload)?;
        Ok(parsed)
    }
}

/// Atomically write a file with 0600 permissions (temp file in same dir, then persist/rename).
pub fn atomic_write_0600(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| WorkportError::InvalidConfig(format!("Invalid file path: {}", path.display())))?;
    fs::create_dir_all(parent)?;

    let mut tmp = NamedTempFile::new_in(parent)?;
    set_file_permissions_0600(tmp.as_file())?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| WorkportError::Io(e.error))?;
    Ok(())
}

#[cfg(unix)]
fn set_dir_permissions_0700(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_dir_permissions_0700(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_file_permissions_0600(file: &File) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_file_permissions_0600(_file: &File) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::InMemorySecretProvider;

    #[test]
    fn config_roundtrip_and_tamper_detection() {
        let dir = tempfile::tempdir().unwrap();
        let paths = WorkportPaths::from_root(dir.path().to_path_buf());
        let provider = Arc::new(InMemorySecretProvider::random());
        let storage = WorkportStorage::new(paths.clone(), provider).unwrap();

        let mut cfg = storage.load_or_init_config().unwrap();
        assert_eq!(cfg.listen_port, DEFAULT_LISTEN_PORT);
        assert_eq!(cfg.security_mode, SecurityMode::RuleBased);
        assert!(!cfg.auto_start_server);

        cfg.allowed_paths.push("/Users/dev/workspace".into());
        cfg.auto_start_server = true;
        storage.save_config(&cfg).unwrap();

        let reloaded = storage.load_or_init_config().unwrap();
        assert_eq!(reloaded.allowed_paths, vec!["/Users/dev/workspace"]);
        assert!(reloaded.auto_start_server);

        // Simulate external tampering of config.json (e.g. enabling AutoApprove)
        let tampered = fs::read_to_string(&paths.config_file)
            .unwrap()
            .replace("rule_based", "auto_approve");
        fs::write(&paths.config_file, tampered).unwrap();

        let err = storage.load_or_init_config().unwrap_err();
        assert!(matches!(err, WorkportError::IntegrityMismatch { .. }));
    }

    #[test]
    fn rules_default_initialized_and_signed() {
        let dir = tempfile::tempdir().unwrap();
        let paths = WorkportPaths::from_root(dir.path().to_path_buf());
        let provider = Arc::new(InMemorySecretProvider::random());
        let storage = WorkportStorage::new(paths.clone(), provider).unwrap();

        let rules = storage.load_or_init_rules().unwrap();
        assert!(rules.protected_write_paths.iter().any(|p| p == "**/.git/**"));
        assert!(rules.sensitive_path_exceptions.iter().any(|p| p == "**/*.example"));
        assert!(!rules.rules.is_empty());
    }
}
