use std::path::PathBuf;

use anyhow::Result;
use clap::{Args, Parser, Subcommand, ValueEnum};
use workport_core::SecurityMode;

use crate::{commands, serve};

#[derive(Debug, Parser)]
#[command(
    name = "workport",
    version,
    about = "Workport CLI — Secure local MCP Server for headless Linux & terminal environments",
    long_about = "Workport exposes your local development environment safely to remote AI Agents over MCP Streamable HTTP (OAuth 2.1 + Bearer Tokens) with defense-in-depth path guards and approval policies."
)]
pub struct Cli {
    /// Custom data directory (defaults to ~/.workport)
    #[arg(long, env = "WORKPORT_DATA_DIR", global = true)]
    pub data_dir: Option<PathBuf>,

    /// Log level filter (e.g. error, warn, info, debug, trace)
    #[arg(long, env = "WORKPORT_LOG_LEVEL", default_value = "info", global = true)]
    pub log_level: String,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliSecurityMode {
    /// Strictly enforce rules and prompt for Ask actions
    RuleBased,
    /// Auto-approve routine Ask actions (still enforces whitelist, blacklist, Deny, and protected paths)
    AutoApprove,
}

impl From<CliSecurityMode> for SecurityMode {
    fn from(value: CliSecurityMode) -> Self {
        match value {
            CliSecurityMode::RuleBased => SecurityMode::RuleBased,
            CliSecurityMode::AutoApprove => SecurityMode::AutoApprove,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum OnOff {
    On,
    Off,
}

impl From<OnOff> for bool {
    fn from(value: OnOff) -> Self {
        matches!(value, OnOff::On)
    }
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialize Workport data directory and configuration
    Init(InitArgs),
    /// Start the MCP Streamable HTTP server
    #[command(visible_alias = "start")]
    Serve(ServeArgs),
    /// View or modify Workport configuration
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },
    /// Manage scoped Bearer tokens
    Token {
        #[command(subcommand)]
        command: TokenCommands,
    },
    /// Manage paired OAuth 2.1 clients and pairing switch
    Oauth {
        #[command(subcommand)]
        command: OauthCommands,
    },
    /// Inspect, export, import, or reset security policy rules
    Rules {
        #[command(subcommand)]
        command: RulesCommands,
    },
    /// Manage development memory entries (~/.workport/memory/)
    Memory {
        #[command(subcommand)]
        command: MemoryCommands,
    },
    /// View recent sanitized audit logs
    Audit(AuditArgs),
    /// Print a ready-to-use systemd unit file for Linux servers
    Systemd(SystemdArgs),
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Directories to add to the allowed paths whitelist (repeatable)
    #[arg(long = "allow", value_name = "PATH")]
    pub allow_paths: Vec<String>,

    /// Default working directory for relative paths
    #[arg(long)]
    pub default_cwd: Option<String>,

    /// Local IP address to bind (default: 127.0.0.1)
    #[arg(long)]
    pub host: Option<String>,

    /// Local TCP port to bind (>= 1024, default: 18765)
    #[arg(long)]
    pub port: Option<u16>,

    /// External HTTPS base URL (e.g. https://dev.example.com)
    #[arg(long)]
    pub public_base_url: Option<String>,

    /// Trust X-Forwarded-Host header from reverse proxy
    #[arg(long)]
    pub trust_forwarded_host: Option<bool>,

    /// Security mode
    #[arg(long, value_enum)]
    pub mode: Option<CliSecurityMode>,
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Override listen host for this run (does not modify config.json)
    #[arg(long, env = "WORKPORT_HOST")]
    pub host: Option<String>,

    /// Override listen port for this run (does not modify config.json)
    #[arg(long, env = "WORKPORT_PORT")]
    pub port: Option<u16>,

    /// Override Public Base URL for this run (does not modify config.json)
    #[arg(long, env = "WORKPORT_PUBLIC_BASE_URL")]
    pub public_base_url: Option<String>,

    /// Override trust_forwarded_host for this run
    #[arg(long)]
    pub trust_forwarded_host: Option<bool>,

    /// Additional allowed paths for this run (repeatable, does not modify config.json)
    #[arg(long = "allow", value_name = "PATH")]
    pub allow_paths: Vec<String>,

    /// Override security mode for this run
    #[arg(long, value_enum, env = "WORKPORT_MODE")]
    pub mode: Option<CliSecurityMode>,

    /// Run without interactive terminal approval prompts (recommended for systemd / Docker)
    #[arg(long)]
    pub non_interactive: bool,

    /// Pause accepting new OAuth pairing requests for this run
    #[arg(long)]
    pub no_oauth_pairing: bool,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommands {
    /// Show current configuration
    Show {
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Update persisted configuration fields
    Set(ConfigSetArgs),
    /// Manage allowed workspace paths
    Path {
        #[command(subcommand)]
        command: PathCommands,
    },
}

#[derive(Debug, Args)]
pub struct ConfigSetArgs {
    /// Local listen host IP (e.g. 127.0.0.1, 0.0.0.0, Tailscale IP)
    #[arg(long)]
    pub host: Option<String>,

    /// Local listen port (>= 1024)
    #[arg(long)]
    pub port: Option<u16>,

    /// Public HTTPS base URL (e.g. https://dev.example.com)
    #[arg(long, conflicts_with = "clear_public_base_url")]
    pub public_base_url: Option<String>,

    /// Clear Public Base URL
    #[arg(long)]
    pub clear_public_base_url: bool,

    /// Trust X-Forwarded-Host header
    #[arg(long)]
    pub trust_forwarded_host: Option<bool>,

    /// Security mode
    #[arg(long, value_enum)]
    pub mode: Option<CliSecurityMode>,

    /// Enable or disable new OAuth pairing requests
    #[arg(long, value_enum)]
    pub oauth_pairing: Option<OnOff>,

    /// Activate or deactivate the global Kill Switch
    #[arg(long, value_enum)]
    pub kill_switch: Option<OnOff>,

    /// Default working directory for relative paths
    #[arg(long, conflicts_with = "clear_default_cwd")]
    pub default_cwd: Option<String>,

    /// Clear default working directory
    #[arg(long)]
    pub clear_default_cwd: bool,

    /// Tool approval timeout in seconds (10..=600)
    #[arg(long)]
    pub approval_timeout_secs: Option<u64>,

    /// Maximum concurrent managed background processes (1..=100)
    #[arg(long)]
    pub max_background_processes: Option<usize>,
}

#[derive(Debug, Subcommand)]
pub enum PathCommands {
    /// List allowed paths
    List {
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Add one or more allowed paths
    Add {
        /// Directory paths to allow
        #[arg(required = true)]
        paths: Vec<String>,
    },
    /// Remove one or more allowed paths
    Remove {
        /// Directory paths to remove
        #[arg(required = true)]
        paths: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum TokenCommands {
    /// Create a new scoped Bearer token (plaintext is shown once)
    Create {
        /// Human-readable token name
        #[arg(long)]
        name: String,

        /// Comma-separated or repeatable scopes (default: tools:read)
        #[arg(long = "scope", value_name = "SCOPE")]
        scopes: Vec<String>,

        /// Grant all available scopes
        #[arg(long, conflicts_with = "scopes")]
        all_scopes: bool,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// List active Bearer tokens
    List {
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Revoke a Bearer token by ID
    Revoke {
        /// Token ID to revoke
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum OauthCommands {
    /// List paired OAuth 2.1 clients
    List {
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Revoke a paired OAuth client and all its tokens
    Revoke {
        /// OAuth client ID to revoke
        client_id: String,
    },
    /// Turn accepting new OAuth pairing requests on or off
    Pairing {
        #[arg(value_enum)]
        state: OnOff,
    },
}

#[derive(Debug, Subcommand)]
pub enum RulesCommands {
    /// Show current policy rules and path guards
    Show {
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Reset rules.json to safe built-in defaults
    Reset,
    /// Export current rules.json payload to a plain JSON file for editing
    Export {
        /// Output file path (use '-' for stdout)
        file: PathBuf,
    },
    /// Validate and import a RulesConfig JSON file (re-signed with HMAC)
    Import {
        /// Input JSON file path
        file: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum MemoryCommands {
    /// List development memory documents
    List {
        /// Optional tag filter
        #[arg(long)]
        tag: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Read a memory document by name
    Read {
        /// Memory name (without .md)
        name: String,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Create or update a memory document
    Write {
        /// Memory name (e.g. architecture, deploy-notes)
        name: String,

        /// Document title
        #[arg(long)]
        title: String,

        /// Markdown content
        #[arg(long, conflicts_with = "file")]
        content: Option<String>,

        /// Read Markdown content from a file
        #[arg(long, conflicts_with = "content")]
        file: Option<PathBuf>,

        /// Comma-separated or repeatable tags
        #[arg(long = "tag", value_name = "TAG")]
        tags: Vec<String>,
    },
    /// Delete a memory document
    Delete {
        /// Memory name to delete
        name: String,
    },
}

#[derive(Debug, Args)]
pub struct AuditArgs {
    /// Maximum number of log entries to display
    #[arg(long, default_value_t = 50)]
    pub limit: i64,

    /// Fetch entries with ID smaller than this value (pagination)
    #[arg(long)]
    pub before_id: Option<i64>,

    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SystemdArgs {
    /// Generate a system-wide unit (/etc/systemd/system/workport.service) instead of user unit
    #[arg(long)]
    pub system: bool,

    /// Path to the workport binary
    #[arg(long, default_value = "/usr/local/bin/workport")]
    pub binary: String,

    /// User to run the system unit as (only used with --system)
    #[arg(long)]
    pub user: Option<String>,

    /// Security mode passed to `workport serve`
    #[arg(long, value_enum, default_value_t = CliSecurityMode::RuleBased)]
    pub mode: CliSecurityMode,
}

pub async fn run(cli: Cli) -> Result<()> {
    let data_dir = cli.data_dir.as_deref();
    match cli.command {
        Commands::Init(args) => commands::handle_init(data_dir, args),
        Commands::Serve(args) => serve::handle_serve(data_dir, args).await,
        Commands::Config { command } => commands::handle_config(data_dir, command),
        Commands::Token { command } => commands::handle_token(data_dir, command),
        Commands::Oauth { command } => commands::handle_oauth(data_dir, command),
        Commands::Rules { command } => commands::handle_rules(data_dir, command),
        Commands::Memory { command } => commands::handle_memory(data_dir, command),
        Commands::Audit(args) => commands::handle_audit(data_dir, args),
        Commands::Systemd(args) => commands::handle_systemd(data_dir, args),
    }
}
