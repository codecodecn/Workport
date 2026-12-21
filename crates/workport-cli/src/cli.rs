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
    /// Path to config file (defaults to ~/.workport/config.json)
    #[arg(short = 'c', long = "config", env = "WORKPORT_CONFIG", global = true)]
    pub config: Option<PathBuf>,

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
    /// Start the MCP Streamable HTTP server using the config file
    #[command(visible_alias = "start")]
    Serve(ServeArgs),
    /// Interactively generate/edit the config file (or run config subcommands)
    Config {
        #[command(subcommand)]
        command: Option<ConfigCommands>,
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
pub struct ServeArgs {
    /// Run without interactive terminal approval prompts (recommended for systemd / Docker)
    #[arg(long)]
    pub non_interactive: bool,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommands {
    /// Show current configuration
    Show {
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Update persisted configuration fields non-interactively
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
}

pub async fn run(cli: Cli) -> Result<()> {
    let config_path = cli.config.as_deref();
    match cli.command {
        Commands::Serve(args) => serve::handle_serve(config_path, args).await,
        Commands::Config { command } => match command {
            None => commands::handle_config_wizard(config_path),
            Some(cmd) => commands::handle_config(config_path, cmd),
        },
        Commands::Token { command } => commands::handle_token(config_path, command),
        Commands::Oauth { command } => commands::handle_oauth(config_path, command),
        Commands::Rules { command } => commands::handle_rules(config_path, command),
        Commands::Memory { command } => commands::handle_memory(config_path, command),
        Commands::Audit(args) => commands::handle_audit(config_path, args),
        Commands::Systemd(args) => commands::handle_systemd(config_path, args),
    }
}
