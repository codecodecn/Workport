pub mod auth;
pub mod config;
pub mod db;
pub mod error;
pub mod mcp;
pub mod memory;
pub mod process;
pub mod secret;
pub mod security;
pub mod server;
pub mod tools;

pub use auth::{
    ALL_SCOPES, AuthIdentity, AuthManager, CreatedBearerToken, OAuthPendingCallback,
    OAuthResolvedCallback, PendingOAuthApproval,
};
pub use config::{
    AppConfig, CommandMatchMode, PermissionRule, RuleAction, RulesConfig, SecurityMode,
    WorkportPaths, WorkportStorage,
};
pub use db::{AuditLogEntry, BearerTokenRecord, Database, OAuthClientRecord, OAuthTokenRecord};
pub use error::{Result, WorkportError};
pub use memory::{MemoryDocument, MemoryMeta};
pub use process::{BackgroundProcessInfo, CommandOutput, ProcessLogLine, ProcessLogsResult, ProcessManager};
#[cfg(feature = "keyring")]
pub use secret::KeyringSecretProvider;
pub use secret::{
    FileSecretProvider, InMemorySecretProvider, SecretProvider, hmac_sha256_hex,
    verify_hmac_sha256_hex,
};
pub use security::{
    ApprovalDecision, PathGuard, PendingToolApproval, PolicyContext, PolicyDecision,
    ToolApprovalCallback, ToolApprovalQueue,
};
pub use server::{McpServerHandle, build_router, start_http_server};
