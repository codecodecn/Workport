use thiserror::Error;

#[derive(Debug, Error)]
pub enum WorkportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("Database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("Config integrity check failed ({path}): file may have been tampered with")]
    IntegrityMismatch { path: String },

    #[error("Keyring error: {0}")]
    Keyring(String),

    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),
}

pub type Result<T> = std::result::Result<T, WorkportError>;
