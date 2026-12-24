use thiserror::Error;

/// Unified error type shared across ProbeForge library crates.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("invalid target input: {0}")]
    InvalidTarget(String),

    #[error("invalid proxy URI: {0}")]
    InvalidUri(String),

    #[error("network failure: {0}")]
    Network(String),

    #[error("probe timed out after {0} ms")]
    Timeout(u64),

    #[error("operation cancelled")]
    Cancelled,

    #[error("proxy engine error: {0}")]
    Engine(String),

    #[error("checksum verification failed: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },

    #[error("export failed: {0}")]
    Export(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias using [`CoreError`].
pub type CoreResult<T> = Result<T, CoreError>;
