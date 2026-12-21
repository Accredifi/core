use thiserror::Error;

/// Shared errors for the Accredifi Core facade.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Error {
    /// Bitcoin operation failed.
    #[error(transparent)]
    Bitcoin(#[from] accredifi_bitcoin::Error),
    /// Ethereum operation failed.
    #[error(transparent)]
    Ethereum(#[from] accredifi_ethereum::Error),
    /// Challenge construction or validation failed.
    #[error("invalid challenge: {0}")]
    InvalidChallenge(String),
    /// Challenge expiry is in the past relative to the caller-supplied timestamp.
    #[error("challenge expired")]
    ChallengeExpired,
    /// Random nonce generation failed.
    #[error("nonce generation failed: {0}")]
    Nonce(String),
}

/// Result type used by this crate.
pub type Result<T> = core::result::Result<T, Error>;
