use thiserror::Error;

/// Errors returned by `accredifi-ethereum`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Error {
    /// Input encoding or format is invalid.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// Mixed-case Ethereum address failed EIP-55 checksum validation.
    #[error("invalid EIP-55 address checksum")]
    InvalidChecksum,
    /// Caller requested a verification method that is not supported.
    #[error("unsupported verification method: {0}")]
    UnsupportedVerificationMethod(String),
    /// Signature payload could not be decoded or has invalid structure.
    #[error("malformed proof: {0}")]
    MalformedProof(String),
    /// Cryptographic verification failed.
    #[error("invalid signature")]
    InvalidSignature,
}

/// Result type used by this crate.
pub type Result<T> = core::result::Result<T, Error>;
