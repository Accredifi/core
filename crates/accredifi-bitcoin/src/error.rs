use thiserror::Error;

/// Structured errors returned by Bitcoin operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Error {
    /// Input could not be parsed or was otherwise invalid.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// The caller named a verification method this crate does not support.
    #[error("unsupported verification method: {0}")]
    UnsupportedVerificationMethod(String),
    /// The signature did not verify for the supplied address and message.
    #[error("invalid signature")]
    InvalidSignature,
    /// The address or key does not belong to the requested network.
    #[error("network mismatch: expected {expected}, found {found}")]
    NetworkMismatch {
        /// Network requested by the caller.
        expected: String,
        /// Network observed from the input.
        found: String,
    },
    /// The address or script type is recognised but not supported.
    #[error("unsupported address type: {0}")]
    UnsupportedAddressType(String),
    /// The signature or proof encoding is malformed.
    #[error("malformed proof: {0}")]
    MalformedProof(String),
    /// The signed address is not the derived child for the supplied path.
    #[error("address does not match derived child")]
    AddressMismatch,
}

/// Result type used by this crate.
pub type Result<T> = core::result::Result<T, Error>;
