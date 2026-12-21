//! Versioned request and response contract for Lambda invocation.

use serde::{Deserialize, Serialize};

/// Current verification contract version.
pub const CONTRACT_VERSION: u32 = 1;

/// Supported verification operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operation {
    /// Verify a signature for an explicitly named chain, network, and standard.
    VerifySignature,
}

impl Operation {
    /// Parse an operation name. Unknown names are rejected by the caller.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "verify_signature" => Some(Self::VerifySignature),
            _ => None,
        }
    }
}

/// Blockchain family for a verification proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Chain {
    /// Bitcoin.
    Bitcoin,
    /// Ethereum.
    Ethereum,
}

impl Chain {
    /// Canonical chain name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bitcoin => "bitcoin",
            Self::Ethereum => "ethereum",
        }
    }
}

/// Discriminated verification proof.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "chain", rename_all = "snake_case", deny_unknown_fields)]
pub enum Proof {
    /// Bitcoin signature proof.
    Bitcoin {
        /// Explicit Bitcoin network: `bitcoin`, `testnet`, `signet`, or `regtest`.
        network: String,
        /// Explicit standard: `legacy` or `bip322`.
        standard: String,
        /// Address that allegedly signed the message.
        address: String,
        /// Message that was signed.
        message: String,
        /// Encoded signature or BIP-322 proof.
        signature: String,
    },
    /// Ethereum signature proof.
    Ethereum {
        /// Explicit Ethereum network identifier. Version 1 accepts `mainnet`.
        network: String,
        /// Explicit standard: `personal_sign`.
        standard: String,
        /// Address that allegedly signed the message.
        address: String,
        /// Message that was signed.
        message: String,
        /// Encoded EIP-191 signature.
        signature: String,
    },
}

impl Proof {
    /// Chain family of this proof.
    pub fn chain(&self) -> Chain {
        match self {
            Self::Bitcoin { .. } => Chain::Bitcoin,
            Self::Ethereum { .. } => Chain::Ethereum,
        }
    }

    /// Network identifier supplied by the caller.
    pub fn network(&self) -> &str {
        match self {
            Self::Bitcoin { network, .. } | Self::Ethereum { network, .. } => network,
        }
    }

    /// Signature standard supplied by the caller.
    pub fn standard(&self) -> &str {
        match self {
            Self::Bitcoin { standard, .. } | Self::Ethereum { standard, .. } => standard,
        }
    }

    /// Address supplied by the caller.
    pub fn address(&self) -> &str {
        match self {
            Self::Bitcoin { address, .. } | Self::Ethereum { address, .. } => address,
        }
    }

    /// Message supplied by the caller.
    pub fn message(&self) -> &str {
        match self {
            Self::Bitcoin { message, .. } | Self::Ethereum { message, .. } => message,
        }
    }

    /// Signature supplied by the caller.
    pub fn signature(&self) -> &str {
        match self {
            Self::Bitcoin { signature, .. } | Self::Ethereum { signature, .. } => signature,
        }
    }
}

/// Incoming verification request.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Contract version. Version 1 is the only supported value.
    pub version: u32,
    /// Operation name. Version 1 supports `verify_signature`.
    pub operation: String,
    /// Discriminated proof payload.
    pub proof: Proof,
}

/// BIP-322 timelock fields reported after successful verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelockValue {
    /// `nLockTime` of the BIP-322 `to_sign` transaction.
    pub lock_time: u32,
    /// `nSequence` of the first input of the BIP-322 `to_sign` transaction.
    pub sequence: u32,
}

/// Stable response status values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The signature verified for the supplied address and message.
    Verified,
    /// The signature did not verify.
    InvalidSignature,
    /// The request JSON or field encoding was malformed.
    MalformedRequest,
    /// The signature or proof encoding was malformed.
    MalformedProof,
    /// The contract version is not supported.
    UnsupportedVersion,
    /// The operation is not supported.
    UnsupportedOperation,
    /// The chain or network is not supported.
    UnsupportedNetwork,
    /// The signature standard is not supported.
    UnsupportedStandard,
    /// Verification could not be completed reliably.
    InternalError,
}

impl Status {
    /// Canonical status name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::InvalidSignature => "invalid_signature",
            Self::MalformedRequest => "malformed_request",
            Self::MalformedProof => "malformed_proof",
            Self::UnsupportedVersion => "unsupported_version",
            Self::UnsupportedOperation => "unsupported_operation",
            Self::UnsupportedNetwork => "unsupported_network",
            Self::UnsupportedStandard => "unsupported_standard",
            Self::InternalError => "internal_error",
        }
    }
}

/// Verification response. `valid` is true only when `status` is [`Status::Verified`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    /// Contract version implemented by this adapter.
    pub version: u32,
    /// Outcome category.
    pub status: Status,
    /// Whether cryptographic verification succeeded.
    pub valid: bool,
    /// Chain family when the request identified one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<Chain>,
    /// Canonical network name when verification was attempted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Canonical signature standard when verification was attempted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub standard: Option<String>,
    /// Canonical address when verification succeeded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Address type when Bitcoin verification succeeded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_type: Option<String>,
    /// BIP-322 timelock fields when a BIP-322 proof verified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timelock: Option<TimelockValue>,
}

impl Response {
    /// Successful verification response.
    pub fn verified(
        chain: Chain,
        network: impl Into<String>,
        standard: impl Into<String>,
        address: impl Into<String>,
        address_type: Option<String>,
        timelock: Option<TimelockValue>,
    ) -> Self {
        Self {
            version: CONTRACT_VERSION,
            status: Status::Verified,
            valid: true,
            chain: Some(chain),
            network: Some(network.into()),
            standard: Some(standard.into()),
            address: Some(address.into()),
            address_type,
            timelock,
        }
    }

    /// Unsuccessful response. `valid` is always false.
    pub fn failure(status: Status) -> Self {
        debug_assert_ne!(status, Status::Verified);
        Self {
            version: CONTRACT_VERSION,
            status,
            valid: false,
            chain: None,
            network: None,
            standard: None,
            address: None,
            address_type: None,
            timelock: None,
        }
    }

    /// Unsuccessful response that includes only already-validated canonical context.
    pub fn failure_with_context(
        status: Status,
        chain: Chain,
        network: Option<&str>,
        standard: Option<&str>,
    ) -> Self {
        let mut response = Self::failure(status);
        response.chain = Some(chain);
        response.network = network.map(str::to_owned);
        response.standard = standard.map(str::to_owned);
        response
    }
}
