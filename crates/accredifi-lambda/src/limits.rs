//! Input size and computational bounds for the Lambda adapter.

/// Maximum accepted request payload size in bytes.
pub const MAX_REQUEST_BYTES: usize = 32_768;

/// Maximum accepted message length in bytes.
pub const MAX_MESSAGE_LEN: usize = 16_384;

/// Maximum accepted address length in bytes.
pub const MAX_ADDRESS_LEN: usize = 128;

/// Maximum accepted signature or proof length in bytes.
pub const MAX_SIGNATURE_LEN: usize = 16_384;

/// Maximum accepted network or standard identifier length.
pub const MAX_IDENTIFIER_LEN: usize = 32;

/// Field names that must never appear in a verification request.
pub const FORBIDDEN_FIELDS: &[&str] = &[
    "extended_private_key",
    "mnemonic",
    "private_key",
    "privkey",
    "seed",
    "seed_phrase",
    "secret",
    "tprv",
    "wif",
    "xprv",
    "xpriv",
];

/// Extended public key field names. Version 1 does not accept these because
/// membership verification is outside the Lambda contract.
pub const EXTENDED_PUBLIC_KEY_FIELDS: &[&str] = &[
    "account_key",
    "tpub",
    "upub",
    "vpub",
    "xpub",
    "ypub",
    "zpub",
];
