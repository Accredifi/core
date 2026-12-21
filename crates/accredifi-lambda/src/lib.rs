//! AWS Lambda adapter for Accredifi Core signature verification.
//!
//! This crate is an execution adapter. Cryptographic verification is performed
//! exclusively by [`accredifi_core`]. The adapter is stateless, makes no network
//! requests, and does not issue challenges, persist results, or authorise users.
//!
//! A valid signature proves control of one address for one message. It does not
//! prove exclusive ownership, identity, or current asset balances.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod contract;
mod limits;
mod verify;

pub use contract::{CONTRACT_VERSION, Chain, Proof, Request, Response, Status, TimelockValue};
pub use limits::{MAX_ADDRESS_LEN, MAX_MESSAGE_LEN, MAX_REQUEST_BYTES, MAX_SIGNATURE_LEN};
pub use verify::{handle_bytes, handle_str, handle_value};

/// Crate version reported in operational metadata. This is not the contract version.
pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");
