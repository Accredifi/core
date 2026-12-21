//! Privacy-preserving verification primitives for Accredifi Core.
//!
//! This crate re-exports Bitcoin and Ethereum verification APIs and adds
//! chain-agnostic challenge helpers. It does not issue challenges, store replay
//! state, or make network requests.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod challenge;
mod error;

/// Bitcoin verification primitives.
pub use accredifi_bitcoin as bitcoin;
/// Ethereum verification primitives.
pub use accredifi_ethereum as ethereum;

pub use accredifi_bitcoin::{
    Address, AddressType, Branch, Error as BitcoinError, ExtendedKeyEncoding, ExtendedPublicKey,
    Network, ScriptType, Timelock, Verification, VerificationMethod, derive_address,
    verify_address_signature, verify_bip322, verify_derived_membership, verify_legacy,
};
pub use accredifi_ethereum::{
    Address as EthereumAddress, Error as EthereumError, Verification as EthereumVerification,
    VerificationMethod as EthereumVerificationMethod,
    verify_address_signature as verify_ethereum_signature, verify_personal_sign,
};
pub use challenge::{
    Challenge, ChallengeExpectation, ChallengeParams, build_challenge, generate_nonce,
    parse_challenge, validate_challenge,
};
pub use error::{Error, Result};
