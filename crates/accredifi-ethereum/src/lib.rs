//! Ethereum EIP-55 address validation and EIP-191 `personal_sign` verification.
//!
//! This crate does not sign messages, store keys, query chain state (including
//! EIP-1271 smart-contract wallets), or make network requests.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod address;
mod error;
mod verify;

use secp256k1::{Secp256k1, VerifyOnly};
use std::sync::OnceLock;
use tiny_keccak::{Hasher, Keccak};

pub use address::Address;
pub use error::{Error, Result};
pub use verify::{
    Verification, VerificationMethod, verify_address_signature, verify_personal_sign,
};

pub(crate) fn secp_verify() -> &'static Secp256k1<VerifyOnly> {
    static SECP: OnceLock<Secp256k1<VerifyOnly>> = OnceLock::new();
    SECP.get_or_init(Secp256k1::verification_only)
}

pub(crate) fn keccak256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    for part in parts {
        hasher.update(part);
    }
    let mut output = [0u8; 32];
    hasher.finalize(&mut output);
    output
}
