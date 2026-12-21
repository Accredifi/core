//! Bitcoin address parsing, public derivation, and signature verification.
//!
//! This crate does not sign messages, store keys, or make network requests.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod address;
mod derive;
mod error;
mod network;
mod script;
mod verify;
mod xpub;

use bitcoin::secp256k1::{Secp256k1, VerifyOnly};
use std::sync::OnceLock;

pub use address::{Address, AddressType};
pub use derive::derive_address;
pub use error::{Error, Result};
pub use network::Network;
pub use script::{Branch, ScriptType};
pub use verify::{
    Timelock, Verification, VerificationMethod, verify_address_signature, verify_bip322,
    verify_derived_membership, verify_legacy,
};
pub use xpub::{ExtendedKeyEncoding, ExtendedPublicKey};

pub(crate) fn secp_verify() -> &'static Secp256k1<VerifyOnly> {
    static SECP: OnceLock<Secp256k1<VerifyOnly>> = OnceLock::new();
    SECP.get_or_init(Secp256k1::verification_only)
}
