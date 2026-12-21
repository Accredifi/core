//! Thin WebAssembly bindings for Accredifi Core.
//!
//! Every exported function returns a JSON object: `{ ok: true, value }` or
//! `{ ok: false, error: { code, message } }`.

#![deny(missing_docs)]

use wasm_bindgen::prelude::*;

/// Parse and validate a Bitcoin address for an explicit network.
#[wasm_bindgen]
pub fn parse_address(address: &str, network: &str) -> String {
    inner::encode(inner::parse_address(address, network))
}

/// Parse a BIP-32 or SLIP-132 extended public key. The key material is not returned.
#[wasm_bindgen]
pub fn parse_extended_public_key(key: &str, network: &str) -> String {
    inner::encode(inner::parse_extended_public_key(key, network))
}

/// Derive a receive or change address from an account extended public key.
#[wasm_bindgen]
pub fn derive_public_address(
    account_key: &str,
    network: &str,
    script_type: &str,
    branch: &str,
    index: u32,
) -> String {
    inner::encode(inner::derive_public_address(
        account_key,
        network,
        script_type,
        branch,
        index,
    ))
}

/// Verify a Bitcoin signature with an explicitly named method.
#[wasm_bindgen]
pub fn verify_signature(
    address: &str,
    network: &str,
    message: &str,
    signature: &str,
    method: &str,
) -> String {
    inner::encode(inner::verify_signature(
        address, network, message, signature, method,
    ))
}

/// Derive a Bitcoin child address, check membership, then verify the signature.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn verify_membership(
    account_key: &str,
    network: &str,
    script_type: &str,
    branch: &str,
    index: u32,
    address: &str,
    message: &str,
    signature: &str,
    method: &str,
) -> String {
    inner::encode(inner::verify_membership(
        account_key,
        network,
        script_type,
        branch,
        index,
        address,
        message,
        signature,
        method,
    ))
}

/// Parse and EIP-55-validate an Ethereum address.
#[wasm_bindgen]
pub fn parse_ethereum_address(address: &str) -> String {
    inner::encode(inner::parse_ethereum_address(address))
}

/// Verify an Ethereum signature with an explicitly named method (e.g. `personal_sign`).
#[wasm_bindgen]
pub fn verify_ethereum_signature(
    address: &str,
    message: &str,
    signature: &str,
    method: &str,
) -> String {
    inner::encode(inner::verify_ethereum_signature(
        address, message, signature, method,
    ))
}

/// Build a canonical challenge message.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn create_challenge(
    domain: &str,
    audience: &str,
    purpose: &str,
    chain: &str,
    network: &str,
    address: Option<String>,
    expires_at: u64,
    nonce_hex: &str,
) -> String {
    inner::encode(inner::create_challenge(
        domain, audience, purpose, chain, network, address, expires_at, nonce_hex,
    ))
}

/// Validate challenge structure, all binding fields, and expiry.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn check_challenge(
    message: &str,
    domain: &str,
    audience: &str,
    purpose: &str,
    chain: &str,
    network: &str,
    address: Option<String>,
    now: u64,
) -> String {
    inner::encode(inner::check_challenge(
        message, domain, audience, purpose, chain, network, address, now,
    ))
}

#[forbid(unsafe_code)]
mod inner {
    use accredifi_core::{
        Address, Branch, ChallengeExpectation, ChallengeParams, EthereumAddress,
        EthereumVerificationMethod, ExtendedPublicKey, Network, ScriptType, Timelock, Verification,
        VerificationMethod, build_challenge, derive_address, validate_challenge,
        verify_address_signature, verify_derived_membership,
        verify_ethereum_signature as core_verify_ethereum_signature,
    };
    use serde::Serialize;
    use serde_json::{Value, json};

    #[derive(Serialize)]
    struct AddressValue {
        address: String,
        network: String,
        address_type: String,
    }

    #[derive(Serialize)]
    struct EthereumAddressValue {
        address: String,
    }

    #[derive(Serialize)]
    struct ExtendedKeyValue {
        network: String,
        encoding: String,
        depth: u8,
    }

    #[derive(Serialize)]
    struct DerivedAddressValue {
        address: String,
        network: String,
        address_type: String,
        script_type: String,
        branch: String,
        index: u32,
    }

    #[derive(Serialize)]
    struct TimelockValue {
        lock_time: u32,
        sequence: u32,
    }

    impl From<Timelock> for TimelockValue {
        fn from(value: Timelock) -> Self {
            Self {
                lock_time: value.lock_time,
                sequence: value.sequence,
            }
        }
    }

    #[derive(Serialize)]
    struct VerificationValue {
        address: String,
        network: String,
        method: String,
        address_type: String,
        timelock: Option<TimelockValue>,
    }

    impl From<Verification> for VerificationValue {
        fn from(verified: Verification) -> Self {
            Self {
                address: verified.address.as_str().to_owned(),
                network: verified.network().as_str().to_owned(),
                method: verified.method.as_str().to_owned(),
                address_type: verified.address_type().as_str().to_owned(),
                timelock: verified.timelock.map(TimelockValue::from),
            }
        }
    }

    #[derive(Serialize)]
    struct EthereumVerificationValue {
        address: String,
        method: String,
    }

    #[derive(Serialize)]
    struct ChallengeValue {
        version: String,
        domain: String,
        audience: String,
        purpose: String,
        chain: String,
        network: String,
        address: Option<String>,
        expires_at: u64,
        nonce: String,
    }

    pub(crate) fn parse_address(address: &str, network: &str) -> Result<Value, WasmError> {
        let network = parse_network(network)?;
        let parsed = Address::parse(address, network).map_err(WasmError::from_bitcoin)?;
        to_value(AddressValue {
            address: parsed.as_str().to_owned(),
            network: parsed.network().as_str().to_owned(),
            address_type: parsed.address_type().as_str().to_owned(),
        })
    }

    pub(crate) fn parse_ethereum_address(address: &str) -> Result<Value, WasmError> {
        let parsed = EthereumAddress::parse(address).map_err(WasmError::from_ethereum)?;
        to_value(EthereumAddressValue {
            address: parsed.as_str().to_owned(),
        })
    }

    pub(crate) fn parse_extended_public_key(key: &str, network: &str) -> Result<Value, WasmError> {
        let network = parse_network(network)?;
        let parsed = ExtendedPublicKey::parse(key, network).map_err(WasmError::from_bitcoin)?;
        to_value(ExtendedKeyValue {
            network: parsed.network().as_str().to_owned(),
            encoding: parsed.encoding().as_str().to_owned(),
            depth: parsed.depth(),
        })
    }

    pub(crate) fn derive_public_address(
        account_key: &str,
        network: &str,
        script_type: &str,
        branch: &str,
        index: u32,
    ) -> Result<Value, WasmError> {
        let network = parse_network(network)?;
        let script_type = script_type
            .parse::<ScriptType>()
            .map_err(WasmError::from_bitcoin)?;
        let branch = branch.parse::<Branch>().map_err(WasmError::from_bitcoin)?;
        let account =
            ExtendedPublicKey::parse(account_key, network).map_err(WasmError::from_bitcoin)?;
        let derived = derive_address(&account, branch, index, script_type, network)
            .map_err(WasmError::from_bitcoin)?;
        to_value(DerivedAddressValue {
            address: derived.as_str().to_owned(),
            network: derived.network().as_str().to_owned(),
            address_type: derived.address_type().as_str().to_owned(),
            script_type: script_type.as_str().to_owned(),
            branch: branch.as_str().to_owned(),
            index,
        })
    }

    pub(crate) fn verify_signature(
        address: &str,
        network: &str,
        message: &str,
        signature: &str,
        method: &str,
    ) -> Result<Value, WasmError> {
        let network = parse_network(network)?;
        let method = method
            .parse::<VerificationMethod>()
            .map_err(WasmError::from_bitcoin)?;
        let address = Address::parse(address, network).map_err(WasmError::from_bitcoin)?;
        let verified = verify_address_signature(&address, message, signature, method)
            .map_err(WasmError::from_bitcoin)?;
        to_value(VerificationValue::from(verified))
    }

    pub(crate) fn verify_ethereum_signature(
        address: &str,
        message: &str,
        signature: &str,
        method: &str,
    ) -> Result<Value, WasmError> {
        let method = method
            .parse::<EthereumVerificationMethod>()
            .map_err(WasmError::from_ethereum)?;
        let address = EthereumAddress::parse(address).map_err(WasmError::from_ethereum)?;
        let verified = core_verify_ethereum_signature(&address, message, signature, method)
            .map_err(WasmError::from_ethereum)?;
        to_value(EthereumVerificationValue {
            address: verified.address.as_str().to_owned(),
            method: verified.method.as_str().to_owned(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_membership(
        account_key: &str,
        network: &str,
        script_type: &str,
        branch: &str,
        index: u32,
        address: &str,
        message: &str,
        signature: &str,
        method: &str,
    ) -> Result<Value, WasmError> {
        let network = parse_network(network)?;
        let script_type = script_type
            .parse::<ScriptType>()
            .map_err(WasmError::from_bitcoin)?;
        let branch = branch.parse::<Branch>().map_err(WasmError::from_bitcoin)?;
        let method = method
            .parse::<VerificationMethod>()
            .map_err(WasmError::from_bitcoin)?;
        let account =
            ExtendedPublicKey::parse(account_key, network).map_err(WasmError::from_bitcoin)?;
        let address = Address::parse(address, network).map_err(WasmError::from_bitcoin)?;
        let verified = verify_derived_membership(
            &account,
            script_type,
            branch,
            index,
            &address,
            message,
            signature,
            method,
        )
        .map_err(WasmError::from_bitcoin)?;
        to_value(VerificationValue::from(verified))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_challenge(
        domain: &str,
        audience: &str,
        purpose: &str,
        chain: &str,
        network: &str,
        address: Option<String>,
        expires_at: u64,
        nonce_hex: &str,
    ) -> Result<Value, WasmError> {
        let nonce = decode_nonce(nonce_hex)?;
        let message = build_challenge(&ChallengeParams {
            domain: domain.to_owned(),
            audience: audience.to_owned(),
            purpose: purpose.to_owned(),
            chain: chain.to_owned(),
            network: network.to_owned(),
            address,
            expires_at,
            nonce,
        })
        .map_err(WasmError::from_core)?;
        Ok(json!({ "message": message }))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_challenge(
        message: &str,
        domain: &str,
        audience: &str,
        purpose: &str,
        chain: &str,
        network: &str,
        address: Option<String>,
        now: u64,
    ) -> Result<Value, WasmError> {
        let parsed = validate_challenge(
            message,
            &ChallengeExpectation {
                domain: domain.to_owned(),
                audience: audience.to_owned(),
                purpose: purpose.to_owned(),
                chain: chain.to_owned(),
                network: network.to_owned(),
                address,
                now,
            },
        )
        .map_err(WasmError::from_core)?;
        to_value(ChallengeValue {
            version: parsed.version,
            domain: parsed.domain,
            audience: parsed.audience,
            purpose: parsed.purpose,
            chain: parsed.chain,
            network: parsed.network,
            address: parsed.address,
            expires_at: parsed.expires_at,
            nonce: parsed.nonce,
        })
    }

    fn parse_network(network: &str) -> Result<Network, WasmError> {
        network.parse::<Network>().map_err(WasmError::from_bitcoin)
    }

    fn decode_nonce(nonce_hex: &str) -> Result<[u8; 32], WasmError> {
        if nonce_hex.len() != 64 || !nonce_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(WasmError {
                code: "invalid_challenge",
                message: "nonce must be 32 bytes of hex".to_owned(),
            });
        }
        let bytes = hex::decode(nonce_hex).map_err(|_| WasmError {
            code: "invalid_challenge",
            message: "nonce must be 32 bytes of hex".to_owned(),
        })?;
        bytes.try_into().map_err(|_| WasmError {
            code: "invalid_challenge",
            message: "nonce must be 32 bytes of hex".to_owned(),
        })
    }

    fn to_value<T: Serialize>(value: T) -> Result<Value, WasmError> {
        serde_json::to_value(value).map_err(|err| WasmError {
            code: "invalid_input",
            message: err.to_string(),
        })
    }

    pub(crate) fn encode(result: Result<Value, WasmError>) -> String {
        match result {
            Ok(value) => json!({ "ok": true, "value": value }).to_string(),
            Err(error) => json!({
                "ok": false,
                "error": { "code": error.code, "message": error.message }
            })
            .to_string(),
        }
    }

    pub(crate) struct WasmError {
        code: &'static str,
        message: String,
    }

    impl WasmError {
        fn from_bitcoin(error: accredifi_core::BitcoinError) -> Self {
            let code = match error {
                accredifi_core::BitcoinError::InvalidInput(_) => "invalid_input",
                accredifi_core::BitcoinError::UnsupportedVerificationMethod(_) => {
                    "unsupported_verification_method"
                }
                accredifi_core::BitcoinError::InvalidSignature => "invalid_signature",
                accredifi_core::BitcoinError::NetworkMismatch { .. } => "network_mismatch",
                accredifi_core::BitcoinError::UnsupportedAddressType(_) => {
                    "unsupported_address_type"
                }
                accredifi_core::BitcoinError::MalformedProof(_) => "malformed_proof",
                accredifi_core::BitcoinError::AddressMismatch => "address_mismatch",
            };
            Self {
                code,
                message: error.to_string(),
            }
        }

        fn from_ethereum(error: accredifi_core::EthereumError) -> Self {
            let code = match error {
                accredifi_core::EthereumError::InvalidInput(_) => "invalid_input",
                accredifi_core::EthereumError::InvalidChecksum => "invalid_checksum",
                accredifi_core::EthereumError::UnsupportedVerificationMethod(_) => {
                    "unsupported_verification_method"
                }
                accredifi_core::EthereumError::MalformedProof(_) => "malformed_proof",
                accredifi_core::EthereumError::InvalidSignature => "invalid_signature",
            };
            Self {
                code,
                message: error.to_string(),
            }
        }

        fn from_core(error: accredifi_core::Error) -> Self {
            match error {
                accredifi_core::Error::Bitcoin(inner) => Self::from_bitcoin(inner),
                accredifi_core::Error::Ethereum(inner) => Self::from_ethereum(inner),
                accredifi_core::Error::InvalidChallenge(message) => Self {
                    code: "invalid_challenge",
                    message,
                },
                accredifi_core::Error::ChallengeExpired => Self {
                    code: "challenge_expired",
                    message: "challenge expired".to_owned(),
                },
                accredifi_core::Error::Nonce(message) => Self {
                    code: "nonce_generation_failed",
                    message,
                },
            }
        }
    }
}
