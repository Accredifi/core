//! Request handling and Core verification dispatch.

use crate::contract::{
    CONTRACT_VERSION, Chain, Operation, Proof, Request, Response, Status, TimelockValue,
};
use crate::limits::{
    EXTENDED_PUBLIC_KEY_FIELDS, FORBIDDEN_FIELDS, MAX_ADDRESS_LEN, MAX_IDENTIFIER_LEN,
    MAX_MESSAGE_LEN, MAX_REQUEST_BYTES, MAX_SIGNATURE_LEN,
};
use accredifi_core::{
    Address, EthereumAddress, EthereumVerificationMethod, Network, VerificationMethod,
    verify_address_signature, verify_ethereum_signature,
};
use serde_json::Value;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// Handle a UTF-8 JSON request body.
pub fn handle_str(payload: &str) -> Response {
    handle_bytes(payload.as_bytes())
}

/// Handle a raw JSON request body.
pub fn handle_bytes(payload: &[u8]) -> Response {
    match catch_unwind(AssertUnwindSafe(|| handle_bytes_inner(payload))) {
        Ok(response) => response,
        Err(_) => Response::failure(Status::InternalError),
    }
}

/// Handle an already-parsed JSON value.
pub fn handle_value(value: &Value) -> Response {
    match catch_unwind(AssertUnwindSafe(|| handle_value_inner(value))) {
        Ok(response) => response,
        Err(_) => Response::failure(Status::InternalError),
    }
}

fn handle_bytes_inner(payload: &[u8]) -> Response {
    if payload.len() > MAX_REQUEST_BYTES {
        return Response::failure(Status::MalformedRequest);
    }
    let value: Value = match serde_json::from_slice(payload) {
        Ok(value) => value,
        Err(_) => return Response::failure(Status::MalformedRequest),
    };
    handle_value_checked(&value)
}

fn handle_value_inner(value: &Value) -> Response {
    match serde_json::to_vec(value) {
        Ok(encoded) if encoded.len() > MAX_REQUEST_BYTES => {
            return Response::failure(Status::MalformedRequest);
        }
        Err(_) => return Response::failure(Status::MalformedRequest),
        Ok(_) => {}
    }
    handle_value_checked(value)
}

fn handle_value_checked(value: &Value) -> Response {
    if contains_forbidden_field(value) {
        return Response::failure(Status::MalformedRequest);
    }

    let Some(object) = value.as_object() else {
        return Response::failure(Status::MalformedRequest);
    };

    match object.get("version") {
        Some(Value::Number(version)) if version.as_u64() == Some(u64::from(CONTRACT_VERSION)) => {}
        Some(Value::Number(version)) if version.is_u64() || version.is_i64() => {
            return Response::failure(Status::UnsupportedVersion);
        }
        _ => return Response::failure(Status::MalformedRequest),
    }

    match object.get("operation").and_then(Value::as_str) {
        Some(operation) if Operation::parse(operation).is_some() => {}
        Some(_) => return Response::failure(Status::UnsupportedOperation),
        None => return Response::failure(Status::MalformedRequest),
    }

    let request: Request = match serde_json::from_value(value.clone()) {
        Ok(request) => request,
        Err(_) => return classify_proof_error(object.get("proof")),
    };

    verify_request(&request)
}

fn classify_proof_error(proof: Option<&Value>) -> Response {
    let Some(Value::Object(proof)) = proof else {
        return Response::failure(Status::MalformedRequest);
    };
    match proof.get("chain").and_then(Value::as_str) {
        Some("bitcoin" | "ethereum") => Response::failure(Status::MalformedRequest),
        Some(_) => Response::failure(Status::UnsupportedNetwork),
        None => Response::failure(Status::MalformedRequest),
    }
}

fn verify_request(request: &Request) -> Response {
    if exceeds_limits(&request.proof) {
        return Response::failure(Status::MalformedRequest);
    }

    match &request.proof {
        Proof::Bitcoin {
            network,
            standard,
            address,
            message,
            signature,
        } => verify_bitcoin(network, standard, address, message, signature),
        Proof::Ethereum {
            network,
            standard,
            address,
            message,
            signature,
        } => verify_ethereum(network, standard, address, message, signature),
    }
}

fn verify_bitcoin(
    network: &str,
    standard: &str,
    address: &str,
    message: &str,
    signature: &str,
) -> Response {
    let network = match network.parse::<Network>() {
        Ok(network) => network,
        Err(_) => {
            return Response::failure_with_context(
                Status::UnsupportedNetwork,
                Chain::Bitcoin,
                None,
                None,
            );
        }
    };
    let canonical_network = network.as_str();

    let method = match standard.parse::<VerificationMethod>() {
        Ok(method) => method,
        Err(_) => {
            return Response::failure_with_context(
                Status::UnsupportedStandard,
                Chain::Bitcoin,
                Some(canonical_network),
                None,
            );
        }
    };
    let canonical_standard = method.as_str();

    let parsed = match Address::parse(address, network) {
        Ok(parsed) => parsed,
        Err(error) => {
            return Response::failure_with_context(
                map_bitcoin_error(&error),
                Chain::Bitcoin,
                Some(canonical_network),
                Some(canonical_standard),
            );
        }
    };

    match verify_address_signature(&parsed, message, signature, method) {
        Ok(verified) => Response::verified(
            Chain::Bitcoin,
            verified.network().as_str(),
            verified.method.as_str(),
            verified.address.as_str(),
            Some(verified.address_type().as_str().to_owned()),
            verified.timelock.map(|timelock| TimelockValue {
                lock_time: timelock.lock_time,
                sequence: timelock.sequence,
            }),
        ),
        Err(error) => Response::failure_with_context(
            map_bitcoin_error(&error),
            Chain::Bitcoin,
            Some(canonical_network),
            Some(canonical_standard),
        ),
    }
}

fn verify_ethereum(
    network: &str,
    standard: &str,
    address: &str,
    message: &str,
    signature: &str,
) -> Response {
    if network != "mainnet" {
        return Response::failure_with_context(
            Status::UnsupportedNetwork,
            Chain::Ethereum,
            None,
            None,
        );
    }

    let method = match standard.parse::<EthereumVerificationMethod>() {
        Ok(method) => method,
        Err(_) => {
            return Response::failure_with_context(
                Status::UnsupportedStandard,
                Chain::Ethereum,
                Some("mainnet"),
                None,
            );
        }
    };
    let canonical_standard = method.as_str();

    let parsed = match EthereumAddress::parse(address) {
        Ok(parsed) => parsed,
        Err(error) => {
            return Response::failure_with_context(
                map_ethereum_error(&error),
                Chain::Ethereum,
                Some("mainnet"),
                Some(canonical_standard),
            );
        }
    };

    match verify_ethereum_signature(&parsed, message, signature, method) {
        Ok(verified) => Response::verified(
            Chain::Ethereum,
            "mainnet",
            verified.method.as_str(),
            verified.address.as_str(),
            None,
            None,
        ),
        Err(error) => Response::failure_with_context(
            map_ethereum_error(&error),
            Chain::Ethereum,
            Some("mainnet"),
            Some(canonical_standard),
        ),
    }
}

fn map_bitcoin_error(error: &accredifi_core::BitcoinError) -> Status {
    match error {
        accredifi_core::BitcoinError::InvalidSignature => Status::InvalidSignature,
        accredifi_core::BitcoinError::MalformedProof(_) => Status::MalformedProof,
        accredifi_core::BitcoinError::UnsupportedVerificationMethod(_)
        | accredifi_core::BitcoinError::UnsupportedAddressType(_) => Status::UnsupportedStandard,
        accredifi_core::BitcoinError::InvalidInput(_)
        | accredifi_core::BitcoinError::NetworkMismatch { .. }
        | accredifi_core::BitcoinError::AddressMismatch => Status::MalformedRequest,
    }
}

fn map_ethereum_error(error: &accredifi_core::EthereumError) -> Status {
    match error {
        accredifi_core::EthereumError::InvalidSignature => Status::InvalidSignature,
        accredifi_core::EthereumError::MalformedProof(_) => Status::MalformedProof,
        accredifi_core::EthereumError::UnsupportedVerificationMethod(_) => {
            Status::UnsupportedStandard
        }
        accredifi_core::EthereumError::InvalidInput(_)
        | accredifi_core::EthereumError::InvalidChecksum => Status::MalformedRequest,
    }
}

fn exceeds_limits(proof: &Proof) -> bool {
    proof.network().len() > MAX_IDENTIFIER_LEN
        || proof.standard().len() > MAX_IDENTIFIER_LEN
        || proof.address().len() > MAX_ADDRESS_LEN
        || proof.message().len() > MAX_MESSAGE_LEN
        || proof.signature().len() > MAX_SIGNATURE_LEN
}

fn contains_forbidden_field(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, child)| {
            let normalised = key.to_ascii_lowercase();
            FORBIDDEN_FIELDS.contains(&normalised.as_str())
                || EXTENDED_PUBLIC_KEY_FIELDS.contains(&normalised.as_str())
                || contains_forbidden_field(child)
        }),
        Value::Array(items) => items.iter().any(contains_forbidden_field),
        _ => false,
    }
}
