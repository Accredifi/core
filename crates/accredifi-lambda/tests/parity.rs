use accredifi_bitcoin::{Address, Network, VerificationMethod, verify_address_signature};
use accredifi_ethereum::{
    Address as EthereumAddress, VerificationMethod as EthereumVerificationMethod,
    verify_address_signature as verify_ethereum,
};
use accredifi_lambda::handle_str;
use serde_json::json;

#[test]
fn lambda_adapter_matches_native_bitcoin_and_ethereum_results() {
    let address = Address::parse("15hETetDmcXm1mM4sEf7U2KXC9hDHFMSzz", Network::Bitcoin).unwrap();
    let message = "Chancellor on brink of second bailout for banks";
    let signature =
        "H/9jMOnj4MFbH3d7t4yCQ9i7DgZU/VZ278w3+ySv2F4yIsdqjsc5ng3kmN8OZAThgyfCZOQxZCWza9V5XzlVY0Y=";
    let native = verify_address_signature(&address, message, signature, VerificationMethod::Legacy);
    let lambda = handle_str(
        &json!({
            "version": 1,
            "operation": "verify_signature",
            "proof": {
                "chain": "bitcoin",
                "network": "bitcoin",
                "standard": "legacy",
                "address": address.as_str(),
                "message": message,
                "signature": signature
            }
        })
        .to_string(),
    );
    assert!(native.is_ok());
    assert!(lambda.valid);
    assert_eq!(
        lambda.address.as_deref(),
        Some(native.unwrap().address.as_str())
    );

    let native_fail = verify_address_signature(
        &address,
        "wrong message",
        signature,
        VerificationMethod::Legacy,
    );
    let lambda_fail = handle_str(
        &json!({
            "version": 1,
            "operation": "verify_signature",
            "proof": {
                "chain": "bitcoin",
                "network": "bitcoin",
                "standard": "legacy",
                "address": address.as_str(),
                "message": "wrong message",
                "signature": signature
            }
        })
        .to_string(),
    );
    assert!(native_fail.is_err());
    assert!(!lambda_fail.valid);

    let eth_address = EthereumAddress::parse("0x14791697260E4c9A71f18484C9f997B308e59325").unwrap();
    let eth_sig = "0xddd0a7290af9526056b4e35a077b9a11b513aa0028ec6c9880948544508f3c63265e99e47ad31bb2cab9646c504576b3abc6939a1710afc08cbf3034d73214b81c";
    let native_eth = verify_ethereum(
        &eth_address,
        "hello world",
        eth_sig,
        EthereumVerificationMethod::PersonalSign,
    );
    let lambda_eth = handle_str(
        &json!({
            "version": 1,
            "operation": "verify_signature",
            "proof": {
                "chain": "ethereum",
                "network": "mainnet",
                "standard": "personal_sign",
                "address": eth_address.as_str(),
                "message": "hello world",
                "signature": eth_sig
            }
        })
        .to_string(),
    );
    assert!(native_eth.is_ok());
    assert!(lambda_eth.valid);
    assert_eq!(
        lambda_eth.address.as_deref(),
        Some(native_eth.unwrap().address.as_str())
    );
}

#[test]
fn bip322_vectors_match_native_core() {
    let basic: serde_json::Value = serde_json::from_str(include_str!(
        "../../../test-vectors/bip322-basic-test-vectors.json"
    ))
    .unwrap();
    for vector in basic["simple"].as_array().unwrap() {
        if vector["type"] == "p2wsh-multisig-3of3" {
            continue;
        }
        let address = vector["address"].as_str().unwrap();
        let message = vector["message"].as_str().unwrap();
        for signature in vector["bip322_signatures"].as_array().unwrap() {
            let signature = signature.as_str().unwrap();
            let parsed = Address::parse(address, Network::Bitcoin).unwrap();
            let native = accredifi_bitcoin::verify_bip322(&parsed, message, signature);
            let lambda = handle_str(
                &json!({
                    "version": 1,
                    "operation": "verify_signature",
                    "proof": {
                        "chain": "bitcoin",
                        "network": "bitcoin",
                        "standard": "bip322",
                        "address": address,
                        "message": message,
                        "signature": signature
                    }
                })
                .to_string(),
            );
            assert_eq!(native.is_ok(), lambda.valid, "{address} {message}");
        }
    }
}
