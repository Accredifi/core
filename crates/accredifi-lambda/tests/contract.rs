use accredifi_lambda::{Status, handle_str};
use serde_json::{Value, json};

const ELECTRUM_ADDRESS: &str = "15hETetDmcXm1mM4sEf7U2KXC9hDHFMSzz";
const ELECTRUM_MESSAGE: &str = "Chancellor on brink of second bailout for banks";
const ELECTRUM_SIG: &str =
    "H/9jMOnj4MFbH3d7t4yCQ9i7DgZU/VZ278w3+ySv2F4yIsdqjsc5ng3kmN8OZAThgyfCZOQxZCWza9V5XzlVY0Y=";
const ETH_ADDRESS: &str = "0x14791697260E4c9A71f18484C9f997B308e59325";
const ETH_SIG: &str = "0xddd0a7290af9526056b4e35a077b9a11b513aa0028ec6c9880948544508f3c63265e99e47ad31bb2cab9646c504576b3abc6939a1710afc08cbf3034d73214b81c";
const BIP322_ADDRESS: &str = "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l";
const BIP322_SIG: &str = "smpAkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";
const P2TR_ADDRESS: &str = "bc1pss0zhytly75awhm6x2hhvd5lnzv3vssgrf9axfheq8ldyzn88ges79fler";
const P2TR_SIG: &str =
    "AUCJYOwOjxYAvatTAGYaVlNXBVyFuc4MwNQkOuK2tl8xhfKDONd0NjfYyNSYcRqeCp8hsAnCEPHAVEkO9h6vbQ/R";

fn bitcoin_request(standard: &str, address: &str, message: &str, signature: &str) -> String {
    json!({
        "version": 1,
        "operation": "verify_signature",
        "proof": {
            "chain": "bitcoin",
            "network": "bitcoin",
            "standard": standard,
            "address": address,
            "message": message,
            "signature": signature
        }
    })
    .to_string()
}

fn ethereum_request(address: &str, message: &str, signature: &str) -> String {
    json!({
        "version": 1,
        "operation": "verify_signature",
        "proof": {
            "chain": "ethereum",
            "network": "mainnet",
            "standard": "personal_sign",
            "address": address,
            "message": message,
            "signature": signature
        }
    })
    .to_string()
}

fn parse(payload: &str) -> Value {
    serde_json::to_value(handle_str(payload)).unwrap()
}

#[test]
fn verifies_legacy_bitcoin_electrum_vector() {
    let response = parse(&bitcoin_request(
        "legacy",
        ELECTRUM_ADDRESS,
        ELECTRUM_MESSAGE,
        ELECTRUM_SIG,
    ));
    assert_eq!(response["status"], "verified");
    assert_eq!(response["valid"], true);
    assert_eq!(response["chain"], "bitcoin");
    assert_eq!(response["network"], "bitcoin");
    assert_eq!(response["standard"], "legacy");
    assert_eq!(response["address"], ELECTRUM_ADDRESS);
    assert_eq!(response["address_type"], "p2pkh");
    assert!(response.get("timelock").is_none());
}

#[test]
fn verifies_bip322_p2wpkh_and_p2tr_vectors() {
    let p2wpkh = parse(&bitcoin_request(
        "bip322",
        BIP322_ADDRESS,
        "Hello World",
        BIP322_SIG,
    ));
    assert_eq!(p2wpkh["status"], "verified");
    assert_eq!(p2wpkh["standard"], "bip322");
    assert_eq!(p2wpkh["address_type"], "p2wpkh");
    assert_eq!(p2wpkh["timelock"]["lock_time"], 0);

    let p2tr = parse(&bitcoin_request(
        "bip322",
        P2TR_ADDRESS,
        "No prefix fallback",
        P2TR_SIG,
    ));
    assert_eq!(p2tr["status"], "verified");
    assert_eq!(p2tr["address_type"], "p2tr");
}

#[test]
fn verifies_ethereum_personal_sign_vector() {
    let response = parse(&ethereum_request(ETH_ADDRESS, "hello world", ETH_SIG));
    assert_eq!(response["status"], "verified");
    assert_eq!(response["valid"], true);
    assert_eq!(response["chain"], "ethereum");
    assert_eq!(response["network"], "mainnet");
    assert_eq!(response["standard"], "personal_sign");
    assert_eq!(response["address"], ETH_ADDRESS);
}

#[test]
fn rejects_invalid_bitcoin_and_ethereum_signatures() {
    let bitcoin = parse(&bitcoin_request(
        "legacy",
        ELECTRUM_ADDRESS,
        "a different message",
        ELECTRUM_SIG,
    ));
    assert_eq!(bitcoin["status"], "invalid_signature");
    assert_eq!(bitcoin["valid"], false);

    let ethereum = parse(&ethereum_request(ETH_ADDRESS, "hello world!", ETH_SIG));
    assert_eq!(ethereum["status"], "invalid_signature");
    assert_eq!(ethereum["valid"], false);
}

#[test]
fn rejects_incorrect_addresses() {
    let bitcoin = parse(&bitcoin_request(
        "legacy",
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        ELECTRUM_MESSAGE,
        ELECTRUM_SIG,
    ));
    assert_eq!(bitcoin["status"], "invalid_signature");
    assert_eq!(bitcoin["valid"], false);

    let ethereum = parse(&ethereum_request(
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "hello world",
        ETH_SIG,
    ));
    assert_eq!(ethereum["status"], "invalid_signature");
    assert_eq!(ethereum["valid"], false);
}

#[test]
fn rejects_malformed_signatures() {
    let bitcoin = parse(&bitcoin_request(
        "legacy",
        ELECTRUM_ADDRESS,
        ELECTRUM_MESSAGE,
        "not-a-signature",
    ));
    assert_eq!(bitcoin["status"], "malformed_proof");
    assert_eq!(bitcoin["valid"], false);

    let ethereum = parse(&ethereum_request(ETH_ADDRESS, "hello world", "0x1234"));
    assert_eq!(ethereum["status"], "malformed_proof");
    assert_eq!(ethereum["valid"], false);
}

#[test]
fn does_not_fall_back_between_bitcoin_standards() {
    let response = parse(&bitcoin_request(
        "bip322",
        ELECTRUM_ADDRESS,
        ELECTRUM_MESSAGE,
        ELECTRUM_SIG,
    ));
    assert_eq!(response["valid"], false);
    assert_ne!(response["status"], "verified");
}

#[test]
fn rejects_unsupported_networks_standards_versions_and_operations() {
    let network = parse(
        &json!({
            "version": 1,
            "operation": "verify_signature",
            "proof": {
                "chain": "bitcoin",
                "network": "bitcoin-mainnet",
                "standard": "legacy",
                "address": ELECTRUM_ADDRESS,
                "message": ELECTRUM_MESSAGE,
                "signature": ELECTRUM_SIG
            }
        })
        .to_string(),
    );
    assert_eq!(network["status"], "unsupported_network");
    assert_eq!(network["valid"], false);

    let standard = parse(&bitcoin_request(
        "bip137",
        ELECTRUM_ADDRESS,
        ELECTRUM_MESSAGE,
        ELECTRUM_SIG,
    ));
    assert_eq!(standard["status"], "unsupported_standard");

    let version = parse(
        &json!({
            "version": 2,
            "operation": "verify_signature",
            "proof": {
                "chain": "bitcoin",
                "network": "bitcoin",
                "standard": "legacy",
                "address": ELECTRUM_ADDRESS,
                "message": ELECTRUM_MESSAGE,
                "signature": ELECTRUM_SIG
            }
        })
        .to_string(),
    );
    assert_eq!(version["status"], "unsupported_version");

    let operation = parse(
        &json!({
            "version": 1,
            "operation": "verify_membership",
            "proof": {
                "chain": "bitcoin",
                "network": "bitcoin",
                "standard": "legacy",
                "address": ELECTRUM_ADDRESS,
                "message": ELECTRUM_MESSAGE,
                "signature": ELECTRUM_SIG
            }
        })
        .to_string(),
    );
    assert_eq!(operation["status"], "unsupported_operation");

    let chain = parse(
        &json!({
            "version": 1,
            "operation": "verify_signature",
            "proof": {
                "chain": "solana",
                "network": "mainnet",
                "standard": "legacy",
                "address": ELECTRUM_ADDRESS,
                "message": ELECTRUM_MESSAGE,
                "signature": ELECTRUM_SIG
            }
        })
        .to_string(),
    );
    assert_eq!(chain["status"], "unsupported_network");
}

#[test]
fn rejects_malformed_requests_unknown_fields_and_secret_material() {
    assert_eq!(handle_str("not-json").status, Status::MalformedRequest);
    assert_eq!(handle_str("[]").status, Status::MalformedRequest);
    assert_eq!(
        handle_str(r#"{"version":1,"operation":"verify_signature"}"#).status,
        Status::MalformedRequest
    );

    let unknown = parse(
        &json!({
            "version": 1,
            "operation": "verify_signature",
            "extra": true,
            "proof": {
                "chain": "bitcoin",
                "network": "bitcoin",
                "standard": "legacy",
                "address": ELECTRUM_ADDRESS,
                "message": ELECTRUM_MESSAGE,
                "signature": ELECTRUM_SIG
            }
        })
        .to_string(),
    );
    assert_eq!(unknown["status"], "malformed_request");

    let secret = parse(
        &json!({
            "version": 1,
            "operation": "verify_signature",
            "private_key": "should-never-be-accepted",
            "proof": {
                "chain": "bitcoin",
                "network": "bitcoin",
                "standard": "legacy",
                "address": ELECTRUM_ADDRESS,
                "message": ELECTRUM_MESSAGE,
                "signature": ELECTRUM_SIG
            }
        })
        .to_string(),
    );
    assert_eq!(secret["status"], "malformed_request");

    let xpub = parse(
        &json!({
            "version": 1,
            "operation": "verify_signature",
            "proof": {
                "chain": "bitcoin",
                "network": "bitcoin",
                "standard": "legacy",
                "address": ELECTRUM_ADDRESS,
                "message": ELECTRUM_MESSAGE,
                "signature": ELECTRUM_SIG,
                "xpub": "xpub-should-never-be-accepted"
            }
        })
        .to_string(),
    );
    assert_eq!(xpub["status"], "malformed_request");
}

#[test]
fn rejects_oversized_inputs() {
    let oversized_message = "a".repeat(accredifi_lambda::MAX_MESSAGE_LEN + 1);
    let response = parse(&bitcoin_request(
        "legacy",
        ELECTRUM_ADDRESS,
        &oversized_message,
        ELECTRUM_SIG,
    ));
    assert_eq!(response["status"], "malformed_request");
    assert_eq!(response["valid"], false);

    let oversized_payload = "x".repeat(accredifi_lambda::MAX_REQUEST_BYTES + 1);
    assert_eq!(
        accredifi_lambda::handle_bytes(oversized_payload.as_bytes()).status,
        Status::MalformedRequest
    );
}

#[test]
fn error_responses_never_report_valid_true() {
    for payload in [
        "not-json",
        r#"{"version":2,"operation":"verify_signature","proof":{"chain":"bitcoin","network":"bitcoin","standard":"legacy","address":"x","message":"y","signature":"z"}}"#,
        &bitcoin_request("legacy", ELECTRUM_ADDRESS, "wrong", ELECTRUM_SIG),
    ] {
        let response = handle_str(payload);
        assert!(!response.valid);
        assert_ne!(response.status, Status::Verified);
        let encoded = serde_json::to_value(&response).unwrap();
        assert_eq!(encoded["valid"], false);
        assert_eq!(encoded["version"], 1);
        assert!(encoded.get("status").is_some());
    }
}

#[test]
fn ethereum_alias_eip191_canonicalises_to_personal_sign() {
    let response = parse(
        &json!({
            "version": 1,
            "operation": "verify_signature",
            "proof": {
                "chain": "ethereum",
                "network": "mainnet",
                "standard": "eip191",
                "address": ETH_ADDRESS,
                "message": "hello world",
                "signature": ETH_SIG
            }
        })
        .to_string(),
    );
    assert_eq!(response["status"], "verified");
    assert_eq!(response["standard"], "personal_sign");
}

#[test]
fn rejects_invalid_ethereum_checksum_and_unsupported_eth_network() {
    let checksum = parse(&ethereum_request(
        "0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "hello world",
        ETH_SIG,
    ));
    assert_eq!(checksum["status"], "malformed_request");

    let network = parse(
        &json!({
            "version": 1,
            "operation": "verify_signature",
            "proof": {
                "chain": "ethereum",
                "network": "sepolia",
                "standard": "personal_sign",
                "address": ETH_ADDRESS,
                "message": "hello world",
                "signature": ETH_SIG
            }
        })
        .to_string(),
    );
    assert_eq!(network["status"], "unsupported_network");
    assert!(network.get("network").is_none());
    assert!(network.get("standard").is_none());
}

#[test]
fn rejects_non_integer_version_and_does_not_echo_unvalidated_fields() {
    let float_version = parse(
        &json!({
            "version": 1.5,
            "operation": "verify_signature",
            "proof": {
                "chain": "bitcoin",
                "network": "bitcoin",
                "standard": "legacy",
                "address": ELECTRUM_ADDRESS,
                "message": ELECTRUM_MESSAGE,
                "signature": ELECTRUM_SIG
            }
        })
        .to_string(),
    );
    assert_eq!(float_version["status"], "malformed_request");

    let oversized_network = "n".repeat(128);
    let oversized = parse(
        &json!({
            "version": 1,
            "operation": "verify_signature",
            "proof": {
                "chain": "bitcoin",
                "network": oversized_network,
                "standard": "legacy",
                "address": ELECTRUM_ADDRESS,
                "message": ELECTRUM_MESSAGE,
                "signature": ELECTRUM_SIG
            }
        })
        .to_string(),
    );
    assert_eq!(oversized["status"], "malformed_request");
    assert!(oversized.get("network").is_none());
    assert!(oversized.get("standard").is_none());

    let bad_standard = parse(&bitcoin_request(
        "untrusted-standard",
        ELECTRUM_ADDRESS,
        ELECTRUM_MESSAGE,
        ELECTRUM_SIG,
    ));
    assert_eq!(bad_standard["status"], "unsupported_standard");
    assert_eq!(bad_standard["network"], "bitcoin");
    assert!(bad_standard.get("standard").is_none());

    let canonical_alias_failure = parse(
        &json!({
            "version": 1,
            "operation": "verify_signature",
            "proof": {
                "chain": "ethereum",
                "network": "mainnet",
                "standard": "eip191",
                "address": ETH_ADDRESS,
                "message": "wrong message",
                "signature": ETH_SIG
            }
        })
        .to_string(),
    );
    assert_eq!(canonical_alias_failure["status"], "invalid_signature");
    assert_eq!(canonical_alias_failure["standard"], "personal_sign");
}
