//! Compatibility fixtures against the commercial Node.js verifier.
//!
//! These fixtures use published or synthetic vectors. They record observed
//! Node.js outcomes so behavioural differences stay explicit.

use accredifi_lambda::handle_str;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct FixtureFile {
    cases: Vec<Fixture>,
}

#[derive(Deserialize)]
struct Fixture {
    name: String,
    chain: String,
    network: String,
    standard: String,
    address: String,
    message: String,
    signature: String,
    lambda_status: String,
    lambda_valid: bool,
    node_outcome: String,
}

#[test]
fn compatibility_fixtures_match_lambda_contract() {
    let fixtures: FixtureFile =
        serde_json::from_str(include_str!("fixtures/compatibility.json")).unwrap();
    for case in fixtures.cases {
        let response = handle_str(
            &json!({
                "version": 1,
                "operation": "verify_signature",
                "proof": {
                    "chain": case.chain,
                    "network": case.network,
                    "standard": case.standard,
                    "address": case.address,
                    "message": case.message,
                    "signature": case.signature
                }
            })
            .to_string(),
        );
        assert_eq!(
            response.status.as_str(),
            case.lambda_status,
            "{}",
            case.name
        );
        assert_eq!(response.valid, case.lambda_valid, "{}", case.name);
        assert!(
            !case.node_outcome.is_empty(),
            "{} must record the observed Node.js outcome",
            case.name
        );
    }
}
