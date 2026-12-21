#![no_main]

use accredifi_core::{ChallengeExpectation, parse_challenge, validate_challenge};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = core::str::from_utf8(data) {
        let _ = parse_challenge(input);
        let expectation = ChallengeExpectation {
            domain: "verify.example".to_owned(),
            audience: "accredifi-app".to_owned(),
            purpose: "wallet-control".to_owned(),
            chain: "bitcoin".to_owned(),
            network: "bitcoin".to_owned(),
            address: Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_owned()),
            now: 1_700_000_000,
        };
        let _ = validate_challenge(input, &expectation);
    }
});
