use accredifi_core::{
    ChallengeExpectation, ChallengeParams, Error, build_challenge, parse_challenge,
    validate_challenge,
};

fn params() -> ChallengeParams {
    ChallengeParams {
        domain: "verify.example".to_owned(),
        audience: "accredifi-app".to_owned(),
        purpose: "wallet-control".to_owned(),
        chain: "bitcoin".to_owned(),
        network: "bitcoin".to_owned(),
        address: Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_owned()),
        expires_at: 1_800_000_000,
        nonce: [0x11; 32],
    }
}

fn expectation() -> ChallengeExpectation {
    ChallengeExpectation {
        domain: "verify.example".to_owned(),
        audience: "accredifi-app".to_owned(),
        purpose: "wallet-control".to_owned(),
        chain: "bitcoin".to_owned(),
        network: "bitcoin".to_owned(),
        address: Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_owned()),
        now: 1_799_999_999,
    }
}

#[test]
fn builds_and_validates_canonical_challenge() {
    let message = build_challenge(&params()).unwrap();
    assert!(message.starts_with("ACCREDIFI-CHALLENGE\n"));
    assert!(message.contains("domain:verify.example\n"));
    assert!(!message.contains('@'));

    let parsed = parse_challenge(&message).unwrap();
    assert_eq!(parsed.purpose, "wallet-control");
    assert_eq!(parsed.nonce, "11".repeat(32));

    validate_challenge(&message, &expectation()).unwrap();

    // Unbound challenge (address: None) round-trips when expected address is also None.
    let mut unbound_params = params();
    unbound_params.address = None;
    let unbound_msg = build_challenge(&unbound_params).unwrap();
    let mut unbound_exp = expectation();
    unbound_exp.address = None;
    let validated = validate_challenge(&unbound_msg, &unbound_exp).unwrap();
    assert_eq!(validated.address, None);
}

#[test]
fn rejects_expiry_and_all_binding_mismatches() {
    let message = build_challenge(&params()).unwrap();

    // Expired at exact boundary (now == expires_at).
    let mut exp = expectation();
    exp.now = 1_800_000_000;
    assert_eq!(
        validate_challenge(&message, &exp).unwrap_err(),
        Error::ChallengeExpired
    );

    // Domain mismatch.
    let mut exp = expectation();
    exp.domain = "other.example".to_owned();
    assert!(matches!(
        validate_challenge(&message, &exp).unwrap_err(),
        Error::InvalidChallenge(_)
    ));

    // Audience mismatch.
    let mut exp = expectation();
    exp.audience = "other-app".to_owned();
    assert!(matches!(
        validate_challenge(&message, &exp).unwrap_err(),
        Error::InvalidChallenge(_)
    ));

    // Purpose mismatch.
    let mut exp = expectation();
    exp.purpose = "other-purpose".to_owned();
    assert!(matches!(
        validate_challenge(&message, &exp).unwrap_err(),
        Error::InvalidChallenge(_)
    ));

    // Chain mismatch.
    let mut exp = expectation();
    exp.chain = "ethereum".to_owned();
    assert!(matches!(
        validate_challenge(&message, &exp).unwrap_err(),
        Error::InvalidChallenge(_)
    ));

    // Network mismatch (prevents testnet challenge replay on mainnet).
    let mut exp = expectation();
    exp.network = "testnet".to_owned();
    assert!(matches!(
        validate_challenge(&message, &exp).unwrap_err(),
        Error::InvalidChallenge(_)
    ));

    // Address mismatch (wrong address, or bound vs unbound in both directions).
    let mut exp = expectation();
    exp.address = Some("bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l".to_owned());
    assert!(matches!(
        validate_challenge(&message, &exp).unwrap_err(),
        Error::InvalidChallenge(_)
    ));

    let mut exp = expectation();
    exp.address = None;
    assert!(matches!(
        validate_challenge(&message, &exp).unwrap_err(),
        Error::InvalidChallenge(_)
    ));

    let mut unbound_params = params();
    unbound_params.address = None;
    let unbound_msg = build_challenge(&unbound_params).unwrap();
    assert!(matches!(
        validate_challenge(&unbound_msg, &expectation()).unwrap_err(),
        Error::InvalidChallenge(_)
    ));
}

#[test]
fn rejects_non_canonical_and_malformed_challenges() {
    let valid = build_challenge(&params()).unwrap();

    // Missing header / garbage.
    assert!(matches!(
        parse_challenge("not a challenge").unwrap_err(),
        Error::InvalidChallenge(_)
    ));

    // CRLF line endings.
    let crlf = valid.replace('\n', "\r\n");
    assert!(matches!(
        parse_challenge(&crlf).unwrap_err(),
        Error::InvalidChallenge(_)
    ));

    // Missing trailing newline.
    let no_trailing = valid.trim_end_matches('\n');
    assert!(matches!(
        parse_challenge(no_trailing).unwrap_err(),
        Error::InvalidChallenge(_)
    ));

    // Extra trailing blank line.
    let extra_blank = format!("{valid}\n");
    assert!(matches!(
        parse_challenge(&extra_blank).unwrap_err(),
        Error::InvalidChallenge(_)
    ));

    // Extra unknown field appended.
    let unknown_field = format!("{valid}extra:injected\n");
    assert!(matches!(
        parse_challenge(&unknown_field).unwrap_err(),
        Error::InvalidChallenge(_)
    ));

    // Blank line inserted between fields.
    let inserted_blank = valid.replacen("\ndomain:", "\n\ndomain:", 1);
    assert!(matches!(
        parse_challenge(&inserted_blank).unwrap_err(),
        Error::InvalidChallenge(_)
    ));

    // Reordered fields (swap domain and audience).
    let reordered = valid.replace(
        "domain:verify.example\naudience:accredifi-app\n",
        "audience:accredifi-app\ndomain:verify.example\n",
    );
    assert!(matches!(
        parse_challenge(&reordered).unwrap_err(),
        Error::InvalidChallenge(_)
    ));

    // Uppercase hex nonce rejected.
    let upper_nonce = valid.replace(&"11".repeat(32), &"AA".repeat(32));
    assert!(matches!(
        parse_challenge(&upper_nonce).unwrap_err(),
        Error::InvalidChallenge(_)
    ));

    // All-zero nonce rejected in both parse and build.
    let zero_nonce = valid.replace(&"11".repeat(32), &"00".repeat(32));
    assert!(matches!(
        parse_challenge(&zero_nonce).unwrap_err(),
        Error::InvalidChallenge(_)
    ));
    let mut bad_params = params();
    bad_params.nonce = [0u8; 32];
    assert!(matches!(
        build_challenge(&bad_params).unwrap_err(),
        Error::InvalidChallenge(_)
    ));

    // Zero or non-canonical expires_at rejected.
    let mut bad_params = params();
    bad_params.expires_at = 0;
    assert!(matches!(
        build_challenge(&bad_params).unwrap_err(),
        Error::InvalidChallenge(_)
    ));
    for bad_ts in ["0", "01800000000", "+1800000000"] {
        let tampered = valid.replace("expires_at:1800000000", &format!("expires_at:{bad_ts}"));
        assert!(matches!(
            parse_challenge(&tampered).unwrap_err(),
            Error::InvalidChallenge(_)
        ));
    }

    // Disallowed characters in tokens (spaces, control chars, Unicode bidi override, colons).
    for bad_domain in [
        "verify.example extra",
        "verify.example\t",
        "verify\u{202E}example",
        "verify:8080",
    ] {
        let mut p = params();
        p.domain = bad_domain.to_owned();
        assert!(matches!(
            build_challenge(&p).unwrap_err(),
            Error::InvalidChallenge(_)
        ));
    }

    // Oversized challenge rejected.
    let huge = "A".repeat(20_000);
    assert!(matches!(
        parse_challenge(&huge).unwrap_err(),
        Error::InvalidChallenge(_)
    ));

    // Error message must not echo untrusted secret/malformed payload.
    let secret = "SENSITIVE_LINE_CONTENT_12345";
    let err = parse_challenge(&format!("ACCREDIFI-CHALLENGE\n{secret}\n")).unwrap_err();
    assert!(!err.to_string().contains(secret));
}
