use accredifi_ethereum::{Address, Error, VerificationMethod, verify_personal_sign};

const VALID_ADDR: &str = "0x14791697260E4c9A71f18484C9f997B308e59325";
const VALID_SIG: &str = "0xddd0a7290af9526056b4e35a077b9a11b513aa0028ec6c9880948544508f3c63265e99e47ad31bb2cab9646c504576b3abc6939a1710afc08cbf3034d73214b81c";

#[test]
fn rejects_invalid_eip55_checksum_and_malformed_addresses() {
    // Flip a single letter's case in a valid EIP-55 mixed-case address.
    let bad_checksum = "0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    assert_eq!(
        Address::parse(bad_checksum).unwrap_err(),
        Error::InvalidChecksum
    );

    // Missing 0x prefix.
    assert!(matches!(
        Address::parse("5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").unwrap_err(),
        Error::InvalidInput(_)
    ));

    // Wrong length (short, long, oversized).
    assert!(matches!(
        Address::parse("0x1234").unwrap_err(),
        Error::InvalidInput(_)
    ));
    assert!(matches!(
        Address::parse(&format!("0x{}", "a".repeat(41))).unwrap_err(),
        Error::InvalidInput(_)
    ));
    assert!(matches!(
        Address::parse(&format!("0x{}", "a".repeat(500))).unwrap_err(),
        Error::InvalidInput(_)
    ));

    // Non-hex characters.
    assert!(matches!(
        Address::parse("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeZ").unwrap_err(),
        Error::InvalidInput(_)
    ));
}

#[test]
fn rejects_wrong_address_altered_message_and_malformed_signatures() {
    let address = Address::parse(VALID_ADDR).unwrap();
    let other_address = Address::parse("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").unwrap();

    // Wrong address.
    assert_eq!(
        verify_personal_sign(&other_address, "hello world", VALID_SIG).unwrap_err(),
        Error::InvalidSignature
    );

    // Zero address never verifies.
    let zero_addr = Address::parse("0x0000000000000000000000000000000000000000").unwrap();
    assert_eq!(
        verify_personal_sign(&zero_addr, "hello world", VALID_SIG).unwrap_err(),
        Error::InvalidSignature
    );

    // Altered message.
    assert_eq!(
        verify_personal_sign(&address, "hello world!", VALID_SIG).unwrap_err(),
        Error::InvalidSignature
    );

    // Empty / whitespace / truncated / oversized / non-hex signatures.
    for bad in [
        "",
        "   ",
        "0x",
        "0x1234",
        &format!("0x{}", "a".repeat(127)),
        &format!("0x{}", "a".repeat(129)),
        &format!("0x{}", "a".repeat(132)),
        &format!("0x{}", "a".repeat(500)),
        &format!("0x{}", "g".repeat(130)),
    ] {
        assert!(
            matches!(
                verify_personal_sign(&address, "Hello World", bad).unwrap_err(),
                Error::MalformedProof(_)
            ),
            "expected MalformedProof for {bad}"
        );
    }

    // Invalid v values (2, 26, 29, 37 EIP-155, 255) must be rejected.
    let prefix_rs = &VALID_SIG[..130]; // 0x + 128 hex chars (r || s)
    for bad_v in ["02", "1a", "1d", "25", "ff"] {
        let tampered = format!("{prefix_rs}{bad_v}");
        assert!(
            matches!(
                verify_personal_sign(&address, "Hello World", &tampered).unwrap_err(),
                Error::MalformedProof(_)
            ),
            "expected MalformedProof for v=0x{bad_v}"
        );
    }

    // All-zero r and s rejected.
    let zero_sig = format!("0x{}1b", "00".repeat(64));
    assert!(matches!(
        verify_personal_sign(&address, "Hello World", &zero_sig).unwrap_err(),
        Error::MalformedProof(_)
    ));

    // EIP-2098 compact signature with s > n/2 (high-s with yParity=0) rejected.
    let non_canonical_eip2098 = format!(
        "0x{}7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1",
        "11".repeat(32)
    );
    assert!(matches!(
        verify_personal_sign(&address, "Hello World", &non_canonical_eip2098).unwrap_err(),
        Error::MalformedProof(_)
    ));

    // Unsupported verification method.
    assert!(matches!(
        "eip712".parse::<VerificationMethod>().unwrap_err(),
        Error::UnsupportedVerificationMethod(_)
    ));
}
