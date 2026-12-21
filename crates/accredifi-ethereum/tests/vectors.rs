use accredifi_ethereum::{
    Address, VerificationMethod, verify_address_signature, verify_personal_sign,
};
use secp256k1::{Message, Secp256k1, SecretKey};
use tiny_keccak::{Hasher, Keccak};

/// Official EIP-55 test vectors from https://eips.ethereum.org/EIPS/eip-55.
const EIP55_VECTORS: &[&str] = &[
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
    "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
    "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    "0x52908400098527886E0F7030069857D2E4169EE7",
    "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
    "0xde709f2102306220921060314715629080e2fb77",
    "0x27b1fdb04752bbc536007a920d24acb045561c26",
];

#[test]
fn eip55_published_checksum_vectors() {
    for &expected in EIP55_VECTORS {
        let parsed = Address::parse(expected).expect("valid EIP-55 vector");
        assert_eq!(parsed.as_str(), expected);

        // Lowercase and uppercase inputs canonicalise to the exact EIP-55 checksum.
        let lower = format!("0x{}", expected[2..].to_ascii_lowercase());
        let upper = format!("0x{}", expected[2..].to_ascii_uppercase());
        assert_eq!(Address::parse(&lower).unwrap().as_str(), expected);
        assert_eq!(Address::parse(&upper).unwrap().as_str(), expected);
        assert_eq!(Address::parse(&lower).unwrap(), parsed);
    }
}

#[test]
fn eip191_published_ethers_and_geth_vector() {
    // Published Ethers.js / Geth personal_sign vector for "hello world":
    // Private key: 0x0123456789012345678901234567890123456789012345678901234567890123
    // Address:     0x14791697260E4c9A71f18484C9f997B308e59325
    let address = Address::parse("0x14791697260E4c9A71f18484C9f997B308e59325").unwrap();
    let signature = "0xddd0a7290af9526056b4e35a077b9a11b513aa0028ec6c9880948544508f3c63265e99e47ad31bb2cab9646c504576b3abc6939a1710afc08cbf3034d73214b81c";

    let verified = verify_personal_sign(&address, "hello world", signature)
        .expect("published Ethers.js EIP-191 vector");
    assert_eq!(verified.address, address);
    assert_eq!(verified.method, VerificationMethod::PersonalSign);

    verify_address_signature(
        &address,
        "hello world",
        signature,
        VerificationMethod::PersonalSign,
    )
    .unwrap();
}

#[test]
fn verifies_all_accredifi_adapter_formats_and_eip2098_and_utf8() {
    let secp = Secp256k1::new();
    let secret = SecretKey::from_slice(&[0x42; 32]).unwrap();
    let pubkey = secret.public_key(&secp);
    let uncompressed = pubkey.serialize_uncompressed();
    let pubkey_hash = keccak256(&[&uncompressed[1..]]);
    let mut addr_bytes = [0u8; 20];
    addr_bytes.copy_from_slice(&pubkey_hash[12..32]);
    let address = Address::from_bytes(addr_bytes);

    // Multi-byte UTF-8 message ensures byte length (not char count) is hashed per EIP-191.
    let message = "ACCREDIFI-CHALLENGE\nUTF-8: öäü 测试 \u{1F604}\n";
    let len_str = message.len().to_string();
    let digest = keccak256(&[
        b"\x19Ethereum Signed Message:\n",
        len_str.as_bytes(),
        message.as_bytes(),
    ]);

    let (recid, compact) = secp
        .sign_ecdsa_recoverable(&Message::from_digest(digest), &secret)
        .serialize_compact();
    let y_parity = recid.to_i32() as u8;

    // 1. MetaMask format: 0x-prefixed 65-byte hex with v = 27 or 28.
    let mut sig_27 = [0u8; 65];
    sig_27[..64].copy_from_slice(&compact);
    sig_27[64] = 27 + y_parity;
    let metamask_sig = format!("0x{}", hex::encode(sig_27));
    verify_personal_sign(&address, message, &metamask_sig).expect("MetaMask 0x + v=27/28");

    // 2. Trezor format: unprefixed 65-byte hex with v = 27 or 28.
    let trezor_sig = hex::encode(sig_27);
    verify_personal_sign(&address, message, &trezor_sig).expect("Trezor unprefixed v=27/28");

    // 3. Ledger / BitBox format: unprefixed 65-byte hex with v = 00 or 01.
    let mut sig_00 = [0u8; 65];
    sig_00[..64].copy_from_slice(&compact);
    sig_00[64] = y_parity;
    let ledger_sig = hex::encode(sig_00);
    verify_personal_sign(&address, message, &ledger_sig).expect("Ledger/BitBox unprefixed v=0/1");

    // 4. EIP-2098 compact 64-byte signature (with and without 0x).
    let mut eip2098 = compact;
    assert_eq!(eip2098[32] & 0x80, 0, "libsecp256k1 produces low-s");
    eip2098[32] |= y_parity << 7;
    let eip2098_prefixed = format!("0x{}", hex::encode(eip2098));
    let eip2098_unprefixed = hex::encode(eip2098);
    verify_personal_sign(&address, message, &eip2098_prefixed).expect("EIP-2098 0x");
    verify_personal_sign(&address, message, &eip2098_unprefixed).expect("EIP-2098 unprefixed");

    // 5. Whitespace around signature is tolerated.
    verify_personal_sign(&address, message, &format!("  {metamask_sig}\n")).unwrap();
}

fn keccak256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}
