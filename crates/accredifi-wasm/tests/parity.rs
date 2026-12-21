use accredifi_bitcoin::{
    Address, Branch, ExtendedPublicKey, Network, ScriptType, derive_address, verify_bip322,
    verify_derived_membership, verify_legacy,
};
use accredifi_core::{ChallengeExpectation, ChallengeParams, build_challenge, validate_challenge};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sign_message::signed_msg_hash;
use serde_json::Value;
use std::str::FromStr;

const ACCOUNT: &str = "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH";
const MASTER_XPRV: &str = "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U";

#[test]
fn native_and_wasm_exports_have_full_parity() {
    // 1. parse_address
    let parsed = Address::parse(
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        Network::Bitcoin,
    )
    .unwrap();
    let envelope: Value =
        serde_json::from_str(&accredifi_wasm::parse_address(parsed.as_str(), "bitcoin")).unwrap();
    assert_eq!(envelope["ok"], true);
    assert_eq!(envelope["value"]["address"], parsed.as_str());
    assert_eq!(envelope["value"]["network"], "bitcoin");
    assert_eq!(envelope["value"]["address_type"], "p2wpkh");

    let bad_net: Value =
        serde_json::from_str(&accredifi_wasm::parse_address(parsed.as_str(), "testnet")).unwrap();
    assert_eq!(bad_net["ok"], false);
    assert_eq!(bad_net["error"]["code"], "network_mismatch");

    // 2. parse_extended_public_key (redacts key material)
    let account = ExtendedPublicKey::parse(ACCOUNT, Network::Bitcoin).unwrap();
    let raw_envelope = accredifi_wasm::parse_extended_public_key(ACCOUNT, "bitcoin");
    assert!(!raw_envelope.contains("xpub"));
    let envelope: Value = serde_json::from_str(&raw_envelope).unwrap();
    assert_eq!(envelope["ok"], true);
    assert_eq!(envelope["value"]["network"], "bitcoin");
    assert_eq!(envelope["value"]["encoding"], "bip32");
    assert_eq!(envelope["value"]["depth"], account.depth());

    // 3. derive_public_address
    let derived = derive_address(
        &account,
        Branch::Receive,
        0,
        ScriptType::P2wpkh,
        Network::Bitcoin,
    )
    .unwrap();
    let envelope: Value = serde_json::from_str(&accredifi_wasm::derive_public_address(
        ACCOUNT, "bitcoin", "p2wpkh", "receive", 0,
    ))
    .unwrap();
    assert_eq!(envelope["ok"], true);
    assert_eq!(envelope["value"]["address"], derived.as_str());
    assert_eq!(envelope["value"]["script_type"], "p2wpkh");
    assert_eq!(envelope["value"]["branch"], "receive");
    assert_eq!(envelope["value"]["index"], 0);

    // 4. verify_signature (legacy + BIP-322 + method mismatch)
    let address = Address::parse("15hETetDmcXm1mM4sEf7U2KXC9hDHFMSzz", Network::Bitcoin).unwrap();
    let message = "Chancellor on brink of second bailout for banks";
    let signature =
        "H/9jMOnj4MFbH3d7t4yCQ9i7DgZU/VZ278w3+ySv2F4yIsdqjsc5ng3kmN8OZAThgyfCZOQxZCWza9V5XzlVY0Y=";
    verify_legacy(&address, message, signature).unwrap();
    let envelope: Value = serde_json::from_str(&accredifi_wasm::verify_signature(
        address.as_str(),
        "bitcoin",
        message,
        signature,
        "legacy",
    ))
    .unwrap();
    assert_eq!(envelope["ok"], true);
    assert_eq!(envelope["value"]["method"], "legacy");
    assert_eq!(envelope["value"]["network"], "bitcoin");
    assert_eq!(envelope["value"]["timelock"], Value::Null);

    let wrong_method: Value = serde_json::from_str(&accredifi_wasm::verify_signature(
        address.as_str(),
        "bitcoin",
        message,
        signature,
        "bip322",
    ))
    .unwrap();
    assert_eq!(wrong_method["ok"], false);
    assert_eq!(wrong_method["error"]["code"], "unsupported_address_type");

    let bip322_addr = Address::parse(
        "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l",
        Network::Bitcoin,
    )
    .unwrap();
    let bip322_sig = "AkcwRAIgM2gBAQqvZX15ZiysmKmQpDrG83avLIT492QBzLnQIxYCIBaTpOaD20qRlEylyxFSeEA2ba9YOixpX8z46TSDtS40ASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";
    let native_bip322 = verify_bip322(&bip322_addr, "", bip322_sig).unwrap();
    let wasm_bip322: Value = serde_json::from_str(&accredifi_wasm::verify_signature(
        bip322_addr.as_str(),
        "bitcoin",
        "",
        bip322_sig,
        "bip322",
    ))
    .unwrap();
    assert_eq!(wasm_bip322["ok"], true);
    assert_eq!(wasm_bip322["value"]["method"], "bip322");
    assert_eq!(
        wasm_bip322["value"]["timelock"]["lock_time"],
        native_bip322.timelock.unwrap().lock_time
    );
    assert_eq!(
        wasm_bip322["value"]["timelock"]["sequence"],
        native_bip322.timelock.unwrap().sequence
    );

    // 5. verify_membership (valid + address mismatch)
    let secp = Secp256k1::new();
    let master = Xpriv::from_str(MASTER_XPRV).unwrap();
    let child = master
        .derive_priv(
            &secp,
            &[
                ChildNumber::from_normal_idx(0).unwrap(),
                ChildNumber::from_normal_idx(0).unwrap(),
                ChildNumber::from_normal_idx(0).unwrap(),
            ],
        )
        .unwrap();
    let member_msg = "wasm membership parity";
    let digest = signed_msg_hash(member_msg);
    let (recid, compact) = secp
        .sign_ecdsa_recoverable(
            &Message::from_digest(digest.to_byte_array()),
            &child.private_key,
        )
        .serialize_compact();
    let mut raw = [0u8; 65];
    raw[0] = 39 + recid.to_i32() as u8;
    raw[1..].copy_from_slice(&compact);
    let member_sig = STANDARD.encode(raw);

    verify_derived_membership(
        &account,
        ScriptType::P2wpkh,
        Branch::Receive,
        0,
        &derived,
        member_msg,
        &member_sig,
        accredifi_bitcoin::VerificationMethod::Legacy,
    )
    .unwrap();

    let wasm_member: Value = serde_json::from_str(&accredifi_wasm::verify_membership(
        ACCOUNT,
        "bitcoin",
        "p2wpkh",
        "receive",
        0,
        derived.as_str(),
        member_msg,
        &member_sig,
        "legacy",
    ))
    .unwrap();
    assert_eq!(wasm_member["ok"], true);
    assert_eq!(wasm_member["value"]["address"], derived.as_str());

    let mismatch: Value = serde_json::from_str(&accredifi_wasm::verify_membership(
        ACCOUNT,
        "bitcoin",
        "p2wpkh",
        "receive",
        1,
        derived.as_str(),
        member_msg,
        &member_sig,
        "legacy",
    ))
    .unwrap();
    assert_eq!(mismatch["ok"], false);
    assert_eq!(mismatch["error"]["code"], "address_mismatch");

    // 6. create_challenge + 7. check_challenge (including chain/network/address enforcement)
    let nonce_hex = "11".repeat(32);
    let native_challenge = build_challenge(&ChallengeParams {
        domain: "verify.example".to_owned(),
        audience: "accredifi-app".to_owned(),
        purpose: "wallet-control".to_owned(),
        chain: "bitcoin".to_owned(),
        network: "bitcoin".to_owned(),
        address: Some(derived.as_str().to_owned()),
        expires_at: 1_800_000_000,
        nonce: [0x11; 32],
    })
    .unwrap();

    let wasm_created: Value = serde_json::from_str(&accredifi_wasm::create_challenge(
        "verify.example",
        "accredifi-app",
        "wallet-control",
        "bitcoin",
        "bitcoin",
        Some(derived.as_str().to_owned()),
        1_800_000_000,
        &nonce_hex,
    ))
    .unwrap();
    assert_eq!(wasm_created["ok"], true);
    assert_eq!(wasm_created["value"]["message"], native_challenge);

    validate_challenge(
        &native_challenge,
        &ChallengeExpectation {
            domain: "verify.example".to_owned(),
            audience: "accredifi-app".to_owned(),
            purpose: "wallet-control".to_owned(),
            chain: "bitcoin".to_owned(),
            network: "bitcoin".to_owned(),
            address: Some(derived.as_str().to_owned()),
            now: 1_799_999_999,
        },
    )
    .unwrap();

    let wasm_checked: Value = serde_json::from_str(&accredifi_wasm::check_challenge(
        &native_challenge,
        "verify.example",
        "accredifi-app",
        "wallet-control",
        "bitcoin",
        "bitcoin",
        Some(derived.as_str().to_owned()),
        1_799_999_999,
    ))
    .unwrap();
    assert_eq!(wasm_checked["ok"], true);
    assert_eq!(wasm_checked["value"]["network"], "bitcoin");
    assert_eq!(wasm_checked["value"]["address"], derived.as_str());

    let wrong_network: Value = serde_json::from_str(&accredifi_wasm::check_challenge(
        &native_challenge,
        "verify.example",
        "accredifi-app",
        "wallet-control",
        "bitcoin",
        "testnet",
        Some(derived.as_str().to_owned()),
        1_799_999_999,
    ))
    .unwrap();
    assert_eq!(wrong_network["ok"], false);
    assert_eq!(wrong_network["error"]["code"], "invalid_challenge");

    let expired: Value = serde_json::from_str(&accredifi_wasm::check_challenge(
        &native_challenge,
        "verify.example",
        "accredifi-app",
        "wallet-control",
        "bitcoin",
        "bitcoin",
        Some(derived.as_str().to_owned()),
        1_800_000_000,
    ))
    .unwrap();
    assert_eq!(expired["ok"], false);
    assert_eq!(expired["error"]["code"], "challenge_expired");

    // 8. parse_ethereum_address + 9. verify_ethereum_signature
    let eth_lower = "0x14791697260e4c9a71f18484c9f997b308e59325";
    let eth_expected = "0x14791697260E4c9A71f18484C9f997B308e59325";
    let eth_parsed = accredifi_ethereum::Address::parse(eth_lower).unwrap();
    let wasm_eth_addr: Value =
        serde_json::from_str(&accredifi_wasm::parse_ethereum_address(eth_lower)).unwrap();
    assert_eq!(wasm_eth_addr["ok"], true);
    assert_eq!(wasm_eth_addr["value"]["address"], eth_parsed.as_str());
    assert_eq!(wasm_eth_addr["value"]["address"], eth_expected);

    let bad_checksum: Value = serde_json::from_str(&accredifi_wasm::parse_ethereum_address(
        "0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    ))
    .unwrap();
    assert_eq!(bad_checksum["ok"], false);
    assert_eq!(bad_checksum["error"]["code"], "invalid_checksum");

    let eth_sig = "0xddd0a7290af9526056b4e35a077b9a11b513aa0028ec6c9880948544508f3c63265e99e47ad31bb2cab9646c504576b3abc6939a1710afc08cbf3034d73214b81c";
    accredifi_ethereum::verify_personal_sign(&eth_parsed, "hello world", eth_sig).unwrap();
    let wasm_eth_verify: Value = serde_json::from_str(&accredifi_wasm::verify_ethereum_signature(
        eth_lower,
        "hello world",
        eth_sig,
        "personal_sign",
    ))
    .unwrap();
    assert_eq!(wasm_eth_verify["ok"], true);
    assert_eq!(wasm_eth_verify["value"]["address"], eth_expected);
    assert_eq!(wasm_eth_verify["value"]["method"], "personal_sign");

    let bad_eth_method: Value = serde_json::from_str(&accredifi_wasm::verify_ethereum_signature(
        eth_lower,
        "hello world",
        eth_sig,
        "eip712",
    ))
    .unwrap();
    assert_eq!(bad_eth_method["ok"], false);
    assert_eq!(
        bad_eth_method["error"]["code"],
        "unsupported_verification_method"
    );
}
