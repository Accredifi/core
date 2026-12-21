use accredifi_bitcoin::{
    Address, Branch, Error, ExtendedPublicKey, Network, ScriptType, VerificationMethod,
    derive_address, verify_address_signature, verify_bip322, verify_derived_membership,
    verify_legacy,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::consensus::{Decodable, Encodable};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sign_message::signed_msg_hash;
use bitcoin::{ScriptBuf, Transaction, base58};
use serde::Deserialize;
use std::str::FromStr;

const ACCOUNT: &str = "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH";
const BIP32_VECTOR2_MASTER_XPRV: &str = "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U";
const ELECTRUM_SIG: &str =
    "H/9jMOnj4MFbH3d7t4yCQ9i7DgZU/VZ278w3+ySv2F4yIsdqjsc5ng3kmN8OZAThgyfCZOQxZCWza9V5XzlVY0Y=";

#[derive(Deserialize)]
struct GeneratedFile {
    full: Vec<GeneratedFull>,
}

#[derive(Deserialize)]
struct GeneratedFull {
    message: String,
    address: String,
    #[serde(rename = "type")]
    script_type: String,
    bip322_signatures: Vec<String>,
}

#[test]
fn rejects_wrong_network_bad_checksum_mixed_case_and_oversized_address() {
    let err = Address::parse(
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        Network::Testnet,
    )
    .unwrap_err();
    assert!(matches!(err, Error::NetworkMismatch { .. }));

    let err = Address::parse(
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        Network::Bitcoin,
    )
    .unwrap_err();
    assert!(matches!(err, Error::NetworkMismatch { .. }));

    // tb1 must be rejected on Regtest, and bcrt1 must be rejected on Testnet.
    let err = Address::parse(
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        Network::Regtest,
    )
    .unwrap_err();
    assert!(matches!(err, Error::NetworkMismatch { .. }));

    let err = Address::parse(
        "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
        Network::Testnet,
    )
    .unwrap_err();
    assert!(matches!(err, Error::NetworkMismatch { .. }));

    // Bad checksum.
    let err = Address::parse(
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",
        Network::Bitcoin,
    )
    .unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)));

    // Mixed-case Bech32 (forbidden by BIP-173 / BIP-350).
    let err = Address::parse(
        "bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        Network::Bitcoin,
    )
    .unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)));

    // Oversized input.
    let huge = "1".repeat(500);
    let err = Address::parse(&huge, Network::Bitcoin).unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)));
}

#[test]
fn rejects_wrong_method_altered_message_and_truncated_signature() {
    let address = Address::parse("15hETetDmcXm1mM4sEf7U2KXC9hDHFMSzz", Network::Bitcoin).unwrap();
    let message = "Chancellor on brink of second bailout for banks";

    let err = verify_address_signature(&address, message, ELECTRUM_SIG, VerificationMethod::Bip322)
        .unwrap_err();
    assert!(matches!(
        err,
        Error::UnsupportedAddressType(_) | Error::InvalidSignature | Error::MalformedProof(_)
    ));

    let err = verify_legacy(&address, "altered message", ELECTRUM_SIG).unwrap_err();
    assert_eq!(err, Error::InvalidSignature);

    let err = verify_legacy(
        &address,
        message,
        "H/9jMOnj4MFbH3d7t4yCQ9i7DgZU/VZ278w3+ySv2F4yIsdqjsc5ng3kmN8OZAThgyfCZOQxZCWza9V5XzlVY",
    )
    .unwrap_err();
    assert!(matches!(err, Error::MalformedProof(_)));

    let huge = "A".repeat(20_000);
    assert!(matches!(
        verify_legacy(&address, message, &huge).unwrap_err(),
        Error::MalformedProof(_)
    ));
}

#[test]
fn rejects_legacy_cross_type_header_confusion() {
    let secp = Secp256k1::new();
    let master = Xpriv::from_str(BIP32_VECTOR2_MASTER_XPRV).unwrap();
    let account_xpriv = master
        .derive_priv(&secp, &[ChildNumber::from_normal_idx(0).unwrap()])
        .unwrap();
    let child = account_xpriv
        .derive_priv(
            &secp,
            &[
                ChildNumber::from_normal_idx(0).unwrap(),
                ChildNumber::from_normal_idx(0).unwrap(),
            ],
        )
        .unwrap();

    let account = ExtendedPublicKey::parse(ACCOUNT, Network::Bitcoin).unwrap();
    let p2pkh = derive_address(
        &account,
        Branch::Receive,
        0,
        ScriptType::P2pkh,
        Network::Bitcoin,
    )
    .unwrap();
    let p2sh = derive_address(
        &account,
        Branch::Receive,
        0,
        ScriptType::P2shP2wpkh,
        Network::Bitcoin,
    )
    .unwrap();
    let p2wpkh = derive_address(
        &account,
        Branch::Receive,
        0,
        ScriptType::P2wpkh,
        Network::Bitcoin,
    )
    .unwrap();

    let message = "cross-type legacy header test";
    let digest = signed_msg_hash(message);
    let (recid, compact) = secp
        .sign_ecdsa_recoverable(
            &Message::from_digest(digest.to_byte_array()),
            &child.private_key,
        )
        .serialize_compact();
    let recid_u8 = recid.to_i32() as u8;

    let encode_with_base = |base: u8| {
        let mut raw = [0u8; 65];
        raw[0] = base + recid_u8;
        raw[1..].copy_from_slice(&compact);
        STANDARD.encode(raw)
    };

    // P2PKH rejects SegWit BIP-137 headers (35..=42).
    assert!(matches!(
        verify_legacy(&p2pkh, message, &encode_with_base(35)).unwrap_err(),
        Error::MalformedProof(_)
    ));
    assert!(matches!(
        verify_legacy(&p2pkh, message, &encode_with_base(39)).unwrap_err(),
        Error::MalformedProof(_)
    ));

    // P2SH-P2WPKH rejects uncompressed (27..=30) and P2WPKH (39..=42) headers.
    assert!(matches!(
        verify_legacy(&p2sh, message, &encode_with_base(27)).unwrap_err(),
        Error::MalformedProof(_)
    ));
    assert!(matches!(
        verify_legacy(&p2sh, message, &encode_with_base(39)).unwrap_err(),
        Error::MalformedProof(_)
    ));

    // P2WPKH rejects uncompressed (27..=30) and P2SH-P2WPKH (35..=38) headers.
    assert!(matches!(
        verify_legacy(&p2wpkh, message, &encode_with_base(27)).unwrap_err(),
        Error::MalformedProof(_)
    ));
    assert!(matches!(
        verify_legacy(&p2wpkh, message, &encode_with_base(35)).unwrap_err(),
        Error::MalformedProof(_)
    ));

    // Out-of-range headers rejected.
    let mut bad_low = [0u8; 65];
    bad_low[0] = 26;
    bad_low[1..].copy_from_slice(&compact);
    assert!(matches!(
        verify_legacy(&p2pkh, message, &STANDARD.encode(bad_low)).unwrap_err(),
        Error::MalformedProof(_)
    ));

    let mut bad_high = [0u8; 65];
    bad_high[0] = 43;
    bad_high[1..].copy_from_slice(&compact);
    assert!(matches!(
        verify_legacy(&p2wpkh, message, &STANDARD.encode(bad_high)).unwrap_err(),
        Error::MalformedProof(_)
    ));
}

#[test]
fn rejects_pof_p2wsh_legacy_taproot_and_bip322_multisig() {
    let p2wsh = Address::parse(
        "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
        Network::Bitcoin,
    )
    .unwrap();
    let err = verify_bip322(&p2wsh, "msg", "smpAA==").unwrap_err();
    assert!(matches!(err, Error::UnsupportedAddressType(_)));

    let p2tr = Address::parse(
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        Network::Bitcoin,
    )
    .unwrap();
    let err = verify_legacy(&p2tr, "msg", ELECTRUM_SIG).unwrap_err();
    assert!(matches!(err, Error::UnsupportedAddressType(_)));

    let p2wpkh = Address::parse(
        "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l",
        Network::Bitcoin,
    )
    .unwrap();
    let err = verify_bip322(&p2wpkh, "", "pofAAAA").unwrap_err();
    assert!(matches!(err, Error::UnsupportedVerificationMethod(_)));

    // Oversized BIP-322 proof rejected before Base64 decoding.
    let huge = format!("smp{}", "A".repeat(20_000));
    assert!(matches!(
        verify_bip322(&p2wpkh, "", &huge).unwrap_err(),
        Error::MalformedProof(_)
    ));

    // Published multisig and Taproot script-path vectors must be rejected.
    let generated: GeneratedFile = serde_json::from_str(include_str!(
        "../../../test-vectors/bip322-generated-test-vectors.json"
    ))
    .unwrap();
    let mut tested_p2sh_multisig = 0usize;
    let mut tested_p2sh_p2wsh_multisig = 0usize;
    let mut tested_p2tr_script_path = 0usize;
    for vector in &generated.full {
        match vector.script_type.as_str() {
            "p2sh-multisig-2of2" => {
                tested_p2sh_multisig += 1;
                let address = Address::parse(&vector.address, Network::Bitcoin).unwrap();
                for sig in &vector.bip322_signatures {
                    let err = verify_bip322(&address, &vector.message, sig).unwrap_err();
                    assert!(matches!(err, Error::UnsupportedAddressType(_)));
                }
            }
            "p2sh-p2wsh-multisig-2of2" => {
                tested_p2sh_p2wsh_multisig += 1;
                let address = Address::parse(&vector.address, Network::Bitcoin).unwrap();
                for sig in &vector.bip322_signatures {
                    let err = verify_bip322(&address, &vector.message, sig).unwrap_err();
                    assert!(matches!(err, Error::UnsupportedAddressType(_)));
                }
            }
            "p2tr-time-lock" => {
                tested_p2tr_script_path += 1;
                let address = Address::parse(&vector.address, Network::Bitcoin).unwrap();
                for sig in &vector.bip322_signatures {
                    let err = verify_bip322(&address, &vector.message, sig).unwrap_err();
                    assert!(matches!(err, Error::UnsupportedAddressType(_)));
                }
            }
            _ => {}
        }
    }
    assert!(tested_p2sh_multisig > 0);
    assert!(tested_p2sh_p2wsh_multisig > 0);
    assert!(tested_p2tr_script_path > 0);
}

#[test]
fn rejects_bip322_trailing_bytes_and_empty_scriptsig_p2sh_p2wpkh() {
    // 1. Trailing garbage appended to a valid BIP-322 simple proof must fail.
    let p2wpkh = Address::parse(
        "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l",
        Network::Bitcoin,
    )
    .unwrap();
    let valid_simple_b64 = "AkcwRAIgM2gBAQqvZX15ZiysmKmQpDrG83avLIT492QBzLnQIxYCIBaTpOaD20qRlEylyxFSeEA2ba9YOixpX8z46TSDtS40ASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";
    verify_bip322(&p2wpkh, "", valid_simple_b64).expect("baseline simple proof is valid");

    let mut simple_bytes = STANDARD.decode(valid_simple_b64).unwrap();
    simple_bytes.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let trailing_simple = format!("smp{}", STANDARD.encode(&simple_bytes));
    let err = verify_bip322(&p2wpkh, "", &trailing_simple).unwrap_err();
    assert!(matches!(err, Error::MalformedProof(_)));

    // 2. Trailing garbage appended to a valid BIP-322 full P2SH-P2WPKH proof must fail,
    //    and clearing script_sig to empty must also fail (consensus violation).
    let generated: GeneratedFile = serde_json::from_str(include_str!(
        "../../../test-vectors/bip322-generated-test-vectors.json"
    ))
    .unwrap();
    let p2sh_vec = generated
        .full
        .iter()
        .find(|v| v.script_type == "p2sh-p2wpkh")
        .expect("p2sh-p2wpkh full vector");
    let p2sh_addr = Address::parse(&p2sh_vec.address, Network::Bitcoin).unwrap();
    let valid_full = &p2sh_vec.bip322_signatures[0];
    verify_bip322(&p2sh_addr, &p2sh_vec.message, valid_full)
        .expect("baseline full P2SH-P2WPKH proof is valid");

    let full_payload = valid_full.strip_prefix("ful").unwrap();
    let mut full_bytes = STANDARD.decode(full_payload).unwrap();
    full_bytes.push(0x00);
    let trailing_full = format!("ful{}", STANDARD.encode(&full_bytes));
    let err = verify_bip322(&p2sh_addr, &p2sh_vec.message, &trailing_full).unwrap_err();
    assert!(matches!(err, Error::MalformedProof(_)));

    // Strip script_sig from the valid full P2SH-P2WPKH transaction.
    let raw_full = STANDARD.decode(full_payload).unwrap();
    let mut cursor = bitcoin::io::Cursor::new(raw_full.as_slice());
    let mut tx = Transaction::consensus_decode_from_finite_reader(&mut cursor).unwrap();
    assert!(!tx.input[0].script_sig.is_empty());
    tx.input[0].script_sig = ScriptBuf::new();
    let mut stripped = Vec::new();
    tx.consensus_encode(&mut stripped).unwrap();
    let stripped_full = format!("ful{}", STANDARD.encode(&stripped));
    let err = verify_bip322(&p2sh_addr, &p2sh_vec.message, &stripped_full).unwrap_err();
    assert!(matches!(err, Error::MalformedProof(_)));
}

#[test]
fn rejects_hardened_index_cross_network_derivation_and_membership_mismatch() {
    let account = ExtendedPublicKey::parse(ACCOUNT, Network::Bitcoin).unwrap();
    let err = derive_address(
        &account,
        Branch::Receive,
        0x8000_0000,
        ScriptType::P2wpkh,
        Network::Bitcoin,
    )
    .unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)));

    // Testnet account must not silently derive a Regtest address.
    let tpub = rewrite_version(ACCOUNT, [0x04, 0x35, 0x87, 0xCF]);
    let testnet_account = ExtendedPublicKey::parse(&tpub, Network::Testnet).unwrap();
    let err = derive_address(
        &testnet_account,
        Branch::Receive,
        0,
        ScriptType::P2wpkh,
        Network::Regtest,
    )
    .unwrap_err();
    assert!(matches!(err, Error::NetworkMismatch { .. }));

    // Depth-254/255 key must fail derivation cleanly without panicking.
    let mut depth255_data = base58::decode_check(ACCOUNT).unwrap();
    depth255_data[4] = 255;
    let depth255_xpub = base58::encode_check(&depth255_data);
    let parsed_255 = ExtendedPublicKey::parse(&depth255_xpub, Network::Bitcoin).unwrap();
    let err = derive_address(
        &parsed_255,
        Branch::Receive,
        0,
        ScriptType::P2wpkh,
        Network::Bitcoin,
    )
    .unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)));

    let derived = derive_address(
        &account,
        Branch::Receive,
        0,
        ScriptType::P2wpkh,
        Network::Bitcoin,
    )
    .unwrap();
    let other = derive_address(
        &account,
        Branch::Receive,
        1,
        ScriptType::P2wpkh,
        Network::Bitcoin,
    )
    .unwrap();
    assert_ne!(derived.as_str(), other.as_str());

    let err = verify_derived_membership(
        &account,
        ScriptType::P2wpkh,
        Branch::Receive,
        0,
        &other,
        "msg",
        ELECTRUM_SIG,
        VerificationMethod::Legacy,
    )
    .unwrap_err();
    assert_eq!(err, Error::AddressMismatch);
}

#[test]
fn rejects_tpub_on_mainnet_xprv_and_bip32_vector5_invalid_xpubs() {
    let tpub = rewrite_version(ACCOUNT, [0x04, 0x35, 0x87, 0xCF]);
    let err = ExtendedPublicKey::parse(&tpub, Network::Bitcoin).unwrap_err();
    assert!(matches!(err, Error::NetworkMismatch { .. }));

    ExtendedPublicKey::parse(&tpub, Network::Testnet).expect("tpub is valid on test networks");

    // Official BIP-32 Test Vector 5 invalid extended public keys (plus xprv).
    let invalid_keys = [
        // xprv (private key)
        "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",
        // pubkey version / prvkey mismatch
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm",
        // invalid pubkey prefix 04
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn",
        // invalid pubkey prefix 01
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4",
        // zero depth with non-zero parent fingerprint
        "xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ",
        // zero depth with non-zero index
        "xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8",
        // unknown extended key version
        "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4",
        // invalid pubkey (point not on curve)
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY",
        // invalid checksum
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet9",
    ];

    for key in invalid_keys {
        let err = ExtendedPublicKey::parse(key, Network::Bitcoin)
            .expect_err(&format!("must reject invalid key {key}"));
        assert!(matches!(err, Error::InvalidInput(_)));
        // Error must never leak the key material.
        assert!(!err.to_string().contains(&key[..12]));
    }

    let huge = "x".repeat(500);
    assert!(matches!(
        ExtendedPublicKey::parse(&huge, Network::Bitcoin).unwrap_err(),
        Error::InvalidInput(_)
    ));
}

fn rewrite_version(xpub: &str, version: [u8; 4]) -> String {
    let mut data = base58::decode_check(xpub).unwrap();
    data[0..4].copy_from_slice(&version);
    base58::encode_check(&data)
}
