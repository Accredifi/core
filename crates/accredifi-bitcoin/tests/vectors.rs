use accredifi_bitcoin::{
    Address, AddressType, Branch, ExtendedKeyEncoding, ExtendedPublicKey, Network, ScriptType,
    Timelock, VerificationMethod, derive_address, verify_bip322, verify_derived_membership,
    verify_legacy,
};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use bitcoin::base58;
use bitcoin::bip32::{ChildNumber, Xpriv, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sign_message::signed_msg_hash;
use bitcoin::{Address as BitcoinAddress, PublicKey};
use serde::Deserialize;
use std::str::FromStr;

const BIP32_VECTOR1_MASTER_XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
const BIP32_VECTOR2_MASTER_XPUB: &str = "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB";
const BIP32_VECTOR2_M0_XPUB: &str = "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH";
const BIP32_VECTOR2_MASTER_XPRV: &str = "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U";

#[derive(Deserialize)]
struct VectorFile {
    #[serde(default)]
    simple: Vec<SimpleVector>,
    #[serde(default)]
    full: Vec<FullVector>,
}

#[derive(Deserialize)]
struct SimpleVector {
    message: String,
    address: String,
    #[serde(rename = "type")]
    script_type: String,
    bip322_signatures: Vec<String>,
}

#[derive(Deserialize)]
struct FullVector {
    message: String,
    address: String,
    #[serde(rename = "type")]
    script_type: String,
    bip322_signatures: Vec<String>,
    lock_time: u32,
    sequence: u32,
}

#[test]
fn bip173_and_bip350_addresses_parse_and_canonicalise() {
    let p2wpkh = Address::parse(
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        Network::Bitcoin,
    )
    .expect("BIP-173 P2WPKH");
    assert_eq!(p2wpkh.address_type(), AddressType::P2wpkh);

    // BIP-173 / BIP-350 permit all-uppercase Bech32; canonical output is lowercase.
    let uppercase = Address::parse(
        "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        Network::Bitcoin,
    )
    .expect("uppercase BIP-173 P2WPKH");
    assert_eq!(uppercase, p2wpkh);
    assert_eq!(
        uppercase.as_str(),
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    );

    let p2wsh = Address::parse(
        "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
        Network::Bitcoin,
    )
    .expect("BIP-173 P2WSH");
    assert_eq!(p2wsh.address_type(), AddressType::P2wsh);

    let p2tr = Address::parse(
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        Network::Bitcoin,
    )
    .expect("BIP-350 P2TR");
    assert_eq!(p2tr.address_type(), AddressType::P2tr);

    let testnet = Address::parse(
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        Network::Testnet,
    )
    .expect("BIP-173 testnet");
    assert_eq!(testnet.network(), Network::Testnet);

    Address::parse(
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        Network::Signet,
    )
    .expect("signet shares the testnet bech32 HRP");
}

#[test]
fn bip32_xpubs_parse_and_public_children_match() {
    let master = ExtendedPublicKey::parse(BIP32_VECTOR1_MASTER_XPUB, Network::Bitcoin)
        .expect("vector 1 master");
    assert_eq!(master.depth(), 0);
    assert_eq!(master.encoding(), ExtendedKeyEncoding::Bip32);
    assert!(!format!("{master:?}").contains("xpub"));

    let parsed_master = Xpub::from_str(BIP32_VECTOR2_MASTER_XPUB).unwrap();
    let derived_m0 = parsed_master
        .derive_pub(
            &Secp256k1::verification_only(),
            &[ChildNumber::from_normal_idx(0).unwrap()],
        )
        .unwrap();
    assert_eq!(derived_m0.to_string(), BIP32_VECTOR2_M0_XPUB);

    let account = ExtendedPublicKey::parse(BIP32_VECTOR2_M0_XPUB, Network::Bitcoin).unwrap();
    assert_eq!(account.depth(), 1);
}

#[test]
fn slip132_encoding_does_not_select_script_type_and_supports_consistency_check() {
    let xpub = ExtendedPublicKey::parse(BIP32_VECTOR2_M0_XPUB, Network::Bitcoin).unwrap();
    assert!(xpub.is_consistent_with(ScriptType::P2pkh));
    assert!(xpub.is_consistent_with(ScriptType::P2shP2wpkh));
    assert!(xpub.is_consistent_with(ScriptType::P2wpkh));
    assert!(xpub.is_consistent_with(ScriptType::P2tr));

    let ypub_str = rewrite_version(BIP32_VECTOR2_M0_XPUB, [0x04, 0x9D, 0x7C, 0xB2]);
    let ypub = ExtendedPublicKey::parse(&ypub_str, Network::Bitcoin).expect("ypub");
    assert_eq!(ypub.encoding(), ExtendedKeyEncoding::Slip132NestedSegwit);
    assert!(ypub.is_consistent_with(ScriptType::P2shP2wpkh));
    assert!(!ypub.is_consistent_with(ScriptType::P2wpkh));
    assert!(!ypub.is_consistent_with(ScriptType::P2pkh));

    let zpub_str = rewrite_version(BIP32_VECTOR2_M0_XPUB, [0x04, 0xB2, 0x47, 0x46]);
    let zpub = ExtendedPublicKey::parse(&zpub_str, Network::Bitcoin).expect("zpub");
    assert_eq!(zpub.encoding(), ExtendedKeyEncoding::Slip132NativeSegwit);
    assert!(zpub.is_consistent_with(ScriptType::P2wpkh));
    assert!(!zpub.is_consistent_with(ScriptType::P2shP2wpkh));

    let p2pkh = derive_address(
        &zpub,
        Branch::Receive,
        0,
        ScriptType::P2pkh,
        Network::Bitcoin,
    )
    .expect("explicit p2pkh");
    assert_eq!(p2pkh.address_type(), AddressType::P2pkh);

    let p2wpkh = derive_address(
        &zpub,
        Branch::Receive,
        0,
        ScriptType::P2wpkh,
        Network::Bitcoin,
    )
    .expect("explicit p2wpkh");
    assert_eq!(p2wpkh.address_type(), AddressType::P2wpkh);
    assert_ne!(p2pkh.as_str(), p2wpkh.as_str());
}

#[test]
fn derive_receive_and_change_round_trip() {
    let account = ExtendedPublicKey::parse(BIP32_VECTOR2_M0_XPUB, Network::Bitcoin).unwrap();
    for script_type in [
        ScriptType::P2pkh,
        ScriptType::P2shP2wpkh,
        ScriptType::P2wpkh,
        ScriptType::P2tr,
    ] {
        for branch in [Branch::Receive, Branch::Change] {
            for index in 0..8 {
                let derived =
                    derive_address(&account, branch, index, script_type, Network::Bitcoin).unwrap();
                let parsed = Address::parse(derived.as_str(), Network::Bitcoin).unwrap();
                assert_eq!(parsed.as_str(), derived.as_str());
                assert_eq!(parsed.address_type(), derived.address_type());
            }
        }
    }
}

#[test]
fn electrum_legacy_p2pkh_vector() {
    let address = Address::parse("15hETetDmcXm1mM4sEf7U2KXC9hDHFMSzz", Network::Bitcoin).unwrap();
    let verified = verify_legacy(
        &address,
        "Chancellor on brink of second bailout for banks",
        "H/9jMOnj4MFbH3d7t4yCQ9i7DgZU/VZ278w3+ySv2F4yIsdqjsc5ng3kmN8OZAThgyfCZOQxZCWza9V5XzlVY0Y=",
    )
    .expect("Electrum P2PKH vector");
    assert_eq!(verified.address, address);
    assert_eq!(verified.method, VerificationMethod::Legacy);
    assert_eq!(verified.timelock, None);
}

#[test]
fn bip322_published_simple_and_full_vectors_and_timelocks() {
    let basic: VectorFile = serde_json::from_str(include_str!(
        "../../../test-vectors/bip322-basic-test-vectors.json"
    ))
    .unwrap();
    for vector in basic.simple {
        if vector.script_type == "p2wsh-multisig-3of3" {
            continue;
        }
        let address = Address::parse(&vector.address, Network::Bitcoin).unwrap();
        for signature in vector.bip322_signatures {
            let verified = verify_bip322(&address, &vector.message, &signature)
                .unwrap_or_else(|err| panic!("{}: {err}", vector.address));
            assert_eq!(verified.method, VerificationMethod::Bip322);
            assert!(verified.timelock.is_some());
        }
    }

    let generated: VectorFile = serde_json::from_str(include_str!(
        "../../../test-vectors/bip322-generated-test-vectors.json"
    ))
    .unwrap();
    for vector in generated.simple {
        if !matches!(vector.script_type.as_str(), "p2wpkh" | "p2tr") {
            continue;
        }
        let address = Address::parse(&vector.address, Network::Bitcoin).unwrap();
        for signature in vector.bip322_signatures {
            let verified = verify_bip322(&address, &vector.message, &signature).unwrap();
            assert_eq!(
                verified.timelock,
                Some(Timelock {
                    lock_time: 0,
                    sequence: 0,
                })
            );
        }
    }
    for vector in generated.full {
        if !matches!(
            vector.script_type.as_str(),
            "p2pkh" | "p2sh-p2wpkh" | "p2wpkh" | "p2tr"
        ) {
            continue;
        }
        let address = Address::parse(&vector.address, Network::Bitcoin).unwrap();
        for signature in vector.bip322_signatures {
            let verified = verify_bip322(&address, &vector.message, &signature)
                .unwrap_or_else(|err| panic!("{} {}: {err}", vector.script_type, vector.address));
            assert_eq!(
                verified.timelock,
                Some(Timelock {
                    lock_time: vector.lock_time,
                    sequence: vector.sequence,
                })
            );
        }
    }
}

#[test]
fn synthetic_legacy_encodings_headers_and_membership() {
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

    let account = ExtendedPublicKey::parse(BIP32_VECTOR2_M0_XPUB, Network::Bitcoin).unwrap();
    let p2wpkh = derive_address(
        &account,
        Branch::Receive,
        0,
        ScriptType::P2wpkh,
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
    let p2pkh_compressed = derive_address(
        &account,
        Branch::Receive,
        0,
        ScriptType::P2pkh,
        Network::Bitcoin,
    )
    .unwrap();
    let uncompressed_pubkey = PublicKey::new_uncompressed(child.private_key.public_key(&secp));
    let p2pkh_uncompressed = Address::parse(
        &BitcoinAddress::p2pkh(uncompressed_pubkey, bitcoin::Network::Bitcoin).to_string(),
        Network::Bitcoin,
    )
    .unwrap();

    let message = "accredifi synthetic legacy vectors";
    let digest = signed_msg_hash(message);
    let recoverable = secp.sign_ecdsa_recoverable(
        &Message::from_digest(digest.to_byte_array()),
        &child.private_key,
    );
    let (recid, compact) = recoverable.serialize_compact();
    let recid_u8 = recid.to_i32() as u8;

    let make_sig = |base: u8| {
        let mut raw = [0u8; 65];
        raw[0] = base + recid_u8;
        raw[1..].copy_from_slice(&compact);
        raw
    };

    // P2WPKH: both BIP-137 (39..=42) and Electrum/Ledger/BitBox (31..=34) headers work.
    for raw in [make_sig(39), make_sig(31)] {
        for encoded in [
            STANDARD.encode(raw),
            STANDARD_NO_PAD.encode(raw),
            URL_SAFE.encode(raw),
            URL_SAFE_NO_PAD.encode(raw),
            hex::encode(raw),
        ] {
            verify_legacy(&p2wpkh, message, &encoded).unwrap();
        }
    }

    // P2SH-P2WPKH: both BIP-137 (35..=38) and Electrum/Ledger (31..=34) headers work.
    for raw in [make_sig(35), make_sig(31)] {
        verify_legacy(&p2sh, message, &STANDARD.encode(raw)).unwrap();
    }

    // P2PKH: compressed (31..=34) and uncompressed (27..=30).
    verify_legacy(&p2pkh_compressed, message, &STANDARD.encode(make_sig(31))).unwrap();
    verify_legacy(&p2pkh_uncompressed, message, &STANDARD.encode(make_sig(27))).unwrap();

    // Verify unpadded standard base64 containing '+' and '/' (Electrum vector has both).
    let electrum_addr =
        Address::parse("15hETetDmcXm1mM4sEf7U2KXC9hDHFMSzz", Network::Bitcoin).unwrap();
    let electrum_unpadded =
        "H/9jMOnj4MFbH3d7t4yCQ9i7DgZU/VZ278w3+ySv2F4yIsdqjsc5ng3kmN8OZAThgyfCZOQxZCWza9V5XzlVY0Y";
    verify_legacy(
        &electrum_addr,
        "Chancellor on brink of second bailout for banks",
        electrum_unpadded,
    )
    .expect("unpadded standard base64 with + and / must verify");

    verify_derived_membership(
        &account,
        ScriptType::P2wpkh,
        Branch::Receive,
        0,
        &p2wpkh,
        message,
        &STANDARD.encode(make_sig(39)),
        VerificationMethod::Legacy,
    )
    .unwrap();
}

fn rewrite_version(xpub: &str, version: [u8; 4]) -> String {
    let mut data = base58::decode_check(xpub).unwrap();
    data[0..4].copy_from_slice(&version);
    base58::encode_check(&data)
}
