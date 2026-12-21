use crate::address::Address;
use crate::error::{Error, Result};
use crate::{keccak256, secp_verify};
use core::str::FromStr;
use secp256k1::Message;
use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};

/// Maximum encoded length of an Ethereum hex signature (`0x` + 130 hex chars).
const MAX_ETH_SIGNATURE_LEN: usize = 132;

/// Half of the secp256k1 curve order `n / 2`, used to enforce canonical low-`s` in EIP-2098.
const SECP256K1_HALF_ORDER: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0,
];

/// Explicit Ethereum signature verification method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerificationMethod {
    /// EIP-191 `0x45` (`"Ethereum Signed Message:\n"`) `personal_sign`.
    PersonalSign,
}

impl VerificationMethod {
    /// Canonical lowercase method name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PersonalSign => "personal_sign",
        }
    }
}

impl FromStr for VerificationMethod {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "personal_sign" | "eip191" => Ok(Self::PersonalSign),
            _ => Err(Error::UnsupportedVerificationMethod(
                "expected 'personal_sign'".to_owned(),
            )),
        }
    }
}

/// Successful Ethereum signature verification result.
///
/// Proves control of one externally owned account (EOA) address for one message.
/// Does not verify EIP-1271 smart-contract wallets or on-chain balances.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    /// Validated EIP-55 address that signed the message.
    pub address: Address,
    /// Method used for verification.
    pub method: VerificationMethod,
}

/// Verify an EIP-191 `personal_sign` signature for an externally owned account.
///
/// Accepts:
/// - Standard 65-byte hex signatures (`r || s || v`, 130 hex chars, with or without `0x`)
///   where `v` is `0`/`1` (Ledger, BitBox) or `27`/`28` (MetaMask, Trezor, Geth).
/// - EIP-2098 compact 64-byte hex signatures (`r || yParityAndS`, 128 hex chars, with or without `0x`).
pub fn verify_personal_sign(
    address: &Address,
    message: &str,
    signature: &str,
) -> Result<Verification> {
    let (compact_rs, recovery_id) = decode_eth_signature(signature)?;
    let sig = RecoverableSignature::from_compact(&compact_rs, recovery_id)
        .map_err(|_| Error::MalformedProof("invalid ECDSA signature components".to_owned()))?;

    let digest = eip191_hash(message);
    let msg = Message::from_digest(digest);

    let pubkey = secp_verify()
        .recover_ecdsa(&msg, &sig)
        .map_err(|_| Error::InvalidSignature)?;

    let uncompressed = pubkey.serialize_uncompressed();
    let pubkey_hash = keccak256(&[&uncompressed[1..]]);
    let mut recovered_bytes = [0u8; 20];
    recovered_bytes.copy_from_slice(&pubkey_hash[12..32]);

    if &recovered_bytes != address.as_bytes() {
        return Err(Error::InvalidSignature);
    }

    Ok(Verification {
        address: address.clone(),
        method: VerificationMethod::PersonalSign,
    })
}

/// Verify an Ethereum signature using an explicitly named method.
pub fn verify_address_signature(
    address: &Address,
    message: &str,
    signature: &str,
    method: VerificationMethod,
) -> Result<Verification> {
    match method {
        VerificationMethod::PersonalSign => verify_personal_sign(address, message, signature),
    }
}

/// Compute the EIP-191 `0x45` (`personal_sign`) Keccak-256 digest of a UTF-8 message.
///
/// The length prefix is the decimal UTF-8 byte length of `message`, matching
/// EIP-191, Geth, MetaMask, and `ethers.hashMessage`.
pub(crate) fn eip191_hash(message: &str) -> [u8; 32] {
    let len_str = message.len().to_string();
    keccak256(&[
        b"\x19Ethereum Signed Message:\n",
        len_str.as_bytes(),
        message.as_bytes(),
    ])
}

fn decode_eth_signature(signature: &str) -> Result<([u8; 64], RecoveryId)> {
    let trimmed = signature.trim();
    if trimmed.is_empty() {
        return Err(Error::MalformedProof("signature is empty".to_owned()));
    }
    if trimmed.len() > MAX_ETH_SIGNATURE_LEN {
        return Err(Error::MalformedProof(
            "ethereum signature exceeds maximum supported length".to_owned(),
        ));
    }

    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);

    if !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::MalformedProof(
            "ethereum signature contains non-hexadecimal characters".to_owned(),
        ));
    }

    match hex_part.len() {
        130 => {
            let mut raw = [0u8; 65];
            hex::decode_to_slice(hex_part, &mut raw)
                .map_err(|_| Error::MalformedProof("invalid hex ethereum signature".to_owned()))?;
            let y_parity = match raw[64] {
                0 | 27 => 0,
                1 | 28 => 1,
                other => {
                    return Err(Error::MalformedProof(format!(
                        "unsupported ethereum signature recovery value: {other}"
                    )));
                }
            };
            let recovery_id = RecoveryId::from_i32(y_parity)
                .map_err(|_| Error::MalformedProof("invalid ethereum recovery id".to_owned()))?;
            let mut compact = [0u8; 64];
            compact.copy_from_slice(&raw[..64]);
            if compact[..32] == [0u8; 32] || compact[32..64] == [0u8; 32] {
                return Err(Error::MalformedProof(
                    "ethereum signature r and s must be non-zero".to_owned(),
                ));
            }
            Ok((compact, recovery_id))
        }
        128 => {
            // EIP-2098 compact 64-byte signature: top bit of vs (byte 32) is yParity.
            let mut compact = [0u8; 64];
            hex::decode_to_slice(hex_part, &mut compact)
                .map_err(|_| Error::MalformedProof("invalid hex ethereum signature".to_owned()))?;
            let y_parity = i32::from((compact[32] >> 7) & 1);
            compact[32] &= 0x7f;
            if compact[..32] == [0u8; 32] || compact[32..64] == [0u8; 32] {
                return Err(Error::MalformedProof(
                    "ethereum signature r and s must be non-zero".to_owned(),
                ));
            }
            if &compact[32..64] > SECP256K1_HALF_ORDER.as_slice() {
                return Err(Error::MalformedProof(
                    "EIP-2098 compact signature has non-canonical s value".to_owned(),
                ));
            }
            let recovery_id = RecoveryId::from_i32(y_parity)
                .map_err(|_| Error::MalformedProof("invalid ethereum recovery id".to_owned()))?;
            Ok((compact, recovery_id))
        }
        _ => Err(Error::MalformedProof(
            "ethereum signature must be 64 bytes (EIP-2098) or 65 bytes of hex".to_owned(),
        )),
    }
}
