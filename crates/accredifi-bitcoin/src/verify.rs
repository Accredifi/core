use crate::address::{Address, AddressType};
use crate::derive::derive_address;
use crate::error::{Error, Result};
use crate::network::Network;
use crate::script::{Branch, ScriptType};
use crate::secp_verify;
use crate::xpub::ExtendedPublicKey;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use bitcoin::consensus::Decodable;
use bitcoin::hashes::Hash;
use bitcoin::key::CompressedPublicKey;
use bitcoin::secp256k1::Message;
use bitcoin::secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use bitcoin::sign_message::signed_msg_hash;
use bitcoin::{Address as BitcoinAddress, PublicKey, Transaction, Witness};
use core::str::FromStr;

/// Maximum encoded length of a 65-byte compact signature (130 hex chars).
const MAX_LEGACY_SIGNATURE_LEN: usize = 130;

/// Maximum encoded length of a supported single-signature BIP-322 proof.
const MAX_BIP322_SIGNATURE_LEN: usize = 16_384;

/// Explicit signature verification method. Callers must name the method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerificationMethod {
    /// Electrum/BIP-137 compact recoverable signatures.
    Legacy,
    /// BIP-322 simple or full proofs.
    Bip322,
}

impl VerificationMethod {
    /// Canonical lowercase method name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::Bip322 => "bip322",
        }
    }
}

impl FromStr for VerificationMethod {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "legacy" => Ok(Self::Legacy),
            "bip322" => Ok(Self::Bip322),
            _ => Err(Error::UnsupportedVerificationMethod(
                "expected 'legacy' or 'bip322'".to_owned(),
            )),
        }
    }
}

/// Timelock fields reported by a valid BIP-322 proof ("valid at time T and age S").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Timelock {
    /// `nLockTime` of the BIP-322 `to_sign` transaction.
    pub lock_time: u32,
    /// `nSequence` of the first input of the BIP-322 `to_sign` transaction.
    pub sequence: u32,
}

/// Successful verification result. This proves control of one address for one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    /// Validated address that was verified.
    pub address: Address,
    /// Method used for verification.
    pub method: VerificationMethod,
    /// BIP-322 timelock fields when verified with `VerificationMethod::Bip322`.
    pub timelock: Option<Timelock>,
}

impl Verification {
    /// Decoded address type.
    pub fn address_type(&self) -> AddressType {
        self.address.address_type()
    }

    /// Validated network of the verified address.
    pub fn network(&self) -> Network {
        self.address.network()
    }
}

/// Verify an Electrum/BIP-137 compact signature.
///
/// BIP-322 2.1 restricts legacy proofs to P2PKH. This function also accepts
/// P2WPKH and P2SH-P2WPKH as a compatibility path. Recovery headers are checked
/// against the target address type to prevent cross-type confusion:
///
/// - P2PKH accepts headers 27-30 (uncompressed) and 31-34 (compressed).
/// - P2SH-P2WPKH accepts headers 31-34 (Electrum/Ledger) and 35-38 (BIP-137).
/// - P2WPKH accepts headers 31-34 (Electrum/Ledger/BitBox) and 39-42 (BIP-137).
///
/// P2TR and P2WSH are rejected.
pub fn verify_legacy(address: &Address, message: &str, signature: &str) -> Result<Verification> {
    match address.address_type() {
        AddressType::P2pkh | AddressType::P2sh | AddressType::P2wpkh => {}
        other => {
            return Err(Error::UnsupportedAddressType(format!(
                "legacy verification does not support {other}"
            )));
        }
    }

    let bytes = decode_compact_signature(signature)?;
    let header = bytes[0];
    let compressed = validate_legacy_header(header, address.address_type())?;

    let recovered = recover_legacy_pubkey(message, &bytes, compressed)?;
    if !legacy_key_matches_address(address, &recovered, compressed)? {
        return Err(Error::InvalidSignature);
    }

    Ok(Verification {
        address: address.clone(),
        method: VerificationMethod::Legacy,
        timelock: None,
    })
}

/// Verify a BIP-322 simple or full proof.
///
/// Proof of Funds (`pof`), P2WSH, and P2SH multisig proofs are rejected.
/// `Verification::Inconclusive` from the underlying verifier is treated as failure.
pub fn verify_bip322(address: &Address, message: &str, signature: &str) -> Result<Verification> {
    match address.address_type() {
        AddressType::P2pkh | AddressType::P2sh | AddressType::P2wpkh | AddressType::P2tr => {}
        other => {
            return Err(Error::UnsupportedAddressType(format!(
                "BIP-322 verification does not support {other} in this release"
            )));
        }
    }

    let trimmed = signature.trim();
    if trimmed.is_empty() {
        return Err(Error::MalformedProof("signature is empty".to_owned()));
    }
    if trimmed.len() > MAX_BIP322_SIGNATURE_LEN {
        return Err(Error::MalformedProof(
            "signature exceeds maximum supported length".to_owned(),
        ));
    }
    if trimmed.starts_with(bip322::POF_SIGNATURE_PREFIX) {
        return Err(Error::UnsupportedVerificationMethod(
            "BIP-322 Proof of Funds is not implemented".to_owned(),
        ));
    }

    let outcome = if let Some(payload) = trimmed.strip_prefix(bip322::FULL_SIGNATURE_PREFIX) {
        let tx = decode_bip322_full_tx(payload)?;
        enforce_single_sig_full_policy(address.address_type(), &tx)?;
        bip322::verify_full(address.inner(), message, tx)
    } else {
        if !matches!(
            address.address_type(),
            AddressType::P2wpkh | AddressType::P2tr
        ) {
            return Err(Error::UnsupportedAddressType(
                "BIP-322 simple verification supports P2WPKH and P2TR".to_owned(),
            ));
        }
        let payload = trimmed
            .strip_prefix(bip322::SIMPLE_SIGNATURE_PREFIX)
            .unwrap_or(trimmed);
        let witness = decode_bip322_simple_witness(payload)?;
        if address.address_type() == AddressType::P2tr && witness.len() > 1 {
            return Err(Error::UnsupportedAddressType(
                "BIP-322 Taproot script-path spends are not supported in this release".to_owned(),
            ));
        }
        bip322::verify_simple(address.inner(), message, witness)
    };

    match outcome {
        Ok(bip322::Verification::Valid { time, age }) => Ok(Verification {
            address: address.clone(),
            method: VerificationMethod::Bip322,
            timelock: Some(Timelock {
                lock_time: time.to_consensus_u32(),
                sequence: age.to_consensus_u32(),
            }),
        }),
        Ok(bip322::Verification::Inconclusive) => Err(Error::InvalidSignature),
        Err(err) => Err(map_bip322_error(err)),
    }
}

/// Verify a signature using an explicitly named method.
///
/// This never tries BIP-322 and then falls back to legacy verification.
pub fn verify_address_signature(
    address: &Address,
    message: &str,
    signature: &str,
    method: VerificationMethod,
) -> Result<Verification> {
    match method {
        VerificationMethod::Legacy => verify_legacy(address, message, signature),
        VerificationMethod::Bip322 => verify_bip322(address, message, signature),
    }
}

/// Derive a child address, require equality, then verify the signature.
#[allow(clippy::too_many_arguments)]
pub fn verify_derived_membership(
    account: &ExtendedPublicKey,
    script_type: ScriptType,
    change: Branch,
    index: u32,
    address: &Address,
    message: &str,
    signature: &str,
    method: VerificationMethod,
) -> Result<Verification> {
    let derived = derive_address(account, change, index, script_type, address.network())?;
    if derived != *address {
        return Err(Error::AddressMismatch);
    }
    verify_address_signature(address, message, signature, method)
}

fn validate_legacy_header(header: u8, address_type: AddressType) -> Result<bool> {
    match address_type {
        AddressType::P2pkh => match header {
            27..=30 => Ok(false),
            31..=34 => Ok(true),
            _ => Err(Error::MalformedProof(format!(
                "legacy recovery header {header} is not valid for p2pkh"
            ))),
        },
        AddressType::P2sh => match header {
            31..=38 => Ok(true),
            _ => Err(Error::MalformedProof(format!(
                "legacy recovery header {header} is not valid for p2sh-p2wpkh"
            ))),
        },
        AddressType::P2wpkh => match header {
            31..=34 | 39..=42 => Ok(true),
            _ => Err(Error::MalformedProof(format!(
                "legacy recovery header {header} is not valid for p2wpkh"
            ))),
        },
        other => Err(Error::UnsupportedAddressType(format!(
            "legacy verification does not support {other}"
        ))),
    }
}

fn recover_legacy_pubkey(message: &str, bytes: &[u8; 65], compressed: bool) -> Result<PublicKey> {
    let header = bytes[0];
    let recovery_id = RecoveryId::from_i32(i32::from((header - 27) & 0x03))
        .map_err(|_| Error::MalformedProof("invalid legacy recovery id".to_owned()))?;
    let signature = RecoverableSignature::from_compact(&bytes[1..], recovery_id)
        .map_err(|_| Error::MalformedProof("invalid compact ECDSA signature".to_owned()))?;
    let secp = secp_verify();
    let digest = signed_msg_hash(message);
    let message = Message::from_digest(digest.to_byte_array());
    let inner = secp
        .recover_ecdsa(&message, &signature)
        .map_err(|_| Error::InvalidSignature)?;
    Ok(if compressed {
        PublicKey::new(inner)
    } else {
        PublicKey::new_uncompressed(inner)
    })
}

fn decode_compact_signature(signature: &str) -> Result<[u8; 65]> {
    let trimmed = signature.trim();
    if trimmed.is_empty() {
        return Err(Error::MalformedProof("signature is empty".to_owned()));
    }
    if trimmed.len() > MAX_LEGACY_SIGNATURE_LEN {
        return Err(Error::MalformedProof(
            "legacy signature exceeds maximum supported length".to_owned(),
        ));
    }

    let bytes = if trimmed.len() == 130 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(trimmed)
            .map_err(|_| Error::MalformedProof("invalid hex legacy signature".to_owned()))?
    } else if trimmed.len() == 88 || trimmed.len() == 87 {
        STANDARD
            .decode(trimmed)
            .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
            .or_else(|_| URL_SAFE.decode(trimmed))
            .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
            .map_err(|_| {
                Error::MalformedProof(
                    "legacy signature is not valid base64, base64url, or hex".to_owned(),
                )
            })?
    } else {
        return Err(Error::MalformedProof(
            "legacy signature has an unexpected encoded length".to_owned(),
        ));
    };

    bytes.try_into().map_err(|bytes: Vec<u8>| {
        Error::MalformedProof(format!(
            "legacy signature must be 65 bytes, got {}",
            bytes.len()
        ))
    })
}

fn decode_bip322_simple_witness(payload: &str) -> Result<Witness> {
    let bytes = STANDARD
        .decode(payload)
        .map_err(|_| Error::MalformedProof("invalid base64 in BIP-322 simple proof".to_owned()))?;
    let mut cursor = bitcoin::io::Cursor::new(bytes.as_slice());
    let witness = Witness::consensus_decode_from_finite_reader(&mut cursor)
        .map_err(|_| Error::MalformedProof("malformed BIP-322 witness".to_owned()))?;
    if cursor.position() != bytes.len() as u64 {
        return Err(Error::MalformedProof(
            "trailing bytes in BIP-322 simple proof".to_owned(),
        ));
    }
    Ok(witness)
}

fn decode_bip322_full_tx(payload: &str) -> Result<Transaction> {
    let bytes = STANDARD
        .decode(payload)
        .map_err(|_| Error::MalformedProof("invalid base64 in BIP-322 full proof".to_owned()))?;
    let mut cursor = bitcoin::io::Cursor::new(bytes.as_slice());
    let tx = Transaction::consensus_decode_from_finite_reader(&mut cursor)
        .map_err(|_| Error::MalformedProof("malformed BIP-322 full transaction".to_owned()))?;
    if cursor.position() != bytes.len() as u64 {
        return Err(Error::MalformedProof(
            "trailing bytes in BIP-322 full proof".to_owned(),
        ));
    }
    Ok(tx)
}

/// Enforce the single-signature compatibility policy for BIP-322 full proofs.
///
/// For P2SH, this restricts verification to consensus-valid P2SH-P2WPKH proofs
/// (`witness.len() == 2` with a non-empty `script_sig` redeem script push) and
/// rejects P2SH multisig, P2SH-P2WSH multisig, and empty-`script_sig` proofs.
fn enforce_single_sig_full_policy(address_type: AddressType, tx: &Transaction) -> Result<()> {
    if tx.input.len() != 1 {
        return Err(Error::MalformedProof(
            "BIP-322 full proof must have exactly one input".to_owned(),
        ));
    }
    if address_type == AddressType::P2sh {
        let input = &tx.input[0];
        if input.witness.len() != 2 {
            return Err(Error::UnsupportedAddressType(
                "BIP-322 full P2SH verification only supports P2SH-P2WPKH in this release"
                    .to_owned(),
            ));
        }
        if input.script_sig.is_empty() {
            return Err(Error::MalformedProof(
                "BIP-322 full P2SH-P2WPKH proof must include the redeem script in scriptSig"
                    .to_owned(),
            ));
        }
    }
    if address_type == AddressType::P2tr && tx.input[0].witness.len() > 1 {
        return Err(Error::UnsupportedAddressType(
            "BIP-322 Taproot script-path spends are not supported in this release".to_owned(),
        ));
    }
    Ok(())
}

fn legacy_key_matches_address(
    address: &Address,
    recovered: &PublicKey,
    compressed: bool,
) -> Result<bool> {
    let network = address.network().to_bitcoin();
    let matches = match address.address_type() {
        AddressType::P2pkh => {
            let candidate = if compressed {
                let compressed_key = CompressedPublicKey::try_from(*recovered)
                    .map_err(|_| Error::InvalidSignature)?;
                BitcoinAddress::p2pkh(compressed_key, network)
            } else {
                BitcoinAddress::p2pkh(*recovered, network)
            };
            candidate == *address.inner()
        }
        AddressType::P2wpkh => {
            if !compressed {
                return Ok(false);
            }
            let compressed_key =
                CompressedPublicKey::try_from(*recovered).map_err(|_| Error::InvalidSignature)?;
            BitcoinAddress::p2wpkh(&compressed_key, network) == *address.inner()
        }
        AddressType::P2sh => {
            if !compressed {
                return Ok(false);
            }
            let compressed_key =
                CompressedPublicKey::try_from(*recovered).map_err(|_| Error::InvalidSignature)?;
            BitcoinAddress::p2shwpkh(&compressed_key, network) == *address.inner()
        }
        AddressType::P2wsh | AddressType::P2tr => false,
    };
    Ok(matches)
}

fn map_bip322_error(err: bip322::Error) -> Error {
    match err {
        bip322::Error::SignatureDecode { .. }
        | bip322::Error::TransactionBase64Decode { .. }
        | bip322::Error::TransactionConsensusDecode { .. }
        | bip322::Error::WitnessMalformed { .. }
        | bip322::Error::WitnessEmpty
        | bip322::Error::InvalidWitness
        | bip322::Error::ToSignInvalid
        | bip322::Error::SignatureLength { .. }
        | bip322::Error::SignatureVariantMismatch { .. } => {
            Error::MalformedProof("malformed BIP-322 proof".to_owned())
        }
        bip322::Error::UnsupportedAddress { .. } | bip322::Error::NotKeyPathSpend => {
            Error::UnsupportedAddressType("unsupported BIP-322 script".to_owned())
        }
        _ => Error::InvalidSignature,
    }
}
