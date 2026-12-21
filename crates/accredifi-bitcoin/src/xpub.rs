use crate::error::{Error, Result};
use crate::network::Network;
use crate::script::ScriptType;
use bitcoin::base58;
use bitcoin::bip32::Xpub;
use core::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Maximum Base58Check length of a 78-byte extended key (111-112 chars, with margin).
const MAX_EXTENDED_KEY_LEN: usize = 120;

const XPUB_VERSION: [u8; 4] = [0x04, 0x88, 0xB2, 0x1E];
const TPUB_VERSION: [u8; 4] = [0x04, 0x35, 0x87, 0xCF];
const YPUB_VERSION: [u8; 4] = [0x04, 0x9D, 0x7C, 0xB2];
const ZPUB_VERSION: [u8; 4] = [0x04, 0xB2, 0x47, 0x46];
const UPUB_VERSION: [u8; 4] = [0x04, 0x4A, 0x52, 0x62];
const VPUB_VERSION: [u8; 4] = [0x04, 0x5F, 0x1C, 0xF6];

/// Encoding used to serialise an extended public key.
///
/// SLIP-132 prefixes are encodings only. They do not select a script type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtendedKeyEncoding {
    /// Standard BIP-32 `xpub` or `tpub`.
    Bip32,
    /// SLIP-132 `ypub` or `upub`.
    Slip132NestedSegwit,
    /// SLIP-132 `zpub` or `vpub`.
    Slip132NativeSegwit,
}

impl ExtendedKeyEncoding {
    /// Canonical encoding name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bip32 => "bip32",
            Self::Slip132NestedSegwit => "slip132-nested-segwit",
            Self::Slip132NativeSegwit => "slip132-native-segwit",
        }
    }
}

/// Parsed extended public key.
///
/// Debug output is redacted, `Display` is intentionally omitted, and the owned
/// 78-byte key buffer is zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ExtendedPublicKey {
    raw: [u8; 78],
    #[zeroize(skip)]
    network: Network,
    #[zeroize(skip)]
    encoding: ExtendedKeyEncoding,
    depth: u8,
}

impl ExtendedPublicKey {
    /// Parse a BIP-32 or SLIP-132 extended public key for `network`.
    pub fn parse(value: &str, network: Network) -> Result<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(Error::InvalidInput(
                "extended public key is empty".to_owned(),
            ));
        }
        if trimmed.len() > MAX_EXTENDED_KEY_LEN {
            return Err(Error::InvalidInput(
                "extended public key exceeds maximum length".to_owned(),
            ));
        }

        let decoded = Zeroizing::new(base58::decode_check(trimmed).map_err(|_| {
            Error::InvalidInput("invalid extended public key encoding or checksum".to_owned())
        })?);
        if decoded.len() != 78 {
            return Err(Error::InvalidInput(
                "extended public key has an unexpected length".to_owned(),
            ));
        }

        let version: [u8; 4] = decoded[0..4]
            .try_into()
            .map_err(|_| Error::InvalidInput("invalid extended public key version".to_owned()))?;

        let (canonical_version, encoding, key_is_mainnet) = match version {
            XPUB_VERSION => (XPUB_VERSION, ExtendedKeyEncoding::Bip32, true),
            TPUB_VERSION => (TPUB_VERSION, ExtendedKeyEncoding::Bip32, false),
            YPUB_VERSION => (XPUB_VERSION, ExtendedKeyEncoding::Slip132NestedSegwit, true),
            ZPUB_VERSION => (XPUB_VERSION, ExtendedKeyEncoding::Slip132NativeSegwit, true),
            UPUB_VERSION => (
                TPUB_VERSION,
                ExtendedKeyEncoding::Slip132NestedSegwit,
                false,
            ),
            VPUB_VERSION => (
                TPUB_VERSION,
                ExtendedKeyEncoding::Slip132NativeSegwit,
                false,
            ),
            _ => {
                return Err(Error::InvalidInput(
                    "unsupported extended public key version".to_owned(),
                ));
            }
        };

        if key_is_mainnet != network.is_mainnet() {
            return Err(Error::NetworkMismatch {
                expected: network.to_string(),
                found: if key_is_mainnet {
                    "bitcoin".to_owned()
                } else {
                    "test-network".to_owned()
                },
            });
        }

        let mut raw = Zeroizing::new([0u8; 78]);
        raw.copy_from_slice(&decoded);
        raw[0..4].copy_from_slice(&canonical_version);

        // Enforce BIP-32 master-key structural invariants (Test Vector 5).
        let depth = raw[4];
        if depth == 0 && (raw[5..9] != [0; 4] || raw[9..13] != [0; 4]) {
            return Err(Error::InvalidInput(
                "zero-depth extended public key must have zero parent fingerprint and child index"
                    .to_owned(),
            ));
        }

        // Validate compressed secp256k1 point and BIP-32 payload.
        let xpub = Xpub::decode(&*raw)
            .map_err(|_| Error::InvalidInput("invalid extended public key payload".to_owned()))?;
        let xpub_is_mainnet = xpub.network == bitcoin::NetworkKind::Main;
        if xpub_is_mainnet != network.is_mainnet() {
            return Err(Error::NetworkMismatch {
                expected: network.to_string(),
                found: if xpub_is_mainnet {
                    "bitcoin".to_owned()
                } else {
                    "test-network".to_owned()
                },
            });
        }

        Ok(Self {
            raw: *raw,
            network,
            encoding,
            depth,
        })
    }

    /// Network this key was validated against.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Encoding used by the supplied serialisation.
    pub fn encoding(&self) -> ExtendedKeyEncoding {
        self.encoding
    }

    /// BIP-32 depth of the parsed key.
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// Optional consistency check between a SLIP-132 encoding and a caller-supplied script type.
    ///
    /// Standard BIP-32 `xpub`/`tpub` keys are consistent with any single-sig script type.
    /// SLIP-132 `ypub`/`upub` keys are consistent with `P2shP2wpkh`, and `zpub`/`vpub` keys
    /// are consistent with `P2wpkh`.
    pub fn is_consistent_with(&self, script_type: ScriptType) -> bool {
        match self.encoding {
            ExtendedKeyEncoding::Bip32 => true,
            ExtendedKeyEncoding::Slip132NestedSegwit => {
                matches!(script_type, ScriptType::P2shP2wpkh)
            }
            ExtendedKeyEncoding::Slip132NativeSegwit => {
                matches!(script_type, ScriptType::P2wpkh)
            }
        }
    }

    pub(crate) fn to_xpub(&self) -> Result<Xpub> {
        Xpub::decode(&self.raw)
            .map_err(|_| Error::InvalidInput("invalid extended public key payload".to_owned()))
    }
}

impl fmt::Debug for ExtendedPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtendedPublicKey")
            .field("network", &self.network)
            .field("encoding", &self.encoding)
            .field("depth", &self.depth)
            .field("key", &"[redacted]")
            .finish()
    }
}
