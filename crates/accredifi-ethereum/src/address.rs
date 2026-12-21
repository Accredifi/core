use crate::error::{Error, Result};
use crate::keccak256;
use core::fmt;
use core::hash::{Hash, Hasher};

/// Exact length of a `0x`-prefixed Ethereum address (2 + 40 hex chars).
const ETH_ADDRESS_LEN: usize = 42;

/// A validated 20-byte Ethereum address with cached EIP-55 checksum formatting.
#[derive(Clone)]
pub struct Address {
    bytes: [u8; 20],
    checksummed: String,
}

impl PartialEq for Address {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for Address {}

impl Hash for Address {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl Address {
    /// Parse and validate a `0x`-prefixed Ethereum address.
    ///
    /// Per EIP-55, all-lowercase and all-uppercase hex addresses are accepted
    /// and canonicalised to their EIP-55 mixed-case checksum form. Mixed-case
    /// addresses must match the exact EIP-55 checksum or parsing fails with
    /// [`Error::InvalidChecksum`].
    pub fn parse(value: &str) -> Result<Self> {
        if value.len() != ETH_ADDRESS_LEN {
            return Err(Error::InvalidInput(
                "ethereum address must be 42 characters starting with '0x'".to_owned(),
            ));
        }

        let hex_part = value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
            .ok_or_else(|| {
                Error::InvalidInput("ethereum address must start with '0x'".to_owned())
            })?;

        if !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::InvalidInput(
                "ethereum address contains non-hexadecimal characters".to_owned(),
            ));
        }

        let mut bytes = [0u8; 20];
        hex::decode_to_slice(hex_part, &mut bytes)
            .map_err(|_| Error::InvalidInput("invalid ethereum address hex".to_owned()))?;

        let checksummed = to_eip55_checksum(&bytes);

        let has_lower = hex_part.bytes().any(|b| matches!(b, b'a'..=b'f'));
        let has_upper = hex_part.bytes().any(|b| matches!(b, b'A'..=b'F'));
        if has_lower && has_upper && &checksummed[2..] != hex_part {
            return Err(Error::InvalidChecksum);
        }

        Ok(Self { bytes, checksummed })
    }

    /// Construct an address directly from 20 raw bytes.
    pub fn from_bytes(bytes: [u8; 20]) -> Self {
        let checksummed = to_eip55_checksum(&bytes);
        Self { bytes, checksummed }
    }

    /// EIP-55 checksummed `0x`-prefixed address string.
    pub fn as_str(&self) -> &str {
        &self.checksummed
    }

    /// Underlying 20-byte address.
    pub fn as_bytes(&self) -> &[u8; 20] {
        &self.bytes
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Address")
            .field("address", &self.checksummed)
            .finish()
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.checksummed)
    }
}

fn to_eip55_checksum(bytes: &[u8; 20]) -> String {
    let lower = hex::encode(bytes);
    let hash = keccak256(&[lower.as_bytes()]);

    let mut out = String::with_capacity(ETH_ADDRESS_LEN);
    out.push_str("0x");
    for (idx, ch) in lower.bytes().enumerate() {
        if ch.is_ascii_alphabetic() {
            let nibble = if idx % 2 == 0 {
                hash[idx / 2] >> 4
            } else {
                hash[idx / 2] & 0x0f
            };
            if nibble >= 8 {
                out.push((ch as char).to_ascii_uppercase());
            } else {
                out.push(ch as char);
            }
        } else {
            out.push(ch as char);
        }
    }
    out
}
