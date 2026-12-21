use crate::error::{Error, Result};
use crate::network::Network;
use bitcoin::Network as BitcoinNetwork;
use bitcoin::address::{
    Address as BitcoinAddress, AddressType as BitcoinAddressType, NetworkUnchecked,
};
use core::fmt;
use core::hash::{Hash, Hasher};
use core::str::FromStr;

/// Maximum encoded length of a valid Bitcoin address (BIP-173 / BIP-350 limit is 90).
const MAX_ADDRESS_LEN: usize = 90;

/// Script or address type identified by decoding, not by string prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressType {
    /// Pay-to-public-key-hash.
    P2pkh,
    /// Pay-to-script-hash. Nested SegWit is not inferred from the address alone.
    P2sh,
    /// Native version-0 pay-to-witness-public-key-hash.
    P2wpkh,
    /// Native version-0 pay-to-witness-script-hash.
    P2wsh,
    /// Pay-to-taproot.
    P2tr,
}

impl AddressType {
    /// Canonical lowercase type name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::P2pkh => "p2pkh",
            Self::P2sh => "p2sh",
            Self::P2wpkh => "p2wpkh",
            Self::P2wsh => "p2wsh",
            Self::P2tr => "p2tr",
        }
    }
}

impl fmt::Display for AddressType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A Bitcoin address validated for an explicit network.
#[derive(Clone)]
pub struct Address {
    inner: BitcoinAddress,
    canonical: String,
    network: Network,
    address_type: AddressType,
}

impl PartialEq for Address {
    fn eq(&self, other: &Self) -> bool {
        self.network == other.network
            && self.address_type == other.address_type
            && self.inner == other.inner
    }
}

impl Eq for Address {}

impl Hash for Address {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.inner.hash(state);
        self.network.hash(state);
        self.address_type.hash(state);
    }
}

impl Address {
    /// Parse and validate an address for `network`.
    pub fn parse(value: &str, network: Network) -> Result<Self> {
        if value.is_empty() || value.len() > MAX_ADDRESS_LEN {
            return Err(Error::InvalidInput(
                "address length is outside valid bounds".to_owned(),
            ));
        }

        let unchecked = BitcoinAddress::from_str(value)
            .map_err(|_| Error::InvalidInput("invalid address encoding or checksum".to_owned()))?;

        let observed = observed_network_label(&unchecked);
        let inner = unchecked
            .require_network(network.to_bitcoin())
            .map_err(|_| Error::NetworkMismatch {
                expected: network.to_string(),
                found: observed.to_owned(),
            })?;

        let address_type = match inner.address_type() {
            Some(BitcoinAddressType::P2pkh) => AddressType::P2pkh,
            Some(BitcoinAddressType::P2sh) => AddressType::P2sh,
            Some(BitcoinAddressType::P2wpkh) => AddressType::P2wpkh,
            Some(BitcoinAddressType::P2wsh) => AddressType::P2wsh,
            Some(BitcoinAddressType::P2tr) => AddressType::P2tr,
            Some(other) => {
                return Err(Error::UnsupportedAddressType(other.to_string()));
            }
            None => {
                return Err(Error::UnsupportedAddressType(
                    "unrecognised script".to_owned(),
                ));
            }
        };

        Ok(Self::from_checked(inner, network, address_type))
    }

    /// Canonical address string.
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Network this address was validated against.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Address type identified by decoding.
    pub fn address_type(&self) -> AddressType {
        self.address_type
    }

    pub(crate) fn inner(&self) -> &BitcoinAddress {
        &self.inner
    }

    pub(crate) fn from_checked(
        inner: BitcoinAddress,
        network: Network,
        address_type: AddressType,
    ) -> Self {
        let canonical = inner.to_string();
        Self {
            inner,
            canonical,
            network,
            address_type,
        }
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Address")
            .field("address", &self.canonical)
            .field("network", &self.network)
            .field("address_type", &self.address_type)
            .finish()
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

fn observed_network_label(address: &BitcoinAddress<NetworkUnchecked>) -> &'static str {
    if address.is_valid_for_network(BitcoinNetwork::Bitcoin) {
        "bitcoin"
    } else {
        let valid_testnet = address.is_valid_for_network(BitcoinNetwork::Testnet);
        let valid_regtest = address.is_valid_for_network(BitcoinNetwork::Regtest);
        match (valid_testnet, valid_regtest) {
            (true, true) => "testnet-or-signet-or-regtest",
            (true, false) => "testnet-or-signet",
            (false, true) => "regtest",
            (false, false) => "unknown",
        }
    }
}
