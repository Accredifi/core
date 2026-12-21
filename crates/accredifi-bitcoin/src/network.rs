use crate::error::{Error, Result};
use bitcoin::Network as BitcoinNetwork;
use core::fmt;
use core::str::FromStr;

/// Bitcoin network identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    /// Bitcoin mainnet.
    Bitcoin,
    /// Public testnet.
    Testnet,
    /// Signet.
    Signet,
    /// Local regression-test network.
    Regtest,
}

impl Network {
    /// Canonical lowercase network name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bitcoin => "bitcoin",
            Self::Testnet => "testnet",
            Self::Signet => "signet",
            Self::Regtest => "regtest",
        }
    }

    pub(crate) fn to_bitcoin(self) -> BitcoinNetwork {
        match self {
            Self::Bitcoin => BitcoinNetwork::Bitcoin,
            Self::Testnet => BitcoinNetwork::Testnet,
            Self::Signet => BitcoinNetwork::Signet,
            Self::Regtest => BitcoinNetwork::Regtest,
        }
    }

    pub(crate) fn is_mainnet(self) -> bool {
        matches!(self, Self::Bitcoin)
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Network {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "bitcoin" | "mainnet" => Ok(Self::Bitcoin),
            "testnet" => Ok(Self::Testnet),
            "signet" => Ok(Self::Signet),
            "regtest" => Ok(Self::Regtest),
            _ => Err(Error::InvalidInput(
                "unsupported network: expected 'bitcoin', 'testnet', 'signet', or 'regtest'"
                    .to_owned(),
            )),
        }
    }
}
