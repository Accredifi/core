use crate::error::{Error, Result};
use core::fmt;
use core::str::FromStr;

/// Explicit script type used for derivation and membership checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScriptType {
    /// BIP-44 pay-to-public-key-hash.
    P2pkh,
    /// BIP-49 nested SegWit.
    P2shP2wpkh,
    /// BIP-84 native SegWit.
    P2wpkh,
    /// BIP-86 taproot.
    P2tr,
}

impl ScriptType {
    /// Canonical lowercase script-type name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::P2pkh => "p2pkh",
            Self::P2shP2wpkh => "p2sh-p2wpkh",
            Self::P2wpkh => "p2wpkh",
            Self::P2tr => "p2tr",
        }
    }
}

impl fmt::Display for ScriptType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ScriptType {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "p2pkh" => Ok(Self::P2pkh),
            "p2sh-p2wpkh" | "p2sh_p2wpkh" => Ok(Self::P2shP2wpkh),
            "p2wpkh" => Ok(Self::P2wpkh),
            "p2tr" => Ok(Self::P2tr),
            _ => Err(Error::UnsupportedAddressType(
                "expected 'p2pkh', 'p2sh-p2wpkh', 'p2wpkh', or 'p2tr'".to_owned(),
            )),
        }
    }
}

/// Receive or change branch of an HD account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Branch {
    /// External/receive branch `0`.
    Receive,
    /// Internal/change branch `1`.
    Change,
}

impl Branch {
    /// BIP-44 change index.
    pub fn index(self) -> u32 {
        match self {
            Self::Receive => 0,
            Self::Change => 1,
        }
    }

    /// Canonical lowercase branch name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Receive => "receive",
            Self::Change => "change",
        }
    }
}

impl FromStr for Branch {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "receive" | "external" | "0" => Ok(Self::Receive),
            "change" | "internal" | "1" => Ok(Self::Change),
            _ => Err(Error::InvalidInput(
                "unsupported branch: expected 'receive' or 'change'".to_owned(),
            )),
        }
    }
}
