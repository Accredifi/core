use crate::address::{Address, AddressType};
use crate::error::{Error, Result};
use crate::network::Network;
use crate::script::{Branch, ScriptType};
use crate::secp_verify;
use crate::xpub::ExtendedPublicKey;
use bitcoin::Address as BitcoinAddress;
use bitcoin::bip32::ChildNumber;
use bitcoin::key::CompressedPublicKey;

/// Derive a receive or change address from an account-level extended public key.
///
/// Script type and network are explicit caller inputs. SLIP-132 encoding is
/// never used to choose the address type, and hardened child indices are rejected.
pub fn derive_address(
    account: &ExtendedPublicKey,
    change: Branch,
    index: u32,
    script_type: ScriptType,
    network: Network,
) -> Result<Address> {
    if account.network() != network {
        return Err(Error::NetworkMismatch {
            expected: network.to_string(),
            found: account.network().to_string(),
        });
    }

    let change_number = ChildNumber::from_normal_idx(change.index())
        .map_err(|_| Error::InvalidInput("invalid derivation branch index".to_owned()))?;
    let index_number = ChildNumber::from_normal_idx(index).map_err(|_| {
        Error::InvalidInput(
            "hardened child indices cannot be derived from an extended public key".to_owned(),
        )
    })?;

    let secp = secp_verify();
    let xpub = account.to_xpub()?;
    let child = xpub
        .derive_pub(secp, &[change_number, index_number])
        .map_err(|err| Error::InvalidInput(format!("public derivation failed: {err}")))?;

    let compressed = CompressedPublicKey(child.public_key);
    let bitcoin_network = network.to_bitcoin();
    let (inner, address_type) = match script_type {
        ScriptType::P2pkh => (
            BitcoinAddress::p2pkh(compressed, bitcoin_network),
            AddressType::P2pkh,
        ),
        ScriptType::P2shP2wpkh => (
            BitcoinAddress::p2shwpkh(&compressed, bitcoin_network),
            AddressType::P2sh,
        ),
        ScriptType::P2wpkh => (
            BitcoinAddress::p2wpkh(&compressed, bitcoin_network),
            AddressType::P2wpkh,
        ),
        ScriptType::P2tr => {
            let (xonly, _) = child.public_key.x_only_public_key();
            (
                BitcoinAddress::p2tr(secp, xonly, None, bitcoin_network),
                AddressType::P2tr,
            )
        }
    };

    Ok(Address::from_checked(inner, network, address_type))
}
