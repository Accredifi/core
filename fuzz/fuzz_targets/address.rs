#![no_main]

use accredifi_bitcoin::{Address, Network};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = std::str::from_utf8(data) {
        let _ = Address::parse(value, Network::Bitcoin);
        let _ = Address::parse(value, Network::Testnet);
        let _ = Address::parse(value, Network::Signet);
        let _ = Address::parse(value, Network::Regtest);
    }
});
