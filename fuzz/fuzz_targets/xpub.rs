#![no_main]

use accredifi_bitcoin::{ExtendedPublicKey, Network};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = std::str::from_utf8(data) {
        let _ = ExtendedPublicKey::parse(value, Network::Bitcoin);
        let _ = ExtendedPublicKey::parse(value, Network::Testnet);
    }
});
