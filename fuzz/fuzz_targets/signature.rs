#![no_main]

use accredifi_bitcoin::{verify_bip322, verify_legacy, Address, Network};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = std::str::from_utf8(data) {
        if let Ok(address) =
            Address::parse("bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l", Network::Bitcoin)
        {
            let _ = verify_bip322(&address, "fuzz", value);
            let _ = verify_legacy(&address, "fuzz", value);
        }
    }
});
