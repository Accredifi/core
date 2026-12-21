#![no_main]

use accredifi_ethereum::{Address, verify_personal_sign};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = core::str::from_utf8(data) {
        let _ = Address::parse(input);
        let addr = Address::from_bytes([0x11; 20]);
        let _ = verify_personal_sign(&addr, input, input);
    }
});
