#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use sanctorum_crypto::recovery::RecoveryKey;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = RecoveryKey::parse(text);
    }
});
