#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use sanctorum_crypto::keyslot::KeySlot;

fuzz_target!(|data: &[u8]| {
    if let Ok(slot) = KeySlot::decode(data) {
        let reencoded = slot.encode();
        assert_eq!(reencoded.as_slice(), data);
    }
});
