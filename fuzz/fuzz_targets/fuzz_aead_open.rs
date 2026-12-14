#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use sanctorum_crypto::aead::{self, SealedBox};
use sanctorum_crypto::secret::{KEY_LEN, SecretKey};

fuzz_target!(|data: &[u8]| {
    if data.len() < KEY_LEN + 8 {
        return;
    }
    let Ok(key) = SecretKey::from_slice(&data[..KEY_LEN]) else {
        return;
    };
    let aad = &data[KEY_LEN..KEY_LEN + 8];
    let rest = &data[KEY_LEN + 8..];
    if let Ok(sealed) = SealedBox::from_bytes(rest) {
        let _ = aead::open(&key, aad, &sealed);
    }
});
