//! Operating-system CSPRNG helpers (`getrandom`).

use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Length in bytes of per-slot KDF salts (256 bits).
pub const SALT_LEN: usize = 32;

/// Length in bytes of `XChaCha20-Poly1305` nonces (192 bits).
pub const NONCE_LEN: usize = 24;

/// Length in bytes of random vault identifiers (128 bits).
pub const VAULT_ID_LEN: usize = 16;

/// Fills `dest` with cryptographically secure random bytes from the OS.
pub fn fill_random(dest: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(dest).map_err(|_| CryptoError::RngFailure)
}

/// Generates a fixed-size array of cryptographically secure random bytes.
pub fn random_array<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut failure = false;
    let mut word = Zeroizing::new(
        getrandom::u64()
            .map_err(|_| CryptoError::RngFailure)?
            .to_ne_bytes(),
    );
    let out = std::array::from_fn(|i| {
        let lane = i % 8;
        if i > 0 && lane == 0 {
            match getrandom::u64() {
                Ok(val) => *word = val.to_ne_bytes(),
                Err(_) => failure = true,
            }
        }
        word[lane]
    });
    if failure {
        return Err(CryptoError::RngFailure);
    }
    Ok(out)
}

/// Generates a random 256-bit KDF salt.
pub fn generate_salt() -> Result<[u8; SALT_LEN], CryptoError> {
    random_array()
}

/// Generates a random 192-bit `XChaCha20-Poly1305` nonce.
pub fn generate_nonce() -> Result<[u8; NONCE_LEN], CryptoError> {
    random_array()
}

/// Generates a random 128-bit vault identifier.
pub fn generate_vault_id() -> Result<[u8; VAULT_ID_LEN], CryptoError> {
    random_array()
}
