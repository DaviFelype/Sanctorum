//! Operating-system CSPRNG helpers (`getrandom`).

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
    let mut buf = [0u8; N];
    fill_random(&mut buf)?;
    Ok(buf)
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
