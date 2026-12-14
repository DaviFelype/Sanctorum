//! Key derivation: Argon2id (OWASP + anti-DoS bounds) and HKDF-SHA512.

use crate::error::CryptoError;
use crate::rng::{SALT_LEN, VAULT_ID_LEN};
use crate::secret::{KEY_LEN, KeyfileMaterial, MasterPassword, SecretKey, VaultRootKey};

/// Minimum Argon2id memory cost in KiB (64 MiB, OWASP Password Storage Cheat Sheet).
pub const MIN_MEMORY_KIB: u32 = 65_536;
/// Maximum Argon2id memory cost in KiB (192 MiB, fits within 256 MiB container limit).
pub const MAX_MEMORY_KIB: u32 = 196_608;
/// Default Argon2id memory cost in KiB (64 MiB).
pub const DEFAULT_MEMORY_KIB: u32 = 65_536;

/// Minimum Argon2id time cost (iterations).
pub const MIN_ITERATIONS: u32 = 3;
/// Maximum Argon2id time cost (anti-DoS bound).
pub const MAX_ITERATIONS: u32 = 20;
/// Default Argon2id time cost.
pub const DEFAULT_ITERATIONS: u32 = 3;

/// Minimum Argon2id parallelism (lanes).
pub const MIN_PARALLELISM: u32 = 4;
/// Maximum Argon2id parallelism (anti-DoS bound).
pub const MAX_PARALLELISM: u32 = 16;
/// Default Argon2id parallelism.
pub const DEFAULT_PARALLELISM: u32 = 4;

/// Validated Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

impl Argon2Params {
    /// Returns the OWASP-compliant default parameters (`m=64 MiB, t=3, p=4`).
    #[must_use]
    pub const fn owasp_default() -> Self {
        Self {
            memory_kib: DEFAULT_MEMORY_KIB,
            iterations: DEFAULT_ITERATIONS,
            parallelism: DEFAULT_PARALLELISM,
        }
    }

    /// Validates and constructs Argon2id parameters within OWASP and anti-DoS bounds.
    pub fn new(_memory_kib: u32, _iterations: u32, _parallelism: u32) -> Result<Self, CryptoError> {
        Err(CryptoError::InvalidKdfParams)
    }

    /// Memory cost in KiB.
    #[must_use]
    pub const fn memory_kib(&self) -> u32 {
        self.memory_kib
    }

    /// Time cost (iterations).
    #[must_use]
    pub const fn iterations(&self) -> u32 {
        self.iterations
    }

    /// Parallelism (lanes).
    #[must_use]
    pub const fn parallelism(&self) -> u32 {
        self.parallelism
    }
}

/// Derives a 256-bit key from a master password and salt using Argon2id v0x13.
pub fn derive_argon2id(
    _password: &MasterPassword,
    _salt: &[u8; SALT_LEN],
    _params: Argon2Params,
) -> Result<SecretKey, CryptoError> {
    Err(CryptoError::InvalidKdfParams)
}

/// Performs RFC 5869 HKDF-SHA512 extract-and-expand into `out`.
pub fn hkdf_sha512(
    _ikm: &[u8],
    _salt: Option<&[u8]>,
    _info: &[u8],
    _out: &mut [u8],
) -> Result<(), CryptoError> {
    Err(CryptoError::InvalidKeyLength)
}

/// Derives the outer-layer vault AEAD key from the `VRK` and `vault_id`.
pub fn derive_outer_key(
    _vrk: &VaultRootKey,
    _vault_id: &[u8; VAULT_ID_LEN],
) -> Result<SecretKey, CryptoError> {
    Err(CryptoError::InvalidKeyLength)
}

/// Derives the per-entry DEK wrapping key from the `VRK` and `vault_id`.
pub fn derive_entry_wrapping_key(
    _vrk: &VaultRootKey,
    _vault_id: &[u8; VAULT_ID_LEN],
) -> Result<SecretKey, CryptoError> {
    Err(CryptoError::InvalidKeyLength)
}

/// Derives a Key Slot KEK from Argon2id output and an optional local keyfile.
pub fn combine_slot_kek_password(
    _argon2_key: &SecretKey,
    _keyfile: Option<&KeyfileMaterial>,
) -> Result<SecretKey, CryptoError> {
    Err(CryptoError::InvalidKeyLength)
}

/// Derives a Key Slot KEK from a 256-bit Recovery Key and per-slot salt.
pub fn derive_slot_kek_recovery(
    _recovery_bytes: &[u8; KEY_LEN],
    _salt: &[u8; SALT_LEN],
) -> Result<SecretKey, CryptoError> {
    Err(CryptoError::InvalidKeyLength)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T01: RFC 9106 Section 5.3 official Argon2id v0x13 test vector.
    ///
    /// Uses low-level `argon2` with `m=32 KiB, t=3, p=4` strictly inside `#[cfg(test)]`
    /// so production code can never construct sub-OWASP parameters.
    pub(crate) fn argon2id_rfc9106_raw(
        _password: &[u8],
        _salt: &[u8],
        _secret: &[u8],
        _ad: &[u8],
        _memory_kib: u32,
        _iterations: u32,
        _parallelism: u32,
    ) -> Result<[u8; 32], CryptoError> {
        Err(CryptoError::InvalidKdfParams)
    }

    #[test]
    fn t01_argon2id_matches_rfc_9106_section_5_3_vector() {
        let password = [0x01u8; 32];
        let salt = [0x02u8; 16];
        let secret = [0x03u8; 8];
        let ad = [0x04u8; 12];
        let expected: [u8; 32] = [
            0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b,
            0x53, 0xc9, 0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9,
            0x6b, 0x01, 0xe6, 0x59,
        ];

        let out = argon2id_rfc9106_raw(&password, &salt, &secret, &ad, 32, 3, 4).unwrap();
        assert_eq!(out, expected);
    }
}
