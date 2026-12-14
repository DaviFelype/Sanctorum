//! Key derivation: Argon2id (OWASP + anti-DoS bounds) and HKDF-SHA512.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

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

const DOMAIN_OUTER_AEAD: &[u8] = b"sanctorum:v1:outer-aead";
const DOMAIN_ENTRY_WRAP: &[u8] = b"sanctorum:v1:entry-wrap";
const DOMAIN_KEYFILE_HASH: &[u8] = b"sanctorum:v1:keyfile-hash";
const DOMAIN_SLOT_KEK_PASSWORD: &[u8] = b"sanctorum:v1:slot-kek:password";
const DOMAIN_SLOT_KEK_PASSWORD_KEYFILE: &[u8] = b"sanctorum:v1:slot-kek:password+keyfile";
const DOMAIN_SLOT_KEK_RECOVERY: &[u8] = b"sanctorum:v1:slot-kek:recovery";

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
    pub fn new(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<Self, CryptoError> {
        if !(MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&memory_kib)
            || !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations)
            || !(MIN_PARALLELISM..=MAX_PARALLELISM).contains(&parallelism)
        {
            return Err(CryptoError::InvalidKdfParams);
        }

        // Verify the underlying Argon2 parameter constraints (e.g., m >= 8 * p).
        Params::new(memory_kib, iterations, parallelism, Some(KEY_LEN))
            .map_err(|_| CryptoError::InvalidKdfParams)?;

        Ok(Self {
            memory_kib,
            iterations,
            parallelism,
        })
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
    password: &MasterPassword,
    salt: &[u8; SALT_LEN],
    params: Argon2Params,
) -> Result<SecretKey, CryptoError> {
    let argon2_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|_| CryptoError::InvalidKdfParams)?;

    let ctx = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    ctx.hash_password_into(password.as_bytes(), salt, out.as_mut())
        .map_err(|_| CryptoError::InvalidKdfParams)?;

    Ok(SecretKey::new(*out))
}

/// Performs RFC 5869 HKDF-SHA512 extract-and-expand into `out`.
pub fn hkdf_sha512(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let hk = Hkdf::<Sha512>::new(salt, ikm);
    hk.expand(info, out)
        .map_err(|_| CryptoError::InvalidKeyLength)
}

fn derive_fixed_hkdf(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
) -> Result<SecretKey, CryptoError> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hkdf_sha512(ikm, salt, info, out.as_mut())?;
    Ok(SecretKey::new(*out))
}

/// Derives the outer-layer vault AEAD key from the `VRK` and `vault_id`.
pub fn derive_outer_key(
    vrk: &VaultRootKey,
    vault_id: &[u8; VAULT_ID_LEN],
) -> Result<SecretKey, CryptoError> {
    derive_fixed_hkdf(vrk.as_bytes(), Some(vault_id), DOMAIN_OUTER_AEAD)
}

/// Derives the per-entry DEK wrapping key from the `VRK` and `vault_id`.
pub fn derive_entry_wrapping_key(
    vrk: &VaultRootKey,
    vault_id: &[u8; VAULT_ID_LEN],
) -> Result<SecretKey, CryptoError> {
    derive_fixed_hkdf(vrk.as_bytes(), Some(vault_id), DOMAIN_ENTRY_WRAP)
}

/// Derives a Key Slot KEK from Argon2id output and an optional local keyfile.
pub fn combine_slot_kek_password(
    argon2_key: &SecretKey,
    keyfile: Option<&KeyfileMaterial>,
) -> Result<SecretKey, CryptoError> {
    match keyfile {
        None => derive_fixed_hkdf(argon2_key.as_bytes(), None, DOMAIN_SLOT_KEK_PASSWORD),
        Some(kf) => {
            let mut hasher = Sha512::new();
            hasher.update(DOMAIN_KEYFILE_HASH);
            hasher.update(kf.as_bytes());
            let kf_digest: Zeroizing<[u8; 64]> = Zeroizing::new(hasher.finalize().into());
            derive_fixed_hkdf(
                argon2_key.as_bytes(),
                Some(kf_digest.as_slice()),
                DOMAIN_SLOT_KEK_PASSWORD_KEYFILE,
            )
        }
    }
}

/// Derives a Key Slot KEK from a 256-bit Recovery Key and per-slot salt.
pub fn derive_slot_kek_recovery(
    recovery_bytes: &[u8; KEY_LEN],
    salt: &[u8; SALT_LEN],
) -> Result<SecretKey, CryptoError> {
    derive_fixed_hkdf(recovery_bytes, Some(salt), DOMAIN_SLOT_KEK_RECOVERY)
}

#[cfg(test)]
#[path = "kdf_tests.rs"]
mod tests;
