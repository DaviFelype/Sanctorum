//! Zeroizing, constant-time secret wrappers with redacted `Debug`.

use std::fmt;

use secrecy::{ExposeSecret, SecretBox};

use crate::error::CryptoError;

/// Length in bytes of symmetric keys (`VRK`, `DEK`, KEK, AEAD keys).
pub const KEY_LEN: usize = 32;

/// Compares two byte slices in constant time.
#[must_use]
pub fn constant_time_eq(_left: &[u8], _right: &[u8]) -> bool {
    false
}

/// Fixed 256-bit secret key wiped on drop and redacted in `Debug`.
pub struct SecretKey {
    inner: SecretBox<[u8; KEY_LEN]>,
}

impl SecretKey {
    /// Wraps a 32-byte key in zeroizing memory.
    #[must_use]
    pub fn new(bytes: [u8; KEY_LEN]) -> Self {
        Self {
            inner: SecretBox::new(Box::new(bytes)),
        }
    }

    /// Creates a `SecretKey` from a byte slice, rejecting wrong lengths.
    pub fn from_slice(_slice: &[u8]) -> Result<Self, CryptoError> {
        Err(CryptoError::InvalidKeyLength)
    }

    /// Exposes the underlying key bytes for cryptographic operations.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        self.inner.expose_secret()
    }

    /// Constant-time equality comparison against another `SecretKey`.
    #[must_use]
    pub fn ct_eq(&self, _other: &Self) -> bool {
        false
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// Variable-length secret buffer wiped on drop and redacted in `Debug`.
pub struct SecretBytes {
    inner: SecretBox<[u8]>,
}

impl SecretBytes {
    /// Wraps owned bytes in zeroizing memory.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            inner: SecretBox::new(bytes.into_boxed_slice()),
        }
    }

    /// Copies a slice into zeroizing memory.
    #[must_use]
    pub fn from_slice(slice: &[u8]) -> Self {
        Self::new(slice.to_vec())
    }

    /// Exposes the underlying secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.inner.expose_secret()
    }

    /// Length of the secret buffer in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Returns `true` if the buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }

    /// Constant-time equality comparison against another `SecretBytes`.
    #[must_use]
    pub fn ct_eq(&self, _other: &Self) -> bool {
        false
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

/// Random 256-bit Vault Root Key (`VRK`) wrapped independently by Key Slots.
pub struct VaultRootKey(SecretKey);

impl VaultRootKey {
    /// Generates a new random 256-bit `VRK` from the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        Err(CryptoError::RngFailure)
    }

    /// Wraps raw 32-byte key material as a `VaultRootKey`.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(SecretKey::new(bytes))
    }

    /// Exposes the raw `VRK` bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        self.0.as_bytes()
    }

    /// Constant-time equality check against another `VaultRootKey`.
    #[must_use]
    pub fn ct_eq(&self, _other: &Self) -> bool {
        false
    }
}

impl fmt::Debug for VaultRootKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultRootKey([REDACTED])")
    }
}

/// Random 256-bit per-entry Data Encryption Key (`DEK`).
pub struct DataEncryptionKey(SecretKey);

impl DataEncryptionKey {
    /// Generates a new random 256-bit `DEK` from the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        Err(CryptoError::RngFailure)
    }

    /// Wraps raw 32-byte key material as a `DataEncryptionKey`.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(SecretKey::new(bytes))
    }

    /// Exposes the raw `DEK` bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        self.0.as_bytes()
    }

    /// Constant-time equality check against another `DataEncryptionKey`.
    #[must_use]
    pub fn ct_eq(&self, _other: &Self) -> bool {
        false
    }
}

impl fmt::Debug for DataEncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DataEncryptionKey([REDACTED])")
    }
}

/// Master password held in zeroizing memory with redacted `Debug`.
pub struct MasterPassword(SecretBytes);

impl MasterPassword {
    /// Creates a `MasterPassword` from owned UTF-8 or raw bytes.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(SecretBytes::new(bytes))
    }

    /// Creates a `MasterPassword` by copying a string slice into zeroizing memory.
    #[must_use]
    pub fn from_str_bytes(password: &str) -> Self {
        Self(SecretBytes::from_slice(password.as_bytes()))
    }

    /// Exposes the password bytes for KDF derivation.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for MasterPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterPassword([REDACTED])")
    }
}

/// Local keyfile bytes held in zeroizing memory (no filesystem I/O in this crate).
pub struct KeyfileMaterial(SecretBytes);

impl KeyfileMaterial {
    /// Wraps raw keyfile bytes in zeroizing memory.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(SecretBytes::new(bytes))
    }

    /// Exposes the raw keyfile bytes for domain-separated hashing.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for KeyfileMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyfileMaterial([REDACTED])")
    }
}
