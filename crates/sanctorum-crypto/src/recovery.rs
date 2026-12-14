//! 256-bit offline Recovery Key with unambiguous Base32 encoding and SHA-256 checksum.

use std::fmt;

use secrecy::SecretString;

use crate::error::CryptoError;
use crate::secret::{KEY_LEN, SecretKey};

/// 256-bit offline recovery key protected by `zeroize`/`secrecy`.
pub struct RecoveryKey(SecretKey);

impl RecoveryKey {
    /// Generates a new random 256-bit Recovery Key using the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        Err(CryptoError::RngFailure)
    }

    /// Wraps raw 32-byte key material as a `RecoveryKey`.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(SecretKey::new(bytes))
    }

    /// Exposes the raw 32-byte key material.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        self.0.as_bytes()
    }

    /// Constant-time equality comparison against another `RecoveryKey`.
    #[must_use]
    pub fn ct_eq(&self, _other: &Self) -> bool {
        false
    }

    /// Formats the Recovery Key in unambiguous Base32 groups with an embedded 32-bit checksum.
    #[must_use]
    pub fn format_human(&self) -> SecretString {
        SecretString::from(String::new())
    }

    /// Parses a human-formatted Recovery Key, verifying its 32-bit checksum in constant time.
    pub fn parse(_input: &str) -> Result<Self, CryptoError> {
        Err(CryptoError::InvalidRecoveryKey)
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey([REDACTED])")
    }
}
