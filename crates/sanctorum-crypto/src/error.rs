//! Typed cryptographic errors for `sanctorum-crypto`.
//!
//! Error messages never include secret bytes, passwords, keys, or oracle
//! details that distinguish why authentication failed.

use std::fmt;

/// Errors returned by cryptographic operations in Sanctorum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// AEAD tag verification, password, keyfile, recovery key, or AAD check failed.
    AuthenticationFailed,
    /// Argon2id parameters violate OWASP minimums or anti-DoS maximums.
    InvalidKdfParams,
    /// Input or output buffer length does not match the primitive requirement.
    InvalidKeyLength,
    /// Recovery key text is malformed or failed checksum verification.
    InvalidRecoveryKey,
    /// Serialized cryptographic structure is truncated, invalid, or has trailing bytes.
    InvalidEncoding,
    /// Operating system CSPRNG failed to produce random bytes.
    RngFailure,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::AuthenticationFailed => "cryptographic authentication failed",
            Self::InvalidKdfParams => "invalid KDF parameters",
            Self::InvalidKeyLength => "invalid cryptographic key or output length",
            Self::InvalidRecoveryKey => "invalid recovery key",
            Self::InvalidEncoding => "invalid cryptographic encoding",
            Self::RngFailure => "operating system CSPRNG failure",
        };
        f.write_str(message)
    }
}

impl std::error::Error for CryptoError {}
