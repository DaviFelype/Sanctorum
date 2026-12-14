#![forbid(unsafe_code)]

//! Pure Rust cryptographic primitives for Sanctorum.
//!
//! Trust boundary (ADR-0001, ADR-0002): this crate performs no filesystem,
//! network, clock, or terminal I/O.

pub mod aead;
pub mod error;
pub mod kdf;
pub mod keyslot;
pub mod recovery;
pub mod rng;
pub mod secret;

/// Current cryptographic format version supported by this crate.
pub const CRYPTO_FORMAT_VERSION: u16 = 1;

/// Returns the cryptographic format version compiled into this crate.
#[must_use]
pub const fn format_version() -> u16 {
    CRYPTO_FORMAT_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_expected_crypto_format_version() {
        assert_eq!(format_version(), 1);
    }
}
