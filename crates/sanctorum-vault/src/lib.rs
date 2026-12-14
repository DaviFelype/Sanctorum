#![forbid(unsafe_code)]

//! Domain logic and versioned vault format for Sanctorum.
//!
//! Trust boundary (ADR-0001): interacts with persistence and clocks only
//! through trait ports so domain tests remain deterministic and offline.

/// Returns the vault schema format version tied to the crypto layer.
#[must_use]
pub const fn vault_format_version() -> u16 {
    sanctorum_crypto::format_version()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_format_version_matches_crypto_layer() {
        assert_eq!(
            vault_format_version(),
            sanctorum_crypto::CRYPTO_FORMAT_VERSION
        );
    }
}
