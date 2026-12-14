//! Authenticated encryption with `XChaCha20-Poly1305` (192-bit random nonces).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};

use crate::error::CryptoError;
use crate::rng::{self, NONCE_LEN};
use crate::secret::{SecretBytes, SecretKey};

/// Length in bytes of the Poly1305 authentication tag.
pub const TAG_LEN: usize = 16;

/// Minimum length in bytes of a serialized `SealedBox` (nonce + tag, empty plaintext).
pub const MIN_SEALED_LEN: usize = NONCE_LEN + TAG_LEN;

/// Nonce-prefixed `XChaCha20-Poly1305` ciphertext + authentication tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBox {
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

impl SealedBox {
    /// Returns the 192-bit nonce used for this ciphertext.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }

    /// Returns the authenticated ciphertext (including the 16-byte Poly1305 tag).
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Encodes as `nonce (24B) || ciphertext_with_tag`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(NONCE_LEN + self.ciphertext.len());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decodes from `nonce (24B) || ciphertext_with_tag`, validating minimum length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < MIN_SEALED_LEN {
            return Err(CryptoError::InvalidEncoding);
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[..NONCE_LEN]);
        let ciphertext = bytes[NONCE_LEN..].to_vec();
        Ok(Self { nonce, ciphertext })
    }
}

fn seal_with_explicit_nonce(
    key: &SecretKey,
    nonce: [u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<SealedBox, CryptoError> {
    let cipher = XChaCha20Poly1305::new(&Key::from(*key.as_bytes()));
    let xnonce = XNonce::from(nonce);
    let ciphertext = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(SealedBox { nonce, ciphertext })
}

/// Encrypts `plaintext` with `XChaCha20-Poly1305` using a fresh random 192-bit nonce.
pub fn seal(key: &SecretKey, aad: &[u8], plaintext: &[u8]) -> Result<SealedBox, CryptoError> {
    let nonce = rng::generate_nonce()?;
    seal_with_explicit_nonce(key, nonce, aad, plaintext)
}

/// Authenticates and decrypts a `SealedBox` into zeroizing memory.
pub fn open(key: &SecretKey, aad: &[u8], sealed: &SealedBox) -> Result<SecretBytes, CryptoError> {
    if sealed.ciphertext.len() < TAG_LEN {
        return Err(CryptoError::AuthenticationFailed);
    }
    let cipher = XChaCha20Poly1305::new(&Key::from(*key.as_bytes()));
    let xnonce = XNonce::from(sealed.nonce);
    let plaintext = cipher
        .decrypt(
            &xnonce,
            Payload {
                msg: &sealed.ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(SecretBytes::new(plaintext))
}

#[cfg(test)]
#[path = "aead_tests.rs"]
mod tests;
