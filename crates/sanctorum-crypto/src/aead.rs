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
mod tests {
    use super::*;

    /// T03: `draft-irtf-cfrg-xchacha` Appendix A.3.1 official XChaCha20-Poly1305 vector.
    #[test]
    fn t03_xchacha20_poly1305_matches_ietf_draft_appendix_a3_1_vector() {
        let key = SecretKey::new([
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ]);
        let nonce: [u8; NONCE_LEN] = [
            0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
            0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        ];
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let plaintext = b"Ladies and Gentlemen of the class of '99: \
            If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct: &[u8] = &[
            0xbd, 0x6d, 0x17, 0x9d, 0x3e, 0x83, 0xd4, 0x3b, 0x95, 0x76, 0x57, 0x94, 0x93, 0xc0,
            0xe9, 0x39, 0x57, 0x2a, 0x17, 0x00, 0x25, 0x2b, 0xfa, 0xcc, 0xbe, 0xd2, 0x90, 0x2c,
            0x21, 0x39, 0x6c, 0xbb, 0x73, 0x1c, 0x7f, 0x1b, 0x0b, 0x4a, 0xa6, 0x44, 0x0b, 0xf3,
            0xa8, 0x2f, 0x4e, 0xda, 0x7e, 0x39, 0xae, 0x64, 0xc6, 0x70, 0x8c, 0x54, 0xc2, 0x16,
            0xcb, 0x96, 0xb7, 0x2e, 0x12, 0x13, 0xb4, 0x52, 0x2f, 0x8c, 0x9b, 0xa4, 0x0d, 0xb5,
            0xd9, 0x45, 0xb1, 0x1b, 0x69, 0xb9, 0x82, 0xc1, 0xbb, 0x9e, 0x3f, 0x3f, 0xac, 0x2b,
            0xc3, 0x69, 0x48, 0x8f, 0x76, 0xb2, 0x38, 0x35, 0x65, 0xd3, 0xff, 0xf9, 0x21, 0xf9,
            0x66, 0x4c, 0x97, 0x63, 0x7d, 0xa9, 0x76, 0x88, 0x12, 0xf6, 0x15, 0xc6, 0x8b, 0x13,
            0xb5, 0x2e, 0xc0, 0x87, 0x59, 0x24, 0xc1, 0xc7, 0x98, 0x79, 0x47, 0xde, 0xaf, 0xd8,
            0x78, 0x0a, 0xcf, 0x49,
        ];

        let sealed = seal_with_explicit_nonce(&key, nonce, &aad, plaintext).unwrap();
        assert_eq!(sealed.nonce(), &nonce);
        assert_eq!(sealed.ciphertext(), expected_ct);

        let opened = open(&key, &aad, &sealed).unwrap();
        assert_eq!(opened.as_bytes(), plaintext);
    }
}
