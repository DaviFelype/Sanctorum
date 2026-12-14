//! 256-bit offline Recovery Key with Crockford Base32 encoding and SHA-256 checksum.

use std::fmt;

use secrecy::SecretString;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::rng;
use crate::secret::{KEY_LEN, SecretKey, constant_time_eq};

/// Crockford Base32 alphabet: 32 symbols excluding `I`, `L`, `O`, `U` so no
/// visually confusable pair (`0`/`O`, `1`/`I`/`L`) coexists.
const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

const CHECKSUM_DOMAIN: &[u8] = b"sanctorum:v1:recovery-checksum";
const CHECKSUM_LEN: usize = 4;
const PAYLOAD_LEN: usize = KEY_LEN + CHECKSUM_LEN; // 36 bytes = 288 bits
const ENCODED_CHARS: usize = 58; // ceil(288 / 5) = 58 chars (2 canonical trailing zero bits)

/// 256-bit offline recovery key protected by `zeroize`/`secrecy`.
pub struct RecoveryKey(SecretKey);

impl RecoveryKey {
    /// Generates a new random 256-bit Recovery Key using the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let raw = Zeroizing::new(rng::random_array::<KEY_LEN>()?);
        Ok(Self::from_bytes(*raw))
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
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0)
    }

    /// Formats the Recovery Key in grouped Crockford Base32 with an embedded 32-bit checksum.
    #[must_use]
    pub fn format_human(&self) -> SecretString {
        let mut payload = Zeroizing::new([0u8; PAYLOAD_LEN]);
        payload[..KEY_LEN].copy_from_slice(self.as_bytes());
        let checksum = compute_checksum(self.as_bytes());
        payload[KEY_LEN..].copy_from_slice(&checksum);

        let encoded = encode_crockford_base32(&payload);
        let mut grouped = String::with_capacity(ENCODED_CHARS + (ENCODED_CHARS / 4));
        for (idx, ch) in encoded.chars().enumerate() {
            if idx > 0 && idx % 4 == 0 {
                grouped.push('-');
            }
            grouped.push(ch);
        }
        SecretString::from(grouped)
    }

    /// Parses a human-formatted Recovery Key, verifying its 32-bit checksum in constant time.
    pub fn parse(input: &str) -> Result<Self, CryptoError> {
        let mut cleaned = Zeroizing::new(Vec::with_capacity(ENCODED_CHARS));
        for byte in input.bytes() {
            if byte == b'-' || byte.is_ascii_whitespace() {
                continue;
            }
            if cleaned.len() >= ENCODED_CHARS {
                return Err(CryptoError::InvalidRecoveryKey);
            }
            cleaned.push(byte.to_ascii_uppercase());
        }

        if cleaned.len() != ENCODED_CHARS {
            return Err(CryptoError::InvalidRecoveryKey);
        }

        let payload = decode_crockford_base32(&cleaned)?;
        let expected = compute_checksum(&payload[..KEY_LEN]);
        if !constant_time_eq(&payload[KEY_LEN..], &expected) {
            return Err(CryptoError::InvalidRecoveryKey);
        }

        let mut key_bytes = Zeroizing::new([0u8; KEY_LEN]);
        key_bytes.copy_from_slice(&payload[..KEY_LEN]);
        Ok(Self::from_bytes(*key_bytes))
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey([REDACTED])")
    }
}

fn compute_checksum(key_bytes: &[u8]) -> [u8; CHECKSUM_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(CHECKSUM_DOMAIN);
    hasher.update(key_bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&digest[..CHECKSUM_LEN]);
    out
}

fn encode_crockford_base32(bytes: &[u8; PAYLOAD_LEN]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(ENCODED_CHARS));
    let mut bit_buf: u16 = 0;
    let mut bit_count: u8 = 0;

    for &byte in bytes {
        bit_buf = (bit_buf << 8) | u16::from(byte);
        bit_count += 8;
        while bit_count >= 5 {
            bit_count -= 5;
            let idx = usize::from((bit_buf >> bit_count) & 0x1F);
            out.push(char::from(CROCKFORD_ALPHABET[idx]));
        }
    }

    if bit_count > 0 {
        let idx = usize::from((bit_buf << (5 - bit_count)) & 0x1F);
        out.push(char::from(CROCKFORD_ALPHABET[idx]));
    }

    out
}

fn decode_symbol(byte: u8) -> Result<u8, CryptoError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'A'..=b'H' => Ok(byte - b'A' + 10),
        b'J'..=b'K' => Ok(byte - b'J' + 18),
        b'M'..=b'N' => Ok(byte - b'M' + 20),
        b'P'..=b'T' => Ok(byte - b'P' + 22),
        b'V'..=b'Z' => Ok(byte - b'V' + 27),
        _ => Err(CryptoError::InvalidRecoveryKey),
    }
}

fn decode_crockford_base32(chars: &[u8]) -> Result<Zeroizing<[u8; PAYLOAD_LEN]>, CryptoError> {
    let mut out = Zeroizing::new([0u8; PAYLOAD_LEN]);
    let mut out_idx = 0usize;
    let mut bit_buf: u16 = 0;
    let mut bit_count: u8 = 0;

    for &ch in chars {
        let val = decode_symbol(ch)?;
        bit_buf = (bit_buf << 5) | u16::from(val);
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            if out_idx >= PAYLOAD_LEN {
                return Err(CryptoError::InvalidRecoveryKey);
            }
            out[out_idx] = ((bit_buf >> bit_count) & 0xFF) as u8;
            out_idx += 1;
        }
    }

    // Reject non-canonical non-zero trailing padding bits (2 leftover bits for 58*5 - 36*8).
    let mask = (1u16 << bit_count) - 1;
    if out_idx != PAYLOAD_LEN || (bit_buf & mask) != 0 {
        return Err(CryptoError::InvalidRecoveryKey);
    }

    Ok(out)
}
