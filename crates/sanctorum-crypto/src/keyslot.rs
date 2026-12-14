//! Key Slots wrapping the 256-bit Vault Root Key (`VRK`) independently (ADR-0002).

use crate::CRYPTO_FORMAT_VERSION;
use crate::aead::{self, SealedBox, TAG_LEN};
use crate::error::CryptoError;
use crate::kdf::{self, Argon2Params};
use crate::recovery::RecoveryKey;
use crate::rng::{self, NONCE_LEN, SALT_LEN, VAULT_ID_LEN};
use crate::secret::{KEY_LEN, KeyfileMaterial, MasterPassword, VaultRootKey};

/// Exact byte length of a wrapped 256-bit `VRK` (`nonce 24B + ct 32B + tag 16B`).
const WRAPPED_VRK_LEN: usize = NONCE_LEN + KEY_LEN + TAG_LEN;

/// Exact encoded byte size of a password-based `KeySlot` (with or without keyfile).
pub const PASSWORD_SLOT_ENCODED_LEN: usize = 2 + 12 + SALT_LEN + WRAPPED_VRK_LEN;

/// Exact encoded byte size of a recovery-key `KeySlot`.
pub const RECOVERY_SLOT_ENCODED_LEN: usize = 2 + SALT_LEN + WRAPPED_VRK_LEN;

const KEYSLOT_AAD_DOMAIN: &[u8] = b"sanctorum:v1:keyslot-aad";

/// Authentication mechanism bound to a `KeySlot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum KeySlotKind {
    /// Master Password only (`Argon2id` -> `HKDF-SHA512`).
    Password = 1,
    /// Master Password + local Keyfile (`Argon2id` + domain-separated `SHA-512` -> `HKDF-SHA512`).
    PasswordWithKeyfile = 2,
    /// 256-bit offline Recovery Key (`HKDF-SHA512`).
    RecoveryKey = 3,
}

impl KeySlotKind {
    fn from_byte(byte: u8) -> Result<Self, CryptoError> {
        match byte {
            1 => Ok(Self::Password),
            2 => Ok(Self::PasswordWithKeyfile),
            3 => Ok(Self::RecoveryKey),
            _ => Err(CryptoError::InvalidEncoding),
        }
    }
}

/// Independent Key Slot wrapping the `VRK` with `XChaCha20-Poly1305` and bound AAD.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySlot {
    slot_id: u8,
    kind: KeySlotKind,
    argon2_params: Option<Argon2Params>,
    salt: [u8; SALT_LEN],
    wrapped_vrk: SealedBox,
}

impl KeySlot {
    /// Wraps a `VRK` with a Master Password and optional local Keyfile.
    pub fn wrap_password(
        vault_id: &[u8; VAULT_ID_LEN],
        slot_id: u8,
        vrk: &VaultRootKey,
        password: &MasterPassword,
        keyfile: Option<&KeyfileMaterial>,
        params: Argon2Params,
    ) -> Result<Self, CryptoError> {
        let kind = if keyfile.is_some() {
            KeySlotKind::PasswordWithKeyfile
        } else {
            KeySlotKind::Password
        };
        let salt = rng::generate_salt()?;
        let argon2_key = kdf::derive_argon2id(password, &salt, params)?;
        let kek = kdf::combine_slot_kek_password(&argon2_key, keyfile)?;
        let aad = build_slot_aad(vault_id, slot_id, kind, Some(params), &salt);
        let wrapped_vrk = aead::seal(&kek, &aad, vrk.as_bytes())?;

        Ok(Self {
            slot_id,
            kind,
            argon2_params: Some(params),
            salt,
            wrapped_vrk,
        })
    }

    /// Wraps a `VRK` with an offline 256-bit Recovery Key.
    pub fn wrap_recovery(
        vault_id: &[u8; VAULT_ID_LEN],
        slot_id: u8,
        vrk: &VaultRootKey,
        recovery_key: &RecoveryKey,
    ) -> Result<Self, CryptoError> {
        let kind = KeySlotKind::RecoveryKey;
        let salt = rng::generate_salt()?;
        let kek = kdf::derive_slot_kek_recovery(recovery_key.as_bytes(), &salt)?;
        let aad = build_slot_aad(vault_id, slot_id, kind, None, &salt);
        let wrapped_vrk = aead::seal(&kek, &aad, vrk.as_bytes())?;

        Ok(Self {
            slot_id,
            kind,
            argon2_params: None,
            salt,
            wrapped_vrk,
        })
    }

    /// Unwraps the `VRK` using a Master Password and optional local Keyfile.
    pub fn unwrap_password(
        &self,
        vault_id: &[u8; VAULT_ID_LEN],
        password: &MasterPassword,
        keyfile: Option<&KeyfileMaterial>,
    ) -> Result<VaultRootKey, CryptoError> {
        let expected_kind = if keyfile.is_some() {
            KeySlotKind::PasswordWithKeyfile
        } else {
            KeySlotKind::Password
        };
        if self.kind != expected_kind {
            return Err(CryptoError::AuthenticationFailed);
        }
        let params = self
            .argon2_params
            .ok_or(CryptoError::AuthenticationFailed)?;

        let argon2_key = kdf::derive_argon2id(password, &self.salt, params)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let kek = kdf::combine_slot_kek_password(&argon2_key, keyfile)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let aad = build_slot_aad(vault_id, self.slot_id, self.kind, Some(params), &self.salt);
        let plaintext = aead::open(&kek, &aad, &self.wrapped_vrk)?;
        let bytes: [u8; KEY_LEN] = plaintext
            .as_bytes()
            .try_into()
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        Ok(VaultRootKey::from_bytes(bytes))
    }

    /// Unwraps the `VRK` using an offline 256-bit Recovery Key.
    pub fn unwrap_recovery(
        &self,
        vault_id: &[u8; VAULT_ID_LEN],
        recovery_key: &RecoveryKey,
    ) -> Result<VaultRootKey, CryptoError> {
        if self.kind != KeySlotKind::RecoveryKey {
            return Err(CryptoError::AuthenticationFailed);
        }
        let kek = kdf::derive_slot_kek_recovery(recovery_key.as_bytes(), &self.salt)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let aad = build_slot_aad(vault_id, self.slot_id, self.kind, None, &self.salt);
        let plaintext = aead::open(&kek, &aad, &self.wrapped_vrk)?;
        let bytes: [u8; KEY_LEN] = plaintext
            .as_bytes()
            .try_into()
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        Ok(VaultRootKey::from_bytes(bytes))
    }

    /// Serializes this `KeySlot` into its deterministic fixed-size binary representation.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let cap = match self.kind {
            KeySlotKind::Password | KeySlotKind::PasswordWithKeyfile => PASSWORD_SLOT_ENCODED_LEN,
            KeySlotKind::RecoveryKey => RECOVERY_SLOT_ENCODED_LEN,
        };
        let mut out = Vec::with_capacity(cap);
        out.push(self.slot_id);
        out.push(self.kind as u8);
        if let Some(params) = self.argon2_params {
            out.extend_from_slice(&params.memory_kib().to_be_bytes());
            out.extend_from_slice(&params.iterations().to_be_bytes());
            out.extend_from_slice(&params.parallelism().to_be_bytes());
        }
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.wrapped_vrk.to_bytes());
        out
    }

    /// Decodes a `KeySlot` from untrusted bytes, enforcing bounds and OWASP/anti-DoS rules.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < 2 {
            return Err(CryptoError::InvalidEncoding);
        }
        let slot_id = bytes[0];
        let kind = KeySlotKind::from_byte(bytes[1])?;

        match kind {
            KeySlotKind::Password | KeySlotKind::PasswordWithKeyfile => {
                if bytes.len() != PASSWORD_SLOT_ENCODED_LEN {
                    return Err(CryptoError::InvalidEncoding);
                }
                let memory_kib = read_be_u32(&bytes[2..6])?;
                let iterations = read_be_u32(&bytes[6..10])?;
                let parallelism = read_be_u32(&bytes[10..14])?;
                let params = Argon2Params::new(memory_kib, iterations, parallelism)?;
                let salt: [u8; SALT_LEN] = bytes[14..14 + SALT_LEN]
                    .try_into()
                    .map_err(|_| CryptoError::InvalidEncoding)?;
                let wrapped_vrk = SealedBox::from_bytes(&bytes[14 + SALT_LEN..])?;

                Ok(Self {
                    slot_id,
                    kind,
                    argon2_params: Some(params),
                    salt,
                    wrapped_vrk,
                })
            }
            KeySlotKind::RecoveryKey => {
                if bytes.len() != RECOVERY_SLOT_ENCODED_LEN {
                    return Err(CryptoError::InvalidEncoding);
                }
                let salt: [u8; SALT_LEN] = bytes[2..2 + SALT_LEN]
                    .try_into()
                    .map_err(|_| CryptoError::InvalidEncoding)?;
                let wrapped_vrk = SealedBox::from_bytes(&bytes[2 + SALT_LEN..])?;

                Ok(Self {
                    slot_id,
                    kind,
                    argon2_params: None,
                    salt,
                    wrapped_vrk,
                })
            }
        }
    }

    /// Slot identifier byte.
    #[must_use]
    pub const fn slot_id(&self) -> u8 {
        self.slot_id
    }

    /// Authentication kind for this slot.
    #[must_use]
    pub const fn kind(&self) -> KeySlotKind {
        self.kind
    }

    /// Argon2id parameters, present for password-based slots and `None` for recovery slots.
    #[must_use]
    pub const fn argon2_params(&self) -> Option<Argon2Params> {
        self.argon2_params
    }

    /// Per-slot 256-bit random salt.
    #[must_use]
    pub const fn salt(&self) -> &[u8; SALT_LEN] {
        &self.salt
    }

    /// Wrapped `VRK` ciphertext box.
    #[must_use]
    pub const fn wrapped_vrk(&self) -> &SealedBox {
        &self.wrapped_vrk
    }
}

fn read_be_u32(slice: &[u8]) -> Result<u32, CryptoError> {
    let arr: [u8; 4] = slice.try_into().map_err(|_| CryptoError::InvalidEncoding)?;
    Ok(u32::from_be_bytes(arr))
}

fn build_slot_aad(
    vault_id: &[u8; VAULT_ID_LEN],
    slot_id: u8,
    kind: KeySlotKind,
    argon2_params: Option<Argon2Params>,
    salt: &[u8; SALT_LEN],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(KEYSLOT_AAD_DOMAIN.len() + 2 + VAULT_ID_LEN + 14 + SALT_LEN);
    aad.extend_from_slice(KEYSLOT_AAD_DOMAIN);
    aad.extend_from_slice(&CRYPTO_FORMAT_VERSION.to_be_bytes());
    aad.extend_from_slice(vault_id);
    aad.push(slot_id);
    aad.push(kind as u8);
    if let Some(params) = argon2_params {
        aad.extend_from_slice(&params.memory_kib().to_be_bytes());
        aad.extend_from_slice(&params.iterations().to_be_bytes());
        aad.extend_from_slice(&params.parallelism().to_be_bytes());
    }
    aad.extend_from_slice(salt);
    aad
}
