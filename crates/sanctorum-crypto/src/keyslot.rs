//! Key Slots wrapping the 256-bit Vault Root Key (`VRK`) independently (ADR-0002).

use crate::aead::SealedBox;
use crate::error::CryptoError;
use crate::kdf::Argon2Params;
use crate::recovery::RecoveryKey;
use crate::rng::{SALT_LEN, VAULT_ID_LEN};
use crate::secret::{KeyfileMaterial, MasterPassword, VaultRootKey};

/// Exact encoded byte size of a password-based `KeySlot` (with or without keyfile).
pub const PASSWORD_SLOT_ENCODED_LEN: usize = 118;

/// Exact encoded byte size of a recovery-key `KeySlot`.
pub const RECOVERY_SLOT_ENCODED_LEN: usize = 106;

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
        _vault_id: &[u8; VAULT_ID_LEN],
        _slot_id: u8,
        _vrk: &VaultRootKey,
        _password: &MasterPassword,
        _keyfile: Option<&KeyfileMaterial>,
        _params: Argon2Params,
    ) -> Result<Self, CryptoError> {
        Err(CryptoError::AuthenticationFailed)
    }

    /// Wraps a `VRK` with an offline 256-bit Recovery Key.
    pub fn wrap_recovery(
        _vault_id: &[u8; VAULT_ID_LEN],
        _slot_id: u8,
        _vrk: &VaultRootKey,
        _recovery_key: &RecoveryKey,
    ) -> Result<Self, CryptoError> {
        Err(CryptoError::AuthenticationFailed)
    }

    /// Unwraps the `VRK` using a Master Password and optional local Keyfile.
    pub fn unwrap_password(
        &self,
        _vault_id: &[u8; VAULT_ID_LEN],
        _password: &MasterPassword,
        _keyfile: Option<&KeyfileMaterial>,
    ) -> Result<VaultRootKey, CryptoError> {
        Err(CryptoError::AuthenticationFailed)
    }

    /// Unwraps the `VRK` using an offline 256-bit Recovery Key.
    pub fn unwrap_recovery(
        &self,
        _vault_id: &[u8; VAULT_ID_LEN],
        _recovery_key: &RecoveryKey,
    ) -> Result<VaultRootKey, CryptoError> {
        Err(CryptoError::AuthenticationFailed)
    }

    /// Serializes this `KeySlot` into its deterministic fixed-size binary representation.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        Vec::new()
    }

    /// Decodes a `KeySlot` from untrusted bytes, enforcing bounds and OWASP/anti-DoS rules.
    pub fn decode(_bytes: &[u8]) -> Result<Self, CryptoError> {
        Err(CryptoError::InvalidEncoding)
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
