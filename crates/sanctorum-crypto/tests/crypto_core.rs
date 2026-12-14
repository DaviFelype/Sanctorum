#![forbid(unsafe_code)]

use std::collections::HashSet;

use proptest::prelude::*;
use sanctorum_crypto::aead::{self, MIN_SEALED_LEN, SealedBox, TAG_LEN};
use sanctorum_crypto::error::CryptoError;
use sanctorum_crypto::kdf::{
    self, Argon2Params, MAX_ITERATIONS, MAX_MEMORY_KIB, MAX_PARALLELISM, MIN_ITERATIONS,
    MIN_MEMORY_KIB, MIN_PARALLELISM,
};
use sanctorum_crypto::keyslot::{
    KeySlot, KeySlotKind, PASSWORD_SLOT_ENCODED_LEN, RECOVERY_SLOT_ENCODED_LEN,
};
use sanctorum_crypto::recovery::RecoveryKey;
use sanctorum_crypto::rng::{self, NONCE_LEN, SALT_LEN, VAULT_ID_LEN};
use sanctorum_crypto::secret::{
    DataEncryptionKey, KEY_LEN, KeyfileMaterial, MasterPassword, SecretBytes, SecretKey,
    VaultRootKey, constant_time_eq,
};
use secrecy::ExposeSecret;

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        other => unreachable!("invalid hex byte: {other}"),
    }
}

fn decode_hex(hex: &str) -> Vec<u8> {
    let cleaned: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let (chunks, remainder) = cleaned.as_chunks::<2>();
    assert!(remainder.is_empty());
    chunks
        .iter()
        .map(|&[hi, lo]| (hex_nibble(hi) << 4) | hex_nibble(lo))
        .collect()
}

// ---------------------------------------------------------------------------
// T02: RFC 5869 HKDF-SHA512 vectors
// ---------------------------------------------------------------------------

#[test]
fn t02_hkdf_sha512_matches_rfc_5869_vectors() {
    let ikm = [0x0bu8; 22];
    let salt = decode_hex("000102030405060708090a0b0c");
    let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");
    let expected_tc1 = decode_hex(
        "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb",
    );

    let mut out = vec![0u8; expected_tc1.len()];
    kdf::hkdf_sha512(&ikm, Some(&salt), &info, &mut out).unwrap();
    assert_eq!(out, expected_tc1);

    // RFC 5869 Test Case 3 (empty salt and info) adapted to SHA-512
    let expected_tc3 = decode_hex(
        "f5fa02b18298a72a8c23898a8703472c6eb179dc204c03425c970e3b164bf90fff22d04836d0e2343bac",
    );
    let mut out_tc3 = vec![0u8; expected_tc3.len()];
    kdf::hkdf_sha512(&ikm, None, &[], &mut out_tc3).unwrap();
    assert_eq!(out_tc3, expected_tc3);
}

#[test]
fn hkdf_sha512_rejects_excessive_output_length() {
    let mut too_long = vec![0u8; 255 * 64 + 1];
    assert_eq!(
        kdf::hkdf_sha512(b"ikm", None, b"info", &mut too_long),
        Err(CryptoError::InvalidKeyLength)
    );
}

// ---------------------------------------------------------------------------
// T04: AEAD round-trip across sizes + SealedBox encoding
// ---------------------------------------------------------------------------

#[test]
fn t04_aead_round_trip_varied_sizes() {
    let key = SecretKey::new(rng::random_array().unwrap());
    let aad = b"sanctorum:v1:test-aad";

    for size in [0usize, 1, 64, 65_536] {
        let plaintext: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let sealed = aead::seal(&key, aad, &plaintext).unwrap();
        assert_eq!(sealed.ciphertext().len(), size + TAG_LEN);

        let raw = sealed.to_bytes();
        assert_eq!(raw.len(), NONCE_LEN + size + TAG_LEN);
        let decoded = SealedBox::from_bytes(&raw).unwrap();
        assert_eq!(decoded, sealed);

        let opened = aead::open(&key, aad, &decoded).unwrap();
        assert_eq!(opened.as_bytes(), plaintext.as_slice());
    }
}

// ---------------------------------------------------------------------------
// T05: Domain separation for VRK subkeys
// ---------------------------------------------------------------------------

#[test]
fn t05_vrk_subkey_derivation_is_deterministic_and_domain_separated() {
    let vrk = VaultRootKey::generate().unwrap();
    let vault_a = rng::generate_vault_id().unwrap();
    let mut vault_b = vault_a;
    vault_b[0] ^= 0x01;

    let outer_a1 = kdf::derive_outer_key(&vrk, &vault_a).unwrap();
    let outer_a2 = kdf::derive_outer_key(&vrk, &vault_a).unwrap();
    let entry_a = kdf::derive_entry_wrapping_key(&vrk, &vault_a).unwrap();
    let outer_b = kdf::derive_outer_key(&vrk, &vault_b).unwrap();

    assert!(outer_a1.ct_eq(&outer_a2));
    assert!(!outer_a1.ct_eq(&entry_a));
    assert!(!outer_a1.ct_eq(&outer_b));
}

// ---------------------------------------------------------------------------
// T06, T07, T08, T09: Key Slots (Password, Password+Keyfile, Recovery, Rotation)
// ---------------------------------------------------------------------------

#[test]
fn t06_keyslot_password_wrap_encode_decode_unwrap_recovers_vrk() {
    let vault_id = rng::generate_vault_id().unwrap();
    let vrk = VaultRootKey::generate().unwrap();
    let password = MasterPassword::from_str_bytes("synthetic-test-passphrase-not-real");

    let slot = KeySlot::wrap_password(
        &vault_id,
        0,
        &vrk,
        &password,
        None,
        Argon2Params::owasp_default(),
    )
    .unwrap();
    assert_eq!(slot.kind(), KeySlotKind::Password);
    assert_eq!(slot.slot_id(), 0);
    assert_eq!(slot.argon2_params(), Some(Argon2Params::owasp_default()));

    let encoded = slot.encode();
    assert_eq!(encoded.len(), PASSWORD_SLOT_ENCODED_LEN);

    let decoded = KeySlot::decode(&encoded).unwrap();
    assert_eq!(decoded, slot);

    let recovered = decoded.unwrap_password(&vault_id, &password, None).unwrap();
    assert!(recovered.ct_eq(&vrk));
}

#[test]
fn t07_keyslot_password_with_keyfile_recovers_vrk() {
    let vault_id = rng::generate_vault_id().unwrap();
    let vrk = VaultRootKey::generate().unwrap();
    let password = MasterPassword::from_str_bytes("synthetic-test-passphrase-not-real");
    let keyfile = KeyfileMaterial::new(vec![0xA5u8; 4096]);

    let slot = KeySlot::wrap_password(
        &vault_id,
        1,
        &vrk,
        &password,
        Some(&keyfile),
        Argon2Params::owasp_default(),
    )
    .unwrap();
    assert_eq!(slot.kind(), KeySlotKind::PasswordWithKeyfile);

    let decoded = KeySlot::decode(&slot.encode()).unwrap();
    let recovered = decoded
        .unwrap_password(&vault_id, &password, Some(&keyfile))
        .unwrap();
    assert!(recovered.ct_eq(&vrk));
}

#[test]
fn t08_keyslot_recovery_key_format_parse_and_unwrap_recovers_vrk() {
    let vault_id = rng::generate_vault_id().unwrap();
    let vrk = VaultRootKey::generate().unwrap();
    let recovery = RecoveryKey::generate().unwrap();

    let formatted = recovery.format_human();
    let human_str = formatted.expose_secret();
    assert!(human_str.contains('-'));
    for ch in human_str.chars() {
        assert!(!matches!(ch, 'I' | 'L' | 'O' | 'U'));
    }

    // Tolerates lowercase and surrounding whitespace
    let messy = format!("  {} \n", human_str.to_lowercase());
    let parsed = RecoveryKey::parse(&messy).unwrap();
    assert!(parsed.ct_eq(&recovery));

    let slot = KeySlot::wrap_recovery(&vault_id, 2, &vrk, &recovery).unwrap();
    assert_eq!(slot.kind(), KeySlotKind::RecoveryKey);
    assert_eq!(slot.argon2_params(), None);

    let encoded = slot.encode();
    assert_eq!(encoded.len(), RECOVERY_SLOT_ENCODED_LEN);

    let decoded = KeySlot::decode(&encoded).unwrap();
    assert_eq!(decoded.salt().len(), SALT_LEN);
    assert_eq!(decoded.wrapped_vrk().ciphertext().len(), KEY_LEN + TAG_LEN);
    let recovered = decoded.unwrap_recovery(&vault_id, &parsed).unwrap();
    assert!(recovered.ct_eq(&vrk));
}

#[test]
fn t09_master_password_rotation_preserves_vrk() {
    let vault_id = rng::generate_vault_id().unwrap();
    let vrk = VaultRootKey::generate().unwrap();
    let old_pw = MasterPassword::from_str_bytes("synthetic-old-password");
    let new_pw = MasterPassword::from_str_bytes("synthetic-new-password");

    let slot_v1 = KeySlot::wrap_password(
        &vault_id,
        0,
        &vrk,
        &old_pw,
        None,
        Argon2Params::owasp_default(),
    )
    .unwrap();
    let unwrapped_vrk = slot_v1.unwrap_password(&vault_id, &old_pw, None).unwrap();

    let slot_v2 = KeySlot::wrap_password(
        &vault_id,
        0,
        &unwrapped_vrk,
        &new_pw,
        None,
        Argon2Params::owasp_default(),
    )
    .unwrap();

    let recovered = slot_v2.unwrap_password(&vault_id, &new_pw, None).unwrap();
    assert!(recovered.ct_eq(&vrk));
    assert_eq!(
        slot_v2
            .unwrap_password(&vault_id, &old_pw, None)
            .unwrap_err(),
        CryptoError::AuthenticationFailed
    );
}

// ---------------------------------------------------------------------------
// T11: Constant-time equality
// ---------------------------------------------------------------------------

#[test]
fn t11_constant_time_eq_behaves_correctly() {
    assert!(constant_time_eq(b"abcdef", b"abcdef"));
    assert!(!constant_time_eq(b"Xbcdef", b"abcdef"));
    assert!(!constant_time_eq(b"abcdeX", b"abcdef"));
    assert!(!constant_time_eq(b"abc", b"abcd"));
    assert!(constant_time_eq(b"", b""));
}

// ---------------------------------------------------------------------------
// S01–S09: Adversarial security cases
// ---------------------------------------------------------------------------

#[test]
fn s01_bit_flip_in_sealed_box_fails_authentication() {
    let key = SecretKey::new(rng::random_array().unwrap());
    let aad = b"sanctorum:v1:s01";
    let sealed = aead::seal(&key, aad, b"synthetic-secret-entry").unwrap();
    let original = sealed.to_bytes();

    for byte_idx in 0..original.len() {
        let mut tampered = original.clone();
        tampered[byte_idx] ^= 0x01;
        let box_tampered = SealedBox::from_bytes(&tampered).unwrap();
        assert_eq!(
            aead::open(&key, aad, &box_tampered).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }
}

#[test]
fn s02_aad_or_vault_id_swap_fails_authentication() {
    let key = SecretKey::new(rng::random_array().unwrap());
    let sealed = aead::seal(&key, b"vault-a:entry-1", b"synthetic-secret").unwrap();
    assert_eq!(
        aead::open(&key, b"vault-a:entry-2", &sealed).unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    // Cross-vault KeySlot swap
    let vault_a = rng::generate_vault_id().unwrap();
    let mut vault_b = vault_a;
    vault_b[15] ^= 0xFF;
    let vrk = VaultRootKey::generate().unwrap();
    let recovery = RecoveryKey::generate().unwrap();

    let slot = KeySlot::wrap_recovery(&vault_a, 0, &vrk, &recovery).unwrap();
    assert_eq!(
        slot.unwrap_recovery(&vault_b, &recovery).unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    // Slot ID tampering in encoded KeySlot fails AAD verification
    let mut encoded = slot.encode();
    encoded[0] ^= 0x01;
    let tampered_slot = KeySlot::decode(&encoded).unwrap();
    assert_eq!(
        tampered_slot
            .unwrap_recovery(&vault_a, &recovery)
            .unwrap_err(),
        CryptoError::AuthenticationFailed
    );
}

#[test]
fn s03_s04_argon2_params_enforce_owasp_minimums_and_antidos_maximums() {
    assert_eq!(
        Argon2Params::new(MIN_MEMORY_KIB - 1, MIN_ITERATIONS, MIN_PARALLELISM),
        Err(CryptoError::InvalidKdfParams)
    );
    assert_eq!(
        Argon2Params::new(MIN_MEMORY_KIB, MIN_ITERATIONS - 1, MIN_PARALLELISM),
        Err(CryptoError::InvalidKdfParams)
    );
    assert_eq!(
        Argon2Params::new(MIN_MEMORY_KIB, MIN_ITERATIONS, MIN_PARALLELISM - 1),
        Err(CryptoError::InvalidKdfParams)
    );

    // Anti-DoS upper bounds (container --memory=256m budget)
    assert_eq!(
        Argon2Params::new(MAX_MEMORY_KIB + 1, MIN_ITERATIONS, MIN_PARALLELISM),
        Err(CryptoError::InvalidKdfParams)
    );
    assert_eq!(
        Argon2Params::new(MIN_MEMORY_KIB, MAX_ITERATIONS + 1, MIN_PARALLELISM),
        Err(CryptoError::InvalidKdfParams)
    );
    assert_eq!(
        Argon2Params::new(MIN_MEMORY_KIB, MIN_ITERATIONS, MAX_PARALLELISM + 1),
        Err(CryptoError::InvalidKdfParams)
    );

    // Valid custom profile inside bounds succeeds
    let stronger = Argon2Params::new(131_072, 4, 4).unwrap();
    assert_eq!(stronger.memory_kib(), 131_072);
    assert_eq!(stronger.iterations(), 4);
    assert_eq!(stronger.parallelism(), 4);

    // Tampered encoded KeySlot with downgraded or DoS KDF params is rejected at decode time
    let vault_id = rng::generate_vault_id().unwrap();
    let vrk = VaultRootKey::generate().unwrap();
    let pw = MasterPassword::from_str_bytes("synthetic-pw");
    let slot = KeySlot::wrap_password(&vault_id, 0, &vrk, &pw, None, Argon2Params::owasp_default())
        .unwrap();

    // Downgrade memory_kib to 1024 KiB in wire bytes
    let mut downgraded = slot.encode();
    downgraded[2..6].copy_from_slice(&1024u32.to_be_bytes());
    assert_eq!(
        KeySlot::decode(&downgraded),
        Err(CryptoError::InvalidKdfParams)
    );

    // DoS memory_kib to 1 GiB in wire bytes
    let mut dos = slot.encode();
    dos[2..6].copy_from_slice(&1_048_576u32.to_be_bytes());
    assert_eq!(KeySlot::decode(&dos), Err(CryptoError::InvalidKdfParams));

    // Even valid bumped KDF params tampered in header fail AAD authentication
    let mut valid_tampered = slot.encode();
    valid_tampered[6..10].copy_from_slice(&(MIN_ITERATIONS + 1).to_be_bytes());
    let decoded_tampered = KeySlot::decode(&valid_tampered).unwrap();
    assert_eq!(
        decoded_tampered
            .unwrap_password(&vault_id, &pw, None)
            .unwrap_err(),
        CryptoError::AuthenticationFailed
    );
}

#[test]
fn s05_keyfile_mismatch_returns_opaque_authentication_failed() {
    let vault_id = rng::generate_vault_id().unwrap();
    let vrk = VaultRootKey::generate().unwrap();
    let pw = MasterPassword::from_str_bytes("synthetic-pw");
    let keyfile = KeyfileMaterial::new(vec![0x5Au8; 64]);
    let mut wrong_kf_bytes = vec![0x5Au8; 64];
    wrong_kf_bytes[31] ^= 0x01;
    let wrong_keyfile = KeyfileMaterial::new(wrong_kf_bytes);

    let slot_kf = KeySlot::wrap_password(
        &vault_id,
        0,
        &vrk,
        &pw,
        Some(&keyfile),
        Argon2Params::owasp_default(),
    )
    .unwrap();

    // Missing keyfile
    assert_eq!(
        slot_kf.unwrap_password(&vault_id, &pw, None).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    // 1-bit altered keyfile
    assert_eq!(
        slot_kf
            .unwrap_password(&vault_id, &pw, Some(&wrong_keyfile))
            .unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    // Passing a keyfile to a password-only slot fails with the same opaque error
    let slot_pw =
        KeySlot::wrap_password(&vault_id, 1, &vrk, &pw, None, Argon2Params::owasp_default())
            .unwrap();
    assert_eq!(
        slot_pw
            .unwrap_password(&vault_id, &pw, Some(&keyfile))
            .unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    // Calling unwrap_recovery on a password slot (and vice versa) returns opaque error
    let recovery = RecoveryKey::generate().unwrap();
    assert_eq!(
        slot_pw.unwrap_recovery(&vault_id, &recovery).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    let slot_rec = KeySlot::wrap_recovery(&vault_id, 2, &vrk, &recovery).unwrap();
    assert_eq!(
        slot_rec.unwrap_password(&vault_id, &pw, None).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
}

#[test]
fn s06_recovery_key_detects_typos_transpositions_and_truncation() {
    let recovery = RecoveryKey::generate().unwrap();
    let formatted = recovery.format_human();
    let text = formatted.expose_secret();

    // Flip 1 character
    let mut chars: Vec<char> = text.chars().collect();
    let first_alnum = chars.iter().position(|c| *c != '-').unwrap();
    chars[first_alnum] = if chars[first_alnum] == 'A' { 'B' } else { 'A' };
    let flipped: String = chars.into_iter().collect();
    assert_eq!(
        RecoveryKey::parse(&flipped).unwrap_err(),
        CryptoError::InvalidRecoveryKey
    );

    // Swap two adjacent different characters
    let mut swapped_chars: Vec<char> = text.chars().collect();
    let swap_idx = swapped_chars
        .windows(2)
        .position(|w| w[0] != '-' && w[1] != '-' && w[0] != w[1])
        .unwrap();
    swapped_chars.swap(swap_idx, swap_idx + 1);
    let swapped: String = swapped_chars.into_iter().collect();
    assert_eq!(
        RecoveryKey::parse(&swapped).unwrap_err(),
        CryptoError::InvalidRecoveryKey
    );

    // Truncated & oversized inputs
    assert_eq!(
        RecoveryKey::parse(&text[..text.len() - 1]).unwrap_err(),
        CryptoError::InvalidRecoveryKey
    );
    assert_eq!(
        RecoveryKey::parse(&format!("{text}A")).unwrap_err(),
        CryptoError::InvalidRecoveryKey
    );

    // Non-canonical trailing padding bits (last Crockford char has low 2 bits non-zero)
    let mut non_canonical: Vec<char> = text.chars().collect();
    if let Some(last) = non_canonical.last_mut() {
        *last = '1'; // value 1 has LSB=1 (non-zero trailing padding bit)
    }
    let bad_pad: String = non_canonical.into_iter().collect();
    assert_eq!(
        RecoveryKey::parse(&bad_pad).unwrap_err(),
        CryptoError::InvalidRecoveryKey
    );

    // Forbidden confusable characters in Crockford Base32 ('I', 'L', 'O', 'U')
    for forbidden in ['I', 'L', 'O', 'U'] {
        let with_ambiguous = format!("{forbidden}{}", &text[1..]);
        assert_eq!(
            RecoveryKey::parse(&with_ambiguous).unwrap_err(),
            CryptoError::InvalidRecoveryKey
        );
    }
}

#[test]
fn s07_aead_seal_produces_unique_nonces_and_ciphertexts() {
    let key = SecretKey::new(rng::random_array().unwrap());
    let mut nonces = HashSet::with_capacity(1_000);
    let mut ciphertexts = HashSet::with_capacity(1_000);

    for _ in 0..1_000 {
        let sealed = aead::seal(&key, b"aad", b"same-plaintext").unwrap();
        assert!(nonces.insert(*sealed.nonce()));
        assert!(ciphertexts.insert(sealed.ciphertext().to_vec()));
    }
}

#[test]
fn s08_secret_types_redact_debug_and_never_leak_material() {
    let sentinel = b"SYNTHETIC-CANARY-SECRET-VALUE-99";
    let key = SecretKey::new(*sentinel);
    let bytes = SecretBytes::from_slice(sentinel);
    let vrk = VaultRootKey::from_bytes(*sentinel);
    let dek = DataEncryptionKey::from_bytes(*sentinel);
    let pw = MasterPassword::from_str_bytes("SYNTHETIC-CANARY-PASSWORD");
    let kf = KeyfileMaterial::new(sentinel.to_vec());
    let rec = RecoveryKey::from_bytes(*sentinel);

    let debug_outputs = [
        format!("{key:?}"),
        format!("{bytes:?}"),
        format!("{vrk:?}"),
        format!("{dek:?}"),
        format!("{pw:?}"),
        format!("{kf:?}"),
        format!("{rec:?}"),
    ];

    for dbg in &debug_outputs {
        assert!(dbg.contains("[REDACTED]"), "missing redaction in: {dbg}");
        assert!(!dbg.contains("SYNTHETIC"));
        assert!(!dbg.contains("CANARY"));
        assert!(!dbg.contains("53594e54"));
    }

    assert_eq!(
        format!("{}", CryptoError::AuthenticationFailed),
        "cryptographic authentication failed"
    );
    for err in [
        CryptoError::AuthenticationFailed,
        CryptoError::InvalidKdfParams,
        CryptoError::InvalidKeyLength,
        CryptoError::InvalidRecoveryKey,
        CryptoError::InvalidEncoding,
        CryptoError::RngFailure,
    ] {
        assert!(!format!("{err}").is_empty());
    }
    assert_eq!(
        MasterPassword::new(b"synthetic-owned".to_vec()).as_bytes(),
        b"synthetic-owned"
    );
    assert_eq!(
        SecretKey::from_slice(&[0u8; KEY_LEN - 1]).unwrap_err(),
        CryptoError::InvalidKeyLength
    );
    assert!(SecretKey::from_slice(sentinel).unwrap().ct_eq(&key));
    assert!(bytes.ct_eq(&SecretBytes::from_slice(sentinel)));
    assert_eq!(bytes.len(), KEY_LEN);
    assert!(!bytes.is_empty());
    assert!(dek.ct_eq(&DataEncryptionKey::from_bytes(*sentinel)));
    assert_eq!(dek.as_bytes(), sentinel);
    assert!(DataEncryptionKey::generate().is_ok());
    let mut random_buf = [0u8; 32];
    rng::fill_random(&mut random_buf).unwrap();
    assert_ne!(random_buf, [0u8; 32]);
    assert_eq!(rng::generate_salt().unwrap().len(), SALT_LEN);
}

#[test]
fn s09_truncated_unknown_or_trailing_garbage_rejected_without_panic() {
    // SealedBox shorter than NONCE_LEN + TAG_LEN
    assert_eq!(
        SealedBox::from_bytes(&[0u8; MIN_SEALED_LEN - 1]),
        Err(CryptoError::InvalidEncoding)
    );

    // KeySlot empty / short / unknown kind / trailing bytes
    assert_eq!(KeySlot::decode(&[]), Err(CryptoError::InvalidEncoding));
    assert_eq!(
        KeySlot::decode(&[0u8; 10]),
        Err(CryptoError::InvalidEncoding)
    );

    let mut unknown_kind = vec![0u8; RECOVERY_SLOT_ENCODED_LEN];
    unknown_kind[1] = 99;
    assert_eq!(
        KeySlot::decode(&unknown_kind),
        Err(CryptoError::InvalidEncoding)
    );

    let vault_id = rng::generate_vault_id().unwrap();
    let vrk = VaultRootKey::generate().unwrap();
    let rec = RecoveryKey::generate().unwrap();
    let mut with_trailing = KeySlot::wrap_recovery(&vault_id, 0, &vrk, &rec)
        .unwrap()
        .encode();
    with_trailing.push(0x00);
    assert_eq!(
        KeySlot::decode(&with_trailing),
        Err(CryptoError::InvalidEncoding)
    );
}

// ---------------------------------------------------------------------------
// Property-based tests (proptest): T04, T08, T10, T11
// ---------------------------------------------------------------------------

proptest! {
    #[test]
    fn prop_aead_round_trip(
        key_bytes in any::<[u8; KEY_LEN]>(),
        aad in proptest::collection::vec(any::<u8>(), 0..128),
        plaintext in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let key = SecretKey::new(key_bytes);
        let sealed = aead::seal(&key, &aad, &plaintext).unwrap();
        let opened = aead::open(&key, &aad, &sealed).unwrap();
        prop_assert_eq!(opened.as_bytes(), plaintext.as_slice());
    }

    #[test]
    fn prop_recovery_key_format_parse_round_trip(raw in any::<[u8; KEY_LEN]>()) {
        let key = RecoveryKey::from_bytes(raw);
        let formatted = key.format_human();
        let parsed = RecoveryKey::parse(formatted.expose_secret()).unwrap();
        prop_assert!(parsed.ct_eq(&key));
    }

    #[test]
    fn prop_recovery_keyslot_encode_decode_round_trip(
        vault_id in any::<[u8; VAULT_ID_LEN]>(),
        slot_id in any::<u8>(),
        vrk_bytes in any::<[u8; KEY_LEN]>(),
        rec_bytes in any::<[u8; KEY_LEN]>(),
    ) {
        let vrk = VaultRootKey::from_bytes(vrk_bytes);
        let rec = RecoveryKey::from_bytes(rec_bytes);
        let slot = KeySlot::wrap_recovery(&vault_id, slot_id, &vrk, &rec).unwrap();
        let decoded = KeySlot::decode(&slot.encode()).unwrap();
        prop_assert_eq!(&decoded, &slot);
        let recovered = decoded.unwrap_recovery(&vault_id, &rec).unwrap();
        prop_assert!(recovered.ct_eq(&vrk));
    }

    #[test]
    fn prop_constant_time_eq_matches_standard_equality(
        a in proptest::collection::vec(any::<u8>(), 0..128),
        b in proptest::collection::vec(any::<u8>(), 0..128),
    ) {
        prop_assert_eq!(constant_time_eq(&a, &b), a == b);
    }

    #[test]
    fn prop_keyslot_decode_never_panics_on_arbitrary_bytes(
        bytes in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        if let Ok(slot) = KeySlot::decode(&bytes) {
            prop_assert_eq!(slot.encode(), bytes);
        }
    }

    #[test]
    fn prop_random_salt_is_fixed_length(
        salt in any::<[u8; SALT_LEN]>(),
    ) {
        let rec = [0x42u8; KEY_LEN];
        let k1 = kdf::derive_slot_kek_recovery(&rec, &salt).unwrap();
        let k2 = kdf::derive_slot_kek_recovery(&rec, &salt).unwrap();
        prop_assert!(k1.ct_eq(&k2));
    }
}
