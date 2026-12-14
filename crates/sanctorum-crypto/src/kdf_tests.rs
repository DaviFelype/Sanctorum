use argon2::{AssociatedData, ParamsBuilder};

use super::*;

/// T01: RFC 9106 Section 5.3 official Argon2id v0x13 test vector.
///
/// Uses low-level `argon2` with `m=32 KiB, t=3, p=4` strictly inside `#[cfg(test)]`
/// so production code can never construct sub-OWASP parameters.
pub(crate) fn argon2id_rfc9106_raw(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<[u8; 32], CryptoError> {
    let associated = AssociatedData::new(ad).map_err(|_| CryptoError::InvalidKdfParams)?;
    let params = ParamsBuilder::new()
        .m_cost(memory_kib)
        .t_cost(iterations)
        .p_cost(parallelism)
        .data(associated)
        .output_len(32)
        .build()
        .map_err(|_| CryptoError::InvalidKdfParams)?;

    let ctx = Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params)
        .map_err(|_| CryptoError::InvalidKdfParams)?;
    let mut out = [0u8; 32];
    ctx.hash_password_into(password, salt, &mut out)
        .map_err(|_| CryptoError::InvalidKdfParams)?;
    Ok(out)
}

#[test]
fn t01_argon2id_matches_rfc_9106_section_5_3_vector() {
    let password = [0x01u8; 32];
    let salt = [0x02u8; 16];
    let secret = [0x03u8; 8];
    let ad = [0x04u8; 12];
    let expected: [u8; 32] = [
        0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b, 0x53,
        0xc9, 0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9, 0x6b, 0x01,
        0xe6, 0x59,
    ];

    let out = argon2id_rfc9106_raw(&password, &salt, &secret, &ad, 32, 3, 4).unwrap();
    assert_eq!(out, expected);
}
