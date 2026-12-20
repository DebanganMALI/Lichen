//! Sizes fixed by FIPS 203 (ML-KEM-512) and the Lichen container format.

/// ML-KEM-512 encapsulation key, FIPS 203 Table 3.
pub const KEM_EK_LEN: usize = 800;
/// ML-KEM-512 decapsulation key seed.
pub const KEM_DK_SEED_LEN: usize = 64;
/// ML-KEM-512 ciphertext, FIPS 203 Table 3.
pub const KEM_CT_LEN: usize = 768;
/// Shared secret produced by encapsulation and decapsulation.
pub const SHARED_SECRET_LEN: usize = 32;

pub const AES_KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const DIGEST_LEN: usize = 32;
/// Pre-shared node identity key.
pub const PSK_LEN: usize = 32;

pub const MAGIC: [u8; 4] = *b"LCN1";
pub const VERSION: u8 = 1;

/// magic(4) + version(1) + nonce(12) + payload length(4)
pub const HEADER_LEN: usize = 4 + 1 + NONCE_LEN + 4;

/// Total container size for a payload of `n` bytes.
pub const fn container_len(n: usize) -> usize {
    HEADER_LEN + n + TAG_LEN
}
