//! SHA-256 helpers used to prove a recovered file matches its source.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::DIGEST_LEN;

/// Incremental hasher, so a large file can be digested without buffering it whole.
pub struct Hasher(Sha256);

impl Hasher {
    pub fn new() -> Self {
        Hasher(Sha256::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finish(self) -> [u8; DIGEST_LEN] {
        self.0.finalize().into()
    }
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

pub fn digest(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut h = Hasher::new();
    h.update(data);
    h.finish()
}

/// Constant-time digest comparison.
///
/// A byte-by-byte `==` would reveal, through timing, how many leading bytes an
/// attacker had guessed correctly, letting them build a matching digest one byte
/// at a time.
pub fn digests_match(a: &[u8; DIGEST_LEN], b: &[u8; DIGEST_LEN]) -> bool {
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;

    /// NIST FIPS 180-4 sample: SHA-256 of "abc".
    const ABC: [u8; DIGEST_LEN] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];

    #[test]
    fn matches_the_fips_180_4_vector() {
        assert_eq!(digest(b"abc"), ABC);
    }

    #[test]
    fn incremental_equals_one_shot() {
        let mut h = Hasher::new();
        h.update(b"a");
        h.update(b"b");
        h.update(b"c");
        assert_eq!(h.finish(), ABC);
    }

    #[test]
    fn empty_input_is_the_empty_digest() {
        let expected: [u8; DIGEST_LEN] = [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
            0x78, 0x52, 0xb8, 0x55,
        ];
        assert_eq!(digest(b""), expected);
    }

    #[test]
    fn comparison_detects_a_single_bit_difference() {
        let a = digest(b"abc");
        let mut b = a;
        assert!(digests_match(&a, &b));
        b[31] ^= 0x01;
        assert!(!digests_match(&a, &b));
        let mut c = a;
        c[0] ^= 0x80;
        assert!(!digests_match(&a, &c));
    }
}
