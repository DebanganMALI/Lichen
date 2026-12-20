//! Node identity.
//!
//! ML-KEM establishes a shared secret but says nothing about who holds the
//! other end of it. A pre-shared key supplies that missing half: it is mixed
//! into key derivation as the HKDF salt, so a party without it derives a
//! different session key and every container it sends fails to open.

use rand_core::CryptoRng;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::PSK_LEN;

/// A secret shared by two nodes before they ever talk, provisioned out of band.
///
/// Zeroized on drop. Treat it as you would a private key: a node that leaks its
/// PSK offers an attacker every session it will ever have with that peer.
pub struct Psk(Zeroizing<[u8; PSK_LEN]>);

impl Psk {
    pub fn new(bytes: [u8; PSK_LEN]) -> Self {
        Psk(Zeroizing::new(bytes))
    }

    /// Draw a fresh key from the system generator. Provisioning only.
    pub fn generate<R: CryptoRng>(rng: &mut R) -> Self {
        let mut bytes = Zeroizing::new([0u8; PSK_LEN]);
        rng.fill_bytes(bytes.as_mut());
        Psk(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; PSK_LEN] {
        &self.0
    }

    /// The raw key bytes.
    ///
    /// Named to be conspicuous. Provisioning has to print a key once; nothing
    /// else has any business calling this, and a grep for `expose` should
    /// return a very short list.
    pub fn expose(&self) -> &[u8; PSK_LEN] {
        &self.0
    }

    pub fn ct_eq(&self, other: &Psk) -> Choice {
        self.0.as_ref().ct_eq(other.0.as_ref())
    }
}

/// Parse 64 hex characters into a key, at compile time.
///
/// For firmware that takes its key from the build environment:
///
/// ```ignore
/// const KEY: [u8; PSK_LEN] = psk_from_hex(env!("LICHEN_PSK"));
/// ```
///
/// Panics during compilation on anything that is not exactly 64 hex digits,
/// which is the point: a malformed key must stop the build, not produce a
/// board that runs and cannot talk to its pair.
pub const fn psk_from_hex(s: &str) -> [u8; PSK_LEN] {
    let b = s.as_bytes();
    assert!(
        b.len() == PSK_LEN * 2,
        "LICHEN_PSK must be 64 hex characters"
    );

    let mut out = [0u8; PSK_LEN];
    let mut i = 0;
    while i < PSK_LEN {
        out[i] = nibble(b[i * 2]) << 4 | nibble(b[i * 2 + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("LICHEN_PSK must be hex"),
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::test_rng::OsRng;

    fn heapless_hex(bytes: &[u8; PSK_LEN]) -> std::string::String {
        use std::fmt::Write;
        let mut s = std::string::String::new();
        for b in bytes {
            write!(s, "{b:02x}").expect("writing to a String cannot fail");
        }
        s
    }

    #[test]
    fn a_generated_key_matches_itself_and_not_another() {
        let mut rng = OsRng;
        let a = Psk::generate(&mut rng);
        let b = Psk::generate(&mut rng);

        assert!(bool::from(a.ct_eq(&Psk::new(*a.as_bytes()))));
        assert!(!bool::from(a.ct_eq(&b)));
    }

    #[test]
    fn hex_round_trips() {
        let mut rng = OsRng;
        let key = Psk::generate(&mut rng);

        let mut s = heapless_hex(key.expose());
        let parsed = psk_from_hex(&s);
        assert_eq!(&parsed, key.expose());

        // Upper case is accepted too.
        s.make_ascii_uppercase();
        assert_eq!(&psk_from_hex(&s), key.expose());
    }

    #[test]
    fn a_known_vector_parses() {
        let key = psk_from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let mut expected = [0u8; PSK_LEN];
        let mut i = 0;
        while i < PSK_LEN {
            expected[i] = i as u8;
            i += 1;
        }
        assert_eq!(key, expected);
    }

    #[test]
    fn generate_does_not_return_a_constant() {
        let mut rng = OsRng;
        let a = Psk::generate(&mut rng);
        assert_ne!(a.as_bytes(), &[0u8; PSK_LEN]);
    }
}
