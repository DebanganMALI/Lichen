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

    pub fn ct_eq(&self, other: &Psk) -> Choice {
        self.0.as_ref().ct_eq(other.0.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::OsRng;

    #[test]
    fn a_generated_key_matches_itself_and_not_another() {
        let mut rng = OsRng;
        let a = Psk::generate(&mut rng);
        let b = Psk::generate(&mut rng);

        assert!(bool::from(a.ct_eq(&Psk::new(*a.as_bytes()))));
        assert!(!bool::from(a.ct_eq(&b)));
    }

    #[test]
    fn generate_does_not_return_a_constant() {
        let mut rng = OsRng;
        let a = Psk::generate(&mut rng);
        assert_ne!(a.as_bytes(), &[0u8; PSK_LEN]);
    }
}
