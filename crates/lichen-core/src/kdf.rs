//! Session key derivation from an ML-KEM shared secret.

use hkdf::Hkdf;
use sha2::Sha256;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::{SharedSecret, AES_KEY_LEN};

/// Binds a derived key to this protocol and version.
const HKDF_INFO: &[u8] = b"lichen/v1 aes-256-gcm file key";

/// AES-256 key derived from a shared secret. Zeroized on drop.
pub struct SessionKey(pub(crate) Zeroizing<[u8; AES_KEY_LEN]>);

impl SessionKey {
    pub fn derive(ss: &SharedSecret) -> Self {
        let hk = Hkdf::<Sha256>::new(None, ss.as_bytes());
        let mut okm = Zeroizing::new([0u8; AES_KEY_LEN]);
        hk.expand(HKDF_INFO, okm.as_mut())
            .expect("AES_KEY_LEN is a valid HKDF-SHA256 output length");
        SessionKey(okm)
    }

    pub fn ct_eq(&self, other: &SessionKey) -> Choice {
        self.0.as_ref().ct_eq(other.0.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{respond, test_rng::OsRng, Initiator};

    #[test]
    fn both_parties_derive_the_same_key() {
        let mut rng = OsRng;
        let (initiator, ek) = Initiator::new(&mut rng);
        let (ct, ss_responder) = respond(&mut rng, &ek).unwrap();
        let ss_initiator = initiator.decapsulate(&ct);

        assert!(bool::from(ss_initiator.ct_eq(&ss_responder)));
        assert!(bool::from(
            SessionKey::derive(&ss_initiator).ct_eq(&SessionKey::derive(&ss_responder))
        ));
    }

    #[test]
    fn corrupt_ciphertext_yields_a_different_key_without_erroring() {
        let mut rng = OsRng;
        let (initiator, ek) = Initiator::new(&mut rng);
        let (mut ct, ss_responder) = respond(&mut rng, &ek).unwrap();

        ct[42] ^= 0x01;
        let ss_initiator = initiator.decapsulate(&ct);

        assert!(!bool::from(ss_initiator.ct_eq(&ss_responder)));
    }

    #[test]
    fn rejects_a_malformed_encapsulation_key() {
        let mut rng = OsRng;
        let ek = [0xffu8; crate::KEM_EK_LEN];
        assert!(respond(&mut rng, &ek).is_err());
    }
}
