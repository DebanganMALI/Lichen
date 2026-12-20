//! Session key derivation from an ML-KEM shared secret, a pre-shared key and
//! the handshake transcript.

use hkdf::Hkdf;
use sha2::Sha256;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::{
    Hasher, Psk, SharedSecret, AES_KEY_LEN, DIGEST_LEN, KEM_CT_LEN, KEM_EK_LEN, MAGIC, VERSION,
};

/// Binds a derived key to this protocol and version.
const HKDF_INFO: &[u8] = b"lichen/v1 aes-256-gcm file key";

const INFO_LEN: usize = HKDF_INFO.len() + DIGEST_LEN;

/// A hash over everything the two parties exchanged during the handshake.
///
/// Folding this into key derivation means the session key depends on the exact
/// bytes that crossed the link. An attacker who alters, replays or splices any
/// handshake message changes the transcript, so both ends derive different
/// keys and nothing he relays afterwards will open.
pub struct Transcript([u8; DIGEST_LEN]);

impl Transcript {
    pub fn new(ek: &[u8; KEM_EK_LEN], ct: &[u8; KEM_CT_LEN]) -> Self {
        let mut h = Hasher::new();
        h.update(&MAGIC);
        h.update(&[VERSION]);
        h.update(ek);
        h.update(ct);
        Transcript(h.finish())
    }

    pub fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
        &self.0
    }
}

/// AES-256 key derived from a shared secret. Zeroized on drop.
pub struct SessionKey(pub(crate) Zeroizing<[u8; AES_KEY_LEN]>);

impl SessionKey {
    /// Derive the file key.
    ///
    /// The PSK is the HKDF salt and the ML-KEM shared secret is the input key
    /// material, so the result depends on both: an eavesdropper who later
    /// breaks the KEM still needs the PSK, and an attacker holding the PSK
    /// still needs the KEM secret.
    pub fn derive(psk: &Psk, ss: &SharedSecret, transcript: &Transcript) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(psk.as_bytes()), ss.as_bytes());

        let mut info = [0u8; INFO_LEN];
        info[..HKDF_INFO.len()].copy_from_slice(HKDF_INFO);
        info[HKDF_INFO.len()..].copy_from_slice(transcript.as_bytes());

        let mut okm = Zeroizing::new([0u8; AES_KEY_LEN]);
        hk.expand(&info, okm.as_mut())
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

    struct Handshake {
        ek: [u8; KEM_EK_LEN],
        ct: [u8; KEM_CT_LEN],
        initiator: SharedSecret,
        responder: SharedSecret,
    }

    fn handshake() -> Handshake {
        let mut rng = OsRng;
        let (initiator, ek) = Initiator::new(&mut rng);
        let (ct, responder) = respond(&mut rng, &ek).unwrap();
        let initiator = initiator.decapsulate(&ct);
        Handshake {
            ek,
            ct,
            initiator,
            responder,
        }
    }

    #[test]
    fn both_parties_derive_the_same_key() {
        let mut rng = OsRng;
        let psk = Psk::generate(&mut rng);
        let h = handshake();
        let t = Transcript::new(&h.ek, &h.ct);

        assert!(bool::from(h.initiator.ct_eq(&h.responder)));
        assert!(bool::from(
            SessionKey::derive(&psk, &h.initiator, &t).ct_eq(&SessionKey::derive(
                &psk,
                &h.responder,
                &t
            ))
        ));
    }

    #[test]
    fn a_different_psk_yields_a_different_key() {
        let mut rng = OsRng;
        let h = handshake();
        let t = Transcript::new(&h.ek, &h.ct);

        let ours = SessionKey::derive(&Psk::generate(&mut rng), &h.initiator, &t);
        let theirs = SessionKey::derive(&Psk::generate(&mut rng), &h.responder, &t);

        assert!(!bool::from(ours.ct_eq(&theirs)));
    }

    #[test]
    fn a_tampered_transcript_yields_a_different_key() {
        let mut rng = OsRng;
        let psk = Psk::generate(&mut rng);
        let h = handshake();

        let honest = Transcript::new(&h.ek, &h.ct);
        let mut forged_ek = h.ek;
        forged_ek[0] ^= 0x01;
        let forged = Transcript::new(&forged_ek, &h.ct);

        assert!(!bool::from(
            SessionKey::derive(&psk, &h.initiator, &honest).ct_eq(&SessionKey::derive(
                &psk,
                &h.initiator,
                &forged
            ))
        ));
    }

    #[test]
    fn the_transcript_covers_the_ciphertext_as_well_as_the_key() {
        let h = handshake();
        let mut other_ct = h.ct;
        other_ct[0] ^= 0x01;

        assert_ne!(
            Transcript::new(&h.ek, &h.ct).as_bytes(),
            Transcript::new(&h.ek, &other_ct).as_bytes()
        );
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
