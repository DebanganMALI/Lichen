//! The two session roles, as state machines driven by the transport.
//!
//! The initiator generates the keypair, sends it, waits for a ciphertext, and
//! then seals payloads. The responder encapsulates once and opens whatever
//! arrives. Neither type touches the radio; the caller moves the bytes.

use rand_core::CryptoRng;

use crate::{
    open, respond, seal, Direction, Error, Initiator, NonceSequence, Result, SessionKey,
    KEM_CT_LEN, KEM_EK_LEN, PREFIX_LEN,
};

pub struct InitiatorSession {
    kem: Initiator,
    key: Option<SessionKey>,
    nonces: NonceSequence,
}

impl InitiatorSession {
    /// Generate a keypair and the nonce prefix for this session.
    pub fn start<R: CryptoRng>(rng: &mut R) -> (Self, [u8; KEM_EK_LEN]) {
        let (kem, ek) = Initiator::new(rng);
        let mut prefix = [0u8; PREFIX_LEN];
        rng.fill_bytes(&mut prefix);
        let session = InitiatorSession {
            kem,
            key: None,
            nonces: NonceSequence::new(Direction::InitiatorToResponder, prefix),
        };
        (session, ek)
    }

    /// Absorb the responder's ciphertext and derive the session key.
    pub fn accept_ciphertext(&mut self, ct: &[u8; KEM_CT_LEN]) {
        self.key = Some(SessionKey::derive(&self.kem.decapsulate(ct)));
    }

    pub fn is_ready(&self) -> bool {
        self.key.is_some()
    }

    pub fn messages_sealed(&self) -> u64 {
        self.nonces.counter()
    }

    /// Seal one payload under a fresh nonce.
    pub fn seal_next(&mut self, plaintext: &[u8], out: &mut [u8]) -> Result<usize> {
        let key = self.key.as_ref().ok_or(Error::NotReady)?;
        let nonce = self.nonces.advance()?;
        seal(key, &nonce, plaintext, out)
    }
}

pub struct ResponderSession {
    key: SessionKey,
}

impl ResponderSession {
    /// Encapsulate against the initiator's key, returning the ciphertext to send back.
    pub fn accept<R: CryptoRng>(
        rng: &mut R,
        ek: &[u8; KEM_EK_LEN],
    ) -> Result<(Self, [u8; KEM_CT_LEN])> {
        let (ct, ss) = respond(rng, ek)?;
        Ok((
            ResponderSession {
                key: SessionKey::derive(&ss),
            },
            ct,
        ))
    }

    pub fn open_into(&self, container: &[u8], out: &mut [u8]) -> Result<usize> {
        open(&self.key, container, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{container_len, digest, digests_match, test_rng::OsRng};
    extern crate std;
    use std::vec;
    use std::vec::Vec;

    fn handshake() -> (InitiatorSession, ResponderSession) {
        let mut rng = OsRng;
        let (mut a, ek) = InitiatorSession::start(&mut rng);
        let (b, ct) = ResponderSession::accept(&mut rng, &ek).unwrap();
        a.accept_ciphertext(&ct);
        (a, b)
    }

    fn send(a: &mut InitiatorSession, msg: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; container_len(msg.len())];
        let n = a.seal_next(msg, &mut buf).unwrap();
        buf.truncate(n);
        buf
    }

    #[test]
    fn a_full_session_recovers_the_file_byte_for_byte() {
        let (mut a, b) = handshake();
        let file = b"Lichen: post-quantum secure file transfer.\n";

        let container = send(&mut a, file);
        let mut out = vec![0u8; file.len()];
        let n = b.open_into(&container, &mut out).unwrap();

        assert_eq!(&out[..n], file);
        assert!(digests_match(&digest(file), &digest(&out[..n])));
    }

    #[test]
    fn sealing_before_the_handshake_completes_is_refused() {
        let mut rng = OsRng;
        let (mut a, _ek) = InitiatorSession::start(&mut rng);
        assert!(!a.is_ready());

        let mut buf = [0u8; 128];
        assert_eq!(a.seal_next(b"too early", &mut buf), Err(Error::NotReady));
    }

    #[test]
    fn successive_messages_use_fresh_nonces() {
        let (mut a, b) = handshake();
        assert_eq!(a.messages_sealed(), 0);

        let first = send(&mut a, b"one");
        let second = send(&mut a, b"one");
        assert_eq!(a.messages_sealed(), 2);

        // Identical plaintext, different nonce, so the containers must differ.
        assert_ne!(first, second);

        let mut out = [0u8; 3];
        assert_eq!(b.open_into(&first, &mut out).unwrap(), 3);
        assert_eq!(b.open_into(&second, &mut out).unwrap(), 3);
    }

    #[test]
    fn a_container_from_another_session_is_rejected() {
        let (mut a, _) = handshake();
        let (_, other_b) = handshake();

        let container = send(&mut a, b"for the first responder only");
        let mut out = vec![0u8; 64];
        assert_eq!(
            other_b.open_into(&container, &mut out),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn a_tampered_handshake_ciphertext_surfaces_at_the_tag() {
        let mut rng = OsRng;
        let (mut a, ek) = InitiatorSession::start(&mut rng);
        let (b, mut ct) = ResponderSession::accept(&mut rng, &ek).unwrap();

        ct[100] ^= 0x01;
        a.accept_ciphertext(&ct);
        assert!(a.is_ready());

        let container = send(&mut a, b"payload under a mismatched key");
        let mut out = vec![0u8; 64];
        assert_eq!(
            b.open_into(&container, &mut out),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn a_malformed_encapsulation_key_is_refused() {
        let mut rng = OsRng;
        assert!(ResponderSession::accept(&mut rng, &[0xff; KEM_EK_LEN]).is_err());
    }
}
