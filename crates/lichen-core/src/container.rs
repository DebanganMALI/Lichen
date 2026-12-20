//! The Lichen container: an AES-256-GCM sealed payload with an authenticated header.
//!
//! Layout: magic(4) | version(1) | nonce(12) | payload length(4, LE) | ciphertext | tag(16)
//!
//! The header is passed to GCM as associated data, so the nonce and the declared
//! length are covered by the tag and cannot be altered undetected.

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce,
};
use zeroize::Zeroize;

use crate::{
    container_len, Error, Result, SessionKey, HEADER_LEN, MAGIC, NONCE_LEN, TAG_LEN, VERSION,
};

impl SessionKey {
    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new(self.0.as_ref().into())
    }
}

fn write_header(out: &mut [u8], nonce: &[u8; NONCE_LEN], payload_len: usize) {
    out[0..4].copy_from_slice(&MAGIC);
    out[4] = VERSION;
    out[5..5 + NONCE_LEN].copy_from_slice(nonce);
    out[5 + NONCE_LEN..HEADER_LEN].copy_from_slice(&(payload_len as u32).to_le_bytes());
}

/// Seal `plaintext` into `out`, returning the number of bytes written.
///
/// `nonce` must never repeat under the same key. Reusing one destroys GCM's
/// confidentiality and authenticity guarantees outright.
pub fn seal(
    key: &SessionKey,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize> {
    let total = container_len(plaintext.len());
    if out.len() < total {
        return Err(Error::BufferTooSmall);
    }

    write_header(out, nonce, plaintext.len());
    let body = HEADER_LEN..HEADER_LEN + plaintext.len();
    out[body.clone()].copy_from_slice(plaintext);

    let header: [u8; HEADER_LEN] = out[..HEADER_LEN].try_into().expect("slice is HEADER_LEN");
    let tag = key
        .cipher()
        .encrypt_in_place_detached(Nonce::from_slice(nonce), &header, &mut out[body.clone()])
        .map_err(|_| Error::BufferTooSmall)?;

    out[body.end..body.end + TAG_LEN].copy_from_slice(&tag);
    Ok(total)
}

/// Open a container into `out`, returning the plaintext length.
///
/// Any tampering, of the payload, the header, the tag, or of the ML-KEM ciphertext
/// that produced the key, surfaces here as `AuthenticationFailed`. Callers are given
/// no way to distinguish those cases.
pub fn open(key: &SessionKey, container: &[u8], out: &mut [u8]) -> Result<usize> {
    if container.len() < HEADER_LEN + TAG_LEN {
        return Err(Error::MalformedContainer);
    }
    if container[0..4] != MAGIC {
        return Err(Error::BadMagic);
    }
    if container[4] != VERSION {
        return Err(Error::BadVersion);
    }

    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&container[5..5 + NONCE_LEN]);
    let declared = u32::from_le_bytes(
        container[5 + NONCE_LEN..HEADER_LEN]
            .try_into()
            .expect("slice is 4 bytes"),
    ) as usize;

    // Bound `declared` before it is added to, so container_len cannot wrap on a
    // 32-bit target such as the ESP32.
    if declared > container.len() {
        return Err(Error::MalformedContainer);
    }
    if container.len() != container_len(declared) {
        return Err(Error::MalformedContainer);
    }
    if out.len() < declared {
        return Err(Error::BufferTooSmall);
    }

    let header: [u8; HEADER_LEN] = container[..HEADER_LEN]
        .try_into()
        .expect("slice is HEADER_LEN");
    out[..declared].copy_from_slice(&container[HEADER_LEN..HEADER_LEN + declared]);

    key.cipher()
        .decrypt_in_place_detached(
            Nonce::from_slice(&nonce),
            &header,
            &mut out[..declared],
            container[HEADER_LEN + declared..].into(),
        )
        .map_err(|_| {
            out[..declared].zeroize();
            Error::AuthenticationFailed
        })?;

    Ok(declared)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{respond, test_rng::OsRng, Initiator, Psk, Transcript};
    extern crate std;
    use std::vec;
    use std::vec::Vec;

    const MSG: &[u8] = b"the quick brown fox jumps over the lazy dog";

    fn session() -> (SessionKey, SessionKey) {
        let mut rng = OsRng;
        let (initiator, ek) = Initiator::new(&mut rng);
        let (ct, ss_b) = respond(&mut rng, &ek).unwrap();
        let ss_a = initiator.decapsulate(&ct);
        let psk = Psk::generate(&mut rng);
        let t = Transcript::new(&ek, &ct);
        (
            SessionKey::derive(&psk, &ss_a, &t),
            SessionKey::derive(&psk, &ss_b, &t),
        )
    }

    fn sealed(key: &SessionKey) -> Vec<u8> {
        let mut buf = vec![0u8; container_len(MSG.len())];
        let n = seal(key, &[7u8; NONCE_LEN], MSG, &mut buf).unwrap();
        buf.truncate(n);
        buf
    }

    #[test]
    fn round_trip_is_byte_exact() {
        let (a, b) = session();
        let c = sealed(&a);
        let mut out = vec![0u8; MSG.len()];
        let n = open(&b, &c, &mut out).unwrap();
        assert_eq!(&out[..n], MSG);
    }

    #[test]
    fn overhead_is_header_plus_tag() {
        let (a, _) = session();
        assert_eq!(sealed(&a).len(), MSG.len() + HEADER_LEN + TAG_LEN);
    }

    #[test]
    fn rejects_payload_tampering() {
        let (a, b) = session();
        let mut c = sealed(&a);
        c[HEADER_LEN] ^= 0x01;
        let mut out = vec![0u8; MSG.len()];
        assert_eq!(open(&b, &c, &mut out), Err(Error::AuthenticationFailed));
    }

    #[test]
    fn rejects_tag_tampering() {
        let (a, b) = session();
        let mut c = sealed(&a);
        let last = c.len() - 1;
        c[last] ^= 0x80;
        let mut out = vec![0u8; MSG.len()];
        assert_eq!(open(&b, &c, &mut out), Err(Error::AuthenticationFailed));
    }

    #[test]
    fn rejects_nonce_tampering() {
        let (a, b) = session();
        let mut c = sealed(&a);
        c[6] ^= 0x01;
        let mut out = vec![0u8; MSG.len()];
        assert_eq!(open(&b, &c, &mut out), Err(Error::AuthenticationFailed));
    }

    #[test]
    fn rejects_a_wrong_key() {
        let (a, _) = session();
        let (_, other) = session();
        let c = sealed(&a);
        let mut out = vec![0u8; MSG.len()];
        assert_eq!(open(&other, &c, &mut out), Err(Error::AuthenticationFailed));
    }

    #[test]
    fn rejects_bad_magic_version_and_truncation() {
        let (a, b) = session();
        let mut out = vec![0u8; MSG.len()];

        let mut c = sealed(&a);
        c[0] ^= 0xff;
        assert_eq!(open(&b, &c, &mut out), Err(Error::BadMagic));

        let mut c = sealed(&a);
        c[4] = 0xff;
        assert_eq!(open(&b, &c, &mut out), Err(Error::BadVersion));

        let c = sealed(&a);
        let short = &c[..c.len() - 4];
        assert_eq!(open(&b, short, &mut out), Err(Error::MalformedContainer));

        assert_eq!(open(&b, &c[..4], &mut out), Err(Error::MalformedContainer));
    }

    #[test]
    fn rejects_undersized_buffers() {
        let (a, b) = session();
        let mut small = [0u8; 8];
        assert_eq!(
            seal(&a, &[0u8; NONCE_LEN], MSG, &mut small),
            Err(Error::BufferTooSmall)
        );

        let c = sealed(&a);
        assert_eq!(open(&b, &c, &mut small), Err(Error::BufferTooSmall));
    }
}
