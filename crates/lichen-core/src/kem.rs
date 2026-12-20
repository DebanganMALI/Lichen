//! ML-KEM-512 key establishment (FIPS 203).
//!
//! The initiator generates the keypair and later decapsulates; the responder
//! encapsulates against the received public key. Both ends end up holding the
//! same 32-byte shared secret.

use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem},
    Ciphertext, EncapsulationKey512, KeyExport, MlKem512, TryKeyInit,
};
use rand_core::CryptoRng;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::{Error, Result, KEM_CT_LEN, KEM_EK_LEN, SHARED_SECRET_LEN};

/// Output of encapsulation or decapsulation. Zeroized on drop.
pub struct SharedSecret(Zeroizing<[u8; SHARED_SECRET_LEN]>);

impl SharedSecret {
    fn from_slice(bytes: &[u8]) -> Self {
        let mut buf = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        buf.copy_from_slice(bytes);
        SharedSecret(buf)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; SHARED_SECRET_LEN] {
        &self.0
    }

    pub fn ct_eq(&self, other: &SharedSecret) -> Choice {
        self.0.as_ref().ct_eq(other.0.as_ref())
    }
}

/// Holds the decapsulation key. It never leaves the device.
pub struct Initiator {
    dk: ml_kem::DecapsulationKey512,
}

impl Initiator {
    /// Generate a keypair, returning the encapsulation key to transmit.
    pub fn new<R: CryptoRng>(rng: &mut R) -> (Self, [u8; KEM_EK_LEN]) {
        let (dk, ek) = MlKem512::generate_keypair_from_rng(rng);
        let mut out = [0u8; KEM_EK_LEN];
        out.copy_from_slice(ek.to_bytes().as_slice());
        (Initiator { dk }, out)
    }

    /// Recover the shared secret from a received ciphertext.
    ///
    /// FIPS 203 uses implicit rejection: a corrupted ciphertext yields a different
    /// shared secret rather than an error. Returning an error here would give an
    /// attacker a decryption-failure oracle.
    pub fn decapsulate(&self, ct: &[u8; KEM_CT_LEN]) -> SharedSecret {
        let ct = Ciphertext::<MlKem512>::from(*ct);
        SharedSecret::from_slice(self.dk.decapsulate(&ct).as_slice())
    }
}

/// Encapsulate against a received encapsulation key.
pub fn respond<R: CryptoRng>(
    rng: &mut R,
    ek_bytes: &[u8; KEM_EK_LEN],
) -> Result<([u8; KEM_CT_LEN], SharedSecret)> {
    let ek = EncapsulationKey512::new_from_slice(ek_bytes).map_err(|_| Error::InvalidKey)?;
    let (ct, ss) = ek.encapsulate_with_rng(rng);
    let mut ct_bytes = [0u8; KEM_CT_LEN];
    ct_bytes.copy_from_slice(ct.as_slice());
    Ok((ct_bytes, SharedSecret::from_slice(ss.as_slice())))
}
