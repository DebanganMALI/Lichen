//! Timing leakage tests for Lichen, using the dudect method
//! (Reparaz, Balasch, Verbauwhede, DATE 2017).
//!
//!     cargo run --release -p lichen-ct
//!     cargo run --release -p lichen-ct -- --continuous decapsulation
//!
//! Each test runs an operation over two input classes and applies Welch's t-test
//! to the two timing distributions. If run time depends on the data, the
//! distributions separate and |t| grows without bound.
//!
//!   |t| < 5  over millions of samples   no leakage detected
//!   |t| > 10                            definite leakage
//!
//! The `(5/tau)^2` column is dudect's estimate of how many samples are still
//! needed for a confident verdict. A short run is suggestive; quote only a long one.
//!
//! WHY THIS EXISTS
//! KyberSlash (CHES 2025) exploited a secret-dependent division inside Kyber's
//! poly_tomsg and poly_compress. On a Cortex-M4, an MCU in the same class as the
//! ESP32-S3, full secret keys were recovered in minutes. A leaky division does
//! not announce itself; only a test like this finds one.
//!
//! WHAT THIS DOES NOT COVER
//! Timing on the host CPU only. It says nothing about power or electromagnetic
//! leakage, and host timing is not ESP32-S3 timing. Power analysis needs
//! instrumented hardware.

use dudect_bencher::{ctbench_main, rand::Rng, BenchRng, Class, CtRunner};
use lichen_core::{
    container_len, digest, digests_match, respond, seal, Initiator, Psk, SessionKey, Transcript,
    HEADER_LEN, KEM_CT_LEN, KEM_EK_LEN, NONCE_LEN, TAG_LEN,
};

/// Drives the KEM from dudect's deterministic generator so runs are reproducible.
struct Adapter<'a>(&'a mut BenchRng);

impl rand_core::TryRng for Adapter<'_> {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.0.fill_bytes(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.0.fill_bytes(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill_bytes(dst);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for Adapter<'_> {}

const SAMPLES: usize = 2_000;

fn keypair(rng: &mut BenchRng) -> (Initiator, [u8; KEM_EK_LEN]) {
    let mut a = Adapter(rng);
    Initiator::new(&mut a)
}

/// Does ML-KEM decapsulation time depend on the ciphertext?
///
/// Under implicit rejection a malformed ciphertext must follow the same code path
/// as a valid one. If it does not, an attacker learns whether their guess decoded.
fn decapsulation(runner: &mut CtRunner, rng: &mut BenchRng) {
    let (initiator, ek) = keypair(rng);
    let fixed = {
        let mut a = Adapter(rng);
        respond(&mut a, &ek).expect("valid ek").0
    };

    let mut inputs: Vec<([u8; KEM_CT_LEN], Class)> = Vec::with_capacity(SAMPLES * 2);
    for _ in 0..SAMPLES {
        inputs.push((fixed, Class::Left));
        let mut random = [0u8; KEM_CT_LEN];
        rng.fill_bytes(&mut random);
        inputs.push((random, Class::Right));
    }

    for (ct, class) in inputs {
        runner.run_one(class, || {
            core::hint::black_box(initiator.decapsulate(&ct));
        });
    }
}

/// Does GCM tag verification time depend on how much of the tag is correct?
///
/// A byte-by-byte comparison would return early on the first wrong byte, letting
/// an attacker forge a tag one byte at a time.
fn tag_verification(runner: &mut CtRunner, rng: &mut BenchRng) {
    let (initiator, ek) = keypair(rng);
    let ct = {
        let mut a = Adapter(rng);
        respond(&mut a, &ek).expect("valid ek").0
    };
    let psk = Psk::generate(&mut Adapter(rng));
    let key = SessionKey::derive(
        &psk,
        &initiator.decapsulate(&ct),
        &Transcript::new(&ek, &ct),
    );

    let plaintext = [0x41u8; 256];
    let mut good = vec![0u8; container_len(plaintext.len())];
    let n = seal(&key, &[0u8; NONCE_LEN], &plaintext, &mut good).expect("seal");
    good.truncate(n);

    let tag_at = n - TAG_LEN;
    let mut inputs: Vec<(Vec<u8>, Class)> = Vec::with_capacity(SAMPLES * 2);
    for _ in 0..SAMPLES {
        let mut first = good.clone();
        first[tag_at] ^= 0xff;
        inputs.push((first, Class::Left));

        let mut last = good.clone();
        last[n - 1] ^= 0xff;
        inputs.push((last, Class::Right));
    }

    for (container, class) in inputs {
        runner.run_one(class, || {
            let mut out = [0u8; 256];
            core::hint::black_box(lichen_core::open(&key, &container, &mut out)).ok();
        });
    }
}

/// Does digest comparison time depend on where the first difference falls?
fn digest_comparison(runner: &mut CtRunner, rng: &mut BenchRng) {
    let reference = digest(b"lichen");

    let mut inputs = Vec::with_capacity(SAMPLES * 2);
    for _ in 0..SAMPLES {
        let mut early = reference;
        early[0] ^= 0x01;
        inputs.push((early, Class::Left));

        let mut late = reference;
        late[31] ^= 0x01;
        inputs.push((late, Class::Right));
    }
    let _ = rng;

    for (candidate, class) in inputs {
        runner.run_one(class, || {
            core::hint::black_box(digests_match(&reference, &candidate));
        });
    }
}

/// Does sealing time depend on the plaintext contents? It must not.
fn sealing(runner: &mut CtRunner, rng: &mut BenchRng) {
    let (initiator, ek) = keypair(rng);
    let ct = {
        let mut a = Adapter(rng);
        respond(&mut a, &ek).expect("valid ek").0
    };
    let psk = Psk::generate(&mut Adapter(rng));
    let key = SessionKey::derive(
        &psk,
        &initiator.decapsulate(&ct),
        &Transcript::new(&ek, &ct),
    );

    let zeros = [0u8; 512];
    let mut random = [0u8; 512];
    rng.fill_bytes(&mut random);

    for i in 0..SAMPLES * 2 {
        let (data, class) = if i % 2 == 0 {
            (&zeros, Class::Left)
        } else {
            (&random, Class::Right)
        };
        runner.run_one(class, || {
            let mut out = [0u8; HEADER_LEN + 512 + TAG_LEN];
            core::hint::black_box(seal(&key, &[1u8; NONCE_LEN], data, &mut out)).ok();
        });
    }
}

ctbench_main!(decapsulation, tag_verification, digest_comparison, sealing);
