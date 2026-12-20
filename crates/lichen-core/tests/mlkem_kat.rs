//! ML-KEM-512 known-answer tests against NIST's published ACVP vectors.
//!
//! Vectors come from the NIST ACVP-Server repository, unmodified apart from
//! being filtered to ML-KEM-512 and flattened. They are the external check that
//! this build is FIPS 203 rather than merely self-consistent.

use ml_kem::{
    array::Array, kem::Decapsulate, DecapsulationKey512, EncapsulationKey512, KeyExport, TryKeyInit,
};
use serde_json::Value;

const VECTORS: &str = include_str!("vectors/ml_kem_512_acvp.json");

fn load() -> Value {
    serde_json::from_str(VECTORS).expect("vector file parses")
}

fn bytes(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().expect("hex string")).expect("valid hex")
}

#[test]
fn keygen_matches_nist_vectors() {
    let doc = load();
    let cases = doc["keygen"].as_array().unwrap();
    assert_eq!(cases.len(), 25);

    for case in cases {
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&bytes(case, "d"));
        seed[32..].copy_from_slice(&bytes(case, "z"));

        let dk = DecapsulationKey512::from_seed(Array(seed));
        let ek = dk.encapsulation_key();

        assert_eq!(
            ek.to_bytes().as_slice(),
            bytes(case, "ek").as_slice(),
            "tcId {}",
            case["tcId"]
        );
    }
}

#[test]
fn encapsulation_matches_nist_vectors() {
    let doc = load();
    let cases = doc["encap"].as_array().unwrap();
    assert_eq!(cases.len(), 25);

    for case in cases {
        let ek = EncapsulationKey512::new_from_slice(&bytes(case, "ek")).expect("valid ek");
        let mut m = [0u8; 32];
        m.copy_from_slice(&bytes(case, "m"));

        let (c, k) = ek.encapsulate_deterministic(&Array(m));

        assert_eq!(
            c.as_slice(),
            bytes(case, "c").as_slice(),
            "ciphertext, tcId {}",
            case["tcId"]
        );
        assert_eq!(
            k.as_slice(),
            bytes(case, "k").as_slice(),
            "shared secret, tcId {}",
            case["tcId"]
        );
    }
}

#[test]
fn decapsulation_matches_nist_vectors() {
    let doc = load();
    let cases = doc["decap"].as_array().unwrap();
    assert_eq!(cases.len(), 10);

    for case in cases {
        // NIST publishes the expanded decapsulation key. The crate prefers 64-byte
        // seeds and marks this constructor deprecated, but importing the published
        // form is the only way to run NIST's own decapsulation vectors.
        #[allow(deprecated)]
        let dk = DecapsulationKey512::from_expanded(
            &Array::try_from(bytes(case, "dk").as_slice()).expect("1632-byte key"),
        )
        .expect("valid expanded key");

        let c = Array::try_from(bytes(case, "c").as_slice()).expect("768-byte ciphertext");
        let k = dk.decapsulate(&c);

        assert_eq!(
            k.as_slice(),
            bytes(case, "k").as_slice(),
            "tcId {}",
            case["tcId"]
        );
    }
}
