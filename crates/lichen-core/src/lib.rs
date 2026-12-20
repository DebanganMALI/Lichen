#![no_std]
#![forbid(unsafe_code)]

mod container;
mod digest;
mod error;
mod identity;
mod kdf;
mod kem;
mod nonce;
mod params;
mod session;
mod wire;

#[cfg(test)]
mod test_rng;

pub use container::{open, seal};
pub use digest::{digest, digests_match, Hasher};
pub use error::{Error, Result};
pub use identity::{psk_from_hex, Psk};
pub use kdf::{SessionKey, Transcript};
pub use kem::{respond, Initiator, SharedSecret};
pub use nonce::{Direction, NonceSequence, PREFIX_LEN};
pub use params::*;
pub use session::{InitiatorSession, ResponderSession};
pub use wire::{Fragmenter, Reassembler, ESP_NOW_V1_MTU, FRAG_HEADER_LEN, MAX_FRAGMENTS};
