//! Nonce sequencing for AES-256-GCM.
//!
//! Layout: direction(1) | prefix(3) | counter(8, big-endian).
//!
//! GCM fails catastrophically if a nonce repeats under one key: an attacker
//! recovers the GHASH subkey and can forge arbitrary messages. Two defences here.
//! The direction byte keeps each party in its own nonce space, so both can encrypt
//! under one session key without colliding. The counter never wraps; exhaustion is
//! an error, not a silent rollover.
//!
//! The prefix must be fresh per session. Session keys here are ephemeral, derived
//! from a new ML-KEM handshake each time, so a counter restarting at zero after a
//! reboot is safe only because the key is also new. Never reuse a key across
//! sessions.

use crate::{Error, Result, NONCE_LEN};

pub const PREFIX_LEN: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    InitiatorToResponder = 0,
    ResponderToInitiator = 1,
}

pub struct NonceSequence {
    direction: Direction,
    prefix: [u8; PREFIX_LEN],
    counter: u64,
    exhausted: bool,
}

impl NonceSequence {
    pub fn new(direction: Direction, prefix: [u8; PREFIX_LEN]) -> Self {
        NonceSequence {
            direction,
            prefix,
            counter: 0,
            exhausted: false,
        }
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Issue the next nonce. Fails once the counter is spent rather than wrapping.
    ///
    /// Named `advance`, not `next`, so it is never mistaken for an iterator.
    pub fn advance(&mut self) -> Result<[u8; NONCE_LEN]> {
        if self.exhausted {
            return Err(Error::NonceExhausted);
        }

        let mut nonce = [0u8; NONCE_LEN];
        nonce[0] = self.direction as u8;
        nonce[1..1 + PREFIX_LEN].copy_from_slice(&self.prefix);
        nonce[1 + PREFIX_LEN..].copy_from_slice(&self.counter.to_be_bytes());

        match self.counter.checked_add(1) {
            Some(n) => self.counter = n,
            None => self.exhausted = true,
        }
        Ok(nonce)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::collections::BTreeSet;

    #[test]
    fn successive_nonces_are_distinct() {
        let mut s = NonceSequence::new(Direction::InitiatorToResponder, [1, 2, 3]);
        let set: BTreeSet<_> = (0..1000).map(|_| s.advance().unwrap()).collect();
        assert_eq!(set.len(), 1000);
    }

    #[test]
    fn directions_never_collide() {
        let mut a = NonceSequence::new(Direction::InitiatorToResponder, [9, 9, 9]);
        let mut b = NonceSequence::new(Direction::ResponderToInitiator, [9, 9, 9]);
        for _ in 0..100 {
            assert_ne!(a.advance().unwrap(), b.advance().unwrap());
        }
    }

    #[test]
    fn different_prefixes_never_collide() {
        let mut a = NonceSequence::new(Direction::InitiatorToResponder, [0, 0, 1]);
        let mut b = NonceSequence::new(Direction::InitiatorToResponder, [0, 0, 2]);
        for _ in 0..100 {
            assert_ne!(a.advance().unwrap(), b.advance().unwrap());
        }
    }

    #[test]
    fn layout_is_direction_prefix_counter() {
        let mut s = NonceSequence::new(Direction::ResponderToInitiator, [0xAA, 0xBB, 0xCC]);
        assert_eq!(
            s.advance().unwrap(),
            [1, 0xAA, 0xBB, 0xCC, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            s.advance().unwrap(),
            [1, 0xAA, 0xBB, 0xCC, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(s.counter(), 2);
    }

    #[test]
    fn exhaustion_errors_and_stays_errored() {
        let mut s = NonceSequence::new(Direction::InitiatorToResponder, [0, 0, 0]);
        s.counter = u64::MAX;

        assert!(s.advance().is_ok());
        assert_eq!(s.advance(), Err(Error::NonceExhausted));
        assert_eq!(s.advance(), Err(Error::NonceExhausted));
    }

    #[test]
    fn the_counter_never_wraps_to_a_used_value() {
        let mut s = NonceSequence::new(Direction::InitiatorToResponder, [0, 0, 0]);
        let first = s.advance().unwrap();
        s.counter = u64::MAX;
        let last = s.advance().unwrap();
        assert_ne!(first, last);
        assert!(s.advance().is_err());
    }
}
