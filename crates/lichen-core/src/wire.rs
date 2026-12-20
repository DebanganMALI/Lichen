//! Fragmentation for datagram links that cannot carry a whole handshake message.
//!
//! Sized for ESP-NOW v1's 250-byte payload. v2 raises that to 1470, which the
//! MTU argument accepts, but see the size limit below.
//!
//! Header: msg_id(2) | index(2) | total(2) | offset(2), all little-endian.
//!
//! The offset is carried explicitly rather than computed from the index, so a
//! receiver never has to infer the fragment size. Inferring it breaks when the
//! short final fragment is the first one to arrive.
//!
//! Two limits bound a message, and which one binds depends on the MTU. The
//! reassembly window is 256 fragments. The offset field is 16 bits, so the last
//! fragment must start below 65536. At a 250-byte MTU the window binds first, at
//! 61_915 payload bytes; at 1470 the offset binds first, at 65_753. Widening the
//! offset to 32 bits is the change that would lift the second, at the cost of two
//! bytes on every fragment and a version bump.

use crate::{Error, Result};

pub const FRAG_HEADER_LEN: usize = 8;
pub const ESP_NOW_V1_MTU: usize = 250;
pub const MAX_FRAGMENTS: usize = 256;

/// Fragments a message into datagrams of at most `mtu` bytes.
pub struct Fragmenter<'a> {
    data: &'a [u8],
    msg_id: u16,
    capacity: usize,
    next: u16,
    total: u16,
}

impl<'a> Fragmenter<'a> {
    pub fn new(data: &'a [u8], msg_id: u16, mtu: usize) -> Result<Self> {
        if mtu <= FRAG_HEADER_LEN {
            return Err(Error::BufferTooSmall);
        }
        let capacity = mtu - FRAG_HEADER_LEN;
        let total = data.len().div_ceil(capacity).max(1);
        if total > MAX_FRAGMENTS {
            return Err(Error::MessageTooLong);
        }
        // The offset field is 16 bits, so the last fragment's start must fit in one.
        // At a 1470-byte MTU that binds well before MAX_FRAGMENTS does.
        if (total - 1) * capacity > u16::MAX as usize {
            return Err(Error::MessageTooLong);
        }
        Ok(Fragmenter {
            data,
            msg_id,
            capacity,
            next: 0,
            total: total as u16,
        })
    }

    pub fn total(&self) -> u16 {
        self.total
    }

    /// Write the next fragment into `out`. Returns the byte count, or `None` when done.
    pub fn next_into(&mut self, out: &mut [u8]) -> Option<Result<usize>> {
        if self.next >= self.total {
            return None;
        }
        let i = self.next as usize;
        let start = i * self.capacity;
        let end = (start + self.capacity).min(self.data.len());
        let body = &self.data[start..end];

        if out.len() < FRAG_HEADER_LEN + body.len() {
            return Some(Err(Error::BufferTooSmall));
        }

        out[0..2].copy_from_slice(&self.msg_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.next.to_le_bytes());
        out[4..6].copy_from_slice(&self.total.to_le_bytes());
        out[6..8].copy_from_slice(&(start as u16).to_le_bytes());
        out[FRAG_HEADER_LEN..FRAG_HEADER_LEN + body.len()].copy_from_slice(body);

        self.next += 1;
        Some(Ok(FRAG_HEADER_LEN + body.len()))
    }
}

/// Collects fragments until a message is whole. `MAX` bounds the reassembled size.
pub struct Reassembler<const MAX: usize> {
    buf: [u8; MAX],
    seen: [u64; MAX_FRAGMENTS / 64],
    msg_id: Option<u16>,
    total: u16,
    count: u16,
    covered: usize,
    len: usize,
}

impl<const MAX: usize> Reassembler<MAX> {
    pub fn new() -> Self {
        Reassembler {
            buf: [0u8; MAX],
            seen: [0u64; MAX_FRAGMENTS / 64],
            msg_id: None,
            total: 0,
            count: 0,
            covered: 0,
            len: 0,
        }
    }

    pub fn reset(&mut self) {
        // Clear the bytes the last message left, so a hole in the next one cannot
        // expose them.
        self.buf[..self.len].fill(0);
        self.seen = [0u64; MAX_FRAGMENTS / 64];
        self.msg_id = None;
        self.total = 0;
        self.count = 0;
        self.covered = 0;
        self.len = 0;
    }

    fn mark(&mut self, index: u16) -> bool {
        let (w, b) = (index as usize / 64, index as usize % 64);
        let already = self.seen[w] & (1 << b) != 0;
        self.seen[w] |= 1 << b;
        already
    }

    /// Absorb one fragment. Returns the whole message once the last piece arrives.
    ///
    /// A fragment carrying a new `msg_id` discards any partial message in progress,
    /// so a dropped tail cannot stall the receiver forever.
    pub fn push(&mut self, frag: &[u8]) -> Result<Option<&[u8]>> {
        if frag.len() < FRAG_HEADER_LEN {
            return Err(Error::MalformedContainer);
        }
        let msg_id = u16::from_le_bytes([frag[0], frag[1]]);
        let index = u16::from_le_bytes([frag[2], frag[3]]);
        let total = u16::from_le_bytes([frag[4], frag[5]]);
        let offset = u16::from_le_bytes([frag[6], frag[7]]) as usize;
        let body = &frag[FRAG_HEADER_LEN..];

        if total == 0 || total as usize > MAX_FRAGMENTS || index >= total {
            return Err(Error::MalformedContainer);
        }

        match self.msg_id {
            Some(id) if id == msg_id => {
                if total != self.total {
                    return Err(Error::MalformedContainer);
                }
            }
            _ => {
                self.reset();
                self.msg_id = Some(msg_id);
                self.total = total;
            }
        }

        let end = offset + body.len();
        if end > MAX {
            return Err(Error::BufferTooSmall);
        }

        if !self.mark(index) {
            self.count += 1;
            self.covered += body.len();
        }
        self.buf[offset..end].copy_from_slice(body);
        self.len = self.len.max(end);

        if self.count == self.total {
            // Every index arrived, but the offsets are the sender's to choose. Only
            // an exact tiling can have covered the span, so anything else is a lie.
            if self.covered != self.len {
                return Err(Error::MalformedContainer);
            }
            Ok(Some(&self.buf[..self.len]))
        } else {
            Ok(None)
        }
    }
}

impl<const MAX: usize> Default for Reassembler<MAX> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KEM_CT_LEN, KEM_EK_LEN};
    extern crate std;
    use std::vec;
    use std::vec::Vec;

    fn split(data: &[u8], msg_id: u16, mtu: usize) -> Vec<Vec<u8>> {
        let mut f = Fragmenter::new(data, msg_id, mtu).unwrap();
        let mut out = Vec::new();
        let mut buf = vec![0u8; mtu];
        while let Some(r) = f.next_into(&mut buf) {
            out.push(buf[..r.unwrap()].to_vec());
        }
        out
    }

    #[test]
    fn a_public_key_needs_four_esp_now_fragments() {
        let frags = split(&[0xAA; KEM_EK_LEN], 1, ESP_NOW_V1_MTU);
        assert_eq!(frags.len(), 4);
        assert!(frags.iter().all(|f| f.len() <= ESP_NOW_V1_MTU));
    }

    #[test]
    fn a_ciphertext_needs_four_esp_now_fragments() {
        assert_eq!(split(&[0xBB; KEM_CT_LEN], 2, ESP_NOW_V1_MTU).len(), 4);
    }

    #[test]
    fn round_trips_at_many_sizes() {
        for len in [0usize, 1, 243, 244, 245, 488, 800, 768, 4096] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let frags = split(&data, 9, ESP_NOW_V1_MTU);
            let mut r = Reassembler::<8192>::new();
            let mut done = None;
            for f in &frags {
                if let Some(msg) = r.push(f).unwrap() {
                    done = Some(msg.to_vec());
                }
            }
            assert_eq!(done.as_deref(), Some(data.as_slice()), "len {len}");
        }
    }

    #[test]
    fn tolerates_out_of_order_and_duplicate_delivery() {
        let data: Vec<u8> = (0..800).map(|i| (i % 251) as u8).collect();
        let frags = split(&data, 3, ESP_NOW_V1_MTU);
        let mut r = Reassembler::<2048>::new();

        let order = [3usize, 1, 1, 0, 3, 2];
        let mut done = None;
        for i in order {
            if let Some(msg) = r.push(&frags[i]).unwrap() {
                done = Some(msg.to_vec());
            }
        }
        assert_eq!(done.as_deref(), Some(data.as_slice()));
    }

    #[test]
    fn a_missing_fragment_leaves_the_message_incomplete() {
        let data = [0xCCu8; 800];
        let frags = split(&data, 4, ESP_NOW_V1_MTU);
        let mut r = Reassembler::<2048>::new();
        for f in frags.iter().take(3) {
            assert!(r.push(f).unwrap().is_none());
        }
    }

    #[test]
    fn a_new_message_id_discards_the_partial_one() {
        let first = [0x11u8; 800];
        let second = [0x22u8; 488];
        let mut r = Reassembler::<2048>::new();

        for f in split(&first, 10, ESP_NOW_V1_MTU).iter().take(2) {
            assert!(r.push(f).unwrap().is_none());
        }

        let mut done = None;
        for f in split(&second, 11, ESP_NOW_V1_MTU) {
            if let Some(msg) = r.push(&f).unwrap() {
                done = Some(msg.to_vec());
            }
        }
        assert_eq!(done.as_deref(), Some(second.as_slice()));
    }

    #[test]
    fn rejects_malformed_fragments() {
        let mut r = Reassembler::<2048>::new();
        assert_eq!(r.push(&[0u8; 5]), Err(Error::MalformedContainer));

        let mut f = [0u8; 12];
        f[4..6].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(r.push(&f), Err(Error::MalformedContainer));

        let mut f = [0u8; 12];
        f[2..4].copy_from_slice(&5u16.to_le_bytes());
        f[4..6].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(r.push(&f), Err(Error::MalformedContainer));
    }

    #[test]
    fn the_short_final_fragment_may_arrive_first() {
        let data: Vec<u8> = (0..800).map(|i| (i % 251) as u8).collect();
        let frags = split(&data, 6, ESP_NOW_V1_MTU);
        let mut r = Reassembler::<2048>::new();

        let mut done = None;
        for i in [3usize, 2, 1, 0] {
            if let Some(msg) = r.push(&frags[i]).unwrap() {
                done = Some(msg.to_vec());
            }
        }
        assert_eq!(done.as_deref(), Some(data.as_slice()));
    }

    #[test]
    fn rejects_a_message_larger_than_the_reassembly_buffer() {
        let data = [0xEEu8; 2000];
        let frags = split(&data, 7, ESP_NOW_V1_MTU);
        let mut r = Reassembler::<512>::new();
        let mut hit = false;
        for f in &frags {
            if r.push(f) == Err(Error::BufferTooSmall) {
                hit = true;
            }
        }
        assert!(hit);
    }

    #[test]
    fn rejects_an_mtu_that_cannot_hold_a_header() {
        assert!(Fragmenter::new(b"x", 0, FRAG_HEADER_LEN).is_err());
    }

    #[test]
    fn refuses_a_message_whose_offsets_would_not_fit_in_the_header() {
        // At a 1470-byte MTU the 16-bit offset binds long before the
        // 256-fragment window does. Truncating it silently corrupted the
        // reassembled message, so this is refused outright.
        const MTU: usize = 1470;
        let capacity = MTU - FRAG_HEADER_LEN;

        let ok = vec![0u8; capacity * 45];
        assert!(Fragmenter::new(&ok, 1, MTU).is_ok());

        let too_long = vec![0u8; capacity * 46];
        assert_eq!(
            Fragmenter::new(&too_long, 1, MTU).err(),
            Some(Error::MessageTooLong)
        );
    }

    #[test]
    fn every_offset_round_trips_at_the_largest_accepted_size() {
        const MTU: usize = 1470;
        let capacity = MTU - FRAG_HEADER_LEN;
        let data: Vec<u8> = (0..capacity * 45).map(|i| (i % 251) as u8).collect();

        let frags = split(&data, 1, MTU);
        let mut r = Reassembler::<70000>::new();
        let mut done = None;
        for f in frags.iter().rev() {
            if let Some(m) = r.push(f).unwrap() {
                done = Some(m.to_vec());
            }
        }
        assert_eq!(done.as_deref(), Some(data.as_slice()));
    }

    #[test]
    fn a_message_full_of_holes_is_not_reported_as_complete() {
        // Indices are the sender's to number and offsets are the sender's to
        // choose, so counting indices is not evidence that the span was covered.
        let mut r = Reassembler::<2048>::new();

        for f in split(&[0xAAu8; 800], 1, ESP_NOW_V1_MTU) {
            let _ = r.push(&f).unwrap();
        }

        let mut last = Ok(None);
        for (i, off) in [0u16, 1, 2, 799].iter().copied().enumerate() {
            let mut frag = [0u8; FRAG_HEADER_LEN + 1];
            frag[0..2].copy_from_slice(&2u16.to_le_bytes());
            frag[2..4].copy_from_slice(&(i as u16).to_le_bytes());
            frag[4..6].copy_from_slice(&4u16.to_le_bytes());
            frag[6..8].copy_from_slice(&off.to_le_bytes());
            frag[FRAG_HEADER_LEN] = 0xBB;
            last = r.push(&frag);
        }
        assert_eq!(last, Err(Error::MalformedContainer));
    }

    #[test]
    fn a_new_message_does_not_inherit_the_previous_one() {
        let mut r = Reassembler::<2048>::new();
        for f in split(&[0xAAu8; 800], 1, ESP_NOW_V1_MTU) {
            let _ = r.push(&f).unwrap();
        }

        let second = [0x22u8; 100];
        let mut done = None;
        for f in split(&second, 2, ESP_NOW_V1_MTU) {
            if let Some(m) = r.push(&f).unwrap() {
                done = Some(m.to_vec());
            }
        }
        let msg = done.expect("second message completes");
        assert_eq!(msg.as_slice(), second.as_slice());
        assert!(
            !msg.contains(&0xAA),
            "bytes from the first message survived"
        );
    }
}
