/* Copyright (C) 2026 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

use super::{
    frames::{parse_quic_handshake, Frame},
    quic::{QuicEvent, QUIC_MAX_CRYPTO_FRAG_LEN},
};
use tls_parser::parse_tls_message_handshake;

/// A received CRYPTO byte range. Ranges are sorted and disjoint, so the
/// buffered size only grows with the bytes actually received.
struct CryptoRange {
    offset: u64,
    data: Vec<u8>,
}

/// Ranges kept per direction. A Hello needs only a few, and each insert costs
/// time proportional to the range count, so crafted fragmentation is bounded.
const QUIC_MAX_CRYPTO_RANGES: usize = 32;
/// Bytes copied by range merges per direction. Each insert that extends a
/// range copies it whole, so a sender appending one byte at a time would
/// otherwise cost time quadratic in the bytes sent.
const QUIC_MAX_CRYPTO_MERGE_BYTES: usize = 4 * QUIC_MAX_CRYPTO_FRAG_LEN as usize;

/// Initial CRYPTO bytes for one direction of one connection.
#[derive(Default)]
pub(super) struct CryptoReassembly {
    ranges: Vec<CryptoRange>,
    merged: usize,
}

impl CryptoReassembly {
    /// Bytes buffered for this direction.
    pub fn buffered(&self) -> usize {
        self.ranges.iter().map(|r| r.data.len()).sum()
    }

    /// Insert `data` at `offset`, merging it with adjacent and overlapping
    /// ranges. `budget` is the number of additional bytes the whole flow may
    /// buffer; it is reduced by the bytes this insert adds.
    pub fn insert(
        &mut self, offset: u64, data: &[u8], budget: &mut usize,
    ) -> Result<(), QuicEvent> {
        let end = offset
            .checked_add(data.len() as u64)
            .filter(|end| *end < QUIC_MAX_CRYPTO_FRAG_LEN)
            .ok_or(QuicEvent::CryptoFragTooLong)?;
        // Ranges end in increasing order, so this finds the first one that
        // reaches the offset, including one that ends exactly there.
        let pos = self
            .ranges
            .partition_point(|r| r.offset + (r.data.len() as u64) < offset);
        // A retransmission that is already covered adds nothing: compare it
        // without copying or allocating.
        if let Some(range) = self.ranges[pos..].first() {
            if range.offset <= offset && range.offset + range.data.len() as u64 >= end {
                let base = (offset - range.offset) as usize;
                if range.data[base..base + data.len()] != *data {
                    return Err(QuicEvent::ErrorOnData);
                }
                return Ok(());
            }
        }

        // Find the ranges the new one overlaps or touches, rejecting
        // conflicting retransmissions before modifying any buffered byte.
        let mut last = pos;
        while last < self.ranges.len() && self.ranges[last].offset <= end {
            let range = &self.ranges[last];
            let range_end = range.offset + range.data.len() as u64;
            let start = offset.max(range.offset);
            let stop = end.min(range_end);
            // Touching ranges are merged, not compared.
            if start < stop {
                let base = (start - offset) as usize;
                let rbase = (start - range.offset) as usize;
                let len = (stop - start) as usize;
                if range.data[rbase..rbase + len] != data[base..base + len] {
                    return Err(QuicEvent::ErrorOnData);
                }
            }
            last += 1;
        }
        if self.ranges.len() - (last - pos) + 1 > QUIC_MAX_CRYPTO_RANGES {
            return Err(QuicEvent::CryptoFragTooLong);
        }

        let mut start = offset;
        let mut stop = end;
        for range in &self.ranges[pos..last] {
            start = start.min(range.offset);
            stop = stop.max(range.offset + range.data.len() as u64);
        }
        let replaced: usize = self.ranges[pos..last].iter().map(|r| r.data.len()).sum();
        let merged_len = (stop - start) as usize;
        let growth = merged_len.saturating_sub(replaced);
        if growth > *budget || merged_len > QUIC_MAX_CRYPTO_MERGE_BYTES.saturating_sub(self.merged)
        {
            return Err(QuicEvent::CryptoFragTooLong);
        }
        *budget -= growth;
        self.merged += merged_len;

        let mut merged = vec![0; merged_len];
        for range in &self.ranges[pos..last] {
            let base = (range.offset - start) as usize;
            merged[base..base + range.data.len()].copy_from_slice(&range.data);
        }
        let base = (offset - start) as usize;
        merged[base..base + data.len()].copy_from_slice(data);
        self.ranges.splice(
            pos..last,
            std::iter::once(CryptoRange {
                offset: start,
                data: merged,
            }),
        );
        Ok(())
    }

    /// Remove and return the buffered ranges starting at or after `offset`,
    /// giving their bytes back to `budget`.
    pub fn take_from(&mut self, offset: u64, budget: &mut usize) -> Vec<(u64, Vec<u8>)> {
        let mut kept = Vec::new();
        let mut taken = Vec::new();
        for range in std::mem::take(&mut self.ranges) {
            if range.offset >= offset {
                *budget += range.data.len();
                taken.push((range.offset, range.data));
            } else {
                kept.push(range);
            }
        }
        self.ranges = kept;
        taken
    }

    /// Contiguous bytes from offset 0. Adjacent ranges are merged on insert.
    fn contiguous(&self) -> &[u8] {
        match self.ranges.first() {
            Some(range) if range.offset == 0 => &range.data,
            _ => &[],
        }
    }

    /// The parsed Hello and the raw CRYPTO bytes it was parsed from.
    pub fn hello(&self) -> Result<Option<(Frame, Vec<u8>)>, QuicEvent> {
        let data = self.contiguous();
        if data.len() < 4 {
            return Ok(None);
        }
        let length = 4 + ((data[1] as usize) << 16) + ((data[2] as usize) << 8) + data[3] as usize;
        if length as u64 >= QUIC_MAX_CRYPTO_FRAG_LEN {
            return Err(QuicEvent::CryptoFragTooLong);
        }
        if data.len() < length {
            return Ok(None);
        }
        let (_, msg) =
            parse_tls_message_handshake(&data[..length]).map_err(|_| QuicEvent::ErrorOnData)?;
        let frame = parse_quic_handshake(msg).ok_or(QuicEvent::ErrorOnData)?;
        Ok(Some((frame, data[..length].to_vec())))
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insert(r: &mut CryptoReassembly, offset: u64, data: &[u8]) -> Result<(), QuicEvent> {
        let mut budget = usize::MAX;
        r.insert(offset, data, &mut budget)
    }

    #[test]
    fn duplicate_fragments_do_not_fill_a_gap() {
        let mut r = CryptoReassembly::default();
        insert(&mut r, 0, &[1, 0, 0, 8]).unwrap();
        insert(&mut r, 8, &[1, 2, 3, 4]).unwrap();
        insert(&mut r, 8, &[1, 2, 3, 4]).unwrap();
        assert_eq!(r.contiguous().len(), 4);
        assert!(r.hello().unwrap().is_none());
        insert(&mut r, 4, &[5, 6, 7, 8]).unwrap();
        assert_eq!(r.contiguous().len(), 12);
        assert_eq!(r.ranges.len(), 1);
    }

    #[test]
    fn conflicting_overlap_is_rejected() {
        let mut r = CryptoReassembly::default();
        insert(&mut r, 2, &[1, 2, 3]).unwrap();
        assert!(matches!(
            insert(&mut r, 3, &[9]),
            Err(QuicEvent::ErrorOnData)
        ));
    }

    #[test]
    fn offsets_are_bounded_before_allocating() {
        let mut r = CryptoReassembly::default();
        assert!(matches!(
            insert(&mut r, u64::MAX, &[1]),
            Err(QuicEvent::CryptoFragTooLong)
        ));
        assert!(r.ranges.is_empty());
    }

    #[test]
    fn high_offset_fragment_only_buffers_its_bytes() {
        let mut r = CryptoReassembly::default();
        insert(&mut r, QUIC_MAX_CRYPTO_FRAG_LEN - 2, &[1]).unwrap();
        assert_eq!(r.buffered(), 1);
        assert!(r.contiguous().is_empty());
    }

    #[test]
    fn range_count_is_capped() {
        let mut r = CryptoReassembly::default();
        for i in 0..QUIC_MAX_CRYPTO_RANGES {
            insert(&mut r, 2 * i as u64, &[1]).unwrap();
        }
        assert_eq!(r.ranges.len(), QUIC_MAX_CRYPTO_RANGES);
        assert!(matches!(
            insert(&mut r, 2 * QUIC_MAX_CRYPTO_RANGES as u64, &[1]),
            Err(QuicEvent::CryptoFragTooLong)
        ));
        assert_eq!(r.ranges.len(), QUIC_MAX_CRYPTO_RANGES);
        // A duplicate of buffered data is still accepted at the cap.
        insert(&mut r, 0, &[1]).unwrap();
        assert_eq!(r.ranges.len(), QUIC_MAX_CRYPTO_RANGES);
    }

    #[test]
    fn merge_work_is_capped() {
        let mut r = CryptoReassembly::default();
        let mut inserted = 0;
        for i in 0..2000u64 {
            match insert(&mut r, i, &[0x41]) {
                Ok(()) => inserted += 1,
                Err(QuicEvent::CryptoFragTooLong) => break,
                Err(e) => panic!("unexpected {e:?}"),
            }
        }
        // Appending one byte at a time copies the range whole every time, so
        // the work budget stops it far short of the fragment count.
        assert!(inserted < 1000, "{inserted}");
        assert_eq!(r.ranges.len(), 1);
        assert_eq!(r.buffered(), inserted);
        assert!(matches!(
            insert(&mut r, inserted as u64, &[0x41]),
            Err(QuicEvent::CryptoFragTooLong)
        ));
    }

    #[test]
    fn flow_budget_limits_buffered_bytes() {
        let mut r = CryptoReassembly::default();
        let mut budget = 4;
        r.insert(0, &[1, 2, 3, 4], &mut budget).unwrap();
        assert_eq!(budget, 0);
        // Duplicates do not consume budget.
        r.insert(0, &[1, 2, 3, 4], &mut budget).unwrap();
        assert_eq!(budget, 0);
        assert!(matches!(
            r.insert(4, &[5], &mut budget),
            Err(QuicEvent::CryptoFragTooLong)
        ));
        assert_eq!(r.buffered(), 4);
    }
}
