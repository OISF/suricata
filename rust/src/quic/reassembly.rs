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
#[derive(Clone)]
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
#[derive(Default, Clone)]
pub(super) struct CryptoReassembly {
    ranges: Vec<CryptoRange>,
    merged: usize,
}

fn valid_client_hello_prefix(data: &[u8]) -> bool {
    if data.len() < 45 || data[0] != 1 {
        return false;
    }
    let declared = 4 + ((data[1] as usize) << 16) + ((data[2] as usize) << 8) + data[3] as usize;
    if declared < 45 || declared > QUIC_MAX_CRYPTO_FRAG_LEN as usize {
        return false;
    }
    let session_len = data[38] as usize;
    let mut pos = 39usize.saturating_add(session_len);
    if pos + 2 > data.len() {
        return false;
    }
    let cipher_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    if cipher_len == 0 || cipher_len % 2 != 0 || pos + cipher_len + 1 > data.len() {
        return false;
    }
    pos += cipher_len;
    let compression_len = data[pos] as usize;
    pos += 1;
    if compression_len == 0 || pos + compression_len > data.len() {
        return false;
    }
    pos += compression_len;
    if pos > declared {
        return false;
    }
    if pos + 2 <= data.len() {
        let extensions_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        if pos + 2 + extensions_len > declared {
            return false;
        }
    } else if pos != data.len() {
        return false;
    }
    true
}

impl CryptoReassembly {
    /// The buffered byte ranges, sorted and disjoint.
    pub(super) fn ranges_view(&self) -> impl Iterator<Item = (u64, &[u8])> {
        self.ranges.iter().map(|r| (r.offset, r.data.as_slice()))
    }

    /// Bytes buffered for this direction.
    pub fn buffered(&self) -> usize {
        self.ranges.iter().map(|r| r.data.len()).sum()
    }

    /// Make the oldest candidate for a conflicting packet. A single range is
    /// kept whole because it may be a tail needed by a later ClientHello
    /// prefix. For mixed ranges, discard only ranges overlapping the new
    /// fragments so a conflicting prefix cannot poison an otherwise useful
    /// tail.
    pub(super) fn conflict_backup<'a, I>(&self, fragments: I) -> Self
    where
        I: IntoIterator<Item = (u64, &'a [u8])>,
    {
        if self.ranges.len() <= 1 {
            return self.clone();
        }
        let fragments: Vec<(u64, u64)> = fragments
            .into_iter()
            .map(|(offset, data)| (offset, offset.saturating_add(data.len() as u64)))
            .collect();
        let ranges = self
            .ranges
            .iter()
            .filter(|range| {
                let range_end = range.offset.saturating_add(range.data.len() as u64);
                !fragments
                    .iter()
                    .any(|(start, end)| range.offset < *end && range_end > *start)
            })
            .cloned()
            .collect();
        Self {
            ranges,
            merged: self.merged,
        }
    }

    /// Move ranges that do not overlap the incoming fragments into `other`.
    /// The byte buffers are moved, not cloned, so candidate replacement stays
    /// linear in the range count rather than the retained byte count.
    pub(super) fn take_nonconflicting_into<'a, I>(&mut self, other: &mut Self, fragments: I)
    where
        I: IntoIterator<Item = (u64, &'a [u8])>,
    {
        let fragments: Vec<(u64, u64)> = fragments
            .into_iter()
            .map(|(offset, data)| (offset, offset.saturating_add(data.len() as u64)))
            .collect();
        let mut kept = Vec::new();
        let mut moved = Vec::new();
        for range in self.ranges.drain(..) {
            let range_end = range.offset.saturating_add(range.data.len() as u64);
            let overlaps = fragments
                .iter()
                .any(|(start, end)| range.offset < *end && range_end > *start);
            if overlaps {
                kept.push(range);
            } else {
                moved.push(range);
            }
        }
        self.ranges = kept;
        other.ranges.append(&mut moved);
        other.ranges.sort_by_key(|range| range.offset);
    }

    /// Insert `data` at `offset`, merging it with adjacent and overlapping
    /// ranges. `budget` is the number of additional bytes the whole flow may
    /// buffer; it is reduced by the bytes this insert adds.
    pub fn insert(
        &mut self, offset: u64, data: &[u8], budget: &mut usize,
    ) -> Result<(), QuicEvent> {
        self.insert_inner(offset, data, budget, true)
    }

    /// Insert all CRYPTO fragments from one packet. Coalesce the packet first
    /// so a shuffled but complete Hello does not hit the range limit merely
    /// because of intermediate states. The state and budget are committed only
    /// after every final range passes the normal limits.
    pub fn insert_many<'a, I>(&mut self, fragments: I, budget: &mut usize) -> Result<(), QuicEvent>
    where
        I: IntoIterator<Item = (u64, &'a [u8])>,
    {
        let mut sorted: Vec<_> = fragments.into_iter().collect();
        sorted.sort_by_key(|(offset, _)| *offset);
        let preserve_boundaries = sorted.len() == 1;
        let mut packet = Self::default();
        for (offset, data) in sorted {
            packet.push_fragment(offset, data)?;
        }
        self.check_conflicts(&packet.ranges)?;

        let mut updated = self.clone();
        let mut updated_budget = *budget;
        for range in packet.ranges {
            if preserve_boundaries {
                updated.insert(range.offset, &range.data, &mut updated_budget)?;
            } else {
                updated.insert_inner(range.offset, &range.data, &mut updated_budget, false)?;
            }
        }
        *self = updated;
        *budget = updated_budget;
        Ok(())
    }

    /// Reject conflicting overlaps before cloning the retained stream.
    fn check_conflicts(&self, ranges: &[CryptoRange]) -> Result<(), QuicEvent> {
        for range in ranges {
            for old in &self.ranges {
                let start = range.offset.max(old.offset);
                let stop = (range.offset + range.data.len() as u64)
                    .min(old.offset + old.data.len() as u64);
                if start < stop {
                    let base = (start - range.offset) as usize;
                    let old_base = (start - old.offset) as usize;
                    let len = (stop - start) as usize;
                    if old.data[old_base..old_base + len] != range.data[base..base + len] {
                        return Err(QuicEvent::ErrorOnData);
                    }
                }
            }
        }
        Ok(())
    }

    /// Append one sorted fragment without repeatedly copying the whole range.
    fn push_fragment(&mut self, offset: u64, data: &[u8]) -> Result<(), QuicEvent> {
        if data.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(data.len() as u64)
            .filter(|end| *end < QUIC_MAX_CRYPTO_FRAG_LEN)
            .ok_or(QuicEvent::CryptoFragTooLong)?;
        let Some(last) = self.ranges.last_mut() else {
            self.ranges.push(CryptoRange {
                offset,
                data: data.to_vec(),
            });
            return Ok(());
        };
        let last_end = last.offset + last.data.len() as u64;
        if offset > last_end {
            self.ranges.push(CryptoRange {
                offset,
                data: data.to_vec(),
            });
            return Ok(());
        }
        let start = offset.max(last.offset);
        let stop = end.min(last_end);
        if start < stop {
            let base = (start - offset) as usize;
            let rbase = (start - last.offset) as usize;
            let len = (stop - start) as usize;
            if last.data[rbase..rbase + len] != data[base..base + len] {
                return Err(QuicEvent::ErrorOnData);
            }
        }
        if end > last_end {
            let base = (last_end - offset) as usize;
            last.data.extend_from_slice(&data[base..]);
        }
        Ok(())
    }

    /// Whether this packet starts a plausible TLS ClientHello, even if it is
    /// only a prefix of the full handshake message.
    pub(super) fn has_client_hello_prefix<'a, I>(fragments: I) -> bool
    where
        I: IntoIterator<Item = (u64, &'a [u8])>,
    {
        let mut sorted: Vec<_> = fragments.into_iter().collect();
        sorted.sort_by_key(|(offset, _)| *offset);
        let mut packet = Self::default();
        for (offset, data) in sorted {
            if packet.push_fragment(offset, data).is_err() {
                return false;
            }
        }
        valid_client_hello_prefix(&packet.contiguous())
    }

    /// Free range slots by joining ranges without a gap between them.
    fn join_touching(&mut self) {
        let mut joined: Vec<CryptoRange> = Vec::with_capacity(self.ranges.len());
        for range in self.ranges.drain(..) {
            match joined.last_mut() {
                Some(l)
                    if l.offset + l.data.len() as u64 == range.offset
                        && self.merged + range.data.len() <= QUIC_MAX_CRYPTO_MERGE_BYTES =>
                {
                    self.merged += range.data.len();
                    l.data.extend_from_slice(&range.data);
                }
                _ => joined.push(range),
            }
        }
        self.ranges = joined;
    }

    fn insert_inner(
        &mut self, offset: u64, data: &[u8], budget: &mut usize, preserve_boundaries: bool,
    ) -> Result<(), QuicEvent> {
        let end = offset
            .checked_add(data.len() as u64)
            .filter(|end| *end < QUIC_MAX_CRYPTO_FRAG_LEN)
            .ok_or(QuicEvent::CryptoFragTooLong)?;
        if self.ranges.len() >= QUIC_MAX_CRYPTO_RANGES {
            self.join_touching();
        }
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
        let mut overlaps = false;
        while last < self.ranges.len() && self.ranges[last].offset <= end {
            let range = &self.ranges[last];
            let range_end = range.offset + range.data.len() as u64;
            let start = offset.max(range.offset);
            let stop = end.min(range_end);
            // Touching ranges are merged, not compared.
            if start < stop {
                overlaps = true;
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
        // Keep non-overlapping fragments as separate ranges. This preserves
        // piece boundaries needed when a later conflicting prefix arrives;
        // overlapping inserts still use the merge path.
        if preserve_boundaries
            && data.len() > 1
            && !overlaps
            && self.ranges.len() < QUIC_MAX_CRYPTO_RANGES
        {
            let len = data.len();
            let merged_len = self.ranges[pos..last]
                .iter()
                .map(|range| range.data.len())
                .sum::<usize>()
                + len;
            if len > *budget || merged_len > QUIC_MAX_CRYPTO_MERGE_BYTES.saturating_sub(self.merged)
            {
                return Err(QuicEvent::CryptoFragTooLong);
            }
            *budget -= len;
            self.merged += merged_len;
            let insert_at = self.ranges.partition_point(|range| range.offset < offset);
            self.ranges.insert(
                insert_at,
                CryptoRange {
                    offset,
                    data: data.to_vec(),
                },
            );
            return Ok(());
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

    /// Join contiguous ranges from offset 0, retaining their original
    /// boundaries until a gap-filling insert requires a merge.
    fn contiguous(&self) -> Vec<u8> {
        if self.ranges.first().is_none_or(|range| range.offset != 0) {
            return Vec::new();
        }
        let mut output = Vec::new();
        let mut next = 0u64;
        for range in &self.ranges {
            if range.offset > next {
                break;
            }
            let skip = next.saturating_sub(range.offset) as usize;
            if skip < range.data.len() {
                output.extend_from_slice(&range.data[skip..]);
                next = range.offset + range.data.len() as u64;
            }
        }
        output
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
        assert_eq!(r.ranges.len(), 3);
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
        // The work budget still stops appends far short of the fragment
        // count. Adjacent inserts may retain separate ranges up to the cap.
        assert!(inserted < 1000, "{inserted}");
        assert!(r.ranges.len() <= QUIC_MAX_CRYPTO_RANGES);
        assert_eq!(r.contiguous().len(), inserted);
        assert_eq!(r.buffered(), inserted);
        assert!(matches!(
            insert(&mut r, inserted as u64, &[0x41]),
            Err(QuicEvent::CryptoFragTooLong)
        ));
    }

    #[test]
    fn packet_coalescing_handles_many_fragments() {
        let data = vec![0x41; 5000];
        let fragments: Vec<_> = (0..data.len())
            .map(|i| (i as u64, &data[i..i + 1]))
            .collect();
        let mut r = CryptoReassembly::default();
        let mut budget = usize::MAX;
        r.insert_many(fragments, &mut budget).unwrap();
        assert_eq!(r.contiguous().len(), data.len());
        assert!(r.contiguous().iter().all(|b| *b == 0x41));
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
