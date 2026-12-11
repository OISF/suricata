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
    crypto::{decrypt_initial, quic_keys_initial, verify_retry, QuicKeys},
    frames::Frame,
    parser::{QuicData, QuicHeader, QuicType},
    quic::QuicEvent,
    reassembly::CryptoReassembly,
};
use std::time::Duration;

/// A connection is local to its UDP flow; CID migration across flows is not tracked.
pub(super) struct QuicConnection {
    pub version: u32,
    pub client_scid: Vec<u8>,
    pub original_dcid: Vec<u8>,
    initial_dcid: Vec<u8>,
    server_scid: Option<Vec<u8>>,
    keys: Option<QuicKeys>,
    /// IDs and keys held back when a Retry is adopted: the Retry tag is
    /// computable by anyone who saw the original DCID, so the Retry keys
    /// become final only once a client Initial authenticates with them.
    retry_fallback: Option<(Vec<u8>, Option<QuicKeys>)>,
    crypto: [CryptoReassembly; 2],
    /// Raw client CRYPTO stream bytes the ClientHello was parsed from. A new
    /// connection reusing the IDs of this one carries different bytes.
    client_hello: Vec<u8>,
    /// Contiguous prefix of `client_hello` the peer has already sent.
    client_hello_seen: usize,
    /// Whether the whole ClientHello was retained (not cut by the flow budget).
    client_hello_complete: bool,
    hello: [bool; 2],
    has_retried: bool,
    pub last_seen: Duration,
}

impl QuicConnection {
    pub fn new(header: &QuicHeader, now: Duration) -> Self {
        let keys = quic_keys_initial(header.version.into(), &header.dcid);
        Self::with_keys(header, now, keys)
    }

    /// Build a connection with already derived Initial keys. Coalesced
    /// Initials of one datagram share the derivation per DCID.
    pub fn with_keys(header: &QuicHeader, now: Duration, keys: Option<QuicKeys>) -> Self {
        Self {
            version: header.version.into(),
            client_scid: header.scid.clone(),
            original_dcid: header.dcid.clone(),
            initial_dcid: header.dcid.clone(),
            server_scid: None,
            keys,
            retry_fallback: None,
            crypto: Default::default(),
            client_hello: Vec::new(),
            client_hello_seen: 0,
            client_hello_complete: false,
            hello: [false; 2],
            has_retried: false,
            last_seen: now,
        }
    }

    /// Start a new handshake on this context because a new connection reuses
    /// its connection IDs. Without `keys` the Initial keys stay: the client
    /// continues to use the keys derived from the original DCID. With `keys`
    /// the reusing connection derives them from another DCID (the server SCID,
    /// or its pre-Retry DCID), so the ID state moves with them.
    pub fn restart_with_keys(
        &mut self, header: &QuicHeader, now: Duration, keys: Option<QuicKeys>,
    ) {
        self.version = header.version.into();
        self.client_scid.clone_from(&header.scid);
        self.server_scid = None;
        self.crypto = Default::default();
        self.retry_fallback = None;
        self.client_hello = Vec::new();
        self.client_hello_seen = 0;
        self.client_hello_complete = false;
        self.hello = [false; 2];
        self.has_retried = false;
        self.last_seen = now;
        if let Some(keys) = keys {
            self.keys = Some(keys);
            self.initial_dcid.clone_from(&header.dcid);
            self.original_dcid.clone_from(&header.dcid);
        }
    }

    /// Initial keys of this connection, for per-datagram reuse.
    pub fn initial_keys(&self) -> Option<&QuicKeys> {
        self.keys.as_ref()
    }

    /// Initial keys exist only for IETF QUIC versions.
    pub fn is_ietf(&self) -> bool {
        self.keys.is_some()
    }

    /// Size of the retained ClientHello copy.
    pub fn recorded_client_hello_len(&self) -> usize {
        self.client_hello.len()
    }

    pub fn supported(&self, header: &QuicHeader) -> bool {
        self.keys.is_some() || header.version.is_gquic() || !header.flags.is_long
    }

    pub fn matches(&self, header: &QuicHeader, to_server: bool) -> bool {
        if self.version != u32::from(header.version) {
            return false;
        }
        if self.keys.is_none() {
            // Legacy gQUIC has no Initial key derivation and may omit SCIDs.
            return self.initial_dcid == header.dcid
                || (!to_server && self.initial_dcid == header.scid);
        }
        if to_server {
            self.client_scid == header.scid
                && (self.initial_dcid == header.dcid
                    || self.original_dcid == header.dcid
                    || self.server_scid.as_deref() == Some(header.dcid.as_slice()))
        } else {
            self.client_scid == header.dcid
                && self
                    .server_scid
                    .as_deref()
                    .is_none_or(|scid| scid == header.scid)
        }
    }

    pub fn hello_done(&self, to_server: bool) -> bool {
        self.hello[usize::from(!to_server)]
    }

    /// A client may already use a server SCID whose Initial was not captured.
    /// Matching only the client SCID requires successful trial decryption.
    pub fn may_match_client_initial(&self, header: &QuicHeader) -> bool {
        self.keys.is_some()
            && self.server_scid.is_none()
            && self.version == u32::from(header.version)
            && self.client_scid == header.scid
    }

    /// Compare the packet's client CRYPTO frames with the recorded ClientHello
    /// (RFC 9000 2.2). Returns `None` while they continue it: a retransmission,
    /// or bytes past its end, as a HelloRetryRequest second ClientHello. A
    /// difference means a new connection reusing the IDs of this one; the
    /// returned prefix length is what the peer has already sent of the new
    /// ClientHello, so reassembly can be seeded with it.
    pub fn check_client_hello(&mut self, data: &QuicData) -> Option<usize> {
        if self.client_hello.is_empty() {
            return None;
        }
        let mut lowest = usize::MAX;
        let mut differs = false;
        let mut matched: Vec<(usize, usize)> = Vec::new();
        for frame in &data.frames {
            let Frame::CryptoFrag(frag) = frame else {
                continue;
            };
            let start = usize::try_from(frag.offset).unwrap_or(usize::MAX);
            if start >= self.client_hello.len() {
                // Continuation of the CRYPTO stream, not a new ClientHello:
                // after a HelloRetryRequest the client sends a second
                // ClientHello past the recorded one, and a new connection
                // always starts its stream at offset 0. With a copy cut short
                // by the flow budget these bytes are unverifiable: fail closed.
                if !self.client_hello_complete {
                    differs = true;
                }
                continue;
            }
            lowest = lowest.min(start);
            // Only the part inside the recorded Hello is comparable. A
            // fragment may cross its end after a HelloRetryRequest: the tail
            // of the first ClientHello coalesced with the second one.
            let frag_end = start.checked_add(frag.data.len()).unwrap_or(usize::MAX);
            if frag_end > self.client_hello.len() && !self.client_hello_complete {
                // Bytes past a cut-short copy are unverifiable: fail closed.
                differs = true;
                continue;
            }
            let end = frag_end.min(self.client_hello.len());
            if self.client_hello[start..end] == frag.data[..end - start] {
                matched.push((start, end));
            } else {
                differs = true;
            }
        }
        if differs {
            // The seed stops at the packet's lowest offset: bytes below it were
            // sent by the peer before this packet and are recorded.
            return Some(self.client_hello_seen.min(lowest));
        }
        matched.sort_unstable();
        for (start, end) in matched {
            if start <= self.client_hello_seen {
                self.client_hello_seen = self.client_hello_seen.max(end);
            }
        }
        None
    }

    /// Hold client CRYPTO fragments that continue the stream past the
    /// recorded Hello. They are only a HelloRetryRequest continuation or the
    /// tail of a new connection sent before its head.
    pub fn hold_client_tail(
        &mut self, data: &QuicData, budget: &mut usize,
    ) -> Result<(), QuicEvent> {
        if self.client_hello.is_empty() {
            return Ok(());
        }
        let recorded = self.client_hello.len() as u64;
        for frame in &data.frames {
            if let Frame::CryptoFrag(frag) = frame {
                // A continuation, or a crossing fragment whose outside part is
                // only known after a differing head shows the reuse: hold the
                // whole range.
                if frag.offset >= recorded || frag.offset + frag.data.len() as u64 > recorded {
                    // Losing it can cost the new ClientHello later, so surface
                    // the limit failure instead of discarding it.
                    self.crypto[0].insert(frag.offset, &frag.data, budget)?;
                }
            }
        }
        Ok(())
    }

    /// Move the held stream tail out for a replacement context.
    pub fn take_client_tail(&mut self, budget: &mut usize) -> Vec<(u64, Vec<u8>)> {
        self.crypto[0].take_from(0, budget)
    }

    /// Seed client reassembly with a fragment of a new ClientHello.
    pub fn seed_client_fragment(
        &mut self, offset: u64, data: &[u8], budget: &mut usize,
    ) -> Result<(), QuicEvent> {
        self.crypto[0].insert(offset, data, budget)
    }

    /// The parts of this packet that lie inside the recorded ClientHello and
    /// match it, for seeding a replacement context.
    pub fn matched_client_hello_parts(&self, data: &QuicData) -> Vec<(u64, Vec<u8>)> {
        let recorded = self.client_hello.len() as u64;
        let mut parts = Vec::new();
        for frame in &data.frames {
            if let Frame::CryptoFrag(frag) = frame {
                if frag.offset >= recorded {
                    continue;
                }
                let len = (recorded - frag.offset).min(frag.data.len() as u64) as usize;
                if self.client_hello[frag.offset as usize..frag.offset as usize + len]
                    == frag.data[..len]
                {
                    parts.push((frag.offset, frag.data[..len].to_vec()));
                }
            }
        }
        parts
    }

    /// The first `len` bytes of the recorded ClientHello.
    pub fn client_hello_prefix(&self, len: usize) -> Vec<u8> {
        self.client_hello[..len.min(self.client_hello.len())].to_vec()
    }

    /// Seed client reassembly with bytes the peer already sent for a new
    /// connection that reuses the connection IDs of a completed one.
    pub fn seed_client_hello(&mut self, seed: &[u8], budget: &mut usize) -> Result<(), QuicEvent> {
        self.crypto[0].insert(0, seed, budget)
    }

    pub fn complete(&self) -> bool {
        self.hello[0] && self.hello[1]
    }

    /// Refresh the idle timeout on accepted traffic.
    pub fn touch(&mut self, now: Duration) {
        self.last_seen = self.last_seen.max(now);
    }

    /// Bytes currently buffered for CRYPTO reassembly, both directions.
    pub fn buffered_crypto(&self) -> usize {
        self.crypto.iter().map(CryptoReassembly::buffered).sum()
    }

    pub fn decode(
        &self, header: &QuicHeader, to_server: bool, packet: &[u8], payload: &[u8], hlen: usize,
    ) -> Result<QuicData, QuicEvent> {
        let mut output = Vec::new();
        let data = if let Some(keys) = &self.keys {
            let len = decrypt_initial(keys, to_server, header, payload, packet, hlen, &mut output)
                .map_err(|_| QuicEvent::FailedDecrypt)?;
            output.truncate(len);
            output.as_slice()
        } else {
            payload
        };
        QuicData::from_bytes(data).map_err(|_| QuicEvent::ErrorOnData)
    }

    /// Decode with the connection keys, holding an adopted Retry provisional:
    /// a client Initial that authenticates only under the pre-Retry keys
    /// revokes a Retry that was forged or never delivered by the real
    /// server, restoring the IDs and keys from before it.
    pub fn decode_with_retry_fallback(
        &mut self, header: &QuicHeader, to_server: bool, packet: &[u8], payload: &[u8], hlen: usize,
    ) -> Result<QuicData, QuicEvent> {
        match self.decode(header, to_server, packet, payload, hlen) {
            Ok(data) => {
                if to_server && header.ty == QuicType::Initial {
                    self.retry_fallback = None;
                }
                Ok(data)
            }
            Err(e) => {
                if to_server && header.ty == QuicType::Initial {
                    if let Some((dcid, keys)) = self.retry_fallback.clone() {
                        if dcid == header.dcid {
                            if let Some(keys) = keys {
                                let mut output = Vec::new();
                                if let Ok(len) = decrypt_initial(
                                    &keys,
                                    to_server,
                                    header,
                                    payload,
                                    packet,
                                    hlen,
                                    &mut output,
                                ) {
                                    output.truncate(len);
                                    if let Ok(data) = QuicData::from_bytes(&output) {
                                        self.initial_dcid = dcid;
                                        self.keys = Some(keys);
                                        self.retry_fallback = None;
                                        self.has_retried = false;
                                        return Ok(data);
                                    }
                                }
                            }
                        }
                    }
                }
                Err(e)
            }
        }
    }

    /// `budget` is the remaining CRYPTO buffer space of the flow. It is
    /// reduced by the bytes the fragments of this packet actually add.
    pub fn ingest(
        &mut self, data: &mut QuicData, header: &QuicHeader, to_server: bool, now: Duration,
        budget: &mut usize, hello_budget: &mut usize,
    ) -> Result<(), QuicEvent> {
        let dir = usize::from(!to_server);
        if !data.frames.iter().any(|f| matches!(f, Frame::Crypto(_))) {
            for frame in &data.frames {
                if let Frame::CryptoFrag(frag) = frame {
                    self.crypto[dir].insert(frag.offset, &frag.data, budget)?;
                }
            }
            if let Some((hello, raw)) = self.crypto[dir].hello()? {
                if dir == 0 {
                    let keep = raw.len().min(*hello_budget);
                    self.client_hello_complete = keep == raw.len();
                    self.client_hello = raw[..keep].to_vec();
                    *hello_budget -= keep;
                }
                data.frames.push(hello);
            }
        }
        if data.frames.iter().any(|f| matches!(f, Frame::Crypto(_))) {
            self.hello[dir] = true;
            self.crypto[dir].clear();
        }
        if !to_server && self.keys.is_some() {
            self.server_scid = Some(header.scid.clone());
        }
        self.last_seen = self.last_seen.max(now);
        Ok(())
    }

    /// Cheap part of Retry matching, before the integrity check.
    pub fn retry_candidate(&self, header: &QuicHeader) -> bool {
        self.version == u32::from(header.version)
            && header.dcid == self.client_scid
            && !self.has_retried
            && self.server_scid.is_none()
            && header.scid != self.initial_dcid
    }

    pub fn accepts_retry(&self, header: &QuicHeader, packet: &[u8]) -> bool {
        self.version == u32::from(header.version)
            && header.dcid == self.client_scid
            && !self.has_retried
            && self.server_scid.is_none()
            && header.scid != self.initial_dcid
            && verify_retry(self.version, &self.original_dcid, packet)
    }

    pub fn retry(&mut self, header: &QuicHeader, now: Duration) {
        self.retry_fallback = Some((self.initial_dcid.clone(), self.keys.clone()));
        self.initial_dcid.clone_from(&header.scid);
        self.keys = quic_keys_initial(self.version, &self.initial_dcid);
        self.crypto = Default::default();
        self.hello = [false; 2];
        self.has_retried = true;
        self.last_seen = self.last_seen.max(now);
    }
}
