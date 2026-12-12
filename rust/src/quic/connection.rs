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
    frames::{Frame, QuicTlsExtension, StreamTag},
    parser::{QuicData, QuicHeader, QuicType},
    quic::QuicEvent,
    reassembly::CryptoReassembly,
};
use std::time::Duration;
use tls_parser::{TlsCipherSuiteID, TlsExtensionType};

/// A connection is local to its UDP flow; CID migration across flows is not tracked.
/// How a client Initial under retained keys relates to the ClientHello.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum HelloCheck {
    Same,
    Changed,
    Unverifiable,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RetryDecision {
    Release,
    ReleaseServer,
    InspectUnconfirmed,
    Hold,
}

const MAX_OVERLAYS_PER_DIRECTION: usize = 8;

/// Handshake state held back when a Retry is adopted. The Retry tag is
/// computable by anyone who saw the original DCID, so the Retry keys become
/// final only once a packet authenticates with them; until then any Initial
/// they fail to decrypt is retried with this state.
#[derive(Clone)]
struct RetryFallback {
    initial_dcid: Vec<u8>,
    keys: Option<QuicKeys>,
    crypto: [CryptoReassembly; 2],
    conflict_crypto: [Option<CryptoReassembly>; 2],
    conflict_tail: [Option<CryptoReassembly>; 2],
    hello: [bool; 2],
    /// The retained ClientHello copy at adoption: the decoy comparison
    /// reference, which packets under the Retry keys must not overwrite.
    client_hello: Vec<u8>,
    client_hello_len: usize,
    client_hello_complete: bool,
}

pub(super) struct QuicConnection {
    pub version: u32,
    pub client_scid: Vec<u8>,
    pub original_dcid: Vec<u8>,
    initial_dcid: Vec<u8>,
    server_scid: Option<Vec<u8>>,
    keys: Option<QuicKeys>,
    /// The state held back while a Retry is unconfirmed; see RetryFallback.
    retry_fallback: Option<Box<RetryFallback>>,
    /// Transactions held back from a connection whose adopted Retry is
    /// unconfirmed. Incomplete hellos stay retractable while the Retry is
    /// provisional. A complete but uncertified hello is inspected and
    /// flagged; a revoke drops any still-held records unseen.
    pending_txs: Vec<(QuicHeader, QuicData, bool)>,
    /// The held transactions were released because CRYPTO under the Retry
    /// keys matched the stream seen before it; see `retry_decision`.
    retry_released: bool,
    /// A Retry was not confirmed in the last decode; consumed by the parser
    /// for the `retry_unconfirmed` event once per occurrence.
    unconfirmed_pending: bool,
    /// Whether `retry_unconfirmed` was already emitted for this connection.
    retry_event_emitted: bool,
    conflict_pending: bool,
    conflict_replace: bool,
    /// Diagnostic conflict-replacement count, saturated at the historical
    /// overlay limit. Candidate replacement itself is bounded by packet size.
    overlay_attempts: [usize; 2],
    crypto: [CryptoReassembly; 2],
    /// Oldest conflicting stream, retained beside the newest primary stream.
    conflict_crypto: [Option<CryptoReassembly>; 2],
    /// A conflicting non-ClientHello tail, kept separately from both starts.
    conflict_tail: [Option<CryptoReassembly>; 2],
    /// Raw client CRYPTO stream bytes the ClientHello was parsed from. A new
    /// connection reusing the IDs of this one carries different bytes.
    client_hello: Vec<u8>,
    /// Length of the ClientHello the peer sent, even if the copy is truncated.
    client_hello_len: usize,
    /// Whether the whole ClientHello was retained (not cut by the flow budget).
    client_hello_complete: bool,
    hello: [bool; 2],
    has_retried: bool,
    pub last_seen: Duration,
}

fn frame_retained_len(frame: &Frame) -> usize {
    let mut size = 0;
    match frame {
        Frame::CryptoFrag(frag) => size += frag.data.capacity(),
        Frame::Unknown(data) => size += data.capacity(),
        Frame::Stream(stream) => {
            size += stream.stream_id.capacity() + stream.offset.capacity();
            if let Some(tags) = &stream.tags {
                size += tags.capacity() * std::mem::size_of::<(StreamTag, Vec<u8>)>();
                for (_, value) in tags {
                    size += value.capacity();
                }
            }
        }
        Frame::Crypto(crypto) => {
            size += crypto.ciphers.capacity() * std::mem::size_of::<TlsCipherSuiteID>();
            size += crypto.extv.capacity() * std::mem::size_of::<QuicTlsExtension>();
            for extension in &crypto.extv {
                size += extension.values.capacity() * std::mem::size_of::<Vec<u8>>();
                for value in &extension.values {
                    size += value.capacity();
                }
            }
            if let Some(ja3) = &crypto.ja3 {
                size += ja3.capacity();
            }
            if let Some(hs) = &crypto.hs {
                size += hs.ciphersuites.capacity() * std::mem::size_of::<TlsCipherSuiteID>();
                size += hs.extensions.capacity() * std::mem::size_of::<TlsExtensionType>();
                size += hs.signature_algorithms.capacity() * std::mem::size_of::<u16>();
                size += hs.alpns.capacity() * std::mem::size_of::<Vec<u8>>();
                for alpn in &hs.alpns {
                    size += alpn.capacity();
                }
            }
        }
        _ => {}
    }
    size
}

fn pending_tx_len(header: &QuicHeader, data: &QuicData) -> usize {
    let mut size = std::mem::size_of_val(header) + std::mem::size_of_val(data);
    size += header.dcid.capacity() + header.scid.capacity() + header.version_buf.capacity();
    size += data.frames.capacity() * std::mem::size_of::<Frame>();
    for frame in &data.frames {
        size += frame_retained_len(frame);
    }
    size
}

fn crypto_stream<'a>(hello: &'a [u8], re: &'a CryptoReassembly) -> Vec<(u64, &'a [u8])> {
    if hello.is_empty() {
        re.ranges_view().collect()
    } else {
        vec![(0, hello)]
    }
}

/// Length of the contiguous prefix present and equal in both streams.
fn certified_prefix(cur: &[(u64, &[u8])], snap: &[(u64, &[u8])]) -> usize {
    let (mut ci, mut si) = (0, 0);
    let mut pos = 0u64;
    while ci < cur.len() && si < snap.len() {
        let (co, cd) = cur[ci];
        let (so, sd) = snap[si];
        let ce = co.saturating_add(cd.len() as u64);
        let se = so.saturating_add(sd.len() as u64);
        if pos < co || pos < so || pos >= ce || pos >= se {
            break;
        }
        let end = ce.min(se);
        let len = (end - pos) as usize;
        let coff = (pos - co) as usize;
        let soff = (pos - so) as usize;
        if let Some(i) = cd[coff..coff + len]
            .iter()
            .zip(&sd[soff..soff + len])
            .position(|(a, b)| a != b)
        {
            return (pos + i as u64) as usize;
        }
        pos = end;
        if pos == ce {
            ci += 1;
        }
        if pos == se {
            si += 1;
        }
    }
    usize::try_from(pos).unwrap_or(usize::MAX)
}

/// Copy the contiguous prefix of a range stream, stopping at a gap.
fn prefix_bytes(stream: &[(u64, &[u8])], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for (offset, data) in stream {
        let offset = usize::try_from(*offset).unwrap_or(usize::MAX);
        if offset > out.len() {
            break;
        }
        let skip = out.len() - offset;
        if skip >= data.len() {
            continue;
        }
        let take = (data.len() - skip).min(len - out.len());
        out.extend_from_slice(&data[skip..skip + take]);
        if out.len() == len {
            break;
        }
    }
    out
}

/// Locate the last complete server_name extension in a possibly incomplete
/// ClientHello. The returned range includes the extension header.
fn server_name_extension(hello: &[u8]) -> Option<(usize, usize)> {
    fn take<'a>(input: &'a [u8], cursor: &mut usize, len: usize) -> Option<&'a [u8]> {
        let end = cursor.checked_add(len)?;
        let out = input.get(*cursor..end)?;
        *cursor = end;
        Some(out)
    }

    if hello.len() < 4 || hello[0] != 1 {
        return None;
    }
    let body_len = ((hello[1] as usize) << 16) | ((hello[2] as usize) << 8) | hello[3] as usize;
    let declared_end = 4usize.checked_add(body_len)?;
    let input = &hello[..hello.len().min(declared_end)];
    let mut cursor = 4;
    take(input, &mut cursor, 2 + 32)?;
    let session_len = take(input, &mut cursor, 1)?[0] as usize;
    take(input, &mut cursor, session_len)?;
    let cipher_len = u16::from_be_bytes(take(input, &mut cursor, 2)?.try_into().ok()?) as usize;
    take(input, &mut cursor, cipher_len)?;
    let compression_len = take(input, &mut cursor, 1)?[0] as usize;
    take(input, &mut cursor, compression_len)?;
    let extensions_len = u16::from_be_bytes(take(input, &mut cursor, 2)?.try_into().ok()?) as usize;
    let extensions_end = cursor.checked_add(extensions_len)?.min(input.len());
    let mut found = None;

    while cursor < extensions_end {
        let start = cursor;
        let header = take(input, &mut cursor, 4)?;
        let ty = u16::from_be_bytes([header[0], header[1]]);
        let len = u16::from_be_bytes([header[2], header[3]]) as usize;
        let end = cursor.checked_add(len)?;
        if end > extensions_end {
            return None;
        }
        if ty == 0 {
            let data = &input[cursor..end];
            if data.len() < 2 {
                return None;
            }
            let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
            let list_end = 2usize.checked_add(list_len)?;
            if list_end > data.len() {
                return None;
            }
            let mut p = 2;
            let mut has_host_name = false;
            while p < list_end {
                if p + 3 > list_end {
                    return None;
                }
                let name_type = data[p];
                let name_len = u16::from_be_bytes([data[p + 1], data[p + 2]]) as usize;
                p += 3;
                let name_end = p.checked_add(name_len)?;
                if name_end > list_end {
                    return None;
                }
                if name_type == 0 {
                    has_host_name = true;
                    break;
                }
                p = name_end;
            }
            if !has_host_name {
                return None;
            }
            // QUIC keeps the last server_name extension. Return that one so
            // certification covers the name that will actually be logged.
            found = Some((start, end));
        }
        cursor = end;
    }
    found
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
            pending_txs: Vec::new(),
            retry_released: false,
            unconfirmed_pending: false,
            retry_event_emitted: false,
            conflict_pending: false,
            conflict_replace: false,
            overlay_attempts: [0, 0],
            crypto: Default::default(),
            conflict_crypto: [None, None],
            conflict_tail: [None, None],
            client_hello: Vec::new(),
            client_hello_len: 0,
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
        self.conflict_crypto = [None, None];
        self.conflict_tail = [None, None];
        self.retry_fallback = None;
        self.pending_txs = Vec::new();
        self.retry_released = false;
        self.unconfirmed_pending = false;
        self.retry_event_emitted = false;
        self.conflict_pending = false;
        self.conflict_replace = false;
        self.overlay_attempts = [0, 0];
        self.client_hello = Vec::new();
        self.client_hello_len = 0;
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

    /// Whether this context may be evicted at the connection limit. Keyless
    /// gQUIC contexts with a parsed ClientHello are evictable even when the
    /// peer's ServerHello was not captured.
    pub fn evictable(&self) -> bool {
        self.settled() || (self.keys.is_none() && self.hello[0])
    }

    /// Size of the retained ClientHello copies, including the Retry snapshot.
    pub fn recorded_client_hello_len(&self) -> usize {
        self.client_hello.len()
            + self
                .retry_fallback
                .as_ref()
                .map_or(0, |f| f.client_hello.len())
    }

    pub fn supported(&self, header: &QuicHeader) -> bool {
        self.keys.is_some() || header.version.is_gquic() || !header.flags.is_long
    }

    pub fn matches(&self, header: &QuicHeader, to_server: bool) -> bool {
        if self.version != u32::from(header.version) {
            return false;
        }
        // While a Retry is unconfirmed its SCID (and any server SCID learned
        // from packets under its keys) is attacker-chosen, so a to-client
        // Initial must still reach the connection to be able to revoke it.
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
                && (self.retry_fallback.is_some()
                    || self
                        .server_scid
                        .as_deref()
                        .is_none_or(|scid| scid == header.scid))
        }
    }

    /// Whether the packet's IDs identify this connection exactly, rather than
    /// merely matching a loose trial candidate.
    pub fn exact_id_match(&self, header: &QuicHeader, to_server: bool) -> bool {
        if to_server {
            self.client_scid == header.scid
                && (self.initial_dcid == header.dcid
                    || self.original_dcid == header.dcid
                    || self.server_scid.as_deref() == Some(header.dcid.as_slice()))
        } else {
            self.client_scid == header.dcid
                && self.server_scid.as_deref() == Some(header.scid.as_slice())
        }
    }

    pub fn hello_done(&self, to_server: bool) -> bool {
        self.hello[usize::from(!to_server)]
    }

    /// A client may already use a server SCID whose Initial was not captured.
    /// Matching only the client SCID requires successful trial decryption.
    pub fn may_match_client_initial(&self, header: &QuicHeader) -> bool {
        self.keys.is_some()
            && (self.server_scid.is_none() || self.retry_fallback.is_some())
            && self.version == u32::from(header.version)
            && self.client_scid == header.scid
    }

    /// RFC 9000 2.2: data at a given stream offset must not change. Compares
    /// the packet's client CRYPTO bytes inside the ClientHello the peer sent.
    pub fn check_client_hello(&self, data: &QuicData) -> HelloCheck {
        let len = self.client_hello_len as u64;
        if len == 0 {
            return HelloCheck::Same;
        }
        let mut check = HelloCheck::Same;
        for frame in &data.frames {
            let Frame::CryptoFrag(frag) = frame else {
                continue;
            };
            if frag.offset >= len {
                // Past the ClientHello: a continuation (e.g. HRR CH2).
                continue;
            }
            // After a HelloRetryRequest one frame can resend CH1's tail with
            // CH2's head: only the part inside the ClientHello is compared.
            let end = (frag.offset + frag.data.len() as u64).min(len);
            if end > self.client_hello.len() as u64 {
                // The copy is truncated: the byte cannot be verified.
                check = HelloCheck::Unverifiable;
                continue;
            }
            let (start, end) = (frag.offset as usize, end as usize);
            if self.client_hello[start..end] != frag.data[..end - start] {
                return HelloCheck::Changed;
            }
        }
        check
    }

    /// Both Hellos have been inspected and the Retry is no longer provisional.
    pub fn complete(&self) -> bool {
        self.hello[0] && self.hello[1] && (self.retry_fallback.is_none() || self.retry_released)
    }

    /// Whether retransmissions and eviction may treat the connection as
    /// settled. An inspected uncertified Hello qualifies without making the
    /// connection complete for encryption bypass while the Retry is provisional.
    pub fn settled(&self) -> bool {
        self.complete() || (self.hello[0] && self.hello[1] && self.retry_event_emitted)
    }

    /// Take the pending conflicting-packet notification. `Some(true)` means
    /// the newer complete hello replaces the old partial state; `Some(false)`
    /// means the conflicting packet was discarded.
    pub fn take_conflict_pending(&mut self) -> Option<bool> {
        if !self.conflict_pending {
            return None;
        }
        self.conflict_pending = false;
        Some(std::mem::take(&mut self.conflict_replace))
    }

    /// Refresh the idle timeout on accepted traffic.
    pub fn touch(&mut self, now: Duration) {
        self.last_seen = self.last_seen.max(now);
    }

    /// Bytes currently buffered for CRYPTO reassembly, both directions,
    /// including the snapshot retained while a Retry is unconfirmed.
    pub fn buffered_crypto(&self) -> usize {
        self.crypto
            .iter()
            .map(CryptoReassembly::buffered)
            .sum::<usize>()
            + self
                .conflict_crypto
                .iter()
                .flatten()
                .map(CryptoReassembly::buffered)
                .sum::<usize>()
            + self
                .conflict_tail
                .iter()
                .flatten()
                .map(CryptoReassembly::buffered)
                .sum::<usize>()
            + self
                .retry_fallback
                .as_ref()
                .map_or(0, |f| f.crypto.iter().map(CryptoReassembly::buffered).sum())
    }

    /// Bytes retained for CRYPTO reassembly and held transactions. The flow
    /// budget uses this so held packet data cannot bypass the CRYPTO limit.
    pub fn retained_bytes(&self) -> usize {
        self.buffered_crypto()
            + self
                .pending_txs
                .iter()
                .map(|(h, d, _)| pending_tx_len(h, d))
                .sum::<usize>()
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
                // Success under the Retry keys proves nothing: any attacker
                // who forged the Retry (its tag is computable by anyone who
                // saw the DCID) can also derive these keys and forge one
                // Initial with them. The snapshot therefore survives until
                // revoked or until the connection ends.
                Ok(data)
            }
            Err(e) => {
                if header.ty == QuicType::Initial && self.has_retried {
                    if let Some(f) = self.retry_fallback.take() {
                        let trial = f.keys.as_ref().and_then(|keys| {
                            let mut output = Vec::new();
                            let len = decrypt_initial(
                                keys,
                                to_server,
                                header,
                                payload,
                                packet,
                                hlen,
                                &mut output,
                            )
                            .ok()?;
                            output.truncate(len);
                            QuicData::from_bytes(&output).ok()
                        });
                        if let Some(data) = trial {
                            // A Retry that never reached the endpoints: revoke
                            // it in either direction and to any DCID, and
                            // restore the handshake state as if it had not been
                            // seen.
                            self.initial_dcid.clone_from(&f.initial_dcid);
                            self.server_scid = None;
                            self.keys.clone_from(&f.keys);
                            self.crypto = f.crypto;
                            self.conflict_crypto = f.conflict_crypto;
                            self.conflict_tail = f.conflict_tail;
                            self.hello = f.hello;
                            self.client_hello = f.client_hello;
                            self.client_hello_len = f.client_hello_len;
                            self.client_hello_complete = f.client_hello_complete;
                            self.has_retried = false;
                            self.retry_fallback = None;
                            self.pending_txs = Vec::new();
                            self.unconfirmed_pending = true;
                            return Ok(data);
                        }
                        self.retry_fallback = Some(f);
                    }
                }
                Err(e)
            }
        }
    }

    /// True while an adopted Retry has not been (and cannot yet be)
    /// confirmed: its packets must stay retractable.
    pub fn unconfirmed(&self) -> bool {
        self.retry_fallback.is_some()
    }

    /// Hold this packet's transaction while its connection's Retry is
    /// unconfirmed. The entry and byte limits both apply: oldest records are
    /// flushed to make room, and a new record is dropped if it cannot fit.
    pub fn note_pending_tx(
        &mut self, header: QuicHeader, data: QuicData, to_server: bool, budget: &mut usize,
    ) -> Vec<(QuicHeader, QuicData, bool)> {
        let incoming = pending_tx_len(&header, &data);
        let mut flushed = Vec::new();
        while !self.pending_txs.is_empty() && (self.pending_txs.len() >= 32 || incoming > *budget) {
            let old = self.pending_txs.remove(0);
            *budget = (*budget).saturating_add(pending_tx_len(&old.0, &old.1));
            flushed.push(old);
        }
        if incoming > *budget || self.pending_txs.len() >= 32 {
            return flushed;
        }
        *budget = (*budget).saturating_sub(incoming);
        self.pending_txs.push((header, data, to_server));
        flushed
    }

    pub fn take_pending_txs(&mut self) -> Vec<(QuicHeader, QuicData, bool)> {
        std::mem::take(&mut self.pending_txs)
    }

    /// Drop held records for an unconfirmed Retry that is being discarded,
    /// returning the last held header for a visibility event.
    pub fn take_unconfirmed_for_event(&mut self) -> Option<QuicHeader> {
        if !self.unconfirmed()
            || self.retry_released
            || self.pending_txs.is_empty()
            || self.retry_event_emitted
        {
            if self.retry_event_emitted {
                self.pending_txs.clear();
            }
            return None;
        }
        self.retry_event_emitted = true;
        let header = self.pending_txs.last().unwrap().0.clone();
        self.pending_txs.clear();
        Some(header)
    }

    /// Decide whether held transactions may be released, a server response
    /// may be visible, an uncertified ClientHello must be inspected with
    /// `retry_unconfirmed`, or the packet must remain held.
    pub fn retry_decision(&self, to_server: bool) -> RetryDecision {
        let Some(f) = self.retry_fallback.as_deref() else {
            return RetryDecision::Release;
        };
        if !self.hello[0] {
            // Client records remain retractable, but a server response must
            // not disappear merely because the client hello is incomplete.
            return if to_server {
                RetryDecision::Hold
            } else {
                RetryDecision::ReleaseServer
            };
        }
        if !self.client_hello_complete {
            if !to_server {
                return RetryDecision::ReleaseServer;
            }
            // The hello was parsed even when its comparison copy exceeded the
            // retention budget. Inspect the packet rather than hiding it.
            return RetryDecision::InspectUnconfirmed;
        }
        let cur = crypto_stream(&self.client_hello, &self.crypto[0]);
        let snap = crypto_stream(&f.client_hello, &f.crypto[0]);
        if cur.is_empty() || snap.is_empty() {
            return RetryDecision::InspectUnconfirmed;
        }
        let mut equal = true;
        let mut overlap = 0usize;
        for (co, cd) in &cur {
            for (so, sd) in &snap {
                let lo = (*co).max(*so);
                let hi = ((*co).saturating_add(cd.len() as u64))
                    .min((*so).saturating_add(sd.len() as u64));
                if lo < hi {
                    overlap = overlap.saturating_add((hi - lo) as usize);
                    if cd[(lo - *co) as usize..(hi - *co) as usize]
                        != sd[(lo - *so) as usize..(hi - *so) as usize]
                    {
                        equal = false;
                    }
                }
            }
        }
        if overlap == 0 || !equal {
            return RetryDecision::InspectUnconfirmed;
        }
        let certified = certified_prefix(&cur, &snap);
        let current_len = cur.iter().map(|(_, d)| d.len()).sum::<usize>();
        let current_bytes = prefix_bytes(&cur, current_len);
        if let Some((_, end)) = server_name_extension(&current_bytes) {
            return if end <= certified {
                RetryDecision::Release
            } else {
                RetryDecision::InspectUnconfirmed
            };
        }
        // A hello without a usable server_name is released only when the
        // complete retained copies prove exact equality.
        if self.client_hello_complete
            && f.client_hello_complete
            && self.client_hello_len == f.client_hello_len
            && self.client_hello == f.client_hello
        {
            RetryDecision::Release
        } else {
            RetryDecision::InspectUnconfirmed
        }
    }

    /// The held transactions are released: the Retry keys carry the real
    /// handshake now, so later packets are recorded as they are parsed.
    pub fn release_retry(&mut self) {
        self.retry_released = true;
    }

    pub fn retry_released(&self) -> bool {
        self.retry_released
    }

    /// Consume a not-confirmed signal for the `retry_unconfirmed` event.
    /// Revocation has already dropped held transactions; inspection of an
    /// uncertified complete hello explicitly forces the event.
    pub fn take_retry_unconfirmed(&mut self, force: bool) -> bool {
        if self.retry_event_emitted {
            self.unconfirmed_pending = false;
            return false;
        }
        if !force && !self.unconfirmed_pending {
            return false;
        }
        self.retry_event_emitted = true;
        self.unconfirmed_pending = false;
        true
    }

    /// Preserve the oldest conflicting stream before replacing the primary.
    /// The clone is charged to the same flow budget as the primary buffer.
    fn preserve_conflict_backup(
        &mut self, dir: usize, fragments: &[(u64, &[u8])], budget: &mut usize, filter: bool,
    ) -> bool {
        if self.conflict_crypto[dir].is_some() {
            return true;
        }
        let backup = if filter {
            self.crypto[dir].conflict_backup(fragments.iter().copied())
        } else {
            self.crypto[dir].clone()
        };
        let len = backup.buffered();
        if len > *budget {
            return false;
        }
        *budget -= len;
        self.conflict_crypto[dir] = Some(backup);
        true
    }

    /// Replace the primary with only the incoming fragments while retaining
    /// the oldest backup. This is linear in the packet, not the retained stream.
    fn replace_conflict_current<'a, I>(
        &mut self, dir: usize, fragments: I, budget: &mut usize,
    ) -> Result<bool, QuicEvent>
    where
        I: IntoIterator<Item = (u64, &'a [u8])>,
    {
        let Some(backup) = self.conflict_crypto[dir].as_ref() else {
            return Ok(false);
        };
        let backup_len = backup.buffered();
        let tail_len = self.conflict_tail[dir]
            .as_ref()
            .map_or(0, CryptoReassembly::buffered);
        let old_total = self.crypto[dir].buffered() + backup_len + tail_len;
        let mut fresh = CryptoReassembly::default();
        let mut fresh_budget = usize::MAX;
        fresh.insert_many(fragments, &mut fresh_budget)?;
        let new_total = fresh.buffered() + backup_len + tail_len;
        let growth = new_total.saturating_sub(old_total);
        if growth > *budget {
            return Err(QuicEvent::CryptoFragTooLong);
        }
        *budget -= growth;
        self.crypto[dir] = fresh;
        self.conflict_pending = true;
        self.conflict_replace = true;
        Ok(true)
    }

    /// Keep a conflicting non-ClientHello tail without discarding either
    /// ClientHello candidate. Nonconflicting ranges are moved from the
    /// primary instead of cloned, and the budget is checked before the move.
    fn replace_conflict_tail(
        &mut self, dir: usize, fragments: &[(u64, &[u8])], budget: &mut usize,
    ) -> Result<(), QuicEvent> {
        let backup_len = self.conflict_crypto[dir]
            .as_ref()
            .map_or(0, CryptoReassembly::buffered);
        let old_tail_len = self.conflict_tail[dir]
            .as_ref()
            .map_or(0, CryptoReassembly::buffered);
        let old_total = self.crypto[dir].buffered() + backup_len + old_tail_len;
        let mut fresh = CryptoReassembly::default();
        let mut fresh_budget = usize::MAX;
        fresh.insert_many(fragments.iter().copied(), &mut fresh_budget)?;
        // Ranges moved from the primary cancel out of the total. The old tail
        // is replaced by the incoming fragments.
        let new_total = old_total.saturating_sub(old_tail_len) + fresh.buffered();
        let growth = new_total.saturating_sub(old_total);
        if growth > *budget {
            return Err(QuicEvent::CryptoFragTooLong);
        }
        self.crypto[dir].take_nonconflicting_into(&mut fresh, fragments.iter().copied());
        *budget -= growth;
        self.conflict_tail[dir] = Some(fresh);
        self.conflict_pending = true;
        self.conflict_replace = true;
        Ok(())
    }

    /// Select a complete valid hello from any retained candidate. If several
    /// are complete, the primary wins; conflict reporting stays with the
    /// packet that actually caused the conflict.
    fn take_crypto_hello(&mut self, dir: usize) -> Result<Option<(Frame, Vec<u8>)>, QuicEvent> {
        let had_alternate =
            self.conflict_crypto[dir].is_some() || self.conflict_tail[dir].is_some();
        let primary = self.crypto[dir].hello();
        let backup = self.conflict_crypto[dir]
            .as_ref()
            .map_or(Ok(None), |r| r.hello());
        let tail = self.conflict_tail[dir]
            .as_ref()
            .map_or(Ok(None), |r| r.hello());
        let mut selected = None;
        let mut first_error = None;
        for (index, result) in [primary, backup, tail].into_iter().enumerate() {
            match result {
                Ok(Some(hello)) => {
                    selected = Some((index, hello));
                    break;
                }
                Ok(None) => {}
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                }
            }
        }
        if let Some((index, (frame, raw))) = selected {
            match index {
                0 => {
                    if had_alternate {
                        self.conflict_crypto[dir] = None;
                        self.conflict_tail[dir] = None;
                    }
                }
                1 => {
                    let backup = self.conflict_crypto[dir].take().unwrap();
                    self.crypto[dir] = backup;
                    self.conflict_tail[dir] = None;
                }
                2 => {
                    let tail = self.conflict_tail[dir].take().unwrap();
                    self.crypto[dir] = tail;
                    self.conflict_crypto[dir] = None;
                }
                _ => unreachable!(),
            }
            return Ok(Some((frame, raw)));
        }
        if let Some(e) = first_error {
            Err(e)
        } else {
            Ok(None)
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
            let fragments = data
                .frames
                .iter()
                .filter_map(|frame| match frame {
                    Frame::CryptoFrag(frag) => Some((frag.offset, frag.data.as_slice())),
                    _ => None,
                })
                .collect::<Vec<_>>();
            let primary = self.crypto[dir].insert_many(fragments.iter().copied(), budget);
            if primary.is_ok() {
                // A packet that fits the primary can also belong to another
                // candidate. Offer it to all of them before selecting a hello.
                for candidate in [&mut self.conflict_crypto[dir], &mut self.conflict_tail[dir]] {
                    if let Some(candidate) = candidate.as_mut() {
                        let _ = candidate.insert_many(fragments.iter().copied(), budget);
                    }
                }
            }
            if let Err(primary_error) = primary {
                let mut candidate_accepted = false;
                if let Some(backup) = self.conflict_crypto[dir].as_mut() {
                    candidate_accepted = backup
                        .insert_many(fragments.iter().copied(), budget)
                        .is_ok();
                }
                if let Some(tail) = self.conflict_tail[dir].as_mut() {
                    candidate_accepted |=
                        tail.insert_many(fragments.iter().copied(), budget).is_ok();
                }
                if candidate_accepted {
                    self.conflict_pending = true;
                    self.conflict_replace = true;
                } else {
                    match primary_error {
                        QuicEvent::ErrorOnData if !self.hello[dir] => {
                            if CryptoReassembly::has_client_hello_prefix(fragments.iter().copied())
                            {
                                if !self.preserve_conflict_backup(dir, &fragments, budget, true) {
                                    self.conflict_pending = true;
                                    self.conflict_replace = false;
                                    return Ok(());
                                }
                                let backup_accepted =
                                    self.conflict_crypto[dir].as_mut().is_some_and(|backup| {
                                        backup
                                            .insert_many(fragments.iter().copied(), budget)
                                            .is_ok()
                                    });
                                if backup_accepted {
                                    self.conflict_pending = true;
                                    self.conflict_replace = true;
                                } else {
                                    // Keep the historical overlay counter as a
                                    // bounded diagnostic. Replacement itself only
                                    // copies the incoming packet; the three retained
                                    // candidate buffers are the actual work bound.
                                    self.overlay_attempts[dir] = self.overlay_attempts[dir]
                                        .saturating_add(1)
                                        .min(MAX_OVERLAYS_PER_DIRECTION);
                                    match self.replace_conflict_current(
                                        dir,
                                        fragments.iter().copied(),
                                        budget,
                                    ) {
                                        Ok(true) => {}
                                        Ok(false) | Err(QuicEvent::ErrorOnData) => {
                                            self.conflict_pending = true;
                                            self.conflict_replace = false;
                                            return Ok(());
                                        }
                                        Err(e) => return Err(e),
                                    }
                                }
                            } else {
                                // A non-ClientHello fragment may be the tail of
                                // a split stream. Preserve the whole primary as
                                // another candidate before moving ranges.
                                if !self.preserve_conflict_backup(dir, &fragments, budget, false) {
                                    self.conflict_pending = true;
                                    self.conflict_replace = false;
                                    return Ok(());
                                }
                                match self.replace_conflict_tail(dir, &fragments, budget) {
                                    Ok(()) => {}
                                    Err(QuicEvent::ErrorOnData) => {
                                        self.conflict_pending = true;
                                        self.conflict_replace = false;
                                        return Ok(());
                                    }
                                    Err(e) => return Err(e),
                                }
                            }
                        }
                        e => return Err(e),
                    }
                }
            }
            if let Some((hello, raw)) = self.take_crypto_hello(dir)? {
                if dir == 0 {
                    let keep = raw.len().min(*hello_budget);
                    self.client_hello_complete = keep == raw.len();
                    self.client_hello_len = raw.len();
                    self.client_hello = raw[..keep].to_vec();
                    *hello_budget -= keep;
                }
                data.frames.push(hello);
            }
        }
        if data.frames.iter().any(|f| matches!(f, Frame::Crypto(_))) {
            self.hello[dir] = true;
            self.crypto[dir].clear();
            self.conflict_crypto[dir] = None;
            self.conflict_tail[dir] = None;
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
        let fallback = RetryFallback {
            initial_dcid: self.initial_dcid.clone(),
            keys: self.keys.clone(),
            crypto: std::mem::take(&mut self.crypto),
            conflict_crypto: std::mem::take(&mut self.conflict_crypto),
            conflict_tail: std::mem::take(&mut self.conflict_tail),
            hello: self.hello,
            client_hello: std::mem::take(&mut self.client_hello),
            client_hello_len: self.client_hello_len,
            client_hello_complete: self.client_hello_complete,
        };
        self.retry_fallback = Some(Box::new(fallback));
        self.initial_dcid.clone_from(&header.scid);
        self.keys = quic_keys_initial(self.version, &self.initial_dcid);
        self.client_hello_len = 0;
        self.client_hello_complete = false;
        self.hello = [false; 2];
        self.has_retried = true;
        self.retry_released = false;
        self.last_seen = self.last_seen.max(now);
    }
}
