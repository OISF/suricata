/* Copyright (C) 2024-2026 Open Information Security Foundation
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

//! DTLS record layer and handshake parsing (RFC 6347, RFC 9147).
//! The record header adds an epoch and a 48 bit sequence number to the
//! TLS one; the handshake header adds a message sequence number.

use super::error::DtlsError;
use crate::handshake::HandshakeParams;
use crate::ja4::{JA4Impl, JA4};
use crate::tls::{tls_client_hello_ja3, tls_server_hello_ja3, ParsedTlsExtension};
use crate::tls_version::{
    DTLS_VERSION_10, DTLS_VERSION_10_DRAFT, DTLS_VERSION_12, DTLS_VERSION_13,
};
use std::collections::VecDeque;
use tls_parser::{
    parse_dtls_message_handshake, parse_tls_extensions, ClientHello, DTLSMessage,
    DTLSMessageHandshakeBody, TlsExtension, TlsExtensionType, TlsRecordType, TlsVersion,
};

/// Length of the DTLS 1.x record header, in bytes (RFC 6347 4.1).
pub const DTLS_RECORD_HDR_LEN: usize = 13;
/// Length of the DTLS handshake header, in bytes (RFC 6347 4.2.2).
pub const DTLS_HANDSHAKE_HDR_LEN: usize = 12;
/// RFC 9146 tls12_cid record content type: a DTLS 1.2 record protected
/// with a connection ID, which cannot be framed without the negotiated
/// CID length.
pub const DTLS_CONTENT_TYPE_TLS12_CID: u8 = 25;
/// RFC 9147 4/7 ack record content type: a DTLS 1.3 ACK carried in a
/// DTLSPlaintext record (the classic header), so it can arrive before
/// any handshake keys exist. Its body is a list of record numbers,
/// which this parser does not decode.
pub const DTLS_CONTENT_TYPE_ACK: u8 = 26;

/// DTLS handshake message types (RFC 6347 4.2.2, RFC 9147 5.2).
pub const DTLS_HS_HELLO_REQUEST: u8 = 0x00;
pub const DTLS_HS_CLIENT_HELLO: u8 = 0x01;
pub const DTLS_HS_SERVER_HELLO: u8 = 0x02;
pub const DTLS_HS_HELLO_VERIFY_REQUEST: u8 = 0x03;
pub const DTLS_HS_NEW_SESSION_TICKET: u8 = 0x04;
pub const DTLS_HS_END_OF_EARLY_DATA: u8 = 0x05;
pub const DTLS_HS_ENCRYPTED_EXTENSIONS: u8 = 0x08;
pub const DTLS_HS_REQUEST_CONNECTION_ID: u8 = 0x09;
pub const DTLS_HS_NEW_CONNECTION_ID: u8 = 0x0a;
pub const DTLS_HS_CERTIFICATE: u8 = 0x0b;
pub const DTLS_HS_SERVER_KEY_EXCHANGE: u8 = 0x0c;
pub const DTLS_HS_CERTIFICATE_REQUEST: u8 = 0x0d;
pub const DTLS_HS_SERVER_HELLO_DONE: u8 = 0x0e;
pub const DTLS_HS_CERTIFICATE_VERIFY: u8 = 0x0f;
pub const DTLS_HS_CLIENT_KEY_EXCHANGE: u8 = 0x10;
pub const DTLS_HS_FINISHED: u8 = 0x14;
pub const DTLS_HS_CERTIFICATE_STATUS: u8 = 0x16;
pub const DTLS_HS_KEY_UPDATE: u8 = 0x18;

/// Random field of a TLS 1.3 / DTLS 1.3 HelloRetryRequest: the
/// SHA-256 of "HelloRetryRequest" (RFC 8446 4.1.3, RFC 9147). A
/// ServerHello carrying it is a retry, not the final ServerHello.
pub const DTLS_HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Check if the handshake message type is a known DTLS type.
pub fn is_known_handshake_type(t: u8) -> bool {
    matches!(
        t,
        DTLS_HS_HELLO_REQUEST
            | DTLS_HS_CLIENT_HELLO
            | DTLS_HS_SERVER_HELLO
            | DTLS_HS_HELLO_VERIFY_REQUEST
            | DTLS_HS_NEW_SESSION_TICKET
            | DTLS_HS_END_OF_EARLY_DATA
            | DTLS_HS_ENCRYPTED_EXTENSIONS
            | DTLS_HS_REQUEST_CONNECTION_ID
            | DTLS_HS_NEW_CONNECTION_ID
            | DTLS_HS_CERTIFICATE
            | DTLS_HS_SERVER_KEY_EXCHANGE
            | DTLS_HS_CERTIFICATE_REQUEST
            | DTLS_HS_SERVER_HELLO_DONE
            | DTLS_HS_CERTIFICATE_VERIFY
            | DTLS_HS_CLIENT_KEY_EXCHANGE
            | DTLS_HS_FINISHED
            | DTLS_HS_CERTIFICATE_STATUS
            | DTLS_HS_KEY_UPDATE
    )
}

/// Name of a DTLS handshake message type, as used in the "type" field
/// of the eve "dtls" object.
pub fn handshake_type_name(t: u8) -> &'static str {
    match t {
        DTLS_HS_HELLO_REQUEST => "hello_request",
        DTLS_HS_CLIENT_HELLO => "client_hello",
        DTLS_HS_SERVER_HELLO => "server_hello",
        DTLS_HS_HELLO_VERIFY_REQUEST => "hello_verify_request",
        DTLS_HS_NEW_SESSION_TICKET => "new_session_ticket",
        DTLS_HS_END_OF_EARLY_DATA => "end_of_early_data",
        DTLS_HS_ENCRYPTED_EXTENSIONS => "encrypted_extensions",
        DTLS_HS_REQUEST_CONNECTION_ID => "request_connection_id",
        DTLS_HS_NEW_CONNECTION_ID => "new_connection_id",
        DTLS_HS_CERTIFICATE => "certificate",
        DTLS_HS_SERVER_KEY_EXCHANGE => "server_key_exchange",
        DTLS_HS_CERTIFICATE_REQUEST => "certificate_request",
        DTLS_HS_SERVER_HELLO_DONE => "server_hello_done",
        DTLS_HS_CERTIFICATE_VERIFY => "certificate_verify",
        DTLS_HS_CLIENT_KEY_EXCHANGE => "client_key_exchange",
        DTLS_HS_FINISHED => "finished",
        DTLS_HS_CERTIFICATE_STATUS => "certificate_status",
        DTLS_HS_KEY_UPDATE => "key_update",
        _ => "unknown",
    }
}

/// Name of a DTLS record content type, as used in the "type" field of
/// the eve "dtls" object for records that carry no handshake message.
pub fn record_type_name(t: TlsRecordType) -> &'static str {
    if t == TlsRecordType::ChangeCipherSpec {
        "change_cipher_spec"
    } else if t == TlsRecordType::Alert {
        "alert"
    } else if t == TlsRecordType::Handshake {
        "handshake"
    } else if t == TlsRecordType::ApplicationData {
        "application_data"
    } else if t == TlsRecordType::Heartbeat {
        "heartbeat"
    } else {
        "unknown"
    }
}

/// Check if the version is a valid DTLS record layer version, including
/// the DTLS 1.2 value a DTLS 1.3 plaintext record carries and the 0x0100
/// value of the early DTLS 1.0 drafts (RFC 6347 4.1, RFC 9147 5.3).
pub fn is_dtls_record_version(v: u16) -> bool {
    v == DTLS_VERSION_10
        || v == DTLS_VERSION_12
        || v == DTLS_VERSION_13
        || v == DTLS_VERSION_10_DRAFT
}

/// DTLS record header (RFC 6347 4.1, RFC 9147 4): the fixed 13 byte
/// header of DTLS 1.0/1.2, or the DTLS 1.3 unified header, which has no
/// content type or version field and a variable length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtlsRecordHeader {
    /// Cleartext content type. Absent from the DTLS 1.3 unified header
    /// (it rides in the encrypted inner plaintext); `dtls13` records
    /// carry 0 and no consumer should read it.
    pub content_type: TlsRecordType,
    /// Record layer version. The DTLS 1.3 unified header has no
    /// version field; its presence means the record is DTLS 1.3, so
    /// those records carry `DTLS_VERSION_13`.
    pub version: u16,
    /// Epoch. For DTLS 1.3 records this is the E field of the unified
    /// header: the low two bits of the connection epoch.
    pub epoch: u16,
    pub sequence_number: u64,
    pub length: u16,
    /// DTLS 1.3 protected record (unified header). Always a protected
    /// record; the payload is opaque.
    pub dtls13: bool,
}

impl DtlsRecordHeader {
    /// Parse a DTLS record header. Returns the remaining input after the
    /// full record, so that the caller can loop over multiple records in
    /// one datagram.
    pub fn from_bytes(input: &[u8]) -> Result<(&[u8], Self), DtlsError> {
        if input.is_empty() {
            return Err(DtlsError::Incomplete);
        }
        // DTLS 1.3 protected record: the first byte of the unified
        // header is 001CSLEE (RFC 9147 4, figure 3), a range that cannot
        // collide with the cleartext content types 20-24.
        if (input[0] & 0xe0) == 0x20 {
            return Self::from_unified(input);
        }
        if input.len() < DTLS_RECORD_HDR_LEN {
            return Err(DtlsError::Incomplete);
        }
        let content_type = TlsRecordType(input[0]);
        if !matches!(
            content_type,
            TlsRecordType::ChangeCipherSpec
                | TlsRecordType::Alert
                | TlsRecordType::Handshake
                | TlsRecordType::ApplicationData
                | TlsRecordType::Heartbeat
                | TlsRecordType(DTLS_CONTENT_TYPE_ACK)
        ) {
            return Err(DtlsError::InvalidRecord);
        }
        let version = u16::from_be_bytes([input[1], input[2]]);
        if !is_dtls_record_version(version) {
            return Err(DtlsError::InvalidRecord);
        }
        let epoch = u16::from_be_bytes([input[3], input[4]]);
        let sequence_number = u64::from_be_bytes([
            0, 0, input[5], input[6], input[7], input[8], input[9], input[10],
        ]);
        let length = u16::from_be_bytes([input[11], input[12]]);
        if input.len() < DTLS_RECORD_HDR_LEN + length as usize {
            return Err(DtlsError::Incomplete);
        }
        let header = DtlsRecordHeader {
            content_type,
            version,
            epoch,
            sequence_number,
            length,
            dtls13: false,
        };
        Ok((&input[DTLS_RECORD_HDR_LEN + length as usize..], header))
    }

    /// Parse a DTLS 1.3 DTLSCiphertext unified header (RFC 9147 4,
    /// figure 3):
    ///
    /// ```text
    ///  0 1 2 3 4 5 6 7
    /// +-+-+-+-+-+-+-+-+
    /// |0|0|1|C|S|L|E E|
    /// +-+-+-+-+-+-+-+-+
    /// | 8 or 16 bit   |   S: 0 = 8 bit, 1 = 16 bit sequence number
    /// | sequence      |
    /// +-+-+-+-+-+-+-+-+
    /// | 16 bit length |   L: length present; absent means the record
    /// | (if present)  |   runs to the end of the datagram
    /// +-+-+-+-+-+-+-+-+
    /// ```
    ///
    /// A set C bit (Connection ID, RFC 9146) cannot be framed here: the
    /// CID length is negotiated, so the record is returned as
    /// InvalidRecord, which the app layer skips without an event.
    fn from_unified(input: &[u8]) -> Result<(&[u8], Self), DtlsError> {
        let b0 = input[0];
        if b0 & 0x10 != 0 {
            return Err(DtlsError::InvalidRecord);
        }
        let seq16 = b0 & 0x08;
        let has_len = b0 & 0x04;
        let seq_len = if seq16 != 0 { 2 } else { 1 };
        let hdr_len = 1 + seq_len + if has_len != 0 { 2 } else { 0 };
        if input.len() < hdr_len {
            return Err(DtlsError::Incomplete);
        }
        let sequence_number = if seq16 != 0 {
            u16::from_be_bytes([input[1], input[2]]) as u64
        } else {
            input[1] as u64
        };
        let payload_len = if has_len != 0 {
            let length = u16::from_be_bytes([input[1 + seq_len], input[2 + seq_len]]);
            if input.len() < hdr_len + length as usize {
                return Err(DtlsError::Incomplete);
            }
            length as usize
        } else {
            // No length field: the record runs to the end of the
            // datagram (RFC 9147 4.3).
            input.len() - hdr_len
        };
        let header = DtlsRecordHeader {
            content_type: TlsRecordType(0),
            version: DTLS_VERSION_13,
            // E field: the low two bits of the connection epoch. The
            // record is protected regardless.
            epoch: (b0 & 0x03) as u16,
            sequence_number,
            length: payload_len.min(65535) as u16,
            dtls13: true,
        };
        Ok((&input[hdr_len + payload_len..], header))
    }
}

/// DTLS handshake header (RFC 6347 4.2.2, RFC 9147 5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtlsHandshakeHeader {
    pub msg_type: u8,
    /// Length of the full handshake message body.
    pub length: u32,
    pub message_seq: u16,
    pub fragment_offset: u32,
    pub fragment_length: u32,
}

impl DtlsHandshakeHeader {
    /// Parse a DTLS handshake header.
    ///
    /// Returns the remaining input after the fragment data.
    pub fn from_bytes(input: &[u8]) -> Result<(&[u8], Self), DtlsError> {
        if input.len() < DTLS_HANDSHAKE_HDR_LEN {
            return Err(DtlsError::Incomplete);
        }
        let msg_type = input[0];
        if !is_known_handshake_type(msg_type) {
            return Err(DtlsError::InvalidHandshake);
        }
        let length = ((input[1] as u32) << 16) | ((input[2] as u32) << 8) | (input[3] as u32);
        let message_seq = u16::from_be_bytes([input[4], input[5]]);
        let fragment_offset =
            ((input[6] as u32) << 16) | ((input[7] as u32) << 8) | (input[8] as u32);
        let fragment_length =
            ((input[9] as u32) << 16) | ((input[10] as u32) << 8) | (input[11] as u32);
        if fragment_offset + fragment_length > length {
            return Err(DtlsError::InvalidHandshake);
        }
        if input.len() < DTLS_HANDSHAKE_HDR_LEN + fragment_length as usize {
            return Err(DtlsError::Incomplete);
        }
        let header = DtlsHandshakeHeader {
            msg_type,
            length,
            message_seq,
            fragment_offset,
            fragment_length,
        };
        Ok((
            &input[DTLS_HANDSHAKE_HDR_LEN + fragment_length as usize..],
            header,
        ))
    }
}

/// Outcome of the DTLS protocol detection probe.
#[derive(Debug, PartialEq, Eq)]
pub enum DtlsProbe {
    /// The datagram starts with a DTLS record: this is DTLS.
    Match,
    /// The datagram cannot be a DTLS record: this is not DTLS.
    NoMatch,
    /// Not enough data to tell. Note that UDP application layer
    /// detection runs once per direction: the caller turns an
    /// undecided first datagram into a cached failure for that
    /// direction (src/app-layer.c, AppLayerHandleUdp), so this is
    /// not a promise of a later retry.
    NeedMore,
}

/// Check if the input starts with a plausible DTLS record, for protocol
/// detection. Fields are checked only as far as the datagram goes, so a
/// snaplen capture still detects and random UDP traffic does not.
pub fn dtls_probe(input: &[u8]) -> DtlsProbe {
    if input.len() < DTLS_RECORD_HDR_LEN {
        return DtlsProbe::NeedMore;
    }
    let content_type = TlsRecordType(input[0]);
    if !matches!(
        content_type,
        TlsRecordType::ChangeCipherSpec
            | TlsRecordType::Alert
            | TlsRecordType::Handshake
            | TlsRecordType::ApplicationData
            | TlsRecordType::Heartbeat
            | TlsRecordType(DTLS_CONTENT_TYPE_ACK)
    ) {
        return DtlsProbe::NoMatch;
    }
    let version = u16::from_be_bytes([input[1], input[2]]);
    if !is_dtls_record_version(version) {
        return DtlsProbe::NoMatch;
    }
    // The payload of a protected record is not cleartext (DTLS 1.3 even
    // obfuscates the length, RFC 9147 4.2.3.1): there is nothing left to
    // validate, and the record layer fields seen so far are DTLS.
    let epoch = u16::from_be_bytes([input[3], input[4]]);
    if epoch > 0 {
        return DtlsProbe::Match;
    }
    if content_type == TlsRecordType::Handshake {
        let hs = &input[DTLS_RECORD_HDR_LEN..];
        if !hs.is_empty() && !is_known_handshake_type(hs[0]) {
            return DtlsProbe::NoMatch;
        }
        if hs.len() >= DTLS_HANDSHAKE_HDR_LEN {
            if let Err(DtlsError::InvalidHandshake) = DtlsHandshakeHeader::from_bytes(hs) {
                return DtlsProbe::NoMatch;
            }
        }
    }
    DtlsProbe::Match
}

// Reassembly limits keep memory bounded against malicious traffic.

/// Maximum number of messages reassembled at the same time per
/// direction.
const DTLS_MAX_REASSEMBLY: usize = 16;
/// Maximum size of a single handshake message.
const DTLS_MAX_REASSEMBLY_MSG_LEN: usize = 65536;
/// Maximum number of fragments of a single message.
const DTLS_MAX_FRAGMENTS: usize = 512;
/// Maximum number of bytes buffered for incomplete messages per
/// direction, overhead included. The oldest messages are dropped when
/// it is exceeded.
const DTLS_MAX_REASSEMBLY_BYTES: usize = 128 * 1024;
/// Charged per fragment on top of its payload: the fragment list slot
/// and the Vec's heap overhead, so that 1 byte fragments cannot spend
/// the budget on overhead alone.
const DTLS_FRAG_OVERHEAD: usize = 64;
/// Maximum number of delivered messages remembered per direction, to
/// recognize retransmissions.
const DTLS_MAX_COMPLETED: usize = 32;

/// A single handshake message being reassembled from fragments.
struct DtlsReassemblyEntry {
    /// Handshake type of the first fragment seen for this message:
    /// the type the whole message is reassembled under.
    msg_type: u8,
    message_seq: u16,
    total_len: u32,
    fragments: Vec<(u32, Vec<u8>)>,
    /// End of the contiguous coverage from offset 0.
    next_offset: u32,
}

impl DtlsReassemblyEntry {
    fn new(msg_type: u8, message_seq: u16, total_len: u32) -> Self {
        DtlsReassemblyEntry {
            msg_type,
            message_seq,
            total_len,
            fragments: Vec::new(),
            next_offset: 0,
        }
    }

    /// Number of fragment bytes held for this message, per-fragment
    /// overhead included, see `DTLS_FRAG_OVERHEAD`.
    fn buffered(&self) -> usize {
        self.fragments
            .iter()
            .map(|(_, d)| d.len() + DTLS_FRAG_OVERHEAD)
            .sum()
    }

    /// Feed a fragment, returning the full body once the message is
    /// complete. Bytes in an already covered range are ignored, so a
    /// retransmission does not disturb the reassembly.
    fn feed(&mut self, offset: u32, data: Vec<u8>) -> Result<Option<Vec<u8>>, DtlsError> {
        let frag_len = data.len() as u32;
        if offset + frag_len > self.total_len {
            return Err(DtlsError::InvalidHandshake);
        }
        // A fragment fully inside data we already have, e.g. a
        // retransmission.
        if offset + frag_len <= self.next_offset {
            return Ok(None);
        }
        if self.fragments.len() >= DTLS_MAX_FRAGMENTS {
            return Err(DtlsError::FragTooLong);
        }
        // Drop overlapping fragments, keeping their non-overlapping
        // parts, so that duplicates from retransmissions don't
        // corrupt the reassembled message.
        let end = offset + frag_len;
        let mut new_fragments = Vec::with_capacity(self.fragments.len() + 1);
        for (o, d) in self.fragments.drain(..) {
            let f_end = o.saturating_add(d.len() as u32);
            if o >= end || f_end <= offset {
                new_fragments.push((o, d));
                continue;
            }
            if o < offset {
                let keep = (offset - o) as usize;
                if keep < d.len() {
                    new_fragments.push((o, d[..keep].to_vec()));
                }
            }
            if f_end > end {
                let start = (end - o) as usize;
                if start < d.len() {
                    new_fragments.push((end, d[start..].to_vec()));
                }
            }
        }
        if frag_len > 0 {
            new_fragments.push((offset, data));
        }
        self.fragments = new_fragments;
        self.try_complete()
    }

    /// Recompute next_offset from the stored fragments: the end of
    /// the contiguous coverage from offset 0.
    fn recompute_next_offset(&mut self) {
        self.fragments.sort_by_key(|(o, _)| *o);
        let mut next = 0u32;
        for (o, d) in self.fragments.iter() {
            if *o > next {
                break; // gap
            }
            let f_end = o.saturating_add(d.len() as u32);
            if f_end > next {
                next = f_end.min(self.total_len);
            }
            if next >= self.total_len {
                break;
            }
        }
        self.next_offset = next;
    }

    /// Try to complete the message from the fragments held. The data is
    /// dropped once complete: the queue keeps the identity to recognize
    /// a retransmission.
    fn try_complete(&mut self) -> Result<Option<Vec<u8>>, DtlsError> {
        self.recompute_next_offset();
        if self.next_offset < self.total_len {
            return Ok(None);
        }
        let mut out = Vec::with_capacity(self.total_len as usize);
        let mut next = 0u32;
        for (o, d) in self.fragments.iter() {
            // next_offset == total_len: [0, total_len) is covered
            // contiguously, so no gap can remain.
            if *o > next {
                return Err(DtlsError::InvalidHandshake);
            }
            if *o == next {
                out.extend_from_slice(d);
                next += d.len() as u32;
            } else if o + d.len() as u32 > next {
                out.extend_from_slice(&d[(next - o) as usize..]);
                next = o + d.len() as u32;
            }
        }
        if out.len() != self.total_len as usize {
            return Err(DtlsError::InvalidHandshake);
        }
        self.fragments.clear();
        Ok(Some(out))
    }
}

/// Per-direction reassembly of fragmented DTLS handshake messages
/// (RFC 6347 4.2.3): delivered identities are kept so a retransmission
/// is not logged twice, another length for a seq starts a new message.
pub struct DtlsReassemblyQueue {
    /// Messages currently being reassembled, oldest first.
    entries: Vec<DtlsReassemblyEntry>,
    /// (message_seq, length, msg_type) of the messages already
    /// delivered. The type is part of the identity: a disagreeing
    /// fragment is not a retransmission of a delivered message.
    completed: VecDeque<(u16, u32, u8)>,
    /// Bytes held in the fragments of the incomplete messages.
    buffered: usize,
}

impl DtlsReassemblyQueue {
    pub fn new() -> Self {
        DtlsReassemblyQueue {
            entries: Vec::new(),
            completed: VecDeque::new(),
            buffered: 0,
        }
    }

    /// Remember a delivered message, dropping the oldest identity when
    /// the memory is full. Forgetting an identity only loses the
    /// duplicate suppression of that message.
    fn push_completed(&mut self, message_seq: u16, length: u32, msg_type: u8) {
        if self.completed.len() >= DTLS_MAX_COMPLETED {
            self.completed.pop_front();
        }
        self.completed.push_back((message_seq, length, msg_type));
    }

    /// Free all held fragments and remembered identities: the flow
    /// cannot be parsed any more, so the memory is dropped now rather
    /// than at the flow timeout.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.completed.clear();
        self.buffered = 0;
    }

    /// Account for the fragment bytes of one message changing: the
    /// reassembly can free bytes while feeding, when it drops fragments
    /// that are already covered.
    fn account(&mut self, before: usize, after: usize) {
        if after >= before {
            self.buffered += after - before;
        } else {
            self.buffered -= before - after;
        }
    }

    /// Drop the oldest incomplete messages until the entry count and
    /// the buffered bytes are back within the limits.
    fn trim(&mut self) {
        while self.buffered > DTLS_MAX_REASSEMBLY_BYTES || self.entries.len() > DTLS_MAX_REASSEMBLY
        {
            match self.entries.first() {
                Some(entry) => {
                    self.buffered -= entry.buffered();
                    self.entries.remove(0);
                }
                None => break,
            }
        }
    }

    /// Feed a handshake fragment, returning the body once a new message
    /// is complete; None while fragments are missing or for a
    /// retransmission. Fragments combine under the first type.
    pub fn feed(
        &mut self, msg_type: u8, message_seq: u16, length: u32, offset: u32, data: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, DtlsError> {
        if length as usize > DTLS_MAX_REASSEMBLY_MSG_LEN {
            return Err(DtlsError::FragTooLong);
        }
        // A retransmission of a message that was already delivered.
        if self.completed.contains(&(message_seq, length, msg_type)) {
            return Ok(None);
        }

        if length == 0 {
            // Zero-length message (e.g. ServerHelloDone): complete
            // immediately.
            self.push_completed(message_seq, length, msg_type);
            return Ok(Some(Vec::new()));
        }

        if let Some(idx) = self
            .entries
            .iter()
            .position(|e| e.message_seq == message_seq)
        {
            if self.entries[idx].total_len == length {
                // A further fragment of the message in progress:
                // continue it under the type it started with, whatever
                // this fragment carries.
                let before = self.entries[idx].buffered();
                let r = self.entries[idx].feed(offset, data)?;
                self.account(before, self.entries[idx].buffered());
                if let Some(body) = r {
                    let entry = self.entries.remove(idx);
                    self.buffered -= entry.buffered();
                    self.push_completed(entry.message_seq, entry.total_len, entry.msg_type);
                    return Ok(Some(body));
                }
                self.trim();
                return Ok(None);
            }
            // A new message reusing the sequence number of a message
            // whose remaining fragments never arrived: abandon the old
            // fragments and reassemble against the new length.
            let entry = self.entries.remove(idx);
            self.buffered -= entry.buffered();
        }

        let mut entry = DtlsReassemblyEntry::new(msg_type, message_seq, length);
        if let Some(body) = entry.feed(offset, data)? {
            self.push_completed(message_seq, length, msg_type);
            self.trim();
            return Ok(Some(body));
        }
        self.buffered += entry.buffered();
        self.entries.push(entry);
        self.trim();
        Ok(None)
    }

    /// The handshake type of the message being reassembled for this
    /// sequence number and length, if one is in progress: a completed
    /// message is logged under the first fragment's type.
    pub fn in_progress_msg_type(&self, message_seq: u16, length: u32) -> Option<u8> {
        self.entries
            .iter()
            .find(|e| e.message_seq == message_seq && e.total_len == length)
            .map(|e| e.msg_type)
    }
}

impl Default for DtlsReassemblyQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// Information extracted from a complete DTLS handshake message.
#[derive(Debug, Default)]
pub struct DtlsHelloParsed {
    pub msg_type: u8,
    /// True when this ServerHello is in fact a DTLS 1.3 / TLS 1.3
    /// HelloRetryRequest (RFC 8446 4.1.3, RFC 9147): the ServerHello
    /// format, but a retry. Always false for other message types.
    pub is_retry: bool,
    pub message_seq: u16,
    /// Negotiated or advertised DTLS version, see
    /// `detect_dtls_version`.
    pub version: Option<u16>,
    pub ciphers: Vec<tls_parser::TlsCipherSuiteID>,
    pub sni: Option<Vec<u8>>,
    pub extv: Vec<ParsedTlsExtension>,
    /// JA3 (client hello) or JA3s (server hello) string, built with
    /// the shared TLS helpers.
    pub ja3: Option<String>,
    /// Lowercase hex MD5 of `ja3`, computed once here so that the eve
    /// logger and the `dtls.ja3.hash` and `dtls.ja3s.hash` buffers
    /// share one source. `Some` exactly when `ja3` is.
    pub ja3_hash: Option<String>,
    /// JA4 fingerprint of a client hello, built with the shared TLS
    /// helper. `None` for other messages.
    pub ja4: Option<JA4>,
}

/// Return the versions listed in the supported_versions extension of a
/// hello, if present and well formed. A malformed block yields no
/// versions rather than an error, so the hello is still logged.
fn supported_versions(ext: Option<&[u8]>) -> Vec<u16> {
    let Some(ext) = ext else {
        return Vec::new();
    };
    match parse_tls_extensions(ext) {
        Ok((_, exts)) => exts
            .iter()
            .find_map(|e| match e {
                TlsExtension::SupportedVersions(x) => {
                    Some(x.iter().map(|v| u16::from(*v)).collect())
                }
                _ => None,
            })
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

/// Determine the DTLS version from a parsed hello.
fn detect_dtls_version(legacy: u16, ext: Option<&[u8]>) -> Option<u16> {
    // DTLS 1.3 has no record layer version of its own: a DTLS 1.3
    // hello carries the DTLS 1.2 legacy version and is only told apart
    // by the supported_versions extension (RFC 9147 4).
    if supported_versions(ext).contains(&DTLS_VERSION_13) {
        return Some(DTLS_VERSION_13);
    }
    match legacy {
        DTLS_VERSION_10 => Some(DTLS_VERSION_10),
        DTLS_VERSION_12 => Some(DTLS_VERSION_12),
        // Early DTLS 1.0 drafts (OpenSSL pre 0.9.8f) advertised 0x0100;
        // the draft version is kept distinct from the final DTLS 1.0.
        DTLS_VERSION_10_DRAFT => Some(DTLS_VERSION_10_DRAFT),
        // Draft DTLS 1.3 hellos used the 0xfefc legacy version.
        DTLS_VERSION_13 => Some(DTLS_VERSION_13),
        _ => None,
    }
}

/// Return the DTLS version JA4 encodes: the numerically largest
/// supported_versions value, else the legacy version. DTLS values do not
/// order like TLS ones, so the shared JA4 version tracking is not used.
fn ja4_dtls_version(legacy: u16, ext: Option<&[u8]>) -> Option<u16> {
    // The numeric maximum of every non-GREASE value, as the reference
    // implementations do; with no real value the legacy version decides.
    supported_versions(ext)
        .into_iter()
        .filter(|v| !HandshakeParams::is_grease(*v))
        .max()
        .or(Some(legacy))
}

/// Map a DTLS version to the version the JA4 version code is defined on.
fn ja4_version(version: Option<u16>) -> Option<TlsVersion> {
    match version? {
        DTLS_VERSION_13 => Some(TlsVersion(DTLS_VERSION_13)),
        DTLS_VERSION_12 => Some(TlsVersion::DTls12),
        DTLS_VERSION_10 | DTLS_VERSION_10_DRAFT => Some(TlsVersion::DTls10),
        // Unknown values still use their TLS version code in the JA4
        // version table, matching the reference implementations; a
        // value outside the table yields the "00" code.
        v => Some(TlsVersion(v)),
    }
}

/// Get the SNI from a parsed extension list.
fn sni_from_extensions(extv: &[ParsedTlsExtension]) -> Option<Vec<u8>> {
    extv.iter()
        .find(|e| e.etype == TlsExtensionType::ServerName)
        .and_then(|e| e.values.first().cloned())
}

/// Parse a fully reassembled DTLS handshake message: `msg` holds the 12
/// byte DTLS handshake header and the full body, parsed with the
/// `tls_parser` DTLS parsers.
pub fn parse_dtls_handshake_message(
    msg: &[u8],
) -> Result<(DtlsHandshakeHeader, Option<DtlsHelloParsed>), DtlsError> {
    let (_, header) = DtlsHandshakeHeader::from_bytes(msg)?;
    // Parse the body with the shared TLS/DTLS implementation. Some
    // message types are not parsed by the TLS parser; we then only
    // keep the handshake header information.
    let hello = match parse_dtls_message_handshake(msg) {
        Ok((_, DTLSMessage::Handshake(hs))) => match hs.body {
            DTLSMessageHandshakeBody::ClientHello(ch) => {
                let legacy_version = u16::from(ch.version());
                let version = detect_dtls_version(legacy_version, ch.ext());
                // The JA4 helper reads the same ClientHello fields as the
                // JA3 helper. Its version is overwritten below: the shared
                // tracking is not what JA4 encodes for DTLS.
                let mut hs = HandshakeParams {
                    dtls: true,
                    ..Default::default()
                };
                let (ja3, extv) = tls_client_hello_ja3(
                    legacy_version,
                    ch.ciphers(),
                    ch.ext(),
                    if cfg!(feature = "ja4") {
                        Some(&mut hs)
                    } else {
                        None
                    },
                );
                hs.tls_version = ja4_version(ja4_dtls_version(legacy_version, ch.ext()));
                // --disable-hashing turns fingerprint hashing off for
                // the whole run (it disables the MD5/SHA256 that
                // JA3 and JA4 are made of); do not compute them here
                // either, the same way the TLS decoder does not. The
                // JA3 string itself is not a hash and stays.
                let hashing = !unsafe { crate::ffi::hashing::G_DISABLE_HASHING };
                let ja3_hash = if cfg!(feature = "ja3") && hashing {
                    Some(md5_lower_hex(ja3.as_bytes()))
                } else {
                    None
                };
                Some(DtlsHelloParsed {
                    msg_type: header.msg_type,
                    is_retry: false,
                    message_seq: header.message_seq,
                    version,
                    ciphers: ch.ciphers().to_vec(),
                    sni: sni_from_extensions(&extv),
                    extv,
                    ja3: if cfg!(feature = "ja3") {
                        Some(ja3)
                    } else {
                        None
                    },
                    ja3_hash,
                    ja4: if cfg!(feature = "ja4") {
                        JA4::try_new(&hs)
                    } else {
                        None
                    },
                })
            }
            DTLSMessageHandshakeBody::ServerHello(sh) => {
                let (ja3, extv) = tls_server_hello_ja3(u16::from(sh.version), sh.cipher, sh.ext);
                let hashing = !unsafe { crate::ffi::hashing::G_DISABLE_HASHING };
                let ja3_hash = if cfg!(feature = "ja3") && hashing {
                    Some(md5_lower_hex(ja3.as_bytes()))
                } else {
                    None
                };
                Some(DtlsHelloParsed {
                    msg_type: header.msg_type,
                    // A ServerHello whose random is the HelloRetryRequest
                    // constant is a retry (RFC 8446 4.1.3), not the final
                    // ServerHello.
                    is_retry: sh.random == DTLS_HRR_RANDOM.as_slice(),
                    message_seq: header.message_seq,
                    version: detect_dtls_version(u16::from(sh.version), sh.ext),
                    ciphers: vec![sh.cipher],
                    sni: None,
                    extv,
                    ja3: if cfg!(feature = "ja3") {
                        Some(ja3)
                    } else {
                        None
                    },
                    ja3_hash,
                    ja4: None,
                })
            }
            // Other handshake messages: we keep the header info but don't
            // parse the body.
            _ => None,
        },
        // A non-handshake message where a handshake was expected, or a
        // parse error of the body: keep the header info only.
        _ => None,
    };
    Ok((header, hello))
}

/// Rebuild a full DTLS handshake message (header + body) from a
/// reassembled body, with the fragment fields set as if the message
/// had been sent unfragmented.
pub fn build_full_handshake_message(
    msg_type: u8, length: u32, message_seq: u16, body: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(DTLS_HANDSHAKE_HDR_LEN + body.len());
    msg.push(msg_type);
    msg.extend_from_slice(&length.to_be_bytes()[1..]);
    msg.extend_from_slice(&message_seq.to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes()[1..]); // fragment_offset
    msg.extend_from_slice(&length.to_be_bytes()[1..]); // fragment_length
    msg.extend_from_slice(body);
    msg
}

/// Lowercase-hex MD5 of a JA3/JA3S string, the same rendering the TLS
/// code and the `*.hash` buffers use.
pub(crate) fn md5_lower_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;

    let mut ctx: md5::Md5 = digest::Digest::new();
    digest::Digest::update(&mut ctx, bytes);
    let digest = digest::Digest::finalize(ctx);
    let mut out = String::with_capacity(32);
    for b in digest.iter() {
        // Appending to a String cannot fail.
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a DTLS record around the given payload.
    fn dtls_record(content_type: u8, version: u16, payload: &[u8]) -> Vec<u8> {
        let mut rec = Vec::with_capacity(DTLS_RECORD_HDR_LEN + payload.len());
        rec.push(content_type);
        rec.extend_from_slice(&version.to_be_bytes());
        rec.extend_from_slice(&0u16.to_be_bytes()); // epoch
        rec.extend_from_slice(&0u64.to_be_bytes()[2..]); // sequence_number
        rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        rec.extend_from_slice(payload);
        rec
    }

    /// Build a DTLS handshake message around the given body, without
    /// fragmentation.
    fn dtls_handshake_message(msg_type: u8, message_seq: u16, body: &[u8]) -> Vec<u8> {
        build_full_handshake_message(msg_type, body.len() as u32, message_seq, body)
    }

    // A minimal DTLS 1.2 ClientHello without extensions.
    fn client_hello_body() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&DTLS_VERSION_12.to_be_bytes()); // legacy_version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id length
        body.push(0); // cookie length
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites length
        body.extend_from_slice(&0xc02fu16.to_be_bytes()); // TLS_RSA_WITH_AES_128_CBC_SHA
        body.push(1); // compression methods length
        body.push(0); // null
        body
    }

    #[test]
    fn ja3_skips_grease_values_like_tls() {
        // The C TLS decoder drops GREASE values from JA3 and JA4
        // (RFC 8701: they vary per connection). The strings built
        // for DTLS hellos with the shared helper must match that:
        // filtered in the cipher list, the extension list and the
        // supported groups, while the extensions stay visible in the
        // parsed list for eve. Values that merely look like GREASE
        // (0x1a0a, 0x0a1a: low nibbles a, bytes unequal) must survive:
        // the filter is the sixteen exact values, not a nibble mask.
        let mut entries = Vec::new();
        entries.extend_from_slice(&10u16.to_be_bytes()); // groups
        entries.extend_from_slice(&6u16.to_be_bytes());
        entries.extend_from_slice(&4u16.to_be_bytes());
        entries.extend_from_slice(&0x3a3au16.to_be_bytes()); // GREASE
        entries.extend_from_slice(&0x0017u16.to_be_bytes());
        entries.extend_from_slice(&11u16.to_be_bytes()); // point formats
        entries.extend_from_slice(&2u16.to_be_bytes());
        entries.extend_from_slice(&[1, 0]);
        entries.extend_from_slice(&0x4a4au16.to_be_bytes()); // GREASE ext
        entries.extend_from_slice(&0u16.to_be_bytes()); // empty
        entries.extend_from_slice(&0x0a1au16.to_be_bytes()); // NOT GREASE
        entries.extend_from_slice(&0u16.to_be_bytes()); // empty
        let mut body = Vec::new();
        body.extend_from_slice(&DTLS_VERSION_12.to_be_bytes()); // legacy_version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id length
        body.push(0); // cookie length
        body.extend_from_slice(&6u16.to_be_bytes()); // cipher_suites length
        body.extend_from_slice(&0x1a1au16.to_be_bytes()); // GREASE
        body.extend_from_slice(&0xc02fu16.to_be_bytes());
        body.extend_from_slice(&0x1a0au16.to_be_bytes()); // NOT GREASE
        body.push(1); // compression methods length
        body.push(0); // null
        body.extend_from_slice(&(entries.len() as u16).to_be_bytes());
        body.extend_from_slice(&entries);
        let msg = dtls_handshake_message(DTLS_HS_CLIENT_HELLO, 0, &body);
        let (_, hello) = parse_dtls_handshake_message(&msg).unwrap();
        #[cfg(feature = "ja3")]
        {
            let hello = hello.expect("client hello parsed");
            assert_eq!(
                hello.ja3.as_deref(),
                Some("65277,49199-6666,10-11-2586,23,0")
            );
            eprintln!(
                "EXTV {} {:?}",
                hello.extv.len(),
                hello
                    .extv
                    .iter()
                    .map(|x| u16::from(x.etype))
                    .collect::<Vec<_>>()
            );
            assert_eq!(hello.extv.len(), 4); // GREASE and 0x0a1a both stay logged
        }
        // Same on the server side: the JA3S extension field must not
        // carry GREASE types.
        let mut sbody = Vec::new();
        sbody.extend_from_slice(&DTLS_VERSION_12.to_be_bytes());
        sbody.extend_from_slice(&[0u8; 32]); // random
        sbody.push(0); // session id length
        sbody.extend_from_slice(&0xc02fu16.to_be_bytes()); // cipher suite
        sbody.push(0); // compression (single byte, not a vector)
        sbody.extend_from_slice(&(entries.len() as u16).to_be_bytes());
        sbody.extend_from_slice(&entries);
        let msg = dtls_handshake_message(DTLS_HS_SERVER_HELLO, 1, &sbody);
        let (_, hello) = parse_dtls_handshake_message(&msg).unwrap();
        #[cfg(feature = "ja3")]
        {
            let hello = hello.expect("server hello parsed");
            assert_eq!(hello.ja3.as_deref(), Some("65277,49199,10-11-2586"));
        }
    }

    #[test]
    fn test_record_header() {
        let payload = [1u8, 2, 3, 4];
        let rec = dtls_record(0x16, DTLS_VERSION_12, &payload);
        let (rest, hdr) = DtlsRecordHeader::from_bytes(&rec).unwrap();
        assert!(rest.is_empty());
        assert_eq!(hdr.content_type, TlsRecordType::Handshake);
        assert_eq!(hdr.version, DTLS_VERSION_12);
        assert_eq!(hdr.epoch, 0);
        assert_eq!(hdr.sequence_number, 0);
        assert_eq!(hdr.length, 4);
    }

    #[test]
    fn test_record_header_invalid_type() {
        let mut rec = dtls_record(0x01, DTLS_VERSION_12, &[1u8; 4]);
        rec.push(0);
        let res = DtlsRecordHeader::from_bytes(&rec);
        assert_eq!(res, Err(DtlsError::InvalidRecord));
    }

    #[test]
    fn test_record_header_invalid_version() {
        // A TLS 1.2 record is not DTLS.
        let rec = dtls_record(0x16, 0x0303, &[1u8; 4]);
        let res = DtlsRecordHeader::from_bytes(&rec);
        assert_eq!(res, Err(DtlsError::InvalidRecord));
    }

    #[test]
    fn test_record_header_incomplete() {
        let payload = [1u8, 2, 3, 4, 5, 6];
        let rec = dtls_record(0x16, DTLS_VERSION_12, &payload);
        assert_eq!(
            DtlsRecordHeader::from_bytes(&rec[..rec.len() - 2]),
            Err(DtlsError::Incomplete)
        );
        assert_eq!(
            DtlsRecordHeader::from_bytes(&rec[..10]),
            Err(DtlsError::Incomplete)
        );
    }

    #[test]
    fn test_handshake_header() {
        let body = client_hello_body();
        let msg = dtls_handshake_message(DTLS_HS_CLIENT_HELLO, 0, &body);
        let (rest, hdr) = DtlsHandshakeHeader::from_bytes(&msg).unwrap();
        assert!(rest.is_empty());
        assert_eq!(hdr.msg_type, DTLS_HS_CLIENT_HELLO);
        assert_eq!(hdr.length, body.len() as u32);
        assert_eq!(hdr.message_seq, 0);
        assert_eq!(hdr.fragment_offset, 0);
        assert_eq!(hdr.fragment_length, body.len() as u32);
    }

    #[test]
    fn test_handshake_header_invalid() {
        // Unknown message type.
        let mut msg = dtls_handshake_message(0x3f, 0, &[0u8; 4]);
        msg[0] = 0x3f;
        assert_eq!(
            DtlsHandshakeHeader::from_bytes(&msg),
            Err(DtlsError::InvalidHandshake)
        );
        // fragment_offset + fragment_length > length
        let mut msg = dtls_handshake_message(DTLS_HS_CLIENT_HELLO, 0, &[0u8; 4]);
        msg[6] = 1; // fragment_offset = 100 (with the following bytes)
        msg[7] = 0;
        msg[8] = 100;
        msg[9] = 0;
        msg[10] = 0;
        msg[11] = 4;
        assert_eq!(
            DtlsHandshakeHeader::from_bytes(&msg),
            Err(DtlsError::InvalidHandshake)
        );
    }

    #[test]
    fn test_zero_length_handshake() {
        // ServerHelloDone is a valid zero-length message.
        let msg = dtls_handshake_message(14, 0, &[]);
        let (rest, hdr) = DtlsHandshakeHeader::from_bytes(&msg).unwrap();
        assert!(rest.is_empty());
        assert_eq!(hdr.msg_type, 14);
        assert_eq!(hdr.length, 0);
        let r = DtlsReassemblyQueue::new().feed(DTLS_HS_CERTIFICATE, 0, 0, 0, Vec::new());
        assert!(r.is_ok_and(|b| b == Some(Vec::new())));
    }

    #[test]
    fn test_probe() {
        let body = client_hello_body();
        let msg = dtls_handshake_message(DTLS_HS_CLIENT_HELLO, 0, &body);
        let rec = dtls_record(0x16, DTLS_VERSION_12, &msg);
        assert_eq!(dtls_probe(&rec), DtlsProbe::Match);
        // A TLS 1.2 record must not probe as DTLS.
        let mut tls_rec = dtls_record(0x16, DTLS_VERSION_12, &msg);
        tls_rec[1] = 0x03;
        tls_rec[2] = 0x03;
        assert_eq!(dtls_probe(&tls_rec), DtlsProbe::NoMatch);
        // A record header alone is not enough to decide.
        assert_eq!(dtls_probe(&rec[..10]), DtlsProbe::NeedMore);
        // A change cipher spec record is DTLS.
        let ccs = dtls_record(0x14, DTLS_VERSION_12, &[1u8]);
        assert_eq!(dtls_probe(&ccs), DtlsProbe::Match);
        // Random data.
        let mut rng = [0u8; 100];
        for (i, b) in rng.iter_mut().enumerate() {
            *b = (i * 37) as u8;
        }
        assert_eq!(dtls_probe(&rng), DtlsProbe::NoMatch);
    }

    #[test]
    fn test_probe_truncated_and_protected() {
        let body = client_hello_body();
        let msg = dtls_handshake_message(DTLS_HS_CLIENT_HELLO, 0, &body);
        let rec = dtls_record(0x16, DTLS_VERSION_12, &msg);
        // The datagram does not hold the whole record (truncated
        // capture): the record layer fields are cleartext and say DTLS,
        // so the flow is detected rather than left for a later
        // datagram, which may never come.
        assert_eq!(dtls_probe(&rec[..rec.len() - 4]), DtlsProbe::Match);
        // The handshake header cut short after its type byte: the type
        // is known, still DTLS.
        let cut = rec.len() - msg.len() + 4;
        assert_eq!(dtls_probe(&rec[..cut]), DtlsProbe::Match);
        // A handshake message type that does not exist is not DTLS,
        // even with a plausible record header.
        let mut bogus = rec.clone();
        bogus[DTLS_RECORD_HDR_LEN] = 99;
        assert_eq!(dtls_probe(&bogus[..cut]), DtlsProbe::NoMatch);
        assert_eq!(dtls_probe(&bogus), DtlsProbe::NoMatch);
        // A record of a handshake already in progress (epoch > 0): the
        // payload is protected and cannot be validated, the record
        // layer fields are enough.
        let mut protected = rec.clone();
        protected[3] = 0;
        protected[4] = 1;
        assert_eq!(dtls_probe(&protected), DtlsProbe::Match);
    }

    #[test]
    fn test_client_hello_parse() {
        let body = client_hello_body();
        let msg = dtls_handshake_message(DTLS_HS_CLIENT_HELLO, 0, &body);
        let (hdr, hello) = parse_dtls_handshake_message(&msg).unwrap();
        assert_eq!(hdr.msg_type, DTLS_HS_CLIENT_HELLO);
        let hello = hello.unwrap();
        assert_eq!(hello.msg_type, DTLS_HS_CLIENT_HELLO);
        assert_eq!(hello.version, Some(DTLS_VERSION_12));
        assert_eq!(hello.ciphers.len(), 1);
        assert_eq!(u16::from(hello.ciphers[0]), 0xc02f);
        assert!(hello.sni.is_none());
        #[cfg(feature = "ja4")]
        {
            let ja4: Option<&str> = hello.ja4.as_ref().map(|j| j.as_ref());
            assert_eq!(ja4, Some("dd2i010000_f06271c2b022_d2e2adf7177b"));
        }
    }

    #[test]
    fn test_client_hello_ja4_dtls13_only() {
        // A ClientHello that offers only DTLS 1.3: the JA4 version code
        // is d3. When the hello also offers DTLS 1.2, the numeric
        // maximum (1.2) is used instead, matching the reference
        // implementations.
        let mut body = client_hello_body();
        let mut ext = Vec::new();
        ext.extend_from_slice(&43u16.to_be_bytes()); // supported_versions
        ext.extend_from_slice(&3u16.to_be_bytes());
        ext.push(2); // vector length, in bytes
        ext.extend_from_slice(&DTLS_VERSION_13.to_be_bytes());
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let msg = dtls_handshake_message(DTLS_HS_CLIENT_HELLO, 0, &body);
        let (_, hello) = parse_dtls_handshake_message(&msg).unwrap();
        let hello = hello.unwrap();
        assert_eq!(hello.version, Some(DTLS_VERSION_13));
        #[cfg(feature = "ja4")]
        {
            let ja4: Option<&str> = hello.ja4.as_ref().map(|j| j.as_ref());
            assert_eq!(ja4, Some("dd3i010100_f06271c2b022_9b00d4eb1ff0"));
        }
    }

    #[test]
    fn test_client_hello_ja4_grease_only() {
        // A crafted ClientHello whose supported_versions holds only a
        // GREASE value: GREASE is skipped, so JA4 falls back to the
        // legacy version (DTLS 1.2) instead of encoding the GREASE
        // value.
        let mut body = client_hello_body();
        let mut ext = Vec::new();
        ext.extend_from_slice(&43u16.to_be_bytes()); // supported_versions
        ext.extend_from_slice(&3u16.to_be_bytes());
        ext.push(2); // vector length, in bytes
        ext.extend_from_slice(&0x2a2au16.to_be_bytes()); // GREASE
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let msg = dtls_handshake_message(DTLS_HS_CLIENT_HELLO, 0, &body);
        let (_, hello) = parse_dtls_handshake_message(&msg).unwrap();
        let hello = hello.unwrap();
        assert_eq!(hello.version, Some(DTLS_VERSION_12));
        #[cfg(feature = "ja4")]
        {
            let ja4: Option<&str> = hello.ja4.as_ref().map(|j| j.as_ref());
            assert_eq!(ja4, Some("dd2i010100_f06271c2b022_9b00d4eb1ff0"));
        }
    }

    #[test]
    fn test_reassembly_single_fragment() {
        let mut queue = DtlsReassemblyQueue::new();
        let body = [1u8, 2, 3, 4, 5];
        let full = queue
            .feed(DTLS_HS_CERTIFICATE, 0, body.len() as u32, 0, body.to_vec())
            .unwrap()
            .unwrap();
        assert_eq!(full, body);
    }

    #[test]
    fn test_reassembly_ordered_fragments() {
        let mut queue = DtlsReassemblyQueue::new();
        let body: Vec<u8> = (0..10u8).collect();
        let r = queue
            .feed(DTLS_HS_CERTIFICATE, 1, 10, 0, body[..4].to_vec())
            .unwrap();
        assert!(r.is_none());
        let r = queue
            .feed(DTLS_HS_CERTIFICATE, 1, 10, 4, body[4..7].to_vec())
            .unwrap();
        assert!(r.is_none());
        let r = queue
            .feed(DTLS_HS_CERTIFICATE, 1, 10, 7, body[7..].to_vec())
            .unwrap();
        assert_eq!(r, Some(body));
    }

    #[test]
    fn test_reassembly_out_of_order() {
        let mut queue = DtlsReassemblyQueue::new();
        let body: Vec<u8> = (0..10u8).collect();
        let r = queue
            .feed(DTLS_HS_CERTIFICATE, 1, 10, 4, body[4..7].to_vec())
            .unwrap();
        assert!(r.is_none());
        let r = queue
            .feed(DTLS_HS_CERTIFICATE, 1, 10, 0, body[..4].to_vec())
            .unwrap();
        assert!(r.is_none());
        let r = queue
            .feed(DTLS_HS_CERTIFICATE, 1, 10, 7, body[7..].to_vec())
            .unwrap();
        assert_eq!(r, Some(body));
    }

    #[test]
    fn test_reassembly_duplicate() {
        let mut queue = DtlsReassemblyQueue::new();
        let body: Vec<u8> = (0..6u8).collect();
        let r = queue
            .feed(DTLS_HS_CERTIFICATE, 1, 6, 0, body[..3].to_vec())
            .unwrap();
        assert!(r.is_none());
        // A retransmission of the same fragment.
        let r = queue
            .feed(DTLS_HS_CERTIFICATE, 1, 6, 0, body[..3].to_vec())
            .unwrap();
        assert!(r.is_none());
        let r = queue
            .feed(DTLS_HS_CERTIFICATE, 1, 6, 3, body[3..].to_vec())
            .unwrap();
        assert_eq!(r, Some(body));
    }

    #[test]
    fn test_reassembly_too_long() {
        let mut queue = DtlsReassemblyQueue::new();
        let r = queue.feed(
            DTLS_HS_CERTIFICATE,
            0,
            (DTLS_MAX_REASSEMBLY_MSG_LEN + 1) as u32,
            0,
            vec![0u8; 4],
        );
        assert_eq!(r, Err(DtlsError::FragTooLong));
        // A fragment extending past the message length.
        let r = queue.feed(DTLS_HS_CERTIFICATE, 1, 4, 2, vec![0u8; 4]);
        assert_eq!(r, Err(DtlsError::InvalidHandshake));
    }

    #[test]
    fn test_reassembly_byte_limit() {
        // Incomplete messages cannot grow the buffer past the limit:
        // the oldest ones are dropped rather than turning the flow into
        // an error.
        let mut queue = DtlsReassemblyQueue::new();
        let chunk = vec![0u8; 1024];
        for seq in 0..(DTLS_MAX_REASSEMBLY_BYTES / chunk.len()) as u16 {
            assert_eq!(
                queue.feed(DTLS_HS_CERTIFICATE, seq, 64 * 1024, 0, chunk.clone()),
                Ok(None)
            );
        }
        // One message too many for the budget still just drops the
        // oldest: no error is reported for legitimate traffic.
        assert_eq!(
            queue.feed(DTLS_HS_CERTIFICATE, 9000, 64 * 1024, 0, chunk.clone()),
            Ok(None)
        );
        // And the per-message fragment count is bounded too.
        let mut queue = DtlsReassemblyQueue::new();
        for i in 0..DTLS_MAX_FRAGMENTS {
            assert_eq!(
                queue.feed(DTLS_HS_CERTIFICATE, 0, 64 * 1024, i as u32, chunk.clone()),
                Ok(None)
            );
        }
        assert_eq!(
            queue.feed(
                DTLS_HS_CERTIFICATE,
                0,
                64 * 1024,
                DTLS_MAX_FRAGMENTS as u32,
                chunk.clone()
            ),
            Err(DtlsError::FragTooLong)
        );
    }

    #[test]
    fn test_reassembly_retransmit_after_completion() {
        // A retransmission of an already completed fragmented message
        // (same message_seq, same body) is dropped, not logged twice.
        let mut queue = DtlsReassemblyQueue::new();
        let body: Vec<u8> = (0..10u8).collect();
        assert!(queue
            .feed(DTLS_HS_CERTIFICATE, 1, 10, 0, body[..4].to_vec())
            .unwrap()
            .is_none());
        assert!(queue
            .feed(DTLS_HS_CERTIFICATE, 1, 10, 4, body[4..7].to_vec())
            .unwrap()
            .is_none());
        assert_eq!(
            queue
                .feed(DTLS_HS_CERTIFICATE, 1, 10, 7, body[7..].to_vec())
                .unwrap(),
            Some(body.clone())
        );
        // The same fragments, retransmitted.
        assert_eq!(
            queue
                .feed(DTLS_HS_CERTIFICATE, 1, 10, 0, body[..4].to_vec())
                .unwrap(),
            None
        );
        assert_eq!(
            queue
                .feed(DTLS_HS_CERTIFICATE, 1, 10, 4, body[4..7].to_vec())
                .unwrap(),
            None
        );
        assert_eq!(
            queue
                .feed(DTLS_HS_CERTIFICATE, 1, 10, 7, body[7..].to_vec())
                .unwrap(),
            None
        );
    }

    #[test]
    fn test_reassembly_retransmit_unfragmented() {
        // An unfragmented message retransmitted in full is dropped.
        let mut queue = DtlsReassemblyQueue::new();
        let body: Vec<u8> = (0..8u8).collect();
        assert_eq!(
            queue
                .feed(DTLS_HS_CERTIFICATE, 0, 8, 0, body.clone())
                .unwrap(),
            Some(body.clone())
        );
        assert_eq!(
            queue
                .feed(DTLS_HS_CERTIFICATE, 0, 8, 0, body.clone())
                .unwrap(),
            None
        );
    }

    #[test]
    fn test_reassembly_fragment_type_kept() {
        // A later fragment with the same sequence and length but a
        // different type is combined under the first fragment's type,
        // as endpoints do, not rejected.
        let mut queue = DtlsReassemblyQueue::new();
        let body: Vec<u8> = (0..10u8).collect();
        assert!(queue
            .feed(DTLS_HS_CERTIFICATE, 1, 10, 0, body[..4].to_vec())
            .unwrap()
            .is_none());
        // The message is in progress under the certificate type.
        assert_eq!(queue.in_progress_msg_type(1, 10), Some(DTLS_HS_CERTIFICATE));
        // A fragment with a different type continues the reassembly.
        assert!(queue
            .feed(DTLS_HS_CLIENT_HELLO, 1, 10, 4, body[4..7].to_vec())
            .unwrap()
            .is_none());
        // The type is still the first fragment's.
        assert_eq!(queue.in_progress_msg_type(1, 10), Some(DTLS_HS_CERTIFICATE));
        // The last fragment completes the message.
        assert_eq!(
            queue
                .feed(DTLS_HS_CERTIFICATE, 1, 10, 7, body[7..].to_vec())
                .unwrap(),
            Some(body)
        );
    }

    #[test]
    fn test_reassembly_completed_identity_includes_type() {
        // The completed identity includes the handshake type: a
        // disagreeing fragment is not a retransmission of a delivered
        // message, and is reassembled as its own message.
        let mut queue = DtlsReassemblyQueue::new();
        let body: Vec<u8> = (0..8u8).collect();
        assert_eq!(
            queue
                .feed(DTLS_HS_CERTIFICATE, 1, 8, 0, body.clone())
                .unwrap(),
            Some(body.clone())
        );
        // Same sequence and length, different type: not a retransmission.
        assert_eq!(
            queue
                .feed(DTLS_HS_CLIENT_HELLO, 1, 8, 0, body.clone())
                .unwrap(),
            Some(body)
        );
    }

    #[test]
    fn test_reassembly_seq_reuse_longer() {
        // A new message reuses the sequence number of a completed
        // fragmented message with a longer body: the ClientHello
        // retransmitted after the HelloVerifyRequest cookie exchange
        // (RFC 6347 4.2.5). It must reassemble against its own
        // length and be logged.
        let mut queue = DtlsReassemblyQueue::new();
        let m1: Vec<u8> = (0..10u8).collect();
        assert!(queue
            .feed(DTLS_HS_CERTIFICATE, 0, 10, 0, m1[..4].to_vec())
            .unwrap()
            .is_none());
        assert!(queue
            .feed(DTLS_HS_CERTIFICATE, 0, 10, 4, m1[4..7].to_vec())
            .unwrap()
            .is_none());
        assert_eq!(
            queue
                .feed(DTLS_HS_CERTIFICATE, 0, 10, 7, m1[7..].to_vec())
                .unwrap(),
            Some(m1.clone())
        );
        // The retransmitted ClientHello with the cookie appended.
        let m2: Vec<u8> = (100..111u8).collect();
        assert_eq!(
            queue
                .feed(DTLS_HS_CERTIFICATE, 0, 11, 0, m2[..6].to_vec())
                .unwrap(),
            None
        );
        assert_eq!(
            queue
                .feed(DTLS_HS_CERTIFICATE, 0, 11, 6, m2[6..].to_vec())
                .unwrap(),
            Some(m2)
        );
    }

    #[test]
    fn test_reassembly_seq_reuse_incomplete() {
        // A new message reuses the sequence number of a message that
        // is still being reassembled (its remaining fragments never
        // arrived): start a fresh reassembly against the new length.
        let mut queue = DtlsReassemblyQueue::new();
        assert!(queue
            .feed(DTLS_HS_CERTIFICATE, 0, 10, 0, vec![0u8; 4])
            .unwrap()
            .is_none());
        let m2: Vec<u8> = (100..111u8).collect();
        assert_eq!(
            queue
                .feed(DTLS_HS_CERTIFICATE, 0, 11, 0, m2[..6].to_vec())
                .unwrap(),
            None
        );
        assert_eq!(
            queue
                .feed(DTLS_HS_CERTIFICATE, 0, 11, 6, m2[6..].to_vec())
                .unwrap(),
            Some(m2)
        );
    }

    #[test]
    fn test_zero_length_retransmit() {
        // Retransmitted zero-length messages are dropped.
        let mut queue = DtlsReassemblyQueue::new();
        assert_eq!(
            queue
                .feed(DTLS_HS_CERTIFICATE, 0, 0, 0, Vec::new())
                .unwrap(),
            Some(Vec::new())
        );
        assert_eq!(
            queue
                .feed(DTLS_HS_CERTIFICATE, 0, 0, 0, Vec::new())
                .unwrap(),
            None
        );
        assert_eq!(
            queue
                .feed(DTLS_HS_CERTIFICATE, 0, 0, 0, Vec::new())
                .unwrap(),
            None
        );
    }

    #[test]
    fn test_reassembly_capacity() {
        // Completed messages are not kept as reassembly entries, so a
        // queue full of delivered messages still accepts new ones.
        let mut queue = DtlsReassemblyQueue::new();
        for i in 0..DTLS_MAX_REASSEMBLY {
            let body = vec![i as u8; 4];
            assert_eq!(
                queue
                    .feed(DTLS_HS_CERTIFICATE, i as u16, 4, 0, body.clone())
                    .unwrap(),
                Some(body)
            );
        }
        assert!(queue.entries.is_empty());
        let body = vec![9u8; 4];
        assert_eq!(
            queue
                .feed(
                    DTLS_HS_CERTIFICATE,
                    DTLS_MAX_REASSEMBLY as u16,
                    4,
                    0,
                    body.clone()
                )
                .unwrap(),
            Some(body)
        );
    }

    #[test]
    fn test_reassembly_completed_memory_is_bounded() {
        // Delivering many large messages must not retain their bodies:
        // only the identities are remembered, and they are bounded.
        let mut queue = DtlsReassemblyQueue::new();
        let body = vec![7u8; 4096];
        for i in 0..(DTLS_MAX_COMPLETED + 16) as u16 {
            assert_eq!(
                queue
                    .feed(DTLS_HS_CERTIFICATE, i, body.len() as u32, 0, body.clone())
                    .unwrap(),
                Some(body.clone())
            );
        }
        assert_eq!(queue.completed.len(), DTLS_MAX_COMPLETED);
        assert_eq!(queue.entries.len(), 0);
        assert_eq!(queue.buffered, 0);
        // The identities that are still remembered suppress duplicates.
        assert_eq!(
            queue
                .feed(DTLS_HS_CERTIFICATE, 20, body.len() as u32, 0, body.clone())
                .unwrap(),
            None
        );
    }

    #[test]
    fn test_full_client_hello_end_to_end() {
        // Build a complete ClientHello (record + handshake header + body)
        // and run it through the real parser path, like the transaction
        // processor does.
        let mut sni_data = Vec::new();
        let server_name: &[u8] = b"dtls.example.com";
        let entry_len = 1 + 2 + server_name.len();
        sni_data.extend_from_slice(&(entry_len as u16).to_be_bytes());
        sni_data.push(0x00); // server name type
        sni_data.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
        sni_data.extend_from_slice(server_name);
        let mut exts = Vec::new();
        // SNI extension
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_data);
        // supported_versions extension: DTLS 1.2
        exts.extend_from_slice(&43u16.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&[0xfe, 0xfd, 0xfe, 0xfd]);
        let mut body = Vec::new();
        body.extend_from_slice(&[0xfe, 0xfd]); // legacy_version DTLS 1.2
        body.extend_from_slice(&[0; 32]); // random
        body.push(0); // legacy_session_id length
        body.push(0); // cookie length
        let ciphers: &[u8] = &[0xc0, 0x2f, 0xc0, 0x2b];
        body.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
        body.extend_from_slice(ciphers);
        body.push(1); // one compression method
        body.push(0); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let hs = dtls_handshake_message(DTLS_HS_CLIENT_HELLO, 0, &body);
        let record = {
            let mut r = Vec::new();
            r.extend_from_slice(&[u8::from(TlsRecordType::Handshake), 0xfe, 0xfd]);
            r.extend_from_slice(&[0, 0]); // epoch
            r.extend_from_slice(&[0; 6]); // seq
            r.extend_from_slice(&((hs.len()) as u16).to_be_bytes());
            r.extend_from_slice(&hs);
            r
        };
        assert_eq!(dtls_probe(&record), DtlsProbe::Match);
        let (_, rec) = DtlsRecordHeader::from_bytes(&record).unwrap();
        assert_eq!(rec.version, DTLS_VERSION_12);
        assert_eq!(rec.length as usize, hs.len());
        let (_, hs_hdr) = DtlsHandshakeHeader::from_bytes(&record[DTLS_RECORD_HDR_LEN..]).unwrap();
        assert_eq!(hs_hdr.length as usize, body.len());
        let full_msg = build_full_handshake_message(
            hs_hdr.msg_type,
            hs_hdr.length,
            hs_hdr.message_seq,
            &record[DTLS_RECORD_HDR_LEN + DTLS_HANDSHAKE_HDR_LEN..],
        );
        let (_, hello) = parse_dtls_handshake_message(&full_msg).unwrap();
        let hello = hello.unwrap();
        assert_eq!(hello.version, Some(DTLS_VERSION_12));
        assert_eq!(hello.sni.as_deref(), Some(&b"dtls.example.com"[..]));
    }

    #[test]
    fn test_version_detection() {
        // DTLS 1.3: supported_versions listing 0xfefd and 0xfefc. The
        // version vector is length prefixed by a single byte (RFC 8446
        // 4.2.1), as for TLS.
        let mut ext = Vec::new();
        ext.extend_from_slice(&43u16.to_be_bytes()); // type
        ext.extend_from_slice(&5u16.to_be_bytes()); // extension length
        ext.push(4); // vector length, in bytes
        ext.extend_from_slice(&DTLS_VERSION_12.to_be_bytes());
        ext.extend_from_slice(&DTLS_VERSION_13.to_be_bytes());
        assert_eq!(
            supported_versions(Some(&ext)),
            vec![DTLS_VERSION_12, DTLS_VERSION_13]
        );
        assert_eq!(
            detect_dtls_version(DTLS_VERSION_12, Some(&ext)),
            Some(DTLS_VERSION_13)
        );
        // No supported_versions: legacy version wins.
        assert_eq!(
            detect_dtls_version(DTLS_VERSION_10, None),
            Some(DTLS_VERSION_10)
        );
        // Unknown legacy version, no extensions.
        assert_eq!(detect_dtls_version(0x0303, None), None);
        // Early DTLS 1.0 drafts (OpenSSL pre 0.9.8f) advertised 0x0100
        // and are kept distinct from the final DTLS 1.0.
        assert_eq!(
            detect_dtls_version(DTLS_VERSION_10_DRAFT, None),
            Some(DTLS_VERSION_10_DRAFT)
        );
    }

    #[test]
    fn test_supported_versions_malformed() {
        // The contents of the extensions are attacker controlled and are
        // only validated by the TLS extension parser: a malformed block
        // must yield no versions, never panic. The parser of the
        // tls-parser crate stops at the first extension it cannot parse,
        // so a broken extension also ends the list.
        let no_versions: Vec<u16> = Vec::new();
        // An odd number of version bytes: no version is read.
        let ext = [0x00, 0x2b, 0x00, 0x04, 0x03, 0xfe, 0xfd, 0xfe];
        assert_eq!(supported_versions(Some(&ext)), no_versions);
        assert_eq!(
            detect_dtls_version(DTLS_VERSION_12, Some(&ext)),
            Some(DTLS_VERSION_12)
        );
        // A vector length that contradicts the extension length is not
        // enforced by the extension parser, which reads the versions
        // from the extension data: this must stay safe.
        let ext = [0x00, 0x2b, 0x00, 0x05, 0x06, 0xfe, 0xfd, 0xfe, 0xfc];
        assert_eq!(
            supported_versions(Some(&ext)),
            vec![DTLS_VERSION_12, DTLS_VERSION_13]
        );
        // Vector length larger than the extension data.
        let ext = [0x00, 0x2b, 0x00, 0x04, 0xff, 0xff, 0xfe, 0xfc];
        assert_eq!(supported_versions(Some(&ext)), no_versions);
        // Extension data cut short by the record.
        let ext = [0x00, 0x2b, 0x00, 0x08, 0x00, 0x02];
        assert_eq!(supported_versions(Some(&ext)), no_versions);
        // Extension header cut short.
        let ext = [0x00, 0x2b, 0x00];
        assert_eq!(supported_versions(Some(&ext)), no_versions);
        // An empty extension block and no block at all.
        let empty: [u8; 0] = [];
        assert_eq!(supported_versions(Some(&empty)), no_versions);
        assert_eq!(supported_versions(None as Option<&[u8]>), no_versions);
        // A supported_versions extension listing a TLS version is not a
        // DTLS 1.3 hello.
        let ext = [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];
        assert_eq!(supported_versions(Some(&ext)), vec![0x0304]);
        assert_eq!(
            detect_dtls_version(DTLS_VERSION_12, Some(&ext)),
            Some(DTLS_VERSION_12)
        );
        // A server hello style extension holding one version, no vector
        // length prefix.
        let ext = [0x00, 0x2b, 0x00, 0x02, 0xfe, 0xfc];
        assert_eq!(supported_versions(Some(&ext)), vec![DTLS_VERSION_13]);
        assert_eq!(
            detect_dtls_version(DTLS_VERSION_12, Some(&ext)),
            Some(DTLS_VERSION_13)
        );
    }

    #[test]
    fn test_record_header_draft_version() {
        // A DTLS 1.0 draft (0x0100) record is a valid DTLS record.
        let rec = dtls_record(0x16, DTLS_VERSION_10_DRAFT, &[1u8; 4]);
        let (rest, hdr) = DtlsRecordHeader::from_bytes(&rec).unwrap();
        assert!(rest.is_empty());
        assert_eq!(hdr.version, DTLS_VERSION_10_DRAFT);
    }

    /// Build a DTLS 1.3 DTLSCiphertext record with the unified header
    /// (RFC 9147 4, figure 3). `seq16` selects the S bit (16 bit
    /// sequence number), `has_len` the L bit; without a length field
    /// the record runs to the end of the input.
    fn dtls13_record(seq: u64, seq16: bool, has_len: bool, payload: &[u8]) -> Vec<u8> {
        let mut b0 = 0x20u8 | 0x01; // 001 fixed, E = 1 (epoch 1)
        if seq16 {
            b0 |= 0x08;
        }
        if has_len {
            b0 |= 0x04;
        }
        let mut rec = vec![b0];
        if seq16 {
            rec.extend_from_slice(&(seq as u16).to_be_bytes());
        } else {
            rec.push(seq as u8);
        }
        if has_len {
            rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        rec.extend_from_slice(payload);
        rec
    }

    #[test]
    fn test_dtls13_unified_header() {
        let payload = [7u8; 32];
        // S=1 (16 bit seq), L=1 (length present).
        let rec = dtls13_record(1, true, true, &payload);
        let (rest, hdr) = DtlsRecordHeader::from_bytes(&rec).unwrap();
        assert!(rest.is_empty());
        assert!(hdr.dtls13);
        assert_eq!(hdr.version, DTLS_VERSION_13);
        assert_eq!(hdr.epoch, 1);
        assert_eq!(hdr.sequence_number, 1);
        assert_eq!(hdr.length, payload.len() as u16);
        // S=0 (8 bit seq), L=0: no length field, the record runs to
        // the end of the datagram.
        let rec = dtls13_record(7, false, false, &payload);
        let (rest, hdr) = DtlsRecordHeader::from_bytes(&rec).unwrap();
        assert!(rest.is_empty());
        assert!(hdr.dtls13);
        assert_eq!(hdr.sequence_number, 7);
        assert_eq!(hdr.length, payload.len() as u16);
    }

    #[test]
    fn test_dtls13_unified_coalesced() {
        // Two DTLSCiphertext records in one datagram: the first carries
        // the length, the last one omits it (RFC 9147 4.3).
        let mut datagram = Vec::new();
        datagram.extend_from_slice(&dtls13_record(1, true, true, &[1u8; 16]));
        datagram.extend_from_slice(&dtls13_record(2, false, false, &[2u8; 8]));
        let (rest, h1) = DtlsRecordHeader::from_bytes(&datagram).unwrap();
        assert_eq!(h1.length, 16);
        let (rest, h2) = DtlsRecordHeader::from_bytes(rest).unwrap();
        assert!(rest.is_empty());
        assert_eq!(h2.length, 8);
    }

    #[test]
    fn test_dtls13_unified_errors() {
        let payload = [1u8; 16];
        // C bit set: a Connection ID is present, and the record cannot
        // be framed without the negotiated CID length.
        let mut rec = dtls13_record(1, true, true, &payload);
        rec[0] |= 0x10;
        assert_eq!(
            DtlsRecordHeader::from_bytes(&rec),
            Err(DtlsError::InvalidRecord)
        );
        // L set but the datagram does not hold the whole record.
        let mut rec = dtls13_record(1, true, true, &payload);
        rec.pop();
        assert_eq!(
            DtlsRecordHeader::from_bytes(&rec),
            Err(DtlsError::Incomplete)
        );
        // The header alone is truncated.
        assert_eq!(
            DtlsRecordHeader::from_bytes(&[0x28, 0x00]),
            Err(DtlsError::Incomplete)
        );
    }

    #[test]
    fn test_reassembly_fragment_overhead_is_charged() {
        // Each fragment costs a (u32, Vec<u8>) slot and a heap chunk in
        // addition to its payload bytes; the byte cap charges the
        // overhead per fragment, or 1-byte fragments could hold
        // multiples of the budget (8192 of them ~ 0.5 MiB against
        // 8 KiB of payload). One 1-byte fragment per message keeps the
        // oldest-message drop in play: the budget is tripped by the
        // overhead, never by the payload.
        let mut queue = DtlsReassemblyQueue::new();
        for i in 0..4096u16 {
            assert_eq!(
                queue.feed(DTLS_HS_CERTIFICATE, i, 64 * 1024, 0, vec![0u8]),
                Ok(None)
            );
            // The charged memory, overhead included, stays in the
            // budget.
            assert!(queue.buffered <= DTLS_MAX_REASSEMBLY_BYTES);
        }
        // The entry count is bounded by the byte budget with the
        // overhead charge, not by the payload alone.
        assert!(queue.entries.len() <= DTLS_MAX_REASSEMBLY_BYTES / DTLS_FRAG_OVERHEAD);
    }

    #[test]
    fn test_plaintext_ack_record() {
        // A DTLS 1.3 ACK: a classic header with content type 26
        // (RFC 9147 4.1 and 7), legal at epoch zero. It must frame
        // with its declared length, and the probe must not rule it
        // out.
        let rec = dtls_record(26, DTLS_VERSION_12, &[0u8, 8, 0, 0, 0, 0, 0, 0, 0, 1]);
        let (rest, hdr) = DtlsRecordHeader::from_bytes(&rec).unwrap();
        assert!(rest.is_empty());
        assert_eq!(hdr.content_type, TlsRecordType(DTLS_CONTENT_TYPE_ACK));
        assert_eq!(hdr.length, 10);
        // A content type outside the table is still invalid.
        assert!(
            DtlsRecordHeader::from_bytes(&dtls_record(27, DTLS_VERSION_12, &[0u8; 2])).is_err()
        );
        // And so is it for the protocol detection probe.
        assert_eq!(dtls_probe(&rec), DtlsProbe::Match);
        assert_eq!(
            dtls_probe(&dtls_record(27, DTLS_VERSION_12, &[0u8; 2])),
            DtlsProbe::NoMatch
        );
    }

    #[test]
    fn test_known_handshake_types() {
        // OCSP stapling puts CertificateStatus (RFC 6066 8) on the
        // wire: it is a known DTLS handshake type, not a violation.
        assert!(is_known_handshake_type(DTLS_HS_CERTIFICATE_STATUS));
        assert_eq!(
            handshake_type_name(DTLS_HS_CERTIFICATE_STATUS),
            "certificate_status"
        );
        // An unregistered type stays unknown.
        assert!(!is_known_handshake_type(0x17));
    }
}
