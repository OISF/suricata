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

use super::error::DtlsError;
use super::parser::{
    build_full_handshake_message, dtls_probe, handshake_type_name, is_dtls_record_version,
    parse_dtls_handshake_message, record_type_name, DtlsHandshakeHeader, DtlsHelloParsed,
    DtlsProbe, DtlsReassemblyEvent, DtlsReassemblyQueue, DtlsRecordHeader, DTLS_CONTENT_TYPE_ACK,
    DTLS_CONTENT_TYPE_TLS12_CID, DTLS_HANDSHAKE_HDR_LEN, DTLS_HS_CLIENT_HELLO,
    DTLS_HS_SERVER_HELLO, DTLS_RECORD_HDR_LEN,
};
use crate::applayer::{self, *};
use crate::conf::conf_get;
use crate::core::{ALPROTO_FAILED, ALPROTO_UNKNOWN, IPPROTO_UDP};
use crate::direction::Direction;
use crate::encryption::EncryptionHandling;
use crate::flow::Flow;
use crate::tls_version::DTLS_VERSION_13;
use std::collections::VecDeque;
use std::ffi::CString;
use std::str::FromStr;
use suricata_sys::sys::{
    AppLayerParserState, AppProto, SCAppLayerParserConfParserEnabled,
    SCAppLayerParserRegisterLogger, SCAppLayerParserStateSetFlag,
    SCAppLayerProtoDetectConfProtoDetectionEnabled,
};
use tls_parser::TlsRecordType;

pub(super) static mut ALPROTO_DTLS: AppProto = ALPROTO_UNKNOWN;

static mut ENCRYPTION_BYPASS_ENABLED: EncryptionHandling =
    EncryptionHandling::ENCRYPTION_HANDLING_TRACK_ONLY;

#[derive(FromPrimitive, Debug, AppLayerEvent)]
pub enum DtlsEvent {
    InvalidRecord,
    InvalidHandshake,
    FragTooLong,
    ConflictingRetransmission,
    ReassemblyOverflow,
}

#[derive(Debug)]
pub struct DtlsTransaction {
    tx_id: u64,
    /// The record this transaction was created from, if any.
    pub record: Option<DtlsRecordHeader>,
    /// Parsed handshake information, if the transaction was created
    /// from a complete handshake message.
    pub hello: Option<DtlsHelloParsed>,
    /// True if this transaction was seen on the to-server stream.
    pub client: bool,
    /// The DTLS version to log, resolved by the parser state: the hello
    /// version if parsed, else this direction's version (a DTLS 1.3 record
    /// layer carries the 1.2 value, RFC 9147), else the record version.
    pub version: Option<u16>,
    /// Network representation of `version`, for the `dtls.version`
    /// sticky buffer.
    pub version_buf: [u8; 2],
    tx_data: AppLayerTxData,
}

impl DtlsTransaction {
    pub(super) fn new(
        record: Option<DtlsRecordHeader>, hello: Option<DtlsHelloParsed>, client: bool,
    ) -> Self {
        let direction = if client {
            Direction::ToServer
        } else {
            Direction::ToClient
        };
        DtlsTransaction {
            tx_id: 0,
            record,
            hello,
            client,
            version: None,
            version_buf: [0; 2],
            tx_data: AppLayerTxData::for_direction(direction),
        }
    }

    /// What the transaction describes: the DTLS handshake message
    /// type, or the record content type for a record that carries no
    /// handshake message. Used for the "type" field of the eve object.
    pub fn log_type(&self) -> Option<&'static str> {
        if let Some(hello) = &self.hello {
            return Some(handshake_type_name(hello.msg_type));
        }
        // A DTLS 1.3 protected record carries no cleartext content
        // type (it rides in the encrypted inner plaintext): there is
        // nothing to report in the "type" field.
        self.record
            .filter(|r| !r.dtls13)
            .map(|r| record_type_name(r.content_type))
    }
}

impl Transaction for DtlsTransaction {
    fn id(&self) -> u64 {
        self.tx_id
    }
}

pub struct DtlsState {
    state_data: AppLayerStateData,
    max_tx_id: u64,
    /// Reassembly of fragmented handshake messages, per direction.
    reasm_ts: DtlsReassemblyQueue,
    reasm_tc: DtlsReassemblyQueue,
    /// DTLS version seen in the client (to-server) direction.
    version_ts: Option<u16>,
    /// DTLS version seen in the server (to-client) direction.
    version_tc: Option<u16>,
    hello_ts: bool,
    hello_tc: bool,
    /// Set once the first protected record of a direction has been
    /// logged: a session picked up mid-stream (or seen in one
    /// direction only) must not log every encrypted datagram.
    protected_tx_ts: bool,
    protected_tx_tc: bool,
    /// Set once a direction has shown evidence that it has left the
    /// cleartext epoch: a protected record (an epoch already in
    /// progress, or a DTLS 1.3 unified header). DTLS 1.0/1.2 keep
    /// sending cleartext handshake messages after the Hellos
    /// (RFC 6347 4.2.4), so the Hellos alone are not the start of
    /// encrypted traffic.
    /// Set once a final ServerHello selected DTLS 1.3: the ClientHello
    /// offer does not establish it (a dual-stack client may get 1.2,
    /// RFC 9147 1), and only then is a unified-header record protected
    /// traffic.
    dtls13_selected: bool,
    switched_ts: bool,
    switched_tc: bool,
    flags_set: bool,
    /// Set once a record with an unusable content type or version has
    /// been reported for a direction, bounding the invalid-record
    /// events to one per direction. Valid CID records are skipped.
    unframeable_ts: bool,
    unframeable_tc: bool,
    transactions: VecDeque<DtlsTransaction>,
}

impl Default for DtlsState {
    fn default() -> Self {
        Self {
            state_data: AppLayerStateData::default(),
            max_tx_id: 0,
            reasm_ts: DtlsReassemblyQueue::new(),
            reasm_tc: DtlsReassemblyQueue::new(),
            version_ts: None,
            version_tc: None,
            hello_ts: false,
            hello_tc: false,
            protected_tx_ts: false,
            protected_tx_tc: false,
            dtls13_selected: false,
            switched_ts: false,
            switched_tc: false,
            flags_set: false,
            unframeable_ts: false,
            unframeable_tc: false,
            transactions: VecDeque::new(),
        }
    }
}

impl DtlsState {
    fn new() -> Self {
        Self::default()
    }

    // Free a transaction by ID.
    fn free_tx(&mut self, tx_id: u64) {
        let tx = self
            .transactions
            .iter()
            .position(|tx| tx.tx_id == tx_id + 1);
        if let Some(idx) = tx {
            let _ = self.transactions.remove(idx);
        }
    }

    fn get_tx(&mut self, tx_id: u64) -> Option<&DtlsTransaction> {
        self.transactions.iter().find(|&tx| tx.tx_id == tx_id + 1)
    }

    fn new_tx(&mut self, mut tx: DtlsTransaction) {
        // Resolve the DTLS version to log, see the field docs.
        tx.version = tx
            .hello
            .as_ref()
            .and_then(|h| h.version)
            .or({
                if tx.client {
                    self.version_ts
                } else {
                    self.version_tc
                }
            })
            .or_else(|| tx.record.map(|r| r.version));
        if let Some(v) = tx.version {
            tx.version_buf = v.to_be_bytes();
        }
        self.max_tx_id += 1;
        tx.tx_id = self.max_tx_id;
        self.transactions.push_back(tx);
    }

    fn new_tx_event(&mut self, record: Option<DtlsRecordHeader>, event: DtlsEvent, client: bool) {
        let mut tx = DtlsTransaction::new(record, None, client);
        tx.tx_data.set_event(event as u8);
        self.new_tx(tx);
    }

    /// True once a final ServerHello selected DTLS 1.3: a unified
    /// header is protected traffic then; elsewhere it is a byte
    /// pattern, also in flows whose ClientHello offered 1.3.
    fn dtls13_negotiated(&self) -> bool {
        self.dtls13_selected
    }

    /// Set the parser flags once both directions have left the
    /// cleartext epoch, per the encryption-handling configuration. A
    /// DTLS 1.0/1.2 handshake keeps sending cleartext messages after
    /// both Hellos (RFC 6347 4.2.4), so the Hellos are not the
    /// trigger; evidence of a protected record in each direction is.
    /// The flags are returned for the caller to apply, so the state
    /// logic can be tested alone.
    fn handshake_flags(&mut self) -> u16 {
        if self.flags_set
            || !(self.hello_ts && self.hello_tc && self.switched_ts && self.switched_tc)
        {
            return 0;
        }
        self.flags_set = true;
        match unsafe { ENCRYPTION_BYPASS_ENABLED } {
            EncryptionHandling::ENCRYPTION_HANDLING_BYPASS => {
                APP_LAYER_PARSER_NO_INSPECTION | APP_LAYER_PARSER_BYPASS_READY
            }
            EncryptionHandling::ENCRYPTION_HANDLING_TRACK_ONLY => APP_LAYER_PARSER_NO_INSPECTION,
            _ => 0,
        }
    }

    /// Parse the handshake messages of one record. A malformed,
    /// truncated or oversized handshake message invalidates its own
    /// record, never the datagram (RFC 6347 4.1.2.7: discard the
    /// invalid record, keep processing): the event is raised and the
    /// rest of the record is skipped.
    fn parse_handshake_record(
        &mut self, payload: &[u8], record: &DtlsRecordHeader, to_server: bool,
    ) {
        let mut buf = payload;
        while !buf.is_empty() {
            let (next_buf, hs_hdr) = match DtlsHandshakeHeader::from_bytes(buf) {
                Ok(x) => x,
                Err(_) => {
                    // Bad header, or a fragment that does not fit
                    // the record it declares to live in: this record
                    // is invalid, the following ones are not.
                    self.new_tx_event(Some(*record), DtlsEvent::InvalidHandshake, to_server);
                    return;
                }
            };
            let frag_len = hs_hdr.fragment_length as usize;
            let frag = &buf[DTLS_HANDSHAKE_HDR_LEN..DTLS_HANDSHAKE_HDR_LEN + frag_len];
            buf = next_buf;

            let feed_result = if to_server {
                self.reasm_ts.feed(
                    hs_hdr.msg_type,
                    hs_hdr.message_seq,
                    hs_hdr.length,
                    hs_hdr.fragment_offset,
                    frag.to_vec(),
                )
            } else {
                self.reasm_tc.feed(
                    hs_hdr.msg_type,
                    hs_hdr.message_seq,
                    hs_hdr.length,
                    hs_hdr.fragment_offset,
                    frag.to_vec(),
                )
            };
            match feed_result {
                Ok(Some(body)) => {
                    // The queue reports the type the message is
                    // logged under: the one its first fragment
                    // carried, or the whole message's own; type
                    // disagreements between fragments are flagged by
                    // the queue as a conflicting retransmission.
                    let msg_type = if to_server {
                        self.reasm_ts.completed_type.take()
                    } else {
                        self.reasm_tc.completed_type.take()
                    }
                    .unwrap_or(hs_hdr.msg_type);
                    let msg = build_full_handshake_message(
                        msg_type,
                        hs_hdr.length,
                        hs_hdr.message_seq,
                        &body,
                    );
                    match parse_dtls_handshake_message(&msg) {
                        Ok((_, Some(hello))) => {
                            // Track handshake progress from decoded
                            // Hellos only, gated on the direction. A
                            // HelloRetryRequest is a retry, not counted.
                            match (hello.msg_type, hello.is_retry, to_server) {
                                (DTLS_HS_CLIENT_HELLO, _, true) => self.hello_ts = true,
                                (DTLS_HS_SERVER_HELLO, false, false) => {
                                    self.hello_tc = true;
                                    // The version a final ServerHello
                                    // selected: 1.3 only ever follows
                                    // a 1.3 offer, but the converse
                                    // fall back exists (RFC 9147 1),
                                    // so this, not the offer, gates
                                    // unified-header protection.
                                    self.dtls13_selected = hello.version == Some(DTLS_VERSION_13);
                                }
                                _ => {}
                            }
                            if let Some(v) = hello.version {
                                if to_server {
                                    self.version_ts = Some(v);
                                } else {
                                    self.version_tc = Some(v);
                                    // The final ServerHello settles
                                    // the version of the session in
                                    // both directions: a 1.3 offer
                                    // answered with 1.2 (RFC 9147 1,
                                    // a server without 1.3) must log
                                    // the client's later records as
                                    // DTLS 1.2, not as the offer.
                                    // An HRR settles nothing.
                                    if hello.msg_type == DTLS_HS_SERVER_HELLO && !hello.is_retry {
                                        self.version_ts = Some(v);
                                    }
                                }
                            }
                            self.new_tx(DtlsTransaction::new(
                                Some(*record),
                                Some(hello),
                                to_server,
                            ));
                        }
                        Ok((hdr, None)) => {
                            // A complete handshake message of a type
                            // whose body is not parsed: keep the header
                            // of the message as reassembled.
                            self.new_tx(DtlsTransaction::new(
                                Some(*record),
                                Some(header_to_hello(hdr)),
                                to_server,
                            ));
                        }
                        Err(_) => {
                            // The body of a complete message does not
                            // decode: report without stopping and keep
                            // parsing the next message.
                            self.new_tx_event(
                                Some(*record),
                                DtlsEvent::InvalidHandshake,
                                to_server,
                            );
                        }
                    }
                }
                Ok(None) => {
                    // Waiting for more fragments, or a retransmission
                    // of an already logged message.
                }
                Err(e) => {
                    // A fragment that cannot be reassembled: report
                    // without stopping, the fragment is dropped and
                    // the next one is parsed.
                    let event = match e {
                        DtlsError::FragTooLong => DtlsEvent::FragTooLong,
                        _ => DtlsEvent::InvalidHandshake,
                    };
                    self.new_tx_event(Some(*record), event, to_server);
                }
            }
            // Reassembly outcomes that are not a broken fragment: a
            // message that repeated a delivered identity with other
            // bytes (delivered, but no real stack does this), or a
            // message dropped by the reassembly limits. The record
            // carrying the fragment is the one to report on.
            let pending = if to_server {
                self.reasm_ts.take_event()
            } else {
                self.reasm_tc.take_event()
            };
            if let Some(pending) = pending {
                match pending {
                    DtlsReassemblyEvent::ConflictingRetransmission => {
                        // The decoy was delivered: the event belongs
                        // on the transaction that logged it, not on a
                        // second, empty one.
                        let event = DtlsEvent::ConflictingRetransmission as u8;
                        match self.transactions.back_mut() {
                            Some(tx) => tx.tx_data.set_event(event),
                            None => self.new_tx_event(
                                Some(*record),
                                DtlsEvent::ConflictingRetransmission,
                                to_server,
                            ),
                        }
                    }
                    DtlsReassemblyEvent::ReassemblyOverflow => {
                        // Nothing was delivered: this record carries
                        // the event transaction.
                        self.new_tx_event(Some(*record), DtlsEvent::ReassemblyOverflow, to_server);
                    }
                }
            }
        }
    }

    fn parse(&mut self, input: &[u8], to_server: bool) {
        // Loop over multiple DTLS records in one datagram.
        let mut buf = input;
        while !buf.is_empty() {
            let (next_buf, record) = match DtlsRecordHeader::from_bytes(buf) {
                Ok(x) => x,
                // The datagram does not hold the whole record: it was
                // truncated (a snaplen limited capture, for instance).
                // Nothing to report: the flow stays DTLS.
                Err(DtlsError::Incomplete) => return,
                Err(_) => {
                    // CID-protected records (RFC 9146, RFC 9147 9.1)
                    // cannot be framed; end the datagram silently,
                    // recording switch evidence where the header
                    // readable here identifies ciphertext.
                    let b0 = buf[0];
                    let is_cid = b0 == DTLS_CONTENT_TYPE_TLS12_CID;
                    let protected = if is_cid {
                        // The classic header stays complete (RFC 9146
                        // 4), so a non-zero epoch is decisive.
                        buf.len() >= DTLS_RECORD_HDR_LEN
                            && is_dtls_record_version(u16::from_be_bytes([buf[1], buf[2]]))
                            && u16::from_be_bytes([buf[3], buf[4]]) > 0
                    } else if (b0 & 0xe0) == 0x20 && (b0 & 0x10) != 0 {
                        // A unified header is always DTLSCiphertext
                        // (RFC 9147 4); gate on the flow having
                        // decoded DTLS 1.3 traffic, not on the bits.
                        self.dtls13_negotiated()
                    } else {
                        false
                    };
                    if protected {
                        if to_server {
                            self.switched_ts = true;
                        } else {
                            self.switched_tc = true;
                        }
                    }
                    if protected || is_cid || ((b0 & 0xe0) == 0x20 && (b0 & 0x10) != 0) {
                        return;
                    }
                    let logged = if to_server {
                        self.unframeable_ts
                    } else {
                        self.unframeable_tc
                    };
                    if !logged {
                        if to_server {
                            self.unframeable_ts = true;
                        } else {
                            self.unframeable_tc = true;
                        }
                        self.new_tx_event(None, DtlsEvent::InvalidRecord, to_server);
                    }
                    return;
                }
            };
            // A protected record (an epoch already in progress, or a
            // DTLS 1.3 unified header) has no parsable payload: like
            // TLS and QUIC, DTLS logs the handshake, not encrypted
            // traffic. A unified header only counts as switch
            // evidence once the flow has decoded DTLS 1.3 hellos,
            // so its byte pattern cannot decide a DTLS 1.2 flow
            // (same gate as the CID branch below).
            if record.epoch > 0 || record.dtls13 {
                if (record.epoch > 0 && !record.dtls13) || self.dtls13_negotiated() {
                    if to_server {
                        self.switched_ts = true;
                    } else {
                        self.switched_tc = true;
                    }
                }
                if !(self.hello_ts && self.hello_tc) {
                    let already_logged = if to_server {
                        self.protected_tx_ts
                    } else {
                        self.protected_tx_tc
                    };
                    if !already_logged {
                        if to_server {
                            self.protected_tx_ts = true;
                        } else {
                            self.protected_tx_tc = true;
                        }
                        self.new_tx(DtlsTransaction::new(Some(record), None, to_server));
                    }
                }
                buf = next_buf;
                continue;
            }
            let payload_len = record.length as usize;
            let payload = &buf[DTLS_RECORD_HDR_LEN..DTLS_RECORD_HDR_LEN + payload_len];
            buf = next_buf;

            if record.content_type == TlsRecordType::Handshake {
                self.parse_handshake_record(payload, &record, to_server);
            } else if record.content_type == TlsRecordType(DTLS_CONTENT_TYPE_ACK) {
                // A DTLS 1.3 ACK in a DTLSPlaintext record (RFC 9147 4
                // and 7): framed by the header above, silently
                // consumed. Its body is a list of record numbers, not
                // a handshake message, and it carries nothing to log.
            } else {
                // Change cipher spec, alert, application data and
                // heartbeat records: we only keep the record
                // information.
                self.new_tx(DtlsTransaction::new(Some(record), None, to_server));
            }
        }
    }
}

/// Build a minimal DtlsHelloParsed from a handshake header, for
/// message types whose body is not parsed.
fn header_to_hello(hdr: DtlsHandshakeHeader) -> DtlsHelloParsed {
    DtlsHelloParsed {
        msg_type: hdr.msg_type,
        is_retry: false,
        message_seq: hdr.message_seq,
        version: None,
        ciphers: Vec::new(),
        sni: None,
        extv: Vec::new(),
        ja3: None,
        ja3_hash: None,
        ja4: None,
    }
}

impl State<DtlsTransaction> for DtlsState {
    fn get_transaction_count(&self) -> usize {
        self.transactions.len()
    }

    fn get_transaction_by_index(&self, index: usize) -> Option<&DtlsTransaction> {
        self.transactions.get(index)
    }
}

extern "C" fn dtls_state_new(
    _orig_state: *mut std::os::raw::c_void, _orig_proto: AppProto,
) -> *mut std::os::raw::c_void {
    let state = DtlsState::new();
    let boxed = Box::new(state);
    return Box::into_raw(boxed) as *mut _;
}

extern "C" fn dtls_state_free(state: *mut std::os::raw::c_void) {
    // Just unbox...
    std::mem::drop(unsafe { Box::from_raw(state as *mut DtlsState) });
}

unsafe extern "C" fn dtls_state_tx_free(state: *mut std::os::raw::c_void, tx_id: u64) {
    let state = cast_pointer!(state, DtlsState);
    state.free_tx(tx_id);
}

unsafe extern "C" fn dtls_probing_parser(
    _flow: *const Flow, _direction: u8, input: *const u8, input_len: u32, _rdir: *mut u8,
) -> AppProto {
    if input.is_null() {
        return ALPROTO_UNKNOWN;
    }
    let slice = build_slice!(input, input_len as usize);

    match dtls_probe(slice) {
        DtlsProbe::Match => ALPROTO_DTLS,
        DtlsProbe::NoMatch => ALPROTO_FAILED,
        // Undecidable on this datagram. Detection here is one-shot per
        // direction (AppLayerHandleUdp caches an undecided UDP probe
        // as a failure for that direction), so this is only a retry
        // path when the other direction resolves the flow first.
        DtlsProbe::NeedMore => ALPROTO_UNKNOWN,
    }
}

unsafe extern "C" fn dtls_parse_tc(
    _flow: *mut Flow, state: *mut std::os::raw::c_void, pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, DtlsState);
    let buf = stream_slice.as_slice();

    // A datagram protocol has no data to wait for: what cannot be parsed
    // now is reported or dropped and the datagram is done, so traffic
    // never puts the parser into an error state.
    state.parse(buf, false);
    let flags = state.handshake_flags();
    if flags != 0 {
        SCAppLayerParserStateSetFlag(pstate, flags);
    }
    return AppLayerResult::ok();
}

unsafe extern "C" fn dtls_parse_ts(
    _flow: *mut Flow, state: *mut std::os::raw::c_void, pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, DtlsState);
    let buf = stream_slice.as_slice();

    state.parse(buf, true);
    let flags = state.handshake_flags();
    if flags != 0 {
        SCAppLayerParserStateSetFlag(pstate, flags);
    }
    return AppLayerResult::ok();
}

unsafe extern "C" fn dtls_state_get_tx(
    state: *mut std::os::raw::c_void, tx_id: u64,
) -> *mut std::os::raw::c_void {
    let state = cast_pointer!(state, DtlsState);
    match state.get_tx(tx_id) {
        Some(tx) => {
            return tx as *const _ as *mut _;
        }
        None => {
            return std::ptr::null_mut();
        }
    }
}

unsafe extern "C" fn dtls_state_get_tx_count(state: *mut std::os::raw::c_void) -> u64 {
    let state = cast_pointer!(state, DtlsState);
    return state.max_tx_id;
}

unsafe extern "C" fn dtls_tx_get_alstate_progress(
    _tx: *mut std::os::raw::c_void, _direction: u8,
) -> std::os::raw::c_int {
    return 1;
}

export_tx_data_get!(dtls_get_tx_data, DtlsTransaction);
export_state_data_get!(dtls_get_state_data, DtlsState);

// Parser name as a C style string.
const PARSER_NAME: &[u8] = b"dtls\0";

#[no_mangle]
pub unsafe extern "C" fn SCRegisterDtlsParser() {
    // SIP over DTLS is the main IANA registered DTLS service. Additional
    // ports can be configured with app-layer.protocols.dtls.detection-ports.
    let default_port = CString::new("[5060,5061]").unwrap();
    let parser = RustParser {
        name: PARSER_NAME.as_ptr() as *const std::os::raw::c_char,
        default_port: default_port.as_ptr(),
        ipproto: IPPROTO_UDP,
        probe_ts: Some(dtls_probing_parser),
        probe_tc: Some(dtls_probing_parser),
        // No depth limits: the probe reports a datagram too short to
        // decide, and a probing parser capped by max_depth would be
        // ruled out for the flow after one inconclusive datagram.
        min_depth: 0,
        max_depth: 0,
        state_new: dtls_state_new,
        state_free: dtls_state_free,
        tx_free: dtls_state_tx_free,
        parse_ts: dtls_parse_ts,
        parse_tc: dtls_parse_tc,
        get_tx_count: dtls_state_get_tx_count,
        get_tx: dtls_state_get_tx,
        tx_comp_st_ts: 1,
        tx_comp_st_tc: 1,
        tx_get_progress: dtls_tx_get_alstate_progress,
        get_eventinfo: Some(DtlsEvent::get_event_info),
        get_eventinfo_byid: Some(DtlsEvent::get_event_info_by_id),
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: None,
        get_tx_iterator: Some(applayer::state_get_tx_iterator::<DtlsState, DtlsTransaction>),
        get_tx_data: dtls_get_tx_data,
        get_state_data: dtls_get_state_data,
        apply_tx_config: None,
        flags: 0,
        get_frame_id_by_name: None,
        get_frame_name_by_id: None,
        get_state_id_by_name: None,
        get_state_name_by_id: None,
    };

    let ip_proto_str = CString::new("udp").unwrap();

    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let alproto = applayer_register_protocol_detection(&parser, 1);
        ALPROTO_DTLS = alproto;
        if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
            let _ = AppLayerRegisterParser(&parser, alproto);
            if let Some(val) = conf_get("app-layer.protocols.dtls.encryption-handling") {
                if let Ok(eh) = EncryptionHandling::from_str(val) {
                    unsafe { ENCRYPTION_BYPASS_ENABLED = eh };
                } else {
                    SCFatalErrorOnInit!("Unknown value {} for dtls.encryption-handling.", val);
                }
            }
        }
        SCLogDebug!("Rust dtls parser registered.");
        SCAppLayerParserRegisterLogger(IPPROTO_UDP, ALPROTO_DTLS);
    } else {
        SCLogDebug!("Protocol detector and parser disabled for dtls.");
    }
}

#[cfg(test)]
mod tests {
    use super::super::parser::{
        DTLS_HRR_RANDOM, DTLS_HS_CERTIFICATE, DTLS_HS_CERTIFICATE_STATUS,
        DTLS_HS_CLIENT_KEY_EXCHANGE, DTLS_HS_SERVER_HELLO_DONE, DTLS_HS_SERVER_KEY_EXCHANGE,
    };
    use super::*;
    use crate::tls_version::{DTLS_VERSION_12, DTLS_VERSION_13};

    /// Build a DTLS record around the given payload.
    fn record(content_type: u8, version: u16, epoch: u16, payload: &[u8]) -> Vec<u8> {
        let mut rec = Vec::with_capacity(DTLS_RECORD_HDR_LEN + payload.len());
        rec.push(content_type);
        rec.extend_from_slice(&version.to_be_bytes());
        rec.extend_from_slice(&epoch.to_be_bytes());
        rec.extend_from_slice(&[0u8; 6]); // sequence number
        rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        rec.extend_from_slice(payload);
        rec
    }

    /// Build a complete (unfragmented) handshake message record.
    fn handshake_record(msg_type: u8, message_seq: u16, body: &[u8]) -> Vec<u8> {
        record(
            u8::from(TlsRecordType::Handshake),
            DTLS_VERSION_12,
            0,
            &build_full_handshake_message(msg_type, body.len() as u32, message_seq, body),
        )
    }

    /// A minimal DTLS ClientHello body, optionally advertising DTLS 1.3
    /// in the supported_versions extension.
    fn client_hello_body(with_dtls13: bool, cookie: &[u8]) -> Vec<u8> {
        let server_name: &[u8] = b"dtls.example.com";
        let mut sni = Vec::new();
        let entry_len = 1 + 2 + server_name.len();
        sni.extend_from_slice(&(entry_len as u16).to_be_bytes());
        sni.push(0x00);
        sni.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
        sni.extend_from_slice(server_name);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni);
        if with_dtls13 {
            let mut sv = vec![4u8]; // vector length, in bytes
            sv.extend_from_slice(&DTLS_VERSION_12.to_be_bytes());
            sv.extend_from_slice(&DTLS_VERSION_13.to_be_bytes());
            exts.extend_from_slice(&43u16.to_be_bytes());
            exts.extend_from_slice(&(sv.len() as u16).to_be_bytes());
            exts.extend_from_slice(&sv);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&DTLS_VERSION_12.to_be_bytes()); // legacy version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id length
        body.push(cookie.len() as u8); // cookie length
        body.extend_from_slice(cookie);
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites length
        body.extend_from_slice(&0xc02fu16.to_be_bytes());
        body.push(1); // compression methods length
        body.push(0); // null
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        body
    }

    fn server_hello_body() -> Vec<u8> {
        // A TLS/DTLS ServerHello compression field is a single byte
        // (not a length-prefixed vector as in the ClientHello).
        let mut body = Vec::new();
        body.extend_from_slice(&DTLS_VERSION_12.to_be_bytes()); // legacy version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id length
        body.extend_from_slice(&0xc02fu16.to_be_bytes()); // cipher suite
        body.push(0); // compression method (null)
        body.extend_from_slice(&0u16.to_be_bytes()); // no extensions
        body
    }

    fn server_hello_body_dtls13() -> Vec<u8> {
        // A final ServerHello selecting DTLS 1.3: the supported_versions
        // extension carries the single selected version (RFC 8446 4.1.3).
        let mut body = Vec::new();
        body.extend_from_slice(&DTLS_VERSION_12.to_be_bytes()); // legacy version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id length
        body.extend_from_slice(&0xc02fu16.to_be_bytes()); // cipher suite
        body.push(0); // compression method (null)
        body.extend_from_slice(&6u16.to_be_bytes()); // extensions length
        body.extend_from_slice(&43u16.to_be_bytes()); // supported_versions
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&DTLS_VERSION_13.to_be_bytes());
        body
    }

    /// Protected evidence in both directions: the point where the
    /// encryption-handling flags apply (DTLS 1.0/1.2 stay cleartext
    /// after the Hellos, RFC 6347 4.2.4).
    fn switch_both(state: &mut DtlsState) {
        state.parse(&record(23, DTLS_VERSION_12, 1, &[1u8; 16]), true);
        state.parse(&record(23, DTLS_VERSION_12, 1, &[2u8; 16]), false);
    }

    #[test]
    fn test_client_hello_transaction() {
        let mut state = DtlsState::new();
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(false, b"")),
            true,
        );
        assert_eq!(state.transactions.len(), 1);
        let tx = state.transactions.iter().next().unwrap();
        assert_eq!(tx.log_type(), Some("client_hello"));
        assert_eq!(tx.version, Some(DTLS_VERSION_12));
        assert_eq!(tx.version_buf, [0xfe, 0xfd]);
        assert_eq!(
            tx.hello.as_ref().unwrap().sni.as_deref(),
            Some(server_name())
        );
        #[cfg(feature = "ja4")]
        {
            let ja4: Option<&str> = tx.hello.as_ref().unwrap().ja4.as_ref().map(|j| j.as_ref());
            assert_eq!(ja4, Some("dd2d010100_f06271c2b022_d2e2adf7177b"));
        }
        // A client hello alone must not stop the inspection: the
        // handshake has not been seen in both directions.
        assert_eq!(state.handshake_flags(), 0);
    }

    fn server_name() -> &'static [u8] {
        b"dtls.example.com"
    }

    #[test]
    fn test_dtls13_version_from_extensions() {
        let mut state = DtlsState::new();
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(true, b"")),
            true,
        );
        let tx = state.transactions.iter().next().unwrap();
        // The record layer and the legacy version both say DTLS 1.2:
        // only the supported_versions extension reveals DTLS 1.3.
        assert_eq!(tx.version, Some(DTLS_VERSION_13));
        assert_eq!(tx.version_buf, [0xfe, 0xfc]);
        #[cfg(feature = "ja4")]
        {
            let ja4: Option<&str> = tx.hello.as_ref().unwrap().ja4.as_ref().map(|j| j.as_ref());
            assert_eq!(ja4, Some("dd2d010200_f06271c2b022_9b00d4eb1ff0"));
        }
    }

    #[test]
    fn test_handshake_seen_both_directions_sets_flags() {
        let mut state = DtlsState::new();
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(false, b"")),
            true,
        );
        state.parse(
            &handshake_record(DTLS_HS_SERVER_HELLO, 1, &server_hello_body()),
            false,
        );
        assert_eq!(state.transactions.len(), 2);
        // Both Hellos are not the start of encrypted traffic: DTLS
        // 1.0/1.2 send cleartext messages after the ServerHello
        // (RFC 6347 4.2.4), so no flag yet.
        assert_eq!(state.handshake_flags(), 0);
        // Evidence of a protected record in each direction switches
        // the flow to the configured encryption handling.
        state.parse(&record(23, DTLS_VERSION_12, 1, &[1u8; 16]), true);
        assert_eq!(state.handshake_flags(), 0);
        state.parse(&record(23, DTLS_VERSION_12, 1, &[2u8; 16]), false);
        // Default encryption-handling is track-only.
        assert_eq!(state.handshake_flags(), APP_LAYER_PARSER_NO_INSPECTION);
        // And it is only reported once.
        assert_eq!(state.handshake_flags(), 0);
    }

    #[test]
    fn test_cid_ciphertext_counts_as_switch_evidence() {
        // A direction whose protected records all carry a negotiated
        // CID (RFC 9146 4) shows only content type 25 records after
        // its Hello. Their readable classic header (known version,
        // epoch > 0) is switch evidence, or the encryption handling
        // would never apply to CID-only flows.
        let mut state = DtlsState::new();
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(false, b"")),
            true,
        );
        state.parse(
            &handshake_record(DTLS_HS_SERVER_HELLO, 1, &server_hello_body()),
            false,
        );
        assert_eq!(state.handshake_flags(), 0);
        // The client switches to CID-enhanced ciphertext (epoch 1);
        // one direction alone must not apply the mode.
        state.parse(&record(25, DTLS_VERSION_12, 1, &[0xAA_u8; 16]), true);
        assert_eq!(state.handshake_flags(), 0);
        // The server's protected record completes it.
        state.parse(&record(23, DTLS_VERSION_12, 1, &[2u8; 16]), false);
        assert_eq!(state.handshake_flags(), APP_LAYER_PARSER_NO_INSPECTION);
    }

    #[test]
    fn test_cid_record_without_protection_is_not_switch_evidence() {
        // A leading 25 byte, or a CID record whose readable header is
        // still epoch 0 (the cleartext handshake stage of RFC 9146),
        // must not count as protection evidence.
        let mut state = DtlsState::new();
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(false, b"")),
            true,
        );
        state.parse(
            &handshake_record(DTLS_HS_SERVER_HELLO, 1, &server_hello_body()),
            false,
        );
        // type 25, epoch 0: a CID-wrapped cleartext record.
        state.parse(&record(25, DTLS_VERSION_12, 0, &[0xAA_u8; 16]), true);
        // type 25 with a version that is not a DTLS record version.
        state.parse(&record(25, 0x0303, 1, &[0xBB_u8; 16]), true);
        state.parse(&record(23, DTLS_VERSION_12, 1, &[2u8; 16]), false);
        // Only one direction has protection evidence: no flag.
        assert_eq!(state.handshake_flags(), 0);
    }

    #[test]
    fn test_cid_unified_header_switch_evidence() {
        // A unified header with the C bit set is protected whatever
        // its EE bits (every unified record is a DTLSCiphertext,
        // RFC 9147 4); the evidence gates on a final ServerHello
        // selecting DTLS 1.3, not on the ClientHello offer: a
        // dual-stack client that lands on 1.2 must not be switched
        // by the pattern (RFC 9147 1).
        let mut state = DtlsState::new();
        // No DTLS 1.3 seen yet: a leading byte is not enough.
        state.parse(&[0x31u8, 0, 0, 0, 0], true);
        assert!(state.transactions.is_empty());
        // A 1.3 offer with a final ServerHello selecting 1.2: still
        // no 1.3 on the wire, no evidence.
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(true, b"")),
            true,
        );
        state.parse(
            &handshake_record(DTLS_HS_SERVER_HELLO, 1, &server_hello_body()),
            false,
        );
        state.parse(&[0x3au8, 0, 0, 0, 0], true);
        state.parse(&[0x30u8, 0, 0, 0], false);
        assert_eq!(state.handshake_flags(), 0);
        // The final ServerHello selecting DTLS 1.3 (a state update,
        // not a second negotiation in this test's flow): the same
        // records now are protected traffic.
        state.parse(
            &handshake_record(DTLS_HS_SERVER_HELLO, 1, &server_hello_body_dtls13()),
            false,
        );
        state.parse(&[0x3au8, 0, 0, 0, 0], true);
        // 0x3A: C set, 16-bit sequence number, EE 00 (a higher
        // epoch): protected, switches this direction.
        assert_eq!(state.handshake_flags(), 0); // one direction only
        state.parse(&[0x30u8, 0, 0, 0], false); // EE 00: also protected
        assert_eq!(state.handshake_flags(), APP_LAYER_PARSER_NO_INSPECTION);
    }

    #[test]
    fn test_unified_pattern_not_switch_evidence_in_12_flow() {
        // A 001CSLEE byte pattern must not switch a direction in a
        // flow whose final ServerHello did not select DTLS 1.3,
        // whatever its EE bits: they are the two low bits of the
        // epoch (RFC 9147 4, Figure 3), meaningless in 1.2. Offered
        // 1.3 on purpose: the offer alone must not open the gate.
        for b0 in 0x2cu8..=0x2fu8 {
            let mut state = DtlsState::new();
            state.parse(
                &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(true, b"")),
                true,
            );
            state.parse(
                &handshake_record(DTLS_HS_SERVER_HELLO, 1, &server_hello_body()),
                false,
            );
            // A framable unified header (C=0, length present).
            let mut enc = vec![b0];
            enc.extend_from_slice(&1u16.to_be_bytes());
            enc.extend_from_slice(&16u16.to_be_bytes());
            enc.extend_from_slice(&[4u8; 16]);
            state.parse(&enc, true);
            // The server's real epoch-1 record: evidence in one
            // direction only, so still no flags.
            state.parse(&record(23, DTLS_VERSION_12, 1, &[2u8; 16]), false);
            assert_eq!(state.handshake_flags(), 0, "pattern {:02x}", b0);
            // The client's protected record completes the condition.
            state.parse(&record(23, DTLS_VERSION_12, 1, &[1u8; 16]), true);
            assert_eq!(state.handshake_flags(), APP_LAYER_PARSER_NO_INSPECTION);
        }
    }

    #[test]
    fn test_toserver_server_hello_does_not_end_inspection() {
        // A ServerHello carried in a toserver record must not complete
        // the handshake: client traffic alone must not end the
        // inspection of the flow (the QUIC parser gates the same flags
        // on direction). The second datagram is the cookie-carrying
        // ClientHello of the DTLS 1.2 cookie exchange: a fresh message
        // (same message_seq, longer body), so it is logged rather than
        // treated as a retransmission.
        let mut datagram = Vec::new();
        datagram.extend_from_slice(&handshake_record(
            DTLS_HS_CLIENT_HELLO,
            0,
            &client_hello_body(false, b""),
        ));
        datagram.extend_from_slice(&handshake_record(
            DTLS_HS_SERVER_HELLO,
            1,
            &server_hello_body(),
        ));
        let mut state = DtlsState::new();
        state.parse(&datagram, true);
        assert_eq!(state.transactions.len(), 2);
        // The toserver ServerHello did not complete the handshake: no
        // flags, the flow keeps being inspected.
        assert_eq!(state.handshake_flags(), 0);
        // The cookie-carrying ClientHello is still parsed and logged
        // after the spoofed server hello.
        state.parse(
            &handshake_record(
                DTLS_HS_CLIENT_HELLO,
                0,
                &client_hello_body(false, &[1u8; 16]),
            ),
            true,
        );
        assert_eq!(state.transactions.len(), 3);
        assert_eq!(state.handshake_flags(), 0);
        // The real server hello completes the handshake, but the
        // encryption-handling flags wait for both directions to show
        // protected traffic: DTLS 1.2 keeps sending cleartext after
        // the ServerHello.
        state.parse(
            &handshake_record(DTLS_HS_SERVER_HELLO, 1, &server_hello_body()),
            false,
        );
        assert_eq!(state.handshake_flags(), 0);
        state.parse(&record(23, DTLS_VERSION_12, 1, &[1u8; 16]), true);
        state.parse(&record(23, DTLS_VERSION_12, 1, &[2u8; 16]), false);
        assert_eq!(state.handshake_flags(), APP_LAYER_PARSER_NO_INSPECTION);
    }

    #[test]
    fn test_protected_records_after_handshake_are_not_logged() {
        // Once the handshake has been seen in both directions, the
        // protected records of the session create no transactions: a
        // long DTLS session must not emit one EVE record per datagram.
        let mut state = DtlsState::new();
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(false, b"")),
            true,
        );
        state.parse(
            &handshake_record(DTLS_HS_SERVER_HELLO, 1, &server_hello_body()),
            false,
        );
        assert_eq!(state.transactions.len(), 2);
        // The client's encrypted flight and the session's encrypted
        // data: no transaction, no event, the flow keeps parsing.
        state.parse(&record(22, DTLS_VERSION_12, 1, &[2u8; 40]), true);
        state.parse(&record(23, DTLS_VERSION_12, 1, &[3u8; 40]), false);
        assert_eq!(state.transactions.len(), 2);
    }

    #[test]
    fn test_midstream_protected_records_are_bounded() {
        // A session picked up after its handshake (or captured in one
        // direction only): the probe matches any protected record with
        // a DTLS version, so the flow is detected as DTLS with no
        // handshake ever seen. The protected records are still bounded
        // to one transaction per direction, not one per datagram.
        let mut state = DtlsState::new();
        for i in 0..10u16 {
            state.parse(
                &record(23, DTLS_VERSION_12, 1, &[(i % 256) as u8; 48]),
                i % 2 == 0,
            );
        }
        // Five protected records per direction: only the first of each
        // is logged.
        assert_eq!(state.transactions.len(), 2);
        assert_eq!(state.handshake_flags(), 0);
        // A cleartext handshake seen later is still parsed and logged
        // and completes the handshake; after that the protected
        // records create no transactions at all.
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(false, b"")),
            true,
        );
        state.parse(
            &handshake_record(DTLS_HS_SERVER_HELLO, 1, &server_hello_body()),
            false,
        );
        assert_eq!(state.handshake_flags(), APP_LAYER_PARSER_NO_INSPECTION);
        state.parse(&record(23, DTLS_VERSION_12, 1, &[9u8; 48]), true);
        assert_eq!(state.transactions.len(), 4);
    }

    #[test]
    fn test_dtls13_server_flight() {
        // A DTLS 1.3 server datagram: the ServerHello is cleartext
        // (DTLS 1.2 record layer, supported_versions extension), the
        // following encrypted record uses the DTLS 1.3 unified header
        // (RFC 9147 4, figure 3). The unified record must be framed
        // rather than reported as invalid_record, the ServerHello must
        // still be parsed, and a record seen after both hellos creates
        // no transaction.
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&DTLS_VERSION_12.to_be_bytes()); // legacy version
        sh_body.extend_from_slice(&[0u8; 32]); // random
        sh_body.push(0); // session id length
        sh_body.extend_from_slice(&0xc02fu16.to_be_bytes()); // cipher suite
        sh_body.push(0); // compression method (null)
        sh_body.extend_from_slice(&6u16.to_be_bytes()); // extensions length
        sh_body.extend_from_slice(&43u16.to_be_bytes()); // supported_versions
        sh_body.extend_from_slice(&2u16.to_be_bytes());
        sh_body.extend_from_slice(&DTLS_VERSION_13.to_be_bytes()); // one version,
                                                                   // no vector length prefix (RFC 8446 4.1.3)
        let sh = record(
            u8::from(TlsRecordType::Handshake),
            DTLS_VERSION_12,
            0,
            &build_full_handshake_message(DTLS_HS_SERVER_HELLO, sh_body.len() as u32, 1, &sh_body),
        );
        // 0x2d = 001CSLEE: C=0, S=1 (16 bit seq), L=1 (length present),
        // E=1 (epoch 1): 13 byte header + 16 byte opaque payload.
        let mut enc = vec![0x2du8];
        enc.extend_from_slice(&1u16.to_be_bytes());
        enc.extend_from_slice(&16u16.to_be_bytes());
        enc.extend_from_slice(&[4u8; 16]);
        let mut datagram = Vec::new();
        datagram.extend_from_slice(&sh);
        datagram.extend_from_slice(&enc);

        let mut state = DtlsState::new();
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(true, b"")),
            true,
        );
        state.parse(&datagram, false);
        // The ServerHello is logged with the DTLS 1.3 version from
        // the supported_versions extension.
        let sh_tx = state
            .transactions
            .iter()
            .find(|tx| tx.log_type() == Some("server_hello"))
            .unwrap();
        assert_eq!(sh_tx.version, Some(DTLS_VERSION_13));
        // The protected record (seen after both hellos) created no
        // transaction: two in total.
        assert_eq!(state.transactions.len(), 2);
        // A later cleartext record is still parsed: the flow is alive.
        state.parse(&record(0x15, DTLS_VERSION_12, 0, &[1u8, 0u8]), false);
        assert_eq!(state.transactions.len(), 3);
    }

    #[test]
    fn test_protected_record_is_not_parsed() {
        // A handshake record of an epoch already in progress carries
        // protected payload: it must not be mistaken for a handshake
        // message, and it must not raise an event. The record itself is
        // logged with its record layer fields.
        let mut state = DtlsState::new();
        let cipher = [0xa5u8; 40];
        state.parse(
            &record(
                u8::from(TlsRecordType::Handshake),
                DTLS_VERSION_12,
                1,
                &cipher,
            ),
            false,
        );
        assert_eq!(state.transactions.len(), 1);
        let tx = state.transactions.iter().next().unwrap();
        assert_eq!(tx.log_type(), Some("handshake"));
        assert!(tx.hello.is_none());
        // Several protected records coalesced in one datagram are each
        // framed (none is reported invalid), but only the first one of
        // the direction creates a transaction: the rest of a session
        // the sensor picks up mid-stream must not log one record per
        // datagram.
        let mut state = DtlsState::new();
        let mut datagram = Vec::new();
        datagram.extend_from_slice(&record(20, DTLS_VERSION_12, 1, &[2u8]));
        datagram.extend_from_slice(&record(23, DTLS_VERSION_12, 1, &[0xaau8; 14]));
        datagram.extend_from_slice(&record(21, DTLS_VERSION_12, 1, &[1u8, 0u8]));
        state.parse(&datagram, false);
        assert_eq!(state.transactions.len(), 1);
        // The other direction gets its own first-record transaction.
        state.parse(&record(23, DTLS_VERSION_12, 1, &[9u8; 8]), true);
        assert_eq!(state.transactions.len(), 2);
    }

    #[test]
    fn test_truncated_record_is_not_an_event() {
        // A datagram that does not hold the record it announces (a
        // snaplen limited capture, for instance) is not a protocol
        // violation, and the flow stays parseable.
        let mut state = DtlsState::new();
        let rec = handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(false, b""));
        state.parse(&rec[..rec.len() - 6], true);
        assert!(state.transactions.is_empty());
        // A later, complete datagram is still parsed.
        state.parse(&rec, true);
        assert_eq!(state.transactions.len(), 1);
    }

    #[test]
    fn test_invalid_record_is_reported_once_and_flow_continues() {
        // A record with an unusable content type reports the anomaly
        // once per direction and ends that datagram; the flow keeps
        // parsing, in UDP the next datagram has a known boundary.
        let mut state = DtlsState::new();
        state.parse(&record(0x01, DTLS_VERSION_12, 0, &[0u8; 20]), true);
        assert_eq!(state.transactions.len(), 1);
        // A repeat in the same direction reports nothing more.
        state.parse(&record(0x01, DTLS_VERSION_12, 0, &[0u8; 20]), true);
        assert_eq!(state.transactions.len(), 1);
        // A later valid datagram is still parsed: the flow is alive.
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(false, b"")),
            true,
        );
        assert_eq!(state.transactions.len(), 2);
        // The other direction gets its own first report.
        state.parse(&record(0x01, DTLS_VERSION_12, 0, &[0u8; 20]), false);
        assert_eq!(state.transactions.len(), 3);
    }

    #[test]
    fn test_valid_cid_record_is_silent() {
        // A DTLS 1.3 record with the CID bit set (RFC 9146) cannot be
        // framed (the CID length is negotiated) but is valid: no
        // event, and the next datagram is still parsed.
        let mut state = DtlsState::new();
        // 0x3d = 001CSLEE with C=1 (0x2d | 0x10): a CID-protected
        // unified-header record.
        let mut cid = vec![0x3du8];
        cid.extend_from_slice(&1u16.to_be_bytes()); // 16-bit sequence number
        cid.extend_from_slice(&8u16.to_be_bytes()); // length
        cid.extend_from_slice(&[7u8; 8]);
        state.parse(&cid, false);
        assert!(state.transactions.is_empty());
        // An RFC 9146 tls12_cid record (content type 25) is valid too.
        state.parse(&record(25, DTLS_VERSION_12, 0, &[1u8, 2u8]), true);
        assert!(state.transactions.is_empty());
        // A repeat in either direction reports nothing.
        state.parse(&cid, false);
        state.parse(&record(25, DTLS_VERSION_12, 0, &[3u8, 4u8]), true);
        assert!(state.transactions.is_empty());
        // A later cleartext record is still parsed.
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(false, b"")),
            true,
        );
        assert_eq!(state.transactions.len(), 1);
    }

    #[test]
    fn test_version_fallback_settles_both_directions() {
        // A DTLS 1.3 offer answered with a DTLS 1.2 ServerHello
        // (RFC 9147 1: a server without 1.3 support): the final
        // ServerHello settles the version of the session, so the
        // client's later transactions log DTLS 1.2, not the offer.
        let mut state = DtlsState::new();
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(true, b"")),
            true,
        );
        state.parse(
            &handshake_record(DTLS_HS_SERVER_HELLO, 1, &server_hello_body()),
            false,
        );
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_KEY_EXCHANGE, 2, b"\x01\x02"),
            true,
        );
        let versions: Vec<Option<u16>> = state.transactions.iter().map(|t| t.version).collect();
        assert_eq!(
            versions,
            vec![
                Some(DTLS_VERSION_13), // the offer itself
                Some(DTLS_VERSION_12), // the selection
                Some(DTLS_VERSION_12), // client, after the fallback
            ]
        );
    }

    #[test]
    fn test_hello_retry_request_does_not_settle_the_version() {
        // A retry is not a final ServerHello, even when it carries
        // the 1.3 version: the session settles only with the hello
        // that completes the negotiation.
        let mut hrr_body = Vec::new();
        hrr_body.extend_from_slice(&DTLS_VERSION_12.to_be_bytes()); // legacy version
        hrr_body.extend_from_slice(&DTLS_HRR_RANDOM); // the retry random
        hrr_body.push(0); // session id length
        hrr_body.extend_from_slice(&0x1301u16.to_be_bytes()); // cipher suite
        hrr_body.push(0); // compression method (null)
        let mut exts = Vec::new();
        exts.extend_from_slice(&43u16.to_be_bytes()); // supported_versions
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&DTLS_VERSION_13.to_be_bytes());
        hrr_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hrr_body.extend_from_slice(&exts);
        let mut state = DtlsState::new();
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(true, b"")),
            true,
        );
        state.parse(&handshake_record(DTLS_HS_SERVER_HELLO, 0, &hrr_body), false);
        // A cleartext client record after the retry: still the
        // offered 1.3, the negotiation is open.
        state.parse(&record(23, DTLS_VERSION_12, 0, b"payload"), true);
        let versions: Vec<Option<u16>> = state.transactions.iter().map(|t| t.version).collect();
        assert_eq!(versions[2], Some(DTLS_VERSION_13));
    }

    #[test]
    fn test_hello_retry_request_does_not_complete_handshake() {
        // A DTLS 1.3 HelloRetryRequest (RFC 9147) has the ServerHello
        // format but is a retry: it must not complete the handshake,
        // so the retried ClientHello stays open for inspection.
        let mut hrr_body = Vec::new();
        hrr_body.extend_from_slice(&DTLS_VERSION_12.to_be_bytes()); // legacy version
        hrr_body.extend_from_slice(&DTLS_HRR_RANDOM); // the retry random
        hrr_body.push(0); // session id length
        hrr_body.extend_from_slice(&0xc02fu16.to_be_bytes()); // cipher suite
        hrr_body.push(0); // compression method (null)
        hrr_body.extend_from_slice(&0u16.to_be_bytes()); // no extensions
        let mut state = DtlsState::new();
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(true, b"")),
            true,
        );
        // The server's HelloRetryRequest (cookie extension omitted).
        state.parse(&handshake_record(DTLS_HS_SERVER_HELLO, 1, &hrr_body), false);
        // The retry is logged, but the handshake is not complete: the
        // flow stays open for inspection.
        assert_eq!(state.transactions.len(), 2);
        assert_eq!(state.handshake_flags(), 0);
        // The client's second ClientHello, carrying the cookie.
        state.parse(
            &handshake_record(
                DTLS_HS_CLIENT_HELLO,
                2,
                &client_hello_body(true, &[1u8; 16]),
            ),
            true,
        );
        assert_eq!(state.transactions.len(), 3);
        assert_eq!(state.handshake_flags(), 0);
        // The final ServerHello (a normal random) completes the
        // handshake; the flags wait for the encrypted epoch (RFC 6347
        // 4.2.4: the cleartext flight comes after the Hellos).
        state.parse(
            &handshake_record(DTLS_HS_SERVER_HELLO, 3, &server_hello_body()),
            false,
        );
        assert_eq!(state.handshake_flags(), 0);
        switch_both(&mut state);
        assert_eq!(state.handshake_flags(), APP_LAYER_PARSER_NO_INSPECTION);
    }

    #[test]
    fn test_undecoded_server_hello_does_not_complete_handshake() {
        // A ServerHello whose body does not decode is logged with its
        // header only: a Hello-typed header is not a decoded Hello, so
        // it must not complete the handshake.
        let mut state = DtlsState::new();
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(false, b"")),
            true,
        );
        // A truncated ServerHello body: the header parses, the body does not.
        state.parse(
            &handshake_record(DTLS_HS_SERVER_HELLO, 1, &[0xfe, 0xfd]),
            false,
        );
        assert_eq!(state.transactions.len(), 2);
        assert_eq!(state.handshake_flags(), 0);
        // A real ServerHello (a fresh message reusing the sequence
        // number with a different length) completes the handshake;
        // the flags wait for evidence of the encrypted epoch in both
        // directions.
        state.parse(
            &handshake_record(DTLS_HS_SERVER_HELLO, 1, &server_hello_body()),
            false,
        );
        assert_eq!(state.handshake_flags(), 0);
        switch_both(&mut state);
        assert_eq!(state.handshake_flags(), APP_LAYER_PARSER_NO_INSPECTION);
    }

    #[test]
    fn test_fragmented_message_logged_once() {
        // A message split into fragments is delivered once, when
        // complete, and its retransmissions are not logged again.
        let body = [0x0bu8; 40]; // a fake certificate body
        let msg = |offset: u32, frag_len: u32, data: &[u8]| {
            let mut m = Vec::new();
            m.push(DTLS_HS_CERTIFICATE);
            m.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
            m.extend_from_slice(&7u16.to_be_bytes()); // message sequence
            m.extend_from_slice(&offset.to_be_bytes()[1..]);
            m.extend_from_slice(&frag_len.to_be_bytes()[1..]);
            m.extend_from_slice(data);
            record(u8::from(TlsRecordType::Handshake), DTLS_VERSION_12, 0, &m)
        };
        let mut state = DtlsState::new();
        state.parse(&msg(0, 16, &body[..16]), true);
        assert!(state.transactions.is_empty());
        state.parse(&msg(16, 24, &body[16..]), true);
        assert_eq!(state.transactions.len(), 1);
        assert_eq!(
            state.transactions.iter().next().unwrap().log_type(),
            Some("certificate")
        );
        // The whole message retransmitted: nothing new.
        state.parse(&msg(0, 16, &body[..16]), true);
        state.parse(&msg(16, 24, &body[16..]), true);
        assert_eq!(state.transactions.len(), 1);
    }

    #[test]
    fn test_first_fragment_type_wins() {
        // Fragments of one message must agree on the type
        // (RFC 6347 4.2.2). The message is logged under the type of
        // its first fragment, as it is for the endpoints; a type
        // disagreement raises dtls.conflicting_retransmission.
        let body = client_hello_body(false, b"");
        let frag = |msg_type: u8, offset: u32, data: &[u8]| {
            let mut m = Vec::new();
            m.push(msg_type);
            m.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
            m.extend_from_slice(&0u16.to_be_bytes()); // message sequence
            m.extend_from_slice(&offset.to_be_bytes()[1..]);
            m.extend_from_slice(&(data.len() as u32).to_be_bytes()[1..]);
            m.extend_from_slice(data);
            record(u8::from(TlsRecordType::Handshake), DTLS_VERSION_12, 0, &m)
        };
        let half = body.len() / 2;
        // Honest start, certificate-typed tail: the message stays a
        // ClientHello - the type it is known by comes from its first
        // fragment, as it is for the endpoints - and the
        // disagreement is flagged. Detection keeps the hello.
        let mut state = DtlsState::new();
        state.parse(&frag(DTLS_HS_CLIENT_HELLO, 0, &body[..half]), true);
        state.parse(&frag(DTLS_HS_CERTIFICATE, half as u32, &body[half..]), true);
        let tx = state.transactions.iter().next().unwrap();
        assert_eq!(tx.log_type(), Some("client_hello"));
        assert_eq!(
            tx.hello.as_ref().unwrap().sni.as_deref(),
            Some("dtls.example.com".as_bytes())
        );
        // A decoy certificate fragment first, the real hello's bytes
        // completing under a hello type: no endpoint would assemble
        // that as a hello (OpenSSL alerts "unexpected message"), so
        // it is logged as a certificate, flagged, and its body is
        // kept intact for the raw-buffer keywords.
        let mut state = DtlsState::new();
        state.parse(&frag(DTLS_HS_CERTIFICATE, 0, &body[..1]), true);
        state.parse(&frag(DTLS_HS_CLIENT_HELLO, 1, &body[1..]), true);
        let tx = state.transactions.iter().next().unwrap();
        assert_eq!(tx.log_type(), Some("certificate"));
        // The event bits ride AppLayerTxData via the C decoder
        // events, compiled out in unit tests; conflicting
        // retransmissions are pinned in SV (dtls-type-decoy,
        // dtls-frag-*), and the queue flags them at unit level in
        // test_reassembly_fragment_type_kept.
    }

    #[test]
    fn test_whole_message_keeps_its_own_type() {
        // A whole handshake message arriving on a number someone
        // else had started under another type is delivered under
        // its own type (RFC 6347 4.2.2: the bytes are the message),
        // and the disagreement is flagged. OpenSSL accepts this
        // shape; so must detection.
        let body = client_hello_body(false, b"");
        let frag = |msg_type: u8, offset: u32, flen: u32, data: &[u8]| {
            let mut m = Vec::new();
            m.push(msg_type);
            m.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
            m.extend_from_slice(&3u16.to_be_bytes()); // message sequence
            m.extend_from_slice(&offset.to_be_bytes()[1..]);
            m.extend_from_slice(&flen.to_be_bytes()[1..]);
            m.extend_from_slice(data);
            record(u8::from(TlsRecordType::Handshake), DTLS_VERSION_12, 0, &m)
        };
        let mut state = DtlsState::new();
        state.parse(&frag(DTLS_HS_CERTIFICATE, 0, 1, &body[..1]), true);
        state.parse(
            &frag(DTLS_HS_CLIENT_HELLO, 0, body.len() as u32, &body),
            true,
        );
        let tx = state.transactions.iter().next().unwrap();
        assert_eq!(tx.log_type(), Some("client_hello"));
        assert_eq!(
            tx.hello.as_ref().unwrap().sni.as_deref(),
            Some("dtls.example.com".as_bytes())
        );
    }

    #[test]
    fn test_malformed_handshake_record_does_not_stop_the_datagram() {
        // RFC 6347 4.1.2.7: a malformed handshake message invalidates
        // its own record, the datagram is processed on. A truncated
        // handshake header, a fragment declared longer than its
        // record, and a valid hello sharing the datagram: the hello
        // must still be delivered.
        let hello = {
            let body = client_hello_body(false, b"");
            let mut m = Vec::new();
            m.push(DTLS_HS_CLIENT_HELLO);
            m.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
            m.extend_from_slice(&5u16.to_be_bytes());
            m.extend_from_slice(&0u32.to_be_bytes()[1..]);
            m.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
            m.extend_from_slice(&body);
            record(u8::from(TlsRecordType::Handshake), DTLS_VERSION_12, 0, &m)
        };
        // Truncated handshake header (record shorter than 12 bytes).
        let mut dgram = record(
            u8::from(TlsRecordType::Handshake),
            DTLS_VERSION_12,
            0,
            &[0x16, 0, 0, 1],
        );
        dgram.extend_from_slice(&hello);
        let mut state = DtlsState::new();
        state.parse(&dgram, true);
        // One transaction carries the invalid_handshake event, the
        // next one is the hello: the datagram did not stop.
        assert_eq!(state.transactions.len(), 2);
        assert_eq!(
            state.transactions.iter().last().map(|t| t.log_type()),
            Some(Some("client_hello"))
        );
        // Fragment longer than the record holding its header.
        let mut hdr = Vec::new();
        hdr.push(DTLS_HS_CLIENT_HELLO);
        hdr.extend_from_slice(&1000u32.to_be_bytes()); // message length
        hdr.extend_from_slice(&6u16.to_be_bytes()); // sequence
        hdr.extend_from_slice(&0u32.to_be_bytes()[1..]); // offset
        hdr.extend_from_slice(&50u32.to_be_bytes()[1..]); // frag length
        hdr.extend_from_slice(&[0u8; 8]); // record holds less
        let mut dgram = record(u8::from(TlsRecordType::Handshake), DTLS_VERSION_12, 0, &hdr);
        dgram.extend_from_slice(&hello);
        let mut state = DtlsState::new();
        state.parse(&dgram, true);
        assert_eq!(
            state.transactions.iter().last().map(|t| t.log_type()),
            Some(Some("client_hello"))
        );
    }

    #[test]
    fn test_zero_length_message() {
        // ServerHelloDone is a zero length message: it is a complete
        // message, logged once.
        let mut state = DtlsState::new();
        state.parse(&handshake_record(DTLS_HS_SERVER_HELLO_DONE, 2, &[]), false);
        assert_eq!(state.transactions.len(), 1);
        assert_eq!(
            state.transactions.iter().next().unwrap().log_type(),
            Some("server_hello_done")
        );
        state.parse(&handshake_record(DTLS_HS_SERVER_HELLO_DONE, 2, &[]), false);
        assert_eq!(state.transactions.len(), 1);
    }

    #[test]
    fn test_record_without_handshake_message() {
        // A change cipher spec record is logged with its content type,
        // and the version is taken from the record header.
        let mut state = DtlsState::new();
        state.parse(&record(0x14, DTLS_VERSION_12, 0, &[2u8]), true);
        assert_eq!(state.transactions.len(), 1);
        let tx = state.transactions.iter().next().unwrap();
        assert_eq!(tx.log_type(), Some("change_cipher_spec"));
        assert_eq!(tx.version, Some(DTLS_VERSION_12));
        assert!(tx.hello.is_none());
    }

    #[test]
    fn test_multiple_records_in_one_datagram() {
        let mut datagram = Vec::new();
        datagram.extend_from_slice(&handshake_record(
            DTLS_HS_CLIENT_HELLO,
            0,
            &client_hello_body(false, b""),
        ));
        datagram.extend_from_slice(&record(0x14, DTLS_VERSION_12, 0, &[2u8]));
        let mut state = DtlsState::new();
        state.parse(&datagram, true);
        assert_eq!(state.transactions.len(), 2);
    }

    #[test]
    fn test_plaintext_ack_is_silent_and_framing_continues() {
        // A DTLS 1.3 ACK rides in a DTLSPlaintext record with content
        // type 26 (RFC 9147 4 and 7); it is legal at epoch zero, so it
        // must not be reported as an invalid record. The body is a
        // list of record numbers, consumed without a transaction.
        let ack = record(26, DTLS_VERSION_12, 0, &[0u8, 8, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(dtls_probe(&ack), DtlsProbe::Match);
        let mut state = DtlsState::new();
        state.parse(&ack, false);
        assert!(state.transactions.is_empty());
        // A following record in the same datagram is still framed.
        let mut datagram = Vec::new();
        datagram.extend_from_slice(&ack);
        datagram.extend_from_slice(&handshake_record(
            DTLS_HS_CLIENT_HELLO,
            0,
            &client_hello_body(false, b""),
        ));
        state.parse(&datagram, true);
        assert_eq!(state.transactions.len(), 1);
        let tx = state.transactions.iter().next().unwrap();
        assert_eq!(tx.log_type(), Some("client_hello"));
    }

    #[test]
    fn test_certificate_status_is_logged_without_event() {
        // OCSP stapling (RFC 6066 8) puts a CertificateStatus message
        // (type 22) between Certificate and ServerKeyExchange of a
        // DTLS 1.2 handshake: it must be framed and logged, not
        // reported as an invalid handshake.
        let mut state = DtlsState::new();
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(false, b"")),
            true,
        );
        let mut flight = Vec::new();
        flight.extend_from_slice(&handshake_record(
            DTLS_HS_SERVER_HELLO,
            1,
            &server_hello_body(),
        ));
        flight.extend_from_slice(&handshake_record(DTLS_HS_CERTIFICATE, 2, &[0u8, 0, 0, 8]));
        flight.extend_from_slice(&handshake_record(
            DTLS_HS_CERTIFICATE_STATUS,
            3,
            &[1u8, 0, 0, 0, 1, 0, 0, 1],
        ));
        state.parse(&flight, false);
        let types: Vec<&str> = state
            .transactions
            .iter()
            .map(|tx| tx.log_type().unwrap_or("?"))
            .collect();
        assert_eq!(
            types,
            [
                "client_hello",
                "server_hello",
                "certificate",
                "certificate_status"
            ]
        );
        // An invalid-handshake event would have added transactions:
        // none did.
        assert_eq!(state.transactions.len(), 4);
    }

    #[test]
    fn test_cleartext_flight_after_hellos_is_still_inspected() {
        // A regular DTLS 1.2 flight split over ordinary datagrams:
        // the messages after the ServerHello are still cleartext
        // (RFC 6347 4.2.4) and the flow must keep being inspected,
        // parsed and logged until each direction shows a protected
        // record. Only then do the encryption-handling flags apply.
        let mut state = DtlsState::new();
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_HELLO, 0, &client_hello_body(false, b"")),
            true,
        );
        state.parse(
            &handshake_record(DTLS_HS_SERVER_HELLO, 1, &server_hello_body()),
            false,
        );
        // Cleartext server flight, one message per datagram.
        for (seq, msg) in [
            (2u16, DTLS_HS_CERTIFICATE),
            (3, DTLS_HS_SERVER_KEY_EXCHANGE),
            (4, DTLS_HS_SERVER_HELLO_DONE),
        ] {
            state.parse(&handshake_record(msg, seq, &[0u8; 4]), false);
        }
        assert_eq!(state.transactions.len(), 5);
        assert_eq!(state.handshake_flags(), 0);
        // Client switch: CKE cleartext, then change cipher spec and
        // the epoch 1 Finished.
        state.parse(
            &handshake_record(DTLS_HS_CLIENT_KEY_EXCHANGE, 2, &[0u8; 4]),
            true,
        );
        state.parse(&record(0x14, DTLS_VERSION_12, 0, &[2u8]), true);
        state.parse(&record(22, DTLS_VERSION_12, 1, &[9u8; 32]), true);
        assert_eq!(state.handshake_flags(), 0); // server still cleartext
                                                // Server switch: change cipher spec then epoch 1 Finished.
        state.parse(&record(0x14, DTLS_VERSION_12, 0, &[2u8]), false);
        state.parse(&record(22, DTLS_VERSION_12, 1, &[8u8; 32]), false);
        // Both directions have now entered the protected epoch.
        assert_eq!(state.handshake_flags(), APP_LAYER_PARSER_NO_INSPECTION);
    }
}
