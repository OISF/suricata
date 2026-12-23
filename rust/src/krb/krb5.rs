/* Copyright (C) 2017-2024 Open Information Security Foundation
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

// written by Pierre Chifflier  <chifflier@wzdftpd.net>

use crate::applayer::{self, *};
use crate::core::*;
use crate::direction::Direction;
use crate::flow::Flow;
use der_parser::asn1_rs::FromDer;
use der_parser::ber::{Class, Length};
use der_parser::der::der_read_element_header;
use kerberos_parser::krb5::{
    EncryptionType, ErrorCode, KrbError, MessageType, PrincipalName, Realm,
};
use kerberos_parser::krb5_parser;
use nom7::number::streaming::be_u32;
use nom7::{Err, IResult};
use std;
use std::ffi::CString;
use suricata_sys::sys::{
    AppLayerParserState, AppProto, SCAppLayerParserConfParserEnabled,
    SCAppLayerParserRegisterLogger, SCAppLayerProtoDetectConfProtoDetectionEnabled,
};

#[derive(AppLayerEvent)]
pub enum KRB5Event {
    MalformedData,
    WeakEncryption,
}

pub struct KRB5State {
    state_data: AppLayerStateData,

    pub req_id: u8,

    pub record_ts: usize,
    pub record_tc: usize,

    /// List of transactions for this session
    transactions: Vec<KRB5Transaction>,

    /// tx counter for assigning incrementing id's to tx's
    tx_id: u64,
}

impl State<KRB5Transaction> for KRB5State {
    fn get_transaction_count(&self) -> usize {
        self.transactions.len()
    }

    fn get_transaction_by_index(&self, index: usize) -> Option<&KRB5Transaction> {
        self.transactions.get(index)
    }
}

pub struct KRB5Transaction {
    /// The message type: AS-REQ, AS-REP, etc.
    pub msg_type: MessageType,

    /// The client PrincipalName, if present
    pub cname: Option<PrincipalName>,
    /// The server Realm, if present
    pub realm: Option<Realm>,
    /// The server PrincipalName, if present
    pub sname: Option<PrincipalName>,

    /// Encryption used (only in AS-REP and TGS-REP)
    pub etype: Option<EncryptionType>,

    /// Encryption used for ticket
    pub ticket_etype: Option<EncryptionType>,

    /// Error code, if request has failed
    pub error_code: Option<ErrorCode>,

    /// Message type of request. For using in responses.
    pub req_type: Option<MessageType>,

    /// The internal transaction id
    id: u64,

    tx_data: applayer::AppLayerTxData,
}

impl Transaction for KRB5Transaction {
    fn id(&self) -> u64 {
        self.id
    }
}

impl Default for KRB5State {
    fn default() -> Self {
        Self::new()
    }
}

impl KRB5State {
    pub fn new() -> KRB5State {
        Self {
            state_data: AppLayerStateData::default(),
            req_id: 0,
            record_ts: 0,
            record_tc: 0,
            transactions: Vec::new(),
            tx_id: 0,
        }
    }

    /// Parse a Kerberos request message
    ///
    /// Returns 0 in case of success, or -1 on error
    fn parse(&mut self, i: &[u8], flow: *mut Flow, direction: Direction) -> i32 {
        match der_read_element_header(i) {
            Ok((_rem, hdr)) => {
                // Kerberos messages start with an APPLICATION header
                if hdr.class() != Class::Application {
                    return 0;
                }
                match hdr.tag().0 {
                    10 => {
                        let req = krb5_parser::parse_as_req(i);
                        if let Ok((_, kdc_req)) = req {
                            let mut tx = self.new_tx(direction);
                            tx.msg_type = MessageType::KRB_AS_REQ;
                            tx.cname = kdc_req.req_body.cname;
                            tx.realm = Some(kdc_req.req_body.realm);
                            tx.sname = kdc_req.req_body.sname;
                            tx.etype = None;
                            self.transactions.push(tx);
                            sc_app_layer_parser_trigger_raw_stream_inspection(
                                flow,
                                direction as i32,
                            );
                        };
                        self.req_id = 10;
                    }
                    11 => {
                        let res = krb5_parser::parse_as_rep(i);
                        if let Ok((_, kdc_rep)) = res {
                            let mut tx = self.new_tx(direction);
                            tx.msg_type = MessageType::KRB_AS_REP;
                            if self.req_id > 0 {
                                // set request type only if previous message
                                // was a request
                                tx.req_type = Some(MessageType(self.req_id.into()));
                            }
                            tx.cname = Some(kdc_rep.cname);
                            tx.realm = Some(kdc_rep.crealm);
                            tx.sname = Some(kdc_rep.ticket.sname);
                            tx.ticket_etype = Some(kdc_rep.ticket.enc_part.etype);
                            tx.etype = Some(kdc_rep.enc_part.etype);
                            self.transactions.push(tx);
                            sc_app_layer_parser_trigger_raw_stream_inspection(
                                flow,
                                direction as i32,
                            );
                            if test_weak_encryption(kdc_rep.enc_part.etype) {
                                self.set_event(KRB5Event::WeakEncryption);
                            }
                        };
                        self.req_id = 0;
                    }
                    12 => {
                        let req = krb5_parser::parse_tgs_req(i);
                        if let Ok((_, kdc_req)) = req {
                            let mut tx = self.new_tx(direction);
                            tx.msg_type = MessageType::KRB_TGS_REQ;
                            tx.cname = kdc_req.req_body.cname;
                            tx.realm = Some(kdc_req.req_body.realm);
                            tx.sname = kdc_req.req_body.sname;
                            tx.etype = None;
                            self.transactions.push(tx);
                            sc_app_layer_parser_trigger_raw_stream_inspection(
                                flow,
                                direction as i32,
                            );
                        };
                        self.req_id = 12;
                    }
                    13 => {
                        let res = krb5_parser::parse_tgs_rep(i);
                        if let Ok((_, kdc_rep)) = res {
                            let mut tx = self.new_tx(direction);
                            tx.msg_type = MessageType::KRB_TGS_REP;
                            if self.req_id > 0 {
                                // set request type only if previous message
                                // was a request
                                tx.req_type = Some(MessageType(self.req_id.into()));
                            }
                            tx.cname = Some(kdc_rep.cname);
                            tx.realm = Some(kdc_rep.crealm);
                            tx.ticket_etype = Some(kdc_rep.ticket.enc_part.etype);
                            tx.sname = Some(kdc_rep.ticket.sname);
                            tx.etype = Some(kdc_rep.enc_part.etype);
                            self.transactions.push(tx);
                            sc_app_layer_parser_trigger_raw_stream_inspection(
                                flow,
                                direction as i32,
                            );
                            if test_weak_encryption(kdc_rep.enc_part.etype) {
                                self.set_event(KRB5Event::WeakEncryption);
                            }
                        };
                        self.req_id = 0;
                    }
                    14 => {
                        self.req_id = 14;
                    }
                    15 => {
                        self.req_id = 0;
                    }
                    30 => {
                        let res = KrbError::from_der(i);
                        if let Ok((_, error)) = res {
                            let mut tx = self.new_tx(direction);
                            if self.req_id > 0 {
                                // set request type only if previous message
                                // was a request
                                tx.req_type = Some(MessageType(self.req_id.into()));
                            }
                            tx.msg_type = MessageType::KRB_ERROR;
                            tx.cname = error.cname;
                            tx.realm = error.crealm;
                            tx.sname = Some(error.sname);
                            tx.error_code = Some(error.error_code);
                            self.transactions.push(tx);
                            sc_app_layer_parser_trigger_raw_stream_inspection(
                                flow,
                                direction as i32,
                            );
                        };
                        self.req_id = 0;
                    }
                    _ => {
                        SCLogDebug!("unknown/unsupported tag {}", hdr.tag());
                    }
                }
                0
            }
            Err(Err::Incomplete(_)) => {
                SCLogDebug!("Insufficient data while parsing KRB5 data");
                self.set_event(KRB5Event::MalformedData);
                -1
            }
            Err(_) => {
                SCLogDebug!("Error while parsing KRB5 data");
                self.set_event(KRB5Event::MalformedData);
                -1
            }
        }
    }

    pub fn free(&mut self) {
        // All transactions are freed when the `transactions` object is freed.
        // But let's be explicit
        self.transactions.clear();
    }

    fn new_tx(&mut self, direction: Direction) -> KRB5Transaction {
        self.tx_id += 1;
        KRB5Transaction::new(direction, self.tx_id)
    }

    fn get_tx_by_id(&mut self, tx_id: u64) -> Option<&KRB5Transaction> {
        self.transactions.iter().find(|&tx| tx.id == tx_id + 1)
    }

    fn free_tx(&mut self, tx_id: u64) {
        let tx = self.transactions.iter().position(|tx| tx.id == tx_id + 1);
        debug_assert!(tx.is_some());
        if let Some(idx) = tx {
            let _ = self.transactions.remove(idx);
        }
    }

    /// Set an event. The event is set on the most recent transaction.
    fn set_event(&mut self, event: KRB5Event) {
        if let Some(tx) = self.transactions.last_mut() {
            tx.tx_data.set_event(event as u8);
        }
    }
}

impl KRB5Transaction {
    pub fn new(direction: Direction, id: u64) -> KRB5Transaction {
        let krbtx = KRB5Transaction {
            msg_type: MessageType(0),
            cname: None,
            realm: None,
            sname: None,
            etype: None,
            ticket_etype: None,
            error_code: None,
            req_type: None,
            id,
            tx_data: applayer::AppLayerTxData::for_direction(direction),
        };
        return krbtx;
    }
}

/// Return true if Kerberos `EncryptionType` is weak
pub fn test_weak_encryption(alg: EncryptionType) -> bool {
    match alg {
        EncryptionType::AES128_CTS_HMAC_SHA1_96
        | EncryptionType::AES256_CTS_HMAC_SHA1_96
        | EncryptionType::AES128_CTS_HMAC_SHA256_128
        | EncryptionType::AES256_CTS_HMAC_SHA384_192
        | EncryptionType::CAMELLIA128_CTS_CMAC
        | EncryptionType::CAMELLIA256_CTS_CMAC => false,
        _ => true, // all other ciphers are weak or deprecated
    }
}

/// Returns *mut KRB5State
extern "C" fn krb5_state_new(
    _orig_state: *mut std::os::raw::c_void, _orig_proto: AppProto,
) -> *mut std::os::raw::c_void {
    let state = KRB5State::new();
    let boxed = Box::new(state);
    return Box::into_raw(boxed) as *mut _;
}

/// Params:
/// - state: *mut KRB5State as void pointer
extern "C" fn krb5_state_free(state: *mut std::os::raw::c_void) {
    let mut state: Box<KRB5State> = unsafe { Box::from_raw(state as _) };
    state.free();
}

unsafe extern "C" fn krb5_state_get_tx(
    state: *mut std::os::raw::c_void, tx_id: u64,
) -> *mut std::os::raw::c_void {
    let state = cast_pointer!(state, KRB5State);
    match state.get_tx_by_id(tx_id) {
        Some(tx) => tx as *const _ as *mut _,
        None => std::ptr::null_mut(),
    }
}

unsafe extern "C" fn krb5_state_get_tx_count(state: *mut std::os::raw::c_void) -> u64 {
    let state = cast_pointer!(state, KRB5State);
    state.tx_id
}

unsafe extern "C" fn krb5_state_tx_free(state: *mut std::os::raw::c_void, tx_id: u64) {
    let state = cast_pointer!(state, KRB5State);
    state.free_tx(tx_id);
}

pub extern "C" fn krb5_tx_get_alstate_progress(
    _tx: *mut std::os::raw::c_void, _direction: u8,
) -> std::os::raw::c_int {
    1
}

static mut ALPROTO_KRB5: AppProto = ALPROTO_UNKNOWN;

/// Probe verdict: confirmed KRB5, definitely not, or a valid prefix
/// that more data may complete.
#[derive(PartialEq, Eq, Debug)]
enum Krb5Probe {
    Krb5,
    NotKrb5,
    Incomplete,
}

/// Inspect a KRB5 message (record header not included).
///
/// DER headers are walked with length-aware parsing instead of fixed
/// offsets, so short- and long-form (>= 128 bytes) encodings both
/// work, and a prefix that is valid so far but cut short reports
/// Incomplete rather than NotKrb5.
fn krb5_probe_der(body: &[u8]) -> Krb5Probe {
    let (outer, outer_hdr) = match der_read_element_header(body) {
        Ok(v) => v,
        Err(Err::Incomplete(_)) => return Krb5Probe::Incomplete,
        Err(_) => return Krb5Probe::NotKrb5,
    };
    // Kerberos messages start with an APPLICATION header, tag <= 30
    if outer_hdr.class() != Class::Application || outer_hdr.tag().0 > 30 {
        return Krb5Probe::NotKrb5;
    }
    if outer.is_empty() {
        return Krb5Probe::Incomplete;
    }
    // Kerberos messages contain sequences
    if outer[0] != 0x30 {
        return Krb5Probe::NotKrb5;
    }
    let (inner, _seq_hdr) = match der_read_element_header(outer) {
        Ok(v) => v,
        Err(Err::Incomplete(_)) => return Krb5Probe::Incomplete,
        Err(_) => return Krb5Probe::NotKrb5,
    };
    if inner.is_empty() {
        return Krb5Probe::Incomplete;
    }
    // first sequence element carries the pvno; walk its header so the
    // value check does not depend on the enclosing length forms
    let (pvno, pvno_hdr) = match der_read_element_header(inner) {
        Ok(v) => v,
        Err(Err::Incomplete(_)) => return Krb5Probe::Incomplete,
        Err(_) => return Krb5Probe::NotKrb5,
    };
    let value_len = match pvno_hdr.length() {
        Length::Definite(len) => len,
        Length::Indefinite => return Krb5Probe::NotKrb5,
    };
    if pvno.len() < value_len {
        return Krb5Probe::Incomplete;
    }
    // Encoding of DER integer 5 (version)
    if value_len >= 3 && pvno[0] == 2 && pvno[1] == 1 && pvno[2] == 5 {
        return Krb5Probe::Krb5;
    }
    Krb5Probe::NotKrb5
}

unsafe extern "C" fn krb5_probing_parser(
    _flow: *const Flow, _direction: u8, input: *const u8, input_len: u32, _rdir: *mut u8,
) -> AppProto {
    if input.is_null() {
        return ALPROTO_UNKNOWN;
    }
    let slice = build_slice!(input, input_len as usize);
    let alproto = ALPROTO_KRB5;
    // a datagram is a complete unit and the side is not probed again,
    // so an incomplete prefix is simply not KRB5 here
    if krb5_probe_der(slice) == Krb5Probe::Krb5 {
        alproto
    } else {
        ALPROTO_FAILED
    }
}

unsafe extern "C" fn krb5_probing_parser_tcp(
    _flow: *const Flow, _direction: u8, input: *const u8, input_len: u32, _rdir: *mut u8,
) -> AppProto {
    if input.is_null() {
        return ALPROTO_UNKNOWN;
    }
    let slice = build_slice!(input, input_len as usize);
    match be_u32(slice) as IResult<&[u8], u32> {
        Ok((rem, record_mark)) => {
            // protocol implementations forbid very large requests
            if record_mark > 16384 {
                return ALPROTO_FAILED;
            }
            match krb5_probe_der(rem) {
                // clients may split the record header, the BER headers
                // or the pvno across segments; a valid prefix must not
                // mask the parser while the stream grows
                Krb5Probe::Krb5 => ALPROTO_KRB5,
                Krb5Probe::Incomplete => ALPROTO_UNKNOWN,
                Krb5Probe::NotKrb5 => ALPROTO_FAILED,
            }
        }
        Err(Err::Incomplete(_)) => ALPROTO_UNKNOWN,
        Err(_) => ALPROTO_FAILED,
    }
}

unsafe extern "C" fn krb5_parse_request(
    flow: *mut Flow, state: *mut std::os::raw::c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let buf = stream_slice.as_slice();
    let state = cast_pointer!(state, KRB5State);
    if state.parse(buf, flow, Direction::ToServer) < 0 {
        return AppLayerResult::err();
    }
    AppLayerResult::ok()
}

unsafe extern "C" fn krb5_parse_response(
    flow: *mut Flow, state: *mut std::os::raw::c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let buf = stream_slice.as_slice();
    let state = cast_pointer!(state, KRB5State);
    if state.parse(buf, flow, Direction::ToClient) < 0 {
        return AppLayerResult::err();
    }
    AppLayerResult::ok()
}

unsafe extern "C" fn krb5_parse_request_tcp(
    flow: *mut Flow, state: *mut std::os::raw::c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, KRB5State);
    let mut cur_i = stream_slice.as_slice();
    let start_len = cur_i.len();
    while !cur_i.is_empty() {
        if state.record_ts == 0 {
            match be_u32(cur_i) as IResult<&[u8], u32> {
                Ok((rem, record)) => {
                    state.record_ts = record as usize;
                    cur_i = rem;
                }
                Err(Err::Incomplete(_)) => {
                    return AppLayerResult::incomplete((start_len - cur_i.len()) as u32, 4u32);
                }
                _ => {
                    SCLogDebug!("krb5_parse_request_tcp: reading record mark failed!");
                    return AppLayerResult::err();
                }
            }
        }
        if cur_i.len() >= state.record_ts {
            if state.parse(cur_i, flow, Direction::ToServer) < 0 {
                return AppLayerResult::err();
            }
            cur_i = &cur_i[state.record_ts..];
            state.record_ts = 0;
        } else {
            // more fragments required
            return AppLayerResult::incomplete(
                (start_len - cur_i.len()) as u32,
                state.record_ts as u32,
            );
        }
    }
    AppLayerResult::ok()
}

unsafe extern "C" fn krb5_parse_response_tcp(
    flow: *mut Flow, state: *mut std::os::raw::c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, KRB5State);
    let mut cur_i = stream_slice.as_slice();
    let start_len = cur_i.len();
    while !cur_i.is_empty() {
        if state.record_tc == 0 {
            match be_u32(cur_i) as IResult<&[u8], _> {
                Ok((rem, record)) => {
                    state.record_tc = record as usize;
                    cur_i = rem;
                }
                Err(Err::Incomplete(_)) => {
                    return AppLayerResult::incomplete((start_len - cur_i.len()) as u32, 4u32);
                }
                _ => {
                    SCLogDebug!("reading record mark failed!");
                    return AppLayerResult::ok();
                }
            }
        }
        if cur_i.len() >= state.record_tc {
            if state.parse(cur_i, flow, Direction::ToClient) < 0 {
                return AppLayerResult::err();
            }
            cur_i = &cur_i[state.record_tc..];
            state.record_tc = 0;
        } else {
            // more fragments required
            return AppLayerResult::incomplete(
                (start_len - cur_i.len()) as u32,
                state.record_tc as u32,
            );
        }
    }
    AppLayerResult::ok()
}

export_tx_data_get!(krb5_get_tx_data, KRB5Transaction);
export_state_data_get!(krb5_get_state_data, KRB5State);

const PARSER_NAME: &[u8] = b"krb5\0";

#[no_mangle]
pub unsafe extern "C" fn SCRegisterKrb5Parser() {
    let default_port = CString::new("88").unwrap();
    let mut parser = RustParser {
        name: PARSER_NAME.as_ptr() as *const std::os::raw::c_char,
        default_port: default_port.as_ptr(),
        ipproto: IPPROTO_UDP,
        probe_ts: Some(krb5_probing_parser),
        probe_tc: Some(krb5_probing_parser),
        min_depth: 0,
        // >= 16: the TCP probe's longest incomplete prefix is 16 bytes
        // (17 decides); PPGetProto masks UNKNOWN once buflen > max_depth
        max_depth: 16,
        state_new: krb5_state_new,
        state_free: krb5_state_free,
        tx_free: krb5_state_tx_free,
        parse_ts: krb5_parse_request,
        parse_tc: krb5_parse_response,
        get_tx_count: krb5_state_get_tx_count,
        get_tx: krb5_state_get_tx,
        tx_comp_st_ts: 1,
        tx_comp_st_tc: 1,
        tx_get_progress: krb5_tx_get_alstate_progress,
        get_eventinfo: Some(KRB5Event::get_event_info),
        get_eventinfo_byid: Some(KRB5Event::get_event_info_by_id),
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: None,
        get_tx_iterator: Some(applayer::state_get_tx_iterator::<KRB5State, KRB5Transaction>),
        get_tx_data: krb5_get_tx_data,
        get_state_data: krb5_get_state_data,
        apply_tx_config: None,
        flags: 0,
        get_frame_id_by_name: None,
        get_frame_name_by_id: None,
        get_state_id_by_name: None,
        get_state_name_by_id: None,
    };
    // register UDP parser
    let ip_proto_str = CString::new("udp").unwrap();
    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let alproto = applayer_register_protocol_detection(&parser, 1);
        // store the allocated ID for the probe function
        ALPROTO_KRB5 = alproto;
        if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
            let _ = AppLayerRegisterParser(&parser, alproto);
        }
        SCAppLayerParserRegisterLogger(IPPROTO_UDP, ALPROTO_KRB5);
    } else {
        SCLogDebug!("Protocol detector and parser disabled for KRB5/UDP.");
    }
    // register TCP parser
    parser.ipproto = IPPROTO_TCP;
    parser.probe_ts = Some(krb5_probing_parser_tcp);
    parser.probe_tc = Some(krb5_probing_parser_tcp);
    parser.parse_ts = krb5_parse_request_tcp;
    parser.parse_tc = krb5_parse_response_tcp;
    let ip_proto_str = CString::new("tcp").unwrap();
    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let alproto = applayer_register_protocol_detection(&parser, 1);
        // store the allocated ID for the probe function
        ALPROTO_KRB5 = alproto;
        if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
            let _ = AppLayerRegisterParser(&parser, alproto);
        }
        SCAppLayerParserRegisterLogger(IPPROTO_TCP, ALPROTO_KRB5);
    } else {
        SCLogDebug!("Protocol detector and parser disabled for KRB5/TCP.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // AS-REQ prefix: APPLICATION(10) > SEQUENCE > pvno context tag >
    // INTEGER 5. AS-REQ carries the pvno as [1] (RFC 4120 5.4.1), most
    // other messages as [0]; the probe is tag-agnostic. Long form
    // encodes the same with >= 128 byte lengths.
    const SHORT: &[u8] = &[0x6a, 0x0b, 0x30, 0x09, 0xa1, 0x03, 0x02, 0x01, 0x05];
    const LONG: &[u8] = &[
        0x6a, 0x82, 0x00, 0x80, 0x30, 0x82, 0x00, 0x7c, 0xa1, 0x03, 0x02, 0x01, 0x05,
    ];

    #[test]
    fn probe_complete_prefix_is_krb5() {
        assert_eq!(krb5_probe_der(SHORT), Krb5Probe::Krb5);
        assert_eq!(krb5_probe_der(LONG), Krb5Probe::Krb5);
        // the [0] form (most other messages) is accepted as well
        let mut rfc = SHORT.to_vec();
        rfc[4] = 0xa0;
        assert_eq!(krb5_probe_der(&rfc), Krb5Probe::Krb5);
    }

    #[test]
    fn probe_truncated_prefix_is_incomplete() {
        // pvno value cut off after one byte
        assert_eq!(krb5_probe_der(&LONG[..11]), Krb5Probe::Incomplete);
        // long-form length field itself cut off
        assert_eq!(krb5_probe_der(&LONG[..6]), Krb5Probe::Incomplete);
        // outer header only
        assert_eq!(krb5_probe_der(&LONG[..4]), Krb5Probe::Incomplete);
        assert_eq!(krb5_probe_der(&[]), Krb5Probe::Incomplete);
    }

    #[test]
    fn probe_wrong_pvno_is_not_krb5() {
        let mut body = SHORT.to_vec();
        body[8] = 4; // pvno 4
        assert_eq!(krb5_probe_der(&body), Krb5Probe::NotKrb5);
    }

    #[test]
    fn probe_foreign_data_is_not_krb5() {
        assert_eq!(
            krb5_probe_der(b"\x30\x09\xa0\x03\x02\x01\x05"),
            Krb5Probe::NotKrb5
        );
        assert_eq!(krb5_probe_der(b"GET / HTTP/1.1\r\n"), Krb5Probe::NotKrb5);
    }

    #[test]
    fn probe_tcp_record_header_only_is_unknown() {
        // the ticket's case: 4-byte record header as its own segment
        let buf = [0u8, 0, 0, 0xb5];
        let mut rdir = 0;
        let r = unsafe {
            krb5_probing_parser_tcp(
                std::ptr::null(),
                STREAM_TOSERVER,
                buf.as_ptr(),
                buf.len() as u32,
                &mut rdir,
            )
        };
        assert_eq!(r, ALPROTO_UNKNOWN);
    }

    #[test]
    fn probe_tcp_long_form_prefix_is_unknown() {
        // record header + long-form BER headers + truncated pvno: a
        // valid prefix must not mask the parser while the stream grows
        let mut buf = vec![0u8, 0, 0, 0x80];
        buf.extend_from_slice(&LONG[..11]);
        let mut rdir = 0;
        let r = unsafe {
            krb5_probing_parser_tcp(
                std::ptr::null(),
                STREAM_TOSERVER,
                buf.as_ptr(),
                buf.len() as u32,
                &mut rdir,
            )
        };
        assert_eq!(r, ALPROTO_UNKNOWN);
    }
}
