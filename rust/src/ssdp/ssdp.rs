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

// Author: Giuseppe Longo <glongo@oisf.net>

use std::collections::VecDeque;
use std::ffi::CString;
use std::os::raw::{c_char, c_int, c_void};

use suricata_sys::sys::{
    AppLayerParserState, AppProto, AppProtoNewProtoFromString, EveJsonTxLoggerRegistrationData,
    SCAppLayerParserConfParserEnabled, SCAppLayerParserRegisterLogger,
    SCAppLayerProtoDetectConfProtoDetectionEnabled, SCAppLayerProtoDetectPMRegisterPatternCSwPP,
    SCOutputEvePreRegisterLogger, SCOutputJsonLogDirection, SCSigTablePreRegister,
};

use super::detect::detect_ssdp_register;
use super::log::ssdp_log_json;
use super::parser::{parse_message, SSDPMessage, MSEARCH_LINE, NOTIFY_LINE, RESPONSE_LINE};
use super::validation::validate_message;
use crate::applayer::{self, *};
use crate::core::{ALPROTO_FAILED, ALPROTO_UNKNOWN, IPPROTO_UDP};
use crate::direction::Direction;
use crate::flow::Flow;
use crate::frames::Frame;

const MIN_PROBE_DEPTH: u16 = RESPONSE_LINE.len() as u16;
const MAX_PROBE_DEPTH: u16 = MSEARCH_LINE.len() as u16;

pub static mut ALPROTO_SSDP: AppProto = ALPROTO_UNKNOWN;

#[derive(Debug, Clone, Copy, PartialEq, Eq, AppLayerEvent)]
pub enum SSDPEvent {
    MalformedData,
    MissingRequiredHeader,
    DuplicateHeader,
    InvalidNotificationSubtype,
    InvalidHeader,
    TooManyHeaders,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, AppLayerFrameType)]
pub enum SSDPFrameType {
    Pdu,
}

pub struct SSDPTransaction {
    id: u64,
    pub message: Option<SSDPMessage>,
    tx_data: AppLayerTxData,
}

impl Transaction for SSDPTransaction {
    fn id(&self) -> u64 {
        self.id
    }
}

impl SSDPTransaction {
    pub fn from_message(id: u64, msg: SSDPMessage, dir: Direction) -> Self {
        let events = validate_message(&msg);
        let invalid_header = msg.headers().invalid_header();
        let too_many_headers = msg.headers().too_many_headers();
        let mut tx = Self {
            id,
            message: Some(msg),
            tx_data: AppLayerTxData::for_direction(dir),
        };

        for event in events {
            tx.tx_data.set_event(event as u8);
        }
        if invalid_header {
            tx.tx_data.set_event(SSDPEvent::InvalidHeader as u8);
        }
        if too_many_headers {
            tx.tx_data.set_event(SSDPEvent::TooManyHeaders as u8);
        }
        tx
    }

    pub fn malformed(id: u64, dir: Direction) -> Self {
        let mut tx = Self {
            id,
            message: None,
            tx_data: AppLayerTxData::for_direction(dir),
        };
        tx.tx_data.set_event(SSDPEvent::MalformedData as u8);
        tx
    }
}

#[derive(Default)]
pub struct SSDPState {
    state_data: AppLayerStateData,
    tx_id: u64,
    transactions: VecDeque<SSDPTransaction>,
}

impl State<SSDPTransaction> for SSDPState {
    fn get_transaction_count(&self) -> usize {
        self.transactions.len()
    }

    fn get_transaction_by_index(&self, index: usize) -> Option<&SSDPTransaction> {
        self.transactions.get(index)
    }
}

impl SSDPState {
    fn parse(&mut self, i: &[u8], dir: Direction) -> AppLayerResult {
        self.tx_id += 1;
        let (tx, result) = match parse_message(i) {
            Ok((_, msg)) => (
                SSDPTransaction::from_message(self.tx_id, msg, dir),
                AppLayerResult::ok(),
            ),
            Err(_) => (
                SSDPTransaction::malformed(self.tx_id, dir),
                AppLayerResult::err(),
            ),
        };
        self.transactions.push_back(tx);
        result
    }

    fn get_tx(&mut self, tx_id: u64) -> Option<&SSDPTransaction> {
        self.transactions.iter().find(|tx| tx.id == tx_id + 1)
    }

    fn free_tx(&mut self, tx_id: u64) {
        if let Some(index) = self.transactions.iter().position(|tx| tx.id == tx_id + 1) {
            self.transactions.remove(index);
        }
    }
}

fn probe(i: &[u8]) -> Option<Direction> {
    if i.starts_with(MSEARCH_LINE) || i.starts_with(NOTIFY_LINE) {
        Some(Direction::ToServer)
    } else if i.starts_with(RESPONSE_LINE) {
        Some(Direction::ToClient)
    } else {
        None
    }
}

unsafe extern "C" fn ssdp_probing_parser(
    _flow: *const Flow, _direction: u8, input: *const u8, input_len: u32, rdir: *mut u8,
) -> AppProto {
    if input.is_null() {
        return ALPROTO_UNKNOWN;
    }
    let input = build_slice!(input, input_len as usize);
    match probe(input) {
        Some(msg_dir) => {
            *rdir = msg_dir.into();
            ALPROTO_SSDP
        }
        None => ALPROTO_FAILED,
    }
}

fn register_pattern_probes(proto: u8) -> i8 {
    // NOTIFY is intentionally omitted until SIP pattern matching avoids claiming SSDP NOTIFY.
    let patterns: [(&[u8], Direction); 3] = [
        (b"M-SEARCH\0", Direction::ToServer),
        (b"HTTP/1.1\0", Direction::ToServer),
        (b"HTTP/1.1\0", Direction::ToClient),
    ];

    let mut res = 0;
    unsafe {
        for (p, dir) in patterns {
            res |= SCAppLayerProtoDetectPMRegisterPatternCSwPP(
                proto,
                ALPROTO_SSDP,
                p.as_ptr() as *const c_char,
                (p.len() - 1) as u16,
                0,
                dir.into(),
                Some(ssdp_probing_parser),
                0,
                0,
            );
        }
    }

    if res == 0 {
        0
    } else {
        -1
    }
}

extern "C" fn ssdp_state_new(_orig_state: *mut c_void, _orig_proto: AppProto) -> *mut c_void {
    Box::into_raw(Box::new(SSDPState::default())) as *mut _
}

unsafe extern "C" fn ssdp_state_free(state: *mut c_void) {
    std::mem::drop(Box::from_raw(state as *mut SSDPState));
}

unsafe extern "C" fn ssdp_state_get_tx(state: *mut c_void, tx_id: u64) -> *mut c_void {
    let state = cast_pointer!(state, SSDPState);
    match state.get_tx(tx_id) {
        Some(tx) => tx as *const _ as *mut _,
        None => std::ptr::null_mut(),
    }
}

unsafe extern "C" fn ssdp_state_get_tx_count(state: *mut c_void) -> u64 {
    let state = cast_pointer!(state, SSDPState);
    state.tx_id
}

unsafe extern "C" fn ssdp_state_tx_free(state: *mut c_void, tx_id: u64) {
    let state = cast_pointer!(state, SSDPState);
    state.free_tx(tx_id);
}

extern "C" fn ssdp_tx_get_alstate_progress(_tx: *mut c_void, _direction: u8) -> c_int {
    1
}

fn parse_datagram(
    flow: *mut Flow, state: &mut SSDPState, stream_slice: StreamSlice, direction: Direction,
) -> AppLayerResult {
    let input = stream_slice.as_slice();
    let result = state.parse(input, direction);
    let _frame = Frame::new(
        flow,
        &stream_slice,
        input,
        input.len() as i64,
        SSDPFrameType::Pdu as u8,
        Some(state.tx_id - 1),
    );
    result
}

unsafe extern "C" fn ssdp_parse_request(
    flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, SSDPState);
    parse_datagram(flow, state, stream_slice, Direction::ToServer)
}

unsafe extern "C" fn ssdp_parse_response(
    flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, SSDPState);
    parse_datagram(flow, state, stream_slice, Direction::ToClient)
}

export_tx_data_get!(ssdp_get_tx_data, SSDPTransaction);
export_state_data_get!(ssdp_get_state_data, SSDPState);

const PARSER_NAME: &[u8] = b"ssdp\0";

#[no_mangle]
pub unsafe extern "C" fn SCRegisterSsdpParser() {
    let ip_proto_str = CString::new("udp").unwrap();
    if SCAppLayerProtoDetectConfProtoDetectionEnabled(
        ip_proto_str.as_ptr(),
        PARSER_NAME.as_ptr() as *const c_char,
    ) == 0
    {
        SCLogDebug!("Protocol detector and parser disabled for SSDP.");
        return;
    }

    let default_port = CString::new("1900").unwrap();
    let parser = RustParser {
        name: PARSER_NAME.as_ptr() as *const c_char,
        default_port: default_port.as_ptr(),
        ipproto: IPPROTO_UDP,
        probe_ts: Some(ssdp_probing_parser),
        probe_tc: Some(ssdp_probing_parser),
        min_depth: MIN_PROBE_DEPTH,
        max_depth: MAX_PROBE_DEPTH,
        state_new: ssdp_state_new,
        state_free: ssdp_state_free,
        tx_free: ssdp_state_tx_free,
        parse_ts: ssdp_parse_request,
        parse_tc: ssdp_parse_response,
        get_tx_count: ssdp_state_get_tx_count,
        get_tx: ssdp_state_get_tx,
        tx_comp_st_ts: 1,
        tx_comp_st_tc: 1,
        tx_get_progress: ssdp_tx_get_alstate_progress,
        get_eventinfo: Some(SSDPEvent::get_event_info),
        get_eventinfo_byid: Some(SSDPEvent::get_event_info_by_id),
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: None,
        get_tx_iterator: Some(applayer::state_get_tx_iterator::<SSDPState, SSDPTransaction>),
        get_tx_data: ssdp_get_tx_data,
        get_state_data: ssdp_get_state_data,
        apply_tx_config: None,
        flags: 0,
        get_frame_id_by_name: Some(SSDPFrameType::ffi_id_from_name),
        get_frame_name_by_id: Some(SSDPFrameType::ffi_name_from_id),
        get_state_id_by_name: None,
        get_state_name_by_id: None,
    };

    ALPROTO_SSDP = AppProtoNewProtoFromString(PARSER_NAME.as_ptr() as *const c_char);
    let reg_data = EveJsonTxLoggerRegistrationData {
        confname: b"eve-log.ssdp\0".as_ptr() as *const c_char,
        logname: b"JsonSSDPLog\0".as_ptr() as *const c_char,
        alproto: ALPROTO_SSDP,
        dir: SCOutputJsonLogDirection::LOG_DIR_PACKET as u8,
        LogTx: Some(ssdp_log_json),
    };
    SCOutputEvePreRegisterLogger(reg_data);
    SCSigTablePreRegister(Some(detect_ssdp_register));
    let _ = applayer_register_protocol_detection(&parser, 1);
    if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let _ = AppLayerRegisterParser(&parser, ALPROTO_SSDP);
    }
    SCAppLayerParserRegisterLogger(IPPROTO_UDP, ALPROTO_SSDP);
    if register_pattern_probes(IPPROTO_UDP) < 0 {
        SCLogError!("Failed to register SSDP protocol-detection patterns.");
        return;
    }
}
