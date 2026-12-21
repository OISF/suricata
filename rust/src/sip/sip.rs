/* Copyright (C) 2019-2026 Open Information Security Foundation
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

// written by Giuseppe Longo <giuseppe@glongo.it>

use crate::applayer::{self, *};
use crate::core;
use crate::core::{
    sc_app_layer_parser_trigger_raw_stream_inspection, ALPROTO_FAILED, ALPROTO_UNKNOWN,
    IPPROTO_TCP, IPPROTO_UDP,
};
use crate::direction::Direction;
use crate::flow::Flow;
use crate::frames::*;
use crate::sip::parser::*;
use nom8::Err;
use std;
use std::collections::VecDeque;
use std::ffi::CString;
use suricata_sys::sys::{
    AppLayerParserState, AppProto, SCAppLayerParserConfParserEnabled,
    SCAppLayerParserRegisterLogger, SCAppLayerParserStateIssetFlag,
    SCAppLayerProtoDetectConfProtoDetectionEnabled, SCAppLayerProtoDetectPMRegisterPatternCS,
    SCAppLayerProtoDetectPMRegisterPatternCSwPP,
};

// app-layer-frame-documentation tag start: FrameType enum
#[derive(AppLayerFrameType)]
pub enum SIPFrameType {
    Pdu,
    RequestLine,
    ResponseLine,
    RequestHeaders,
    ResponseHeaders,
    RequestBody,
    ResponseBody,
}
// app-layer-frame-documentation tag end: FrameType enum

const SIP_TCP_MAX_HEADERS_LEN: usize = 65536;

#[derive(AppLayerEvent)]
pub enum SIPEvent {
    InvalidData,
    HeadersTooLong,
    InvalidHeaderValue,
}

#[derive(Default)]
pub struct SIPState {
    state_data: AppLayerStateData,
    transactions: VecDeque<SIPTransaction>,
    tx_id: u64,
    request_frame: Option<Frame>,
    response_frame: Option<Frame>,
    request_hdr_scanned: usize,
    response_hdr_scanned: usize,
}

impl State<SIPTransaction> for SIPState {
    fn get_transaction_count(&self) -> usize {
        self.transactions.len()
    }

    fn get_transaction_by_index(&self, index: usize) -> Option<&SIPTransaction> {
        self.transactions.get(index)
    }
}

pub struct SIPTransaction {
    id: u64,
    pub request: Option<Request>,
    pub response: Option<Response>,
    pub request_line: Option<String>,
    pub response_line: Option<String>,
    tx_data: applayer::AppLayerTxData,
}

impl Transaction for SIPTransaction {
    fn id(&self) -> u64 {
        self.id
    }
}

impl SIPState {
    pub fn new() -> SIPState {
        Default::default()
    }

    pub fn free(&mut self) {
        self.transactions.clear();
    }

    fn new_tx(&mut self, direction: Direction) -> SIPTransaction {
        self.tx_id += 1;
        SIPTransaction::new(self.tx_id, direction)
    }

    fn get_tx_by_id(&mut self, tx_id: u64) -> Option<&SIPTransaction> {
        self.transactions.iter().find(|&tx| tx.id == tx_id + 1)
    }

    fn free_tx(&mut self, tx_id: u64) {
        let tx = self.transactions.iter().position(|tx| tx.id == tx_id + 1);
        debug_assert!(tx.is_some());
        if let Some(idx) = tx {
            let _ = self.transactions.remove(idx);
        }
    }

    fn set_event(&mut self, event: SIPEvent) {
        if let Some(tx) = self.transactions.back_mut() {
            tx.tx_data.set_event(event as u8);
        }
    }

    // app-layer-frame-documentation tag start: parse_request
    fn parse_request(&mut self, flow: *mut Flow, stream_slice: StreamSlice) -> AppLayerResult {
        let input = stream_slice.as_slice();
        // tx-child frame model: the Pdu is created before the tx exists
        // (frame-first), so it is created in the flow container and attached
        // to the tx's frames container once the tx is formed (deferred-attach).
        let _pdu = Frame::new(
            flow,
            &stream_slice,
            input,
            input.len() as i64,
            SIPFrameType::Pdu as u8,
            None,
        );
        SCLogDebug!("ts: pdu {:?}", _pdu);

        match parse_request(input) {
            Ok((_, request)) => {
                let mut tx = self.new_tx(Direction::ToServer);
                if request.invalid_header_value {
                    tx.tx_data.set_event(SIPEvent::InvalidHeaderValue as u8);
                }
                let tx_id = tx.id - 1; // 0-based (FFI convention)
                if let Ok((_, req_line)) = sip_take_line(input) {
                    tx.request_line = req_line;
                }
                self.transactions.push_back(tx);
                // attach the (frame-first) Pdu to the tx's frames container
                if let Some(pdu) = &_pdu {
                    pdu.attach_to_tx(flow, tx_id);
                }
                // the sub-frames are tx-known: create them in the tx's container
                sip_frames_ts_in_tx(flow, &stream_slice, input, &request, tx_id);
                // set the request on the (pushed) tx
                if let Some(back_tx) = self.transactions.back_mut() {
                    back_tx.request = Some(request);
                }
                return AppLayerResult::ok();
            }
            // app-layer-frame-documentation tag end: parse_request
            Err(_) => {
                self.set_event(SIPEvent::InvalidData);
                return AppLayerResult::err();
            }
        }
    }

    /// Over TCP, a message is only parsed once its headers are complete:
    /// on incomplete data the parser restarts from the beginning of the
    /// message, so parsing partial headers would reparse them for every
    /// new segment. The search for the end of headers resumes where the
    /// previous call stopped, so trickled data is only scanned once.
    fn tcp_wait_headers(
        &mut self, input: &[u8], start: &[u8], direction: Direction,
    ) -> Option<AppLayerResult> {
        let scanned = if direction == Direction::ToServer {
            &mut self.request_hdr_scanned
        } else {
            &mut self.response_hdr_scanned
        };
        let from = if *scanned <= start.len() {
            scanned.saturating_sub(3)
        } else {
            0
        };
        if sip_headers_complete(&start[from..]) {
            *scanned = 0;
            return None;
        }
        *scanned = start.len();
        if start.len() >= SIP_TCP_MAX_HEADERS_LEN {
            self.set_event(SIPEvent::HeadersTooLong);
            return Some(AppLayerResult::err());
        }
        let consumed = input.len() - start.len();
        Some(AppLayerResult::incomplete(
            consumed as u32,
            (start.len() + 1) as u32,
        ))
    }

    fn parse_request_tcp(&mut self, flow: *mut Flow, stream_slice: StreamSlice) -> AppLayerResult {
        let input = stream_slice.as_slice();
        if input.is_empty() {
            return AppLayerResult::ok();
        }

        let mut start = input;
        while !start.is_empty() {
            if self.request_frame.is_none() {
                self.request_frame = Frame::new(
                    flow,
                    &stream_slice,
                    start,
                    -1_i64,
                    SIPFrameType::Pdu as u8,
                    None,
                );
                SCLogDebug!("ts: pdu {:?}", self.request_frame);
            }
            if let Some(r) = self.tcp_wait_headers(input, start, Direction::ToServer) {
                return r;
            }
            match parse_request(start) {
                Ok((rem, request)) => {
                    let mut tx = self.new_tx(Direction::ToServer);
                    if request.invalid_header_value {
                        tx.tx_data.set_event(SIPEvent::InvalidHeaderValue as u8);
                    }
                    let tx_id = tx.id - 1; // 0-based (FFI convention)
                    if let Ok((_, req_line)) = sip_take_line(start) {
                        tx.request_line = req_line;
                    }
                    self.transactions.push_back(tx);
                    sc_app_layer_parser_trigger_raw_stream_inspection(
                        flow,
                        Direction::ToServer as i32,
                    );
                    let consumed = start.len() - rem.len();
                    // the PDU's own bytes, before the cursor moves on
                    let pdu = &start[..consumed];
                    start = rem;

                    // the sub-frames are tx-known: create them in the tx's
                    // container (the tx is pushed, so it can be resolved)
                    sip_frames_ts_in_tx(flow, &stream_slice, pdu, &request, tx_id);
                    // set the request on the (pushed) tx
                    if let Some(back_tx) = self.transactions.back_mut() {
                        back_tx.request = Some(request);
                    }

                    if let Some(frame) = &self.request_frame {
                        frame.set_len(flow, consumed as i64);
                        // attach the (frame-first) Pdu to the tx's frames
                        // container (deferred-attach)
                        frame.attach_to_tx(flow, tx_id);
                        self.request_frame = None;
                    }
                }
                Err(Err::Incomplete(_needed)) => {
                    let consumed = input.len() - start.len();
                    let needed_estimation = start.len() + 1;
                    SCLogDebug!(
                        "Needed: {:?}, estimated needed: {:?}",
                        _needed,
                        needed_estimation
                    );
                    return AppLayerResult::incomplete(consumed as u32, needed_estimation as u32);
                }
                Err(_) => {
                    self.set_event(SIPEvent::InvalidData);
                    return AppLayerResult::err();
                }
            }
        }

        // input fully consumed.
        return AppLayerResult::ok();
    }

    fn parse_response(&mut self, flow: *mut Flow, stream_slice: StreamSlice) -> AppLayerResult {
        let input = stream_slice.as_slice();
        // tx-child frame model: the Pdu is created before the tx exists
        // (frame-first) and attached once the tx is formed (deferred-attach).
        let _pdu = Frame::new(
            flow,
            &stream_slice,
            input,
            input.len() as i64,
            SIPFrameType::Pdu as u8,
            None,
        );
        SCLogDebug!("tc: pdu {:?}", _pdu);

        match parse_response(input) {
            Ok((_, response)) => {
                let mut tx = self.new_tx(Direction::ToClient);
                if response.invalid_header_value {
                    tx.tx_data.set_event(SIPEvent::InvalidHeaderValue as u8);
                }
                let tx_id = tx.id - 1; // 0-based (FFI convention)
                if let Ok((_, resp_line)) = sip_take_line(input) {
                    tx.response_line = resp_line;
                }
                self.transactions.push_back(tx);
                // attach the (frame-first) Pdu to the tx's frames container
                if let Some(pdu) = &_pdu {
                    pdu.attach_to_tx(flow, tx_id);
                }
                // the sub-frames are tx-known: create them in the tx's container
                sip_frames_tc_in_tx(flow, &stream_slice, input, &response, tx_id);
                // set the response on the (pushed) tx
                if let Some(back_tx) = self.transactions.back_mut() {
                    back_tx.response = Some(response);
                }
                return AppLayerResult::ok();
            }
            Err(_) => {
                self.set_event(SIPEvent::InvalidData);
                return AppLayerResult::err();
            }
        }
    }

    fn parse_response_tcp(&mut self, flow: *mut Flow, stream_slice: StreamSlice) -> AppLayerResult {
        let input = stream_slice.as_slice();
        if input.is_empty() {
            return AppLayerResult::ok();
        }

        let mut start = input;
        while !start.is_empty() {
            if self.response_frame.is_none() {
                self.response_frame = Frame::new(
                    flow,
                    &stream_slice,
                    start,
                    -1_i64,
                    SIPFrameType::Pdu as u8,
                    None,
                );
                SCLogDebug!("tc: pdu {:?}", self.request_frame);
            }
            if let Some(r) = self.tcp_wait_headers(input, start, Direction::ToClient) {
                return r;
            }
            match parse_response(start) {
                Ok((rem, response)) => {
                    let mut tx = self.new_tx(Direction::ToClient);
                    if response.invalid_header_value {
                        tx.tx_data.set_event(SIPEvent::InvalidHeaderValue as u8);
                    }
                    let tx_id = tx.id - 1; // 0-based (FFI convention)
                    if let Ok((_, resp_line)) = sip_take_line(start) {
                        tx.response_line = resp_line;
                    }
                    self.transactions.push_back(tx);
                    sc_app_layer_parser_trigger_raw_stream_inspection(
                        flow,
                        Direction::ToClient as i32,
                    );
                    let consumed = start.len() - rem.len();
                    // the PDU's own bytes, before the cursor moves on
                    let pdu = &start[..consumed];
                    start = rem;

                    // the sub-frames are tx-known: create them in the tx's
                    // container (the tx is pushed, so it can be resolved)
                    sip_frames_tc_in_tx(flow, &stream_slice, pdu, &response, tx_id);
                    // set the response on the (pushed) tx
                    if let Some(back_tx) = self.transactions.back_mut() {
                        back_tx.response = Some(response);
                    }

                    if let Some(frame) = &self.response_frame {
                        frame.set_len(flow, consumed as i64);
                        // attach the (frame-first) Pdu to the tx's frames
                        // container (deferred-attach)
                        frame.attach_to_tx(flow, tx_id);
                        self.response_frame = None;
                    }
                }
                Err(Err::Incomplete(_needed)) => {
                    let consumed = input.len() - start.len();
                    let needed_estimation = start.len() + 1;
                    SCLogDebug!(
                        "Needed: {:?}, estimated needed: {:?}",
                        _needed,
                        needed_estimation
                    );
                    return AppLayerResult::incomplete(consumed as u32, needed_estimation as u32);
                }
                Err(_) => {
                    self.set_event(SIPEvent::InvalidData);
                    return AppLayerResult::err();
                }
            }
        }

        // input fully consumed.
        return AppLayerResult::ok();
    }
}

impl SIPTransaction {
    pub fn new(id: u64, direction: Direction) -> SIPTransaction {
        SIPTransaction {
            id,
            request: None,
            response: None,
            request_line: None,
            response_line: None,
            tx_data: applayer::AppLayerTxData::for_direction(direction),
        }
    }
}

// app-layer-frame-documentation tag start: function to add frames

// tx-child frame model: the SIP sub-frames (line/headers/body) are created
// in the owning tx's frames container (the tx is known at creation). The
// Pdu frame is created before the tx (frame-first) and attached via
// AppLayerFrameAttachToTx (deferred-attach) - see the parse functions.
fn sip_frames_ts_in_tx(
    flow: *mut Flow, stream_slice: &StreamSlice, pdu: &[u8], r: &Request, tx_id: u64,
) {
    let oi = pdu;
    let _f = Frame::new_in_tx(
        flow,
        stream_slice,
        oi,
        r.request_line_len as i64,
        SIPFrameType::RequestLine as u8,
        tx_id,
        0,
    );
    let hi = &oi[r.request_line_len as usize..];
    let _f = Frame::new_in_tx(
        flow,
        stream_slice,
        hi,
        r.headers_len as i64,
        SIPFrameType::RequestHeaders as u8,
        tx_id,
        0,
    );
    if r.body_len > 0 {
        let bi = &oi[r.body_offset as usize..];
        let _f = Frame::new_in_tx(
            flow,
            stream_slice,
            bi,
            r.body_len as i64,
            SIPFrameType::RequestBody as u8,
            tx_id,
            0,
        );
    }
}

fn sip_frames_tc_in_tx(
    flow: *mut Flow, stream_slice: &StreamSlice, pdu: &[u8], r: &Response, tx_id: u64,
) {
    let oi = pdu;
    let _f = Frame::new_in_tx(
        flow,
        stream_slice,
        oi,
        r.response_line_len as i64,
        SIPFrameType::ResponseLine as u8,
        tx_id,
        0,
    );
    let hi = &oi[r.response_line_len as usize..];
    let _f = Frame::new_in_tx(
        flow,
        stream_slice,
        hi,
        r.headers_len as i64,
        SIPFrameType::ResponseHeaders as u8,
        tx_id,
        0,
    );
    if r.body_len > 0 {
        let bi = &oi[r.body_offset as usize..];
        let _f = Frame::new_in_tx(
            flow,
            stream_slice,
            bi,
            r.body_len as i64,
            SIPFrameType::ResponseBody as u8,
            tx_id,
            0,
        );
    }
}
// app-layer-frame-documentation tag end: function to add frames

extern "C" fn sip_state_new(
    _orig_state: *mut std::os::raw::c_void, _orig_proto: AppProto,
) -> *mut std::os::raw::c_void {
    let state = SIPState::new();
    let boxed = Box::new(state);
    return Box::into_raw(boxed) as *mut _;
}

extern "C" fn sip_state_free(state: *mut std::os::raw::c_void) {
    let mut state = unsafe { Box::from_raw(state as *mut SIPState) };
    state.free();
}

unsafe extern "C" fn sip_state_get_tx(
    state: *mut std::os::raw::c_void, tx_id: u64,
) -> *mut std::os::raw::c_void {
    let state = cast_pointer!(state, SIPState);
    match state.get_tx_by_id(tx_id) {
        Some(tx) => tx as *const _ as *mut _,
        None => std::ptr::null_mut(),
    }
}

unsafe extern "C" fn sip_state_get_tx_count(state: *mut std::os::raw::c_void) -> u64 {
    let state = cast_pointer!(state, SIPState);
    state.tx_id
}

unsafe extern "C" fn sip_state_tx_free(state: *mut std::os::raw::c_void, tx_id: u64) {
    let state = cast_pointer!(state, SIPState);
    state.free_tx(tx_id);
}

extern "C" fn sip_tx_get_alstate_progress(
    _tx: *mut std::os::raw::c_void, _direction: u8,
) -> std::os::raw::c_int {
    1
}

pub static mut ALPROTO_SIP: AppProto = ALPROTO_UNKNOWN;

unsafe extern "C" fn sip_parse_request(
    flow: *mut Flow, state: *mut std::os::raw::c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, SIPState);
    state.parse_request(flow, stream_slice)
}

unsafe extern "C" fn sip_parse_request_tcp(
    flow: *mut Flow, state: *mut std::os::raw::c_void, pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    if stream_slice.is_empty() {
        if SCAppLayerParserStateIssetFlag(pstate, APP_LAYER_PARSER_EOF_TS) > 0 {
            return AppLayerResult::ok();
        } else {
            return AppLayerResult::err();
        }
    }

    let state = cast_pointer!(state, SIPState);
    state.parse_request_tcp(flow, stream_slice)
}

unsafe extern "C" fn sip_parse_response(
    flow: *mut Flow, state: *mut std::os::raw::c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, SIPState);
    state.parse_response(flow, stream_slice)
}

unsafe extern "C" fn sip_parse_response_tcp(
    flow: *mut Flow, state: *mut std::os::raw::c_void, pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    if stream_slice.is_empty() {
        if SCAppLayerParserStateIssetFlag(pstate, APP_LAYER_PARSER_EOF_TC) > 0 {
            return AppLayerResult::ok();
        } else {
            return AppLayerResult::err();
        }
    }

    let state = cast_pointer!(state, SIPState);
    state.parse_response_tcp(flow, stream_slice)
}

// enough for the longest probed method, the separator and the scheme
const SIP_PROBE_MAX_LEN: u16 = 32;

unsafe extern "C" fn sip_probing_parser(
    _f: *const Flow, _direction: u8, input: *const u8, input_len: u32, rdir: *mut u8,
) -> AppProto {
    if input.is_null() || input_len == 0 {
        return ALPROTO_UNKNOWN;
    }
    let buf = std::slice::from_raw_parts(input, input_len as usize);
    match sip_probe_protocol(buf) {
        Ok(_) => {
            // only registered with the request patterns: a request may be
            // seen first in the other direction when picked up midstream
            *rdir = Direction::ToServer.into();
            ALPROTO_SIP
        }
        Err(Err::Incomplete(_)) => ALPROTO_UNKNOWN,
        Err(_) => ALPROTO_FAILED,
    }
}

fn register_pattern_probe(proto: u8) -> i8 {
    let methods_with_probe: Vec<&str> = vec![
        "ACK\0",
        "INFO\0",
        "NOTIFY\0",
        "SUBSCRIBE\0",
        "OPTIONS\0",
        "UPDATE\0",
    ];

    let methods: Vec<&str> = vec![
        "REGISTER\0",
        "INVITE\0",
        "BYE\0",
        "CANCEL\0",
        "REFER\0",
        "PRACK\0",
        "PUBLISH\0",
        "MESSAGE\0",
    ];

    let mut r = 0;
    unsafe {
        for method in methods {
            let depth = (method.len() - 1) as u16;
            r |= SCAppLayerProtoDetectPMRegisterPatternCS(
                proto,
                ALPROTO_SIP,
                method.as_ptr() as *const std::os::raw::c_char,
                depth,
                0,
                Direction::ToServer as u8,
            );
        }

        for method in methods_with_probe {
            let depth = (method.len() - 1) as u16;
            r |= SCAppLayerProtoDetectPMRegisterPatternCSwPP(
                proto,
                ALPROTO_SIP,
                method.as_ptr() as *const std::os::raw::c_char,
                depth,
                0,
                Direction::ToServer as u8,
                Some(sip_probing_parser),
                0,
                SIP_PROBE_MAX_LEN,
            );
        }

        r |= SCAppLayerProtoDetectPMRegisterPatternCS(
            proto,
            ALPROTO_SIP,
            b"SIP/2.0\0".as_ptr() as *const std::os::raw::c_char,
            8,
            0,
            Direction::ToClient as u8,
        );
    }

    if r == 0 {
        return 0;
    } else {
        return -1;
    }
}

export_tx_data_get!(sip_get_tx_data, SIPTransaction);
export_state_data_get!(sip_get_state_data, SIPState);

const PARSER_NAME: &[u8] = b"sip\0";

#[no_mangle]
pub unsafe extern "C" fn SCRegisterSipParser() {
    let mut parser = RustParser {
        name: PARSER_NAME.as_ptr() as *const std::os::raw::c_char,
        default_port: std::ptr::null(),
        ipproto: core::IPPROTO_UDP,
        probe_ts: None,
        probe_tc: None,
        min_depth: 0,
        max_depth: 16,
        state_new: sip_state_new,
        state_free: sip_state_free,
        tx_free: sip_state_tx_free,
        parse_ts: sip_parse_request,
        parse_tc: sip_parse_response,
        get_tx_count: sip_state_get_tx_count,
        get_tx: sip_state_get_tx,
        tx_comp_st_ts: 1,
        tx_comp_st_tc: 1,
        tx_get_progress: sip_tx_get_alstate_progress,
        get_eventinfo: Some(SIPEvent::get_event_info),
        get_eventinfo_byid: Some(SIPEvent::get_event_info_by_id),
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: None,
        get_tx_iterator: Some(applayer::state_get_tx_iterator::<SIPState, SIPTransaction>),
        get_tx_data: sip_get_tx_data,
        get_state_data: sip_get_state_data,
        apply_tx_config: None,
        flags: 0,
        get_frame_id_by_name: Some(SIPFrameType::ffi_id_from_name),
        get_frame_name_by_id: Some(SIPFrameType::ffi_name_from_id),
        get_state_id_by_name: None,
        get_state_name_by_id: None,
    };

    let ip_proto_str = CString::new("udp").unwrap();
    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let alproto = applayer_register_protocol_detection(&parser, 1);
        ALPROTO_SIP = alproto;
        if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
            let _ = AppLayerRegisterParser(&parser, alproto);
        }
        if register_pattern_probe(core::IPPROTO_UDP) < 0 {
            return;
        }
        SCAppLayerParserRegisterLogger(IPPROTO_UDP, ALPROTO_SIP);
    } else {
        SCLogDebug!("Protocol detection and parsing disabled for UDP SIP.");
    }

    // register TCP parser
    parser.ipproto = core::IPPROTO_TCP;
    parser.probe_ts = None;
    parser.probe_tc = None;
    parser.parse_ts = sip_parse_request_tcp;
    parser.parse_tc = sip_parse_response_tcp;

    let ip_proto_str = CString::new("tcp").unwrap();
    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let alproto = applayer_register_protocol_detection(&parser, 1);
        ALPROTO_SIP = alproto;
        if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
            let _ = AppLayerRegisterParser(&parser, alproto);
        }
        if register_pattern_probe(core::IPPROTO_TCP) < 0 {
            return;
        }
        SCAppLayerParserRegisterLogger(IPPROTO_TCP, ALPROTO_SIP);
    } else {
        SCLogDebug!("Protocol detection and parsing disabled for TCP SIP.");
    }
}
