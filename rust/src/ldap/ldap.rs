/* Copyright (C) 2024 Open Information Security Foundation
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

// Author: Giuseppe Longo <giuseppe@glongo.it>
// Author: Pierre Chifflier <chifflier@wzdftpd.net>

use crate::applayer::{self, *};
use crate::conf::conf_get;
use crate::core::*;
use crate::direction::Direction;
use crate::flow::Flow;
use crate::frames::*;
use ldap_parser::asn1_rs::ToStatic;
use nom7 as nom;
use std;
use std::collections::VecDeque;
use std::ffi::CString;
use std::os::raw::{c_char, c_int, c_void};
use suricata_sys::sys::{
    AppLayerParserState, AppProto, SCAppLayerParserConfParserEnabled,
    SCAppLayerParserRegisterLogger, SCAppLayerParserStateIssetFlag,
    SCAppLayerProtoDetectConfProtoDetectionEnabled, SCAppLayerRequestProtocolTLSUpgrade,
};

use super::types::*;
use ldap_parser::ldap::*;

static LDAP_MAX_TX_DEFAULT: usize = 256;
static mut LDAP_MAX_TX: usize = LDAP_MAX_TX_DEFAULT;

static mut LDAP_MAX_RESPONSES: usize = 1024;

static mut LDAP_MAX_MESSAGE_SIZE: usize = 1048576;

pub(super) static mut ALPROTO_LDAP: AppProto = ALPROTO_UNKNOWN;

const STARTTLS_OID: &str = "1.3.6.1.4.1.1466.20037";

#[derive(AppLayerFrameType)]
pub enum LdapFrameType {
    Pdu,
}

#[derive(AppLayerEvent)]
enum LdapEvent {
    TooManyTransactions,
    InvalidData,
    RequestNotFound,
    IncompleteData,
    TooManyResponses,
    MessageTooLarge,
}

#[derive(Debug)]
pub struct LdapTransaction {
    pub tx_id: u64,
    pub request: Option<LdapMessage<'static>>,
    pub responses: Vec<LdapMessage<'static>>,
    pub complete: bool,
    // event-only transaction: it carries a skip event, not a parsed
    // exchange, so it does not count against ldap.max-tx
    pub carrier: bool,

    tx_data: AppLayerTxData,
}

impl Default for LdapTransaction {
    fn default() -> Self {
        Self::new()
    }
}

impl LdapTransaction {
    pub fn new() -> LdapTransaction {
        Self {
            tx_id: 0,
            request: None,
            responses: Vec::new(),
            carrier: false,
            complete: false,
            tx_data: AppLayerTxData::new(),
        }
    }
    fn set_event(&mut self, e: LdapEvent) {
        self.tx_data.set_event(e as u8);
    }
}

impl Transaction for LdapTransaction {
    fn id(&self) -> u64 {
        self.tx_id
    }
}

#[derive(Default)]
pub struct LdapState {
    state_data: AppLayerStateData,
    tx_id: u64,
    transactions: VecDeque<LdapTransaction>,
    request_frame: Option<Frame>,
    response_frame: Option<Frame>,
    request_gap: bool,
    response_gap: bool,
    request_tls: bool,
    has_starttls: bool,
    // bytes left to consume inside an over-cap message being skipped,
    // per direction: header plus declared content length
    skip_ts: u64,
    skip_tc: u64,
    // bytes of the incomplete message a saved frame covers, per direction:
    // used to retire that frame when a gap forces a resync
    request_seen: usize,
    response_seen: usize,

    request_sasl: bool,
    sasl_bound: bool,
    has_sasl_seal: bool,
}

// RFC 4422 Section 3.7: SASL security layer buffers are prefixed with a
// 4-octet big-endian length. Standard maxbuf is at most 2^24 - 1 (RFC 4752
// Section 3.1), so the leading octet is 0x00 and never an LDAP SEQUENCE
// header (0x30).
fn is_sasl_frame(input: &[u8]) -> bool {
    if input.first() != Some(&0x00) {
        return false;
    }
    if input.len() >= 4 && input[..4] == [0, 0, 0, 0] {
        return false;
    }
    true
}

// A resync after a gap accepts a message that parses within the cap, or an
// over-cap message whose header the parser can skip: an over-cap message at
// the resync point must not stall the flow on the retained buffer.
fn resync_accepts(input: &[u8], max_message_size: usize) -> bool {
    ldap_oversize_skip(input, max_message_size).is_some()
        || ldap_parse_msg(input, max_message_size).is_ok()
}

impl State<LdapTransaction> for LdapState {
    fn get_transaction_count(&self) -> usize {
        self.transactions.len()
    }

    fn get_transaction_by_index(&self, index: usize) -> Option<&LdapTransaction> {
        self.transactions.get(index)
    }
}

impl LdapState {
    pub fn new() -> Self {
        Self {
            state_data: AppLayerStateData::default(),
            tx_id: 0,
            transactions: VecDeque::new(),
            request_frame: None,
            response_frame: None,
            request_gap: false,
            response_gap: false,
            request_tls: false,
            has_starttls: false,
            skip_ts: 0,
            skip_tc: 0,
            request_seen: 0,
            response_seen: 0,
            request_sasl: false,
            sasl_bound: false,
            has_sasl_seal: false,
        }
    }

    // Free a transaction by ID.
    fn free_tx(&mut self, tx_id: u64) {
        if let Some(index) = self
            .transactions
            .iter()
            .position(|tx| tx.tx_id == tx_id + 1)
        {
            self.transactions.remove(index);
        }
    }

    pub fn get_tx(&mut self, tx_id: u64) -> Option<&LdapTransaction> {
        self.transactions.iter().find(|tx| tx.tx_id == tx_id + 1)
    }

    pub fn new_tx(&mut self) -> Option<LdapTransaction> {
        // carriers are complete and carry no exchange, so the cap counts
        // the parsed ones only: a skip must not consume the budget
        let parsed = self.transactions.iter().filter(|tx| !tx.carrier).count();
        if parsed > unsafe { LDAP_MAX_TX } {
            for tx_old in &mut self.transactions {
                if !tx_old.complete {
                    tx_old.tx_data.0.updated_tc = true;
                    tx_old.tx_data.0.updated_ts = true;
                    tx_old.complete = true;
                    tx_old
                        .tx_data
                        .set_event(LdapEvent::TooManyTransactions as u8);
                }
            }
            return None;
        }
        let mut tx = LdapTransaction::new();
        self.tx_id += 1;
        tx.tx_id = self.tx_id;
        return Some(tx);
    }

    fn set_event(&mut self, e: LdapEvent) {
        if let Some(tx) = self.transactions.back_mut() {
            tx.tx_data.set_event(e as u8);
        }
    }

    fn set_skip(&mut self, direction: Direction, total: u64) {
        if direction == Direction::ToServer {
            self.skip_ts = total;
        } else {
            self.skip_tc = total;
        }
    }

    // consume input_size bytes from the front of the skip region of
    // `direction`, returning how many were consumed
    fn handle_skip(&mut self, direction: Direction, input_size: u64) -> u64 {
        let skip_left = if direction == Direction::ToServer {
            self.skip_ts
        } else {
            self.skip_tc
        };
        if skip_left == 0 {
            return 0;
        }
        let consumed = skip_left.min(input_size);
        let remaining = skip_left - consumed;
        if direction == Direction::ToServer {
            self.skip_ts = remaining;
        } else {
            self.skip_tc = remaining;
        }
        SCLogDebug!("skip remaining {} of {}", remaining, input_size);
        consumed
    }

    // An over-cap message with no transaction to carry the event gets a
    // complete empty carrier one: that covers a message opening the flow
    // and one following a completed exchange, whose tx the logger has
    // already passed and will not go back to. Otherwise mark the last tx
    // updated, or the logger gate skips it and the event never flushes.
    // Returns the id of the transaction that carries the event, for the
    // frame that is closed over the skipped header.
    fn message_too_large_event(&mut self) -> Option<u64> {
        let completed_tail = match self.transactions.back() {
            Some(tx) => tx.complete,
            None => true,
        };
        if completed_tail {
            // a fresh carrier: the logger cursor is behind it, so the
            // event is reachable, which a completed tail is not. Retention
            // is bounded: past LDAP_MAX_TX carriers the tail carries it.
            let carriers = self.transactions.iter().filter(|tx| tx.carrier).count();
            if carriers >= unsafe { LDAP_MAX_TX } {
                return self.set_too_large_on_tail();
            }
            let mut tx = self.carrier_tx();
            tx.complete = true;
            tx.tx_data.0.updated_ts = true;
            tx.tx_data.0.updated_tc = true;
            tx.set_event(LdapEvent::MessageTooLarge);
            let tx_id = tx.tx_id;
            self.transactions.push_back(tx);
            return Some(tx_id);
        }
        self.set_too_large_on_tail()
    }

    fn set_too_large_on_tail(&mut self) -> Option<u64> {
        if let Some(tx) = self.transactions.back_mut() {
            tx.tx_data.0.updated_ts = true;
            tx.tx_data.0.updated_tc = true;
            tx.set_event(LdapEvent::MessageTooLarge);
            return Some(tx.tx_id);
        }
        None
    }

    /// After a completed SASL bind the peer may have negotiated a signing or
    /// sealing security layer (common with GSS-SPNEGO against Active
    /// Directory). Once that layer is active the bytes on the wire are wrapped
    /// and no longer valid LDAP, so `ldap_parse_msg` fails. Rather than raising
    /// a parser error on every wrapped PDU, treat the first such failure as an
    /// upgrade and stop parsing the flow, mirroring the StartTLS handling.
    fn sasl_seal_swallow(&mut self, input: &[u8]) -> Option<AppLayerResult> {
        if self.sasl_bound && is_sasl_frame(input) {
            self.has_sasl_seal = true;
            self.sasl_bound = false;
            return Some(AppLayerResult::ok());
        }
        None
    }

    // A transaction that only carries an event. It bypasses new_tx(),
    // which at the queue limit force-closes every open exchange with
    // TooManyTransactions: the cap is about parsed exchanges, and a
    // carrier is complete and freed by the logger like any other tx.
    fn carrier_tx(&mut self) -> LdapTransaction {
        let mut tx = LdapTransaction::new();
        self.tx_id += 1;
        tx.tx_id = self.tx_id;
        tx.carrier = true;
        tx
    }

    fn find_request(&mut self, message_id: MessageID) -> Option<&mut LdapTransaction> {
        self.transactions.iter_mut().find(|tx| {
            tx.request
                .as_ref()
                .is_some_and(|req| req.message_id == message_id)
        })
    }

    fn parse_request(&mut self, flow: *mut Flow, stream_slice: StreamSlice) -> AppLayerResult {
        let input = stream_slice.as_slice();
        if input.is_empty() {
            return AppLayerResult::ok();
        }

        // the upgrade was requested with the StartTLS response; if it was
        // refused, what follows is not LDAP
        if self.has_starttls {
            return AppLayerResult::ok();
        }

        if self.has_sasl_seal {
            return AppLayerResult::ok();
        }

        // a skipped over-cap message consumes the front of every new
        // segment until its declared length is exhausted
        let mut start = input;
        if self.skip_ts > 0 {
            let consumed = self.handle_skip(Direction::ToServer, start.len() as u64);
            start = &start[consumed as usize..];
            if self.skip_ts > 0 {
                // the whole segment fell inside the skipped message
                return AppLayerResult::ok();
            }
        }

        if self.request_gap {
            self.retire_request_frame(flow);
            if !resync_accepts(input, unsafe { LDAP_MAX_MESSAGE_SIZE }) {
                return AppLayerResult::ok();
            }
            self.request_gap = false;
        }

        while !start.is_empty() {
            // cap: skip the declared bytes unbuffered and resume after
            // them, instead of erroring the flow
            if let Some((hdr_len, total)) =
                ldap_oversize_skip(start, unsafe { LDAP_MAX_MESSAGE_SIZE })
            {
                self.sasl_bound = false;
                self.set_skip(Direction::ToServer, total as u64);
                let ev_tx = self.message_too_large_event();
                self.frame_skipped(flow, &stream_slice, start, hdr_len, true, ev_tx);
                let consumed = self.handle_skip(Direction::ToServer, start.len() as u64);
                start = &start[consumed as usize..];
                if self.skip_ts > 0 {
                    // declared bytes not all seen: this segment is fully
                    // consumed by the skip
                    return AppLayerResult::ok();
                }
                continue;
            }
            if self.request_frame.is_none() && !(self.sasl_bound && is_sasl_frame(start)) {
                self.request_frame = Frame::new(
                    flow,
                    &stream_slice,
                    start,
                    -1_i64,
                    LdapFrameType::Pdu as u8,
                    None,
                );
                SCLogDebug!("ts: pdu {:?}", self.request_frame);
            }
            match ldap_parse_msg(start, unsafe { LDAP_MAX_MESSAGE_SIZE }) {
                Ok((rem, request)) => {
                    self.sasl_bound = false;
                    let tx = self.new_tx();
                    if tx.is_none() {
                        return AppLayerResult::err();
                    }
                    let mut tx = tx.unwrap();
                    let tx_id = tx.id();
                    // check if STARTTLS was requested
                    if let ProtocolOp::ExtendedRequest(request) = &request.protocol_op {
                        if request.request_name.0 == STARTTLS_OID {
                            self.request_tls = true;
                        }
                    }
                    // check if a SASL bind was requested; its result decides
                    // whether a security layer follows
                    if let ProtocolOp::BindRequest(bind) = &request.protocol_op {
                        self.request_sasl =
                            matches!(bind.authentication, AuthenticationChoice::Sasl(_));
                    }
                    tx.complete |= tx_is_complete(&request.protocol_op, Direction::ToServer);
                    tx.request = Some(request.to_static());
                    self.transactions.push_back(tx);
                    sc_app_layer_parser_trigger_raw_stream_inspection(
                        flow,
                        Direction::ToServer as i32,
                    );
                    let consumed = start.len() - rem.len();
                    start = rem;
                    self.set_frame_ts(flow, tx_id, consumed as i64);
                }
                Err(nom::Err::Incomplete(_)) => {
                    self.request_seen = start.len();
                    let consumed = input.len() - start.len();
                    let needed = start.len() + 1;
                    return AppLayerResult::incomplete(consumed as u32, needed as u32);
                }
                Err(_) => {
                    if let Some(r) = self.sasl_seal_swallow(start) {
                        return r;
                    }
                    self.set_event(LdapEvent::InvalidData);
                    return AppLayerResult::err();
                }
            }
        }

        return AppLayerResult::ok();
    }

    fn parse_response(&mut self, flow: *mut Flow, stream_slice: StreamSlice) -> AppLayerResult {
        let input = stream_slice.as_slice();
        if input.is_empty() {
            return AppLayerResult::ok();
        }

        if self.has_sasl_seal {
            return AppLayerResult::ok();
        }

        // a skipped over-cap message consumes the front of every new
        // segment until its declared length is exhausted
        let mut start = input;
        if self.skip_tc > 0 {
            let consumed = self.handle_skip(Direction::ToClient, start.len() as u64);
            start = &start[consumed as usize..];
            if self.skip_tc > 0 {
                // the whole segment fell inside the skipped message
                return AppLayerResult::ok();
            }
        }

        if self.response_gap {
            self.retire_response_frame(flow);
            if !resync_accepts(input, unsafe { LDAP_MAX_MESSAGE_SIZE }) {
                return AppLayerResult::ok();
            }
            self.response_gap = false;
        }

        while !start.is_empty() {
            // cap: as parse_request - skip, raise the event, resume
            if let Some((hdr_len, total)) =
                ldap_oversize_skip(start, unsafe { LDAP_MAX_MESSAGE_SIZE })
            {
                self.sasl_bound = false;
                self.set_skip(Direction::ToClient, total as u64);
                let ev_tx = self.message_too_large_event();
                self.frame_skipped(flow, &stream_slice, start, hdr_len, false, ev_tx);
                let consumed = self.handle_skip(Direction::ToClient, start.len() as u64);
                start = &start[consumed as usize..];
                if self.skip_tc > 0 {
                    return AppLayerResult::ok();
                }
                continue;
            }
            if self.response_frame.is_none() && !(self.sasl_bound && is_sasl_frame(start)) {
                self.response_frame = Frame::new(
                    flow,
                    &stream_slice,
                    start,
                    -1_i64,
                    LdapFrameType::Pdu as u8,
                    None,
                );
                SCLogDebug!("tc: pdu {:?}", self.response_frame);
            }
            match ldap_parse_msg(start, unsafe { LDAP_MAX_MESSAGE_SIZE }) {
                Ok((rem, response)) => {
                    self.sasl_bound = false;
                    // check if STARTTLS was requested
                    if self.request_tls {
                        if let ProtocolOp::ExtendedResponse(response) = &response.protocol_op {
                            if response.result.result_code == ResultCode(0) {
                                SCLogDebug!("LDAP: STARTTLS detected");
                                self.has_starttls = true;
                                // before the client's next bytes, its ClientHello
                                unsafe {
                                    SCAppLayerRequestProtocolTLSUpgrade(flow);
                                }
                            }
                            self.request_tls = false;
                        }
                    }
                    // a successful SASL bind may bring up a signing/sealing
                    // security layer; a multi-stage bind keeps going on
                    // sasl_bind_in_progress, and a failed bind brings up nothing
                    if self.request_sasl {
                        if let ProtocolOp::BindResponse(bind) = &response.protocol_op {
                            match bind.result.result_code {
                                ResultCode(0) => {
                                    SCLogDebug!("LDAP: SASL bind complete");
                                    self.sasl_bound = true;
                                    self.request_sasl = false;
                                }
                                ResultCode(14) => {}
                                _ => {
                                    self.request_sasl = false;
                                }
                            }
                        }
                    }
                    if let Some(tx) = self.find_request(response.message_id) {
                        tx.complete |= tx_is_complete(&response.protocol_op, Direction::ToClient);
                        let tx_id = tx.id();
                        tx.tx_data.0.updated_tc = true;
                        if tx.responses.len() < unsafe { LDAP_MAX_RESPONSES } {
                            tx.responses.push(response.to_static());
                        } else {
                            tx.set_event(LdapEvent::TooManyResponses);
                        }
                        sc_app_layer_parser_trigger_raw_stream_inspection(
                            flow,
                            Direction::ToClient as i32,
                        );
                        let consumed = start.len() - rem.len();
                        self.set_frame_tc(flow, tx_id, consumed as i64);
                    } else if let ProtocolOp::ExtendedResponse(_) = response.protocol_op {
                        // this is an unsolicited notification, which means
                        // there is no request
                        let tx = self.new_tx();
                        if tx.is_none() {
                            return AppLayerResult::err();
                        }
                        let mut tx = tx.unwrap();
                        let tx_id = tx.id();
                        tx.complete = true;
                        tx.responses.push(response.to_static());
                        self.transactions.push_back(tx);
                        sc_app_layer_parser_trigger_raw_stream_inspection(
                            flow,
                            Direction::ToClient as i32,
                        );
                        let consumed = start.len() - rem.len();
                        self.set_frame_tc(flow, tx_id, consumed as i64);
                    } else {
                        let tx = self.new_tx();
                        if tx.is_none() {
                            return AppLayerResult::err();
                        }
                        let mut tx = tx.unwrap();
                        tx.complete = true;
                        let tx_id = tx.id();
                        tx.responses.push(response.to_static());
                        self.transactions.push_back(tx);
                        sc_app_layer_parser_trigger_raw_stream_inspection(
                            flow,
                            Direction::ToClient as i32,
                        );
                        self.set_event(LdapEvent::RequestNotFound);
                        let consumed = start.len() - rem.len();
                        self.set_frame_tc(flow, tx_id, consumed as i64);
                    };
                    start = rem;
                }
                Err(nom::Err::Incomplete(_)) => {
                    self.response_seen = start.len();
                    let consumed = input.len() - start.len();
                    let needed = start.len() + 1;
                    return AppLayerResult::incomplete(consumed as u32, needed as u32);
                }
                Err(_) => {
                    if let Some(r) = self.sasl_seal_swallow(start) {
                        return r;
                    }
                    self.set_event(LdapEvent::InvalidData);
                    return AppLayerResult::err();
                }
            }
        }

        return AppLayerResult::ok();
    }

    fn parse_request_udp(&mut self, flow: *mut Flow, stream_slice: StreamSlice) -> AppLayerResult {
        let input = stream_slice.as_slice();

        let _pdu = Frame::new(
            flow,
            &stream_slice,
            input,
            input.len() as i64,
            LdapFrameType::Pdu as u8,
            None,
        );
        SCLogDebug!("ts: pdu {:?}", self.request_frame);

        match ldap_parse_msg(input, unsafe { LDAP_MAX_MESSAGE_SIZE }) {
            Ok((_, request)) => {
                let tx = self.new_tx();
                if tx.is_none() {
                    return AppLayerResult::err();
                }
                let mut tx = tx.unwrap();
                tx.complete |= tx_is_complete(&request.protocol_op, Direction::ToServer);
                tx.request = Some(request.to_static());
                self.transactions.push_back(tx);
            }
            Err(nom::Err::Incomplete(_)) => {
                self.set_event(LdapEvent::IncompleteData);
                return AppLayerResult::err();
            }
            Err(_) => {
                self.set_event(LdapEvent::InvalidData);
                return AppLayerResult::err();
            }
        }

        return AppLayerResult::ok();
    }

    fn parse_response_udp(&mut self, flow: *mut Flow, stream_slice: StreamSlice) -> AppLayerResult {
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
                    LdapFrameType::Pdu as u8,
                    None,
                );
                SCLogDebug!("tc: pdu {:?}", self.response_frame);
            }
            match ldap_parse_msg(start, unsafe { LDAP_MAX_MESSAGE_SIZE }) {
                Ok((rem, response)) => {
                    if let Some(tx) = self.find_request(response.message_id) {
                        tx.complete |= tx_is_complete(&response.protocol_op, Direction::ToClient);
                        let tx_id = tx.id();
                        if tx.responses.len() < unsafe { LDAP_MAX_RESPONSES } {
                            tx.responses.push(response.to_static());
                        } else {
                            tx.set_event(LdapEvent::TooManyResponses);
                        }
                        let consumed = start.len() - rem.len();
                        self.set_frame_tc(flow, tx_id, consumed as i64);
                    } else if let ProtocolOp::ExtendedResponse(_) = response.protocol_op {
                        // this is an unsolicited notification, which means
                        // there is no request
                        let tx = self.new_tx();
                        if tx.is_none() {
                            return AppLayerResult::err();
                        }
                        let mut tx = tx.unwrap();
                        tx.complete = true;
                        let tx_id = tx.id();
                        tx.responses.push(response.to_static());
                        self.transactions.push_back(tx);
                        let consumed = start.len() - rem.len();
                        self.set_frame_tc(flow, tx_id, consumed as i64);
                    } else {
                        let tx = self.new_tx();
                        if tx.is_none() {
                            return AppLayerResult::err();
                        }
                        let mut tx = tx.unwrap();
                        tx.complete = true;
                        let tx_id = tx.id();
                        tx.responses.push(response.to_static());
                        self.transactions.push_back(tx);
                        self.set_event(LdapEvent::RequestNotFound);
                        let consumed = start.len() - rem.len();
                        self.set_frame_tc(flow, tx_id, consumed as i64);
                    };
                    start = rem;
                }
                Err(nom::Err::Incomplete(_)) => {
                    self.set_event(LdapEvent::IncompleteData);
                    return AppLayerResult::err();
                }
                Err(_) => {
                    self.set_event(LdapEvent::InvalidData);
                    return AppLayerResult::err();
                }
            }
        }

        return AppLayerResult::ok();
    }

    // A gap breaks the message a saved frame belongs to: retire it at the
    // bytes seen before the gap, so a post-resync skip opens its own frame
    // at the right offset instead of reusing a pre-gap one.
    fn retire_request_frame(&mut self, flow: *mut Flow) {
        if let Some(frame) = self.request_frame.take() {
            frame.set_len(flow as *const Flow, self.request_seen as i64);
        }
    }

    fn retire_response_frame(&mut self, flow: *mut Flow) {
        if let Some(frame) = self.response_frame.take() {
            frame.set_len(flow as *const Flow, self.response_seen as i64);
        }
    }

    // A skipped message is not a parsed PDU, so its frame is delimited by
    // its header. One opened by an earlier incomplete call is reused, a
    // whole header gets a new one: the record must not depend on where the
    // sender split the header.
    fn frame_skipped(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, start: &[u8], hdr_len: usize,
        from_client: bool, tx_id: Option<u64>,
    ) {
        let mut frame = if from_client {
            self.request_frame.take()
        } else {
            self.response_frame.take()
        };
        if frame.is_none() {
            frame = Frame::new(
                flow,
                stream_slice,
                start,
                -1_i64,
                LdapFrameType::Pdu as u8,
                None,
            );
        }
        if let Some(frame) = frame {
            frame.set_len(flow as *const Flow, hdr_len as i64);
            if let Some(tx_id) = tx_id {
                frame.set_tx(flow as *const Flow, tx_id);
            }
        }
    }

    fn set_frame_ts(&mut self, flow: *const Flow, tx_id: u64, consumed: i64) {
        if let Some(frame) = &self.request_frame {
            frame.set_len(flow, consumed);
            frame.set_tx(flow, tx_id);
            self.request_frame = None;
        }
    }

    fn set_frame_tc(&mut self, flow: *const Flow, tx_id: u64, consumed: i64) {
        if let Some(frame) = &self.response_frame {
            frame.set_len(flow, consumed);
            frame.set_tx(flow, tx_id);
            self.response_frame = None;
        }
    }

    fn on_request_gap(&mut self, size: u32) {
        if self.skip_ts > 0 {
            // the gap falls inside the skipped message's declared
            // region: consume it from the counter; only a gap reaching
            // past the region needs a resync
            let consumed = self.handle_skip(Direction::ToServer, size as u64);
            if consumed == size as u64 {
                return;
            }
            self.request_gap = true;
            return;
        }
        self.request_gap = true;
    }

    fn on_response_gap(&mut self, size: u32) {
        if self.skip_tc > 0 {
            let consumed = self.handle_skip(Direction::ToClient, size as u64);
            if consumed == size as u64 {
                return;
            }
            self.response_gap = true;
            return;
        }
        self.response_gap = true;
    }
}

fn tx_is_complete(op: &ProtocolOp, dir: Direction) -> bool {
    match dir {
        Direction::ToServer => match op {
            ProtocolOp::UnbindRequest => true,
            ProtocolOp::AbandonRequest(_) => true,
            _ => false,
        },
        Direction::ToClient => match op {
            ProtocolOp::SearchResultDone(_)
            | ProtocolOp::BindResponse(_)
            | ProtocolOp::ModifyResponse(_)
            | ProtocolOp::AddResponse(_)
            | ProtocolOp::DelResponse(_)
            | ProtocolOp::ModDnResponse(_)
            | ProtocolOp::CompareResponse(_)
            | ProtocolOp::ExtendedResponse(_) => true,
            _ => false,
        },
    }
}

fn probe(input: &[u8], direction: Direction, rdir: *mut u8) -> AppProto {
    match ldap_parse_msg(input, unsafe { LDAP_MAX_MESSAGE_SIZE }) {
        Ok((_, ldap_msg)) => {
            if direction == Direction::ToServer && !ldap_is_request(&ldap_msg) {
                unsafe {
                    *rdir = Direction::ToClient.into();
                }
            }
            if direction == Direction::ToClient && !ldap_is_response(&ldap_msg) {
                unsafe {
                    *rdir = Direction::ToServer.into();
                }
            }
            return unsafe { ALPROTO_LDAP };
        }
        Err(nom::Err::Incomplete(_)) => {
            return ALPROTO_UNKNOWN;
        }
        Err(_e) => {
            return ALPROTO_FAILED;
        }
    }
}

unsafe extern "C" fn ldap_probing_parser(
    _flow: *const Flow, direction: u8, input: *const u8, input_len: u32, rdir: *mut u8,
) -> AppProto {
    if input_len > 1 && !input.is_null() {
        let slice = build_slice!(input, input_len as usize);
        return probe(slice, direction.into(), rdir);
    }
    return ALPROTO_UNKNOWN;
}

extern "C" fn ldap_state_new(_orig_state: *mut c_void, _orig_proto: AppProto) -> *mut c_void {
    let state = LdapState::new();
    let boxed = Box::new(state);
    return Box::into_raw(boxed) as *mut c_void;
}

unsafe extern "C" fn ldap_state_free(state: *mut c_void) {
    std::mem::drop(Box::from_raw(state as *mut LdapState));
}

unsafe extern "C" fn ldap_state_tx_free(state: *mut c_void, tx_id: u64) {
    let state = cast_pointer!(state, LdapState);
    state.free_tx(tx_id);
}

unsafe extern "C" fn ldap_parse_request(
    flow: *mut Flow, state: *mut c_void, pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    if stream_slice.is_empty() {
        if SCAppLayerParserStateIssetFlag(pstate, APP_LAYER_PARSER_EOF_TS) > 0 {
            return AppLayerResult::ok();
        } else {
            return AppLayerResult::err();
        }
    }
    let state = cast_pointer!(state, LdapState);

    if stream_slice.is_gap() {
        state.on_request_gap(stream_slice.gap_size());
    } else {
        return state.parse_request(flow, stream_slice);
    }
    AppLayerResult::ok()
}

unsafe extern "C" fn ldap_parse_response(
    flow: *mut Flow, state: *mut c_void, pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    if stream_slice.is_empty() {
        if SCAppLayerParserStateIssetFlag(pstate, APP_LAYER_PARSER_EOF_TC) > 0 {
            return AppLayerResult::ok();
        } else {
            return AppLayerResult::err();
        }
    }
    let state = cast_pointer!(state, LdapState);
    if stream_slice.is_gap() {
        state.on_response_gap(stream_slice.gap_size());
    } else {
        return state.parse_response(flow, stream_slice);
    }
    AppLayerResult::ok()
}

unsafe extern "C" fn ldap_parse_request_udp(
    flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, LdapState);
    state.parse_request_udp(flow, stream_slice)
}

unsafe extern "C" fn ldap_parse_response_udp(
    flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, LdapState);
    state.parse_response_udp(flow, stream_slice)
}

unsafe extern "C" fn ldap_state_get_tx(state: *mut c_void, tx_id: u64) -> *mut c_void {
    let state = cast_pointer!(state, LdapState);
    match state.get_tx(tx_id) {
        Some(tx) => {
            return tx as *const _ as *mut _;
        }
        None => {
            return std::ptr::null_mut();
        }
    }
}

unsafe extern "C" fn ldap_state_get_tx_count(state: *mut c_void) -> u64 {
    let state = cast_pointer!(state, LdapState);
    return state.tx_id;
}

unsafe extern "C" fn ldap_tx_get_alstate_progress(tx: *mut c_void, _direction: u8) -> c_int {
    let tx = cast_pointer!(tx, LdapTransaction);
    if tx.complete {
        return 1;
    }
    return 0;
}

export_tx_data_get!(ldap_get_tx_data, LdapTransaction);
export_state_data_get!(ldap_get_state_data, LdapState);

const PARSER_NAME: &[u8] = b"ldap\0";

#[no_mangle]
pub unsafe extern "C" fn SCRegisterLdapTcpParser() {
    let default_port = CString::new("[389, 3268]").unwrap();
    let parser = RustParser {
        name: PARSER_NAME.as_ptr() as *const c_char,
        default_port: default_port.as_ptr(),
        ipproto: IPPROTO_TCP,
        probe_ts: Some(ldap_probing_parser),
        probe_tc: Some(ldap_probing_parser),
        min_depth: 0,
        max_depth: 16,
        state_new: ldap_state_new,
        state_free: ldap_state_free,
        tx_free: ldap_state_tx_free,
        parse_ts: ldap_parse_request,
        parse_tc: ldap_parse_response,
        get_tx_count: ldap_state_get_tx_count,
        get_tx: ldap_state_get_tx,
        tx_comp_st_ts: 1,
        tx_comp_st_tc: 1,
        tx_get_progress: ldap_tx_get_alstate_progress,
        get_eventinfo: Some(LdapEvent::get_event_info),
        get_eventinfo_byid: Some(LdapEvent::get_event_info_by_id),
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: None,
        get_tx_iterator: Some(applayer::state_get_tx_iterator::<LdapState, LdapTransaction>),
        get_tx_data: ldap_get_tx_data,
        get_state_data: ldap_get_state_data,
        apply_tx_config: None,
        flags: APP_LAYER_PARSER_OPT_ACCEPT_GAPS,
        get_frame_id_by_name: Some(LdapFrameType::ffi_id_from_name),
        get_frame_name_by_id: Some(LdapFrameType::ffi_name_from_id),
        get_state_id_by_name: None,
        get_state_name_by_id: None,
    };

    let ip_proto_str = CString::new("tcp").unwrap();
    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let alproto = applayer_register_protocol_detection(&parser, 1);
        ALPROTO_LDAP = alproto;
        if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
            let _ = AppLayerRegisterParser(&parser, alproto);
        }
        if let Some(val) = conf_get("app-layer.protocols.ldap.max-tx") {
            if let Ok(v) = val.parse::<usize>() {
                if LDAP_MAX_TX == LDAP_MAX_TX_DEFAULT {
                    LDAP_MAX_TX = v;
                }
            } else {
                SCLogError!("Invalid value for ldap.max-tx");
            }
        }
        if let Some(val) = conf_get("app-layer.protocols.ldap.max-message-size") {
            // 0 disables the limit; when unset the default is 1048576
            if let Ok(v) = val.parse::<u64>() {
                LDAP_MAX_MESSAGE_SIZE = if v == 0 {
                    usize::MAX
                } else {
                    v.min(usize::MAX as u64) as usize
                };
            } else {
                SCLogError!("Invalid value for ldap.max-message-size");
            }
        }
        if let Some(val) = conf_get("app-layer.protocols.ldap.max-responses") {
            if let Ok(v) = val.parse::<usize>() {
                LDAP_MAX_RESPONSES = v;
            } else {
                SCLogWarning!("Invalid value for ldap.max-responses");
            }
        }
        SCAppLayerParserRegisterLogger(IPPROTO_TCP, ALPROTO_LDAP);
    } else {
        SCLogDebug!("Protocol detection and parser disabled for LDAP/TCP.");
    }
}

#[no_mangle]
pub unsafe extern "C" fn SCRegisterLdapUdpParser() {
    let default_port = CString::new("[389, 3268]").unwrap();
    let parser = RustParser {
        name: PARSER_NAME.as_ptr() as *const c_char,
        default_port: default_port.as_ptr(),
        ipproto: IPPROTO_UDP,
        probe_ts: Some(ldap_probing_parser),
        probe_tc: Some(ldap_probing_parser),
        min_depth: 0,
        max_depth: 16,
        state_new: ldap_state_new,
        state_free: ldap_state_free,
        tx_free: ldap_state_tx_free,
        parse_ts: ldap_parse_request_udp,
        parse_tc: ldap_parse_response_udp,
        get_tx_count: ldap_state_get_tx_count,
        get_tx: ldap_state_get_tx,
        tx_comp_st_ts: 1,
        tx_comp_st_tc: 1,
        tx_get_progress: ldap_tx_get_alstate_progress,
        get_eventinfo: Some(LdapEvent::get_event_info),
        get_eventinfo_byid: Some(LdapEvent::get_event_info_by_id),
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: None,
        get_tx_iterator: Some(applayer::state_get_tx_iterator::<LdapState, LdapTransaction>),
        get_tx_data: ldap_get_tx_data,
        get_state_data: ldap_get_state_data,
        apply_tx_config: None,
        flags: 0,
        get_frame_id_by_name: Some(LdapFrameType::ffi_id_from_name),
        get_frame_name_by_id: Some(LdapFrameType::ffi_name_from_id),
        get_state_id_by_name: None,
        get_state_name_by_id: None,
    };

    let ip_proto_str = CString::new("udp").unwrap();
    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let alproto = applayer_register_protocol_detection(&parser, 1);
        ALPROTO_LDAP = alproto;
        if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
            let _ = AppLayerRegisterParser(&parser, alproto);
        }
        if let Some(val) = conf_get("app-layer.protocols.ldap.max-tx") {
            if let Ok(v) = val.parse::<usize>() {
                if LDAP_MAX_TX == LDAP_MAX_TX_DEFAULT {
                    LDAP_MAX_TX = v;
                }
            } else {
                SCLogError!("Invalid value for ldap.max-tx");
            }
        }
        if let Some(val) = conf_get("app-layer.protocols.ldap.max-message-size") {
            // 0 disables the limit; when unset the default is 1048576
            if let Ok(v) = val.parse::<u64>() {
                LDAP_MAX_MESSAGE_SIZE = if v == 0 {
                    usize::MAX
                } else {
                    v.min(usize::MAX as u64) as usize
                };
            } else {
                SCLogError!("Invalid value for ldap.max-message-size");
            }
        }
        if let Some(val) = conf_get("app-layer.protocols.ldap.max-responses") {
            if let Ok(v) = val.parse::<usize>() {
                LDAP_MAX_RESPONSES = v;
            } else {
                SCLogWarning!("Invalid value for ldap.max-responses");
            }
        }
        SCAppLayerParserRegisterLogger(IPPROTO_UDP, ALPROTO_LDAP);
    } else {
        SCLogDebug!("Protocol detection and parser disabled for LDAP/UDP.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    #[test]
    fn resync_accepts_parse_or_skip() {
        // a message that parses within the cap resyncs
        assert!(resync_accepts(&bytes("300c020101600702010304008000"), 1024));
        // an over-cap message the skip can consume also resyncs, so a gap
        // followed by one does not stall the flow on the buffer
        assert!(resync_accepts(&bytes("30847fffffff"), 1024));
        // neither a header the skip cannot take nor an incomplete one is a
        // resync: the flow keeps waiting
        assert!(!resync_accepts(&bytes("04847fffffff"), 1024));
        assert!(!resync_accepts(
            &bytes("100c020101600702010304008000"),
            1024
        ));
        assert!(!resync_accepts(&bytes("3084"), 1024));
    }

    #[test]
    fn skip_counter_is_per_direction_and_decrements() {
        let mut st = LdapState::new();
        st.set_skip(Direction::ToServer, 10);
        st.set_skip(Direction::ToClient, 7);
        // consuming more than the skip leaves the remainder
        assert_eq!(st.handle_skip(Direction::ToServer, 4), 4);
        assert_eq!(st.skip_ts, 6);
        // an input larger than the skip consumes only the skip
        assert_eq!(st.handle_skip(Direction::ToServer, 100), 6);
        assert_eq!(st.skip_ts, 0);
        // the other direction is untouched
        assert_eq!(st.handle_skip(Direction::ToClient, 3), 3);
        assert_eq!(st.skip_tc, 4);
        // a zero skip consumes nothing
        st.set_skip(Direction::ToClient, 0);
        assert_eq!(st.handle_skip(Direction::ToClient, 5), 0);
    }

    #[test]
    fn gap_fully_inside_skip_is_absorbed() {
        let mut st = LdapState::new();
        st.set_skip(Direction::ToServer, 100);
        // a gap smaller than the remaining skip is consumed by it: no
        // resync flag is set
        st.on_request_gap(40);
        assert_eq!(st.skip_ts, 60);
        assert!(!st.request_gap);
    }

    #[test]
    fn gap_reaching_past_skip_arms_resync() {
        let mut st = LdapState::new();
        st.set_skip(Direction::ToServer, 30);
        // the gap exceeds the skipped region: the counter drains and the
        // remainder must be resynced
        st.on_request_gap(50);
        assert_eq!(st.skip_ts, 0);
        assert!(st.request_gap);
    }

    #[test]
    fn gap_without_skip_arms_resync() {
        let mut st = LdapState::new();
        st.on_request_gap(10);
        assert!(st.request_gap);
        assert_eq!(st.skip_ts, 0);
    }

    #[test]
    fn oversize_event_carrier_when_no_transaction() {
        let mut st = LdapState::new();
        // no transaction yet: the event needs a carrier so an over-cap
        // message opening the flow still raises it
        st.message_too_large_event();
        assert_eq!(st.transactions.len(), 1);
        assert!(st.transactions[0].complete);
        // that carrier is complete, so a second over-cap message gets its
        // own: the logger does not go back to a completed transaction
        st.message_too_large_event();
        assert_eq!(st.transactions.len(), 2);
        assert!(st.transactions[1].complete);
    }

    #[test]
    fn oversize_event_rides_incomplete_tx() {
        let mut st = LdapState::new();
        let tx = st.new_tx().unwrap();
        st.transactions.push_back(tx);
        // an open transaction carries the event, like invalid_data
        st.message_too_large_event();
        assert_eq!(st.transactions.len(), 1);
    }

    #[test]
    fn oversize_event_at_queue_limit_gets_carrier() {
        let mut st = LdapState::new();
        let limit = unsafe { LDAP_MAX_TX };
        // fill the queue past new_tx()'s insertion limit with open
        // exchanges, and leave a completed one as the tail
        for _ in 0..=limit {
            let tx = st.new_tx().expect("below the limit");
            st.transactions.push_back(tx);
        }
        let tail = st.transactions.back_mut().unwrap();
        tail.complete = true;
        let count = st.transactions.len();
        assert!(count > limit);

        let ev_tx = st.message_too_large_event();

        // no sweep - the open exchanges stay open - and the event rides a
        // fresh carrier the logger can still reach
        assert_eq!(st.transactions.len(), count + 1);
        assert!(!st.transactions[0].complete);
        assert_eq!(ev_tx, st.transactions.back().map(|tx| tx.tx_id));
        assert!(ev_tx != Some(0));
    }

    #[test]
    fn oversize_carrier_does_not_consume_the_exchange_budget() {
        let mut st = LdapState::new();
        let limit = unsafe { LDAP_MAX_TX };
        for _ in 0..limit {
            let tx = st.new_tx().expect("below the limit");
            st.transactions.push_back(tx);
        }
        // a completed tail forces a carrier for the event
        st.transactions.back_mut().unwrap().complete = true;
        st.message_too_large_event().expect("event carrier");
        assert!(st.transactions.back().unwrap().carrier);

        // the carrier does not consume the parsed-exchange budget: the
        // next ordinary exchange is admitted instead of triggering the
        // overflow sweep
        let next = st.new_tx().expect("carrier must not consume the budget");
        assert!(!next.carrier);
        assert!(!st.transactions[0].complete);
    }

    #[test]
    fn oversize_event_after_completed_exchange_gets_carrier() {
        let mut st = LdapState::new();
        let mut tx = st.new_tx().unwrap();
        tx.complete = true;
        st.transactions.push_back(tx);
        // the completed exchange is already logged: an over-cap message
        // that follows must not attach to it, or the anomaly is lost
        st.message_too_large_event();
        assert_eq!(st.transactions.len(), 2);
        assert!(st.transactions[1].complete);
    }

    #[test]
    fn sasl_seal_swallow_requires_sasl_framing() {
        // RFC 4422 4-octet length prefix with normal buffer size (leading 0x00)
        assert!(is_sasl_frame(&bytes("00000020050406ff")));
        assert!(is_sasl_frame(&bytes("00010000")));
        assert!(is_sasl_frame(&bytes("0000")));

        // zero-length, empty, LDAP SEQUENCE headers (0x30), and other non-SASL
        // bytes must not be swallowed
        assert!(!is_sasl_frame(&[]));
        assert!(!is_sasl_frame(&bytes("00000000")));
        assert!(!is_sasl_frame(&bytes("3005020102ff00")));
        assert!(!is_sasl_frame(&bytes("308002010242000000")));
        assert!(!is_sasl_frame(&bytes("ffffffff")));

        let mut st = LdapState::new();
        st.sasl_bound = true;
        assert!(st.sasl_seal_swallow(&bytes("3005020102ff00")).is_none());
        assert!(!st.has_sasl_seal);
        assert!(st.sasl_bound);

        assert!(st.sasl_seal_swallow(&bytes("00000020050406ff")).is_some());
        assert!(st.has_sasl_seal);
        assert!(!st.sasl_bound);
    }
}
