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

//! SOCKS5 proxy protocol parser.

use super::parser::{
    self, parse_auth_request, parse_auth_response, parse_connect_command_request,
    parse_connect_command_response, parse_connect_request, parse_connect_response,
    parse_unsupported_command_request, SocksAuthRequest, SocksConnectCommandRequest, SocksTarget,
};
use crate::applayer::{self, *};
use crate::conf::conf_get;
use crate::core::*;
use crate::direction::Direction;
use crate::flow::Flow;
use crate::frames::*;
use nom7::error::{make_error, ErrorKind};
use nom7::{Err as NomErr, IResult, Needed};
use std::collections::VecDeque;
use std::ffi::CString;
use std::os::raw::{c_char, c_int, c_void};
use suricata_sys::sys::{
    AppLayerParserState, AppProto, SCAppLayerParserConfParserEnabled,
    SCAppLayerParserRegisterLogger, SCAppLayerProtoDetectConfProtoDetectionEnabled,
    SCAppLayerRequestProtocolChange,
};

static SOCKS_MAX_TX_DEFAULT: usize = 256;
static mut SOCKS_MAX_TX: usize = SOCKS_MAX_TX_DEFAULT;

pub(super) static mut ALPROTO_SOCKS: AppProto = ALPROTO_UNKNOWN;

#[derive(AppLayerEvent)]
enum SocksEvent {
    TooManyTransactions,
    /// a message that does not decode in the state the flow is in
    InvalidData,
    /// a reply with no request of its own waiting for it
    RequestNotFound,
    /// a method or command that is selected but not implemented
    UnsupportedMethod,
}

#[derive(AppLayerFrameType)]
pub enum SocksFrameType {
    /// One frame per SOCKS request message.
    Pdu,
    /// Domain name of a CONNECT to an address type 3 target.
    ConnectDomain,
}

/// Method selection, the message pair a SOCKS5 session starts with.
pub struct SocksTransactionAuthMethods {
    pub request_methods: Vec<u8>,
    pub response_method: Option<u8>,
}

/// Username/password subnegotiation (RFC 1929).
pub struct SocksTransactionAuth {
    pub subver: u8,
    pub user: Vec<u8>,
    pub pass: Vec<u8>,
    pub response: Option<u8>,
}

/// Tunnel establishment to a target.
pub struct SocksTransactionConnect {
    pub domain: Option<Vec<u8>>,
    pub ipv4: Option<Vec<u8>>,
    pub ipv6: Option<Vec<u8>>,
    pub port: u16,
    pub response: Option<u8>,
}

pub struct SocksTransaction {
    tx_id: u64,
    tx_data: AppLayerTxData,
    complete: bool,
    pub connect: Option<SocksTransactionConnect>,
    pub auth_userpass: Option<SocksTransactionAuth>,
    pub auth_methods: Option<SocksTransactionAuthMethods>,
}

impl SocksTransaction {
    fn new() -> Self {
        Self {
            tx_id: 0,
            tx_data: AppLayerTxData::new(),
            complete: false,
            connect: None,
            auth_userpass: None,
            auth_methods: None,
        }
    }
}

impl Transaction for SocksTransaction {
    fn id(&self) -> u64 {
        self.tx_id
    }
}

/// Where the client is in the handshake. Requests are told apart by their own
/// bytes, not by the last reply, so a client may pipeline them.
#[derive(Debug, Default, PartialEq, Eq)]
enum SocksRequestState {
    /// the method selection a SOCKS5 session opens with
    #[default]
    Greeting,
    /// subnegotiation and CONNECT requests
    Handshake,
    /// CONNECT sent, what follows is tunnel payload
    Tunnel,
    /// a method or message this parser does not follow
    Stopped,
}

/// A request message, as the state machine consumes it.
enum RequestPdu<'a> {
    MethodSelection(Vec<u8>),
    UsernamePassword(SocksAuthRequest<'a>),
    Connect(SocksConnectCommandRequest<'a>),
    /// BIND or UDP_ASSOCIATE: valid SOCKS5 that is not implemented
    Unsupported,
}

/// A reply message: what the server settled on.
enum ResponsePdu {
    MethodSelection(u8),
    UsernamePassword(u8),
    Connect(u8),
}

#[derive(Default)]
pub struct SocksState {
    state_data: AppLayerStateData,
    tx_id: u64,
    transactions: VecDeque<SocksTransaction>,
    request_gap: bool,
    response_gap: bool,
    req_state: SocksRequestState,
    /// whether this flow was picked up mid-stream
    midstream: bool,
    /// method the server settled on, once its reply was seen
    chosen_method: Option<u8>,
    /// Target port of the last CONNECT, used as detection port for the tunnel.
    connect_port: Option<u16>,
    /// an RFC 1929 subnegotiation was seen; the protocol has one per handshake
    subneg_seen: bool,
    /// a request message is buffered but not complete yet, so a reply that
    /// comes in the meantime belongs to it
    req_incomplete: bool,
    /// a CONNECT was answered and the tunnel still has to be handed over
    change_pending: bool,
    pdu_frame: Option<Frame>,
}

/// `Some(true)` is a complete following PDU, `Some(false)` an incomplete one.
fn following_pdu_state(input: &[u8]) -> Option<bool> {
    match input.first() {
        Some(1) => match parse_auth_request(input) {
            Ok(_) => Some(true),
            Err(NomErr::Incomplete(_)) => Some(false),
            Err(_) => None,
        },
        Some(5) => match parse_connect_command_request(input) {
            Ok(_) => Some(true),
            Err(NomErr::Incomplete(_)) => Some(false),
            Err(_) => match parse_unsupported_command_request(input) {
                Ok(_) => Some(true),
                Err(NomErr::Incomplete(_)) => Some(false),
                Err(_) => None,
            },
        },
        _ => None,
    }
}

impl State<SocksTransaction> for SocksState {
    fn get_transaction_count(&self) -> usize {
        self.transactions.len()
    }

    fn get_transaction_by_index(&self, index: usize) -> Option<&SocksTransaction> {
        self.transactions.get(index)
    }
}

impl SocksState {
    pub fn new() -> Self {
        Self::default()
    }

    fn free_tx(&mut self, tx_id: u64) {
        if let Some(index) = self
            .transactions
            .iter()
            .position(|tx| tx.tx_id == tx_id + 1)
        {
            self.transactions.remove(index);
        }
    }

    pub fn get_tx(&mut self, tx_id: u64) -> Option<&SocksTransaction> {
        self.transactions.iter().find(|tx| tx.tx_id == tx_id + 1)
    }

    /// A new transaction, or None if too many are still live, in which case
    /// the live ones are closed with an event and parsing stops for the flow.
    /// The handshake has at most three transactions (greeting, subnegotiation,
    /// CONNECT), so only limits 1 and 2 can bind.
    fn new_tx(&mut self) -> Option<SocksTransaction> {
        // "max-tx" is about live transactions, as for the other protocols: a
        // handshake completes one before it opens the next
        let live = self.transactions.iter().filter(|tx| !tx.complete).count();
        if live >= unsafe { SOCKS_MAX_TX } {
            for tx in &mut self.transactions {
                if !tx.complete {
                    tx.tx_data.set_event(SocksEvent::TooManyTransactions as u8);
                    tx.tx_data.0.updated_ts = true;
                    tx.tx_data.0.updated_tc = true;
                    tx.complete = true;
                }
            }
            self.stop();
            return None;
        }
        self.tx_id += 1;
        let mut tx = SocksTransaction::new();
        tx.tx_id = self.tx_id;
        Some(tx)
    }

    /// Stop following SOCKS and close every admitted transaction. A terminal
    /// handshake cannot be answered by later replies, so no transaction may
    /// remain pending forever. This only changes lifecycle progress; it does
    /// not invent response data or events for transactions that got no reply.
    fn stop(&mut self) {
        for tx in &mut self.transactions {
            tx.complete = true;
        }
        self.req_state = SocksRequestState::Stopped;
    }

    /// Hand the stream over to whatever the tunnel carries, probing with the
    /// CONNECT target port.
    fn request_tunnel_change(&mut self, flow: *mut Flow) {
        let dp = self.connect_port.unwrap_or(0);
        if !unsafe { SCAppLayerRequestProtocolChange(flow, dp, ALPROTO_UNKNOWN) } {
            // the change cannot be requested on this flow, so nothing will take
            // the stream over
            self.stop();
        }
    }

    /// Fire the deferred protocol change, returning whether it fired.
    fn take_pending_change(&mut self, flow: *mut Flow) -> bool {
        if self.change_pending {
            self.change_pending = false;
            self.request_tunnel_change(flow);
            return true;
        }
        false
    }

    /// Raise an event on the most recent transaction, as the other Rust
    /// parsers do. With none at all, the message that starts a conversation
    /// the parser never saw open (a server speaking first, an unsupported
    /// command as the first PDU) still needs to leave a trace: the event goes
    /// on a completed carrier transaction, as LDAP does for its reply with
    /// no request.
    fn set_event(&mut self, e: SocksEvent) {
        self.set_event_carrier(e, &[]);
    }

    /// set_event with the reply bytes that triggered it, for the case that
    /// opens a carrier: a two-byte method selection reply is all of the
    /// conversation there is, and logging it gives the record content the
    /// way LDAP's carrier logs the reply it carries.
    fn set_event_carrier(&mut self, e: SocksEvent, reply: &[u8]) {
        if let Some(tx) = self.transactions.back_mut().filter(|tx| !tx.complete) {
            tx.tx_data.set_event(e as u8);
            tx.tx_data.0.updated_ts = true;
            tx.tx_data.0.updated_tc = true;
            return;
        }
        let Some(mut tx) = self.new_tx() else {
            return;
        };
        if reply.len() == 2 {
            if let Ok((_, method)) = parse_connect_response(reply) {
                tx.auth_methods = Some(SocksTransactionAuthMethods {
                    request_methods: Vec::new(),
                    response_method: Some(method),
                });
            }
        }
        tx.complete = true;
        tx.tx_data.set_event(e as u8);
        tx.tx_data.0.updated_ts = true;
        tx.tx_data.0.updated_tc = true;
        self.transactions.push_back(tx);
    }

    /// The transaction a reply belongs to: the oldest one still open.
    fn find_request(&mut self) -> Option<&mut SocksTransaction> {
        self.transactions.iter_mut().find(|tx| !tx.complete)
    }

    fn parse_request_pdu<'a>(&self, input: &'a [u8]) -> IResult<&'a [u8], RequestPdu<'a>> {
        match self.req_state {
            SocksRequestState::Greeting => {
                // A complete CONNECT is also a valid midstream pickup.
                if let Ok((rem, connect)) = parse_connect_command_request(input) {
                    return Ok((rem, RequestPdu::Connect(connect)));
                }
                // A normal connection starts with a greeting. Only a flow
                // picked up mid-stream may start with another request form.
                if !self.midstream {
                    return parse_connect_request(input)
                        .map(|(rem, methods)| (rem, RequestPdu::MethodSelection(methods)));
                }
                // Otherwise, prefer a complete greeting when the following
                // bytes can start another request; method bytes must not
                // become an address type in a pipelined greeting.
                if let Some(&n) = input.get(1) {
                    let greeting_len = n as usize + 2;
                    if input.len() >= greeting_len {
                        if let Ok((rem, methods)) = parse_connect_request(input) {
                            if rem.is_empty() {
                                return Ok((rem, RequestPdu::MethodSelection(methods)));
                            }
                            let following = following_pdu_state(rem);
                            if following == Some(true) {
                                return Ok((rem, RequestPdu::MethodSelection(methods)));
                            }
                            if let Ok((unsupported_rem, _)) =
                                parse_unsupported_command_request(input)
                            {
                                if unsupported_rem.is_empty() || following != Some(false) {
                                    return Ok((&input[2..], RequestPdu::Unsupported));
                                }
                            }
                            if following == Some(false) {
                                return Ok((rem, RequestPdu::MethodSelection(methods)));
                            }
                        }
                    } else {
                        return Err(NomErr::Incomplete(Needed::new(greeting_len - input.len())));
                    }
                }
                if parse_unsupported_command_request(input).is_ok() {
                    return Ok((&input[2..], RequestPdu::Unsupported));
                }
                parse_connect_request(input)
                    .map(|(rem, methods)| (rem, RequestPdu::MethodSelection(methods)))
            }
            // an RFC 1929 message starts with subnegotiation version 1, a
            // SOCKS5 request with protocol version 5
            SocksRequestState::Handshake => match input.first() {
                Some(1) if !matches!(self.chosen_method, Some(m) if m != 2) => {
                    parse_auth_request(input)
                        .map(|(rem, auth)| (rem, RequestPdu::UsernamePassword(auth)))
                }
                Some(5) => match parse_connect_command_request(input) {
                    Ok((rem, connect)) => Ok((rem, RequestPdu::Connect(connect))),
                    // a CONNECT cut off by a segment boundary needs more data,
                    // it is not a command this parser does not know
                    Err(e @ NomErr::Incomplete(_)) => Err(e),
                    Err(_) => parse_unsupported_command_request(input)
                        .map(|(rem, _cmd)| (rem, RequestPdu::Unsupported)),
                },
                _ => Err(NomErr::Error(make_error(input, ErrorKind::Verify))),
            },
            SocksRequestState::Tunnel | SocksRequestState::Stopped => {
                Err(NomErr::Error(make_error(input, ErrorKind::Verify)))
            }
        }
    }

    /// The reply parser follows the oldest request still waiting for one, as
    /// the replies come in the order the requests were sent.
    fn parse_response_pdu<'a>(&self, input: &'a [u8]) -> IResult<&'a [u8], ResponsePdu> {
        let Some(tx) = self.transactions.iter().find(|tx| !tx.complete) else {
            // no request pending that a reply could belong to
            return Err(NomErr::Error(make_error(input, ErrorKind::Verify)));
        };
        if tx.auth_methods.is_some() {
            parse_connect_response(input)
                .map(|(rem, method)| (rem, ResponsePdu::MethodSelection(method)))
        } else if tx.auth_userpass.is_some() {
            parse_auth_response(input)
                .map(|(rem, status)| (rem, ResponsePdu::UsernamePassword(status)))
        } else {
            parse_connect_command_response(input)
                .map(|(rem, status)| (rem, ResponsePdu::Connect(status)))
        }
    }

    /// Store a request message as a transaction. Every request message is a
    /// transaction of its own, as each is answered by the server.
    fn apply_request_pdu(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, pdu: RequestPdu,
    ) -> Option<u64> {
        if matches!(pdu, RequestPdu::Unsupported) {
            // valid SOCKS5 that is not implemented: no record, and not an
            // error either, but nothing after it can be framed
            self.set_event(SocksEvent::UnsupportedMethod);
            self.stop();
            return None;
        }
        let mut tx = self.new_tx()?;
        match pdu {
            RequestPdu::MethodSelection(request_methods) => {
                tx.auth_methods = Some(SocksTransactionAuthMethods {
                    request_methods,
                    response_method: None,
                });
                self.req_state = SocksRequestState::Handshake;
            }
            RequestPdu::UsernamePassword(auth) => {
                self.subneg_seen = true;
                tx.auth_userpass = Some(SocksTransactionAuth {
                    subver: auth.subver,
                    user: auth.user.to_vec(),
                    pass: auth.pass.to_vec(),
                    response: None,
                });
            }
            RequestPdu::Connect(connect) => {
                let (domain, ipv4, ipv6) = match &connect.target {
                    SocksTarget::Domain(domain) => {
                        // a frame of its own, so the name can be matched alone
                        let _ = Frame::new(
                            flow,
                            stream_slice,
                            domain,
                            domain.len() as i64,
                            SocksFrameType::ConnectDomain as u8,
                            Some(tx.tx_id - 1),
                        );
                        (Some(domain.to_vec()), None, None)
                    }
                    SocksTarget::Ipv4(addr) => (None, Some(addr.to_vec()), None),
                    SocksTarget::Ipv6(addr) => (None, None, Some(addr.to_vec())),
                };
                tx.connect = Some(SocksTransactionConnect {
                    domain,
                    ipv4,
                    ipv6,
                    port: connect.port,
                    response: None,
                });
                self.connect_port = Some(connect.port);
                self.req_state = SocksRequestState::Tunnel;
            }
            RequestPdu::Unsupported => return None,
        }
        let frame_tx_id = tx.tx_id - 1;
        self.transactions.push_back(tx);
        Some(frame_tx_id)
    }

    /// Apply a reply to the transaction it belongs to.
    ///
    /// Returns true if the tunnel is now established.
    fn apply_response_pdu(&mut self, pdu: ResponsePdu) -> bool {
        match pdu {
            ResponsePdu::MethodSelection(status) => {
                // Only username/password subnegotiation follows a method
                // selection. Anything else (GSSAPI, no acceptable methods) is
                // not followed, and guessing at the next message would log
                // garbage. RFC 1928 puts 0x80-0xFE in the private range, where a
                // vendor can carry anything, so those are not followed either.
                let terminal = !matches!(status, 0 | 2);
                if terminal {
                    // Raise while the greeting is still open: completing it
                    // first would make set_event allocate an empty carrier.
                    self.set_event(SocksEvent::UnsupportedMethod);
                }
                if let Some(tx) = self.find_request() {
                    tx.tx_data.0.updated_tc = true;
                    tx.complete = true;
                    if let Some(auth_methods) = &mut tx.auth_methods {
                        auth_methods.response_method = Some(status);
                    }
                }
                if terminal {
                    self.stop();
                }
                self.chosen_method = Some(status);
                false
            }
            ResponsePdu::UsernamePassword(status) => {
                if let Some(tx) = self.find_request() {
                    tx.tx_data.0.updated_tc = true;
                    tx.complete = true;
                    if let Some(auth) = &mut tx.auth_userpass {
                        auth.response = Some(status);
                    }
                }
                // RFC 1929 requires the server to close after a nonzero status.
                if status != 0 {
                    self.stop();
                }
                false
            }
            ResponsePdu::Connect(status) => {
                if let Some(tx) = self.find_request() {
                    tx.tx_data.0.updated_tc = true;
                    tx.complete = true;
                    if let Some(connect) = &mut tx.connect {
                        connect.response = Some(status);
                    }
                }
                if status != 0 {
                    self.stop();
                }
                status == 0
            }
        }
    }

    fn parse_request(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, input: &[u8],
    ) -> AppLayerResult {
        if input.is_empty() {
            return AppLayerResult::ok();
        }
        self.midstream = stream_slice.flags() & STREAM_MIDSTREAM != 0;
        let _ = self.take_pending_change(flow);

        if self.req_state == SocksRequestState::Stopped {
            // a method that is not followed, or too many live transactions
            return AppLayerResult::ok();
        }
        if self.req_state == SocksRequestState::Tunnel {
            // tunnel payload, not SOCKS anymore; keep it unconsumed until the
            // CONNECT reply hands the stream over, so detection sees it from
            // the first byte, and inspect it raw in the meantime
            if !flow.is_null() {
                sc_app_layer_parser_trigger_raw_stream_inspection(flow, Direction::ToServer as i32);
            }
            return AppLayerResult::incomplete(0, input.len() as u32);
        }
        if self.request_gap {
            if parser::probe(input).is_err() {
                // not at a message boundary, try again with more data
                return AppLayerResult::ok();
            }
            self.request_gap = false;
        }

        SCLogDebug!("> SOCKS request of {} bytes", input.len());

        let mut start = input;
        while !start.is_empty() {
            if self.req_state == SocksRequestState::Handshake
                && self.subneg_seen
                && start.first() == Some(&1)
            {
                // RFC 1929 has one subnegotiation per handshake, so a further
                // `01 ...` block is not SOCKS:
                // stop where the protocol ends instead of parsing, erroring or
                // buffering the rest
                self.stop();
                break;
            }
            let auth_result = if start.first() == Some(&1) {
                Some(parse_auth_request(start))
            } else {
                None
            };
            let defer_auth_frame = matches!(&auth_result, Some(Err(NomErr::Incomplete(_))));
            if self.pdu_frame.is_none() && !defer_auth_frame {
                let frame_len = match auth_result {
                    Some(Ok((_, auth))) => auth.user.len() as i64 + 3,
                    _ => -1,
                };
                self.pdu_frame = Frame::new(
                    flow,
                    stream_slice,
                    start,
                    frame_len,
                    SocksFrameType::Pdu as u8,
                    None,
                );
            }
            let (rem, pdu) = match self.parse_request_pdu(start) {
                Ok(ok) => ok,
                Err(NomErr::Incomplete(_)) => {
                    let consumed = (input.len() - start.len()) as u32;
                    let needed = (start.len() + 1) as u32;
                    self.req_incomplete = true;
                    return AppLayerResult::incomplete(consumed, needed);
                }
                Err(_) => {
                    // not a message this state can hold: stop the flow and
                    // leave the rest to the tunnel, as a parser error would
                    // disarm the parser for a flow carrying real traffic
                    self.pdu_frame = None;
                    self.set_event(SocksEvent::InvalidData);
                    self.stop();
                    return AppLayerResult::ok();
                }
            };
            let frame_len = match &pdu {
                // Keep the RFC 1929 password out of frame payloads while
                // retaining the header and username for frame rules.
                RequestPdu::UsernamePassword(auth) => auth.user.len() + 3,
                _ => start.len() - rem.len(),
            };
            if let Some(frame) = &self.pdu_frame {
                frame.set_len(flow, frame_len as i64);
            }
            self.req_incomplete = false;
            let frame_tx_id = self.apply_request_pdu(flow, stream_slice, pdu);
            if let (Some(frame), Some(tx_id)) = (&self.pdu_frame, frame_tx_id) {
                frame.set_tx(flow, tx_id);
            }
            self.pdu_frame = None;
            if self.req_state == SocksRequestState::Stopped {
                break;
            }
            if self.req_state == SocksRequestState::Tunnel {
                // from here the stream carries tunnel payload: inspect it raw,
                // in case no protocol is found after the CONNECT
                if !flow.is_null() {
                    sc_app_layer_parser_trigger_raw_stream_inspection(
                        flow,
                        Direction::ToServer as i32,
                    );
                }
                if !rem.is_empty() {
                    // leave the payload for the protocol that takes over
                    let consumed = (input.len() - rem.len()) as u32;
                    return AppLayerResult::incomplete(consumed, rem.len() as u32);
                }
                break;
            }
            start = rem;
        }

        AppLayerResult::ok()
    }

    fn parse_response(&mut self, flow: *mut Flow, input: &[u8]) -> AppLayerResult {
        if input.is_empty() {
            return AppLayerResult::ok();
        }
        let fired = self.take_pending_change(flow);

        if self.req_state == SocksRequestState::Stopped {
            return AppLayerResult::ok();
        }

        if fired && self.req_state == SocksRequestState::Tunnel {
            // the change deferred by a grant sharing its segment with tunnel
            // data just went out: leave this call's bytes unconsumed so the
            // protocol that takes over sees them from the first byte, as the
            // to-server path does, and inspect them raw in the meantime
            if !flow.is_null() {
                sc_app_layer_parser_trigger_raw_stream_inspection(flow, Direction::ToClient as i32);
            }
            return AppLayerResult::incomplete(0, input.len() as u32);
        }

        if self.response_gap {
            if parser::probe(input).is_err() {
                // not at a message boundary, try again with more data
                return AppLayerResult::ok();
            }
            self.response_gap = false;
        }

        SCLogDebug!("< SOCKS reply of {} bytes", input.len());

        let mut start = input;
        while !start.is_empty() {
            if self.transactions.iter().all(|tx| tx.complete) {
                if self.req_incomplete {
                    // the request this reply belongs to is still buffered: keep
                    // the reply, but do not rewind what this call already
                    // applied, or those bytes would be matched against the
                    // wrong transaction on the next call
                    let consumed = (input.len() - start.len()) as u32;
                    return AppLayerResult::incomplete(consumed, (input.len() + 1) as u32);
                }
                if self.req_state != SocksRequestState::Tunnel {
                    // Raise once: later chunks must not create more carriers.
                    self.set_event_carrier(SocksEvent::RequestNotFound, start);
                    self.stop();
                }
                // no request waits for a reply: tunnel payload, not SOCKS
                return AppLayerResult::ok();
            }
            let (rem, pdu) = match self.parse_response_pdu(start) {
                Ok(ok) => ok,
                Err(NomErr::Incomplete(_)) => {
                    let consumed = (input.len() - start.len()) as u32;
                    let needed = (start.len() + 1) as u32;
                    return AppLayerResult::incomplete(consumed, needed);
                }
                Err(_) => {
                    // not a reply this flow is waiting for; stop rather than
                    // error on every remaining segment
                    self.set_event(SocksEvent::InvalidData);
                    self.stop();
                    return AppLayerResult::ok();
                }
            };
            let tunnel = self.apply_response_pdu(pdu);
            if self.req_state == SocksRequestState::Stopped {
                return AppLayerResult::ok();
            }
            if tunnel {
                if !flow.is_null() {
                    sc_app_layer_parser_trigger_raw_stream_inspection(
                        flow,
                        Direction::ToClient as i32,
                    );
                }
                if rem.is_empty() {
                    self.request_tunnel_change(flow);
                    return AppLayerResult::ok();
                }
                // The reply shares its buffer with tunnel data. Defer the
                // change until the next call so the CONNECT transaction is
                // logged; that call leaves these bytes for the takeover parser.
                self.change_pending = true;
                // leave what follows the reply for the protocol that takes
                // over, as the HTTP upgrades do. The count is what is there,
                // not one more, so any further packet of this stream, a bare
                // ACK or FIN included, delivers it.
                let consumed = (input.len() - rem.len()) as u32;
                return AppLayerResult::incomplete(consumed, rem.len() as u32);
            }
            start = rem;
        }

        AppLayerResult::ok()
    }

    fn on_request_gap(&mut self, _size: u32) {
        self.request_gap = true;
    }

    fn on_response_gap(&mut self, _size: u32) {
        self.response_gap = true;
    }
}

// C exports.

/// C entry point for a probing parser.
unsafe extern "C" fn socks_probing_parser(
    _flow: *const Flow, _direction: u8, input: *const u8, input_len: u32, _rdir: *mut u8,
) -> AppProto {
    if !input.is_null() && input_len > 1 {
        let slice = build_slice!(input, input_len as usize);
        if parser::probe(slice).is_ok() {
            return ALPROTO_SOCKS;
        }
    }
    ALPROTO_UNKNOWN
}

extern "C" fn socks_state_new(_orig_state: *mut c_void, _orig_proto: AppProto) -> *mut c_void {
    let state = SocksState::new();
    Box::into_raw(Box::new(state)) as *mut c_void
}

unsafe extern "C" fn socks_state_free(state: *mut c_void) {
    drop(Box::from_raw(state as *mut SocksState));
}

unsafe extern "C" fn socks_tx_free(state: *mut c_void, tx_id: u64) {
    let state = cast_pointer!(state, SocksState);
    state.free_tx(tx_id);
}

unsafe extern "C" fn socks_parse_request(
    flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, SocksState);

    if stream_slice.is_gap() {
        state.on_request_gap(stream_slice.gap_size());
        AppLayerResult::ok()
    } else {
        let buf = stream_slice.as_slice();
        state.parse_request(flow, &stream_slice, buf)
    }
}

unsafe extern "C" fn socks_parse_response(
    flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, SocksState);

    if stream_slice.is_gap() {
        state.on_response_gap(stream_slice.gap_size());
        AppLayerResult::ok()
    } else {
        let buf = stream_slice.as_slice();
        state.parse_response(flow, buf)
    }
}

unsafe extern "C" fn socks_get_tx(state: *mut c_void, tx_id: u64) -> *mut c_void {
    let state = cast_pointer!(state, SocksState);
    match state.get_tx(tx_id) {
        Some(tx) => tx as *const _ as *mut _,
        None => std::ptr::null_mut(),
    }
}

unsafe extern "C" fn socks_get_tx_maxid(state: *mut c_void) -> u64 {
    let state = cast_pointer!(state, SocksState);
    state.tx_id
}

unsafe extern "C" fn socks_get_tx_progress(tx: *mut c_void, _direction: u8) -> c_int {
    let tx = cast_pointer!(tx, SocksTransaction);
    tx.complete as c_int
}

export_tx_data_get!(socks_get_tx_data, SocksTransaction);
export_state_data_get!(socks_get_state_data, SocksState);

/// Parser name as a C string.
const PARSER_NAME: &[u8] = b"socks\0";

#[no_mangle]
pub unsafe extern "C" fn SCRegisterSocksParser() {
    let default_port = CString::new("[1080]").unwrap();
    let parser = RustParser {
        name: PARSER_NAME.as_ptr() as *const c_char,
        default_port: default_port.as_ptr(),
        ipproto: IPPROTO_TCP,
        probe_ts: Some(socks_probing_parser),
        probe_tc: Some(socks_probing_parser),
        min_depth: 0,
        max_depth: 16,
        state_new: socks_state_new,
        state_free: socks_state_free,
        tx_free: socks_tx_free,
        parse_ts: socks_parse_request,
        parse_tc: socks_parse_response,
        get_tx_count: socks_get_tx_maxid,
        get_tx: socks_get_tx,
        tx_comp_st_ts: 1,
        tx_comp_st_tc: 1,
        tx_get_progress: socks_get_tx_progress,
        get_eventinfo: Some(SocksEvent::get_event_info),
        get_eventinfo_byid: Some(SocksEvent::get_event_info_by_id),
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: None,
        get_tx_iterator: Some(applayer::state_get_tx_iterator::<SocksState, SocksTransaction>),
        get_tx_data: socks_get_tx_data,
        get_state_data: socks_get_state_data,
        apply_tx_config: None,
        flags: APP_LAYER_PARSER_OPT_ACCEPT_GAPS,
        get_frame_id_by_name: Some(SocksFrameType::ffi_id_from_name),
        get_frame_name_by_id: Some(SocksFrameType::ffi_name_from_id),
        get_state_id_by_name: None,
        get_state_name_by_id: None,
    };

    let ip_proto_str = CString::new("tcp").unwrap();

    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let alproto = applayer_register_protocol_detection(&parser, 1);
        ALPROTO_SOCKS = alproto;
        if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
            let _ = AppLayerRegisterParser(&parser, alproto);
        }
        if let Some(val) = conf_get("app-layer.protocols.socks.max-tx") {
            if let Ok(v) = val.parse::<usize>() {
                // 0 would allow no live transaction at all, so it means no limit
                SOCKS_MAX_TX = if v == 0 { usize::MAX } else { v };
            } else {
                SCLogError!("Invalid value for socks.max-tx");
            }
        }
        SCAppLayerParserRegisterLogger(IPPROTO_TCP, ALPROTO_SOCKS);
        SCLogDebug!("Rust socks parser registered.");
    } else {
        SCLogDebug!("Protocol detector and parser disabled for SOCKS.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connect_input() -> Vec<u8> {
        vec![5, 1, 0, 1, 127, 0, 0, 1, 0, 80]
    }

    #[test]
    fn greeting_precedes_pipelined_connect() {
        let mut input = vec![5, 2, 0, 1];
        input.extend_from_slice(&connect_input());
        let state = SocksState::new();
        let (rem, pdu) = state.parse_request_pdu(&input).unwrap();
        assert!(matches!(
            pdu,
            RequestPdu::MethodSelection(ref methods) if methods == &vec![0, 1]
        ));
        assert!(rem.starts_with(&connect_input()));
    }

    #[test]
    fn greeting_precedes_pipelined_auth() {
        let mut input = vec![5, 3, 0, 1, 2];
        input.extend_from_slice(&[1, 2, b'j', b'o', 6, b's', b'3', b'c', b'r', b'e', b't']);
        let state = SocksState::new();
        let (rem, pdu) = state.parse_request_pdu(&input).unwrap();
        assert!(matches!(
            pdu,
            RequestPdu::MethodSelection(ref methods) if methods == &vec![0, 1, 2]
        ));
        assert_eq!(rem.first(), Some(&1));
    }

    #[test]
    fn midstream_bind_is_not_a_greeting() {
        let input = [5, 2, 0, 1, 10, 0, 0, 2, 0, 53];
        let mut state = SocksState::new();
        state.midstream = true;
        let (_, pdu) = state.parse_request_pdu(&input).unwrap();
        assert!(matches!(pdu, RequestPdu::Unsupported));
    }

    #[test]
    fn midstream_bind_domain_is_not_a_greeting() {
        let input = [5, 2, 0, 3, 1, b'a', 0, 80];
        let mut state = SocksState::new();
        state.midstream = true;
        let (_, pdu) = state.parse_request_pdu(&input).unwrap();
        assert!(matches!(pdu, RequestPdu::Unsupported));
    }

    #[test]
    fn greeting_waits_for_pipelined_auth() {
        let input = [5, 3, 0, 1, 2, 1, 2];
        let state = SocksState::new();
        let (rem, pdu) = state.parse_request_pdu(&input).unwrap();
        assert!(matches!(
            pdu,
            RequestPdu::MethodSelection(ref methods) if methods == &vec![0, 1, 2]
        ));
        assert_eq!(rem, &[1, 2]);
    }

    #[test]
    fn normal_greeting_survives_every_split() {
        let connect = vec![5u8, 1, 0, 1, 10, 0, 0, 7, 0, 80];
        let auth = vec![1u8, 2, b'j', b'o', 6, b's', b'3', b'c', b'r', b'e', b't'];
        for (greeting, next) in [
            (vec![5u8, 2, 0, 1], connect.clone()),
            (vec![5, 3, 0, 1, 2], connect.clone()),
            (vec![5, 3, 0, 1, 2], auth.clone()),
            (vec![5, 2, 0, 2], auth.clone()),
            (vec![5, 2, 0, 3], auth),
        ] {
            let mut input = greeting.clone();
            input.extend_from_slice(&next);
            for end in greeting.len()..=input.len() {
                let state = SocksState::new();
                assert!(
                    matches!(
                        state.parse_request_pdu(&input[..end]),
                        Ok((_, RequestPdu::MethodSelection(ref methods))) if methods == &greeting[2..]
                    ),
                    "greeting lost at first-chunk length {end}"
                );
            }
        }
    }

    #[test]
    fn completed_tail_gets_a_new_carrier() {
        let mut state = SocksState::new();
        state.set_event_carrier(SocksEvent::InvalidData, &[]);
        state.set_event_carrier(SocksEvent::UnsupportedMethod, &[]);
        assert_eq!(state.transactions.len(), 2);
        assert!(state.transactions.iter().all(|tx| tx.complete));
    }

    fn connect_state() -> SocksState {
        let mut state = SocksState::new();
        state.req_state = SocksRequestState::Tunnel;
        let mut tx = SocksTransaction::new();
        tx.tx_id = 1;
        tx.connect = Some(SocksTransactionConnect {
            domain: None,
            ipv4: None,
            ipv6: None,
            port: 443,
            response: None,
        });
        state.transactions.push_back(tx);
        state
    }

    #[test]
    fn connect_status_controls_handover() {
        let mut state = connect_state();
        assert!(state.apply_response_pdu(ResponsePdu::Connect(0)));
        assert_eq!(state.req_state, SocksRequestState::Tunnel);

        let mut state = connect_state();
        assert!(!state.apply_response_pdu(ResponsePdu::Connect(5)));
        assert_eq!(state.req_state, SocksRequestState::Stopped);
    }

    #[test]
    fn auth_failure_stops_handshake() {
        let mut state = SocksState::new();
        state.req_state = SocksRequestState::Handshake;
        let mut tx = SocksTransaction::new();
        tx.tx_id = 1;
        tx.auth_userpass = Some(SocksTransactionAuth {
            subver: 1,
            user: b"bob".to_vec(),
            pass: b"wrong".to_vec(),
            response: None,
        });
        state.transactions.push_back(tx);
        assert!(!state.apply_response_pdu(ResponsePdu::UsernamePassword(1)));
        assert_eq!(state.req_state, SocksRequestState::Stopped);
        assert_eq!(
            state.transactions[0]
                .auth_userpass
                .as_ref()
                .unwrap()
                .response,
            Some(1)
        );
    }

    #[test]
    fn terminal_response_closes_all_pending_transactions() {
        let mut state = SocksState::new();
        state.req_state = SocksRequestState::Handshake;
        let mut auth = SocksTransaction::new();
        auth.tx_id = 1;
        auth.auth_userpass = Some(SocksTransactionAuth {
            subver: 1,
            user: b"bob".to_vec(),
            pass: b"wrong".to_vec(),
            response: None,
        });
        let mut connect = SocksTransaction::new();
        connect.tx_id = 2;
        connect.connect = Some(SocksTransactionConnect {
            domain: None,
            ipv4: None,
            ipv6: None,
            port: 80,
            response: None,
        });
        state.transactions.push_back(auth);
        state.transactions.push_back(connect);

        assert!(!state.apply_response_pdu(ResponsePdu::UsernamePassword(1)));
        assert_eq!(state.req_state, SocksRequestState::Stopped);
        assert!(state.transactions.iter().all(|tx| tx.complete));
        assert_eq!(
            state.transactions[0]
                .auth_userpass
                .as_ref()
                .unwrap()
                .response,
            Some(1)
        );
        assert_eq!(
            state.transactions[1].connect.as_ref().unwrap().response,
            None
        );
    }
}
