/* Copyright (C) 2021 Open Information Security Foundation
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

use super::parser;
use crate::applayer::{self, *};
use crate::conf::{conf_get, conf_get_bool};
use crate::core::{ALPROTO_UNKNOWN, IPPROTO_TCP};
use crate::direction::Direction;
use crate::flow::Flow;
use crate::frames::*;
use std;
use std::ffi::CString;
use suricata_sys::sys::{
    AppLayerParserState, AppProto, SCAppLayerParserConfParserEnabled,
    SCAppLayerParserRegisterGetTxSubStateFuncs, SCAppLayerParserRegisterLogger,
    SCAppLayerParserStateIssetFlag, SCAppLayerProtoDetectConfProtoDetectionEnabled,
};

static mut ALPROTO_TELNET: AppProto = ALPROTO_UNKNOWN;
// one tx per client line, closed by the next one: the live count stays
// at one or two unless the client pipelines; POP3's default, an alert
// on this limit must mean a flood, not a pasted block of commands
static mut TELNET_MAX_TX: usize = 256;
// hard ceiling on txs retained before detection frees them, a
// multiple of max-tx: memory safety, not alerting
const TELNET_RETAINED_MAX: usize = 4096;
// FTP's max-line-length, shared default: a data line is clipped here
// and its tail discarded up to the next line end
static mut TELNET_MAX_LINE_LEN: usize = 4096;
// app-layer.protocols.telnet.passwords: log the password line in clear
// text; off by default (mqtt/pgsql convention), the logger redacts it
pub(crate) static mut TELNET_LOG_PASSWORDS: bool = false;
// app-layer.protocols.telnet.log-command-output: log the command
// response excerpt; off by default: the output is session payload like
// file data, response_len is always logged
pub(crate) static mut TELNET_LOG_COMMAND_OUTPUT: bool = false;

/// Server lines after the password that are still checked against the
/// failure markers: a real rejection follows the password at once, so
/// a marker past the window is shell output, not a failed login.
const TELNET_AUTH_WINDOW: u8 = 10;

/// Cap for the request/response data stored in a tx: two lines at the
/// max-line-length cap.
const TELNET_MAX_DATA: usize = 8192;

/// tx types (sub states) exposed to the firewall mode
const TELNET_TX_LOGIN: u8 = 1;
const TELNET_TX_COMMAND: u8 = 2;

/// login exchange, to_server phases: `login` done -> `password` ->
/// `complete` when the exchange completes
#[repr(u8)]
#[derive(AppLayerState, Copy, Clone, PartialOrd, PartialEq, Eq, Debug)]
#[suricata(alstate_strip_prefix = "")]
pub enum TelnetLoginTs {
    Login = 0,
    Password = 1,
    Complete = 2,
}

/// login exchange, to_client phases: advanced by the server lines only.
/// `complete` is the tx-level completion, not a server unit
#[repr(u8)]
#[derive(AppLayerState, Copy, Clone, PartialOrd, PartialEq, Eq, Debug)]
#[suricata(alstate_strip_prefix = "")]
pub enum TelnetLoginTc {
    LoginPrompt = 0,
    PasswordPrompt = 1,
    Result = 2,
    Complete = 3,
}

/// command tx, to_server: the command line is complete when the tx is
/// created, so the phase is left on creation
#[repr(u8)]
#[derive(AppLayerState, Copy, Clone, PartialOrd, PartialEq, Eq, Debug)]
#[suricata(alstate_strip_prefix = "")]
pub enum TelnetCommandTs {
    Command = 0,
    Complete = 1,
}

/// command tx, to_client: the response span is active until the next
/// client line closes it
#[repr(u8)]
#[derive(AppLayerState, Copy, Clone, PartialOrd, PartialEq, Eq, Debug)]
#[suricata(alstate_strip_prefix = "")]
pub enum TelnetCommandTc {
    Response = 0,
    Complete = 1,
}

unsafe extern "C" fn telnet_login_id_by_name(
    name: *const std::os::raw::c_char, dir: u8,
) -> std::os::raw::c_int {
    if dir & u8::from(Direction::ToServer) != 0 {
        TelnetLoginTs::ffi_id_from_name(name, dir)
    } else {
        TelnetLoginTc::ffi_id_from_name(name, dir)
    }
}

unsafe extern "C" fn telnet_login_name_by_id(
    id: std::os::raw::c_int, dir: u8,
) -> *const std::os::raw::c_char {
    if dir & u8::from(Direction::ToServer) != 0 {
        TelnetLoginTs::ffi_name_from_id(id, dir)
    } else {
        TelnetLoginTc::ffi_name_from_id(id, dir)
    }
}

unsafe extern "C" fn telnet_command_id_by_name(
    name: *const std::os::raw::c_char, dir: u8,
) -> std::os::raw::c_int {
    if dir & u8::from(Direction::ToServer) != 0 {
        TelnetCommandTs::ffi_id_from_name(name, dir)
    } else {
        TelnetCommandTc::ffi_id_from_name(name, dir)
    }
}

unsafe extern "C" fn telnet_command_name_by_id(
    id: std::os::raw::c_int, dir: u8,
) -> *const std::os::raw::c_char {
    if dir & u8::from(Direction::ToServer) != 0 {
        TelnetCommandTs::ffi_name_from_id(id, dir)
    } else {
        TelnetCommandTc::ffi_name_from_id(id, dir)
    }
}

#[derive(AppLayerEvent)]
enum TelnetEvent {
    TooManyTransactions,
}

#[derive(AppLayerFrameType)]
pub enum TelnetFrameType {
    Pdu,
    Ctl,
    Data,
}

/// Result of a login exchange.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TelnetAuth {
    Pending,
    Success,
    Failure,
}

/// State of one login exchange.
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum TelnetProtocolState {
    /// server login prompt seen, waiting for the client login line
    LoginPrompt,
    /// client login line seen, waiting for the password prompt
    LoginSent,
    /// server password prompt seen, waiting for the client password
    PasswordPrompt,
    /// client password line seen, waiting for the auth result
    PasswordSent,
    /// auth decision: success
    AuthOk,
    /// auth decision: failure
    AuthFail,
    /// post-auth command: the client line is a command, the
    /// response ends at the next client line or at flow end
    Command,
}

pub struct TelnetTransaction {
    tx_id: u64,
    /// a post-auth command transaction: one tx per client line; the
    /// login exchange keeps command false
    pub command: bool,
    /// client data of the login exchange (login name, password)
    pub request: Vec<u8>,
    /// server prompts of the login exchange
    pub response: Vec<u8>,
    pub truncated: bool,
    /// the command response bytes seen so far; the command tx
    /// response is unbounded, the record keeps only this length
    /// and the capped excerpt
    pub response_len: i64,
    /// login name, if seen
    pub login: Option<String>,
    /// indices of the password lines in the request lines, if seen:
    /// the logger redacts them unless passwords logging is enabled.
    /// A line sent before any recognized prompt is a possible
    /// password and is redacted too.
    pub redacted: Vec<usize>,
    /// auth result
    pub result: TelnetAuth,
    /// server lines left in the failure window after the password,
    /// 0 once it elapsed
    result_window: u8,
    /// a client line landed after the password was sent
    typed_after_pw: bool,
    /// state of this login exchange
    state: TelnetProtocolState,
    progress_ts: u8,
    progress_tc: u8,
    complete: bool,
    tx_data: AppLayerTxData,
}

impl TelnetTransaction {
    pub(super) fn new(tx_id: u64) -> TelnetTransaction {
        let mut tx = TelnetTransaction {
            tx_id,
            command: false,
            request: Vec::new(),
            response: Vec::new(),
            truncated: false,
            response_len: 0,
            login: None,
            redacted: Vec::new(),
            result: TelnetAuth::Pending,
            result_window: 0,
            typed_after_pw: false,
            state: TelnetProtocolState::LoginPrompt,
            progress_ts: TelnetLoginTs::Login as u8,
            progress_tc: TelnetLoginTc::PasswordPrompt as u8,
            complete: false,
            tx_data: AppLayerTxData::new(),
        };
        // firewall states are exposed per tx type: a login exchange is
        // the default, a command tx overrides the type and the values
        tx.tx_data.0.tx_type = TELNET_TX_LOGIN;
        tx.tx_data.0.tx_type_eop_ts = TelnetLoginTs::Complete as u8;
        tx.tx_data.0.tx_type_eop_tc = TelnetLoginTc::Complete as u8;
        tx
    }

    fn append_data(data: &mut Vec<u8>, truncated: &mut bool, line: &[u8]) {
        if !data.is_empty() {
            if data.len() < TELNET_MAX_DATA {
                data.push(b'\n');
            } else {
                // a full buffer must not grow with the separator
                *truncated = true;
            }
        }
        let room = TELNET_MAX_DATA.saturating_sub(data.len());
        if room < line.len() {
            *truncated = true;
        }
        data.extend_from_slice(&line[..room.min(line.len())]);
    }

    fn add_request(&mut self, line: &[u8]) {
        Self::append_data(&mut self.request, &mut self.truncated, line);
    }

    fn add_response(&mut self, line: &[u8]) {
        Self::append_data(&mut self.response, &mut self.truncated, line);
    }

    /// Set the event unless the tx carries it already: the overflow path
    /// runs once per dropped tx and must not stack duplicates.
    fn set_event_once(&mut self, event: TelnetEvent) {
        let id = event as u8;
        let events = self.tx_data.0.events;
        if !events.is_null() {
            // SAFETY: owned by tx_data, valid for its lifetime
            let dev = unsafe { &*events };
            if !dev.events.is_null()
                && (0..dev.cnt as usize).any(|i| unsafe { *dev.events.add(i) == id })
            {
                return;
            }
        }
        self.tx_data.set_event(id);
    }

    fn set_login(&mut self, line: &[u8]) {
        if self.login.is_some() {
            return;
        }
        let s = String::from_utf8_lossy(line);
        let t: String = s.trim().chars().take(64).collect();
        if !t.is_empty() {
            self.login = Some(t);
        }
    }

    /// Mark the tx finished. A Pending result means the exchange was
    /// never decided (flow end) and the state stays where it failed.
    fn complete(&mut self, result: TelnetAuth) {
        self.result = result;
        if result == TelnetAuth::Success {
            self.state = TelnetProtocolState::AuthOk;
        } else if result == TelnetAuth::Failure {
            self.state = TelnetProtocolState::AuthFail;
        }
        if self.tx_data.0.tx_type == TELNET_TX_COMMAND {
            self.progress_ts = TelnetCommandTs::Complete as u8;
            self.progress_tc = TelnetCommandTc::Complete as u8;
        } else {
            self.progress_ts = TelnetLoginTs::Complete as u8;
            self.progress_tc = TelnetLoginTc::Complete as u8;
        }
        self.complete = true;
        self.tx_data.0.updated_ts = true;
        self.tx_data.0.updated_tc = true;
    }
}

impl Transaction for TelnetTransaction {
    fn id(&self) -> u64 {
        self.tx_id
    }
}

pub struct TelnetState {
    state_data: AppLayerStateData,
    tx_id: u64,
    transactions: Vec<TelnetTransaction>,
    /// auth result of the last completed tx; a successful login means
    /// the session is a raw shell until a re-login prompt
    last_auth: Option<TelnetAuth>,
    request_gap: bool,
    response_gap: bool,
    /// a data line over max-line-length with no line end: the tail is
    /// discarded as it arrives, up to the next line end
    request_tail_discard: bool,
    response_tail_discard: bool,
    /// The bytes in `request_held` were already counted by a frame
    /// that closed; a held line from an unfinished message was not
    request_held_framed: bool,
    /// an IAC SB that went past TELNET_SB_MAX: the rest of it is
    /// discarded as it arrives, up to its IAC SE
    request_sb_discard: bool,
    /// see the request side
    response_held_framed: bool,
    response_sb_discard: bool,
    /// the discarded bytes ended on an IAC whose SE has not arrived
    request_sb_prev_iac: bool,
    response_sb_prev_iac: bool,
    /// length accumulated by a still-open tail frame
    request_tail_len: i64,
    response_tail_len: i64,
    /// the last consumed tail byte was a bare CR: a NUL starting the
    /// next chunk ends the tail (a CR NUL split across chunks)
    request_tail_prev_cr: bool,
    response_tail_prev_cr: bool,
    /// a bare CR ended a line at the end of the previous call: a LF
    /// or NUL starting the next call is the second half of that
    /// same terminator and is not data
    // a command-response span whose line closed at a bare CR and
    // whose terminator half has not arrived yet: the view it
    // belongs to, kept so the late byte charges that span and no
    // other
    response_debt_open: bool,
    response_debt_gen: u64,
    cmd_gen: u64,
    request_cr_swallow: bool,
    response_cr_swallow: bool,
    /// the server holds WILL ECHO: in line mode the client's tty
    /// echo is off, so a client line now is a password (su/sudo/…)
    server_echo: bool,
    /// a server password prompt is pending a client line
    password_prompt_pending: bool,
    /// the command response frame is open (one streaming frame per
    /// command response segment)
    cmd_frame: bool,
    /// bytes accumulated by the still-open command response frame
    response_cmd_len: i64,
    /// a response data line without line end, held by the parser:
    /// it joins the next call's buffer, or is dropped at a command
    /// boundary (it belongs to the previous span)
    response_held: Vec<u8>,
    /// a client data line without line end, held by the parser: the
    /// same rule as the response side, it joins the next call's
    /// buffer or is dropped at a stream boundary
    request_held: Vec<u8>,
    /// ECHO state at the last successful login: a client line is
    /// redacted on ECHO only when the server turned it on after
    /// login (line mode su/sudo), not when it was held from the
    /// start (character mode shells)
    echo_at_success: bool,

    request_frame: Option<Frame>,
    response_frame: Option<Frame>,

    /// either control or data frame
    request_specific_frame: Option<Frame>,
    /// either control or data frame
    response_specific_frame: Option<Frame>,
}

impl State<TelnetTransaction> for TelnetState {
    fn get_transaction_count(&self) -> usize {
        self.transactions.len()
    }

    fn get_transaction_by_index(&self, index: usize) -> Option<&TelnetTransaction> {
        self.transactions.get(index)
    }
}

impl Default for TelnetState {
    fn default() -> Self {
        Self::new()
    }
}

/// The record shows decoded data: a doubled IAC on the wire is the
/// byte 255 (RFC 854); a single IAC never reaches a line (it splits
/// the message in the parse loop).
fn decode_ctl_escapes(d: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(d.len());
    let mut k = 0;
    while k < d.len() {
        v.push(d[k]);
        if d[k] == b'\xff' && d.get(k + 1) == Some(&b'\xff') {
            k += 2;
            continue;
        }
        k += 1;
    }
    v
}

impl TelnetState {
    pub fn new() -> Self {
        Self {
            state_data: AppLayerStateData::default(),
            tx_id: 0,
            transactions: Vec::new(),
            last_auth: None,
            request_gap: false,
            response_gap: false,
            request_tail_discard: false,
            response_tail_discard: false,
            request_held_framed: false,
            request_sb_discard: false,
            response_held_framed: false,
            response_sb_discard: false,
            request_sb_prev_iac: false,
            response_sb_prev_iac: false,
            request_tail_len: 0,
            response_tail_len: 0,
            request_tail_prev_cr: false,
            response_tail_prev_cr: false,
            response_debt_open: false,
            response_debt_gen: 0,
            cmd_gen: 0,
            request_cr_swallow: false,
            response_cr_swallow: false,
            server_echo: false,
            password_prompt_pending: false,
            cmd_frame: false,
            response_cmd_len: 0,
            response_held: Vec::new(),
            request_held: Vec::new(),
            echo_at_success: false,
            request_frame: None,
            request_specific_frame: None,
            response_frame: None,
            response_specific_frame: None,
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

    pub fn get_tx(&mut self, tx_id: u64) -> Option<&TelnetTransaction> {
        self.transactions.iter().find(|tx| tx.tx_id == tx_id + 1)
    }

    /// The open (not yet complete) login exchange, if any.
    fn active_tx(&mut self) -> Option<&mut TelnetTransaction> {
        self.transactions.iter_mut().rev().find(|tx| !tx.complete)
    }

    /// Start a new login exchange. The limit counts open txs, so a
    /// burst of already-completed commands does not consume it; the
    /// retained set has a separate hard ceiling for memory. On
    /// overflow the open txs are finalized with a
    /// TooManyTransactions event; when all retained txs are already
    /// complete the event is carried by the last one so the dropped
    /// exchange is still reported.
    fn new_tx(&mut self) -> Option<usize> {
        let open = self.transactions.iter().filter(|tx| !tx.complete).count();
        if open >= unsafe { TELNET_MAX_TX } || self.transactions.len() >= TELNET_RETAINED_MAX {
            let mut marked = false;
            for tx in &mut self.transactions {
                if !tx.complete {
                    tx.complete(TelnetAuth::Pending);
                    tx.set_event_once(TelnetEvent::TooManyTransactions);
                    marked = true;
                }
            }
            // all retained txs are complete: the dropped exchange has
            // no tx of its own, surface the overflow on the last one
            if !marked {
                if let Some(tx) = self.transactions.last_mut() {
                    tx.set_event_once(TelnetEvent::TooManyTransactions);
                }
            }
            return None;
        }
        self.tx_id += 1;
        let tx = TelnetTransaction::new(self.tx_id);
        self.transactions.push(tx);
        Some(self.transactions.len() - 1)
    }

    /// Finalize the open tx at flow end so it is still logged and
    /// inspected; a decided result is kept, an undecided login is left
    /// as Pending.
    fn finalize(&mut self) {
        if let Some(tx) = self.active_tx() {
            // a login whose result line was seen keeps it: the tx
            // only stayed open for the post-login banner
            let result = tx.result;
            tx.complete(result);
        }
        // consume the pending partial line: its bytes were counted,
        // it is not a line
        self.response_held.clear();
        self.request_held.clear();
    }

    /// The bytes held without a line end settle at the stream and
    /// span boundaries: emit them as the line they are, so where the
    /// segments fell cannot change the state walk or the record.
    fn flush_held_prompt(&mut self, flow: *mut Flow) {
        let max_line = unsafe { TELNET_MAX_LINE_LEN };
        let held = std::mem::take(&mut self.response_held);
        if held.is_empty() {
            return;
        }
        // a hostname-prefixed prompt (`host login: `) is not a prompt
        // prefix: it is recognized as the whole held line, which is
        // what ends with the prompt token
        let whole_is_prompt = !matches!(parser::parse_prompt(&held, true), Some((_, l)) if l == held.len())
            && parser::is_login_prompt(&held);
        match parser::parse_prompt(&held, true) {
            Some((_, len)) if len == held.len() => {
                if !self.cmd_frame {
                    // the response frames opened for the prompt end
                    // with it
                    if let Some(frame) = &self.response_frame {
                        frame.set_len(flow, len as i64);
                        self.response_frame = None;
                    }
                    if let Some(frame) = &self.response_specific_frame {
                        frame.set_len(flow, len as i64);
                        self.response_specific_frame = None;
                    }
                }
                self.process_response_line(&held, false, true);
                if self.cmd_frame && !self.command_tx_open() {
                    // the prompt closed the command: its streaming
                    // frame ends here, as it did when the prompt was
                    // emitted on arrival
                    self.close_cmd_response_frame(flow);
                }
                self.response_held = Vec::new();
                return;
            }
            // a line ending in a prompt token (`host login: `): the
            // whole held line is the prompt line
            _ if whole_is_prompt => {
                if !self.cmd_frame {
                    if let Some(frame) = &self.response_frame {
                        frame.set_len(flow, held.len() as i64);
                        self.response_frame = None;
                    }
                    if let Some(frame) = &self.response_specific_frame {
                        frame.set_len(flow, held.len() as i64);
                        self.response_specific_frame = None;
                    }
                }
                self.process_response_line(&held, false, true);
                if self.cmd_frame && !self.command_tx_open() {
                    self.close_cmd_response_frame(flow);
                }
                self.response_held = Vec::new();
                return;
            }
            // the sudo, ssh and passwd wordings are not in the exact
            // prompt table; loose match so the client line that
            // answers them is redacted. Only a line that is just a
            // prompt, and in an authenticated session (a command is
            // open, or a login succeeded and its first prompt is
            // next): a missed match logs a password in clear, a
            // false one redacts a command, and the clear one is the
            // worse error
            _ if (self.command_tx_open() || self.last_auth == Some(TelnetAuth::Success))
                && parser::is_password_prompt_loose(&held) =>
            {
                if !self.cmd_frame {
                    if let Some(frame) = &self.response_frame {
                        frame.set_len(flow, held.len() as i64);
                        self.response_frame = None;
                    }
                    if let Some(frame) = &self.response_specific_frame {
                        frame.set_len(flow, held.len() as i64);
                        self.response_specific_frame = None;
                    }
                }
                self.process_response_line(&held, false, true);
                self.response_held = Vec::new();
                return;
            }
            // held at the cap with no line end in reach: a
            // truncated line, clipped here
            _ if held.len() >= max_line => {
                if !self.cmd_frame {
                    if let Some(frame) = &self.response_frame {
                        frame.set_len(flow, held.len() as i64);
                        self.response_frame = None;
                    }
                    if let Some(frame) = &self.response_specific_frame {
                        frame.set_len(flow, held.len() as i64);
                        self.response_specific_frame = None;
                    }
                }
                self.process_response_line(&held[..max_line], true, true);
                self.response_held = Vec::new();
                return;
            }
            // a line that is more than a prompt and below the cap:
            // keep holding, it can still grow
            _ => {
                self.response_held = held;
            }
        };
    }

    /// Handle a client data line. A clipped line is flagged on the
    /// tx that stores it. Returns the id of a post-auth command tx
    /// opened by this line.
    fn process_request_line(&mut self, line: &[u8], clipped: bool) -> Option<u64> {
        let decoded;
        let line = if line.contains(&b'\xff') {
            decoded = decode_ctl_escapes(line);
            &decoded[..]
        } else {
            line
        };
        // after a successful login the session is a raw shell: one
        // tx per client line (command)
        if self.last_auth == Some(TelnetAuth::Success) {
            return self.process_command_line(line, clipped);
        }

        if let Some(tx) = self.active_tx() {
            tx.tx_data.0.updated_ts = true;
            let st = tx.state;
            let prev_len = tx.request.len();
            if !matches!(st, TelnetProtocolState::PasswordSent) {
                // after the password the exchange is done: session
                // lines are not part of it, frames only
                tx.add_request(line);
                if clipped {
                    tx.truncated = true;
                }
            }
            match tx.state {
                // first client line of the exchange: the login name
                TelnetProtocolState::LoginPrompt => {
                    // a retry that came around to another user: the
                    // first name's attempt is over, and it did not
                    // succeed. Close it as a failure and let the new
                    // name open its own record, so the successful
                    // bob is not logged under the failed alice
                    let name: String = String::from_utf8_lossy(line)
                        .trim()
                        .chars()
                        .take(64)
                        .collect();
                    if !name.is_empty() && tx.login.as_deref().is_some_and(|p| p != name) {
                        tx.progress_tc = TelnetLoginTc::Result as u8;
                        tx.complete(TelnetAuth::Failure);
                        if let Some(index) = self.new_tx() {
                            let tx = &mut self.transactions[index];
                            tx.state = TelnetProtocolState::LoginPrompt;
                            tx.progress_tc = TelnetLoginTc::PasswordPrompt as u8;
                            tx.tx_data.0.updated_ts = true;
                            tx.set_login(line);
                            tx.state = TelnetProtocolState::LoginSent;
                            tx.progress_ts = TelnetLoginTs::Password as u8;
                        }
                        return None;
                    }
                    tx.set_login(line);
                    tx.state = TelnetProtocolState::LoginSent;
                    tx.progress_ts = TelnetLoginTs::Password as u8;
                }
                // the password; it may arrive before the prompt
                TelnetProtocolState::LoginSent | TelnetProtocolState::PasswordPrompt => {
                    // the line landed: mark it for the logger
                    if tx.request.len() > prev_len {
                        tx.redacted
                            .push(tx.request.iter().filter(|&&b| b == b'\n').count());
                    }
                    tx.state = TelnetProtocolState::PasswordSent;
                    tx.result_window = TELNET_AUTH_WINDOW;
                    // the password line's last byte ends the to_server
                    // side; the to_client side keeps its own progress
                    tx.progress_ts = TelnetLoginTs::Complete as u8;
                }
                // the client typed again after the password: what the
                // server prints behind it is command output, not the
                // login's verdict. Generic markers stop failing the
                // attempt; the login-specific wording still can, so a
                // type-ahead client is not silently let in
                TelnetProtocolState::PasswordSent => {
                    tx.typed_after_pw = true;
                }
                // past the failure window with no result marker at
                // all: what the server never said, the parser does
                // not invent. The login stays undecided: the line is
                // not part of the exchange (as inside the window),
                // no policy-visible result appears and no command
                // state opens; session lines stay in the frames.
                _ => {}
            }
            return None;
        } else {
            // client data before a recognized prompt: open the tx on
            // it. The line has no proven identity (a midstream capture
            // cannot tell it from a password), so the login stays unset
            if let Some(index) = self.new_tx() {
                let tx = &mut self.transactions[index];
                tx.state = TelnetProtocolState::LoginSent;
                tx.tx_data.0.updated_ts = true;
                tx.add_request(line);
                // a possible password: the logger redacts it by default
                tx.redacted
                    .push(tx.request.iter().filter(|&&b| b == b'\n').count());
                if clipped {
                    tx.truncated = true;
                }
            }
            return None;
        }
    }

    /// The open command transaction, if any: the last retained tx
    /// is a command tx and not yet complete.
    fn command_tx_open(&self) -> bool {
        matches!(
            self.transactions.last(),
            Some(tx) if tx.command && !tx.complete
        )
    }

    /// Close the open command response frame: the length is the full
    /// span accumulated so far, ctl bytes included.
    fn close_cmd_response_frame(&mut self, flow: *mut Flow) {
        if !self.cmd_frame {
            return;
        }
        if let Some(frame) = &self.response_frame {
            frame.set_len(flow, self.response_cmd_len);
        }
        if let Some(frame) = &self.response_specific_frame {
            frame.set_len(flow, self.response_cmd_len);
        }
        self.response_frame = None;
        self.response_specific_frame = None;
        self.response_cmd_len = 0;
        self.cmd_frame = false;
        self.cmd_gen += 1;
    }

    /// Server option negotiation: the ECHO state. In line mode the
    /// server holds WILL ECHO while the client's tty echo is off,
    /// so a client line while it holds it is a password (su/sudo/…).
    fn process_response_ctl(&mut self, c: &[u8]) {
        if c.len() >= 3 && c[0] == b'\xff' && c[2] == 1 {
            match c[1] {
                251 => self.server_echo = true,
                252 => self.server_echo = false,
                _ => {}
            }
        }
    }

    /// Handle a post-auth client line: one tx per command line. The
    /// line is redacted while the server holds WILL ECHO (the tty
    /// echo is off: su/sudo/passwd) or when it answers a password
    /// prompt. Returns the id of the command tx.
    fn process_command_line(&mut self, line: &[u8], clipped: bool) -> Option<u64> {
        // the previous command's response ends here; a just-logged-in
        // exchange ends here too, keeping its auth result
        if let Some(tx) = self.active_tx() {
            tx.complete(tx.result);
        }
        // ECHO redacts only when the server turned it on after the
        // login (line mode); a server holding ECHO since before the
        // login is a character mode shell that echoes the commands
        let redact = (self.server_echo && !self.echo_at_success) || self.password_prompt_pending;
        self.password_prompt_pending = false;
        if let Some(index) = self.new_tx() {
            let tx = &mut self.transactions[index];
            tx.command = true;
            tx.state = TelnetProtocolState::Command;
            tx.tx_data.0.tx_type = TELNET_TX_COMMAND;
            tx.tx_data.0.tx_type_eop_ts = TelnetCommandTs::Complete as u8;
            tx.tx_data.0.tx_type_eop_tc = TelnetCommandTc::Complete as u8;
            // the command line is complete when the tx is created
            tx.progress_ts = TelnetCommandTs::Complete as u8;
            tx.progress_tc = TelnetCommandTc::Response as u8;
            tx.tx_data.0.updated_ts = true;
            tx.add_request(line);
            if clipped {
                tx.truncated = true;
            }
            if redact {
                tx.redacted
                    .push(tx.request.iter().filter(|&&b| b == b'\n').count());
            }
            Some(tx.tx_id)
        } else {
            None
        }
    }

    /// Handle a server data line. A clipped line is flagged on the
    /// tx that stores it. `from_held` says the line arrived without
    /// a line end (the waiting-prompt context); a completed line is
    /// printed output whatever it looks like.
    fn process_response_line(&mut self, line: &[u8], clipped: bool, from_held: bool) {
        let decoded;
        let line = if line.contains(&b'\xff') {
            decoded = decode_ctl_escapes(line);
            &decoded[..]
        } else {
            line
        };
        // the auth decision is only looked for while the exchange is
        // waiting for it, so shell output after the login can never
        // flip the result
        if let Some(tx) = self.active_tx() {
            if tx.command {
                // post-auth: the line is the command's response; the
                // record keeps the capped excerpt, the length
                // accumulates in the parse loop
                tx.tx_data.0.updated_tc = true;
                tx.add_response(line);
                if clipped {
                    tx.truncated = true;
                }
                // a login prompt ends the command: a re-login starts,
                // so the next client line is a login name again; the
                // new exchange opens here with the prompt as its
                // first line. Only the waiting shape counts, and only
                // in the waiting context: a prompt the command
                // printed (`echo login: `, an indented YAML key) ends
                // at a line end and is output, not a prompt.
                if from_held && !clipped && parser::is_relogin_prompt(line) {
                    tx.complete(TelnetAuth::Pending);
                    self.last_auth = None;
                    // the held partial line belongs to the command
                    // span that just ended
                    self.response_held.clear();
                    if let Some(index) = self.new_tx() {
                        let tx = &mut self.transactions[index];
                        tx.state = TelnetProtocolState::LoginPrompt;
                        tx.progress_tc = TelnetLoginTc::PasswordPrompt as u8;
                        tx.tx_data.0.updated_tc = true;
                        tx.add_response(line);
                    }
                } else if parser::is_password_prompt_loose(line) {
                    // an in-session password prompt: the client's
                    // answer is redacted; matched loosely because
                    // sudo, passwd and ssh print prompts that are
                    // not the exact `password:` shape, and a missed
                    // match logs a password in clear
                    self.password_prompt_pending = true;
                }
                return;
            }
            tx.tx_data.0.updated_tc = true;
            let st = tx.state;
            // after the password only the result line belongs to the
            // exchange; session output is frames only
            if !matches!(st, TelnetProtocolState::PasswordSent)
                || is_auth_success(line)
                || (tx.result_window > 0 && is_auth_fail(line))
                || (matches!(st, TelnetProtocolState::PasswordSent)
                    && parser::is_login_prompt(line))
            {
                tx.add_response(line);
                if clipped {
                    tx.truncated = true;
                }
            }
            // a login prompt re-presented and no login name captured
            // yet: the first client line was empty, re-arm the
            // exchange for the login name
            if st == TelnetProtocolState::LoginSent
                && tx.login.is_none()
                && parser::is_login_prompt(line)
            {
                tx.state = TelnetProtocolState::LoginPrompt;
                return;
            }
            match tx.state {
                // waiting for the password prompt
                TelnetProtocolState::LoginPrompt => {
                    if parser::is_password_prompt(line) {
                        tx.state = TelnetProtocolState::PasswordPrompt;
                    }
                }
                // login name sent: the prompt, or a rejection
                TelnetProtocolState::LoginSent => {
                    if parser::is_password_prompt(line) {
                        tx.state = TelnetProtocolState::PasswordPrompt;
                    } else if is_auth_success(line) && !is_login_echo(tx, line) {
                        // no password was asked: autologin, telnet -a,
                        // an empty password skipped by the server. The
                        // success marker counts the same as it does
                        // after a password, but the server echoing the
                        // login name back is not that line. Limit: an
                        // echo is matched against a name that must
                        // have arrived whole on its own line; typed
                        // one character at a time, there is nothing
                        // to match and the echo reads as success
                        tx.result = TelnetAuth::Success;
                        tx.state = TelnetProtocolState::AuthOk;
                        tx.progress_tc = TelnetLoginTc::Result as u8;
                        tx.tx_data.0.updated_tc = true;
                        self.last_auth = Some(TelnetAuth::Success);
                        self.echo_at_success = self.server_echo;
                    } else if is_auth_fail(line) {
                        // rejected before a password prompt: the failure
                        // line is the result line, so the phase opens on
                        // it before the tx completes
                        tx.progress_tc = TelnetLoginTc::Result as u8;
                        tx.complete(TelnetAuth::Failure);
                        self.last_auth = Some(TelnetAuth::Failure);
                    }
                }
                // waiting for the client password
                TelnetProtocolState::PasswordPrompt => {
                    if is_auth_fail(line) {
                        tx.progress_tc = TelnetLoginTc::Result as u8;
                        tx.complete(TelnetAuth::Failure);
                        self.last_auth = Some(TelnetAuth::Failure);
                    } else if is_auth_success(line) && !is_login_echo(tx, line) {
                        // the server let the user in without waiting
                        // for the password: the prompt was answered by
                        // an empty or skipped password
                        tx.progress_tc = TelnetLoginTc::Result as u8;
                        tx.result = TelnetAuth::Success;
                        tx.state = TelnetProtocolState::AuthOk;
                        tx.tx_data.0.updated_tc = true;
                        self.last_auth = Some(TelnetAuth::Success);
                        self.echo_at_success = self.server_echo;
                    }
                }
                // waiting for the auth result
                TelnetProtocolState::PasswordSent => {
                    if is_auth_success(line) && !is_login_echo(tx, line) {
                        // the tx stays open until the first command
                        // line (or a re-login prompt): the post-login
                        // banner lines are logged with the exchange
                        tx.result = TelnetAuth::Success;
                        tx.state = TelnetProtocolState::AuthOk;
                        tx.progress_tc = TelnetLoginTc::Result as u8;
                        tx.tx_data.0.updated_tc = true;
                        self.last_auth = Some(TelnetAuth::Success);
                        self.echo_at_success = self.server_echo;
                    } else if tx.result_window > 0
                        && is_auth_fail(line)
                        && !(tx.typed_after_pw && !is_login_specific_fail(line))
                    {
                        tx.progress_tc = TelnetLoginTc::Result as u8;
                        tx.complete(TelnetAuth::Failure);
                        self.last_auth = Some(TelnetAuth::Failure);
                    } else if from_held
                        && !clipped
                        && !tx.typed_after_pw
                        && parser::is_login_prompt(line)
                    {
                        // a prompt the server waits on, with no line
                        // end behind it, re-arms the retry loop. A
                        // completed line that merely ends in `user:`
                        // (an echo, a printed key) is output: the
                        // exchange does not reopen on it
                        tx.state = TelnetProtocolState::LoginPrompt;
                    } else {
                        // banner lines before the result: the failure
                        // window runs out line by line, so shell
                        // output that merely says `permission denied`
                        // cannot complete the login as a failure
                        tx.result_window = tx.result_window.saturating_sub(1);
                    }
                }
                // logged in: the tx stays open for the banner lines;
                // a re-login prompt closes it and starts a new
                // exchange
                TelnetProtocolState::AuthOk => {
                    if from_held && !clipped && parser::is_relogin_prompt(line) {
                        tx.complete(TelnetAuth::Success);
                        self.last_auth = None;
                        // the held partial line belongs to the span
                        // that just ended
                        self.response_held.clear();
                        if let Some(index) = self.new_tx() {
                            let tx = &mut self.transactions[index];
                            tx.state = TelnetProtocolState::LoginPrompt;
                            tx.progress_tc = TelnetLoginTc::PasswordPrompt as u8;
                            tx.tx_data.0.updated_tc = true;
                            tx.add_response(line);
                        }
                    } else if parser::is_password_prompt_loose(line) {
                        // an in-session password prompt before the
                        // first command: the client's answer is
                        // redacted
                        self.password_prompt_pending = true;
                    }
                }
                // AuthFail: tx complete, no active tx
                _ => {}
            }
            return;
        }
        // no open exchange: a login prompt starts a (re-)login
        if parser::is_login_prompt(line) {
            if let Some(index) = self.new_tx() {
                // a new exchange starts: client lines belong to it again
                self.last_auth = None;
                let tx = &mut self.transactions[index];
                tx.state = TelnetProtocolState::LoginPrompt;
                tx.progress_tc = TelnetLoginTc::PasswordPrompt as u8;
                tx.tx_data.0.updated_tc = true;
                tx.add_response(line);
            }
        } else if self.last_auth != Some(TelnetAuth::Success) && parser::is_password_prompt(line) {
            // password prompt before any login: password-only exchange,
            // the next client line is the password, not a login name.
            // The phase opens at the prompt: under option (a) `result`
            // starts on the result line, so no policy there can fire
            // before the outcome exists
            if let Some(index) = self.new_tx() {
                let tx = &mut self.transactions[index];
                tx.state = TelnetProtocolState::PasswordPrompt;
                tx.progress_ts = TelnetLoginTs::Password as u8;
                tx.progress_tc = TelnetLoginTc::PasswordPrompt as u8;
                tx.tx_data.0.updated_tc = true;
                tx.add_response(line);
            }
        } else if self.last_auth.is_some() && !self.command_tx_open() {
            if let Some(tx) = self.transactions.last_mut() {
                if !tx.command {
                    // post-login banner, before the first command: it
                    // belongs to the completed login exchange
                    tx.tx_data.0.updated_tc = true;
                    tx.add_response(line);
                    if clipped {
                        tx.truncated = true;
                    }
                }
            }
        }
        // otherwise: unattributed output, frames only
    }

    fn parse_request(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, input: &[u8],
    ) -> AppLayerResult {
        // We're not interested in empty requests.
        if input.is_empty() {
            return AppLayerResult::ok();
        }

        // telnet is a line stream: after a gap any data can start a
        // line, so clear the gap and keep parsing
        self.request_gap = false;
        let mut input = input;
        let mut request_swallowed: usize = 0;

        if self.request_cr_swallow {
            self.request_cr_swallow = false;
            if matches!(input.first(), Some(b'\n') | Some(&0x00)) {
                // the second half of a terminator whose bare CR ended
                // the previous call: it belongs to that line end, but
                // it is still a consumed stream byte and must count
                // in every incomplete answer to the stream layer
                input = &input[1..];
                request_swallowed = 1;
                // the request side keeps no cross-call span
                // totals; the discard view still owns the byte if
                // it is still discarding
                if self.request_sb_discard || self.request_tail_discard {
                    self.request_tail_len += 1;
                }
                if input.is_empty() {
                    return AppLayerResult::ok();
                }
            }
        }
        let max_line = unsafe { TELNET_MAX_LINE_LEN };

        // a partial data line held from the previous call is
        // prepended; it is dropped at a stream boundary, so it only
        // ever joins data of the same span
        let old = self.request_held.len();
        let mut buf: Vec<u8> = std::mem::take(&mut self.request_held);
        buf.extend_from_slice(input);
        // line bytes already seen before a control sequence split
        // the line; they join the line that continues after it
        let mut line_prefix: Vec<u8> = Vec::new();
        // resuming a suboption discard: the pending IAC sits at the
        // stream position where the discard stopped, which is behind
        // any line bytes held from before the suboption opened. Scan
        // the new bytes and carry the held ones as the line prefix,
        // so the scan offset cannot shift by the held length.
        let scan_from: &[u8] = if self.request_sb_discard && old > 0 {
            line_prefix.extend_from_slice(&buf[..old]);
            &buf[old..]
        } else {
            &buf[..]
        };

        let mut start = scan_from;
        // bytes held from the previous call: they already carried a
        // frame of their own, the length of the message that
        // completes the line counts the new bytes only
        let mut held_left = if self.request_held_framed {
            old as i64
        } else {
            0
        };
        while !start.is_empty() {
            // frames point into the stream slice: if the cursor is in
            // the held prefix (stream bytes already consumed) the
            // frame starts at the first byte of the new data
            let pos = buf.len() - start.len();
            let fstart: &[u8] = if pos <= old {
                input
            } else {
                &input[pos - old..]
            };
            if self.request_frame.is_none() {
                self.request_frame = Frame::new(
                    flow,
                    stream_slice,
                    fstart,
                    -1_i64,
                    TelnetFrameType::Pdu as u8,
                    None,
                );
            }
            if self.request_specific_frame.is_none() {
                if let Ok((_, is_ctl)) = parser::peek_message_is_ctl(start) {
                    let f = if is_ctl {
                        Frame::new(
                            flow,
                            stream_slice,
                            fstart,
                            -1_i64,
                            TelnetFrameType::Ctl as u8,
                            None,
                        )
                    } else {
                        Frame::new(
                            flow,
                            stream_slice,
                            fstart,
                            -1_i64,
                            TelnetFrameType::Data as u8,
                            None,
                        )
                        // app-layer-frame-documentation tag end: parse_request
                    };
                    self.request_specific_frame = f;
                }
            }
            // app-layer-frame-documentation tag start: update frame_len
            // the suboption discard ends at its IAC SE, a position
            // in the stream: line ends inside the payload do not
            // close it, what sits behind the terminator parses
            let sb_discard = self.request_sb_discard;
            match parser::parse_message(
                start,
                max_line,
                self.request_tail_discard,
                self.request_tail_prev_cr,
                sb_discard,
                self.request_sb_prev_iac,
            ) {
                Ok((rem, mut request)) => {
                    if let parser::TelnetMessageType::TrailingCr(d) = request {
                        self.request_cr_swallow = true;
                        request = parser::TelnetMessageType::Data(d);
                    }
                    let consumed = start.len() - rem.len();
                    // the request side keeps no span totals: the
                    // frame lengths are message-local and the
                    // boundary byte is charged where it is swallowed
                    if consumed == 0 {
                        // the parser's one zero-consume message: the
                        // tail of a clipped line that ended on the
                        // previous call's bare CR; close the tail and
                        // let the same bytes parse as data next round
                        if matches!(request, parser::TelnetMessageType::TailDiscard(false))
                            && self.request_tail_discard
                            && self.request_tail_prev_cr
                        {
                            self.request_tail_discard = false;
                            self.request_tail_prev_cr = false;
                            continue;
                        }
                        panic!("lockup");
                    }
                    let end_cr = consumed > 0 && start[consumed - 1] == b'\r';
                    start = rem;

                    if let parser::TelnetMessageType::SubDiscard(open, pending) = request {
                        self.request_sb_discard = open;
                        self.request_sb_prev_iac = open && pending;
                    }

                    let open_tail = matches!(
                        request,
                        parser::TelnetMessageType::TailDiscard(true)
                            | parser::TelnetMessageType::SubDiscard(true, _)
                    );
                    if open_tail {
                        // a still-open tail: keep the frames open and
                        // accumulate their length; nothing is held
                        self.request_tail_len += consumed as i64;
                        self.request_tail_prev_cr = end_cr;
                    } else {
                        // the line is processed before the frame
                        // close: a post-auth line opens the command
                        // tx the frames belong to

                        // a clipped line opens a new tail: the close
                        // step below must not reset its state
                        let mut new_tail = false;
                        let new_cmd = match request {
                            // already converted at the call head
                            parser::TelnetMessageType::TrailingCr(_) => None,
                            parser::TelnetMessageType::Data(d) => {
                                let mut joined = std::mem::take(&mut line_prefix);
                                joined.extend_from_slice(d);
                                // an empty line is no line, except the
                                // empty password: the exchange waiting
                                // on the password must see it to move
                                // on to the result
                                let empty_pw = joined.is_empty()
                                    && self.active_tx().is_some_and(|t| {
                                        matches!(t.state, TelnetProtocolState::PasswordPrompt)
                                    });
                                if joined.is_empty() && !empty_pw {
                                    None
                                } else {
                                    let cut = joined.len() > max_line;
                                    if cut {
                                        joined.truncate(max_line);
                                    }
                                    self.process_request_line(&joined, cut)
                                }
                            }
                            parser::TelnetMessageType::TruncatedData(d, open) => {
                                if open {
                                    self.request_tail_discard = true;
                                    self.request_tail_prev_cr = end_cr;
                                    new_tail = true;
                                }
                                // the clip truncates the line even below
                                // the record cap: the flag goes on the tx
                                // that stores the line
                                let mut joined = std::mem::take(&mut line_prefix);
                                joined.extend_from_slice(d);
                                if joined.len() > max_line {
                                    joined.truncate(max_line);
                                }
                                self.process_request_line(&joined, true)
                            }
                            parser::TelnetMessageType::TailDiscard(open) => {
                                if !open {
                                    self.request_tail_discard = false;
                                    // the line is over, a dangling
                                    // prefix has nowhere to join
                                    line_prefix.clear();
                                }
                                None
                            }
                            parser::TelnetMessageType::SubDiscard(_, _) => {
                                // the flags and the discard length are
                                // kept at the message head: no line,
                                // no command, no tx change
                                None
                            }
                            parser::TelnetMessageType::PartialData(d) => {
                                // the line continues behind the control
                                // sequence that follows it
                                line_prefix.extend_from_slice(d);
                                None
                            }
                            parser::TelnetMessageType::Control(_c) => {
                                SCLogDebug!("request ctl {:?}", _c);
                                None
                            }
                        };

                        // frame lengths count this message's own
                        // bytes: the swallowed half of a terminator
                        // opened no frame here and stays out (the
                        // span totals see it via the counters above)
                        let fresh = {
                            let take = held_left.min(consumed as i64).max(0);
                            held_left -= take;
                            consumed as i64 - take
                        };
                        let len = if self.request_tail_len > 0 {
                            self.request_tail_len + consumed as i64
                        } else {
                            fresh
                        };
                        if new_cmd.is_some() {
                            // a still-open per-message response frame
                            // closes here with its held partial line,
                            // which belongs to the span that just
                            // ended
                            if !self.cmd_frame && !self.response_held.is_empty() {
                                if let Some(frame) = &self.response_frame {
                                    frame.set_len(flow, self.response_held.len() as i64);
                                    self.response_frame = None;
                                }
                                if let Some(frame) = &self.response_specific_frame {
                                    frame.set_len(flow, self.response_held.len() as i64);
                                    self.response_specific_frame = None;
                                }
                                self.response_held.clear();
                            } else {
                                self.response_held.clear();
                            }
                        }
                        if let Some(frame) = &self.request_frame {
                            if let Some(id) = new_cmd {
                                // engine ids are 0-based
                                frame.set_tx(flow, id - 1);
                            }
                            frame.set_len(flow, len);
                            // app-layer-frame-documentation tag end: update frame_len
                            self.request_frame = None;
                        }
                        if let Some(frame) = &self.request_specific_frame {
                            if let Some(id) = new_cmd {
                                // engine ids are 0-based
                                frame.set_tx(flow, id - 1);
                            }
                            frame.set_len(flow, len);
                            self.request_specific_frame = None;
                        }
                        if !new_tail {
                            self.request_tail_len = 0;
                            self.request_tail_prev_cr = false;
                        }

                        // the previous command's response frame closes
                        // with the command line
                        if new_cmd.is_some() {
                            self.close_cmd_response_frame(flow);
                        }
                    }
                }
                Err(nom8::Err::Incomplete(_)) => {
                    // a data line without line end, or a split IAC
                    let pos = buf.len() - start.len();
                    if pos >= old && start.first() == Some(&b'\xff') {
                        // a split IAC at the start of a message: the
                        // stream layer holds the control bytes, the
                        // line bytes seen so far stay held here
                        let consumed = (pos - old + request_swallowed) as u32;
                        self.request_held = std::mem::take(&mut line_prefix);
                        // these bytes were framed by the call that
                        // held them: the length of the completing
                        // message must not count them again
                        self.request_held_framed = true;
                        return AppLayerResult::incomplete(consumed, start.len() as u32 + 1);
                    }
                    // a partial line: hold it here and ask for
                    // nothing more from the stream
                    let mut h = std::mem::take(&mut line_prefix);
                    h.extend_from_slice(start);
                    if h.len() > max_line {
                        // a line past the cap with a control sequence
                        // inside it: commit the clipped part, the tail
                        // is discarded as it arrives
                        self.process_request_line(&h[..max_line], true);
                        self.request_tail_discard = true;
                        self.request_tail_prev_cr = h.last() == Some(&b'\r');
                        self.request_held.clear();
                        return AppLayerResult::ok();
                    }
                    self.request_held = h;
                    self.request_held_framed = false;
                    return AppLayerResult::ok();
                }
                Err(_) => {
                    return AppLayerResult::err();
                }
            }
        }

        // Input was fully consumed: a line split by a control sequence
        // keeps its bytes held, the rest of it can still arrive
        if !line_prefix.is_empty() {
            self.request_held = line_prefix;
            self.request_held_framed = true;
        }
        return AppLayerResult::ok();
    }

    fn parse_response(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, input: &[u8],
    ) -> AppLayerResult {
        // We're not interested in empty responses.
        if input.is_empty() {
            return AppLayerResult::ok();
        }

        // telnet is a line stream: after a gap any data can start a
        // line, so clear the gap and keep parsing
        self.response_gap = false;
        let mut input = input;
        let mut response_swallowed: usize = 0;
        if self.response_cr_swallow {
            self.response_cr_swallow = false;
            if matches!(input.first(), Some(b'\n') | Some(&0x00)) {
                // the second half of a terminator whose bare CR ended
                // the previous call: it belongs to that line end, but
                // it is still a consumed stream byte and must count
                // in every incomplete answer to the stream layer
                input = &input[1..];
                response_swallowed = 1;
                // the terminator half joins the span whose line
                // closed at the CR, and only that span: the same
                // command frame, still open, unclosed since
                if self.response_debt_open
                    && self.cmd_frame
                    && self.cmd_gen == self.response_debt_gen
                {
                    self.response_cmd_len += 1;
                    if let Some(tx) = self.active_tx() {
                        if tx.command {
                            tx.response_len += 1;
                        }
                    }
                }
                if self.response_sb_discard || self.response_tail_discard {
                    self.response_tail_len += 1;
                }
                self.response_debt_open = false;
                if input.is_empty() {
                    return AppLayerResult::ok();
                }
            }
        }
        let max_line = unsafe { TELNET_MAX_LINE_LEN };

        // a partial data line held from the previous call is
        // prepended; it is dropped at a span boundary, so it only
        // ever joins data of the same span
        let old = self.response_held.len();
        let mut buf: Vec<u8> = std::mem::take(&mut self.response_held);
        buf.extend_from_slice(input);
        // held bytes not yet consumed by an Ok step
        let mut old_left = old;
        // line bytes already seen before a control sequence split
        // the line; they join the line that continues after it
        let mut line_prefix: Vec<u8> = Vec::new();
        // resuming a suboption discard: see the request side
        let scan_from: &[u8] = if self.response_sb_discard && old > 0 {
            line_prefix.extend_from_slice(&buf[..old]);
            &buf[old..]
        } else {
            &buf[..]
        };

        let mut start = scan_from;
        // bytes held from the previous call: they already carried a
        // frame of their own, the length of the message that
        // completes the line counts the new bytes only
        let mut held_left = if self.response_held_framed {
            old as i64
        } else {
            0
        };
        while !start.is_empty() {
            let cmd_open = self.command_tx_open();
            // frames point into the stream slice: if the cursor is in
            // the held prefix (stream bytes already consumed) the
            // frame starts at the first byte of the new data
            let pos = buf.len() - start.len();
            let fstart: &[u8] = if pos <= old {
                input
            } else {
                &input[pos - old..]
            };
            // keyed on cmd_frame, not on the frame handles: a frame
            // type no rule or logger uses is never created (None), and
            // would reopen a new frame on every call
            if cmd_open && !self.cmd_frame {
                // one streaming frame over the whole command
                // response, a child of the command tx; it closes at
                // the next client line, a login prompt or at EOF
                let tx_id = self.active_tx().map(|tx| tx.tx_id - 1);
                self.response_frame = Frame::new(
                    flow,
                    stream_slice,
                    fstart,
                    -1_i64,
                    TelnetFrameType::Pdu as u8,
                    tx_id,
                );
                self.response_specific_frame = Frame::new(
                    flow,
                    stream_slice,
                    fstart,
                    -1_i64,
                    TelnetFrameType::Data as u8,
                    tx_id,
                );
                self.cmd_frame = true;
            } else if !cmd_open && self.response_frame.is_none() {
                self.response_frame = Frame::new(
                    flow,
                    stream_slice,
                    fstart,
                    -1_i64,
                    TelnetFrameType::Pdu as u8,
                    None,
                );
            }
            if !cmd_open && self.response_specific_frame.is_none() {
                if let Ok((_, is_ctl)) = parser::peek_message_is_ctl(start) {
                    self.response_specific_frame = if is_ctl {
                        Frame::new(
                            flow,
                            stream_slice,
                            fstart,
                            -1_i64,
                            TelnetFrameType::Ctl as u8,
                            None,
                        )
                    } else {
                        Frame::new(
                            flow,
                            stream_slice,
                            fstart,
                            -1_i64,
                            TelnetFrameType::Data as u8,
                            None,
                        )
                    };
                }
            }

            let r = {
                let sb_discard = self.response_sb_discard;
                parser::parse_message(
                    start,
                    max_line,
                    self.response_tail_discard,
                    self.response_tail_prev_cr,
                    sb_discard,
                    self.response_sb_prev_iac,
                )
            };
            match r {
                Ok((rem, mut response)) => {
                    if let parser::TelnetMessageType::TrailingCr(d) = response {
                        self.response_cr_swallow = true;
                        response = parser::TelnetMessageType::Data(d);
                        // the span this message closes owns the
                        // terminator half, if it is still the same
                        // command's frame when the byte arrives
                        self.response_debt_open = self.cmd_frame;
                        self.response_debt_gen = self.cmd_gen;
                    }
                    let consumed = start.len() - rem.len();
                    let span = consumed;
                    if consumed == 0 {
                        // tail close of a clipped line that ended on
                        // a bare CR; see the request side
                        if matches!(response, parser::TelnetMessageType::TailDiscard(false))
                            && self.response_tail_discard
                            && self.response_tail_prev_cr
                        {
                            self.response_tail_discard = false;
                            self.response_tail_prev_cr = false;
                            continue;
                        }
                        panic!("lockup");
                    }
                    let end_cr = consumed > 0 && start[consumed - 1] == b'\r';
                    start = rem;

                    if let parser::TelnetMessageType::SubDiscard(open, pending) = response {
                        self.response_sb_discard = open;
                        self.response_sb_prev_iac = open && pending;
                    }

                    // span lengths count each byte once: the held
                    // prefix was counted when it arrived
                    let c_old = consumed.min(old_left);
                    old_left -= c_old;
                    let c_new = span - c_old;
                    if self.cmd_frame {
                        self.response_cmd_len += c_new as i64;
                    }
                    if let Some(tx) = self.active_tx() {
                        if tx.command {
                            tx.response_len += c_new as i64;
                        }
                    }

                    let open_tail = matches!(
                        response,
                        parser::TelnetMessageType::TailDiscard(true)
                            | parser::TelnetMessageType::SubDiscard(true, _)
                    );
                    if open_tail {
                        self.response_tail_len += consumed as i64;
                        self.response_tail_prev_cr = end_cr;
                    } else {
                        // a clipped line opens a new tail: the close
                        // step below must not reset its state
                        let mut new_tail = false;
                        match response {
                            // already converted at the call head
                            parser::TelnetMessageType::TrailingCr(_) => (),
                            parser::TelnetMessageType::Data(d) => {
                                // a control sequence may have split the
                                // line: the prefix joins it
                                let mut joined = std::mem::take(&mut line_prefix);
                                joined.extend_from_slice(d);
                                if joined.len() > max_line {
                                    joined.truncate(max_line);
                                    self.process_response_line(&joined, true, false);
                                } else if !joined.is_empty() {
                                    self.process_response_line(&joined, false, false);
                                }
                            }
                            parser::TelnetMessageType::TruncatedData(d, open) => {
                                if open {
                                    self.response_tail_discard = true;
                                    self.response_tail_prev_cr = end_cr;
                                    new_tail = true;
                                }
                                // the clip truncates the line even
                                // below the record cap: the flag goes
                                // on the tx that stores the line
                                let mut joined = std::mem::take(&mut line_prefix);
                                joined.extend_from_slice(d);
                                if joined.len() > max_line {
                                    joined.truncate(max_line);
                                }
                                self.process_response_line(&joined, true, false);
                            }
                            parser::TelnetMessageType::TailDiscard(open) => {
                                if !open {
                                    self.response_tail_discard = false;
                                    // the line is over, a dangling
                                    // prefix has nowhere to join
                                    line_prefix.clear();
                                }
                            }
                            parser::TelnetMessageType::SubDiscard(_, _) => {
                                // the flag and the discard length are
                                // kept at the message head
                            }
                            parser::TelnetMessageType::PartialData(d) => {
                                // the line continues behind the control
                                // sequence that follows it
                                line_prefix.extend_from_slice(d);
                            }
                            parser::TelnetMessageType::Control(c) => {
                                SCLogDebug!("response ctl {:?}", c);
                                self.process_response_ctl(c);
                            }
                        }

                        if self.cmd_frame {
                            // the frame closes only at the command
                            // boundary: a login prompt completed the
                            // tx here
                            if !self.command_tx_open() {
                                self.close_cmd_response_frame(flow);
                            }
                        } else {
                            let fresh = {
                                let take = held_left.min(consumed as i64).max(0);
                                held_left -= take;
                                consumed as i64 - take
                            };
                            let len = if self.response_tail_len > 0 {
                                self.response_tail_len + consumed as i64
                            } else {
                                fresh
                            };
                            if let Some(frame) = &self.response_frame {
                                frame.set_len(flow, len);
                                self.response_frame = None;
                            }
                            if let Some(frame) = &self.response_specific_frame {
                                frame.set_len(flow, len);
                                self.response_specific_frame = None;
                            }
                        }
                        if !new_tail {
                            self.response_tail_len = 0;
                            self.response_tail_prev_cr = false;
                        }
                    }
                }
                Err(nom8::Err::Incomplete(_)) => {
                    // a data line without line end, or a split IAC
                    let pos = buf.len() - start.len();
                    if pos >= old && start.first() == Some(&b'\xff') {
                        // a split IAC at the start of a message: the
                        // stream layer holds the control bytes, the
                        // line bytes seen so far stay held here
                        let consumed = (pos - old + response_swallowed) as u32;
                        self.response_held = std::mem::take(&mut line_prefix);
                        // these bytes were framed by the call that
                        // held them: the length of the completing
                        // message must not count them again
                        self.response_held_framed = true;
                        return AppLayerResult::incomplete(consumed, start.len() as u32 + 1);
                    }
                    // a partial line: hold it here, count its new
                    // bytes for the open span and ask for nothing
                    // more from the stream
                    let r_new = start.len() - start.len().min(old_left);
                    if self.cmd_frame {
                        self.response_cmd_len += r_new as i64;
                    }
                    if let Some(tx) = self.active_tx() {
                        if tx.command {
                            tx.response_len += r_new as i64;
                        }
                    }
                    let mut h = std::mem::take(&mut line_prefix);
                    h.extend_from_slice(start);
                    if h.len() > max_line {
                        // a line past the cap with a control sequence
                        // inside it: commit the clipped part, the tail
                        // is discarded as it arrives
                        self.process_response_line(&h[..max_line], true, true);
                        self.response_tail_discard = true;
                        self.response_tail_prev_cr = h.last() == Some(&b'\r');
                        self.response_held.clear();
                        return AppLayerResult::ok();
                    }
                    self.response_held = h;
                    self.response_held_framed = false;
                    return AppLayerResult::ok();
                }
                Err(_e) => {
                    SCLogDebug!("error! {}", _e);
                    return AppLayerResult::err();
                }
            }
        }

        // Input was fully consumed: a line split by a control sequence
        // keeps its bytes held, the rest of it can still arrive
        if !line_prefix.is_empty() {
            self.response_held = line_prefix;
            self.response_held_framed = true;
        }
        return AppLayerResult::ok();
    }

    fn on_request_gap(&mut self, _size: u32) {
        self.request_gap = true;
        // a gap is a line end: the held partial line is over
        self.request_held.clear();
        self.request_held_framed = false;
        // and it breaks any IAC sequence: a pending terminator lead
        // is gone with the bytes before it
        self.request_sb_discard = false;
        self.request_sb_prev_iac = false;
    }

    fn on_response_gap(&mut self, _size: u32) {
        self.response_gap = true;
        // a gap is a line end: the held partial line is over
        self.response_held.clear();
        self.response_sb_discard = false;
        self.response_sb_prev_iac = false;
    }
}

/// Wording that only a login dialogue prints: evaluated even behind
/// typed-ahead commands, where the generic markers are output.
const LOGIN_SPECIFIC_FAIL: &[&str] = &[
    "login incorrect",
    "login invalid",
    "login failed",
    "login timeout",
    "logon failed",
    "invalid username",
    "invalid password",
    "invalid login",
    "incorrect password",
    "password incorrect",
    "password invalid",
    "bad password",
    "unknown user",
    "user not found",
];

/// Auth failure markers, case-insensitive substrings. Heuristic:
/// evaluated only while a tx waits for the auth result, so a match
/// outside that window is shell output, not a failed login.
const AUTH_FAIL_PATTERNS: &[&str] = &[
    "login incorrect",
    "login invalid",
    "login failed",
    "login timeout",
    "logon failed",
    "invalid username",
    "invalid password",
    "invalid login",
    "incorrect password",
    "password incorrect",
    "password invalid",
    "authentication failed",
    "authentication failure",
    "access denied",
    "permission denied",
    "unknown user",
    "user not found",
    "bad password",
];

/// Wording that only a login dialogue prints. Behind typed-ahead
/// input, the generic markers are command output; these still
/// describe the login.
fn is_login_specific_fail(line: &[u8]) -> bool {
    let lower = String::from_utf8_lossy(line).to_ascii_lowercase();
    LOGIN_SPECIFIC_FAIL.iter().any(|p| lower.contains(p))
}

/// The line is the server echoing the login name just sent: with a
/// user name like `Last login: x` the echo would read as the success
/// marker, so the echo is recognised and ignored. A canonical line
/// editor prints control characters of the name in caret notation,
/// so the name renders both ways before the comparison gives up.
fn is_login_echo(tx: &TelnetTransaction, line: &[u8]) -> bool {
    let Some(name) = tx.login.as_deref() else {
        return false;
    };
    let t: String = String::from_utf8_lossy(line)
        .trim()
        .chars()
        .take(64)
        .collect();
    !t.is_empty() && (name == t || caret_render(name).chars().take(64).eq(t.chars()))
}

/// The line editor's echo of printable characters as they are, of
/// control characters in caret notation: 0x01 comes back as `^A`.
/// Characters, not bytes: `é` echoes as `é`, not as its two UTF-8
/// bytes in caret notation.
fn caret_render(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\u{0}'..='\u{1f}' | '\u{7f}' => {
                out.push('^');
                out.push(((c as u32) ^ 0x40) as u8 as char);
            }
            c => out.push(c),
        }
    }
    out
}

fn is_auth_fail(line: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(line) else {
        return false;
    };
    let lower = s.to_ascii_lowercase();
    AUTH_FAIL_PATTERNS.iter().any(|p| lower.contains(p))
}

/// Auth success markers, case-insensitive substrings. The classic one
/// is the "Last login:" line.
const AUTH_SUCCESS_PATTERNS: &[&str] = &["last login:"];

fn is_auth_success(line: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(line) else {
        return false;
    };
    let lower = s.to_ascii_lowercase();
    AUTH_SUCCESS_PATTERNS.iter().any(|p| lower.contains(p))
}

/// Probe for a valid header.
///
fn probe(input: &[u8]) -> (&[u8], ()) {
    // TODO see if we can implement something here. Ctl message is easy,
    // and 'login: ' is common, but we can have random text and possibly
    // other output as well. So for now data on port 23 is it.
    (input, ())
}

// C exports.

/// C entry point for a probing parser.
unsafe extern "C" fn telnet_probing_parser(
    _flow: *const Flow, _direction: u8, input: *const u8, input_len: u32, _rdir: *mut u8,
) -> AppProto {
    // Need at least 2 bytes.
    if input_len > 1 && !input.is_null() {
        let slice = build_slice!(input, input_len as usize);
        let _ = probe(slice);
        SCLogDebug!("telnet detected");
        return ALPROTO_TELNET;
    }
    return ALPROTO_UNKNOWN;
}

extern "C" fn telnet_state_new(
    _orig_state: *mut std::os::raw::c_void, _orig_proto: AppProto,
) -> *mut std::os::raw::c_void {
    let state = TelnetState::new();
    let boxed = Box::new(state);
    return Box::into_raw(boxed) as *mut std::os::raw::c_void;
}

unsafe extern "C" fn telnet_state_free(state: *mut std::os::raw::c_void) {
    std::mem::drop(Box::from_raw(state as *mut TelnetState));
}

unsafe extern "C" fn telnet_state_tx_free(state: *mut std::os::raw::c_void, tx_id: u64) {
    let state = cast_pointer!(state, TelnetState);
    state.free_tx(tx_id);
}

unsafe extern "C" fn telnet_parse_request(
    flow: *mut Flow, state: *mut std::os::raw::c_void, pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let eof = SCAppLayerParserStateIssetFlag(pstate, APP_LAYER_PARSER_EOF_TS) > 0;
    let state = cast_pointer!(state, TelnetState);

    // the client's data answers the prompt a split may have left held
    state.flush_held_prompt(flow);

    let result = if stream_slice.is_gap() {
        // Here we have a gap signaled by the input being null, but a greater
        // than 0 input_len which provides the size of the gap.
        state.on_request_gap(stream_slice.gap_size());
        AppLayerResult::ok()
    } else {
        let buf = stream_slice.as_slice();
        state.parse_request(flow, &stream_slice, buf)
    };

    // The call that delivers the final data also sets EOF: decide a
    // prompt still held on it, parse that data first, then finalize
    // the open tx so it is still processed.
    if eof {
        state.flush_held_prompt(flow);
        state.close_cmd_response_frame(flow);
        state.finalize();
    }
    result
}

unsafe extern "C" fn telnet_parse_response(
    flow: *mut Flow, state: *mut std::os::raw::c_void, pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let eof = SCAppLayerParserStateIssetFlag(pstate, APP_LAYER_PARSER_EOF_TC) > 0;
    let state = cast_pointer!(state, TelnetState);

    let result = if stream_slice.is_gap() {
        // Here we have a gap signaled by the input being null, but a greater
        // than 0 input_len which provides the size of the gap.
        state.on_response_gap(stream_slice.gap_size());
        AppLayerResult::ok()
    } else {
        let buf = stream_slice.as_slice();
        state.parse_response(flow, &stream_slice, buf)
    };

    // The call that delivers the final data also sets EOF: decide a
    // prompt still held on it, parse that data first, then finalize
    // the open tx so it is still processed.
    if eof {
        state.flush_held_prompt(flow);
        state.close_cmd_response_frame(flow);
        state.finalize();
    }
    result
}

unsafe extern "C" fn telnet_state_get_tx(
    state: *mut std::os::raw::c_void, tx_id: u64,
) -> *mut std::os::raw::c_void {
    let state = cast_pointer!(state, TelnetState);
    match state.get_tx(tx_id) {
        Some(tx) => {
            return tx as *const _ as *mut _;
        }
        None => {
            return std::ptr::null_mut();
        }
    }
}

unsafe extern "C" fn telnet_state_get_tx_count(state: *mut std::os::raw::c_void) -> u64 {
    let state = cast_pointer!(state, TelnetState);
    return state.tx_id;
}

unsafe extern "C" fn telnet_tx_get_alstate_progress(
    tx: *mut std::os::raw::c_void, direction: u8,
) -> std::os::raw::c_int {
    let tx = cast_pointer!(tx, TelnetTransaction);
    if direction == u8::from(Direction::ToServer) {
        return tx.progress_ts as i32;
    }
    return tx.progress_tc as i32;
}

export_tx_data_get!(telnet_get_tx_data, TelnetTransaction);
export_state_data_get!(telnet_get_state_data, TelnetState);

/// C-facing accessor for unit tests and future keyword work.
#[no_mangle]
pub unsafe extern "C" fn SCTelnetTxGetAuthResult(tx: *const std::os::raw::c_void) -> u8 {
    let tx = cast_pointer!(tx, TelnetTransaction);
    match tx.result {
        TelnetAuth::Pending => 0,
        TelnetAuth::Success => 1,
        TelnetAuth::Failure => 2,
    }
}

/// test-only: 1 when the tx is a post-auth command transaction
#[no_mangle]
pub unsafe extern "C" fn SCTelnetTxIsCommand(tx: *const std::os::raw::c_void) -> u8 {
    let tx = cast_pointer!(tx, TelnetTransaction);
    u8::from(tx.command)
}

/// test-only: the command response bytes seen so far
#[no_mangle]
pub unsafe extern "C" fn SCTelnetTxGetResponseLen(tx: *const std::os::raw::c_void) -> i64 {
    let tx = cast_pointer!(tx, TelnetTransaction);
    tx.response_len
}

/// C-facing setter for the max-tx limit, used by the unit tests.
#[no_mangle]
pub unsafe extern "C" fn SCTelnetMaxTxSet(limit: usize) {
    TELNET_MAX_TX = limit;
}

// Parser name as a C style string.
const PARSER_NAME: &[u8] = b"telnet\0";

#[no_mangle]
pub unsafe extern "C" fn SCRegisterTelnetParser() {
    let default_port = CString::new("[23]").unwrap();
    let parser = RustParser {
        name: PARSER_NAME.as_ptr() as *const std::os::raw::c_char,
        default_port: default_port.as_ptr(),
        ipproto: IPPROTO_TCP,
        probe_ts: Some(telnet_probing_parser),
        probe_tc: Some(telnet_probing_parser),
        min_depth: 0,
        max_depth: 16,
        state_new: telnet_state_new,
        state_free: telnet_state_free,
        tx_free: telnet_state_tx_free,
        parse_ts: telnet_parse_request,
        parse_tc: telnet_parse_response,
        get_tx_count: telnet_state_get_tx_count,
        get_tx: telnet_state_get_tx,
        tx_comp_st_ts: TelnetLoginTs::Complete as i32,
        tx_comp_st_tc: TelnetLoginTc::Complete as i32,
        tx_get_progress: telnet_tx_get_alstate_progress,
        get_eventinfo: Some(TelnetEvent::get_event_info),
        get_eventinfo_byid: Some(TelnetEvent::get_event_info_by_id),
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: None,
        get_tx_iterator: Some(applayer::state_get_tx_iterator::<TelnetState, TelnetTransaction>),
        get_tx_data: telnet_get_tx_data,
        get_state_data: telnet_get_state_data,
        apply_tx_config: None,
        flags: APP_LAYER_PARSER_OPT_ACCEPT_GAPS,
        get_frame_id_by_name: Some(TelnetFrameType::ffi_id_from_name),
        get_frame_name_by_id: Some(TelnetFrameType::ffi_name_from_id),
        get_state_id_by_name: None,
        get_state_name_by_id: None,
    };

    let ip_proto_str = CString::new("tcp").unwrap();

    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let alproto = applayer_register_protocol_detection(&parser, 1);
        ALPROTO_TELNET = alproto;
        if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
            let _ = AppLayerRegisterParser(&parser, alproto);
        }
        SCAppLayerParserRegisterLogger(IPPROTO_TCP, ALPROTO_TELNET);

        // per-direction firewall states, one sub state per tx type
        unsafe {
            SCAppLayerParserRegisterGetTxSubStateFuncs(
                ALPROTO_TELNET,
                TELNET_TX_LOGIN,
                b"login\0".as_ptr() as *const std::os::raw::c_char,
                TelnetLoginTs::Complete as u8,
                TelnetLoginTc::Complete as u8,
                Some(telnet_login_id_by_name),
                Some(telnet_login_name_by_id),
            );
            SCAppLayerParserRegisterGetTxSubStateFuncs(
                ALPROTO_TELNET,
                TELNET_TX_COMMAND,
                b"command\0".as_ptr() as *const std::os::raw::c_char,
                TelnetCommandTs::Complete as u8,
                TelnetCommandTc::Complete as u8,
                Some(telnet_command_id_by_name),
                Some(telnet_command_name_by_id),
            );
        }
        if conf_get_bool("app-layer.protocols.telnet.passwords") {
            unsafe {
                TELNET_LOG_PASSWORDS = true;
            }
        }
        if conf_get_bool("app-layer.protocols.telnet.log-command-output") {
            unsafe {
                TELNET_LOG_COMMAND_OUTPUT = true;
            }
        }
        if let Some(val) = conf_get("app-layer.protocols.telnet.max-tx") {
            if let Ok(v) = val.parse::<usize>() {
                TELNET_MAX_TX = v;
            } else {
                SCLogError!("Invalid value for telnet.max-tx");
            }
        }
        if let Some(val) = conf_get("app-layer.protocols.telnet.max-line-length") {
            if let Ok(v) = val.parse::<usize>() {
                if v > 0 {
                    TELNET_MAX_LINE_LEN = v;
                } else {
                    SCLogError!("Invalid value for telnet.max-line-length, using the default");
                }
            } else {
                SCLogError!("Invalid value for telnet.max-line-length, using the default");
            }
        }
        SCLogDebug!("Rust telnet parser registered.");
    } else {
        SCLogDebug!("Protocol detector and parser disabled for TELNET.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn last_tx(s: &TelnetState) -> &TelnetTransaction {
        s.transactions.last().unwrap()
    }

    /// A realistic login: the server prompts without a line end and
    /// the client answers before the line end arrives; the prompt is
    /// re-presented with the server's echo.
    fn realistic_login(s: &mut TelnetState) {
        s.process_response_line(b"login: ", false, false);

        s.process_request_line(b"root", false);

        s.process_response_line(b"login: root", false, false);

        s.process_response_line(b"Password: ", false, false);

        s.process_request_line(b"secret", false);

        s.process_response_line(b"Password: \r", false, false);

        s.process_response_line(b"Last login: Mon Nov 17 10:00:00 2026", false, false);
    }

    #[test]
    fn test_decode_ctl_escapes() {
        // a doubled IAC in line data is the byte 255 (RFC 854)
        assert_eq!(decode_ctl_escapes(b"AB\xff\xffCD"), b"AB\xffCD");
        assert_eq!(decode_ctl_escapes(b"plain"), b"plain");
        assert_eq!(decode_ctl_escapes(b"\xff\xff\xff\xff"), b"\xff\xff");
    }

    #[test]
    fn test_login_without_password_succeeds() {
        // autologin: no password prompt in sight; the success marker
        // counts where the prompt would have been
        let mut s = TelnetState::new();
        s.process_response_line(b"guest@host login: ", false, false);
        s.process_request_line(b"guest", false);
        s.process_response_line(b"Last login: Mon Nov 17 10:00:00 2026", false, false);
        let tx = last_tx(&s);
        assert_eq!(tx.result, TelnetAuth::Success);
        assert_eq!(s.last_auth, Some(TelnetAuth::Success));
    }

    #[test]
    fn test_empty_password_line_closes_the_prompt() {
        // a bare Enter at the password prompt is an (empty) password:
        // the exchange moves on so the result line counts
        let mut s = TelnetState::new();
        s.process_response_line(b"login: ", false, false);
        s.process_request_line(b"guest", false);
        s.process_response_line(b"Password: ", false, false);
        s.process_request_line(b"", false);
        assert_eq!(last_tx(&s).state, TelnetProtocolState::PasswordSent);
        s.process_response_line(b"Last login: Mon Nov 17 10:00:00 2026", false, false);
        assert_eq!(s.last_auth, Some(TelnetAuth::Success));
    }

    #[test]
    fn test_retry_as_other_user_is_a_new_record() {
        // alice fails, `% Login invalid` is the Cisco wording, and
        // bob succeeds: two records, never one under the first name
        let mut s = TelnetState::new();
        s.process_response_line(b"login: ", false, false);
        s.process_request_line(b"alice", false);
        s.process_response_line(b"Password: ", false, false);
        s.process_request_line(b"bad", false);
        s.process_response_line(b"", false, true);
        s.process_response_line(b"% Login invalid", false, true);
        s.process_response_line(b"login: ", false, true);
        s.process_request_line(b"bob", false);
        s.process_response_line(b"Password: ", false, false);
        s.process_request_line(b"good", false);
        s.process_response_line(b"Last login: Mon Nov 17 10:00:00 2026", false, false);
        assert_eq!(s.transactions.len(), 2);
        assert_eq!(
            (s.transactions[0].login.as_deref(), s.transactions[0].result),
            (Some("alice"), TelnetAuth::Failure)
        );
        assert_eq!(
            (s.transactions[1].login.as_deref(), s.transactions[1].result),
            (Some("bob"), TelnetAuth::Success)
        );
    }

    #[test]
    fn test_command_output_cannot_fail_the_login() {
        // no `Last login:` on this server: the client typed a
        // command, the attempt is over, and `Permission denied`
        // from that command's output must not fail the login
        let mut s = TelnetState::new();
        s.process_response_line(b"login: ", false, false);
        s.process_request_line(b"ann", false);
        s.process_response_line(b"Password: ", false, false);
        s.process_request_line(b"pw", false);
        s.process_request_line(b"id", false);
        s.process_response_line(b"Permission denied", false, true);
        assert_eq!(last_tx(&s).result, TelnetAuth::Pending);
    }

    #[test]
    fn test_type_ahead_fail_still_fails() {
        // a login bot sends the password and its first commands in
        // one breath; `Login incorrect` behind that is still the
        // login's verdict, not command output
        let mut s = TelnetState::new();
        s.process_response_line(b"login: ", false, false);
        s.process_request_line(b"alice", false);
        s.process_response_line(b"Password: ", false, false);
        s.process_request_line(b"bad", false);
        s.process_request_line(b"enable", false);
        s.process_request_line(b"system", false);
        s.process_response_line(b"Login incorrect", false, true);
        assert_eq!(last_tx(&s).result, TelnetAuth::Failure);
    }

    #[test]
    fn test_login_name_echo_is_not_the_success_marker() {
        // the server echoes the login name while waiting for the
        // prompt: a name spelled `Last login: x` must not fake a
        // success on its own echo
        let mut s = TelnetState::new();
        s.process_response_line(b"login: ", false, false);
        s.process_request_line(b"Last login: x", false);
        s.process_response_line(b"Last login: x", false, true);
        assert_eq!(last_tx(&s).state, TelnetProtocolState::LoginSent);
        assert_ne!(s.last_auth, Some(TelnetAuth::Success));
        s.process_response_line(b"Password: ", false, false);
        s.process_request_line(b"hunter2", false);
        s.process_response_line(b"Login incorrect", false, true);
        assert_eq!(last_tx(&s).result, TelnetAuth::Failure);
    }

    #[test]
    fn test_caret_echo_is_not_the_success_marker() {
        // the canonical line editor prints control characters of
        // the echoed name in caret notation: `Last login: x` plus
        // 0x01 echoes as `Last login: x^A`, still not the marker
        let mut s = TelnetState::new();
        s.process_response_line(b"login: ", false, false);
        s.process_request_line(b"Last login: x\x01", false);
        s.process_response_line(b"Last login: x^A", false, true);
        assert_ne!(s.last_auth, Some(TelnetAuth::Success));
        s.process_response_line(b"Password: ", false, false);
        s.process_request_line(b"hunter2", false);
        s.process_response_line(b"Login incorrect", false, true);
        assert_eq!(last_tx(&s).result, TelnetAuth::Failure);
    }

    #[test]
    fn test_caret_echo_utf8_and_cut_names() {
        // a name with a non-ASCII character echoes it unchanged,
        // and an echo past the comparison cap is cut the same way
        // the compared line is: neither may fake a success
        let mut cases: Vec<Vec<u8>> = vec![
            b"Last login: x\xc3\xa9\x01".to_vec(),
            b"Last login: xyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy\x01".to_vec(),
        ];
        // every control byte, so no range edge can hide again
        for c in 0u8..=0x1f {
            cases.push([b"Last login: x".as_slice(), &[c, 0x7f]].concat());
        }
        let cases: Vec<&[u8]> = cases.iter().map(Vec::as_slice).collect();
        for long in cases {
            let mut s = TelnetState::new();
            s.process_response_line(b"login: ", false, false);
            s.process_request_line(long, false);
            let name = std::str::from_utf8(long).unwrap();
            let echo = caret_render(name);
            s.process_response_line(echo.as_bytes(), false, true);
            assert_ne!(s.last_auth, Some(TelnetAuth::Success));
            s.process_response_line(b"Password: ", false, false);
            s.process_request_line(b"hunter2", false);
            s.process_response_line(b"Login incorrect", false, true);
            assert_eq!(last_tx(&s).result, TelnetAuth::Failure);
        }
    }

    #[test]
    fn test_login_success() {
        let mut s = TelnetState::new();
        realistic_login(&mut s);
        assert_eq!(s.tx_id, 1);
        let tx = last_tx(&s);
        // the exchange stays open for the post-login banner lines;
        // the first command line completes it
        assert!(!tx.complete);
        assert_eq!(tx.result, TelnetAuth::Success);
        assert_eq!(tx.state, TelnetProtocolState::AuthOk);
        assert_eq!(tx.login.as_deref(), Some("root"));
        assert_eq!(s.last_auth, Some(TelnetAuth::Success));
        s.process_request_line(b"ls", false);
        let tx = &s.transactions[0];
        assert!(tx.complete);
        assert_eq!(tx.progress_ts, TelnetLoginTs::Complete as u8);
        assert_eq!(tx.progress_tc, TelnetLoginTc::Complete as u8);
    }

    #[test]
    fn test_post_login_banner_joins_the_exchange() {
        // the post-login banner, arriving before the first command
        // line, is logged with the login exchange
        let mut s = TelnetState::new();
        realistic_login(&mut s);
        s.process_response_line(b"Welcome to the network", false, false);
        s.process_response_line(b"Have a nice day", false, false);
        let tx = last_tx(&s);
        assert!(!tx.complete);
        let lines: Vec<&[u8]> = tx.response.split(|&b| b == b'\n').collect();
        let expect: &[&[u8]] = &[
            b"login: ".as_slice(),
            b"login: root".as_slice(),
            b"Password: ".as_slice(),
            b"Last login: Mon Nov 17 10:00:00 2026".as_slice(),
            b"Welcome to the network".as_slice(),
            b"Have a nice day".as_slice(),
        ];
        assert_eq!(lines, expect);
        // the first command line completes the exchange with its
        // auth result, and the banner stays in the exchange record
        s.process_request_line(b"ls", false);
        let tx = last_tx(&s);
        assert!(!tx.complete);
        let tx = &s.transactions[0];
        assert!(tx.complete);
        assert_eq!(tx.result, TelnetAuth::Success);
        let banner = b"Welcome to the network";
        assert!(tx.response.windows(banner.len()).any(|w| w == banner));
    }

    #[test]
    fn test_shell_after_success() {
        let mut s = TelnetState::new();
        realistic_login(&mut s);
        // shell traffic after the login: one tx per client line
        s.process_request_line(b"cat /etc/shadow", false);

        s.process_response_line(b"cat: /etc/shadow: Permission denied", false, false);

        let tx = last_tx(&s);
        assert_eq!(s.tx_id, 2);
        assert!(tx.command);
        assert!(!tx.complete);
    }

    #[test]
    fn test_login_fail() {
        let mut s = TelnetState::new();
        s.process_response_line(b"login: ", false, false);

        s.process_request_line(b"root", false);

        s.process_response_line(b"Password: ", false, false);

        s.process_request_line(b"wrong", false);

        s.process_response_line(b"Login incorrect", false, false);

        let tx = last_tx(&s);
        assert!(tx.complete);
        assert_eq!(tx.result, TelnetAuth::Failure);
        assert_eq!(tx.state, TelnetProtocolState::AuthFail);
        assert_eq!(s.last_auth, Some(TelnetAuth::Failure));

        // the server re-prompts: a new exchange starts
        s.process_response_line(b"login: ", false, false);

        assert_eq!(s.tx_id, 2);
        assert_eq!(last_tx(&s).state, TelnetProtocolState::LoginPrompt);
        assert!(!last_tx(&s).complete);
    }

    #[test]
    fn test_login_fail_without_password() {
        let mut s = TelnetState::new();
        s.process_response_line(b"login: ", false, false);

        s.process_request_line(b"root", false);

        s.process_response_line(b"Login incorrect", false, false);

        let tx = last_tx(&s);
        assert!(tx.complete);
        assert_eq!(tx.result, TelnetAuth::Failure);
    }

    #[test]
    fn test_password_only_exchange() {
        // the server asks only for a password: the password line must
        // not be stored as the login name
        let mut s = TelnetState::new();
        s.process_response_line(b"User Access Verification", false, false);

        s.process_response_line(b"Password: ", false, false);

        s.process_request_line(b"wrong", false);

        s.process_response_line(b"Login incorrect", false, false);

        assert_eq!(s.tx_id, 1);
        let tx = last_tx(&s);
        assert!(tx.complete);
        assert_eq!(tx.result, TelnetAuth::Failure);
        assert_eq!(tx.login.as_deref(), None);

        // the password-only re-prompt: no login here either
        s.process_response_line(b"Password: ", false, false);

        s.process_request_line(b"right", false);

        assert_eq!(s.tx_id, 2);
        let tx = last_tx(&s);
        assert!(!tx.complete);
        assert_eq!(tx.state, TelnetProtocolState::PasswordSent);
        assert_eq!(tx.login.as_deref(), None);
    }

    #[test]
    fn test_unlisted_password_prompt() {
        // a prompt the parser doesn't list: the client line stays a
        // candidate, not the login name
        let mut s = TelnetState::new();
        s.process_response_line(b"Enter password: ", false, false);

        s.process_request_line(b"wrong", false);

        assert_eq!(s.tx_id, 1);
        assert_eq!(last_tx(&s).login.as_deref(), None);
        s.process_response_line(b"% Bad passwords", false, false);

        assert!(last_tx(&s).complete);
        assert_eq!(last_tx(&s).result, TelnetAuth::Failure);
        assert_eq!(last_tx(&s).login.as_deref(), None);

        // the re-prompt: again no login
        s.process_response_line(b"Enter password: ", false, false);

        s.process_request_line(b"right", false);

        assert_eq!(s.tx_id, 2);
        assert_eq!(last_tx(&s).login.as_deref(), None);
    }

    #[test]
    fn test_unlisted_prompt_redacts_candidate_in_log() {
        // a line sent before any prompt the parser recognised is a
        // possible password: the logged request redacts it
        let mut s = TelnetState::new();
        s.process_response_line(b"Enter password: ", false, false);

        s.process_request_line(b"wrong", false);

        let tx = last_tx(&s);
        let (lines, redacted) = crate::telnet::logger::logged_lines(&tx.request, &tx.redacted);
        assert_eq!(lines, vec!["******".to_string()]);
        assert!(redacted);
    }

    #[test]
    fn test_session_not_captured_after_password() {
        // success the parser never recognises (no "Last login:"): the
        // exchange stays pending, and the session must not leak into
        // the exchange lines - incl. an in-session password prompt
        let mut s = TelnetState::new();
        s.process_response_line(b"login: ", false, false);

        s.process_request_line(b"admin", false);

        s.process_response_line(b"admin\r", false, false);

        s.process_response_line(b"Password: ", false, false);

        s.process_request_line(b"pw", false);

        s.process_response_line(b"# ", false, false);

        s.process_request_line(b"id", false);

        s.process_response_line(b"uid=0(root) gid=0(root)", false, false);

        s.process_response_line(b"Password: ", false, false);

        s.process_request_line(b"backup-pw", false);

        let tx = last_tx(&s);
        assert!(!tx.complete);
        assert_eq!(tx.state, TelnetProtocolState::PasswordSent);
        assert_eq!(std::str::from_utf8(&tx.request).unwrap(), "admin\npw");
        assert_eq!(
            std::str::from_utf8(&tx.response).unwrap(),
            "login: \nadmin\r\nPassword: "
        );
    }

    #[test]
    fn test_login_retry_password_only() {
        // login exchange, then a password-only re-prompt after a failure
        let mut s = TelnetState::new();
        s.process_response_line(b"login: ", false, false);

        s.process_request_line(b"admin", false);

        s.process_response_line(b"Login incorrect", false, false);

        assert_eq!(last_tx(&s).login.as_deref(), Some("admin"));
        assert_eq!(last_tx(&s).result, TelnetAuth::Failure);

        s.process_response_line(b"Password: ", false, false);

        s.process_request_line(b"right", false);

        assert_eq!(s.tx_id, 2);
        assert_eq!(last_tx(&s).login.as_deref(), None);
        s.process_response_line(b"Last login: Mon Nov 17 10:00:00 2026", false, false);

        s.process_request_line(b"ls", false);
        let tx = &s.transactions[1];
        assert!(tx.complete);
        assert_eq!(tx.result, TelnetAuth::Success);
    }

    #[test]
    fn test_client_before_prompt() {
        // no recognizable prompt: the tx starts on the client data
        let mut s = TelnetState::new();
        s.process_request_line(b"root", false);

        assert_eq!(s.tx_id, 1);
        let tx = last_tx(&s);
        assert_eq!(tx.state, TelnetProtocolState::LoginSent);
        assert_eq!(tx.progress_ts, TelnetLoginTs::Login as u8);
        // unclassified: no login prompt was seen, so the identity
        // stays unset even when a password prompt follows
        assert_eq!(tx.login.as_deref(), None);

        s.process_response_line(b"Password: ", false, false);

        assert_eq!(last_tx(&s).state, TelnetProtocolState::PasswordPrompt);
        assert_eq!(last_tx(&s).login.as_deref(), None);
        s.process_request_line(b"secret", false);

        assert_eq!(last_tx(&s).state, TelnetProtocolState::PasswordSent);
        s.process_response_line(b"Last login: Mon Jan 1 00:00:00 UTC 2024", false, false);

        s.process_request_line(b"ls", false);
        let tx = &s.transactions[0];
        assert!(tx.complete);
        assert_eq!(tx.result, TelnetAuth::Success);
    }

    #[test]
    fn test_empty_first_line_rearm() {
        // an empty first line at the login prompt: the server
        // re-prompts and the exchange re-arms for the login name
        let mut s = TelnetState::new();
        s.process_response_line(b"login: ", false, false);

        s.process_request_line(b"", false);

        assert_eq!(last_tx(&s).login.as_deref(), None);
        assert_eq!(last_tx(&s).state, TelnetProtocolState::LoginSent);
        s.process_response_line(b"login: ", false, false);

        s.process_request_line(b"admin", false);

        assert_eq!(last_tx(&s).login.as_deref(), Some("admin"));
        assert_eq!(last_tx(&s).state, TelnetProtocolState::LoginSent);
    }

    #[test]
    fn test_relogin_after_success() {
        let mut s = TelnetState::new();
        realistic_login(&mut s);

        // shell traffic: one tx per command line
        s.process_request_line(b"ls -la", false);

        s.process_response_line(b"total 0", false, false);

        assert_eq!(s.tx_id, 2);
        assert!(last_tx(&s).command);

        // re-login prompt: it closes the command and opens a new
        // login exchange; the next client line is a login name again
        // (a waiting prompt: held, without a line end)
        s.process_response_line(b"login: ", false, true);

        assert_eq!(s.tx_id, 3);
        assert!(!last_tx(&s).command);
        assert_eq!(last_tx(&s).state, TelnetProtocolState::LoginPrompt);

        s.process_request_line(b"bob", false);

        assert_eq!(s.tx_id, 3);
        assert!(!last_tx(&s).command);
        assert_eq!(last_tx(&s).state, TelnetProtocolState::LoginSent);

        s.process_response_line(b"Password: ", false, false);

        assert_eq!(last_tx(&s).login.as_deref(), Some("bob"));
    }

    #[test]
    fn test_burst_commands_get_no_overflow_event() {
        // the pasted-block case: a chunk with far more commands than
        // the old 32 limit allocates them all and raises nothing: the
        // max-tx limit counts open transactions, completed ones are
        // awaiting detection, not live exchanges
        let mut s = TelnetState::new();
        s.last_auth = Some(TelnetAuth::Success);
        for _ in 0..300 {
            s.process_request_line(b"ls", false);
        }
        assert_eq!(s.transactions.len(), 300);
        assert!(s.transactions.iter().all(|tx| tx.command));
        assert_eq!(s.transactions.iter().filter(|tx| !tx.complete).count(), 1);
    }

    #[test]
    fn test_max_tx_overflow() {
        // completed exchanges do not consume the limit: that was the
        // burst false alert. Overflow is driven by the retained
        // ceiling: a backlog at TELNET_RETAINED_MAX must surface the
        // event on the last tx and drop the new exchange.
        let mut s = TelnetState::new();
        for i in 1..=TELNET_RETAINED_MAX as u64 {
            let mut tx = TelnetTransaction::new(i);
            tx.complete(TelnetAuth::Success);
            s.transactions.push(tx);
        }
        s.tx_id = TELNET_RETAINED_MAX as u64;
        s.last_auth = Some(TelnetAuth::Success);
        s.process_response_line(b"login: \r", false, false);

        assert_eq!(s.tx_id, TELNET_RETAINED_MAX as u64);
        assert_eq!(s.transactions.len(), TELNET_RETAINED_MAX);
        assert!(s.transactions.iter().all(|tx| tx.complete));
        // the session stays a shell: the dropped prompt did not reopen it
        assert_eq!(s.last_auth, Some(TelnetAuth::Success));
    }

    #[test]
    fn test_finalize_keeps_the_login_success() {
        // a successful login with no command before the flow ends:
        // finalizing at flow end keeps the result
        let mut s = TelnetState::new();
        realistic_login(&mut s);
        s.finalize();
        let tx = &s.transactions[0];
        assert!(tx.complete);
        assert_eq!(tx.result, TelnetAuth::Success);
    }

    #[test]
    fn test_firewall_state_phases() {
        // the per-direction phases the firewall mode walks
        let mut s = TelnetState::new();
        s.process_response_line(b"login: ", false, false);
        let tx = last_tx(&s);
        assert_eq!(tx.progress_ts, TelnetLoginTs::Login as u8);
        // the login prompt is done: the password prompt phase is active
        assert_eq!(tx.progress_tc, TelnetLoginTc::PasswordPrompt as u8);

        s.process_request_line(b"root", false);
        let tx = last_tx(&s);
        assert_eq!(tx.progress_ts, TelnetLoginTs::Password as u8);
        // the client line does not move the to_client side
        assert_eq!(tx.progress_tc, TelnetLoginTc::PasswordPrompt as u8);

        s.process_response_line(b"Password: ", false, false);
        let tx = last_tx(&s);
        // the password prompt stays the active phase until the result
        // line arrives
        assert_eq!(tx.progress_tc, TelnetLoginTc::PasswordPrompt as u8);
        assert_eq!(tx.progress_ts, TelnetLoginTs::Password as u8);

        s.process_request_line(b"secret", false);
        let tx = last_tx(&s);
        // the password line's last byte ends the to_server side; the
        // to_client side still waits for the result and the banner
        assert_eq!(tx.progress_ts, TelnetLoginTs::Complete as u8);
        assert_eq!(tx.progress_tc, TelnetLoginTc::PasswordPrompt as u8);

        s.process_response_line(b"Last login: Tue Apr 5 12:00:00 2022", false, false);
        let tx = last_tx(&s);
        assert_eq!(tx.progress_tc, TelnetLoginTc::Result as u8);

        // the first command line completes the exchange and opens a
        // command tx: the command line is complete when it is created
        s.process_request_line(b"ls", false);
        let tx = &s.transactions[0];
        assert_eq!(tx.progress_ts, TelnetLoginTs::Complete as u8);
        assert_eq!(tx.progress_tc, TelnetLoginTc::Complete as u8);
        let cmd = last_tx(&s);
        assert_eq!(cmd.progress_ts, TelnetCommandTs::Complete as u8);
        assert_eq!(cmd.progress_tc, TelnetCommandTc::Response as u8);

        // the next client line closes the command's response span
        s.process_response_line(b"a b c", false, false);
        s.process_request_line(b"id", false);
        let cmd = &s.transactions[1];
        assert_eq!(cmd.progress_tc, TelnetCommandTc::Complete as u8);
    }

    #[test]
    fn test_firewall_state_phases_pwonly() {
        // a password-only device: the exchange opens at the password
        // prompt, so `result` still starts on the result line
        let mut s = TelnetState::new();
        s.process_response_line(b"Password: ", false, false);
        let tx = last_tx(&s);
        assert_eq!(tx.progress_ts, TelnetLoginTs::Password as u8);
        assert_eq!(tx.progress_tc, TelnetLoginTc::PasswordPrompt as u8);

        s.process_request_line(b"secret", false);
        let tx = last_tx(&s);
        assert_eq!(tx.progress_ts, TelnetLoginTs::Complete as u8);
        // the to_client side waits for the result line
        assert_eq!(tx.progress_tc, TelnetLoginTc::PasswordPrompt as u8);

        s.process_response_line(b"Last login: Tue Apr 5 12:00:00 2022", false, false);
        let tx = last_tx(&s);
        assert_eq!(tx.progress_tc, TelnetLoginTc::Result as u8);
    }

    #[test]
    fn test_eof_finalizes_open_tx() {
        let mut s = TelnetState::new();
        s.process_response_line(b"login: ", false, false);

        s.process_request_line(b"root", false);

        // flow ends mid-login
        s.finalize();
        let tx = last_tx(&s);
        assert!(tx.complete);
        assert_eq!(tx.result, TelnetAuth::Pending);
        // the state stays where the exchange stopped
        assert_eq!(tx.state, TelnetProtocolState::LoginSent);
        assert_eq!(tx.progress_ts, TelnetLoginTs::Complete as u8);
        assert_eq!(tx.progress_tc, TelnetLoginTc::Complete as u8);
    }

    #[test]
    fn test_auth_patterns() {
        assert!(is_auth_fail(b"Login incorrect"));
        assert!(is_auth_fail(b"ACCESS DENIED"));
        assert!(!is_auth_fail(b"Last login: Mon Jan 1 00:00:00 UTC 2024"));
        assert!(!is_auth_fail(b"Welcome to the system"));
        assert!(is_auth_success(b"Last login: Mon Jan 1 00:00:00 UTC 2024"));
        assert!(!is_auth_success(b"Password: "));
    }

    #[test]
    fn test_command_tx_after_success() {
        let mut s = TelnetState::new();
        realistic_login(&mut s);

        // one tx per command line, response lines appended
        s.process_request_line(b"id", false);
        s.process_response_line(b"uid=0(root) gid=0(root)", false, false);
        let tx = last_tx(&s);
        assert!(tx.command);
        assert!(!tx.complete);

        // the next command line finalises the previous one and
        // opens a new tx
        s.process_request_line(b"ls", false);
        assert_eq!(s.tx_id, 3);
        assert!(s.transactions[1].complete);
        assert!(s.transactions[1].command);
        assert!(!last_tx(&s).complete);
        assert!(last_tx(&s).command);

        // the server holds WILL ECHO: the client line is a password
        s.server_echo = true;
        s.process_request_line(b"secret", false);
        let tx = last_tx(&s);
        assert!(tx.command);
        assert_eq!(tx.redacted, vec![0]);
        s.server_echo = false;

        // a password prompt without ECHO redacts too
        s.process_response_line(b"Password: ", false, false);
        s.process_request_line(b"again", false);
        assert_eq!(last_tx(&s).redacted, vec![0]);

        // a login prompt closes the command and opens a new login
        // exchange
        s.process_response_line(b"login: ", false, true);
        let n = s.transactions.len();
        assert!(s.transactions[n - 2].complete);
        assert_eq!(
            s.transactions[n - 1].state,
            TelnetProtocolState::LoginPrompt
        );
        s.process_request_line(b"root", false);
        assert!(!last_tx(&s).command);
        assert_eq!(last_tx(&s).state, TelnetProtocolState::LoginSent);
        assert_eq!(last_tx(&s).login.as_deref(), Some("root"));
    }

    #[test]
    fn test_clipped_flag_follows_the_stored_line() {
        // a clipped first line without a prompt starts the exchange:
        // the line is stored, the flag goes with it
        let big = vec![b'A'; 5000];
        let mut s = TelnetState::new();
        s.process_request_line(&big, true);
        assert!(last_tx(&s).truncated);

        // a clipped line dropped with the post-password session is
        // not flagged: the exchange lines were not cut
        let big = vec![b'C'; 5000];
        let mut s = TelnetState::new();
        realistic_login(&mut s);
        s.process_response_line(b"login: ", false, true);
        s.process_request_line(b"root", false);
        s.process_response_line(b"Password: ", false, false);
        s.process_request_line(b"secret", false);
        s.process_request_line(&big, true);
        assert!(!last_tx(&s).truncated);

        // a clipped response line stored in the exchange is flagged
        let big = vec![b'B'; 5000];
        let mut s = TelnetState::new();
        s.process_request_line(b"root", false);
        s.process_response_line(&big, true, false);
        assert!(last_tx(&s).truncated);

        // a complete line sets no flag
        let mut s = TelnetState::new();
        s.process_response_line(b"login: ", false, false);
        s.process_request_line(b"root", false);
        assert!(!last_tx(&s).truncated);
    }

    #[test]
    fn test_in_session_password_prompts_are_loose() {
        // sudo/passwd/ssh ask with their own wording: a line sent
        // after such a prompt is a password even though the prompt
        // is not in the exact form that opens an exchange
        let mut s = TelnetState::new();
        realistic_login(&mut s);
        s.process_request_line(b"su - bob", false);
        s.process_response_line(b"[sudo] password for bob: ", false, false);
        s.process_request_line(b"topsecret", false);
        assert_eq!(last_tx(&s).redacted, vec![0]);

        // passwd.compromise is not in the list at all: the loose
        // match catches it in session
        s.process_response_line(b"New password: ", false, false);
        s.process_request_line(b"hunter2", false);
        assert_eq!(last_tx(&s).redacted, vec![0]);
    }

    #[test]
    fn test_loose_prompt_does_not_open_an_exchange() {
        // the loose match never starts a login: the first client line
        // stays in the pending redaction of the open command
        let mut s = TelnetState::new();
        realistic_login(&mut s);
        s.process_response_line(b"Enter passphrase for key: ", false, false);
        s.process_request_line(b"sshkeypass", false);
        let tx = last_tx(&s);
        assert!(tx.command);
        assert_eq!(tx.request, b"sshkeypass");
        assert!(tx.redacted.contains(&0));
    }

    #[test]
    fn test_host_login_prompt_opens_the_exchange() {
        // Debian's bannered prompt opens the exchange and the answer
        // is the login, not a redacted line
        let mut s = TelnetState::new();
        s.process_response_line(b"Debian GNU/Linux 12 login: ", false, false);
        assert_eq!(last_tx(&s).state, TelnetProtocolState::LoginPrompt);
        s.process_request_line(b"victor", false);
        assert_eq!(last_tx(&s).login.as_deref(), Some("victor"));
        s.process_response_line(b"Password: ", false, false);
        s.process_request_line(b"pw", false);
        assert_eq!(last_tx(&s).redacted, vec![1]);
    }

    #[test]
    fn test_auth_failure_is_windowed() {
        // without a success marker the session waits for the result;
        // a failure word outside the window after the password is
        // shell output, not the login verdict
        let mut s = TelnetState::new();
        s.process_response_line(b"host login: ", false, false);
        s.process_request_line(b"root", false);
        s.process_response_line(b"Password: ", false, false);
        s.process_request_line(b"pw", false);
        for _ in 0..14 {
            s.process_response_line(b"some banner line", false, false);
        }
        s.process_response_line(b"cat: /etc/shadow: Permission denied", false, false);
        assert_eq!(s.transactions[0].result, TelnetAuth::Pending);
        assert_eq!(s.transactions[0].state, TelnetProtocolState::PasswordSent);
    }

    #[test]
    fn test_typing_after_the_window_infers_no_outcome() {
        // a server that never prints a result line: the outcome the
        // server never told is not invented on the client's behalf.
        // When the failure window elapses the login stays undecided:
        // no result for the policy, no command state, the typed line
        // is not part of the exchange (frames only)
        let mut s = TelnetState::new();
        s.process_response_line(b"host login: ", false, false);
        s.process_request_line(b"root", false);
        s.process_response_line(b"Password: ", false, false);
        s.process_request_line(b"pw", false);
        for _ in 0..14 {
            s.process_response_line(b"some banner line", false, false);
        }
        s.process_request_line(b"uname -a", false);
        assert_eq!(s.transactions[0].result, TelnetAuth::Pending);
        assert_eq!(s.last_auth, None);
        assert!(!last_tx(&s).command);
        assert_eq!(s.transactions[0].request, b"root\npw");
        // the localized failure shape inside the window is still the
        // recognized one. A waiting `login: ` after the window once
        // commands were typed does NOT re-arm: it is some in-session
        // prompt (su, a pager), not a re-login, and re-arming here
        // would complete this still-pending login as a failure on
        // the next unrelated name. The record stays pending, which
        // is what the docs promise for a server that never told
        s.process_response_line(b"login: ", false, true);
        assert!(!last_tx(&s).command);
        assert_eq!(last_tx(&s).state, TelnetProtocolState::PasswordSent);
        assert_eq!(s.transactions[0].result, TelnetAuth::Pending);
        assert_eq!(s.last_auth, None);
    }

    #[test]
    fn test_prompt_rearms_only_before_typing() {
        // with no commands typed, the waiting prompt is the retry
        // loop of the same login and still re-arms
        let mut s = TelnetState::new();
        s.process_response_line(b"host login: ", false, false);
        s.process_request_line(b"root", false);
        s.process_response_line(b"Password: ", false, false);
        s.process_request_line(b"pw", false);
        for _ in 0..14 {
            s.process_response_line(b"some banner line", false, false);
        }
        s.process_response_line(b"login: ", false, true);
        assert_eq!(last_tx(&s).state, TelnetProtocolState::LoginPrompt);
    }

    #[test]
    fn test_password_ended_by_a_lone_cr() {
        // BINARY-mode client: the password ends at a lone CR at the
        // end of the segment; it is complete now, not held. The
        // success that follows must not sit on a pending password,
        // and the LF that arrives first next time is part of that
        // same terminator: it opens no empty line
        let (rem, msg) =
            parser::parse_message(b"secret\r", 4096, false, false, false, false).unwrap();
        assert!(rem.is_empty());
        assert_eq!(
            msg,
            parser::TelnetMessageType::TrailingCr(b"secret".as_slice())
        );
        let mut s = TelnetState::new();
        s.process_response_line(b"host login: ", false, false);
        s.process_request_line(b"root", false);
        s.process_response_line(b"Password: ", false, false);
        s.process_request_line(b"secret", false);
        s.process_response_line(b"Last login: Fri Jan 1 00:00:00 2027", false, false);
        assert_eq!(s.transactions[0].result, TelnetAuth::Success);
        assert!(!s.transactions[0].redacted.is_empty());
    }

    #[test]
    fn test_reprompt_inside_the_window_is_the_failure() {
        // the in-window re-prompt is the no-result-line failure shape
        let mut s = TelnetState::new();
        s.process_response_line(b"host login: ", false, false);
        s.process_request_line(b"root", false);
        s.process_response_line(b"Password: ", false, false);
        s.process_request_line(b"pw", false);
        s.process_response_line(b"Login incorrect", false, false);
        assert_eq!(s.transactions[0].result, TelnetAuth::Failure);
    }

    #[test]
    fn test_echo_login_does_not_restart_the_session() {
        // `echo login:` inside command output is not a re-login: the
        // session stays a shell and the next line is a command
        let mut s = TelnetState::new();
        realistic_login(&mut s);
        s.process_request_line(b"echo login:", false);
        s.process_response_line(b"login:", false, false);
        s.process_request_line(b"whoami", false);
        let tx = last_tx(&s);
        assert!(tx.command);
        assert_eq!(tx.request, b"whoami");
        assert_eq!(s.last_auth, Some(TelnetAuth::Success));

        // the indented user: shape of command output never re-arms
        s.process_request_line(b"cat /etc/passwd", false);
        s.process_response_line(b"  root:x:0:0:root:/root:/bin/bash", false, false);
        s.process_response_line(b"  tel:x:20:20:tel::/home/tel:/bin/sh", false, false);
        assert_eq!(s.last_auth, Some(TelnetAuth::Success));
    }

    #[test]
    fn test_wait_prompt_shape_still_reopens() {
        // the waiting prompt shape closes the command span and opens
        // a new exchange even in the middle of a command
        let mut s = TelnetState::new();
        realistic_login(&mut s);
        s.process_request_line(b"passwd", false);
        assert!(!last_tx(&s).complete);
        s.process_response_line(b"login: ", false, true);
        assert!(s.transactions[s.transactions.len() - 2].complete);
        let tx = last_tx(&s);
        assert!(!tx.command);
        assert_eq!(tx.state, TelnetProtocolState::LoginPrompt);
        s.process_request_line(b"bob", false);
        assert_eq!(last_tx(&s).login.as_deref(), Some("bob"));
    }

    #[test]
    fn test_held_prompt_before_first_command_redacts() {
        // the success banner is up, no command yet, and the server
        // holds an in-session password prompt without a line end:
        // the client line that answers it must not reach the log
        let mut s = TelnetState::new();
        realistic_login(&mut s);
        assert!(!s.command_tx_open());
        s.response_held = b"Enter PASSCODE: ".to_vec();
        s.flush_held_prompt(std::ptr::null_mut());
        s.process_request_line(b"secretanswer", false);
        let tx = last_tx(&s);
        assert!(tx.command);
        assert_eq!(tx.redacted.len(), 1);
    }

    #[test]
    fn test_printed_login_line_is_not_a_relogin() {
        // `cat notes` prints a line that ends in a prompt shape: the
        // line is completed, with a terminator, so it is output; the
        // session stays a shell and the next client line is a command
        let mut s = TelnetState::new();
        realistic_login(&mut s);
        s.process_request_line(b"cat notes", false);
        s.process_response_line(b"please login: ", false, false);
        assert!(last_tx(&s).command);
        assert_eq!(s.last_auth, Some(TelnetAuth::Success));
        s.process_request_line(b"whoami", false);
        assert_eq!(last_tx(&s).request, b"whoami");
        // the same prompt without a line end is the waiting prompt:
        // it reopens the exchange
        s.process_response_line(b"login: ", false, true);
        assert!(!last_tx(&s).command);
        assert_eq!(last_tx(&s).state, TelnetProtocolState::LoginPrompt);
    }

    #[test]
    fn test_clipped_prefix_is_not_a_relogin() {
        // a forced clip is an incomplete line, not a prompt observed
        // waiting at a boundary: a prompt-shaped tail on a clipped
        // held line is output, the session stays a shell
        let mut s = TelnetState::new();
        realistic_login(&mut s);
        s.process_request_line(b"cat notes", false);
        let mut line = vec![b'x'; 4090];
        line.extend_from_slice(b"login: ");
        s.process_response_line(&line, true, true);
        assert!(last_tx(&s).command);
        assert_eq!(s.last_auth, Some(TelnetAuth::Success));
    }

    // reviewer tests for the swallowed terminator half across a split IAC

    #[cfg(test)]
    // A segment that opens with the LF or NUL half of a terminator
    // whose bare CR ended the previous call, and closes inside a
    // control sequence: nothing may be counted twice.
    mod split_after_cr {
        use super::*;
        use crate::core::{STREAM_TOCLIENT, STREAM_TOSERVER};

        fn feed_side(
            s: &mut TelnetState, ts: bool, seg: &[u8], buf: &mut Vec<u8>, need: &mut usize,
        ) {
            buf.extend_from_slice(seg);
            if buf.len() < *need {
                return;
            }
            let r = if ts {
                s.parse_request(
                    std::ptr::null_mut(),
                    &StreamSlice::from_slice(buf, STREAM_TOSERVER, 0),
                    buf,
                )
            } else {
                s.parse_response(
                    std::ptr::null_mut(),
                    &StreamSlice::from_slice(buf, STREAM_TOCLIENT, 0),
                    buf,
                )
            };
            if r.status == 1 {
                *need = r.needed as usize;
                buf.drain(..r.consumed as usize);
            } else {
                *need = 0;
                buf.clear();
            }
        }

        fn login_then(cl: &[&[u8]]) -> Vec<String> {
            let mut s = TelnetState::new();
            let (mut b, mut n, mut b2, mut n2) = (Vec::new(), 0, Vec::new(), 0);
            for (ts, seg) in [
                (false, &b"host login: "[..]),
                (true, b"root\r\n"),
                (false, b"Password: "),
                (true, b"pw\r\n"),
                (false, b"\r\nLast login: Fri Jan 1 00:00:00 2027\r\n$ "),
            ] {
                feed_side(
                    &mut s,
                    ts,
                    seg,
                    if ts { &mut b } else { &mut b2 },
                    if ts { &mut n } else { &mut n2 },
                );
            }
            for seg in cl {
                feed_side(&mut s, true, seg, &mut b, &mut n);
            }
            s.transactions
                .iter()
                .filter(|t| t.command)
                .map(|t| String::from_utf8_lossy(&t.request).into_owned())
                .collect()
        }

        #[test]
        fn test_commands_after_a_lone_cr_segment_end() {
            for (name, segs) in [
                ("control", vec![&b"id\r\n"[..], b"cat /etc/shadow\r\n"]),
                ("lf_next", vec![&b"id\r"[..], b"\ncat /etc/shadow\r\n"]),
                (
                    "split_iac_only",
                    vec![&b"id\r\n"[..], b"cat /etc/shadow\xff", b"\xf1\r\n"],
                ),
                (
                    "lf_next_split_iac",
                    vec![&b"id\r"[..], b"\ncat /etc/shadow\xff", b"\xf1\r\n"],
                ),
                (
                    "nul_next_split_iac",
                    vec![&b"id\r"[..], b"\0cat /etc/shadow\xff", b"\xf1\r\n"],
                ),
                (
                    "lf_next_iac_mid",
                    vec![&b"id\r"[..], b"\ncat /etc/sh\xff", b"\xf1adow\r\n"],
                ),
                (
                    "lf_then_iac",
                    vec![&b"id\r"[..], b"\n\xff", b"\xf1cat /etc/shadow\r\n"],
                ),
                ("lone_cr", vec![&b"id\r"[..], b"cat /etc/shadow\r"]),
                (
                    "lf_alone",
                    vec![&b"id\r"[..], b"\n", b"cat /etc/shadow\r\n"],
                ),
                (
                    "split_opt",
                    vec![&b"id\r"[..], b"\ncat /etc/shadow\xff\xfb", b"\x01\r\n"],
                ),
                (
                    "split_sb",
                    vec![
                        &b"id\r"[..],
                        b"\ncat /etc/shadow\xff\xfa\x18\0xt",
                        b"erm\xff\xf0\r\n",
                    ],
                ),
            ] {
                assert_eq!(login_then(&segs), vec!["id", "cat /etc/shadow"], "{name}");
            }
        }

        /// The same exchange in one piece and split at a lone CR
        /// must attribute identical byte totals, independent of the
        /// parsed line text.
        fn span_totals(segs: &[(&str, &[u8])]) -> (Vec<Vec<u8>>, Vec<i64>) {
            let mut s = TelnetState::new();
            let (mut b, mut n, mut b2, mut n2) = (Vec::new(), 0, Vec::new(), 0);
            for (dir, seg) in segs {
                if *dir == "c" {
                    feed_side(&mut s, true, seg, &mut b, &mut n);
                } else {
                    feed_side(&mut s, false, seg, &mut b2, &mut n2);
                }
            }
            let mut cmds = Vec::new();
            let mut lens = Vec::new();
            for tx in s.transactions.iter() {
                cmds.push(tx.request.clone());
                lens.push(tx.response_len);
            }
            (cmds, lens)
        }

        #[test]
        fn test_span_totals_are_split_independent() {
            let unsplit = span_totals(&[
                ("s", &b"host login: "[..]),
                ("c", b"root\r\n"),
                ("s", b"Password: "),
                ("c", b"pw\r\n"),
                ("s", b"\r\nLast login: Fri Jan 1 00:00:00 2027\r\n$ "),
                ("c", b"id\r\n"),
                ("s", b"uid=0(root)\r\n$ "),
                ("c", b"cat /etc/shadow\r\n"),
                ("s", b"line one\r\nline two\r\n$ "),
            ]);
            // the same stream, but the client's line ends ride the
            // segment boundary: every CR closes a segment and the
            // LF opens the next
            let split = span_totals(&[
                ("s", &b"host login: "[..]),
                ("c", b"root\r\n"),
                ("s", b"Password: "),
                ("c", b"pw\r\n"),
                ("s", b"\r\nLast login: Fri Jan 1 00:00:00 2027\r\n$ "),
                ("c", b"id\r"),
                ("c", b"\n"),
                ("s", b"uid=0(root)\r\n$ "),
                ("c", b"cat /etc/shadow\r"),
                ("c", b"\n"),
                ("s", b"line one\r"),
                ("s", b"\nline two\r\n$ "),
            ]);
            assert_eq!(unsplit, split, "byte attribution differs across CR splits");
        }

        /// A span that closes while the second half of its line
        /// terminator is still in flight keeps the length of its own
        /// bytes: the late byte is never moved into the command that
        /// happens to be open when it arrives. A span that is still
        /// open when the byte lands gets it, which is why
        /// `test_span_totals_are_split_independent` stays exact.
        #[test]
        fn test_late_terminator_stays_with_its_span() {
            let (cmds, lens) = span_totals(&[
                ("s", &b"host login: "[..]),
                ("c", b"root\r\n"),
                ("s", b"Password: "),
                ("c", b"pw\r\n"),
                ("s", b"\r\nLast login: x\r\n$ "),
                ("c", b"id\r\n"),
                ("s", b"uid=0(root)\r"),
                ("c", b"w\r\n"),
                ("s", b"\nsecond\r\n"),
            ]);
            assert_eq!(cmds[1], b"id".to_vec(), "the second command is id");
            // its response span is the CR line: ten bytes of text
            // plus the CR, plus the LF that arrived under the next
            // command -- it stays with the span that owns it
            assert_eq!(lens[1], 12, "the late byte stayed put");
            // the w response totals only its own line, no visitor
            assert_eq!(lens[2], b"second\r\n".len() as i64);
        }

        #[test]
        fn test_results_after_a_lone_cr_segment_end() {
            for (name, segs, want) in [
                (
                    "whole",
                    vec![&b"\r\nLogin incorrect\r\n"[..]],
                    TelnetAuth::Failure,
                ),
                (
                    "lf_split_iac",
                    vec![&b"\r"[..], b"\nLogin incorrect\xff", b"\xf1\r\n"],
                    TelnetAuth::Failure,
                ),
                (
                    "lf_split_mid",
                    vec![&b"\r"[..], b"\nLogin inc\xff", b"\xf1orrect\r\n"],
                    TelnetAuth::Failure,
                ),
                (
                    "lf_split_ok",
                    vec![&b"\r"[..], b"\nLast login: Fri\xff", b"\xf1 Jan 1\r\n"],
                    TelnetAuth::Success,
                ),
            ] {
                let mut s = TelnetState::new();
                let (mut b, mut n) = (Vec::new(), 0usize);
                for (ts, seg) in [
                    (false, &b"host login: "[..]),
                    (true, b"root\r\n"),
                    (false, b"Password: "),
                    (true, b"pw\r\n"),
                ] {
                    feed_side(&mut s, ts, seg, &mut b, &mut n);
                }
                for g in &segs {
                    feed_side(&mut s, false, g, &mut b, &mut n);
                }
                assert_eq!(s.transactions[0].result, want, "{name}");
            }
        }
    }
}
