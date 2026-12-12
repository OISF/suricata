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

use super::{
    connection::{HelloCheck, QuicConnection, RetryDecision},
    crypto::{decrypt_initial, quic_keys_initial, QuicKeys},
    cyu::Cyu,
    frames::{Frame, QuicTlsExtension, StreamTag},
    parser::{QuicData, QuicHeader, QuicType},
};
use crate::conf::conf_get;
use crate::encryption::EncryptionHandling;
use crate::{
    applayer::{self, *},
    direction::Direction,
    flow::{flow_get_last_time, Flow},
    ja4::JA4,
};
use crate::{
    core::{ALPROTO_FAILED, ALPROTO_UNKNOWN, IPPROTO_UDP},
    ja4::JA4Impl,
};
use std::collections::VecDeque;
use std::ffi::CString;
use std::str::FromStr;
use std::time::Duration;
use suricata_sys::sys::{
    AppLayerParserState, AppProto, SCAppLayerParserConfParserEnabled,
    SCAppLayerParserRegisterLogger, SCAppLayerParserStateSetFlag,
    SCAppLayerProtoDetectConfProtoDetectionEnabled,
};
use tls_parser::TlsExtensionType;

pub(super) static mut ALPROTO_QUIC: AppProto = ALPROTO_UNKNOWN;

static mut ENCRYPTION_BYPASS_ENABLED: EncryptionHandling =
    EncryptionHandling::ENCRYPTION_HANDLING_TRACK_ONLY;

const DEFAULT_DCID_LEN: usize = 16;
static mut MAX_CONNECTIONS: usize = 64;
static mut CONNECTION_IDLE_TIMEOUT: u64 = 60;
pub(super) const QUIC_MAX_CRYPTO_FRAG_LEN: u64 = 65535;
/// CRYPTO bytes a single UDP flow may buffer across all its connections.
/// A direction is already bounded by QUIC_MAX_CRYPTO_FRAG_LEN, so this is the
/// bound that keeps many unfinished connections from growing the flow state.
const QUIC_MAX_CRYPTO_BYTES: usize = 2 * QUIC_MAX_CRYPTO_FRAG_LEN as usize;
/// Retained ClientHello copies of one flow, so a new connection reusing an
/// existing connection's IDs can be told apart. Kept apart from the in-flight
/// reassembly budget so copies cannot starve a new handshake; bytes past it
/// are unverifiable, so they prove neither reuse nor continuation.
const QUIC_MAX_RETAINED_HELLOS: usize = 512 * 1024;
/// Maximum failed trial decryptions before exact/recent candidate limiting
/// and an event.
const QUIC_MAX_TRIAL_FAILURES: usize = 128;
/// How often a limited flow gets one full candidate trial cycle. New
/// connections also start a fresh cycle immediately.
const QUIC_TRIAL_LIMIT_INTERVAL: Duration = Duration::from_secs(1);

#[derive(FromPrimitive, Debug, AppLayerEvent)]
pub enum QuicEvent {
    FailedDecrypt,
    ErrorOnData,
    ErrorOnHeader,
    CryptoFragTooLong,
    TooManyConnections,
    /// A Retry was not confirmed: an uncertified complete hello was
    /// inspected, pre-Retry keys authenticated, or an unconfirmed Retry
    /// expired with held records.
    RetryUnconfirmed,
}

#[derive(Debug)]
pub struct QuicTransaction {
    tx_id: u64,
    pub header: QuicHeader,
    pub cyu: Vec<Cyu>,
    pub sni: Option<Vec<u8>>,
    pub ua: Option<Vec<u8>>,
    pub extv: Vec<QuicTlsExtension>,
    pub ja3: Option<String>,
    pub ja4: Option<JA4>,
    pub client: bool,
    /// Placeholder transaction for a datagram without a usable header: the
    /// anomaly carries the event, so the QUIC object is not logged for it.
    pub skip_log: bool,
    tx_data: AppLayerTxData,
}

impl QuicTransaction {
    fn new(
        header: QuicHeader, data: QuicData, sni: Option<Vec<u8>>, ua: Option<Vec<u8>>,
        extv: Vec<QuicTlsExtension>, ja3: Option<String>, ja4: Option<JA4>, client: bool,
    ) -> Self {
        let direction = if client {
            Direction::ToServer
        } else {
            Direction::ToClient
        };
        let cyu = Cyu::generate(&header, &data.frames);
        QuicTransaction {
            tx_id: 0,
            header,
            cyu,
            sni,
            ua,
            extv,
            ja3,
            ja4,
            client,
            skip_log: false,
            tx_data: AppLayerTxData::for_direction(direction),
        }
    }

    fn new_empty(client: bool, header: QuicHeader) -> Self {
        let direction = if client {
            Direction::ToServer
        } else {
            Direction::ToClient
        };
        QuicTransaction {
            tx_id: 0,
            header,
            cyu: Vec::new(),
            sni: None,
            ua: None,
            extv: Vec::new(),
            ja3: None,
            ja4: None,
            client,
            skip_log: false,
            tx_data: AppLayerTxData::for_direction(direction),
        }
    }
}

pub struct QuicState {
    state_data: AppLayerStateData,
    max_tx_id: u64,
    connections: Vec<QuicConnection>,
    max_connections: usize,
    idle_timeout: Duration,
    /// Whether this UDP flow has carried IETF QUIC, even after all contexts expire.
    ietf_seen: bool,
    failed_trials: usize,
    max_failed_trials: usize,
    trial_limit_reached: bool,
    trial_limit_reset_at: Option<Duration>,
    transactions: VecDeque<QuicTransaction>,
}

impl Default for QuicState {
    fn default() -> Self {
        Self {
            state_data: AppLayerStateData::default(),
            max_tx_id: 0,
            connections: Vec::new(),
            max_connections: unsafe { MAX_CONNECTIONS },
            idle_timeout: Duration::from_secs(unsafe { CONNECTION_IDLE_TIMEOUT }),
            ietf_seen: false,
            failed_trials: 0,
            max_failed_trials: QUIC_MAX_TRIAL_FAILURES,
            trial_limit_reached: false,
            trial_limit_reset_at: None,
            transactions: VecDeque::new(),
        }
    }
}

/// Decrypt and parse a client Initial with explicit Initial keys.
fn decrypt_with_keys(
    keys: &QuicKeys, header: &QuicHeader, to_server: bool, packet: &[u8], payload: &[u8],
    hlen: usize,
) -> Option<QuicData> {
    let mut output = Vec::new();
    let len = decrypt_initial(keys, to_server, header, payload, packet, hlen, &mut output).ok()?;
    output.truncate(len);
    QuicData::from_bytes(&output).ok()
}

impl QuicState {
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

    fn get_tx(&mut self, tx_id: u64) -> Option<&QuicTransaction> {
        self.transactions.iter().find(|&tx| tx.tx_id == tx_id + 1)
    }

    fn new_tx(
        &mut self, header: QuicHeader, data: QuicData, sni: Option<Vec<u8>>, ua: Option<Vec<u8>>,
        extb: Vec<QuicTlsExtension>, ja3: Option<String>, ja4: Option<JA4>, client: bool,
        frag_long: bool,
    ) -> u64 {
        let mut tx = QuicTransaction::new(header, data, sni, ua, extb, ja3, ja4, client);
        self.max_tx_id += 1;
        tx.tx_id = self.max_tx_id;
        if frag_long {
            tx.tx_data.set_event(QuicEvent::CryptoFragTooLong as u8);
        }
        self.transactions.push_back(tx);
        self.max_tx_id
    }

    fn handle_frames(&mut self, data: QuicData, header: QuicHeader, to_server: bool) -> u64 {
        let mut sni: Option<Vec<u8>> = None;
        let mut ua: Option<Vec<u8>> = None;
        let mut ja3: Option<String> = None;
        let mut ja4: Option<JA4> = None;
        let mut extv: Vec<QuicTlsExtension> = Vec::new();
        for frame in &data.frames {
            match frame {
                Frame::Stream(s) => {
                    if let Some(tags) = &s.tags {
                        for (tag, value) in tags {
                            if tag == &StreamTag::Sni {
                                sni = Some(value.to_vec());
                            } else if tag == &StreamTag::Uaid {
                                ua = Some(value.to_vec());
                            }
                            if sni.is_some() && ua.is_some() {
                                break;
                            }
                        }
                    }
                }
                Frame::Crypto(c) => {
                    if let Some(ja3str) = &c.ja3 {
                        ja3 = Some(ja3str.clone());
                    }
                    // we only do client fingerprints for now
                    if to_server {
                        // our hash is complete, let's only use strings from
                        // now on
                        if let Some(ref rja4) = c.hs {
                            ja4 = JA4::try_new(rja4);
                        }
                    }
                    for e in &c.extv {
                        if e.etype == TlsExtensionType::ServerName && !e.values.is_empty() {
                            sni = Some(e.values[0].to_vec());
                        }
                    }
                    extv.extend_from_slice(&c.extv);
                }
                _ => {}
            }
        }
        self.new_tx(header, data, sni, ua, extv, ja3, ja4, to_server, false)
    }

    fn handle_frames_with_event(
        &mut self, data: QuicData, header: QuicHeader, to_server: bool, event: QuicEvent,
    ) {
        self.handle_frames(data, header, to_server);
        if let Some(tx) = self.transactions.back_mut() {
            tx.tx_data.set_event(event as u8);
        }
    }

    fn set_event_notx(&mut self, event: QuicEvent, header: QuicHeader, client: bool) {
        let mut tx = QuicTransaction::new_empty(client, header);
        self.max_tx_id += 1;
        tx.tx_id = self.max_tx_id;
        tx.tx_data.set_event(event as u8);
        self.transactions.push_back(tx);
    }

    /// Record an event for a datagram that has no usable header.
    fn set_event_notx_unknown_header(&mut self, event: QuicEvent, client: bool) {
        let mut tx = QuicTransaction::new_empty(client, QuicHeader::unknown());
        self.max_tx_id += 1;
        tx.tx_id = self.max_tx_id;
        tx.skip_log = true;
        tx.tx_data.set_event(event as u8);
        self.transactions.push_back(tx);
    }

    /// Additional ClientHello bytes the flow may retain.
    fn hello_budget(&self) -> usize {
        let used: usize = self
            .connections
            .iter()
            .map(QuicConnection::recorded_client_hello_len)
            .sum();
        QUIC_MAX_RETAINED_HELLOS.saturating_sub(used)
    }

    /// Additional CRYPTO and held-transaction bytes the flow may retain.
    /// Existing connections include the one being processed, so used bytes
    /// are always counted once.
    fn crypto_budget(&self) -> usize {
        let used: usize = self
            .connections
            .iter()
            .map(QuicConnection::retained_bytes)
            .sum();
        QUIC_MAX_CRYPTO_BYTES.saturating_sub(used)
    }

    fn reset_trial_limit(&mut self) {
        self.trial_limit_reached = false;
        self.failed_trials = 0;
        self.trial_limit_reset_at = None;
    }

    fn maybe_reset_trial_limit(&mut self, now: Duration) {
        if self.trial_limit_reached
            && self
                .trial_limit_reset_at
                .is_some_and(|reset_at| now >= reset_at)
        {
            self.reset_trial_limit();
        }
    }

    fn parse(
        &mut self, input: &[u8], to_server: bool, pstate: *mut AppLayerParserState, now: Duration,
    ) -> bool {
        self.maybe_reset_trial_limit(now);
        let timeout = self.idle_timeout;
        let mut held: Vec<_> = Vec::new();
        let mut held_events = Vec::new();
        self.connections.retain_mut(|c| {
            let alive = now.saturating_sub(c.last_seen) < timeout;
            if !alive {
                if let Some(event) = c.take_unconfirmed_for_event() {
                    held_events.push(event);
                }
                held.extend(c.take_pending_txs());
            }
            alive
        });
        for header in held_events {
            // UDP detection inspects transactions in the current packet's
            // direction. An expiry can be noticed on the opposite direction
            // from the held record, so use this packet for the event.
            self.set_event_notx(QuicEvent::RetryUnconfirmed, header, to_server);
        }
        for (h, d, ts) in held {
            self.handle_frames(d, h, ts);
        }
        let mut buf = input;
        let mut first = true;
        // Initial keys derived for coalesced Initials of this datagram, and
        // whether one candidate already failed: further derivations and their
        // events are bounded until the datagram ends.
        let mut derived: Vec<(u32, Vec<u8>, QuicKeys)> = Vec::new();
        let mut failed_candidate = false;
        let mut matched_failed = false;
        while !buf.is_empty() {
            // RFC 9287 grease_quic_bit: an IETF peer may clear the fixed bit on
            // a short-header packet. Once an IETF context exists such a
            // datagram is a short header, not a gQUIC public header; it is
            // skipped without an event.
            if let Some(first) = buf.first() {
                if (first & 0x80) == 0 && (first & 0x40) == 0 && self.ietf_seen {
                    break;
                }
            }
            let Ok((rest, header)) = QuicHeader::from_bytes(buf, DEFAULT_DCID_LEN) else {
                // The next boundary is unknown; discard this datagram, not the
                // flow. Only a datagram whose first packet does not parse is
                // reported: trailing bytes after a parsed packet are common and
                // do not deserve a transaction of their own.
                if first {
                    self.set_event_notx_unknown_header(QuicEvent::ErrorOnHeader, to_server);
                }
                return true;
            };
            first = false;
            // Only long headers carry IETF Initial, Handshake, 0-RTT, Retry
            // or Version Negotiation packets. A gQUIC public header has no
            // long-header form bit either but still carries a plaintext CHLO,
            // so it keeps being parsed.
            if header.ty == QuicType::Short
                || (!header.flags.is_long && header.version_buf.is_empty())
            {
                break;
            }
            let hlen = buf.len() - rest.len();
            let (payload, next) = rest.split_at(header.length as usize);
            let packet = &buf[..hlen + payload.len()];
            if header.ty == QuicType::Retry && !to_server {
                // Cheap ID matching first, then the AEAD integrity check on the
                // most recent candidates only.
                let matches: Vec<_> = self
                    .connections
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| c.retry_candidate(&header))
                    .map(|(i, c)| (c.last_seen, i))
                    .collect();
                let verified: Vec<_> = matches
                    .into_iter()
                    .map(|(_, i)| i)
                    .filter(|i| self.connections[*i].accepts_retry(&header, packet))
                    .collect();
                if let [i] = verified.as_slice() {
                    self.connections[*i].retry(&header, now);
                }
            }
            if header.ty != QuicType::Initial {
                // Non-Initial packets cannot introduce a connection. A CID
                // learned only from encrypted 1-RTT traffic is also unknown here.
                if header.ty != QuicType::VersionNegotiation
                    && !header.version.is_gquic()
                    && !self.connections.is_empty()
                    && !self
                        .connections
                        .iter()
                        .any(|c| c.matches(&header, to_server) && !c.hello_done(to_server))
                {
                    buf = next;
                    continue;
                }
                self.new_tx(
                    header,
                    QuicData {
                        frames: Vec::new(),
                        payload_len: 0,
                    },
                    None,
                    None,
                    Vec::new(),
                    None,
                    None,
                    to_server,
                    false,
                );
                buf = next;
                continue;
            }

            let mut candidates: Vec<_> = self
                .connections
                .iter()
                .enumerate()
                .filter(|(_, c)| c.matches(&header, to_server))
                .map(|(i, c)| (c.last_seen, i))
                .collect();
            let mut reused: Option<QuicConnection> = None;
            if let [(_, i)] = candidates.as_slice() {
                let i = *i;
                // While a Retry is unconfirmed and its hold is active, use
                // the fallback decoder below. The reuse path must not discard
                // its snapshot. After release, normal reuse rules apply.
                if self.connections[i].hello_done(to_server)
                    && (!self.connections[i].unconfirmed() || self.connections[i].retry_released())
                {
                    let decoded = if to_server {
                        self.connections[i]
                            .decode(&header, to_server, packet, payload, hlen)
                            .ok()
                    } else {
                        None
                    };
                    if let Some(data) = decoded {
                        // Same Initial keys: retransmission, continuation, or a
                        // ClientHello changed at an offset already received.
                        let check = self.connections[i].check_client_hello(&data);
                        if check == HelloCheck::Same
                            || (check == HelloCheck::Unverifiable && self.connections[i].settled())
                        {
                            self.connections[i].touch(now);
                            buf = next;
                            continue;
                        }
                        if check == HelloCheck::Changed {
                            self.set_event_notx(QuicEvent::ErrorOnData, header.clone(), to_server);
                        }
                        // A new handshake on the same key context. Give it an
                        // empty CRYPTO state: it must assemble from its own
                        // bytes, never from the old transcript.
                        let mut connection = self.connections.remove(i);
                        connection.restart_with_keys(&header, now, None);
                        reused = Some(connection);
                        candidates.clear();
                    }
                    if reused.is_none() && to_server {
                        // The context keys do not authenticate it: a new
                        // client connection reusing the IDs with its own
                        // DCID. Only a client starts a new handshake this
                        // way: taking the path for a server Initial would
                        // restart the context on repeated IDs that prove
                        // nothing, then drop it while rejecting the packet,
                        // losing an unfinished ClientHello without an event.
                        let version = u32::from(header.version);
                        let keys = derived
                            .iter()
                            .find(|(v, d, _)| *v == version && *d == header.dcid)
                            .map(|(_, _, keys)| keys.clone())
                            .or_else(|| {
                                if failed_candidate {
                                    return None;
                                }
                                let keys = quic_keys_initial(version, &header.dcid)?;
                                derived.push((version, header.dcid.clone(), keys.clone()));
                                Some(keys)
                            });
                        if let Some(keys) = keys {
                            if let Some(data) =
                                decrypt_with_keys(&keys, &header, to_server, packet, payload, hlen)
                            {
                                let check = self.connections[i].check_client_hello(&data);
                                if check == HelloCheck::Same
                                    || (check == HelloCheck::Unverifiable
                                        && self.connections[i].settled())
                                {
                                    self.connections[i].touch(now);
                                    buf = next;
                                    continue;
                                }
                                if check == HelloCheck::Changed {
                                    self.set_event_notx(
                                        QuicEvent::ErrorOnData,
                                        header.clone(),
                                        to_server,
                                    );
                                }
                                let mut connection = self.connections.remove(i);
                                connection.restart_with_keys(&header, now, Some(keys));
                                reused = Some(connection);
                                candidates.clear();
                            }
                        }
                    }
                }
            }

            let mut selected = None;
            let mut ambiguous = false;
            let mut error = QuicEvent::FailedDecrypt;
            let has_candidates = !candidates.is_empty();
            if !has_candidates && to_server {
                // The first server Initial may be absent from a partial capture.
                // Try retained keys before deriving new ones from the changed
                // DCID. These loose candidates must not block a new connection
                // or skip decryption based on an already completed Hello.
                candidates.extend(
                    self.connections
                        .iter()
                        .enumerate()
                        .filter(|(_, c)| c.may_match_client_initial(&header))
                        .map(|(i, c)| (c.last_seen, i)),
                );
            }
            // Try every matching connection before the failure limit. After
            // it, prioritize exact ID matches and then four recent candidates
            // to bound work without disabling new connections.
            let trial_candidates = if self.trial_limit_reached {
                let mut exact = Vec::new();
                let mut recent = Vec::new();
                for candidate in candidates {
                    if self.connections[candidate.1].exact_id_match(&header, to_server) {
                        exact.push(candidate);
                    } else {
                        recent.push(candidate);
                    }
                }
                exact.sort_by_key(|(last_seen, _)| *last_seen);
                exact.truncate(4);
                recent.sort_by_key(|(last_seen, _)| std::cmp::Reverse(*last_seen));
                recent.truncate(4);
                exact.into_iter().chain(recent).collect()
            } else {
                candidates
            };
            for (_, i) in trial_candidates {
                match self.connections[i]
                    .decode_with_retry_fallback(&header, to_server, packet, payload, hlen)
                {
                    Ok(data) => {
                        if selected.is_some() {
                            ambiguous = true;
                            break;
                        }
                        if self.connections[i].take_retry_unconfirmed(false) {
                            // The Retry was not confirmed: its packets were
                            // held back from detection and EVE, and the hold
                            // is dropped now. Only the event surfaces.
                            self.set_event_notx(
                                QuicEvent::RetryUnconfirmed,
                                header.clone(),
                                to_server,
                            );
                        }
                        selected = Some((i, data));
                    }
                    Err(e) => {
                        error = e;
                        self.failed_trials = self.failed_trials.saturating_add(1);
                        if self.failed_trials >= self.max_failed_trials && !self.trial_limit_reached
                        {
                            self.trial_limit_reached = true;
                            self.trial_limit_reset_at =
                                Some(now.saturating_add(QUIC_TRIAL_LIMIT_INTERVAL));
                            matched_failed = true;
                            self.set_event_notx(
                                QuicEvent::FailedDecrypt,
                                header.clone(),
                                to_server,
                            );
                            break;
                        }
                    }
                }
            }
            if ambiguous {
                self.set_event_notx(QuicEvent::ErrorOnData, header, to_server);
                break;
            }

            let (i, mut data) = if let Some(found) = selected {
                found
            } else if to_server || !header.flags.is_long {
                let mut connection = match reused.take() {
                    Some(connection) => connection,
                    None => {
                        let version = u32::from(header.version);
                        let cached = derived
                            .iter()
                            .find(|(v, d, _)| *v == version && *d == header.dcid)
                            .map(|(_, _, keys)| keys.clone());
                        match cached {
                            Some(keys) => QuicConnection::with_keys(&header, now, Some(keys)),
                            None if failed_candidate => {
                                buf = next;
                                continue;
                            }
                            None => {
                                let connection = QuicConnection::new(&header, now);
                                if let Some(keys) = connection.initial_keys() {
                                    derived.push((version, header.dcid.clone(), keys.clone()));
                                }
                                connection
                            }
                        }
                    }
                };
                if !connection.supported(&header) {
                    self.new_tx(
                        header,
                        QuicData {
                            frames: Vec::new(),
                            payload_len: 0,
                        },
                        None,
                        None,
                        Vec::new(),
                        None,
                        None,
                        to_server,
                        false,
                    );
                    break;
                }
                let mut data = match connection.decode(&header, to_server, packet, payload, hlen) {
                    Ok(data) => data,
                    Err(e) => {
                        // Keep parsing the rest of the datagram: a junk Initial
                        // must not hide a real one behind it. The event is
                        // bounded to one per datagram.
                        if !failed_candidate && !matched_failed {
                            self.set_event_notx(e, header, to_server);
                        }
                        failed_candidate = true;
                        buf = next;
                        continue;
                    }
                };
                // Validate before admitting a connection or evicting an old record.
                let mut budget = self.crypto_budget();
                let mut hello_budget = self.hello_budget();
                if let Err(e) = connection.ingest(
                    &mut data,
                    &header,
                    to_server,
                    now,
                    &mut budget,
                    &mut hello_budget,
                ) {
                    self.set_event_notx(e, header, to_server);
                    break;
                }
                if let Some(replace) = connection.take_conflict_pending() {
                    self.set_event_notx(QuicEvent::ErrorOnData, header.clone(), to_server);
                    if !replace {
                        buf = next;
                        continue;
                    }
                }
                if self.connections.len() >= self.max_connections {
                    if let Some(oldest) = self
                        .connections
                        .iter()
                        .enumerate()
                        .filter(|(_, c)| c.evictable())
                        .min_by_key(|(_, c)| c.last_seen)
                        .map(|(i, _)| i)
                    {
                        let mut evicted = self.connections.remove(oldest);
                        if evicted.unconfirmed() && !evicted.retry_released() {
                            // Never expose uncertified held client records on
                            // eviction. Emit if no earlier event was emitted.
                            if let Some(event_header) = evicted.take_unconfirmed_for_event() {
                                self.set_event_notx(
                                    QuicEvent::RetryUnconfirmed,
                                    event_header,
                                    to_server,
                                );
                            }
                        } else {
                            for (h, d, ts) in evicted.take_pending_txs() {
                                self.handle_frames(d, h, ts);
                            }
                        }
                    } else {
                        self.set_event_notx(QuicEvent::TooManyConnections, header, to_server);
                        break;
                    }
                }
                self.ietf_seen |= connection.is_ietf();
                // A new handshake gets a fresh full trial cycle. This keeps
                // older real connections reachable after a decoy fan-out.
                self.reset_trial_limit();
                self.connections.push(connection);
                self.handle_frames(data, header, to_server);
                buf = next;
                continue;
            } else {
                // Without a matching client Initial, server Initial keys cannot
                // be recovered. This is expected with partial captures.
                if has_candidates {
                    // A matched Initial can fail authentication while a later
                    // coalesced packet is valid. Report one event per datagram,
                    // then continue at the known packet boundary.
                    if !failed_candidate && !matched_failed && !self.trial_limit_reached {
                        self.set_event_notx(error, header.clone(), to_server);
                    }
                    matched_failed = true;
                    buf = next;
                    continue;
                }
                buf = next;
                continue;
            };

            let held_now = self.connections[i].unconfirmed()
                && !self.connections[i].retry_released()
                && !self.connections[i].settled();
            if !self.connections[i].hello_done(to_server) || held_now {
                let mut budget = self.crypto_budget();
                let mut hello_budget = self.hello_budget();
                match self.connections[i].ingest(
                    &mut data,
                    &header,
                    to_server,
                    now,
                    &mut budget,
                    &mut hello_budget,
                ) {
                    Ok(()) => {
                        if let Some(replace) = self.connections[i].take_conflict_pending() {
                            self.set_event_notx(QuicEvent::ErrorOnData, header.clone(), to_server);
                            if !replace {
                                buf = next;
                                continue;
                            }
                        }
                        if self.connections[i].unconfirmed()
                            && !self.connections[i].retry_released()
                        {
                            // Client records under unconfirmed Retry keys stay
                            // retractable: any attacker who forged the Retry can
                            // forge their decryption. Server responses remain
                            // visible while the client hello is incomplete. A
                            // to-server packet whose CRYPTO continues the
                            // pre-Retry stream can release the certified hold.
                            match self.connections[i].retry_decision(to_server) {
                                RetryDecision::Release => {
                                    self.connections[i].release_retry();
                                    for (h, d, ts) in self.connections[i].take_pending_txs() {
                                        self.handle_frames(d, h, ts);
                                    }
                                    self.handle_frames(data, header, to_server);
                                }
                                RetryDecision::ReleaseServer => {
                                    // The server response is visible, while
                                    // incomplete client records stay held.
                                    self.handle_frames(data, header, to_server);
                                }
                                RetryDecision::InspectUnconfirmed => {
                                    if self.connections[i].take_retry_unconfirmed(true) {
                                        self.handle_frames_with_event(
                                            data,
                                            header,
                                            to_server,
                                            QuicEvent::RetryUnconfirmed,
                                        );
                                    } else {
                                        self.handle_frames(data, header, to_server);
                                    }
                                }
                                RetryDecision::Hold => {
                                    let flushed = self.connections[i].note_pending_tx(
                                        header.clone(),
                                        data,
                                        to_server,
                                        &mut budget,
                                    );
                                    for (h, d, ts) in flushed {
                                        self.handle_frames(d, h, ts);
                                    }
                                }
                            }
                        } else {
                            self.handle_frames(data, header, to_server);
                        }
                    }
                    Err(e) => {
                        self.set_event_notx(e, header, to_server);
                        break;
                    }
                }
            }
            buf = next;
        }
        self.apply_encryption_policy(pstate);
        true
    }

    fn apply_encryption_policy(&self, pstate: *mut AppLayerParserState) {
        if pstate.is_null()
            || self.connections.is_empty()
            || !self.connections.iter().all(QuicConnection::complete)
        {
            return;
        }
        // Keep UDP application parsing alive for future connections. Explicit
        // bypass remains a flow-wide opt-out of subsequent connection inspection.
        let flags = self.encryption_flags(unsafe { ENCRYPTION_BYPASS_ENABLED });
        if flags != 0 {
            unsafe {
                SCAppLayerParserStateSetFlag(pstate, flags);
            }
        }
    }

    fn encryption_flags(&self, handling: EncryptionHandling) -> u16 {
        if self.connections.is_empty() || !self.connections.iter().all(QuicConnection::complete) {
            return 0;
        }
        match handling {
            EncryptionHandling::ENCRYPTION_HANDLING_TRACK_ONLY => {
                APP_LAYER_PARSER_NO_INSPECTION_PAYLOAD
            }
            EncryptionHandling::ENCRYPTION_HANDLING_BYPASS => {
                APP_LAYER_PARSER_NO_INSPECTION | APP_LAYER_PARSER_BYPASS_READY
            }
            _ => 0,
        }
    }
}

extern "C" fn quic_state_new(
    _orig_state: *mut std::os::raw::c_void, _orig_proto: AppProto,
) -> *mut std::os::raw::c_void {
    let state = QuicState::new();
    let boxed = Box::new(state);
    return Box::into_raw(boxed) as *mut _;
}

extern "C" fn quic_state_free(state: *mut std::os::raw::c_void) {
    // Just unbox...
    std::mem::drop(unsafe { Box::from_raw(state as *mut QuicState) });
}

unsafe extern "C" fn quic_state_tx_free(state: *mut std::os::raw::c_void, tx_id: u64) {
    let state = cast_pointer!(state, QuicState);
    state.free_tx(tx_id);
}

unsafe extern "C" fn quic_probing_parser(
    _flow: *const Flow, _direction: u8, input: *const u8, input_len: u32, _rdir: *mut u8,
) -> AppProto {
    if input.is_null() {
        return ALPROTO_UNKNOWN;
    }
    let slice = build_slice!(input, input_len as usize);

    if QuicHeader::from_bytes(slice, DEFAULT_DCID_LEN).is_ok() {
        return ALPROTO_QUIC;
    } else {
        return ALPROTO_FAILED;
    }
}

unsafe extern "C" fn quic_parse_tc(
    flow: *mut Flow, state: *mut std::os::raw::c_void, pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, QuicState);
    let buf = stream_slice.as_slice();

    if state.parse(buf, false, pstate, flow_get_last_time(&*flow)) {
        return AppLayerResult::ok();
    } else {
        return AppLayerResult::err();
    }
}

unsafe extern "C" fn quic_parse_ts(
    flow: *mut Flow, state: *mut std::os::raw::c_void, pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, QuicState);
    let buf = stream_slice.as_slice();

    if state.parse(buf, true, pstate, flow_get_last_time(&*flow)) {
        return AppLayerResult::ok();
    } else {
        return AppLayerResult::err();
    }
}

unsafe extern "C" fn quic_state_get_tx(
    state: *mut std::os::raw::c_void, tx_id: u64,
) -> *mut std::os::raw::c_void {
    let state = cast_pointer!(state, QuicState);
    match state.get_tx(tx_id) {
        Some(tx) => {
            return tx as *const _ as *mut _;
        }
        None => {
            return std::ptr::null_mut();
        }
    }
}

unsafe extern "C" fn quic_state_get_tx_count(state: *mut std::os::raw::c_void) -> u64 {
    let state = cast_pointer!(state, QuicState);
    return state.max_tx_id;
}

unsafe extern "C" fn quic_tx_get_alstate_progress(
    tx: *mut std::os::raw::c_void, _direction: u8,
) -> std::os::raw::c_int {
    let _tx = cast_pointer!(tx, QuicTransaction);
    return 1;
}

export_tx_data_get!(quic_get_tx_data, QuicTransaction);
export_state_data_get!(quic_get_state_data, QuicState);

// Parser name as a C style string.
const PARSER_NAME: &[u8] = b"quic\0";

impl State<QuicTransaction> for QuicState {
    fn get_transaction_count(&self) -> usize {
        self.transactions.len()
    }

    fn get_transaction_by_index(&self, index: usize) -> Option<&QuicTransaction> {
        self.transactions.get(index)
    }
}

impl Transaction for QuicTransaction {
    fn id(&self) -> u64 {
        self.tx_id
    }
}

#[no_mangle]
pub unsafe extern "C" fn SCRegisterQuicParser() {
    let default_port = CString::new("[443,80]").unwrap();
    let parser = RustParser {
        name: PARSER_NAME.as_ptr() as *const std::os::raw::c_char,
        default_port: default_port.as_ptr(),
        ipproto: IPPROTO_UDP,
        probe_ts: Some(quic_probing_parser),
        probe_tc: Some(quic_probing_parser),
        min_depth: 0,
        max_depth: 16,
        state_new: quic_state_new,
        state_free: quic_state_free,
        tx_free: quic_state_tx_free,
        parse_ts: quic_parse_ts,
        parse_tc: quic_parse_tc,
        get_tx_count: quic_state_get_tx_count,
        get_tx: quic_state_get_tx,
        tx_comp_st_ts: 1,
        tx_comp_st_tc: 1,
        tx_get_progress: quic_tx_get_alstate_progress,
        get_eventinfo: Some(QuicEvent::get_event_info),
        get_eventinfo_byid: Some(QuicEvent::get_event_info_by_id),
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: None,
        get_tx_iterator: Some(applayer::state_get_tx_iterator::<QuicState, QuicTransaction>),
        get_tx_data: quic_get_tx_data,
        get_state_data: quic_get_state_data,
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
        ALPROTO_QUIC = alproto;
        if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
            let _ = AppLayerRegisterParser(&parser, alproto);
            if let Some(value) = conf_get("app-layer.protocols.quic.max-connections") {
                match value.parse::<usize>().ok().filter(|n| *n > 0) {
                    Some(n) => MAX_CONNECTIONS = n,
                    None => {
                        SCFatalErrorOnInit!("Invalid quic.max-connections");
                    }
                }
            }
            if let Some(value) = conf_get("app-layer.protocols.quic.connection-idle-timeout") {
                match value.parse::<u64>().ok().filter(|n| *n > 0) {
                    Some(n) => CONNECTION_IDLE_TIMEOUT = n,
                    None => {
                        SCFatalErrorOnInit!("Invalid quic.connection-idle-timeout");
                    }
                }
            }
            if let Some(val) = conf_get("app-layer.protocols.quic.encryption-handling") {
                if let Ok(eh) = EncryptionHandling::from_str(val) {
                    unsafe { ENCRYPTION_BYPASS_ENABLED = eh };
                } else {
                    SCFatalErrorOnInit!("Unknown value {} for quic.encryption-handling.", val);
                }
            }
        }
        SCLogDebug!("Rust quic parser registered.");
        SCAppLayerParserRegisterLogger(IPPROTO_UDP, ALPROTO_QUIC);
    } else {
        SCLogDebug!("Protocol detector and parser disabled for quic.");
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
