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
    crypto::{initial_salt, quic_keys_initial, QuicKeys, AES128_KEY_LEN},
    cyu::Cyu,
    frames::{Frame, QuicTlsExtension, StreamTag},
    parser::{quic_pkt_num, QuicData, QuicHeader, QuicType},
};
use crate::conf::conf_get;
use crate::encryption::EncryptionHandling;
use crate::{
    applayer::{self, *},
    direction::Direction,
    flow::Flow,
    ja4::JA4,
};
use crate::{
    core::{ALPROTO_FAILED, ALPROTO_UNKNOWN, IPPROTO_UDP},
    ja4::JA4Impl,
};
use std::collections::VecDeque;
use std::ffi::CString;
use std::str::FromStr;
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
const PKT_NUM_BUF_MAX_LEN: usize = 4;
const MIN_PROTECTED_INITIAL_LEN: usize = PKT_NUM_BUF_MAX_LEN + AES128_KEY_LEN;
pub(super) const QUIC_MAX_CRYPTO_FRAG_LEN: u64 = 65535;

#[derive(FromPrimitive, Debug, AppLayerEvent)]
pub enum QuicEvent {
    FailedDecrypt,
    ErrorOnData,
    ErrorOnHeader,
    CryptoFragTooLong,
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
            tx_data: AppLayerTxData::for_direction(direction),
        }
    }
}

struct RetiredInitial {
    version: u32,
    client_scid: Vec<u8>,
    initial_dcid: Vec<u8>,
    server_scid: Option<Vec<u8>>,
    client_hello_hash: Option<[u8; 32]>,
}

struct PendingClientHello {
    version: u32,
    scid: Vec<u8>,
    dcid: Vec<u8>,
    data: Vec<u8>,
    received: u32,
}

impl PendingClientHello {
    fn matches(&self, header: &QuicHeader) -> bool {
        self.version == u32::from(header.version)
            && self.scid == header.scid
            && self.dcid == header.dcid
    }
}

impl RetiredInitial {
    fn matches(&self, header: &QuicHeader) -> bool {
        self.version == u32::from(header.version)
            && self.client_scid == header.scid
            && (self.initial_dcid == header.dcid
                || self.server_scid.as_deref() == Some(header.dcid.as_slice()))
    }
}

pub struct QuicState {
    state_data: AppLayerStateData,
    max_tx_id: u64,
    // This state tracks one QUIC handshake at a time. Supporting concurrent
    // handshakes in the same UDP flow is follow-up work:
    // https://redmine.openinfosecfoundation.org/issues/9228
    keys: Option<QuicKeys>,
    /// crypto fragment data already seen and reassembled to client
    crypto_frag_tc: Vec<u8>,
    /// number of bytes set in crypto fragment data to client
    crypto_fraglen_tc: u32,
    /// crypto fragment data already seen and reassembled to server
    crypto_frag_ts: Vec<u8>,
    /// number of bytes set in crypto fragment data to server
    crypto_fraglen_ts: u32,
    hello_tc: bool,
    hello_ts: bool,
    client_scid: Option<Vec<u8>>,
    client_initial_dcid: Option<Vec<u8>>,
    server_scid: Option<Vec<u8>>,
    initial_version: u32,
    client_hello_hash: Option<[u8; 32]>,
    retired_initial: Option<RetiredInitial>,
    pending_client_hello: Option<PendingClientHello>,
    pending_retry_dcid: Option<Vec<u8>>,
    has_retried: bool,
    transactions: VecDeque<QuicTransaction>,
}

impl Default for QuicState {
    fn default() -> Self {
        Self {
            state_data: AppLayerStateData::default(),
            max_tx_id: 0,
            keys: None,
            crypto_frag_tc: Vec::new(),
            crypto_frag_ts: Vec::new(),
            crypto_fraglen_tc: 0,
            crypto_fraglen_ts: 0,
            hello_tc: false,
            hello_ts: false,
            client_scid: None,
            client_initial_dcid: None,
            server_scid: None,
            initial_version: 0,
            client_hello_hash: None,
            retired_initial: None,
            pending_client_hello: None,
            pending_retry_dcid: None,
            has_retried: false,
            transactions: VecDeque::new(),
        }
    }
}

impl QuicState {
    fn new() -> Self {
        Self::default()
    }

    fn is_new_client_initial(&self, header: &QuicHeader) -> bool {
        let dcid = Some(header.dcid.as_slice());
        self.initial_version != u32::from(header.version)
            || self.client_scid.as_deref() != Some(header.scid.as_slice())
            || (self.client_initial_dcid.as_deref() != dcid && self.server_scid.as_deref() != dcid)
    }

    fn reset_for_new_client_initial(&mut self, header: &QuicHeader) {
        let after_retry = self.pending_retry_dcid.take().as_deref() == Some(header.dcid.as_slice())
            && self.client_scid.as_deref() == Some(header.scid.as_slice())
            && self.initial_version == u32::from(header.version);
        // Forget the previous connection state only after the new Initial has
        // been successfully decrypted and parsed. Retain only its IDs to
        // recognize late retransmissions.
        if self.keys.is_some() {
            if let (Some(client_scid), Some(initial_dcid)) =
                (self.client_scid.take(), self.client_initial_dcid.take())
            {
                self.retired_initial = Some(RetiredInitial {
                    version: self.initial_version,
                    client_scid,
                    initial_dcid,
                    server_scid: self.server_scid.take(),
                    client_hello_hash: self.client_hello_hash,
                });
            }
        }
        self.client_scid = Some(header.scid.clone());
        self.client_initial_dcid = Some(header.dcid.clone());
        self.server_scid = None;
        self.initial_version = header.version.into();
        self.crypto_frag_tc.clear();
        self.crypto_frag_ts.clear();
        self.crypto_fraglen_tc = 0;
        self.crypto_fraglen_ts = 0;
        self.hello_tc = false;
        self.hello_ts = false;
        self.client_hello_hash = None;
        self.pending_client_hello = None;
        self.has_retried = after_retry;
    }

    fn confirms_reused_client_initial(&mut self, header: &QuicHeader, data: &QuicData) -> bool {
        if let Some(hash) = data.frames.iter().find_map(|frame| match frame {
            Frame::Crypto(crypto) => crypto.client_hello_hash,
            _ => None,
        }) {
            self.pending_client_hello = None;
            return self.client_hello_hash != Some(hash)
                && !self.retired_initial.as_ref().is_some_and(|retired| {
                    retired.matches(header) && retired.client_hello_hash == Some(hash)
                });
        }

        // Keep ambiguous fragments separate from the active connection until
        // a complete ClientHello can be checked for retransmission.
        if let Some(Frame::CryptoFrag(frag)) = data.frames.last() {
            if frag.length < QUIC_MAX_CRYPTO_FRAG_LEN {
                self.pending_client_hello = Some(PendingClientHello {
                    version: header.version.into(),
                    scid: header.scid.clone(),
                    dcid: header.dcid.clone(),
                    data: frag.data.clone(),
                    received: frag.offset as u32,
                });
            }
        }
        false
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
    ) {
        let mut tx = QuicTransaction::new(header, data, sni, ua, extb, ja3, ja4, client);
        self.max_tx_id += 1;
        tx.tx_id = self.max_tx_id;
        if frag_long {
            tx.tx_data.set_event(QuicEvent::CryptoFragTooLong as u8);
        }
        self.transactions.push_back(tx);
    }

    fn decrypt(
        keys: &QuicKeys, to_server: bool, header: &QuicHeader, framebuf: &[u8], buf: &[u8],
        hlen: usize, output: &mut Vec<u8>,
    ) -> Result<usize, ()> {
        let hkey = if to_server {
            &keys.remote.header
        } else {
            &keys.local.header
        };
        if framebuf.len() < MIN_PROTECTED_INITIAL_LEN {
            return Err(());
        }
        let h2len = hlen + usize::from(header.length);
        let mut h2 = Vec::with_capacity(h2len);
        h2.extend_from_slice(&buf[..h2len]);
        let mut h20 = h2[0];
        let mut pktnum_buf = Vec::with_capacity(PKT_NUM_BUF_MAX_LEN);
        pktnum_buf.extend_from_slice(&h2[hlen..hlen + PKT_NUM_BUF_MAX_LEN]);
        let r1 = hkey.decrypt_in_place(
            &h2[hlen + PKT_NUM_BUF_MAX_LEN..hlen + PKT_NUM_BUF_MAX_LEN + AES128_KEY_LEN],
            &mut h20,
            &mut pktnum_buf,
        );
        if r1.is_err() {
            return Err(());
        }
        // mutate one at a time
        h2[0] = h20;
        let _ = &h2[hlen..hlen + 1 + ((h20 & 3) as usize)]
            .copy_from_slice(&pktnum_buf[..1 + ((h20 & 3) as usize)]);
        let pkt_num = quic_pkt_num(&h2[hlen..hlen + 1 + ((h20 & 3) as usize)]);
        if framebuf.len() < 1 + ((h20 & 3) as usize) {
            return Err(());
        }
        output.extend_from_slice(&framebuf[1 + ((h20 & 3) as usize)..]);
        let pkey = if to_server {
            &keys.remote.packet
        } else {
            &keys.local.packet
        };
        let r = pkey.decrypt_in_place(pkt_num, &h2[..hlen + 1 + ((h20 & 3) as usize)], output);
        if let Ok(r2) = r {
            return Ok(r2.len());
        }
        return Err(());
    }

    fn encryption_flags(mode: EncryptionHandling) -> u16 {
        match mode {
            EncryptionHandling::ENCRYPTION_HANDLING_TRACK_ONLY => {
                APP_LAYER_PARSER_NO_INSPECTION_PAYLOAD
            }
            EncryptionHandling::ENCRYPTION_HANDLING_BYPASS => {
                APP_LAYER_PARSER_NO_INSPECTION | APP_LAYER_PARSER_BYPASS_READY
            }
            EncryptionHandling::ENCRYPTION_HANDLING_FULL => 0,
        }
    }

    fn handle_frames(
        &mut self, data: QuicData, header: QuicHeader, to_server: bool,
        pstate: *mut AppLayerParserState,
    ) {
        let mut sni: Option<Vec<u8>> = None;
        let mut ua: Option<Vec<u8>> = None;
        let mut ja3: Option<String> = None;
        let mut ja4: Option<JA4> = None;
        let mut extv: Vec<QuicTlsExtension> = Vec::new();
        let mut frag_long = false;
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
                Frame::CryptoFrag(frag) => {
                    // means we had some fragments but not full TLS hello
                    // save it for a later packet
                    if to_server {
                        // use a hardcoded limit to not grow indefinitely
                        if frag.length < QUIC_MAX_CRYPTO_FRAG_LEN {
                            self.crypto_frag_ts.clone_from(&frag.data);
                            self.crypto_fraglen_ts = frag.offset as u32;
                        } else {
                            frag_long = true;
                        }
                    } else if frag.length < QUIC_MAX_CRYPTO_FRAG_LEN {
                        self.crypto_frag_tc.clone_from(&frag.data);
                        self.crypto_fraglen_tc = frag.offset as u32;
                    } else {
                        frag_long = true;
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
                    if to_server {
                        self.hello_ts = true;
                        if self.client_hello_hash.is_none() {
                            self.client_hello_hash = c.client_hello_hash;
                        }
                    } else {
                        self.hello_tc = true;
                    }
                    if self.hello_tc && self.hello_ts {
                        // Track-only preserves QUIC transaction inspection on this flow.
                        let flags = Self::encryption_flags(unsafe { ENCRYPTION_BYPASS_ENABLED });
                        if flags != 0 {
                            unsafe {
                                SCAppLayerParserStateSetFlag(pstate, flags);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        self.new_tx(header, data, sni, ua, extv, ja3, ja4, to_server, frag_long);
    }

    fn set_event_notx(&mut self, event: QuicEvent, header: QuicHeader, client: bool) {
        let mut tx = QuicTransaction::new_empty(client, header);
        self.max_tx_id += 1;
        tx.tx_id = self.max_tx_id;
        tx.tx_data.set_event(event as u8);
        self.transactions.push_back(tx);
    }

    fn parse(&mut self, input: &[u8], to_server: bool, pstate: *mut AppLayerParserState) -> bool {
        // so as to loop over multiple quic headers in one packet
        let mut buf = input;
        let mut tried_candidate_keys = false;
        while !buf.is_empty() {
            match QuicHeader::from_bytes(buf, DEFAULT_DCID_LEN) {
                Ok((rest, header)) => {
                    if header.ty == QuicType::Short {
                        return true;
                    }
                    let (mut framebuf, next_buf) = rest.split_at(header.length.into());
                    if !to_server
                        && matches!(header.ty, QuicType::Initial | QuicType::Retry)
                        && !header.version.is_gquic()
                        && self.client_scid.as_ref().is_some_and(|scid| {
                            *scid != header.dcid
                                || self.initial_version != u32::from(header.version)
                                || self
                                    .server_scid
                                    .as_ref()
                                    .is_some_and(|id| *id != header.scid)
                        })
                    {
                        // The server packet belongs to a different connection on this flow.
                        buf = next_buf;
                        continue;
                    }
                    let client_initial = to_server && header.ty == QuicType::Initial;
                    let new_client_initial = client_initial && self.is_new_client_initial(&header);
                    let matches_retired = new_client_initial
                        && self
                            .retired_initial
                            .as_ref()
                            .is_some_and(|ids| ids.matches(&header));
                    let matches_completed = client_initial && !new_client_initial && self.hello_ts;
                    let reused_ids = matches_retired || matches_completed;
                    if reused_ids && !(self.hello_tc && self.hello_ts && self.keys.is_some()) {
                        buf = next_buf;
                        continue;
                    }
                    if ((to_server && self.hello_ts) || (!to_server && self.hello_tc))
                        && !client_initial
                    {
                        // Payload is encrypted after the Hello.
                        return true;
                    }
                    if !to_server
                        && self.keys.is_some()
                        && header.ty == QuicType::Retry
                        && !self.has_retried
                        && self.pending_retry_dcid.is_none()
                    {
                        // Keep the current keys until the client confirms the Retry
                        // with an Initial that authenticates under the new keys.
                        self.pending_retry_dcid = Some(header.scid.clone());
                    }
                    if header.ty != QuicType::Initial {
                        // only version is interesting, no frames
                        self.new_tx(
                            header,
                            QuicData { frames: Vec::new() },
                            None,
                            None,
                            Vec::new(),
                            None,
                            None,
                            to_server,
                            false,
                        );
                        buf = next_buf;
                        continue;
                    }
                    let hlen = buf.len() - rest.len();
                    let version = u32::from(header.version);
                    let protected = initial_salt(version).is_some();
                    let initial_dcid_matches =
                        self.client_initial_dcid.as_deref() == Some(header.dcid.as_slice());
                    let may_use_candidate = protected
                        && (new_client_initial || (matches_completed && !initial_dcid_matches));
                    let ambiguous_initial = reused_ids
                        || (self.client_scid.is_some()
                            && (new_client_initial || (!to_server && self.server_scid.is_none())));

                    let mut output = Vec::new();
                    let mut candidate_keys = None;
                    if protected || self.keys.is_some() {
                        if new_client_initial && tried_candidate_keys {
                            buf = next_buf;
                            continue;
                        }
                        if framebuf.len() < MIN_PROTECTED_INITIAL_LEN {
                            if ambiguous_initial {
                                buf = next_buf;
                                continue;
                            }
                            self.set_event_notx(QuicEvent::FailedDecrypt, header, to_server);
                            return false;
                        }
                        if self.keys.is_none() && !to_server {
                            self.keys = quic_keys_initial(version, &header.dcid);
                        }

                        // If the server Initial was missed, the active connection
                        // can use a new destination CID with its original keys.
                        let may_be_active = !new_client_initial
                            || (!matches_retired
                                && self.server_scid.is_none()
                                && self.pending_retry_dcid.as_deref()
                                    != Some(header.dcid.as_slice())
                                && self.initial_version == version
                                && self.client_scid.as_deref() == Some(header.scid.as_slice()));
                        let mut decrypted = Err(());
                        if let Some(keys) = self.keys.as_ref().filter(|_| may_be_active) {
                            decrypted = Self::decrypt(
                                keys,
                                to_server,
                                &header,
                                framebuf,
                                buf,
                                hlen,
                                &mut output,
                            );
                        }
                        if decrypted.is_err() && may_use_candidate && !tried_candidate_keys {
                            // Only derive one set of candidate keys per datagram.
                            // Known Initials can still be processed with cached keys.
                            tried_candidate_keys = true;
                            if let Some(keys) = quic_keys_initial(version, &header.dcid) {
                                output.clear();
                                decrypted = Self::decrypt(
                                    &keys,
                                    to_server,
                                    &header,
                                    framebuf,
                                    buf,
                                    hlen,
                                    &mut output,
                                );
                                if decrypted.is_ok() {
                                    candidate_keys = Some(keys);
                                }
                            }
                        }
                        match decrypted {
                            Ok(length) => output.truncate(length),
                            Err(_) if ambiguous_initial => {
                                // Authentication failed without a definite match to
                                // a connection whose Hello is still being parsed.
                                buf = next_buf;
                                continue;
                            }
                            Err(_) => {
                                self.set_event_notx(QuicEvent::FailedDecrypt, header, to_server);
                                return false;
                            }
                        }
                        framebuf = &output;
                    }
                    buf = next_buf;

                    let use_candidate = candidate_keys.is_some();
                    if matches_completed && !initial_dcid_matches && !use_candidate {
                        // The packet used the active keys with the server CID.
                        continue;
                    }
                    if new_client_initial && !use_candidate && self.keys.is_some() && self.hello_ts
                    {
                        self.server_scid = Some(header.dcid.clone());
                        continue;
                    }

                    let (past_frag, past_fraglen) = if reused_ids {
                        self.pending_client_hello
                            .as_ref()
                            .filter(|pending| pending.matches(&header))
                            .map_or((&[][..], 0), |pending| {
                                (pending.data.as_slice(), pending.received)
                            })
                    } else if use_candidate {
                        (&[][..], 0)
                    } else if to_server {
                        (&self.crypto_frag_ts[..], self.crypto_fraglen_ts)
                    } else {
                        (&self.crypto_frag_tc[..], self.crypto_fraglen_tc)
                    };

                    match QuicData::from_bytes(framebuf, past_frag, past_fraglen) {
                        Ok(data) => {
                            if reused_ids && !self.confirms_reused_client_initial(&header, &data) {
                                continue;
                            }
                            if use_candidate || reused_ids {
                                self.reset_for_new_client_initial(&header);
                                if use_candidate {
                                    self.keys = candidate_keys;
                                }
                            } else if new_client_initial {
                                if self.keys.is_some() {
                                    self.server_scid = Some(header.dcid.clone());
                                } else {
                                    self.client_scid = Some(header.scid.clone());
                                    self.client_initial_dcid = Some(header.dcid.clone());
                                    self.initial_version = version;
                                }
                            } else if !to_server && self.keys.is_some() {
                                self.server_scid = Some(header.scid.clone());
                            }
                            if to_server {
                                self.crypto_frag_ts.clear();
                                self.crypto_fraglen_ts = 0;
                            } else {
                                self.crypto_frag_tc.clear();
                                self.crypto_fraglen_tc = 0;
                            }
                            self.handle_frames(data, header, to_server, pstate);
                        }
                        Err(_e) => {
                            if reused_ids || (use_candidate && self.client_scid.is_some()) {
                                continue;
                            }
                            self.set_event_notx(QuicEvent::ErrorOnData, header, to_server);
                            return false;
                        }
                    }
                }
                Err(_e) => {
                    // should we make an event with an empty header ?
                    return false;
                }
            }
        }
        return true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::{
        frames::Crypto,
        parser::{PublicFlags, QuicVersion},
    };

    #[test]
    fn reused_ids_distinguish_new_client_hellos_from_retransmissions() {
        let header = QuicHeader::new(
            PublicFlags::new(0xc0),
            QuicType::Initial,
            QuicVersion(1),
            vec![1],
            vec![2],
        );
        let mut state = QuicState {
            client_hello_hash: Some([1; 32]),
            retired_initial: Some(RetiredInitial {
                version: header.version.into(),
                client_scid: header.scid.clone(),
                initial_dcid: header.dcid.clone(),
                server_scid: None,
                client_hello_hash: Some([2; 32]),
            }),
            ..QuicState::default()
        };
        let client_hello = |hash| QuicData {
            frames: vec![Frame::Crypto(Crypto {
                ciphers: Vec::new(),
                client_hello_hash: Some(hash),
                extv: Vec::new(),
                ja3: None,
                hs: None,
            })],
        };

        assert!(!state.confirms_reused_client_initial(&header, &client_hello([1; 32])));
        assert!(!state.confirms_reused_client_initial(&header, &client_hello([2; 32])));
        assert!(state.confirms_reused_client_initial(&header, &client_hello([3; 32])));
        assert_eq!(state.client_hello_hash, Some([1; 32]));
    }

    #[test]
    fn encryption_modes_keep_distinct_parser_policies() {
        assert_eq!(
            QuicState::encryption_flags(EncryptionHandling::ENCRYPTION_HANDLING_TRACK_ONLY),
            APP_LAYER_PARSER_NO_INSPECTION_PAYLOAD
        );
        assert_eq!(
            QuicState::encryption_flags(EncryptionHandling::ENCRYPTION_HANDLING_FULL),
            0
        );
        assert_eq!(
            QuicState::encryption_flags(EncryptionHandling::ENCRYPTION_HANDLING_BYPASS),
            APP_LAYER_PARSER_NO_INSPECTION | APP_LAYER_PARSER_BYPASS_READY
        );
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
    _flow: *mut Flow, state: *mut std::os::raw::c_void, pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, QuicState);
    let buf = stream_slice.as_slice();

    if state.parse(buf, false, pstate) {
        return AppLayerResult::ok();
    } else {
        return AppLayerResult::err();
    }
}

unsafe extern "C" fn quic_parse_ts(
    _flow: *mut Flow, state: *mut std::os::raw::c_void, pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, QuicState);
    let buf = stream_slice.as_slice();

    if state.parse(buf, true, pstate) {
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
