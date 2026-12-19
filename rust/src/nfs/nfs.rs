/* Copyright (C) 2017-2025 Open Information Security Foundation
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

// written by Victor Julien

use lru::LruCache;
use std;
use std::cmp;
use std::collections::VecDeque;
use std::ffi::CString;
use std::num::NonZeroUsize;

use nom7::{Err, Needed};
use suricata_sys::sys::{
    AppLayerParserState, AppProto, SCAppLayerParserConfParserEnabled,
    SCAppLayerParserSetStreamDepth, SCAppLayerProtoDetectConfProtoDetectionEnabled,
    SCAppLayerProtoDetectPMRegisterPatternCSwPP, SCAppLayerProtoDetectPPParseConfPorts,
    SCAppLayerProtoDetectPPRegister, SCFileFlowFlagsToFlags,
};

use crate::applayer;
use crate::applayer::*;
use crate::conf::*;
use crate::core::*;
use crate::direction::Direction;
use crate::direction::DIR_BOTH;
use crate::filecontainer::FileContainerWrapper;
use crate::filetracker::*;
use crate::flow::{flow_get_last_time, Flow};
use crate::frames::*;

use crate::nfs::nfs2_records::*;
use crate::nfs::nfs3_records::*;
use crate::nfs::nfs4_records::*;
use crate::nfs::nfs_records::*;
use crate::nfs::rpc_records::*;
use crate::nfs::types::*;

pub static mut SURICATA_NFS_FILE_CONFIG: Option<&'static SuricataFileContext> = None;

pub const NFS_MIN_FRAME_LEN: u16 = 32;

/// RFC 1094 2.3.7 declares filename as `filename<MAXNAMLEN>` and 3.5 sets
/// MAXNAMLEN to 255, so a longer v2 name is out of spec.
///
/// v3 names are not checked: RFC 1813 3.2 declares filename3<> and nfspath3<>
/// unbounded and leaves rejection to NFS3ERR_NAMETOOLONG, so a long v3 name is
/// valid traffic. Either way the name is kept for detection and the logger
/// bounds what it writes.
pub const NFS2_NAME_SPEC_MAX: usize = 255;

static mut NFS_MAX_TX: usize = 1024;

pub const RPC_TCP_PRE_CREDS: usize = 28;
pub const RPC_UDP_PRE_CREDS: usize = 24;

static mut ALPROTO_NFS: AppProto = ALPROTO_UNKNOWN;
/*
 * Record parsing.
 *
 * Incomplete records come in due to TCP splicing. For all record types
 * except READ and WRITE, processing only begins when the full record
 * is available. For READ/WRITE partial records are processed as well to
 * avoid queuing too much data.
 *
 * Getting file names.
 *
 * NFS makes heavy use of 'file handles' for operations. In many cases it
 * uses a file name just once and after that just the handle. For example,
 * if a client did a file listing (e.g. READDIRPLUS) and would READ the
 * file afterwards, the name will only appear in the READDIRPLUS answer.
 * To be able to log the names we store a mapping between file handles
 * and file names in NFSState::namemap.
 *
 * Mapping NFS to Suricata's transaction model.
 *
 * The easiest way to do transactions would be to map each command/reply with
 * the same XID to a transaction. This would allow for per XID logging, detect
 * etc. However this model doesn't fit well with file tracking. The file
 * tracking in Suricata is really expecting to be one or more files to live
 * inside a single transaction. Would XID pairs be a transaction however,
 * there would be many transactions forming a single file. This will be very
 * inefficient.
 *
 * The model implemented here is as follows: each file transfer is a single
 * transaction. All XID pairs unrelated to those file transfers create
 * transactions per pair.
 *
 * A complicating factor is that the procedure matching is per tx, and a
 * file transfer may have multiple procedures involved. Currently now only
 * a COMMIT after WRITEs. A vector of additional procedures is kept to
 * match on this.
 *
 * File tracking
 *
 * Files are tracked per 'FileTransferTracker' and are stored in the
 * NFSTransaction where they can be looked up per handle as part of the
 * Transaction lookup.
 */

pub static mut NFS_CFG_MAX_REQ: usize = 512;
pub static mut NFS_CFG_MAX_NAMES: usize = 512;

/// Procedures filtered from the EVE output (lowercased names), as set
/// via `app-layer.protocols.nfs.filter`. When the key is absent, the
/// historical default applies instead: v3 GETATTR is filtered.
pub static mut NFS_CFG_FILTER_PROCS: Vec<String> = Vec::new();
/// Whether `app-layer.protocols.nfs.filter` was set at all.
pub static mut NFS_CFG_FILTER_SET: bool = false;

/// Max queued (out-of-order) read file data (bytes). 0 = no limit.
pub static mut NFS_CFG_MAX_READ_QUEUE_SIZE: u32 = 67108864;
/// Max queued (out-of-order) read chunks. 0 = no limit.
pub static mut NFS_CFG_MAX_READ_QUEUE_CNT: u32 = 64;
/// Max queued (out-of-order) write file data (bytes). 0 = no limit.
pub static mut NFS_CFG_MAX_WRITE_QUEUE_SIZE: u32 = 67108864;
/// Max queued (out-of-order) write chunks. 0 = no limit.
pub static mut NFS_CFG_MAX_WRITE_QUEUE_CNT: u32 = 64;
/// Default max size of a single WRITE request / READ response (16 MiB);
/// also the fallback bound when the size limits are disabled.
pub const NFS_MAX_RW_SIZE_DEFAULT: u32 = 16777216;
/// Max claimed size of a single WRITE request (bytes). Larger requests
/// are rejected with an event and their payload remainder skipped.
pub static mut NFS_CFG_MAX_WRITE_SIZE: u32 = NFS_MAX_RW_SIZE_DEFAULT;
/// Max data size of a single READ response (bytes). Larger responses
/// are rejected with an event.
pub static mut NFS_CFG_MAX_READ_SIZE: u32 = NFS_MAX_RW_SIZE_DEFAULT;
/// Default bound for buffering a partial v3 metadata reply (16 MiB).
pub const NFS_MAX_METADATA_SIZE_DEFAULT: u32 = 16777216;
/// Max size of a partial v3 LOOKUP/READDIRPLUS/CREATE reply that may be
/// buffered toward its RPC record claim, so the handle/name mapping is kept.
/// Separate from max-read-size, which bounds READ data only.
pub static mut NFS_CFG_MAX_METADATA_SIZE: u32 = NFS_MAX_METADATA_SIZE_DEFAULT;

/// Sanity cap for the RPC record mark length field: RFC 5531 11 defines it
/// as 31 bits of byte count for every NFS version, so a forged mark can
/// claim ~2 GiB and drive TCP stream buffering toward it (app-layer stall +
/// memory pin). Floor independent of max-read-size/max-write-size: those are
/// documented to be disabled by 0, but disabling them must not make the
/// record framing unbounded. See record_length_cap.
const NFS_MAX_RECORD_LENGTH: usize = 64 * 1024 * 1024;

/// Largest record (mark + header) the parser will buffer: the floor, or a
/// configured size limit above it, so that a user who raises max-write-size
/// past the floor is not capped below their own setting.
fn record_length_cap() -> usize {
    let mut cap = NFS_MAX_RECORD_LENGTH;
    for v in [
        unsafe { NFS_CFG_MAX_READ_SIZE },
        unsafe { NFS_CFG_MAX_WRITE_SIZE },
        unsafe { NFS_CFG_MAX_METADATA_SIZE },
    ] {
        if v != 0 && v as usize >= cap {
            cap = v as usize + 4;
        }
    }
    cap
}

#[derive(AppLayerFrameType)]
pub enum NFSFrameType {
    RPCPdu,
    RPCHdr,
    RPCData,
    RPCCreds, // for rpc calls | rpc.creds [creds_flavor + creds_len + creds]

    NFSPdu,
    NFSStatus,

    NFS4Pdu,
    NFS4Hdr,
    NFS4Ops,
    NFS4Status,
}

#[derive(FromPrimitive, Debug, AppLayerEvent, Clone, Copy)]
pub enum NFSEvent {
    MalformedData = 0,
    NonExistingVersion = 1,
    UnsupportedVersion = 2,
    TooManyTransactions = 3,
    /// Queued (out-of-order) read file data exceeds `max-read-queue-size`
    ReadQueueSizeExceeded = 4,
    /// Number of queued (out-of-order) read chunks exceeds `max-read-queue-cnt`
    ReadQueueCntExceeded = 5,
    /// Queued (out-of-order) write file data exceeds `max-write-queue-size`
    WriteQueueSizeExceeded = 6,
    /// Number of queued (out-of-order) write chunks exceeds `max-write-queue-cnt`
    WriteQueueCntExceeded = 7,
    /// WRITE request claims more data than the configured `max-write-size`
    WriteRequestTooLarge = 8,
    /// READ response returns more data than the configured `max-read-size`
    ReadResponseTooLarge = 9,
    /// OOO file data exceeded the queue backstop (gapped stream); queued
    /// data truncated to bound memory
    TruncatedFileData = 10,
    /// RPC record mark claims a length above the sanity cap; the record and
    /// the rest of the flow are abandoned (the claim would drive stream
    /// buffering toward the forged size, e.g. 2 GiB, with no way out)
    RecordOverflow = 11,
    /// READ response or WRITE request exceeds the max transfer size the
    /// server advertised in FSINFO for this flow. Warn only (processing
    /// continues): unlike the configured limits, exceeding the advertised
    /// ceiling happens in the wild (non-compliant peers) and must not break
    /// parsing
    FsinfoTooLarge = 12,
    /// A WRITE request or READ reply starts below the file tracker's
    /// high-water mark for this file: the data overlaps bytes already
    /// tracked. FileOverlap is set on the transaction.
    FileOverlap = 13,
    /// A CALL (msgtype 0) record was seen on the to-client stream:
    /// a request in the wrong direction (SMB parity)
    RequestToClient = 14,
    /// A REPLY (msgtype 1) record was seen on the to-server stream:
    /// a response in the wrong direction (SMB parity)
    ResponseToServer = 15,
    /// A stream-contract violation: the skip or file tracker consumed
    /// a different byte count than the stream layer announced (SMB
    /// parity). The flow is abandoned after the event.
    InternalError = 16,
}

#[derive(Debug)]
pub enum NFSTransactionTypeData {
    RENAME(Vec<u8>),
    FILE(NFSTransactionFile),
}

#[derive(Default, Debug)]
pub struct NFSTransactionFile {
    /// file transactions are unidirectional in the sense that they track
    /// a single file on one direction
    pub direction: Direction, // Direction::ToClient or Direction::ToServer

    /// additional procedures part of a single file transfer. Currently
    /// only COMMIT on WRITEs.
    pub file_additional_procs: Vec<u32>,

    pub chunk_count: u32,

    /// last xid of this file transfer. Last READ or COMMIT normally.
    pub file_last_xid: u32,
    /// Xids of the WRITE records that fed this transaction, so a reply can be
    /// matched to the write it answers and not to whatever write for the same
    /// handle happens to be open.
    pub write_xids: Vec<u32>,
    /// Set when write_xids stopped growing; the xid can then no longer be
    /// checked, so the route falls back to the handle.
    pub write_xids_full: bool,

    /// after a gap, this will be set to a time in the future. If the file
    /// receives no updates before that, it will be considered complete.
    pub post_gap_ts: u64,

    /// file tracker for a single file. Boxed so that we don't use
    /// as much space if we're not a file tx.
    pub file_tracker: FileTransferTracker,

    /// offset of the first chunk seen on this file transaction (EVE)
    pub first_offset: u64,

    /// total file data bytes carried across all chunks (EVE)
    pub total_bytes: u64,

    /// READ: a chunk reported end-of-file (EVE)
    pub eof: bool,
}

impl NFSTransactionFile {
    pub fn new() -> Self {
        return Self {
            file_tracker: FileTransferTracker::new(),
            ..Default::default()
        };
    }

    /// Note file data carried by a record chunk: aggregates the first
    /// offset and the total byte count for the EVE record.
    pub fn note_chunk_data(&mut self, offset: u64, data_len: u64) {
        if self.chunk_count == 0 && self.total_bytes == 0 {
            self.first_offset = offset;
        }
        self.total_bytes += data_len;
    }

    /// Note the xid of a WRITE record, up to a bound: a write of many chunks
    /// has many xids, and the list only needs to cover what can be in flight.
    pub fn note_write_xid(&mut self, xid: u32) {
        const CAP: usize = 64;
        if self.write_xids.len() >= CAP {
            self.write_xids_full = true;
            return;
        }
        if !self.write_xids.contains(&xid) {
            self.write_xids.push(xid);
        }
    }

    /// Note the end-of-file flag of a READ chunk.
    pub fn note_eof(&mut self, eof: bool) {
        self.eof |= eof;
    }
    pub fn update_file_flags(&mut self, flow_file_flags: u16) {
        let dir_flag = if self.direction == Direction::ToServer {
            STREAM_TOSERVER
        } else {
            STREAM_TOCLIENT
        };
        self.file_tracker.file_flags = unsafe { SCFileFlowFlagsToFlags(flow_file_flags, dir_flag) };
    }
}

unsafe extern "C" fn nfs_gettxfiles(
    tx: *mut std::ffi::c_void, direction: u8,
) -> AppLayerGetFileState {
    let tx = cast_pointer!(tx, NFSTransaction);
    if let Some(NFSTransactionTypeData::FILE(ref mut tdf)) = tx.type_data {
        let tx_dir: u8 = tdf.direction.into();
        if direction & tx_dir != 0 {
            if let Some(sfcm) = SURICATA_NFS_FILE_CONFIG {
                return AppLayerGetFileState {
                    fc: &mut tdf.file_tracker.file,
                    cfg: sfcm.files_sbcfg,
                };
            }
        }
    }
    AppLayerGetFileState::err()
}

#[derive(Debug)]
pub struct NFSTransaction {
    pub id: u64,
    /// internal id
    pub xid: u32,
    /// nfs req/reply pair id
    pub procedure: u32,
    /// file name of the object we're dealing with. In case of RENAME
    /// this is the 'from' or original name.
    pub file_name: Vec<u8>,

    pub auth_type: u32,
    pub request_machine_name: Vec<u8>,
    pub request_uid: u32,
    pub request_gid: u32,

    pub rpc_response_status: u32,
    pub nfs_response_status: u32,

    /// true once a reply's status word was actually seen: a short or
    /// truncated reply must not log a made-up status: OK
    pub nfs_status_set: bool,

    pub is_first: bool,
    pub is_last: bool,

    /// for state tracking. false means this side is in progress, true
    /// that it's complete.
    pub request_done: bool,
    pub response_done: bool,

    pub nfs_version: u16,

    /// is a special file tx that we look up by file_handle instead of XID
    pub is_file_tx: bool,
    pub is_file_closed: bool,
    pub file_handle: Vec<u8>,

    /// tx created only to carry an app-layer event (direction anomaly,
    /// record mark over the cap). It has no request or reply, so it must not
    /// produce an EVE nfs record.
    pub is_event_only: bool,

    /// Procedure type specific data
    /// TODO see if this can be an `Option<Box<NFSTransactionTypeData>>`. Initial
    /// attempt failed.
    pub type_data: Option<NFSTransactionTypeData>,

    pub tx_data: AppLayerTxData,
}

impl Default for NFSTransaction {
    fn default() -> Self {
        Self::new()
    }
}

impl NFSTransaction {
    /// Record a reply status. Several records can answer one request, so the
    /// result must not depend on their order: a denial is never replaced by a
    /// later accept, and the NFS status is the first NFS error, else the first
    /// status carried. A reply without an NFS status - denied, or rejected at
    /// the message level - leaves the NFS status alone.
    fn set_reply_status(&mut self, rpc_status: u32, nfs_status: u32, status_set: bool) {
        if self.rpc_response_status == 0 {
            self.rpc_response_status = rpc_status;
        }
        if status_set
            && (!self.nfs_status_set || (nfs_status != 0 && self.nfs_response_status == 0))
        {
            self.nfs_response_status = nfs_status;
            self.nfs_status_set = true;
        }
    }

    pub fn new() -> Self {
        return Self {
            id: 0,
            xid: 0,
            procedure: 0,
            file_name: Vec::new(),
            request_machine_name: Vec::new(),
            request_uid: 0,
            request_gid: 0,
            rpc_response_status: 0,
            nfs_response_status: 0,
            nfs_status_set: false,
            auth_type: 0,
            is_first: false,
            is_last: false,
            request_done: false,
            response_done: false,
            nfs_version: 0,
            is_file_tx: false,
            is_file_closed: false,
            is_event_only: false,
            file_handle: Vec::new(),
            type_data: None,
            tx_data: AppLayerTxData::new(),
        };
    }

    pub fn free(&mut self) {
        debug_validate_bug_on!(self.tx_data.0.files_opened > 1);
        debug_validate_bug_on!(self.tx_data.0.files_logged > 1);
    }
}

impl Transaction for NFSTransaction {
    fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for NFSTransaction {
    fn drop(&mut self) {
        if let Some(NFSTransactionTypeData::FILE(ref mut tdf)) = self.type_data {
            if let Some(sfcm) = unsafe { SURICATA_NFS_FILE_CONFIG } {
                tdf.file_tracker.file.free(sfcm);
            }
        }
        self.free();
    }
}

#[derive(Debug)]
pub struct NFSRequestXidMap {
    pub progver: u32,
    pub procedure: u32,
    pub chunk_offset: u64,
    pub file_name: Vec<u8>,

    /// READ replies can use this to get to the handle the request used
    pub file_handle: Vec<u8>,

    pub gssapi_proc: u32,
    pub gssapi_service: u32,
}

impl NFSRequestXidMap {
    pub fn new(progver: u32, procedure: u32, chunk_offset: u64) -> NFSRequestXidMap {
        NFSRequestXidMap {
            progver,
            procedure,
            chunk_offset,
            file_name: Vec::new(),
            file_handle: Vec::new(),
            gssapi_proc: 0,
            gssapi_service: 0,
        }
    }
}

/// little wrapper around the FileTransferTracker::new_chunk method
pub fn filetracker_newchunk(
    ft: &mut FileTransferTracker, name: &[u8], data: &[u8], chunk_offset: u64, chunk_size: u32,
    fill_bytes: u8, is_last: bool, xid: &u32,
) {
    if let Some(sfcm) = unsafe { SURICATA_NFS_FILE_CONFIG } {
        ft.new_chunk(
            sfcm,
            name,
            data,
            chunk_offset,
            chunk_size,
            fill_bytes,
            is_last,
            xid,
        );
    }
}

fn filetracker_trunc(ft: &mut FileTransferTracker) {
    if let Some(sfcm) = unsafe { SURICATA_NFS_FILE_CONFIG } {
        ft.trunc(sfcm);
    }
}

pub fn filetracker_close(ft: &mut FileTransferTracker) {
    if let Some(sfcm) = unsafe { SURICATA_NFS_FILE_CONFIG } {
        ft.close(sfcm);
    }
}

fn filetracker_update(ft: &mut FileTransferTracker, data: &[u8], gap_size: u32) -> u32 {
    if let Some(sfcm) = unsafe { SURICATA_NFS_FILE_CONFIG } {
        ft.update(sfcm, data, gap_size)
    } else {
        0
    }
}

fn filetracker_gap(ft: &mut FileTransferTracker, gap_len: u32) -> u32 {
    if let Some(sfcm) = unsafe { SURICATA_NFS_FILE_CONFIG } {
        ft.gap(sfcm, gap_len)
    } else {
        0
    }
}

/// Event to raise if enqueuing `len` bytes at `offset` (read direction) would
/// exceed the limits. OOO data at a new offset grows the queue; in-order appends drain it.
pub(crate) fn read_queue_limit_event(
    ft: &FileTransferTracker, offset: u64, len: u64,
) -> Option<NFSEvent> {
    let max_size = unsafe { NFS_CFG_MAX_READ_QUEUE_SIZE };
    if max_size != 0
        && ft.is_ooo_offset(offset)
        && ft.get_inflight_size() + len > u64::from(max_size)
    {
        return Some(NFSEvent::ReadQueueSizeExceeded);
    }
    let max_cnt = unsafe { NFS_CFG_MAX_READ_QUEUE_CNT };
    if max_cnt != 0 && ft.new_chunk_entry(offset) && ft.get_inflight_cnt() + 1 > max_cnt as usize {
        return Some(NFSEvent::ReadQueueCntExceeded);
    }
    None
}

/// Write-direction counterpart of read_queue_limit_event.
pub(crate) fn write_queue_limit_event(
    ft: &FileTransferTracker, offset: u64, len: u64,
) -> Option<NFSEvent> {
    let max_size = unsafe { NFS_CFG_MAX_WRITE_QUEUE_SIZE };
    if max_size != 0
        && ft.is_ooo_offset(offset)
        && ft.get_inflight_size() + len > u64::from(max_size)
    {
        return Some(NFSEvent::WriteQueueSizeExceeded);
    }
    let max_cnt = unsafe { NFS_CFG_MAX_WRITE_QUEUE_CNT };
    if max_cnt != 0 && ft.new_chunk_entry(offset) && ft.get_inflight_cnt() + 1 > max_cnt as usize {
        return Some(NFSEvent::WriteQueueCntExceeded);
    }
    None
}

/// Size-only queue check for the chunk path (continuation of the
/// active chunk, which is already a map entry).
pub(crate) fn read_chunk_queue_limit_event(ft: &FileTransferTracker, add: u64) -> Option<NFSEvent> {
    let max_size = unsafe { NFS_CFG_MAX_READ_QUEUE_SIZE };
    if max_size != 0 && ft.get_inflight_size() + add > u64::from(max_size) {
        return Some(NFSEvent::ReadQueueSizeExceeded);
    }
    None
}

/// Write-direction counterpart of read_chunk_queue_limit_event.
pub(crate) fn write_chunk_queue_limit_event(
    ft: &FileTransferTracker, add: u64,
) -> Option<NFSEvent> {
    let max_size = unsafe { NFS_CFG_MAX_WRITE_QUEUE_SIZE };
    if max_size != 0 && ft.get_inflight_size() + add > u64::from(max_size) {
        return Some(NFSEvent::WriteQueueSizeExceeded);
    }
    None
}

/// Only file data can enter the queue; the record tail's fill/slack must not
/// grow it, so the add is capped by the file bytes the chunk still misses.
fn chunk_queue_add(stream_promise: u32, input_len: usize, file_left: u32) -> u64 {
    std::cmp::min(
        input_len as u64,
        std::cmp::min(u64::from(stream_promise), u64::from(file_left)),
    )
}

/// OOO-queue backstop (bytes): configured queue size, or a 1 GiB hard
/// cap (16x the 64 MiB default) when limits are disabled.
pub(crate) fn ooo_queue_backstop(direction: Direction) -> u64 {
    let queue_size = if direction == Direction::ToClient {
        unsafe { NFS_CFG_MAX_READ_QUEUE_SIZE }
    } else {
        unsafe { NFS_CFG_MAX_WRITE_QUEUE_SIZE }
    };
    if queue_size != 0 {
        u64::from(queue_size)
    } else {
        1 << 30 // 1 GiB hard backstop when the limits are disabled
    }
}

/// OOO-queue backstop (chunk count): configured count, or a 1024 hard cap
/// (16x the default) when limits are off; chunks carry per-entry overhead.
pub(crate) fn ooo_queue_backstop_cnt(direction: Direction) -> u64 {
    let queue_cnt = if direction == Direction::ToClient {
        unsafe { NFS_CFG_MAX_READ_QUEUE_CNT }
    } else {
        unsafe { NFS_CFG_MAX_WRITE_QUEUE_CNT }
    };
    if queue_cnt != 0 {
        u64::from(queue_cnt)
    } else {
        1024 // hard chunk-count backstop when the limits are disabled
    }
}

/// The record's unbuffered tail: what the record marker claims minus what the
/// parser already has. The claim is authoritative (an XDR pad, when the record
/// carries one, is inside it), so this is also exactly what the walk advances
/// over before the next record marker.
pub(crate) fn record_tail(claim: u32, buffered: usize) -> u32 {
    claim.saturating_sub(buffered as u32)
}

#[derive(Debug)]
pub struct NFSState {
    state_data: AppLayerStateData,

    /// map xid to procedure so replies can lookup the procedure
    pub requestmap: LruCache<u32, NFSRequestXidMap>,

    /// map file handle (1) to name (2)
    pub namemap: LruCache<Vec<u8>, Vec<u8>>,

    /// transactions list
    pub transactions: Vec<NFSTransaction>,

    /// file txs held in the transactions list: the OOO backstop scan is a
    /// no-op without one, so it is skipped when this is 0
    pub(crate) file_tx_count: u32,

    /// partial record tracking
    pub ts_chunk_xid: u32,
    pub tc_chunk_xid: u32,
    /// size of the current chunk that we still need to receive
    pub ts_chunk_left: u32,
    pub tc_chunk_left: u32,
    /// unbuffered tail of the in-progress chunk's RPC record. Tracked
    /// separately from the count-based chunk promise (file_len <= count):
    /// a rejected continuation must never consume/skip past the record
    /// boundary into the next RPC.
    pub ts_chunk_tail: u32,
    pub tc_chunk_tail: u32,
    /// file handle of in progress toserver WRITE file chunk
    ts_chunk_fh: Vec<u8>,
    /// file handle of in progress toclient READ file chunk. Kept here as
    /// the requestmap is bounded and may evict the READ's xid before the
    /// chunk is complete.
    tc_chunk_fh: Vec<u8>,

    /// xids of CALLs seen in the to client direction (the NFSv4.1
    /// backchannel). A to server REPLY matching one of these is the
    /// client's answer to a callback, not a direction anomaly.
    tc_call_xids: VecDeque<u32>,

    /// number of stream bytes to skip (queued file data over the queue limit)
    skip_ts: u32,
    skip_tc: u32,

    ts_ssn_gap: bool,
    tc_ssn_gap: bool,

    ts_gap: bool, // last TS update was gap
    tc_gap: bool, // last TC update was gap

    /// FSINFO-negotiated transfer ceilings for this flow (advisory, warn
    /// only): max size of READ responses (rtmax) and WRITE requests (wtmax)
    /// the server advertises. 0 = not observed. Only v3 sets these; v4
    /// negotiates via GETATTR FATTR4_MAXREAD/MAXWRITE (unparsed).
    pub fsinfo_max_read: u32,
    pub fsinfo_max_write: u32,

    is_udp: bool,

    /// true as long as we have file txs that are in a post-gap
    /// state. It means we'll do extra house keeping for those.
    check_post_gap_file_txs: bool,
    post_gap_files_checked: bool,

    pub nfs_version: u16,

    /// v4 minor version seen in COMPOUND requests (0 = v4.0, also
    /// "not observed" before the first compound). Logged on v4 records.
    pub minorversion: u32,

    /// v4 client identifier (clientid4, 8 bytes) observed on the
    /// SETCLIENTID/EXCHANGE_ID response or a CREATE_SESSION request.
    /// None = not observed yet. Logged on v4 records.
    pub client_id: Option<[u8; 8]>,

    /// tx counter for assigning incrementing id's to tx's
    tx_id: u64,

    /// Timestamp in seconds of last update. This is packet time,
    /// potentially coming from pcaps.
    ts: u64,
}

impl Default for NFSState {
    fn default() -> Self {
        Self::new()
    }
}

impl State<NFSTransaction> for NFSState {
    fn get_transaction_count(&self) -> usize {
        self.transactions.len()
    }

    fn get_transaction_by_index(&self, index: usize) -> Option<&NFSTransaction> {
        self.transactions.get(index)
    }
}

impl NFSState {
    /// Allocation function for a new TLS parser instance
    pub fn new() -> NFSState {
        NFSState {
            state_data: AppLayerStateData::default(),
            requestmap: LruCache::new(NonZeroUsize::new(unsafe { NFS_CFG_MAX_REQ }).unwrap()),
            namemap: LruCache::new(NonZeroUsize::new(unsafe { NFS_CFG_MAX_NAMES }).unwrap()),
            transactions: Vec::new(),
            file_tx_count: 0,
            ts_chunk_xid: 0,
            tc_chunk_xid: 0,
            skip_ts: 0,
            skip_tc: 0,
            ts_chunk_left: 0,
            tc_chunk_left: 0,
            ts_chunk_tail: 0,
            tc_chunk_tail: 0,
            ts_chunk_fh: Vec::new(),
            tc_chunk_fh: Vec::new(),
            tc_call_xids: VecDeque::new(),
            ts_ssn_gap: false,
            tc_ssn_gap: false,
            ts_gap: false,
            tc_gap: false,
            is_udp: false,
            check_post_gap_file_txs: false,
            post_gap_files_checked: false,
            nfs_version: 0,
            minorversion: 0,
            client_id: None,
            fsinfo_max_read: 0,
            fsinfo_max_write: 0,
            tx_id: 0,
            ts: 0,
        }
    }

    fn update_ts(&mut self, ts: u64) {
        if ts != self.ts {
            self.ts = ts;
            self.post_gap_files_checked = false;
        }
    }

    pub fn new_tx(&mut self) -> NFSTransaction {
        let mut tx = NFSTransaction::new();
        self.tx_id += 1;
        tx.id = self.tx_id;
        if self.transactions.len() > unsafe { NFS_MAX_TX } {
            // set at least one another transaction to the drop state
            for tx_old in &mut self.transactions {
                if !tx_old.request_done || !tx_old.response_done {
                    tx_old.tx_data.0.updated_tc = true;
                    tx_old.tx_data.0.updated_ts = true;
                    tx_old.request_done = true;
                    tx_old.response_done = true;
                    tx_old.is_file_closed = true;
                    tx_old
                        .tx_data
                        .set_event(NFSEvent::TooManyTransactions as u8);
                    // Close the tracker now: without trunc the evicted file and its
                    // OOO queue stay live until flow teardown (memory retained).
                    if let Some(NFSTransactionTypeData::FILE(ref mut tdf)) = tx_old.type_data {
                        filetracker_trunc(&mut tdf.file_tracker);
                    }
                    break;
                }
            }
        }
        return tx;
    }

    pub fn free_tx(&mut self, tx_id: u64) {
        //SCLogNotice!("Freeing TX with ID {}", tx_id);
        if let Some(index) = self.transactions.iter().position(|tx| tx.id == tx_id + 1) {
            if self.transactions[index].is_file_tx {
                self.file_tx_count = self.file_tx_count.saturating_sub(1);
            }
            SCLogDebug!("freeing TX with ID {} at index {}", tx_id, index);
            self.transactions.remove(index);
        }
    }

    pub fn get_tx_by_id(&mut self, tx_id: u64) -> Option<&NFSTransaction> {
        return self.transactions.iter().find(|&tx| tx.id == tx_id + 1);
    }

    pub fn get_tx_by_xid(&mut self, tx_xid: u32) -> Option<&mut NFSTransaction> {
        return self
            .transactions
            .iter_mut()
            .find(|tx| !tx.is_file_tx && !tx.is_event_only && tx.xid == tx_xid);
    }

    /// Set an event. The event is set on the most recent transaction.
    pub fn set_event(&mut self, event: NFSEvent) {
        let len = self.transactions.len();
        if len == 0 {
            return;
        }

        let tx = &mut self.transactions[len - 1];
        tx.tx_data.set_event(event as u8);
    }

    /// Raise an event on a transaction of its own. set_event() needs an
    /// existing tx, and the flow may have none yet when the anomaly is the
    /// very first record of the stream. The tx is complete and carries no
    /// file, so it only exists to make the event reachable by detection
    /// and by the anomaly logger.
    ///
    /// It is marked updated for the record's own direction only: a tx visible
    /// in both makes a direction-less event rule alert twice, once per
    /// direction, and lets the direction-bound rules see a record they did not
    /// come from.
    pub fn set_event_new_tx(&mut self, xid: u32, direction: Direction, event: NFSEvent) {
        let mut tx = self.new_tx();
        tx.xid = xid;
        tx.nfs_version = self.nfs_version;
        tx.request_done = true;
        tx.response_done = true;
        tx.is_file_closed = true;
        tx.is_event_only = true;
        // for_direction also sets the skip-inspect flag for the other
        // direction; updated_ts/tc alone does not keep detection off it
        tx.tx_data = AppLayerTxData::for_direction(direction);
        tx.tx_data.set_event(event as u8);
        self.transactions.push(tx);
    }

    /// Bound of tc_call_xids: callbacks are answered right away, so a small
    /// window covers the real cases while keeping the scan cheap.
    const TC_CALL_XIDS_MAX: usize = 64;

    /// Remember a CALL seen to client so its REPLY (seen to server) is not
    /// flagged as a direction anomaly.
    fn note_tc_call(&mut self, xid: u32) {
        if Self::TC_CALL_XIDS_MAX == self.tc_call_xids.len() {
            self.tc_call_xids.pop_front();
        }
        self.tc_call_xids.push_back(xid);
    }

    /// true if xid answers a CALL this parser saw going to client.
    fn take_tc_call(&mut self, xid: u32) -> bool {
        match self.tc_call_xids.iter().position(|&x| x == xid) {
            Some(i) => {
                self.tc_call_xids.remove(i);
                true
            }
            None => false,
        }
    }

    /// Set how many stream bytes to skip (queued file data over the
    /// queue limit, not buffered).
    pub fn set_skip(&mut self, direction: Direction, skip: u32) {
        if direction == Direction::ToServer {
            self.skip_ts = self.skip_ts.saturating_add(skip);
        } else {
            self.skip_tc = self.skip_tc.saturating_add(skip);
        }
    }

    /// Consume up to `input_size` bytes of pending skip. Returns how
    /// much we consumed.
    fn handle_skip(&mut self, direction: Direction, input_size: u32) -> u32 {
        let skip_left = if direction == Direction::ToServer {
            self.skip_ts
        } else {
            self.skip_tc
        };
        if skip_left == 0 {
            return 0;
        }
        SCLogDebug!("skip_left {} input_size {}", skip_left, input_size);

        let consumed = if skip_left >= input_size {
            input_size
        } else {
            skip_left
        };

        let remaining = skip_left.saturating_sub(input_size);
        if direction == Direction::ToServer {
            self.skip_ts = remaining;
        } else {
            self.skip_tc = remaining;
        }
        return consumed;
    }

    // TODO maybe not enough users to justify a func
    pub fn mark_response_tx_done(
        &mut self, flow: *mut Flow, xid: u32, rpc_status: u32, nfs_status: u32,
        nfs_status_set: bool, resp_handle: &[u8], write_handle: &[u8],
    ) {
        if let Some(mytx) = self.get_tx_by_xid(xid) {
            mytx.tx_data.0.updated_tc = true;
            mytx.tx_data.0.updated_ts = true;
            mytx.response_done = true;
            mytx.rpc_response_status = rpc_status;
            mytx.nfs_response_status = nfs_status;
            mytx.nfs_status_set = nfs_status_set;
            if mytx.file_handle.is_empty() && !resp_handle.is_empty() {
                mytx.file_handle = resp_handle.to_vec();
            }

            SCLogDebug!(
                "process_reply_record: tx ID {} XID {:04X} REQUEST {} RESPONSE {}",
                mytx.id,
                mytx.xid,
                mytx.request_done,
                mytx.response_done
            );
            sc_app_layer_parser_trigger_raw_stream_inspection(flow, Direction::ToClient as i32);
        } else if let Some(tx) = self.get_write_file_tx(xid, write_handle) {
            // A WRITE reply belongs to a file tx, which is keyed by handle
            // and so invisible to get_tx_by_xid. Only the status travels
            // here: the done flags are the write path's (see
            // process_write_record), so a reply must not close the tx. No
            // update flags either, they would pull an already logged tx back
            // into the tx loop and reorder the tx ids alerts point at.
            //
            tx.set_reply_status(rpc_status, nfs_status, nfs_status_set);
        }
    }

    /// The file tx a WRITE reply belongs to.
    ///
    /// The exact xid goes first: with two writes to one handle in flight the
    /// handle would otherwise answer for a transaction that has nothing to do
    /// with this reply. Failing that, an open tx is found by handle, since a
    /// write spread over several chunks has several xids and the one logged
    /// last is not necessarily the one being answered.
    fn get_write_file_tx(&mut self, xid: u32, handle: &[u8]) -> Option<&mut NFSTransaction> {
        let mut idx = self.get_write_file_tx_by_xid_index(xid);
        if idx.is_none() && !handle.is_empty() {
            idx = self.transactions.iter().position(|tx| {
                if let Some(NFSTransactionTypeData::FILE(ref d)) = tx.type_data {
                    tx.is_file_tx
                        && !tx.is_file_closed
                        && d.direction == Direction::ToServer
                        && tx.file_handle == handle
                        && (d.write_xids_full || d.write_xids.contains(&xid))
                } else {
                    false
                }
            });
        }
        match idx {
            Some(i) => self.transactions.get_mut(i),
            None => None,
        }
    }

    fn get_write_file_tx_by_xid_index(&self, xid: u32) -> Option<usize> {
        self.transactions.iter().position(|tx| {
            if let Some(NFSTransactionTypeData::FILE(ref tdf)) = tx.type_data {
                tx.is_file_tx && tdf.file_last_xid == xid && tdf.file_last_xid != 0
            } else {
                false
            }
        })
    }

    /// The file tx whose most recent WRITE chunk carried this xid.
    fn add_rpc_udp_ts_pdu(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, input: &[u8], rpc_len: i64,
    ) -> Option<Frame> {
        let rpc_udp_ts_pdu = Frame::new(
            flow,
            stream_slice,
            input,
            rpc_len,
            NFSFrameType::RPCPdu as u8,
            None,
        );
        SCLogDebug!("rpc_udp_pdu ts frame {:?}", rpc_udp_ts_pdu);
        rpc_udp_ts_pdu
    }

    fn add_rpc_udp_ts_creds(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, input: &[u8], creds_len: i64,
    ) {
        let _rpc_udp_ts_creds = Frame::new(
            flow,
            stream_slice,
            input,
            creds_len,
            NFSFrameType::RPCCreds as u8,
            None,
        );
        SCLogDebug!("rpc_creds ts frame {:?}", _rpc_udp_ts_creds);
    }

    fn add_rpc_tcp_ts_pdu(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, input: &[u8], rpc_len: i64,
    ) -> Option<Frame> {
        let rpc_tcp_ts_pdu = Frame::new(
            flow,
            stream_slice,
            input,
            rpc_len,
            NFSFrameType::RPCPdu as u8,
            None,
        );
        SCLogDebug!("rpc_tcp_pdu ts frame {:?}", rpc_tcp_ts_pdu);
        rpc_tcp_ts_pdu
    }

    fn add_rpc_tcp_ts_creds(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, input: &[u8], creds_len: i64,
    ) {
        let _rpc_tcp_ts_creds = Frame::new(
            flow,
            stream_slice,
            input,
            creds_len,
            NFSFrameType::RPCCreds as u8,
            None,
        );
        SCLogDebug!("rpc_tcp_ts_creds {:?}", _rpc_tcp_ts_creds);
    }

    fn add_nfs_ts_frame(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, input: &[u8], nfs_len: i64,
    ) {
        let _nfs_req_pdu = Frame::new(
            flow,
            stream_slice,
            input,
            nfs_len,
            NFSFrameType::NFSPdu as u8,
            None,
        );
        SCLogDebug!("nfs_ts_pdu Frame {:?}", _nfs_req_pdu);
    }

    fn add_nfs4_ts_frames(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, input: &[u8], nfs4_len: i64,
    ) {
        let _nfs4_ts_pdu = Frame::new(
            flow,
            stream_slice,
            input,
            nfs4_len,
            NFSFrameType::NFS4Pdu as u8,
            None,
        );
        SCLogDebug!("nfs4_ts_pdu Frame: {:?}", _nfs4_ts_pdu);
        if nfs4_len > 8 {
            let _nfs4_ts_hdr = Frame::new(
                flow,
                stream_slice,
                input,
                8,
                NFSFrameType::NFS4Hdr as u8,
                None,
            );
            SCLogDebug!("nfs4_ts_hdr Frame {:?}", _nfs4_ts_hdr);
            let _nfs4_ts_ops = Frame::new(
                flow,
                stream_slice,
                &input[8..],
                nfs4_len - 8,
                NFSFrameType::NFS4Ops as u8,
                None,
            );
            SCLogDebug!("nfs4_ts_ops Frame {:?}", _nfs4_ts_ops);
        }
    }

    fn add_rpc_udp_tc_pdu(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, input: &[u8], rpc_len: i64,
    ) -> Option<Frame> {
        let rpc_udp_tc_pdu = Frame::new(
            flow,
            stream_slice,
            input,
            rpc_len,
            NFSFrameType::RPCPdu as u8,
            None,
        );
        SCLogDebug!("rpc_tc_pdu frame {:?}", rpc_udp_tc_pdu);
        rpc_udp_tc_pdu
    }

    fn add_rpc_udp_tc_frames(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, input: &[u8], rpc_len: i64,
    ) {
        if rpc_len > 8 {
            let _rpc_udp_tc_hdr = Frame::new(
                flow,
                stream_slice,
                input,
                8,
                NFSFrameType::RPCHdr as u8,
                None,
            );
            let _rpc_udp_tc_data = Frame::new(
                flow,
                stream_slice,
                &input[8..],
                rpc_len - 8,
                NFSFrameType::RPCData as u8,
                None,
            );
            SCLogDebug!("rpc_udp_tc_hdr frame {:?}", _rpc_udp_tc_hdr);
            SCLogDebug!("rpc_udp_tc_data frame {:?}", _rpc_udp_tc_data);
        }
    }

    fn add_rpc_tcp_tc_pdu(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, input: &[u8], rpc_tcp_len: i64,
    ) -> Option<Frame> {
        let rpc_tcp_tc_pdu = Frame::new(
            flow,
            stream_slice,
            input,
            rpc_tcp_len,
            NFSFrameType::RPCPdu as u8,
            None,
        );
        SCLogDebug!("rpc_tcp_pdu tc frame {:?}", rpc_tcp_tc_pdu);
        rpc_tcp_tc_pdu
    }

    fn add_rpc_tcp_tc_frames(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, input: &[u8], rpc_tcp_len: i64,
    ) {
        if rpc_tcp_len > 12 {
            let _rpc_tcp_tc_hdr = Frame::new(
                flow,
                stream_slice,
                input,
                12,
                NFSFrameType::RPCHdr as u8,
                None,
            );
            let _rpc_tcp_tc_data = Frame::new(
                flow,
                stream_slice,
                &input[12..],
                rpc_tcp_len - 12,
                NFSFrameType::RPCData as u8,
                None,
            );
            SCLogDebug!("rpc_tcp_tc_hdr frame {:?}", _rpc_tcp_tc_hdr);
            SCLogDebug!("rpc_tcp_tc_data frame {:?}", _rpc_tcp_tc_data);
        }
    }

    fn add_nfs_tc_frames(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, input: &[u8], nfs_len: i64,
    ) {
        if nfs_len > 0 {
            let _nfs_tc_pdu = Frame::new(
                flow,
                stream_slice,
                input,
                nfs_len,
                NFSFrameType::NFSPdu as u8,
                None,
            );
            SCLogDebug!("nfs_tc_pdu frame {:?}", _nfs_tc_pdu);
            let _nfs_res_status = Frame::new(
                flow,
                stream_slice,
                input,
                4,
                NFSFrameType::NFSStatus as u8,
                None,
            );
            SCLogDebug!("nfs_tc_status frame {:?}", _nfs_res_status);
        }
    }

    fn add_nfs4_tc_frames(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, input: &[u8], nfs4_len: i64,
    ) {
        if nfs4_len > 0 {
            let _nfs4_tc_pdu = Frame::new(
                flow,
                stream_slice,
                input,
                nfs4_len,
                NFSFrameType::NFS4Pdu as u8,
                None,
            );
            SCLogDebug!("nfs4_tc_pdu frame {:?}", _nfs4_tc_pdu);
            let _nfs4_tc_status = Frame::new(
                flow,
                stream_slice,
                input,
                4,
                NFSFrameType::NFS4Status as u8,
                None,
            );
            SCLogDebug!("nfs4_tc_status frame {:?}", _nfs4_tc_status);
        }
        if nfs4_len > 8 {
            let _nfs4_tc_hdr = Frame::new(
                flow,
                stream_slice,
                input,
                8,
                NFSFrameType::NFS4Hdr as u8,
                None,
            );
            SCLogDebug!("nfs4_tc_hdr frame {:?}", _nfs4_tc_hdr);
            let _nfs4_tc_ops = Frame::new(
                flow,
                stream_slice,
                &input[8..],
                nfs4_len - 8,
                NFSFrameType::NFS4Ops as u8,
                None,
            );
            SCLogDebug!("nfs4_tc_ops frame {:?}", _nfs4_tc_ops);
        }
    }

    fn post_gap_housekeeping_for_files(&mut self) {
        let mut post_gap_txs = false;
        for tx in &mut self.transactions {
            if let Some(NFSTransactionTypeData::FILE(ref mut f)) = tx.type_data {
                if f.post_gap_ts > 0 {
                    if self.ts > f.post_gap_ts {
                        tx.request_done = true;
                        tx.response_done = true;
                        filetracker_trunc(&mut f.file_tracker);
                    } else {
                        post_gap_txs = true;
                    }
                }
            }
        }
        self.check_post_gap_file_txs = post_gap_txs;
    }

    /* after a gap we will consider all transactions complete for our
     * direction. File transfer transactions are an exception. Those
     * can handle gaps. For the file transactions we set the current
     * (flow) time and prune them in 60 seconds if no update for them
     * was received. */
    fn post_gap_housekeeping(&mut self, dir: Direction) {
        if self.ts_ssn_gap && dir == Direction::ToServer {
            for tx in &mut self.transactions {
                if tx.id >= self.tx_id {
                    SCLogDebug!("post_gap_housekeeping: done");
                    break;
                }
                if let Some(NFSTransactionTypeData::FILE(ref mut f)) = tx.type_data {
                    // leaving FILE txs open as they can deal with gaps. We
                    // remove them after 60 seconds of no activity though.
                    if f.post_gap_ts == 0 {
                        f.post_gap_ts = self.ts + 60;
                        self.check_post_gap_file_txs = true;
                    }
                } else {
                    SCLogDebug!("post_gap_housekeeping: tx {} marked as done TS", tx.id);
                    tx.request_done = true;
                }
            }
        } else if self.tc_ssn_gap && dir == Direction::ToClient {
            for tx in &mut self.transactions {
                if tx.id >= self.tx_id {
                    SCLogDebug!("post_gap_housekeeping: done");
                    break;
                }
                if let Some(NFSTransactionTypeData::FILE(ref mut f)) = tx.type_data {
                    // leaving FILE txs open as they can deal with gaps. We
                    // remove them after 60 seconds of no activity though.
                    if f.post_gap_ts == 0 {
                        f.post_gap_ts = self.ts + 60;
                        self.check_post_gap_file_txs = true;
                    }
                } else {
                    SCLogDebug!("post_gap_housekeeping: tx {} marked as done TC", tx.id);
                    tx.request_done = true;
                    tx.response_done = true;
                }
            }
        }
    }

    /// Wire the looked-up name into the xidmap. False when the request could
    /// not be parsed; the caller raises the event on the transaction this
    /// record creates, since set_event() would land on an older one.
    pub fn process_request_record_lookup(
        &mut self, r: &RpcPacket, xidmap: &mut NFSRequestXidMap,
    ) -> bool {
        match parse_nfs3_request_lookup(r.prog_data) {
            Ok((_, lookup)) => {
                SCLogDebug!("LOOKUP {:?}", lookup);
                xidmap.file_name = lookup.name_vec;
                true
            }
            _ => false,
        }
    }

    pub fn xidmap_handle2name(&mut self, xidmap: &mut NFSRequestXidMap) {
        if let Some(n) = self.namemap.get(&xidmap.file_handle) {
            SCLogDebug!("xidmap_handle2name: name {:?}", n);
            xidmap.file_name = n.to_vec();
        } else {
            SCLogDebug!(
                "xidmap_handle2name: object {:?} not found",
                xidmap.file_handle
            );
        }
    }

    /// complete request record
    fn process_request_record(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, r: &RpcPacket,
    ) {
        SCLogDebug!(
            "REQUEST {} procedure {} ({}) blob size {}",
            r.hdr.xid,
            r.procedure,
            self.requestmap.len(),
            r.prog_data.len()
        );

        // only program 100003 is NFS; other programs on the connection,
        // like NFSACL whose v3 procedure numbers alias ours, are left
        // unparsed and their replies go unmatched and silent
        if r.program != 100003 {
            return;
        }

        // set the flow version from the request: a transaction logged before
        // the first reply (a WRITE completing on its request, a v2 WRITE)
        // would otherwise report version 0
        if self.nfs_version == 0 {
            self.nfs_version = r.progver as u16;
        }

        match r.progver {
            4 => {
                self.add_nfs4_ts_frames(flow, stream_slice, r.prog_data, r.prog_data_size as i64);
                self.process_request_record_v4(r)
            }
            3 => {
                self.add_nfs_ts_frame(flow, stream_slice, r.prog_data, r.prog_data_size as i64);
                self.process_request_record_v3(flow, r)
            }
            2 => {
                self.add_nfs_ts_frame(flow, stream_slice, r.prog_data, r.prog_data_size as i64);
                self.process_request_record_v2(flow, r)
            }
            _ => {}
        }
    }

    pub fn new_file_tx(
        &mut self, file_handle: &[u8], file_name: &[u8], direction: Direction,
    ) -> &mut NFSTransaction {
        let mut tx = self.new_tx();
        tx.file_name = file_name.to_vec();
        tx.file_handle = file_handle.to_vec();
        tx.is_file_tx = true;
        self.file_tx_count += 1;

        tx.type_data = Some(NFSTransactionTypeData::FILE(NFSTransactionFile::new()));
        if let Some(NFSTransactionTypeData::FILE(ref mut d)) = tx.type_data {
            d.direction = direction;
            d.file_tracker.tx_id = tx.id - 1;
            tx.tx_data.update_file_flags(self.state_data.file_flags);
            d.update_file_flags(tx.tx_data.0.file_flags);
        }
        tx.tx_data.init_files_opened();
        tx.tx_data.0.file_tx = if direction == Direction::ToServer {
            STREAM_TOSERVER
        } else {
            STREAM_TOCLIENT
        }; // TODO direction to flag func?
        SCLogDebug!(
            "new_file_tx: TX FILE created: ID {} NAME {}",
            tx.id,
            String::from_utf8_lossy(file_name)
        );
        self.transactions.push(tx);
        let tx_ref = self.transactions.last_mut();
        return tx_ref.unwrap();
    }

    pub fn get_file_tx_by_handle(
        &mut self, file_handle: &[u8], direction: Direction,
    ) -> Option<&mut NFSTransaction> {
        let fh = file_handle.to_vec();
        for tx in &mut self.transactions {
            if let Some(NFSTransactionTypeData::FILE(ref mut d)) = tx.type_data {
                if tx.is_file_tx
                    && !tx.is_file_closed
                    && direction == d.direction
                    && tx.file_handle == fh
                {
                    tx.tx_data.update_file_flags(self.state_data.file_flags);
                    d.update_file_flags(tx.tx_data.0.file_flags);
                    SCLogDebug!("Found NFS file TX with ID {} XID {:04X}", tx.id, tx.xid);
                    tx.tx_data.0.updated_tc = true;
                    tx.tx_data.0.updated_ts = true;
                    return Some(tx);
                }
            }
        }
        SCLogDebug!("Failed to find NFS TX with handle {:?}", file_handle);
        return None;
    }

    /// WRITE argument extent within prog_data (RFC 1094 / RFC 1813):
    /// v3 fh len + fh + offset(8) + count + stable + data len; the file data
    /// is XDR opaque (length-prefixed) in both, XDR fill follows it.
    pub fn nfs_write_extent(fh_len: u32, file_len: u32) -> u32 {
        24u32.saturating_add(fh_len).saturating_add(file_len)
    }

    pub fn process_write_record<'b>(
        &mut self, flow: *mut Flow, r: &RpcPacket<'b>, w: &Nfs3RequestWrite<'b>,
    ) -> u32 {
        // the parsed extent within prog_data (per-version, see the
        // helper); the XDR fill follows it when unaligned.
        let extent = Self::nfs_write_extent(w.handle.len, w.file_len);

        // for now assume that stable FILE_SYNC flags means a single chunk
        let is_last = w.stable == 2;
        let file_handle = w.handle.value.to_vec();
        let file_name = if let Some(name) = self.namemap.get(w.handle.value) {
            SCLogDebug!("WRITE name {:?}", name);
            name.to_vec()
        } else {
            SCLogDebug!("WRITE object {:?} not found", w.handle.value);
            Vec::new()
        };

        // The record must cover the parsed extent: a claim shorter than the
        // args would run the file data past the record boundary into the next
        // RPC. A claim larger than the extent is not an error, it is the
        // record tail (the XDR pad, or bytes the sender put in the record
        // after the args): the chunk promise covers it so it is never parsed.
        // No alignment is assumed, some senders do not pad the handle.
        // unbuffered record tail (file data + XDR fill) left in the stream
        let tail = record_tail(r.prog_data_size, r.prog_data.len());
        if !self.is_udp && extent > r.prog_data_size {
            SCLogDebug!(
                "WRITE claim below extent (claim {} extent {}): skipping {} stream bytes",
                r.prog_data_size,
                extent,
                tail
            );
            // rejected tx + event, same pattern as the too-large arm
            let tx = self.new_file_tx(&file_handle, &file_name, Direction::ToServer);
            tx.procedure = NFSPROC3_WRITE;
            tx.xid = r.hdr.xid;
            tx.is_first = true;
            tx.nfs_version = r.progver as u16;
            tx.request_done = true;
            tx.response_done = true;
            tx.is_file_closed = true;
            tx.tx_data.set_event(NFSEvent::MalformedData as u8);
            tx.tx_data.0.updated_ts = true;
            tx.tx_data.0.updated_tc = true;
            tx.tx_data.0.files_opened = 0;
            self.set_skip(Direction::ToServer, tail);
            self.ts_chunk_xid = 0;
            self.ts_chunk_left = 0;
            self.ts_chunk_tail = 0;
            self.ts_chunk_fh.clear();
            return 0;
        }

        if w.count == 0 {
            // No file data, but the rest of a partial record must not be
            // parsed as the next RPC record: skip to the record boundary.
            // Nothing is pending for a complete record.
            if !self.is_udp {
                self.set_skip(Direction::ToServer, tail);
            }
            return 0;
        }

        // Oversized WRITE: log + skip to the record boundary to stay in sync.
        // A zero limit disables the check.
        let max_write_size = unsafe { NFS_CFG_MAX_WRITE_SIZE };
        if max_write_size != 0 && w.count > max_write_size {
            let tx = self.new_file_tx(&file_handle, &file_name, Direction::ToServer);
            tx.procedure = r.procedure;
            tx.xid = r.hdr.xid;
            tx.is_first = true;
            tx.nfs_version = r.progver as u16;
            tx.request_done = true;
            tx.response_done = true;
            // Close the file transaction so a later same-handle
            // operation cannot reuse this rejected one.
            tx.is_file_closed = true;
            tx.tx_data.set_event(NFSEvent::WriteRequestTooLarge as u8);
            // Complete the rejected transaction immediately: without
            // this the tx and its event only surface at flow teardown.
            tx.tx_data.0.updated_ts = true;
            tx.tx_data.0.updated_tc = true;
            // Rejected tx never opened a file: zero files_opened, else the tx
            // (and file) stays live until teardown and grows unbounded on repeats.
            tx.tx_data.0.files_opened = 0;
            // Skip to the RPC record boundary: claim vs data can disagree, so
            // the skip follows the record marker, not the claimed count
            let pending = record_tail(r.prog_data_size, r.prog_data.len());
            if !self.is_udp {
                self.set_skip(Direction::ToServer, pending);
                self.ts_chunk_xid = 0;
                self.ts_chunk_left = 0;
                self.ts_chunk_tail = 0;
                self.ts_chunk_fh.clear();
            }
            SCLogDebug!(
                "WRITE too large (claim {} > {}): skipping {} stream bytes",
                w.count,
                unsafe { NFS_CFG_MAX_WRITE_SIZE },
                pending
            );
            return 0;
        }

        // The FSINFO ceiling is advisory: non-compliant peers routinely
        // exceed the advertised max transfer size in the wild, so flag it
        // but keep processing (the configured limit above stays the hard
        // security boundary).
        let fsinfo_exceeded = self.fsinfo_max_write > 0 && w.count > self.fsinfo_max_write;

        let mut queue_exceeded = false;
        // what the record tail holds beyond the file data the tracker has not
        // seen: the XDR pad, at most 3 bytes. Anything else the record carries
        // after the args is drained by the promise's tail accounting, never as
        // file data or fill.
        let unbuffered = w.file_len - w.file_data.len() as u32;
        let stream_fill = cmp::min(tail.saturating_sub(unbuffered), 3);
        // the record's file data is still to come: the tx completes in the
        // chunk path, not here, or the pending bytes never reach the tracker
        let is_partial = w.file_data.len() < w.file_len as usize;

        let found = match self.get_file_tx_by_handle(&file_handle, Direction::ToServer) {
            Some(tx) => {
                if let Some(NFSTransactionTypeData::FILE(ref mut tdf)) = tx.type_data {
                    // A write starting below the high-water mark overlaps
                    // data already tracked for this file: flag the file tx
                    // itself (transactions.last() can be unrelated).
                    if w.offset < tdf.file_tracker.tracked {
                        tx.tx_data.set_event(NFSEvent::FileOverlap as u8);
                        tx.tx_data.0.updated_ts = true;
                        tx.tx_data.0.updated_tc = true;
                    }
                    if let Some(event) = write_queue_limit_event(
                        &tdf.file_tracker,
                        w.offset,
                        w.file_data.len() as u64,
                    ) {
                        // Attach to the affected file tx, not the newest tx.
                        tx.tx_data.set_event(event as u8);
                        tx.tx_data.0.updated_ts = true;
                        tx.tx_data.0.updated_tc = true;
                        queue_exceeded = true;
                    } else {
                        filetracker_newchunk(
                            &mut tdf.file_tracker,
                            &file_name,
                            w.file_data,
                            w.offset,
                            w.file_len,
                            stream_fill as u8,
                            is_last,
                            &r.hdr.xid,
                        );
                        tdf.chunk_count += 1;
                        tdf.note_chunk_data(w.offset, w.file_data.len() as u64);
                        // The WRITE reply is matched to this tx by xid, and it
                        // carries a status whether or not the write was
                        // FILE_SYNC, so record the xid on every chunk.
                        tdf.file_last_xid = r.hdr.xid;
                        tdf.note_write_xid(r.hdr.xid);
                        if is_last {
                            tx.is_last = true;
                            // mainline: a FILE_SYNC write settles the response
                            // side of the file tx here (the reply path skips
                            // WRITE), and the request side either right here or,
                            // for a record still pending, in the chunk path.
                            tx.response_done = true;
                            if !is_partial {
                                tx.request_done = true;
                                tx.is_file_closed = true;
                            }
                            sc_app_layer_parser_trigger_raw_stream_inspection(
                                flow,
                                Direction::ToClient as i32,
                            );
                        }
                    }
                    if fsinfo_exceeded {
                        tx.tx_data.set_event(NFSEvent::FsinfoTooLarge as u8);
                    }
                    true
                } else {
                    false
                }
            }
            None => false,
        };
        if !found {
            let tx = self.new_file_tx(&file_handle, &file_name, Direction::ToServer);
            if let Some(NFSTransactionTypeData::FILE(ref mut tdf)) = tx.type_data {
                if let Some(event) =
                    write_queue_limit_event(&tdf.file_tracker, w.offset, w.file_data.len() as u64)
                {
                    // tx just created: set the event on it directly.
                    tx.tx_data.set_event(event as u8);
                    tx.tx_data.0.updated_ts = true;
                    tx.tx_data.0.updated_tc = true;
                    queue_exceeded = true;
                    // Chunk rejected before the file was opened: complete + close the
                    // tx and zero files_opened, else it dangles until teardown.
                    tx.request_done = true;
                    tx.response_done = true;
                    tx.is_file_closed = true;
                    tx.tx_data.0.files_opened = 0;
                } else {
                    filetracker_newchunk(
                        &mut tdf.file_tracker,
                        &file_name,
                        w.file_data,
                        w.offset,
                        w.file_len,
                        stream_fill as u8,
                        is_last,
                        &r.hdr.xid,
                    );
                    tdf.note_chunk_data(w.offset, w.file_data.len() as u64);
                }
                // see the branch above: the reply finds the tx by xid
                if !queue_exceeded {
                    tdf.file_last_xid = r.hdr.xid;
                    tdf.note_write_xid(r.hdr.xid);
                }
                if is_last && !queue_exceeded {
                    tx.is_last = true;
                    // A FILE_SYNC write settles the response side here even
                    // when the record is still pending, as the branch above
                    // does; the request side and the close follow with the
                    // rest of the record. Without this the tx dangles open
                    // until the flow is evicted.
                    tx.response_done = true;
                    /* if this is a partial record we will close the tx
                     * when we've received the final data */
                    if !is_partial {
                        tx.request_done = true;
                        tx.is_file_closed = true;
                        sc_app_layer_parser_trigger_raw_stream_inspection(
                            flow,
                            Direction::ToServer as i32,
                        );
                    }
                }
            }
            tx.procedure = r.procedure;
            tx.xid = r.hdr.xid;
            tx.is_first = true;
            tx.nfs_version = r.progver as u16;
            if fsinfo_exceeded {
                tx.tx_data.set_event(NFSEvent::FsinfoTooLarge as u8);
            }
        }
        if !self.is_udp {
            if queue_exceeded {
                // Don't buffer the rest of the record: skip to its RPC
                // boundary. Complete records need no skip: the loop's rounded
                // advance has already consumed the alignment pad.
                let pending = record_tail(r.prog_data_size, r.prog_data.len());
                self.set_skip(Direction::ToServer, pending);
                self.ts_chunk_xid = 0;
                self.ts_chunk_left = 0;
                self.ts_chunk_tail = 0;
                self.ts_chunk_fh.clear();
                SCLogDebug!("WRITE queue exceeded: skipping {} stream bytes", pending);
            } else {
                self.ts_chunk_xid = r.hdr.xid;
                // the chunk promise follows what the parser/tracker actually
                // consume (file_len-based, incl. partial data): a count-based
                // promise outlives the record when count > file_len and would
                // eat the following record's bytes as chunk continuation
                debug_validate_bug_on!(w.file_data.len() as u32 > w.file_len);
                // chunk promise = the record's unbuffered tail; a complete
                // record leaves none
                let pending = record_tail(r.prog_data_size, r.prog_data.len());
                self.ts_chunk_left = pending;
                self.ts_chunk_tail = pending;
                self.ts_chunk_fh = file_handle;
                SCLogDebug!(
                    "REQUEST chunk_xid {:04X} chunk_left {} chunk_tail {}",
                    self.ts_chunk_xid,
                    self.ts_chunk_left,
                    self.ts_chunk_tail
                );
            }
        }
        0
    }

    fn process_partial_write_request_record<'b>(
        &mut self, flow: *mut Flow, r: &RpcPacket<'b>, w: &Nfs3RequestWrite<'b>,
    ) -> u32 {
        SCLogDebug!(
            "REQUEST {} procedure {} blob size {}",
            r.hdr.xid,
            r.procedure,
            r.prog_data.len()
        );

        let mut xidmap = NFSRequestXidMap::new(r.progver, r.procedure, 0);
        xidmap.file_handle = w.handle.value.to_vec();
        self.requestmap.put(r.hdr.xid, xidmap);

        return self.process_write_record(flow, r, w);
    }
    /// Reject a partial v4 WRITE compound whose claimed length exceeds the
    /// limit: log the tx and skip the record so the data blob is never buffered.
    pub(crate) fn process_partial_v4_write_request_record(&mut self, r: &RpcPacket<'_>) {
        SCLogDebug!(
            "REQUEST {} partial v4 WRITE rejected: claim exceeds {}",
            r.hdr.xid,
            unsafe { NFS_CFG_MAX_WRITE_SIZE }
        );

        let xidmap = NFSRequestXidMap::new(r.progver, r.procedure, 0);
        self.requestmap.put(r.hdr.xid, xidmap);

        let tx = self.new_file_tx(&b""[..], &b""[..], Direction::ToServer);
        tx.procedure = NFSPROC4_WRITE;
        tx.xid = r.hdr.xid;
        tx.is_first = true;
        tx.nfs_version = 4;
        tx.request_done = true;
        tx.response_done = true;
        // Close the file transaction so a later same-handle
        // operation cannot reuse this rejected one.
        tx.is_file_closed = true;
        tx.tx_data.set_event(NFSEvent::WriteRequestTooLarge as u8);
        // Complete the rejected transaction immediately: without
        // this the tx and its event only surface at flow teardown.
        tx.tx_data.0.updated_ts = true;
        tx.tx_data.0.updated_tc = true;
        // Rejected tx never opened a file: zero files_opened, else the tx
        // (and file) stays live until teardown and grows unbounded on repeats.
        tx.tx_data.0.files_opened = 0;
        // Skip to the RPC record boundary: claim vs data can disagree, and
        // claimed-count math lands mid-padding or in a later record.
        let pending = record_tail(r.prog_data_size, r.prog_data.len());
        self.set_skip(Direction::ToServer, pending);
        self.ts_chunk_xid = 0;
        self.ts_chunk_left = 0;
        self.ts_chunk_tail = 0;
        SCLogDebug!(
            "v4 WRITE too large (record claim {} > {}): skipping {} stream bytes",
            r.prog_data_size,
            unsafe { NFS_CFG_MAX_WRITE_SIZE },
            pending
        );
    }

    /// Mark a partially buffered v4 COMPOUND request record malformed and skip it
    /// so the (attacker-controlled) record length is never buffered: the scanner's
    /// structural errors are definitive and the full parser rejects the same record.
    pub(crate) fn process_partial_v4_malformed_request_record(&mut self, r: &RpcPacket<'_>) {
        SCLogDebug!(
            "REQUEST {} partial v4 COMPOUND rejected: structural scan error",
            r.hdr.xid
        );
        // Mirror the full record path: register the xid so a matching reply
        // is processed like any other v4 request.
        let xidmap = NFSRequestXidMap::new(r.progver, r.procedure, 0);
        self.requestmap.put(r.hdr.xid, xidmap);
        self.reject_v4_malformed_request_record(r);
    }

    /// Log a malformed tx for a v4 COMPOUND request record that never reached
    /// the compound parser and skip to its boundary. An event that does not
    /// land on a tx does not exist: set_event marks the newest tx, which is
    /// another RPC's when the flow has one, and none on a flow that has not.
    /// Callers own the requestmap entry (a GSS record must keep its creds).
    pub(crate) fn reject_v4_malformed_request_record(&mut self, r: &RpcPacket<'_>) {
        let mut tx = self.new_tx();
        tx.xid = r.hdr.xid;
        tx.procedure = r.procedure;
        tx.nfs_version = r.progver as u16;
        tx.request_done = true;
        tx.response_done = true;
        tx.is_file_closed = true;
        tx.tx_data.set_event(NFSEvent::MalformedData as u8);
        tx.tx_data.0.updated_ts = true;
        tx.tx_data.0.updated_tc = true;
        self.transactions.push(tx);
        // Skip to the RPC record boundary without buffering the claimed rest
        // of the record.
        let pending = record_tail(r.prog_data_size, r.prog_data.len());
        self.set_skip(Direction::ToServer, pending);
        self.ts_chunk_xid = 0;
        self.ts_chunk_left = 0;
        self.ts_chunk_tail = 0;
        SCLogDebug!(
            "v4 COMPOUND malformed (record claim {}): skipping {} stream bytes",
            r.prog_data_size,
            pending
        );
    }

    /// Reject a complete v4 COMPOUND request record the parser could not read.
    ///
    /// The regular path only did `set_event`, which labels the most recent tx and
    /// is a no-op when the state has none yet: the record was then consumed with
    /// nothing logged. Run the partial path's bounded scan over the very bytes the
    /// parser was given (`data`, so an RPCSEC_GSS wrapper is already unwrapped)
    /// and reuse its rejects: an oversized WRITE claim gets the write-too-large
    /// tx, everything else the malformed tx. A complete record has no unbuffered
    /// tail, so the skip those helpers set is 0.
    pub(crate) fn reject_failed_v4_compound_parse(&mut self, r: &RpcPacket<'_>, data: &[u8]) {
        let max_write = unsafe { NFS_CFG_MAX_WRITE_SIZE };
        // a zero limit disables the check
        if max_write != 0
            && matches!(
                scan_nfs4_request_compound_write_len(data, max_write),
                Nfs4CompoundScan::Oversized(_)
            )
        {
            SCLogDebug!(
                "REQUEST {} complete v4 COMPOUND unparsed: WRITE claim exceeds {}",
                r.hdr.xid,
                max_write
            );
            self.process_partial_v4_write_request_record(r);
            return;
        }
        SCLogDebug!(
            "REQUEST {} complete v4 COMPOUND unparsed: rejecting as malformed",
            r.hdr.xid
        );
        self.process_partial_v4_malformed_request_record(r);
    }

    /// Mark a partially buffered v4 COMPOUND reply record as malformed and
    /// skip it (bounded fallback; cf.
    /// process_partial_v4_malformed_request_record).
    fn process_partial_v4_malformed_response_record(&mut self, r: &RpcReplyPacket<'_>) {
        SCLogDebug!(
            "REPLY {} partial v4 COMPOUND rejected: structural scan error",
            r.hdr.xid
        );
        // Same bounded fallback on the response side: malformed tx + skip
        // the record, no buffering toward the claimed length.
        let mut tx = self.new_tx();
        tx.xid = r.hdr.xid;
        tx.nfs_version = self.nfs_version;
        tx.request_done = true;
        tx.response_done = true;
        tx.is_file_closed = true;
        tx.tx_data.set_event(NFSEvent::MalformedData as u8);
        tx.tx_data.0.updated_ts = true;
        tx.tx_data.0.updated_tc = true;
        self.transactions.push(tx);
        // Skip to the RPC record boundary without buffering the claimed rest
        // of the record; NB: requestmap entry kept, a second malformed reply
        // raises its own MalformedData
        let pending = record_tail(r.prog_data_size, r.prog_data.len());
        self.set_skip(Direction::ToClient, pending);
        self.tc_chunk_xid = 0;
        self.tc_chunk_left = 0;
        self.tc_chunk_tail = 0;
        self.tc_chunk_fh.clear();
        SCLogDebug!(
            "v4 COMPOUND reply malformed (record claim {}): skipping {} stream bytes",
            r.prog_data_size,
            pending
        );
    }

    /// The RPCSEC_GSS unwrap of a v4 COMPOUND reply record failed. The event
    /// belongs on the tx that owns the xid; with none fall back to a rejected
    /// tx of its own - a compound that opens no request tx (PUTFH+GETATTR, a
    /// SEQUENCE-led v4.1 compound) takes that branch on every bad reply, so it
    /// must carry the procedure the xidmap recorded.
    pub(crate) fn reject_v4_gss_reply_unwrap(&mut self, r: &RpcReplyPacket<'_>, procedure: u32) {
        // same tx the reply belongs to (cf. get_tx_by_xid); position first so
        // the fallback push is not fighting a borrow
        let known = self
            .transactions
            .iter()
            .position(|tx| !tx.is_file_tx && tx.xid == r.hdr.xid);
        if let Some(i) = known {
            let tx = &mut self.transactions[i];
            tx.tx_data.set_event(NFSEvent::MalformedData as u8);
            tx.response_done = true;
            tx.tx_data.0.updated_ts = true;
            tx.tx_data.0.updated_tc = true;
        } else {
            let mut tx = self.new_tx();
            tx.xid = r.hdr.xid;
            tx.procedure = procedure;
            tx.nfs_version = self.nfs_version;
            tx.request_done = true;
            tx.response_done = true;
            tx.is_file_closed = true;
            tx.tx_data.set_event(NFSEvent::MalformedData as u8);
            tx.tx_data.0.updated_ts = true;
            tx.tx_data.0.updated_tc = true;
            self.transactions.push(tx);
        }
        let pending = record_tail(r.prog_data_size, r.prog_data.len());
        self.set_skip(Direction::ToClient, pending);
        self.tc_chunk_xid = 0;
        self.tc_chunk_left = 0;
        self.tc_chunk_tail = 0;
        self.tc_chunk_fh.clear();
        SCLogDebug!(
            "v4 COMPOUND GSS unwrap failed (record claim {}): skipping {} stream bytes",
            r.prog_data_size,
            pending
        );
    }

    /// A reply that carries no program body - denied, or accepted at the
    /// message level with a non-zero accept_stat (GARBAGE_ARGS, PROC_UNAVAIL) -
    /// still has to finish the transaction its call opened: a READ file tx by
    /// handle, a WRITE file tx by xid and then handle, anything else the call's
    /// own tx. Bytes past that header are not RFC 5531.
    fn process_reply_without_body(
        &mut self, flow: *mut Flow, r: &RpcReplyPacket, xidmap: &NFSRequestXidMap,
    ) {
        if r.prog_data_size > 0 {
            self.set_event_new_tx(r.hdr.xid, Direction::ToClient, NFSEvent::MalformedData);
        }

        let v = xidmap.progver;
        let p = xidmap.procedure;
        let is_read = (v == 2 && p == NFSPROC2_READ) || (v == 3 && p == NFSPROC3_READ);
        if is_read {
            // A READ file tx lives on the to-client side and is keyed by
            // handle: neither get_tx_by_xid nor get_write_file_tx finds it.
            if let Some(tx) = self.get_file_tx_by_handle(&xidmap.file_handle, Direction::ToClient) {
                tx.set_reply_status(r.reply_state, 0, false);
            }
            return;
        }

        let is_write = (v == 2 && p == NFSPROC2_WRITE) || (v == 3 && p == NFSPROC3_WRITE);
        let write_handle = if is_write {
            xidmap.file_handle.as_slice()
        } else {
            &[]
        };
        SCLogDebug!(
            "denied reply for xid {:04X}: reject_state {}",
            r.hdr.xid,
            r.reject_state
        );
        self.mark_response_tx_done(flow, r.hdr.xid, r.reply_state, 0, false, &[], write_handle);
    }

    fn process_reply_record(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice, r: &RpcReplyPacket,
    ) -> u32 {
        let mut xidmap;
        match self.requestmap.pop(&r.hdr.xid) {
            Some(p) => {
                xidmap = p;
            }
            _ => {
                SCLogDebug!(
                    "REPLY: xid {:04X} NOT FOUND. GAPS? TS:{} TC:{}",
                    r.hdr.xid,
                    self.ts_ssn_gap,
                    self.tc_ssn_gap
                );

                // TODO we might be able to try to infer from the size + data
                // that this is a READ reply and pass the data to the file API anyway?
                return 0;
            }
        }
        SCLogDebug!(
            "process_reply_record: removed xid {:04X} from requestmap",
            r.hdr.xid
        );

        if self.nfs_version == 0 {
            self.nfs_version = xidmap.progver as u16;
        }

        // RFC 5531: neither a denied reply nor one rejected at the message
        // level carries a program body. Score the transaction and keep the
        // empty body away from the version handlers, which would read it as
        // malformed - and, for v4, leave the request transaction open.
        if r.reply_state != RPCMSG_ACCEPTED || r.accept_state != 0 {
            self.process_reply_without_body(flow, r, &xidmap);
            return 0;
        }

        match xidmap.progver {
            2 => {
                SCLogDebug!("NFSv2 reply record");
                self.add_nfs_tc_frames(flow, stream_slice, r.prog_data, r.prog_data_size as i64);
                self.process_reply_record_v2(flow, r, &xidmap);
                return 0;
            }
            3 => {
                SCLogDebug!("NFSv3 reply record");
                self.add_nfs_tc_frames(flow, stream_slice, r.prog_data, r.prog_data_size as i64);
                self.process_reply_record_v3(flow, r, &mut xidmap);
                return 0;
            }
            4 => {
                SCLogDebug!("NFSv4 reply record");
                self.add_nfs4_tc_frames(flow, stream_slice, r.prog_data, r.prog_data_size as i64);
                self.process_reply_record_v4(flow, r, &mut xidmap);
                return 0;
            }
            _ => {
                SCLogDebug!("Invalid NFS version");
                self.set_event(NFSEvent::NonExistingVersion);
                return 0;
            }
        }
    }

    // update in progress chunks for file transfers
    // return how much data we consumed
    fn filetracker_update(
        &mut self, flow: *mut Flow, direction: Direction, data: &[u8], gap_size: u32,
    ) -> u32 {
        self.filetracker_advance(flow, direction, data.len() as u32, |ft| {
            filetracker_update(ft, data, gap_size)
        })
    }

    // advance in-progress file transfers over a reassembly gap: the gap is
    // passed by length only, so nothing is materialized
    // return how much of the gap we consumed
    fn filetracker_gap(&mut self, flow: *mut Flow, direction: Direction, gap_len: u32) -> u32 {
        self.filetracker_advance(flow, direction, gap_len, |ft| filetracker_gap(ft, gap_len))
    }

    fn filetracker_advance(
        &mut self, flow: *mut Flow, direction: Direction, len: u32,
        update: impl FnOnce(&mut FileTransferTracker) -> u32,
    ) -> u32 {
        // The chunk promise is the unbuffered tail of the record that armed it
        // (file data + its XDR fill, see record_tail): chunk_left bounds the
        // file data still missing for the chunk, chunk_tail bounds the stream
        // bytes that belong to the record.
        let mut chunk_left = if direction == Direction::ToServer {
            self.ts_chunk_left
        } else {
            self.tc_chunk_left
        };
        let mut chunk_tail = if direction == Direction::ToServer {
            self.ts_chunk_tail
        } else {
            self.tc_chunk_tail
        };

        // Backstop: cap the OOO queue on every open file tx (an interleaved
        // handle can hide a queue); runs when the call feeds data: app-layer
        // OOO needs no stream gap to grow a queue, an empty call grows none.
        // A queue can only exist inside a held file tx.
        if len > 0 && self.file_tx_count > 0 {
            // Last-resort cap for OOO data: configured size/count
            // (1 GiB / 1024 when limits are off).
            let backstop = ooo_queue_backstop(direction);
            let cnt_backstop = ooo_queue_backstop_cnt(direction);
            for tx in &mut self.transactions {
                if let Some(NFSTransactionTypeData::FILE(ref mut tdf)) = tx.type_data {
                    if tx.is_file_tx && !tx.is_file_closed && tdf.direction == direction {
                        let queued_data = tdf.file_tracker.get_queued_size();
                        let queued_cnt = tdf.file_tracker.get_inflight_cnt() as u64;
                        if queued_data > backstop || queued_cnt > cnt_backstop {
                            SCLogDebug!(
                                "QUEUED size {} / count {} > backstop {} / {}. Truncating file.",
                                queued_data,
                                queued_cnt,
                                backstop,
                                cnt_backstop
                            );
                            filetracker_trunc(&mut tdf.file_tracker);
                            // Attribute the truncation to the file tx
                            // actually truncated (not the newest tx).
                            tx.tx_data.set_event(NFSEvent::TruncatedFileData as u8);
                            tx.tx_data.0.updated_ts = true;
                            tx.tx_data.0.updated_tc = true;
                        }
                    }
                }
            }
        }

        if chunk_left == 0 {
            return 0;
        }
        // record tail at call start: bounds the stream bytes a rejected
        // continuation may consume/skip
        let chunk_tail0 = chunk_tail;
        let to_client = direction == Direction::ToClient;
        let xid = if direction == Direction::ToServer {
            self.ts_chunk_xid
        } else {
            self.tc_chunk_xid
        };
        SCLogDebug!(
            "filetracker_update: chunk left {}, input {} chunk_xid {:04X}",
            chunk_left,
            len,
            xid
        );

        let file_handle;
        // we have the data that we expect
        if chunk_left <= len {
            chunk_left = 0;
            // chunk_tail is reduced by what is consumed below: if the record's
            // XDR padding is not (all) in this input, the chunk stays active
            // until the tail accounting has drained

            if direction == Direction::ToServer {
                file_handle = self.ts_chunk_fh.to_vec();
            } else {
                // the handle is mirrored in the state for the length of the
                // chunk: the requestmap is bounded and may have evicted the
                // READ's xid (which is why the chunk is still delivered)
                file_handle = self.tc_chunk_fh.to_vec();

                // chunk done, remove requestmap entry (unless evicted)
                self.requestmap.pop(&xid);
            }
        } else {
            chunk_left -= len;

            file_handle = if direction == Direction::ToServer {
                self.ts_chunk_fh.to_vec()
            } else {
                self.tc_chunk_fh.to_vec()
            };
        }

        // Chunk-path queue-limit bookkeeping, acted on after the tx borrow
        // ends: the event to raise and how many chunk bytes to skip/reset.
        let mut limit_event: Option<NFSEvent> = None;
        let mut limit_skip: u32 = 0;
        let mut consumed: u32 = 0;
        // the chunk promise outlived its tx (closed, evicted, or the tx is not
        // a file tx): release it after the borrow ends
        let mut promise_orphaned = false;
        // get the tx and update it. A tx whose tracker has no open file cannot
        // take the chunk: its tracker never got a chunk, as it replaced the
        // chunk's tx after that was closed (e.g. by the max-tx limit), or its
        // file was already closed. Handle it like a missing tx.
        let tx = self
            .get_file_tx_by_handle(&file_handle, direction)
            .filter(|tx| match tx.type_data {
                Some(NFSTransactionTypeData::FILE(ref tdf)) => !tdf.file_tracker.is_done(),
                _ => false,
            });
        match tx {
            Some(tx) => {
                if let Some(NFSTransactionTypeData::FILE(ref mut tdf)) = tx.type_data {
                    // Chunk-path queue limit (not a newchunk caller): enforce
                    // the operator max-{read,write}-queue-size/cnt directly;
                    // overflow -> event + skip. The add counts file data only:
                    // the tracker's remaining chunk bytes cap the record tail.
                    let add = chunk_queue_add(
                        chunk_tail,
                        len as usize,
                        tdf.file_tracker.get_chunk_left(),
                    );
                    if add > 0 && tdf.file_tracker.current_chunk_is_ooo() {
                        // Only an active OOO chunk continuation grows the queue; in-order
                        // data drains it, so it is never rejected here.
                        let ev = if to_client {
                            read_chunk_queue_limit_event(&tdf.file_tracker, add)
                        } else {
                            write_chunk_queue_limit_event(&tdf.file_tracker, add)
                        };
                        if let Some(e) = ev {
                            // Attach to the affected file tx (not the newest tx).
                            tx.tx_data.set_event(e as u8);
                            tx.tx_data.0.updated_ts = true;
                            tx.tx_data.0.updated_tc = true;
                            // Drop the rejected chunk: clear queue + in-progress chunk.
                            filetracker_trunc(&mut tdf.file_tracker);
                            limit_event = Some(e);
                            // stream accounting follows the record tail (see
                            // record_tail), not a count promise: a count
                            // promise runs the consume/skip past the record into
                            // the next RPC
                            let total = chunk_tail0;
                            if total > len {
                                // all of this segment is record tail; the rest is
                                // skipped on later calls
                                consumed = len;
                                limit_skip = total - len;
                            } else {
                                // consume exactly the tail: the stream lands on
                                // the next RPC boundary
                                consumed = total;
                            }
                            chunk_tail = 0;
                        }
                    }
                    if limit_event.is_none() {
                        // reset timestamp if we get called after a gap
                        if tdf.post_gap_ts > 0 {
                            tdf.post_gap_ts = 0;
                        }

                        // A chunk is a piece of file data: an input that only
                        // carries record slack must not bump the count
                        if add > 0 {
                            tdf.chunk_count += 1;
                        }
                        // terminal chunk completing here must carry the is_last
                        // bookkeeping; capture before the update (tracker consumes it)
                        let is_last_chunk = tdf.file_tracker.get_chunk_is_last()
                            && !tdf.file_tracker.is_truncated();
                        let cs = update(&mut tdf.file_tracker);
                        // file bytes only: on a record's last segment `data`
                        // also carries XDR fill and the next pipelined record
                        tdf.total_bytes += add;
                        /* see if we need to close the tx. A truncated tracker is
                         * never done, so also close it when the data of its last
                         * chunk is complete. */
                        if tdf.file_tracker.is_done() || (tx.is_last && chunk_left == 0) {
                            if direction == Direction::ToClient {
                                if is_last_chunk {
                                    tdf.file_last_xid = xid;
                                    tx.is_last = true;
                                }
                                tx.response_done = true;
                                tx.is_file_closed = true;
                                SCLogDebug!(
                                    "TX {} response is done now that the file track is ready",
                                    tx.id
                                );
                                if !flow.is_null() {
                                    sc_app_layer_parser_trigger_raw_stream_inspection(
                                        flow,
                                        Direction::ToClient as i32,
                                    );
                                }
                            } else {
                                if is_last_chunk {
                                    tdf.file_last_xid = xid;
                                    tx.is_last = true;
                                }
                                tx.request_done = true;
                                tx.is_file_closed = true;
                                SCLogDebug!(
                                    "TX {} request is done now that the file track is ready",
                                    tx.id
                                );
                                if !flow.is_null() {
                                    sc_app_layer_parser_trigger_raw_stream_inspection(
                                        flow,
                                        Direction::ToServer as i32,
                                    );
                                }
                            }
                        }
                        consumed = cs;
                    }
                } else {
                    consumed = 0;
                    promise_orphaned = true;
                }
            }
            None => {
                consumed = 0;
                promise_orphaned = true;
            }
        };

        if promise_orphaned {
            // tx gone (closed/evicted, or not a file tx): release the promise
            // from the call-start tail (the completion branch may have zeroed
            // the local); the chunk state is dropped below
            if chunk_tail0 > len {
                consumed = len;
                self.set_skip(direction, chunk_tail0 - len);
            } else {
                consumed = chunk_tail0;
            }
            chunk_left = 0;
            chunk_tail = 0;
            if to_client {
                self.requestmap.pop(&xid);
            }
        }

        // the record tail shrinks by what the tracker consumed from the stream
        if limit_event.is_none() && consumed > 0 {
            chunk_tail = chunk_tail.saturating_sub(consumed);
        }
        // the rest of the record that is in this input is consumed too, so it
        // is not parsed as an RPC record: the slack of a record can start in
        // an input that also carries file bytes, without the record ending
        if limit_event.is_none() && chunk_tail > 0 {
            let rest = cmp::min(chunk_tail, (len).saturating_sub(consumed));
            consumed += rest;
            chunk_tail -= rest;
        }

        // persist after the limit bookkeeping: the rejected-chunk reset and
        // the normal-path tail decrement both land in the stream state
        if direction == Direction::ToServer {
            self.ts_chunk_left = chunk_left;
            self.ts_chunk_tail = chunk_tail;
        } else {
            self.tc_chunk_left = chunk_left;
            self.tc_chunk_tail = chunk_tail;
        }
        // all of the chunk's record is consumed: forget the chunk
        if chunk_left == 0 && chunk_tail == 0 {
            if direction == Direction::ToServer {
                self.ts_chunk_xid = 0;
                self.ts_chunk_fh.clear();
            } else {
                self.tc_chunk_xid = 0;
                self.tc_chunk_fh.clear();
            }
        }

        // Chunk-limit overflow: reset chunk state and skip the promised
        // remainder (event attached to the file tx under the borrow).
        if let Some(_ev) = limit_event {
            if to_client {
                self.tc_chunk_left = 0;
                self.tc_chunk_xid = 0;
                self.tc_chunk_fh.clear();
                self.requestmap.pop(&xid);
            } else {
                self.ts_chunk_left = 0;
                self.ts_chunk_xid = 0;
                self.ts_chunk_fh.clear();
            }
            if limit_skip > 0 {
                self.set_skip(direction, limit_skip);
            }
        }
        return consumed;
    }

    /// xidmapr is an Option as it's already removed from the map if we
    /// have a complete record. Otherwise we do a lookup ourselves.
    pub fn process_read_record<'b>(
        &mut self, flow: *mut Flow, r: &RpcReplyPacket<'b>, reply: &NfsReplyRead<'b>,
        xidmapr: Option<&NFSRequestXidMap>, v3: bool,
    ) -> u32 {
        // The record must cover the parsed extent (status + attr_follows +
        // [post_op_attr] + count + eof + data_len + data); a larger claim is
        // the record tail, which the chunk promise consumes
        let extent = 20u32
            .saturating_add(if reply.attr_follows != 0 { 84 } else { 0 })
            .saturating_add(reply.data_len);
        // unbuffered record tail (reply data + XDR fill) left in the stream
        let tail = record_tail(r.prog_data_size, r.prog_data.len());

        if reply.count == 0 {
            // No file data, but the rest of a partial reply must not be
            // parsed as the next RPC record: skip to the record boundary.
            // Nothing is pending for a complete record.
            if !self.is_udp {
                self.set_skip(Direction::ToClient, tail);
            }
            // done with the request, as for a complete record
            if xidmapr.is_none() {
                self.requestmap.pop(&r.hdr.xid);
            }
            return 0;
        }

        if v3 && !self.is_udp && extent > r.prog_data_size {
            SCLogDebug!(
                "READ claim below extent (claim {} extent {}): skipping {} stream bytes",
                r.prog_data_size,
                extent,
                tail
            );
            // rejected tx + event, same pattern as the v4 malformed-response arm
            let mut tx = self.new_tx();
            tx.procedure = NFSPROC3_READ;
            tx.xid = r.hdr.xid;
            tx.nfs_version = self.nfs_version;
            tx.request_done = true;
            tx.response_done = true;
            tx.is_file_closed = true;
            tx.tx_data.set_event(NFSEvent::MalformedData as u8);
            tx.tx_data.0.updated_ts = true;
            tx.tx_data.0.updated_tc = true;
            self.transactions.push(tx);
            self.set_skip(Direction::ToClient, tail);
            self.tc_chunk_xid = 0;
            self.tc_chunk_left = 0;
            self.tc_chunk_tail = 0;
            self.tc_chunk_fh.clear();
            return 0;
        }

        let file_name;
        let file_handle;
        let chunk_offset;
        let nfs_version;

        match xidmapr {
            Some(xidmap) => {
                file_name = xidmap.file_name.to_vec();
                file_handle = xidmap.file_handle.to_vec();
                chunk_offset = xidmap.chunk_offset;
                nfs_version = xidmap.progver;
            }
            None => {
                if let Some(xidmap) = self.requestmap.get(&r.hdr.xid) {
                    file_name = xidmap.file_name.to_vec();
                    file_handle = xidmap.file_handle.to_vec();
                    chunk_offset = xidmap.chunk_offset;
                    nfs_version = xidmap.progver;
                } else {
                    // Unknown xid (unsolicited reply): the data cannot be
                    // associated. Skip to the record boundary instead of
                    // leaving the stream buffered toward the claim.
                    let pending = record_tail(r.prog_data_size, r.prog_data.len());
                    self.set_skip(Direction::ToClient, pending);
                    return 0;
                }
            }
        }
        SCLogDebug!("chunk_offset {}", chunk_offset);

        // Oversized READ reply: reject with an event, log the file as a tx when
        // one doesn't exist, skip the payload tail to stay in sync.
        let max_read_size = unsafe { NFS_CFG_MAX_READ_SIZE };
        if max_read_size != 0 && reply.count > max_read_size {
            let event = NFSEvent::ReadResponseTooLarge;
            match self.get_file_tx_by_handle(&file_handle, Direction::ToClient) {
                Some(tx) => {
                    // Rejected response is the final word for this read:
                    // complete the tx so it is actually logged.
                    tx.tx_data.set_event(event as u8);
                    tx.is_last = true;
                    tx.request_done = true;
                    tx.response_done = true;
                    // Close it so a later same-handle op cannot reuse it.
                    tx.is_file_closed = true;
                    tx.tx_data.0.updated_ts = true;
                    tx.tx_data.0.updated_tc = true;
                    // Read can no longer complete: truncate the file so it is
                    // logged now and the tx accounting balances.
                    if let Some(NFSTransactionTypeData::FILE(ref mut tdf)) = tx.type_data {
                        filetracker_trunc(&mut tdf.file_tracker);
                    }
                }
                None => {
                    let tx = self.new_file_tx(&file_handle, &file_name, Direction::ToClient);
                    tx.procedure = if nfs_version < 4 {
                        NFSPROC3_READ
                    } else {
                        NFSPROC4_READ
                    };
                    tx.xid = r.hdr.xid;
                    tx.is_first = true;
                    tx.is_last = true;
                    tx.request_done = true;
                    tx.response_done = true;
                    tx.is_file_closed = true;
                    tx.nfs_version = if nfs_version < 4 { 3 } else { 4 };
                    tx.tx_data.set_event(event as u8);
                    tx.tx_data.0.updated_ts = true;
                    tx.tx_data.0.updated_tc = true;
                    // Rejected tx never opened a file: zero files_opened, else it
                    // stays live until teardown and grows unbounded on repeats.
                    tx.tx_data.0.files_opened = 0;
                }
            }
            // Skip to the RPC record boundary: claim vs data can disagree, so
            // the skip follows the record marker, not the claimed count
            let pending = record_tail(r.prog_data_size, r.prog_data.len());
            if !self.is_udp {
                self.set_skip(Direction::ToClient, pending);
                self.tc_chunk_xid = 0;
                self.tc_chunk_left = 0;
                self.tc_chunk_tail = 0;
                self.tc_chunk_fh.clear();
            }
            SCLogDebug!(
                "READ too large ({} > {}): skipping {} stream bytes",
                reply.count,
                unsafe { NFS_CFG_MAX_READ_SIZE },
                pending
            );
            return 0;
        }

        let mut is_last = reply.eof;
        SCLogDebug!(
            "XID {} is_last {} reply.count {} reply.data_len {} reply.data.len() {}",
            r.hdr.xid,
            is_last,
            reply.count,
            reply.data_len,
            reply.data.len()
        );

        if nfs_version == 2 {
            let size = match parse_nfs2_attribs(reply.attr_blob) {
                Ok((_, ref attr)) => attr.asize,
                _ => 0,
            };
            SCLogDebug!(
                "NFSv2 READ reply record: File size {}. Offset {} data len {}: total {}",
                size,
                chunk_offset,
                reply.data_len,
                chunk_offset + reply.data_len as u64
            );

            if size as u64 == chunk_offset + reply.data_len as u64 {
                is_last = true;
            }
        }

        let is_partial = reply.data.len() < reply.data_len as usize;
        SCLogDebug!("partial data? {}", is_partial);
        // what the record tail holds beyond the data still to come: the XDR
        // pad, at most 3 bytes
        let unbuffered = reply.data_len - reply.data.len() as u32;
        let stream_fill = cmp::min(tail.saturating_sub(unbuffered), 3);

        // FSINFO/v4 GETATTR ceiling, advisory (see the WRITE path):
        // warn, don't reject. Populated by the v3 FSINFO reply or the
        // FATTR4_MAXREAD value in a v4 GETATTR reply; unobserved (0) it
        // never trips.
        let fsinfo_exceeded = self.fsinfo_max_read > 0 && reply.count > self.fsinfo_max_read;

        let mut queue_exceeded = false;
        let found = match self.get_file_tx_by_handle(&file_handle, Direction::ToClient) {
            Some(tx) => {
                SCLogDebug!("updated TX {:?}", tx);
                if let Some(NFSTransactionTypeData::FILE(ref mut tdf)) = tx.type_data {
                    // A read reply starting below the high-water mark
                    // overlaps data already tracked for this file: flag the
                    // file tx itself (write path, SMB parity).
                    if chunk_offset < tdf.file_tracker.tracked {
                        tx.tx_data.set_event(NFSEvent::FileOverlap as u8);
                        tx.tx_data.0.updated_ts = true;
                        tx.tx_data.0.updated_tc = true;
                    }
                    if let Some(event) = read_queue_limit_event(
                        &tdf.file_tracker,
                        chunk_offset,
                        reply.data.len() as u64,
                    ) {
                        // Attach to the affected file tx, not the newest tx.
                        tx.tx_data.set_event(event as u8);
                        tx.tx_data.0.updated_ts = true;
                        tx.tx_data.0.updated_tc = true;
                        queue_exceeded = true;
                    } else {
                        filetracker_newchunk(
                            &mut tdf.file_tracker,
                            &file_name,
                            reply.data,
                            chunk_offset,
                            reply.data_len,
                            stream_fill as u8,
                            is_last,
                            &r.hdr.xid,
                        );
                        tdf.chunk_count += 1;
                        tdf.note_chunk_data(chunk_offset, reply.data.len() as u64);
                        tdf.note_eof(reply.eof);
                        // Any record that added data is the most recent one,
                        // not just the one that ends the read.
                        tdf.file_last_xid = r.hdr.xid;
                        // The record carries a status even when the read does
                        // not end here, so a read that stops short of EOF is
                        // logged with the first error, else the first status.
                        tx.set_reply_status(r.reply_state, reply.status, true);
                        if is_last {
                            tx.is_last = true;
                            tx.request_done = true;
                            sc_app_layer_parser_trigger_raw_stream_inspection(
                                flow,
                                Direction::ToServer as i32,
                            );

                            /* if this is a partial record we will close the tx
                             * when we've received the final data */
                            if !is_partial {
                                tx.response_done = true;
                                SCLogDebug!("TX {} is DONE", tx.id);
                                sc_app_layer_parser_trigger_raw_stream_inspection(
                                    flow,
                                    Direction::ToClient as i32,
                                );
                            }
                        }
                    }
                    if fsinfo_exceeded {
                        tx.tx_data.set_event(NFSEvent::FsinfoTooLarge as u8);
                    }
                    true
                } else {
                    false
                }
            }
            None => false,
        };
        if !found {
            let tx = self.new_file_tx(&file_handle, &file_name, Direction::ToClient);
            if let Some(NFSTransactionTypeData::FILE(ref mut tdf)) = tx.type_data {
                if let Some(event) =
                    read_queue_limit_event(&tdf.file_tracker, chunk_offset, reply.data.len() as u64)
                {
                    // tx just created: set the event on it directly.
                    tx.tx_data.set_event(event as u8);
                    tx.tx_data.0.updated_ts = true;
                    tx.tx_data.0.updated_tc = true;
                    queue_exceeded = true;
                    // Chunk rejected before the file was opened: complete + close the
                    // tx and zero files_opened, else it dangles until teardown.
                    tx.request_done = true;
                    tx.response_done = true;
                    tx.is_file_closed = true;
                    tx.tx_data.0.files_opened = 0;
                } else {
                    filetracker_newchunk(
                        &mut tdf.file_tracker,
                        &file_name,
                        reply.data,
                        chunk_offset,
                        reply.data_len,
                        stream_fill as u8,
                        is_last,
                        &r.hdr.xid,
                    );
                    tdf.note_chunk_data(chunk_offset, reply.data.len() as u64);
                    tdf.note_eof(reply.eof);
                    // Any record that added data is the most recent one,
                    // not just the one that ends the read.
                    tdf.file_last_xid = r.hdr.xid;
                }
                // first record of the reply carries the status, see above
                tx.set_reply_status(r.reply_state, reply.status, true);
                if is_last && !queue_exceeded {
                    tx.is_last = true;
                    tx.request_done = true;
                    sc_app_layer_parser_trigger_raw_stream_inspection(
                        flow,
                        Direction::ToServer as i32,
                    );

                    /* if this is a partial record we will close the tx
                     * when we've received the final data */
                    if !is_partial {
                        tx.response_done = true;
                        SCLogDebug!("TX {} is DONE", tx.id);
                        sc_app_layer_parser_trigger_raw_stream_inspection(
                            flow,
                            Direction::ToClient as i32,
                        );
                    }
                }
            }
            tx.procedure = if nfs_version < 4 {
                NFSPROC3_READ
            } else {
                NFSPROC4_READ
            };
            tx.xid = r.hdr.xid;
            tx.is_first = true;
            if fsinfo_exceeded {
                tx.tx_data.set_event(NFSEvent::FsinfoTooLarge as u8);
            }
        }
        if !self.is_udp {
            if queue_exceeded {
                // Don't buffer the rest of the record: skip to its RPC
                // boundary. Complete records need no skip: the loop's rounded
                // advance has already consumed the alignment pad.
                let pending = record_tail(r.prog_data_size, r.prog_data.len());
                self.set_skip(Direction::ToClient, pending);
                self.tc_chunk_xid = 0;
                self.tc_chunk_left = 0;
                self.tc_chunk_tail = 0;
                self.tc_chunk_fh.clear();
                SCLogDebug!("READ queue exceeded: skipping {} stream bytes", pending);
            } else {
                self.tc_chunk_xid = r.hdr.xid;
                // the chunk promise follows the data actually present in the
                // reply (data_len-based): a count-based promise outlives the
                // record on a short read and would eat the following record's
                // bytes as chunk continuation
                debug_validate_bug_on!(reply.data.len() as u32 > reply.data_len);
                // chunk promise = the record's unbuffered tail; a complete
                // record leaves none
                let pending = record_tail(r.prog_data_size, r.prog_data.len());
                self.tc_chunk_left = pending;
                self.tc_chunk_tail = pending;
                // kept for the length of the chunk: the requestmap is bounded
                // and may evict the xid before the last fragment arrives
                self.tc_chunk_fh = file_handle;
                // nothing left in the stream to deliver: done with the
                // request, as at the end of a chunk in filetracker_update
                if xidmapr.is_none() && pending == 0 {
                    self.requestmap.pop(&r.hdr.xid);
                }
            }
        }

        SCLogDebug!(
            "REPLY {} to procedure {} blob size {} / {}: chunk_left {} chunk_xid {:04X}",
            r.hdr.xid,
            NFSPROC3_READ,
            r.prog_data.len(),
            reply.count,
            self.tc_chunk_left,
            self.tc_chunk_xid
        );
        0
    }

    fn process_partial_read_reply_record<'b>(
        &mut self, flow: *mut Flow, r: &RpcReplyPacket<'b>, reply: &NfsReplyRead<'b>,
    ) -> u32 {
        SCLogDebug!(
            "REPLY {} to procedure READ blob size {} / {}",
            r.hdr.xid,
            r.prog_data.len(),
            reply.count
        );

        return self.process_read_record(flow, r, reply, None, true);
    }

    fn peek_reply_record(&mut self, r: &RpcPacketHeader) -> u32 {
        if let Some(xidmap) = self.requestmap.get(&r.xid) {
            return xidmap.procedure;
        } else {
            SCLogDebug!("REPLY: xid {} NOT FOUND", r.xid);
            return 0;
        }
    }

    /// A partial record failed to parse, but its record marker gave its size:
    /// skip the rest of the record, like the complete record parsing does,
    /// instead of disabling the parser for the flow.
    fn skip_partial_record(
        &mut self, direction: Direction, cur_i: &[u8], rec_size: usize,
    ) -> AppLayerResult {
        let pending = (rec_size - cur_i.len()) as u32;
        SCLogDebug!(
            "malformed partial record: skipping {} stream bytes",
            pending
        );
        self.set_skip(direction, pending);
        return AppLayerResult::ok();
    }

    pub fn parse_tcp_data_ts_gap(&mut self, gap_size: u32) -> AppLayerResult {
        SCLogDebug!("parse_tcp_data_ts_gap ({})", gap_size);
        let consumed = self.handle_skip(Direction::ToServer, gap_size);
        // Tag the session gapped even when the skip ate the gap: post-gap
        // housekeeping keys off this flag.
        self.ts_ssn_gap = true;
        self.ts_gap = true;
        if consumed == gap_size {
            /* gap was part of skipped file data: nothing else to do */
            return AppLayerResult::ok();
        }
        if consumed < gap_size {
            let new_gap_size = gap_size - consumed;
            self.filetracker_gap(std::ptr::null_mut(), Direction::ToServer, new_gap_size);
        }
        SCLogDebug!("parse_tcp_data_ts_gap ({}) done", gap_size);
        return AppLayerResult::ok();
    }

    pub fn parse_tcp_data_tc_gap(&mut self, gap_size: u32) -> AppLayerResult {
        SCLogDebug!("parse_tcp_data_tc_gap ({})", gap_size);
        let consumed = self.handle_skip(Direction::ToClient, gap_size);
        // Tag the session gapped even when the skip ate the gap (see the TS
        // gap handler above).
        self.tc_ssn_gap = true;
        self.tc_gap = true;
        if consumed == gap_size {
            /* gap was part of skipped file data: nothing else to do */
            return AppLayerResult::ok();
        }
        if consumed < gap_size {
            let new_gap_size = gap_size - consumed;
            self.filetracker_gap(std::ptr::null_mut(), Direction::ToClient, new_gap_size);
        }
        SCLogDebug!("parse_tcp_data_tc_gap ({}) done", gap_size);
        return AppLayerResult::ok();
    }

    /// Handle partial records
    fn parse_tcp_partial_data_ts<'b>(
        &mut self, flow: *mut Flow, base_input: &'b [u8], cur_i: &'b [u8],
        phdr: &RpcRequestPacketPartial, rec_size: usize,
    ) -> AppLayerResult {
        // special case: avoid buffering file write blobs
        // as these can be large.
        if rec_size >= 512 && cur_i.len() >= 44 {
            // large record, likely file xfer
            SCLogDebug!("large record {}, likely file xfer", rec_size);

            // quick peek, are we in WRITE mode? The procedure number only
            // means WRITE for NFS itself: another program sharing the
            // connection (NFSACL answers with version 3 too) must not be
            // confirmed as our WRITE on a number collision.
            if phdr.procedure == NFSPROC3_WRITE && phdr.program == 100003 {
                SCLogDebug!(
                    "CONFIRMED WRITE: large record {}, file chunk xfer",
                    rec_size
                );

                // lets try to parse the RPC record. Might fail with Incomplete.
                match parse_rpc(cur_i, false) {
                    Ok((_rem, ref hdr)) => {
                        // we got here because rec_size > input, so we should never have
                        // remaining data
                        debug_validate_bug_on!(!_rem.is_empty());

                        // this fast path bypasses process_request_record_v3,
                        // so set the version here or the EVE record reports
                        // version 0 and the v2 procedure names
                        if self.nfs_version == 0 {
                            self.nfs_version = hdr.progver as u16;
                        }

                        match parse_nfs3_request_write(hdr.prog_data, false) {
                            Ok((_, ref w)) => {
                                // deal with the partial nfs write data
                                self.process_partial_write_request_record(flow, hdr, w);
                                return AppLayerResult::ok();
                            }
                            Err(Err::Error(_e)) | Err(Err::Failure(_e)) => {
                                self.set_event_new_tx(
                                    hdr.hdr.xid,
                                    Direction::ToServer,
                                    NFSEvent::MalformedData,
                                );
                                SCLogDebug!("Parsing failed: {:?}", _e);
                                return self.skip_partial_record(
                                    Direction::ToServer,
                                    cur_i,
                                    rec_size,
                                );
                            }
                            Err(Err::Incomplete(_)) => {
                                // this is normal, fall through to incomplete handling
                            }
                        }
                    }
                    Err(Err::Incomplete(_)) => {
                        // size check was done for a minimal RPC record size,
                        // so Incomplete is normal.
                        SCLogDebug!("TS data incomplete");
                    }
                    Err(Err::Error(_e)) | Err(Err::Failure(_e)) => {
                        self.set_event_new_tx(
                            phdr.hdr.xid,
                            Direction::ToServer,
                            NFSEvent::MalformedData,
                        );
                        SCLogDebug!("Parsing failed: {:?}", _e);
                        return self.skip_partial_record(Direction::ToServer, cur_i, rec_size);
                    }
                }
            }
            // NFSv4 WRITE data is inside a compound op: scan the compound to the claimed
            // write length so oversized records are rejected before the 31-bit claim is buffered.
            if phdr.progver == 4 && phdr.procedure == NFSPROC4_COMPOUND {
                let max_write = unsafe { NFS_CFG_MAX_WRITE_SIZE };
                // a zero limit disables the check
                if max_write != 0 {
                    match parse_rpc(cur_i, false) {
                        Ok((_rem, ref hdr)) => {
                            // RPCSEC_GSS integrity compounds arrive wrapped (length, seqnum, data):
                            // unwrap like the full record path before scanning - the raw
                            // envelope's length would be read as the compound tag, buffering toward the claim
                            let gss = match &hdr.creds {
                                RpcRequestCreds::GssApi(ref g) => Some((g.procedure, g.service)),
                                _ => None,
                            };
                            let scanres = match gss_compound_scan_data(gss, hdr.prog_data) {
                                GssCompoundScan::Compound(data) => {
                                    scan_nfs4_request_compound_write_len(data, max_write)
                                }
                                GssCompoundScan::EnvelopeIncomplete => Nfs4CompoundScan::Incomplete,
                                GssCompoundScan::EnvelopeMalformed => Nfs4CompoundScan::Malformed,
                                // privacy: encrypted; keep the call for its
                                // reply and skip the record, no tx
                                GssCompoundScan::Opaque => {
                                    let mut xidmap =
                                        NFSRequestXidMap::new(hdr.progver, hdr.procedure, 0);
                                    if let Some((procedure, service)) = gss {
                                        xidmap.gssapi_proc = procedure;
                                        xidmap.gssapi_service = service;
                                    }
                                    self.requestmap.put(hdr.hdr.xid, xidmap);
                                    return self.skip_partial_record(
                                        Direction::ToServer,
                                        cur_i,
                                        rec_size,
                                    );
                                }
                            };
                            match scanres {
                                Nfs4CompoundScan::Oversized(_write_len) => {
                                    self.process_partial_v4_write_request_record(hdr);
                                    return AppLayerResult::ok();
                                }
                                // Definitive structural error: skip the record (bounded
                                // fallback) instead of buffering toward the claimed length.
                                Nfs4CompoundScan::Malformed => {
                                    self.process_partial_v4_malformed_request_record(hdr);
                                    return AppLayerResult::ok();
                                }
                                // Incomplete (needs more data) and Clean (no oversized op)
                                // both fall through to the normal incomplete handling.
                                Nfs4CompoundScan::Incomplete | Nfs4CompoundScan::Clean => {}
                            }
                        }
                        Err(Err::Incomplete(_)) => {
                            // normal: the compound scan needs more data
                            SCLogDebug!("TS v4 data incomplete");
                        }
                        Err(Err::Error(_e)) | Err(Err::Failure(_e)) => {
                            self.set_event_new_tx(
                                phdr.hdr.xid,
                                Direction::ToServer,
                                NFSEvent::MalformedData,
                            );
                            SCLogDebug!("Parsing failed: {:?}", _e);
                            return self.skip_partial_record(Direction::ToServer, cur_i, rec_size);
                        }
                    }
                }
            }
        }
        // make sure we pass a value higher than current input
        // but lower than the record size
        let n1 = cmp::max(cur_i.len(), 1024);
        let n2 = cmp::min(n1, rec_size);
        return AppLayerResult::incomplete((base_input.len() - cur_i.len()) as u32, n2 as u32);
    }

    /// Parsing function, handling TCP chunks fragmentation
    pub fn parse_tcp_data_ts(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice,
    ) -> AppLayerResult {
        let mut cur_i = stream_slice.as_slice();
        let consumed = self.handle_skip(Direction::ToServer, cur_i.len() as u32);
        if consumed > 0 {
            debug_validate_bug_on!(consumed > cur_i.len() as u32);
            if consumed as usize > cur_i.len() {
                self.set_event(NFSEvent::InternalError);
            }
            cur_i = &cur_i[consumed.min(cur_i.len() as u32) as usize..];
        }
        // take care of in progress file chunk transfers
        // and skip buffer beyond it
        let consumed = self.filetracker_update(flow, Direction::ToServer, cur_i, 0);
        if consumed > 0 {
            debug_validate_bug_on!(consumed > cur_i.len() as u32);
            if consumed as usize > cur_i.len() {
                self.set_event(NFSEvent::InternalError);
            }
            cur_i = &cur_i[consumed.min(cur_i.len() as u32) as usize..];
        }
        if cur_i.is_empty() {
            return AppLayerResult::ok();
        }
        if self.ts_gap {
            SCLogDebug!("TS trying to catch up after GAP (input {})", cur_i.len());

            let mut _cnt = 0;
            while !cur_i.is_empty() {
                _cnt += 1;
                match nfs_probe(cur_i, Direction::ToServer) {
                    1 => {
                        SCLogDebug!("expected data found");
                        self.ts_gap = false;
                        break;
                    }
                    0 => {
                        SCLogDebug!("incomplete, queue and retry with the next block (input {}). Looped {} times.",
                                cur_i.len(), _cnt);
                        return AppLayerResult::incomplete(
                            stream_slice.len() - cur_i.len() as u32,
                            (cur_i.len() + 1) as u32,
                        );
                    }
                    -1 => {
                        cur_i = &cur_i[1..];
                        if cur_i.is_empty() {
                            SCLogDebug!(
                                "all post-GAP data in this chunk was bad. Looped {} times.",
                                _cnt
                            );
                        }
                    }
                    _ => {
                        return AppLayerResult::err();
                    }
                }
            }
            SCLogDebug!("TS GAP handling done (input {})", cur_i.len());
        }

        while !cur_i.is_empty() {
            // min record size
            self.add_rpc_tcp_ts_pdu(flow, stream_slice, cur_i, cur_i.len() as i64);
            match parse_rpc_request_partial(cur_i) {
                Ok((_, ref rpc_phdr)) => {
                    let rec_size = (rpc_phdr.hdr.frag_len + 4) as usize;

                    // A reply-shaped record on the to-server stream is a
                    // request/response direction anomaly (SMB parity).
                    // Attach it to a minimal transaction: frame events are
                    // not wired to detection or anomaly logging, but tx
                    // events are. Keep parsing.
                    if rpc_phdr.hdr.msgtype == 1 {
                        // A REPLY answering a CALL this parser saw going to
                        // client is the client's side of an NFSv4.1
                        // backchannel (RFC 5661 2.10.3.1), not an anomaly.
                        // Its body carries nothing the parser tracks, so the
                        // record is consumed rather than parsed as a reply.
                        if self.take_tc_call(rpc_phdr.hdr.xid) {
                            SCLogDebug!("REPLY answers a to-client CALL: backchannel");
                            let take = cmp::min(rec_size, cur_i.len());
                            if take < rec_size {
                                self.set_skip(Direction::ToServer, (rec_size - take) as u32);
                            }
                            cur_i = &cur_i[take..];
                            continue;
                        }
                        SCLogDebug!("REPLY seen in the to-server direction");
                        self.set_event_new_tx(
                            rpc_phdr.hdr.xid,
                            Direction::ToServer,
                            NFSEvent::ResponseToServer,
                        );
                    }

                    // A claim above the sanity cap is forged (legitimate marks
                    // can't reach it). Trusting it would make the stream layer
                    // buffer toward the claimed size in the incomplete loop
                    // with no event and no way out; record framing is
                    // unsalvageable, so abandon the flow.
                    if rec_size > record_length_cap() {
                        SCLogDebug!(
                            "RPC record mark claims {} byte record; failing flow",
                            rec_size
                        );
                        self.set_event_new_tx(
                            rpc_phdr.hdr.xid,
                            Direction::ToServer,
                            NFSEvent::RecordOverflow,
                        );
                        return AppLayerResult::err();
                    }

                    // Handle partial records
                    if rec_size > cur_i.len() {
                        return self.parse_tcp_partial_data_ts(
                            flow,
                            stream_slice.as_slice(),
                            cur_i,
                            rpc_phdr,
                            rec_size,
                        );
                    }

                    // we have the full records size worth of data,
                    // let's parse it. Errors lead to event, but are
                    // not fatal as we already have enough info to
                    // go to the next record.
                    match parse_rpc(cur_i, true) {
                        Ok((_, ref rpc_record)) => {
                            self.add_rpc_tcp_ts_creds(
                                flow,
                                stream_slice,
                                &cur_i[RPC_TCP_PRE_CREDS..],
                                (rpc_record.creds_len + 8) as i64,
                            );
                            self.process_request_record(flow, stream_slice, rpc_record);
                        }
                        Err(Err::Incomplete(_)) => {
                            self.set_event_new_tx(
                                rpc_phdr.hdr.xid,
                                Direction::ToServer,
                                NFSEvent::MalformedData,
                            );
                        }
                        Err(Err::Error(_e)) | Err(Err::Failure(_e)) => {
                            self.set_event_new_tx(
                                rpc_phdr.hdr.xid,
                                Direction::ToServer,
                                NFSEvent::MalformedData,
                            );
                            SCLogDebug!("Parsing failed: {:?}", _e);
                        }
                    }
                    cur_i = &cur_i[rec_size..];
                }
                Err(Err::Incomplete(needed)) => {
                    if let Needed::Size(n) = needed {
                        SCLogDebug!("Not enough data for partial RPC header {:?}", needed);
                        // 28 is the partial RPC header size parse_rpc_request_partial
                        // looks for.
                        let n = usize::from(n);
                        let need = if n > 28 { n } else { 28 };
                        return AppLayerResult::incomplete(
                            stream_slice.len() - cur_i.len() as u32,
                            need as u32,
                        );
                    }
                    return AppLayerResult::err();
                }
                /* This error is fatal. If we failed to parse the RPC hdr we don't
                 * have a length and we don't know where the next record starts. */
                Err(Err::Error(_e)) | Err(Err::Failure(_e)) => {
                    self.set_event(NFSEvent::MalformedData);
                    SCLogDebug!("Parsing failed: {:?}", _e);
                    return AppLayerResult::err();
                }
            }
        }

        self.post_gap_housekeeping(Direction::ToServer);
        if self.check_post_gap_file_txs && !self.post_gap_files_checked {
            self.post_gap_housekeeping_for_files();
            self.post_gap_files_checked = true;
        }

        AppLayerResult::ok()
    }

    /// Handle partial records
    fn parse_tcp_partial_data_tc<'b>(
        &mut self, flow: *mut Flow, base_input: &'b [u8], cur_i: &'b [u8], phdr: &RpcPacketHeader,
        rec_size: usize,
    ) -> AppLayerResult {
        // A partial reply that cannot carry file data must never buffer toward
        // its 31-bit claim: skip to the record boundary instead. Exception: v3
        // LOOKUP/READDIRPLUS/CREATE carry the filename mapping (bounded on the claim)
        match parse_rpc_reply(cur_i, false) {
            Ok((_, ref hdr)) if hdr.reply_state != RPCMSG_ACCEPTED => {
                // The deny body is complete and the record claims more: never
                // hand the tail to the READ data path. The status is recorded
                // and the tail flagged by process_reply_without_body.
                if let Some(xm) = self.requestmap.pop(&hdr.hdr.xid) {
                    self.process_reply_without_body(flow, hdr, &xm);
                } else {
                    self.set_event_new_tx(
                        hdr.hdr.xid,
                        Direction::ToClient,
                        NFSEvent::MalformedData,
                    );
                }
                return self.skip_partial_record(Direction::ToClient, cur_i, rec_size);
            }
            Ok((_, ref hdr)) => {
                let xm = self.requestmap.get(&hdr.hdr.xid);
                let carries_file_data = xm
                    .map(|xm| xm.procedure == NFSPROC3_READ || xm.procedure == NFSPROC4_COMPOUND)
                    .unwrap_or(false);
                // hdr.prog_data_size is the remaining claim (rec_size minus the
                // header), so the rec_size bound covers it; a limit of 0 falls
                // back to the default so the buffering always stays bounded
                let max_metadata = unsafe { NFS_CFG_MAX_METADATA_SIZE };
                // the metadata-specific knob (not max-read-size, which bounds
                // READ data); the +64 covers the RPC header / compound head
                // the claim carries beyond the metadata payload
                let claim_bound = (if max_metadata == 0 {
                    NFS_MAX_METADATA_SIZE_DEFAULT
                } else {
                    max_metadata
                }) as u64
                    + 64;
                let metadata_bounded = xm.is_some_and(|xm| {
                    xm.progver == 3
                        && (xm.procedure == NFSPROC3_LOOKUP
                            || xm.procedure == NFSPROC3_READDIRPLUS
                            || xm.procedure == NFSPROC3_CREATE)
                        && (rec_size as u64) <= claim_bound
                });
                if !carries_file_data && !metadata_bounded {
                    let pending = hdr
                        .prog_data_size
                        .saturating_sub(hdr.prog_data.len() as u32);
                    self.set_skip(Direction::ToClient, pending);
                    SCLogDebug!(
                        "partial reply xid {:08X} carries no file data: skipping {} stream bytes",
                        hdr.hdr.xid,
                        pending
                    );
                    return AppLayerResult::ok();
                }
            }
            Err(Err::Incomplete(_)) => {
                // not enough header bytes yet: keep buffering (the header
                // is bounded by the 4 KiB verifier) and fall through to
                // the incomplete handling
            }
            Err(Err::Error(_e)) | Err(Err::Failure(_e)) => {
                self.set_event_new_tx(phdr.xid, Direction::ToClient, NFSEvent::MalformedData);
                SCLogDebug!("Parsing failed: {:?}", _e);
                return self.skip_partial_record(Direction::ToClient, cur_i, rec_size);
            }
        }
        // special case: avoid buffering file read blobs
        // as these can be large.
        if rec_size >= 512 && cur_i.len() >= 128 {
            //36 {
            // large record, likely file xfer
            SCLogDebug!("large record {}, likely file xfer", rec_size);

            // quick peek, are in READ mode?
            if self.peek_reply_record(phdr) == NFSPROC3_READ {
                SCLogDebug!(
                    "CONFIRMED large READ record {}, likely file chunk xfer",
                    rec_size
                );

                // we should have enough data to parse the RPC record
                match parse_rpc_reply(cur_i, false) {
                    Ok((_rem, ref hdr)) => {
                        // we got here because rec_size > input, so we should never have
                        // remaining data
                        debug_validate_bug_on!(!_rem.is_empty());

                        match parse_nfs3_reply_read(hdr.prog_data, false) {
                            Ok((_, ref r)) => {
                                // deal with the partial nfs read data
                                self.process_partial_read_reply_record(flow, hdr, r);
                                return AppLayerResult::ok();
                            }
                            Err(Err::Error(_e)) | Err(Err::Failure(_e)) => {
                                self.set_event_new_tx(
                                    hdr.hdr.xid,
                                    Direction::ToClient,
                                    NFSEvent::MalformedData,
                                );
                                SCLogDebug!("Parsing failed: {:?}", _e);
                                // done with the request, as for a complete record
                                self.requestmap.pop(&hdr.hdr.xid);
                                return self.skip_partial_record(
                                    Direction::ToClient,
                                    cur_i,
                                    rec_size,
                                );
                            }
                            Err(Err::Incomplete(_)) => {
                                // this is normal, fall through to incomplete handling
                            }
                        }
                    }
                    Err(Err::Incomplete(_)) => {
                        // size check was done for a minimal RPC record size,
                        // so Incomplete is normal.
                        SCLogDebug!("TC data incomplete");
                    }
                    Err(Err::Error(_e)) | Err(Err::Failure(_e)) => {
                        self.set_event_new_tx(
                            phdr.xid,
                            Direction::ToClient,
                            NFSEvent::MalformedData,
                        );
                        SCLogDebug!("Parsing failed: {:?}", _e);
                        return self.skip_partial_record(Direction::ToClient, cur_i, rec_size);
                    }
                }
            }
            // NFSv4 READ data is inside a COMPOUND reply: scan the compound to the
            // claimed read length so oversized replies are rejected before the 31-bit claim is buffered.
            if self.peek_reply_record(phdr) == NFSPROC4_COMPOUND {
                let max_read = unsafe { NFS_CFG_MAX_READ_SIZE };
                // a zero limit disables the check
                if max_read != 0 {
                    // (0, 0) is the non-GSS default; GSS requests record
                    // their combination (only (0, 2) is unwrapped)
                    let gss = self.requestmap.get(&phdr.xid).and_then(|xm| {
                        if xm.gssapi_proc == 0 && xm.gssapi_service == 0 {
                            None
                        } else {
                            Some((xm.gssapi_proc, xm.gssapi_service))
                        }
                    });
                    match parse_rpc_reply(cur_i, false) {
                        Ok((_rem, ref hdr)) => {
                            let scanres = match gss_compound_scan_data(gss, hdr.prog_data) {
                                GssCompoundScan::Compound(data) => {
                                    scan_nfs4_response_compound_read_len(data, max_read)
                                }
                                GssCompoundScan::EnvelopeIncomplete => Nfs4CompoundScan::Incomplete,
                                GssCompoundScan::EnvelopeMalformed => Nfs4CompoundScan::Malformed,
                                // privacy: encrypted reply; the call is done,
                                // pop its xid and skip the record
                                GssCompoundScan::Opaque => {
                                    self.requestmap.pop(&hdr.hdr.xid);
                                    return self.skip_partial_record(
                                        Direction::ToClient,
                                        cur_i,
                                        rec_size,
                                    );
                                }
                            };
                            match scanres {
                                Nfs4CompoundScan::Oversized(read_len) => {
                                    // run the shared reject path (transaction
                                    // handling + skip) with the claimed length
                                    let reply = NfsReplyRead {
                                        status: 0,
                                        attr_follows: 0,
                                        attr_blob: &[],
                                        count: read_len,
                                        eof: false,
                                        data_len: 0,
                                        data: &[],
                                    };
                                    self.process_read_record(flow, hdr, &reply, None, false);
                                    return AppLayerResult::ok();
                                }
                                // Definitive structural error: skip the record (bounded
                                // fallback) instead of buffering toward the claimed length.
                                Nfs4CompoundScan::Malformed => {
                                    self.process_partial_v4_malformed_response_record(hdr);
                                    return AppLayerResult::ok();
                                }
                                // Incomplete (needs more data) and Clean (no oversized op)
                                // both fall through to the normal incomplete handling.
                                Nfs4CompoundScan::Incomplete | Nfs4CompoundScan::Clean => {}
                            }
                        }
                        Err(Err::Incomplete(_)) => {
                            // normal: the compound scan needs more data
                            SCLogDebug!("TC v4 data incomplete");
                        }
                        Err(Err::Error(_e)) | Err(Err::Failure(_e)) => {
                            // the record header was parsed to size this partial
                            // record, so its xid is the one to report on
                            self.set_event_new_tx(
                                phdr.xid,
                                Direction::ToClient,
                                NFSEvent::MalformedData,
                            );
                            SCLogDebug!("Parsing failed: {:?}", _e);
                            return self.skip_partial_record(Direction::ToClient, cur_i, rec_size);
                        }
                    }
                }
            }
        }
        // make sure we pass a value higher than current input
        // but lower than the record size
        let n1 = cmp::max(cur_i.len(), 1024);
        let n2 = cmp::min(n1, rec_size);
        return AppLayerResult::incomplete((base_input.len() - cur_i.len()) as u32, n2 as u32);
    }

    /// Parsing function, handling TCP chunks fragmentation
    pub fn parse_tcp_data_tc(
        &mut self, flow: *mut Flow, stream_slice: &StreamSlice,
    ) -> AppLayerResult {
        let mut cur_i = stream_slice.as_slice();
        let consumed = self.handle_skip(Direction::ToClient, cur_i.len() as u32);
        if consumed > 0 {
            debug_validate_bug_on!(consumed > cur_i.len() as u32);
            if consumed as usize > cur_i.len() {
                self.set_event(NFSEvent::InternalError);
            }
            cur_i = &cur_i[consumed.min(cur_i.len() as u32) as usize..];
        }
        // take care of in progress file chunk transfers
        // and skip buffer beyond it
        let consumed = self.filetracker_update(flow, Direction::ToClient, cur_i, 0);
        if consumed > 0 {
            debug_validate_bug_on!(consumed > cur_i.len() as u32);
            if consumed as usize > cur_i.len() {
                self.set_event(NFSEvent::InternalError);
            }
            cur_i = &cur_i[consumed.min(cur_i.len() as u32) as usize..];
        }
        if cur_i.is_empty() {
            return AppLayerResult::ok();
        }
        if self.tc_gap {
            SCLogDebug!("TC trying to catch up after GAP (input {})", cur_i.len());

            let mut _cnt = 0;
            while !cur_i.is_empty() {
                _cnt += 1;
                match nfs_probe(cur_i, Direction::ToClient) {
                    1 => {
                        SCLogDebug!("expected data found");
                        self.tc_gap = false;
                        break;
                    }
                    0 => {
                        SCLogDebug!("incomplete, queue and retry with the next block (input {}). Looped {} times.",
                                cur_i.len(), _cnt);
                        return AppLayerResult::incomplete(
                            stream_slice.len() - cur_i.len() as u32,
                            (cur_i.len() + 1) as u32,
                        );
                    }
                    -1 => {
                        cur_i = &cur_i[1..];
                        if cur_i.is_empty() {
                            SCLogDebug!(
                                "all post-GAP data in this chunk was bad. Looped {} times.",
                                _cnt
                            );
                        }
                    }
                    _ => {
                        return AppLayerResult::err();
                    }
                }
            }
            SCLogDebug!("TC GAP handling done (input {})", cur_i.len());
        }

        while !cur_i.is_empty() {
            self.add_rpc_tcp_tc_pdu(flow, stream_slice, cur_i, cur_i.len() as i64);
            match parse_rpc_packet_header(cur_i) {
                Ok((_, ref rpc_phdr)) => {
                    let rec_size = (rpc_phdr.frag_len + 4) as usize;

                    // A request-shaped record on the to-client stream is a
                    // request/response direction anomaly (SMB parity).
                    // Attach it to a minimal transaction: frame events are
                    // not wired to detection or anomaly logging, but tx
                    // events are. Keep parsing.
                    if rpc_phdr.msgtype == 0 {
                        SCLogDebug!("CALL seen in the to-client direction");
                        self.note_tc_call(rpc_phdr.xid);
                        // v4 has a backchannel: the server sends CB_ CALLs to
                        // the client over the same connection, so this is not
                        // an anomaly there (RFC 5661 2.10.3.1). v2/v3 do not,
                        // so there it is. Either way the body is a callback
                        // the parser does not track: consume the record
                        // instead of parsing it as a reply (which would raise
                        // a bogus malformed_data).
                        if self.nfs_version < 4 {
                            self.set_event_new_tx(
                                rpc_phdr.xid,
                                Direction::ToClient,
                                NFSEvent::RequestToClient,
                            );
                        }
                        let take = cmp::min(rec_size, cur_i.len());
                        if take < rec_size {
                            self.set_skip(Direction::ToClient, (rec_size - take) as u32);
                        }
                        cur_i = &cur_i[take..];
                        continue;
                    }
                    // Claim above the sanity cap is forged; see the ToServer
                    // path. Abandon the flow instead of buffering toward the
                    // claimed size forever.
                    if rec_size > record_length_cap() {
                        SCLogDebug!(
                            "RPC record mark claims {} byte record; failing flow",
                            rec_size
                        );
                        self.set_event_new_tx(
                            rpc_phdr.xid,
                            Direction::ToClient,
                            NFSEvent::RecordOverflow,
                        );
                        return AppLayerResult::err();
                    }
                    // see if we have all data available
                    if rec_size > cur_i.len() {
                        return self.parse_tcp_partial_data_tc(
                            flow,
                            stream_slice.as_slice(),
                            cur_i,
                            rpc_phdr,
                            rec_size,
                        );
                    }

                    // we have the full data of the record, lets parse
                    match parse_rpc_reply(cur_i, true) {
                        Ok((_, ref rpc_record)) => {
                            self.add_rpc_tcp_tc_frames(
                                flow,
                                stream_slice,
                                cur_i,
                                cur_i.len() as i64,
                            );
                            self.process_reply_record(flow, stream_slice, rpc_record);
                        }
                        Err(Err::Incomplete(_)) => {
                            // we shouldn't get incomplete as we have the full data
                            // so if we got incomplete anyway it's the data that is
                            // bad.
                            self.set_event_new_tx(
                                rpc_phdr.xid,
                                Direction::ToClient,
                                NFSEvent::MalformedData,
                            );
                        }
                        Err(Err::Error(_e)) | Err(Err::Failure(_e)) => {
                            self.set_event_new_tx(
                                rpc_phdr.xid,
                                Direction::ToClient,
                                NFSEvent::MalformedData,
                            );
                            SCLogDebug!("Parsing failed: {:?}", _e);
                        }
                    }
                    cur_i = &cur_i[rec_size..]; // progress input past parsed record
                }
                Err(Err::Incomplete(needed)) => {
                    if let Needed::Size(n) = needed {
                        SCLogDebug!("Not enough data for partial RPC header {:?}", needed);
                        // 12 is the partial RPC header size parse_rpc_packet_header
                        // looks for.
                        let n = usize::from(n);
                        let need = if n > 12 { n } else { 12 };
                        return AppLayerResult::incomplete(
                            stream_slice.len() - cur_i.len() as u32,
                            need as u32,
                        );
                    }
                    return AppLayerResult::err();
                }
                /* This error is fatal. If we failed to parse the RPC hdr we don't
                 * have a length and we don't know where the next record starts. */
                Err(Err::Error(_e)) | Err(Err::Failure(_e)) => {
                    self.set_event(NFSEvent::MalformedData);
                    SCLogDebug!("Parsing failed: {:?}", _e);
                    return AppLayerResult::err();
                }
            }
        }
        self.post_gap_housekeeping(Direction::ToClient);
        if self.check_post_gap_file_txs && !self.post_gap_files_checked {
            self.post_gap_housekeeping_for_files();
            self.post_gap_files_checked = true;
        }
        AppLayerResult::ok()
    }
    /// Parsing function
    pub fn parse_udp_ts(&mut self, flow: *mut Flow, stream_slice: &StreamSlice) -> AppLayerResult {
        let input = stream_slice.as_slice();
        SCLogDebug!("parse_udp_ts ({})", input.len());
        self.add_rpc_udp_ts_pdu(flow, stream_slice, input, input.len() as i64);
        if !input.is_empty() {
            match parse_rpc_udp_request(input) {
                Ok((_, ref rpc_record)) => {
                    self.is_udp = true;
                    self.add_rpc_udp_ts_creds(
                        flow,
                        stream_slice,
                        &input[RPC_UDP_PRE_CREDS..],
                        (rpc_record.creds_len + 8) as i64,
                    );
                    match rpc_record.progver {
                        3 => {
                            self.process_request_record(flow, stream_slice, rpc_record);
                        }
                        2 if rpc_record.program == 100003 => {
                            self.add_nfs_ts_frame(
                                flow,
                                stream_slice,
                                rpc_record.prog_data,
                                rpc_record.prog_data_size as i64,
                            );
                            self.process_request_record_v2(flow, rpc_record);
                        }
                        _ => {}
                    }
                }
                Err(_e) => {
                    // UDP: a datagram cannot be completed by a later one; an
                    // unparseable one is corrupt -> log it and drop just this
                    // datagram. Records are self-delimited (no stream to keep
                    // in sync), so abandoning the whole flow would let a single
                    // crafted datagram suppress inspection of everything after.
                    SCLogDebug!("UDP ts parse failed: {:?}", _e);
                    if self.is_udp {
                        let mut tx = self.new_tx();
                        tx.nfs_version = self.nfs_version;
                        tx.request_done = true;
                        tx.response_done = true;
                        tx.is_file_closed = true;
                        tx.is_event_only = true;
                        // for_direction also sets the skip-inspect flag for the
                        // other direction; updated_ts/tc alone does not, so the
                        // event must not alert the reply-direction rule too
                        tx.tx_data = AppLayerTxData::for_direction(Direction::ToServer);
                        tx.tx_data.set_event(NFSEvent::MalformedData as u8);
                        self.transactions.push(tx);
                        return AppLayerResult::ok();
                    }
                }
            }
        }
        AppLayerResult::ok()
    }

    /// Parsing function
    pub fn parse_udp_tc(&mut self, flow: *mut Flow, stream_slice: &StreamSlice) -> AppLayerResult {
        let input = stream_slice.as_slice();
        SCLogDebug!("parse_udp_tc ({})", input.len());
        self.add_rpc_udp_tc_pdu(flow, stream_slice, input, input.len() as i64);
        if !input.is_empty() {
            match parse_rpc_udp_reply(input) {
                Ok((_, ref rpc_record)) => {
                    self.is_udp = true;
                    self.add_rpc_udp_tc_frames(flow, stream_slice, input, input.len() as i64);
                    self.process_reply_record(flow, stream_slice, rpc_record);
                }
                Err(_e) => {
                    // See the parse_udp_ts arm above: a corrupt datagram on a
                    // locked-in UDP flow is logged and dropped (datagram only,
                    // the flow keeps being inspected).
                    SCLogDebug!("UDP tc parse failed: {:?}", _e);
                    if self.is_udp {
                        let mut tx = self.new_tx();
                        tx.nfs_version = self.nfs_version;
                        tx.request_done = true;
                        tx.response_done = true;
                        tx.is_file_closed = true;
                        tx.is_event_only = true;
                        // for_direction also sets the skip-inspect flag for the
                        // other direction; updated_ts/tc alone does not, so the
                        // event must not alert the request-direction rule too
                        tx.tx_data = AppLayerTxData::for_direction(Direction::ToClient);
                        tx.tx_data.set_event(NFSEvent::MalformedData as u8);
                        self.transactions.push(tx);
                        return AppLayerResult::ok();
                    }
                }
            }
        }
        AppLayerResult::ok()
    }
}

/// Returns *mut NFSState
extern "C" fn nfs_state_new(
    _orig_state: *mut std::os::raw::c_void, _orig_proto: AppProto,
) -> *mut std::os::raw::c_void {
    let state = NFSState::new();
    let boxed = Box::new(state);
    SCLogDebug!("allocating state");
    return Box::into_raw(boxed) as *mut _;
}

/// Params:
/// - state: *mut NFSState as void pointer
extern "C" fn nfs_state_free(state: *mut std::os::raw::c_void) {
    // Just unbox...
    SCLogDebug!("freeing state");
    std::mem::drop(unsafe { Box::from_raw(state as *mut NFSState) });
}

/// C binding parse a NFS TCP request. Returns 1 on success, -1 on failure.
unsafe extern "C" fn nfs_parse_request(
    flow: *mut Flow, state: *mut std::os::raw::c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, NFSState);
    let flow = cast_pointer!(flow, Flow);

    if stream_slice.is_gap() {
        return nfs_parse_request_tcp_gap(state, stream_slice.gap_size());
    }
    SCLogDebug!("parsing {} bytes of request data", stream_slice.len());

    state.update_ts(flow_get_last_time(flow).as_secs());
    state.parse_tcp_data_ts(flow, &stream_slice)
}

extern "C" fn nfs_parse_request_tcp_gap(state: &mut NFSState, input_len: u32) -> AppLayerResult {
    state.parse_tcp_data_ts_gap(input_len)
}

unsafe extern "C" fn nfs_parse_response(
    flow: *mut Flow, state: *mut std::os::raw::c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, NFSState);
    let flow = cast_pointer!(flow, Flow);

    if stream_slice.is_gap() {
        return nfs_parse_response_tcp_gap(state, stream_slice.gap_size());
    }
    SCLogDebug!("parsing {} bytes of response data", stream_slice.len());

    state.update_ts(flow_get_last_time(flow).as_secs());
    state.parse_tcp_data_tc(flow, &stream_slice)
}

extern "C" fn nfs_parse_response_tcp_gap(state: &mut NFSState, input_len: u32) -> AppLayerResult {
    state.parse_tcp_data_tc_gap(input_len)
}

/// C binding to parse an NFS/UDP request. Returns 1 on success, -1 on failure.
unsafe extern "C" fn nfs_parse_request_udp(
    f: *mut Flow, state: *mut std::os::raw::c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, NFSState);

    SCLogDebug!("parsing {} bytes of request data", stream_slice.len());
    state.parse_udp_ts(f, &stream_slice)
}

unsafe extern "C" fn nfs_parse_response_udp(
    f: *mut Flow, state: *mut std::os::raw::c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, NFSState);
    SCLogDebug!("parsing {} bytes of response data", stream_slice.len());
    state.parse_udp_tc(f, &stream_slice)
}

pub unsafe extern "C" fn nfs_state_get_tx_count(state: *mut std::os::raw::c_void) -> u64 {
    let state = cast_pointer!(state, NFSState);
    SCLogDebug!("nfs_state_get_tx_count: returning {}", state.tx_id);
    return state.tx_id;
}

unsafe extern "C" fn nfs_state_get_tx(
    state: *mut std::os::raw::c_void, tx_id: u64,
) -> *mut std::os::raw::c_void {
    let state = cast_pointer!(state, NFSState);
    match state.get_tx_by_id(tx_id) {
        Some(tx) => {
            return tx as *const _ as *mut _;
        }
        None => {
            return std::ptr::null_mut();
        }
    }
}

unsafe extern "C" fn nfs_state_tx_free(state: *mut std::os::raw::c_void, tx_id: u64) {
    let state = cast_pointer!(state, NFSState);
    state.free_tx(tx_id);
}

unsafe extern "C" fn nfs_tx_get_alstate_progress(
    tx: *mut std::os::raw::c_void, direction: u8,
) -> std::os::raw::c_int {
    let tx = cast_pointer!(tx, NFSTransaction);
    if direction == u8::from(Direction::ToServer) && tx.request_done {
        SCLogDebug!("TOSERVER progress 1");
        return 1;
    } else if direction == u8::from(Direction::ToClient) && tx.response_done {
        SCLogDebug!("TOCLIENT progress 1");
        return 1;
    } else {
        SCLogDebug!("{} progress 0", direction);
        return 0;
    }
}

unsafe extern "C" fn nfs_get_tx_data(
    tx: *mut std::os::raw::c_void,
) -> *mut suricata_sys::sys::AppLayerTxData {
    let tx = cast_pointer!(tx, NFSTransaction);
    return &mut tx.tx_data.0;
}

export_state_data_get!(nfs_get_state_data, NFSState);

#[no_mangle]
pub unsafe extern "C" fn SCNfsInit(context: &'static mut SuricataFileContext) {
    SURICATA_NFS_FILE_CONFIG = Some(context);
}

fn nfs_probe_dir(i: &[u8], rdir: *mut u8) -> i8 {
    match parse_rpc_packet_header(i) {
        Ok((_, ref hdr)) => {
            let dir = if hdr.msgtype == 0 {
                Direction::ToServer
            } else {
                Direction::ToClient
            };
            unsafe { *rdir = dir as u8 };
            return 1;
        }
        Err(Err::Incomplete(_)) => {
            return 0;
        }
        Err(_) => {
            return -1;
        }
    }
}

pub fn nfs_probe(i: &[u8], direction: Direction) -> i32 {
    if direction == Direction::ToClient {
        match parse_rpc_reply(i, false) {
            Ok((_, ref rpc)) => {
                if rpc.hdr.frag_len >= 24
                    && rpc.hdr.frag_len <= 35000
                    && rpc.hdr.msgtype == 1
                    && rpc.reply_state == 0
                    && rpc.accept_state == 0
                {
                    SCLogDebug!(
                        "TC PROBE LEN {} XID {} TYPE {}",
                        rpc.hdr.frag_len,
                        rpc.hdr.xid,
                        rpc.hdr.msgtype
                    );
                    return 1;
                } else {
                    return -1;
                }
            }
            Err(Err::Incomplete(_)) => match parse_rpc_packet_header(i) {
                Ok((_, ref rpc_hdr)) => {
                    if rpc_hdr.frag_len >= 24
                        && rpc_hdr.frag_len <= 35000
                        && rpc_hdr.xid != 0
                        && rpc_hdr.msgtype == 1
                    {
                        SCLogDebug!(
                            "TC PROBE LEN {} XID {} TYPE {}",
                            rpc_hdr.frag_len,
                            rpc_hdr.xid,
                            rpc_hdr.msgtype
                        );
                        return 1;
                    } else {
                        return -1;
                    }
                }
                Err(Err::Incomplete(_)) => {
                    return 0;
                }
                Err(_) => {
                    return -1;
                }
            },
            Err(_) => {
                return -1;
            }
        }
    } else {
        match parse_rpc(i, false) {
            Ok((_, ref rpc)) => {
                if rpc.hdr.frag_len >= 40
                    && rpc.hdr.msgtype == 0
                    && rpc.rpcver == 2
                    && (rpc.progver == 3 || rpc.progver == 4)
                    && rpc.program == 100003
                    && rpc.procedure <= NFSPROC3_COMMIT
                {
                    return rpc_auth_type_known(rpc.creds_flavor) as i32;
                } else {
                    return -1;
                }
            }
            Err(Err::Incomplete(_)) => {
                return 0;
            }
            Err(_) => {
                return -1;
            }
        }
    }
}

pub fn nfs_probe_udp(i: &[u8], direction: Direction) -> i32 {
    if direction == Direction::ToClient {
        match parse_rpc_udp_reply(i) {
            Ok((_, ref rpc)) => {
                if i.len() >= 32
                    && rpc.hdr.msgtype == 1
                    && rpc.reply_state == 0
                    && rpc.accept_state == 0
                {
                    SCLogDebug!(
                        "TC PROBE LEN {} XID {} TYPE {}",
                        rpc.hdr.frag_len,
                        rpc.hdr.xid,
                        rpc.hdr.msgtype
                    );
                    return 1;
                } else {
                    return -1;
                }
            }
            Err(_) => {
                return -1;
            }
        }
    } else {
        match parse_rpc_udp_request(i) {
            Ok((_, ref rpc)) => {
                if i.len() >= 48
                    && rpc.hdr.msgtype == 0
                    && rpc.progver == 3
                    && rpc.program == 100003
                {
                    return 1;
                } else if i.len() >= 48
                    && rpc.hdr.msgtype == 0
                    && rpc.progver == 2
                    && rpc.program == 100003
                {
                    SCLogDebug!("NFSv2!");
                    return 1;
                } else {
                    return -1;
                }
            }
            Err(_) => {
                return -1;
            }
        }
    }
}

/// MIDSTREAM
unsafe extern "C" fn nfs_probe_ms(
    _flow: *const Flow, direction: u8, input: *const u8, len: u32, rdir: *mut u8,
) -> AppProto {
    if input.is_null() {
        return ALPROTO_UNKNOWN;
    }
    let slice: &[u8] = build_slice!(input, len as usize);
    SCLogDebug!("nfs_probe_ms: probing direction {:02x}", direction);
    let mut adirection: u8 = 0;
    match nfs_probe_dir(slice, &mut adirection) {
        1 => {
            if adirection == u8::from(Direction::ToServer) {
                SCLogDebug!("nfs_probe_dir said Direction::ToServer");
            } else {
                SCLogDebug!("nfs_probe_dir said Direction::ToClient");
            }
            match nfs_probe(slice, adirection.into()) {
                1 => {
                    SCLogDebug!(
                        "nfs_probe success: dir {:02x} adir {:02x}",
                        direction,
                        adirection
                    );
                    if (direction & DIR_BOTH) != adirection {
                        *rdir = adirection;
                    }
                    ALPROTO_NFS
                }
                0 => ALPROTO_UNKNOWN,
                _ => ALPROTO_FAILED,
            }
        }
        0 => ALPROTO_UNKNOWN,
        _ => ALPROTO_FAILED,
    }
}

unsafe extern "C" fn ffi_nfs_probe(
    _f: *const Flow, direction: u8, input: *const u8, len: u32, _rdir: *mut u8,
) -> AppProto {
    if input.is_null() {
        return ALPROTO_UNKNOWN;
    }
    let slice: &[u8] = build_slice!(input, len as usize);
    SCLogDebug!("ffi_nfs_probe: running probe");
    match nfs_probe(slice, direction.into()) {
        1 => ALPROTO_NFS,
        -1 => ALPROTO_FAILED,
        _ => ALPROTO_UNKNOWN,
    }
}

/// TOSERVER probe function
unsafe extern "C" fn nfs_probe_udp_ts(
    _f: *const Flow, _direction: u8, input: *const u8, len: u32, _rdir: *mut u8,
) -> AppProto {
    if input.is_null() {
        return ALPROTO_UNKNOWN;
    }
    let slice: &[u8] = build_slice!(input, len as usize);
    match nfs_probe_udp(slice, Direction::ToServer) {
        1 => ALPROTO_NFS,
        -1 => ALPROTO_FAILED,
        _ => ALPROTO_UNKNOWN,
    }
}

/// TOCLIENT probe function
unsafe extern "C" fn nfs_probe_udp_tc(
    _f: *const Flow, _direction: u8, input: *const u8, len: u32, _rdir: *mut u8,
) -> AppProto {
    if input.is_null() {
        return ALPROTO_UNKNOWN;
    }
    let slice: &[u8] = build_slice!(input, len as usize);
    match nfs_probe_udp(slice, Direction::ToClient) {
        1 => ALPROTO_NFS,
        -1 => ALPROTO_FAILED,
        _ => ALPROTO_UNKNOWN,
    }
}

// Parser name as a C style string.
const PARSER_NAME: &[u8] = b"nfs\0";

/// Load every transport-independent NFS setting. Called from both TCP and UDP
/// registration so a config that enables one transport still gets them.
unsafe fn load_nfs_limit_config() {
    let retval = conf_get("app-layer.protocols.nfs.max-read-queue-size");
    if let Some(val) = retval {
        match get_memval(val) {
            Ok(v) => match u32::try_from(v) {
                Ok(v32) => {
                    NFS_CFG_MAX_READ_QUEUE_SIZE = v32;
                }
                Err(_) => {
                    SCLogError!("Invalid max-read-queue-size value (too large)");
                }
            },
            Err(_) => {
                SCLogError!("Invalid max-read-queue-size value");
            }
        }
    }
    let retval = conf_get("app-layer.protocols.nfs.max-read-queue-cnt");
    if let Some(val) = retval {
        if let Ok(v) = val.parse::<u32>() {
            NFS_CFG_MAX_READ_QUEUE_CNT = v;
        } else {
            SCLogError!("Invalid max-read-queue-cnt value");
        }
    }
    let retval = conf_get("app-layer.protocols.nfs.max-write-queue-size");
    if let Some(val) = retval {
        match get_memval(val) {
            Ok(v) => match u32::try_from(v) {
                Ok(v32) => {
                    NFS_CFG_MAX_WRITE_QUEUE_SIZE = v32;
                }
                Err(_) => {
                    SCLogError!("Invalid max-write-queue-size value (too large)");
                }
            },
            Err(_) => {
                SCLogError!("Invalid max-write-queue-size value");
            }
        }
    }
    let retval = conf_get("app-layer.protocols.nfs.max-write-queue-cnt");
    if let Some(val) = retval {
        if let Ok(v) = val.parse::<u32>() {
            NFS_CFG_MAX_WRITE_QUEUE_CNT = v;
        } else {
            SCLogError!("Invalid max-write-queue-cnt value");
        }
    }
    let retval = conf_get("app-layer.protocols.nfs.max-write-size");
    if let Some(val) = retval {
        match get_memval(val) {
            Ok(v) => match u32::try_from(v) {
                Ok(v32) => {
                    // a value of 0 disables the check (documented)
                    NFS_CFG_MAX_WRITE_SIZE = v32;
                }
                Err(_) => {
                    SCLogError!("Invalid max-write-size value (too large)");
                }
            },
            Err(_) => {
                SCLogError!("Invalid max-write-size value");
            }
        }
    }
    let retval = conf_get("app-layer.protocols.nfs.max-read-size");
    if let Some(val) = retval {
        match get_memval(val) {
            Ok(v) => match u32::try_from(v) {
                Ok(v32) => {
                    // a value of 0 disables the check (documented)
                    NFS_CFG_MAX_READ_SIZE = v32;
                }
                Err(_) => {
                    SCLogError!("Invalid max-read-size value (too large)");
                }
            },
            Err(_) => {
                SCLogError!("Invalid max-read-size value");
            }
        }
    }
    let retval = conf_get("app-layer.protocols.nfs.max-metadata-size");
    if let Some(val) = retval {
        match get_memval(val) {
            Ok(v) => match u32::try_from(v) {
                Ok(v32) => {
                    // 0 falls back to the default at the use site: partial
                    // metadata replies are always bounded
                    NFS_CFG_MAX_METADATA_SIZE = v32;
                }
                Err(_) => {
                    SCLogError!("Invalid max-metadata-size value (too large)");
                }
            },
            Err(_) => {
                SCLogError!("Invalid max-metadata-size value");
            }
        }
    }

    // Settings feeding state shared by both transports: the request and name
    // maps live on the parser state, the procedure filter is applied by the
    // logger. Read here so a config that enables one transport still gets them.
    let retval = conf_get("app-layer.protocols.nfs.max-requests");
    if let Some(val) = retval {
        if let Ok(v) = val.parse::<usize>() {
            if v > 0 {
                NFS_CFG_MAX_REQ = v;
            } else {
                SCLogError!("Invalid max-requests value, must be >0");
            }
        } else {
            SCLogError!("Invalid max-requests value");
        }
    }
    let retval = conf_get("app-layer.protocols.nfs.max-names");
    if let Some(val) = retval {
        if let Ok(v) = val.parse::<usize>() {
            if v > 0 {
                NFS_CFG_MAX_NAMES = v;
            } else {
                SCLogError!("Invalid max-names value, must be >0");
            }
        } else {
            SCLogError!("Invalid max-names value");
        }
    }
    // Procedure filter: a YAML list of procedure names (or a single
    // scalar) to keep out of the EVE output. When absent, the
    // historical default applies: v3 GETATTR is filtered.
    if let Some(node) = conf_get_node("app-layer.protocols.nfs.filter") {
        let mut list = Vec::new();
        if node.is_seq() {
            if let Some(mut cur) = node.first() {
                loop {
                    if let Some(v) = cur.value_opt() {
                        list.push(v.to_lowercase());
                    }
                    match cur.next() {
                        Some(n) => cur = n,
                        None => break,
                    }
                }
            }
        } else if let Some(v) = node.value_opt() {
            list.push(v.to_lowercase());
        }
        // key present: the list (possibly empty) fully defines the
        // filter; an empty list logs everything
        SCLogDebug!("nfs filter: procedures {:?}", &list);
        NFS_CFG_FILTER_SET = true;
        NFS_CFG_FILTER_PROCS = list;
    }
}

#[no_mangle]
pub unsafe extern "C" fn SCRegisterNfsParser() {
    let default_port = CString::new("[2049]").unwrap();
    let parser = RustParser {
        name: PARSER_NAME.as_ptr() as *const std::os::raw::c_char,
        default_port: std::ptr::null(),
        ipproto: IPPROTO_TCP,
        probe_ts: None,
        probe_tc: None,
        min_depth: 0,
        max_depth: 16,
        state_new: nfs_state_new,
        state_free: nfs_state_free,
        tx_free: nfs_state_tx_free,
        parse_ts: nfs_parse_request,
        parse_tc: nfs_parse_response,
        get_tx_count: nfs_state_get_tx_count,
        get_tx: nfs_state_get_tx,
        tx_comp_st_ts: 1,
        tx_comp_st_tc: 1,
        tx_get_progress: nfs_tx_get_alstate_progress,
        get_eventinfo: Some(NFSEvent::get_event_info),
        get_eventinfo_byid: Some(NFSEvent::get_event_info_by_id),
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: Some(nfs_gettxfiles),
        get_tx_iterator: Some(applayer::state_get_tx_iterator::<NFSState, NFSTransaction>),
        get_tx_data: nfs_get_tx_data,
        get_state_data: nfs_get_state_data,
        apply_tx_config: None,
        flags: APP_LAYER_PARSER_OPT_ACCEPT_GAPS,
        get_frame_id_by_name: Some(NFSFrameType::ffi_id_from_name),
        get_frame_name_by_id: Some(NFSFrameType::ffi_name_from_id),
        get_state_id_by_name: None,
        get_state_name_by_id: None,
    };

    let ip_proto_str = CString::new("tcp").unwrap();

    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let alproto = applayer_register_protocol_detection(&parser, 1);
        ALPROTO_NFS = alproto;

        let midstream = conf_get_bool("stream.midstream");
        if midstream {
            if SCAppLayerProtoDetectPPParseConfPorts(
                ip_proto_str.as_ptr(),
                IPPROTO_TCP,
                parser.name,
                ALPROTO_NFS,
                0,
                NFS_MIN_FRAME_LEN,
                Some(nfs_probe_ms),
                Some(nfs_probe_ms),
            ) == 0
            {
                SCLogDebug!("No NFSTCP app-layer configuration, enabling NFSTCP detection TCP detection on port {:?}.",
                            default_port);
                /* register 'midstream' probing parsers if midstream is enabled. */
                SCAppLayerProtoDetectPPRegister(
                    IPPROTO_TCP,
                    default_port.as_ptr(),
                    ALPROTO_NFS,
                    0,
                    NFS_MIN_FRAME_LEN,
                    Direction::ToServer.into(),
                    Some(nfs_probe_ms),
                    Some(nfs_probe_ms),
                );
            }
        } else {
            SCAppLayerProtoDetectPPRegister(
                IPPROTO_TCP,
                default_port.as_ptr(),
                ALPROTO_NFS,
                0,
                NFS_MIN_FRAME_LEN,
                Direction::ToServer.into(),
                Some(ffi_nfs_probe),
                Some(ffi_nfs_probe),
            );
        }
        // Pattern probe for NFS over TCP: the message type and rpcvers of an
        // RPC call, eight bytes at offset 8. It has to be something rare. A
        // stream the probe refuses is not concluded by the search: it stays
        // undecided until the to-server data reaches pp_max_len, which for TCP
        // to-server is 36 (SMB's MIN_REC_SIZE), so a loose anchor - the two
        // bytes of a record mark, say - costs every shorter flow its protocol
        // detection. The window also has to stay inside 16 bytes, see the note
        // in app-layer-http2.c about why its pattern stops there. What the
        // record mark, the program number at offset 16, the version and the
        // procedure are, the probe decides.
        //
        // To server only: a CALL carries the program number, so the probe can
        // tell NFS from the other ONC RPC services (mountd, rpcbind, nlockmgr)
        // that sit next to it on the same host. A REPLY carries none, so a
        // to-client pattern would claim every accepted ONC reply it sees.
        if SCAppLayerProtoDetectPMRegisterPatternCSwPP(
            IPPROTO_TCP,
            ALPROTO_NFS,
            b"|00 00 00 00 00 00 00 02|\0".as_ptr() as *const std::os::raw::c_char,
            16,
            8,
            Direction::ToServer as u8,
            Some(ffi_nfs_probe),
            NFS_MIN_FRAME_LEN,
            NFS_MIN_FRAME_LEN,
        ) < 0
        {
            SCLogDebug!("nfs pattern probe registration (ts) failed");
        }
        if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
            let _ = AppLayerRegisterParser(&parser, alproto);
        }
        SCLogDebug!("Rust nfs parser registered.");
        // Unset keeps the global stream.reassembly.depth in charge; SMB's
        // equivalent default is 0 (whole stream), but NFS has master tests
        // that pin the depth-driven over-claim protections, so switching the
        // default here would be a silent behaviour change for extraction.
        if let Some(val) = conf_get("app-layer.protocols.nfs.stream-depth") {
            match get_memval(val) {
                Ok(retval) => {
                    SCAppLayerParserSetStreamDepth(IPPROTO_TCP, ALPROTO_NFS, retval as u32);
                }
                Err(_) => {
                    SCLogError!("Invalid stream-depth value");
                }
            }
        }
        load_nfs_limit_config();
    } else {
        SCLogDebug!("Protocol detector and parser disabled for nfs.");
    }
}

#[no_mangle]
pub unsafe extern "C" fn SCRegisterNfsUdpParser() {
    let default_port = CString::new("[2049]").unwrap();
    let parser = RustParser {
        name: PARSER_NAME.as_ptr() as *const std::os::raw::c_char,
        default_port: std::ptr::null(),
        ipproto: IPPROTO_UDP,
        probe_ts: None,
        probe_tc: None,
        min_depth: 0,
        max_depth: 16,
        state_new: nfs_state_new,
        state_free: nfs_state_free,
        tx_free: nfs_state_tx_free,
        parse_ts: nfs_parse_request_udp,
        parse_tc: nfs_parse_response_udp,
        get_tx_count: nfs_state_get_tx_count,
        get_tx: nfs_state_get_tx,
        tx_comp_st_ts: 1,
        tx_comp_st_tc: 1,
        tx_get_progress: nfs_tx_get_alstate_progress,
        get_eventinfo: Some(NFSEvent::get_event_info),
        get_eventinfo_byid: Some(NFSEvent::get_event_info_by_id),
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: Some(nfs_gettxfiles),
        get_tx_iterator: Some(applayer::state_get_tx_iterator::<NFSState, NFSTransaction>),
        get_tx_data: nfs_get_tx_data,
        get_state_data: nfs_get_state_data,
        apply_tx_config: None,
        flags: 0,
        get_frame_id_by_name: Some(NFSFrameType::ffi_id_from_name),
        get_frame_name_by_id: Some(NFSFrameType::ffi_name_from_id),
        get_state_id_by_name: None,
        get_state_name_by_id: None,
    };

    let ip_proto_str = CString::new("udp").unwrap();

    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let alproto = applayer_register_protocol_detection(&parser, 1);
        ALPROTO_NFS = alproto;

        if SCAppLayerProtoDetectPPParseConfPorts(
            ip_proto_str.as_ptr(),
            IPPROTO_UDP,
            parser.name,
            ALPROTO_NFS,
            0,
            NFS_MIN_FRAME_LEN,
            Some(nfs_probe_udp_ts),
            Some(nfs_probe_udp_tc),
        ) == 0
        {
            SCLogDebug!("No NFSUDP app-layer configuration, enabling NFSUDP detection UDP detection on port {:?}.",
                        default_port);
            SCAppLayerProtoDetectPPRegister(
                IPPROTO_UDP,
                default_port.as_ptr(),
                ALPROTO_NFS,
                0,
                NFS_MIN_FRAME_LEN,
                Direction::ToServer.into(),
                Some(nfs_probe_udp_ts),
                Some(nfs_probe_udp_tc),
            );
        }
        if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
            let _ = AppLayerRegisterParser(&parser, alproto);
        }
        if let Some(val) = conf_get("app-layer.protocols.nfs.max-tx") {
            if let Ok(v) = val.parse::<usize>() {
                // 0 would evict every transaction on insert
                if v == 0 {
                    SCLogError!("Invalid value for nfs.max-tx");
                } else {
                    NFS_MAX_TX = v;
                }
            } else {
                SCLogError!("Invalid value for nfs.max-tx");
            }
        }
        load_nfs_limit_config();
        SCLogDebug!("Rust nfs parser registered.");
    } else {
        SCLogDebug!("Protocol detector and parser disabled for nfs.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // The queue-limit tests rewrite the shared NFS_CFG_* statics: serialize.
    static NFS_CFG_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn test_ooo_queue_backstop_thresholds() {
        let _lock = NFS_CFG_TEST_LOCK.lock().unwrap();
        // defaults: 64 MiB queue caps and 64 chunk counts
        assert_eq!(ooo_queue_backstop(Direction::ToClient), 67108864);
        assert_eq!(ooo_queue_backstop(Direction::ToServer), 67108864);
        assert_eq!(ooo_queue_backstop_cnt(Direction::ToClient), 64);
        assert_eq!(ooo_queue_backstop_cnt(Direction::ToServer), 64);

        // enabled (non-zero) limits: the backstops follow them
        unsafe {
            NFS_CFG_MAX_READ_QUEUE_SIZE = 4096;
        }
        unsafe {
            NFS_CFG_MAX_WRITE_QUEUE_SIZE = 8192;
        }
        unsafe {
            NFS_CFG_MAX_READ_QUEUE_CNT = 16;
        }
        unsafe {
            NFS_CFG_MAX_WRITE_QUEUE_CNT = 32;
        }
        assert_eq!(ooo_queue_backstop(Direction::ToClient), 4096);
        assert_eq!(ooo_queue_backstop(Direction::ToServer), 8192);
        assert_eq!(ooo_queue_backstop_cnt(Direction::ToClient), 16);
        assert_eq!(ooo_queue_backstop_cnt(Direction::ToServer), 32);

        // disabled (0) limits: the 1 GiB / 1024 hard caps apply
        unsafe {
            NFS_CFG_MAX_READ_QUEUE_SIZE = 0;
        }
        unsafe {
            NFS_CFG_MAX_WRITE_QUEUE_SIZE = 0;
        }
        unsafe {
            NFS_CFG_MAX_READ_QUEUE_CNT = 0;
        }
        unsafe {
            NFS_CFG_MAX_WRITE_QUEUE_CNT = 0;
        }
        assert_eq!(ooo_queue_backstop(Direction::ToClient), 1 << 30);
        assert_eq!(ooo_queue_backstop(Direction::ToServer), 1 << 30);
        assert_eq!(ooo_queue_backstop_cnt(Direction::ToClient), 1024);
        assert_eq!(ooo_queue_backstop_cnt(Direction::ToServer), 1024);

        // restore defaults
        unsafe {
            NFS_CFG_MAX_READ_QUEUE_SIZE = 67108864;
        }
        unsafe {
            NFS_CFG_MAX_WRITE_QUEUE_SIZE = 67108864;
        }
        unsafe {
            NFS_CFG_MAX_READ_QUEUE_CNT = 64;
        }
        unsafe {
            NFS_CFG_MAX_WRITE_QUEUE_CNT = 64;
        }
    }

    #[test]
    fn test_nfs_queue_limit_projection() {
        let _lock = NFS_CFG_TEST_LOCK.lock().unwrap();
        // the FFI file ops are no-ops under cfg(test), so a default file
        // context is safe to use with the tracker
        static TEST_SBCFG: StreamingBufferConfig = StreamingBufferConfig {
            buf_size: 2048,
            max_regions: 8,
            region_gap: 0,
            max_region_size: 0,
            Calloc: None,
            Realloc: None,
            Free: None,
        };
        static TEST_FC: SuricataFileContext = SuricataFileContext {
            files_sbcfg: &TEST_SBCFG,
        };
        let xid: u32 = 0x1234;

        unsafe {
            NFS_CFG_MAX_READ_QUEUE_SIZE = 150;
            NFS_CFG_MAX_READ_QUEUE_CNT = 0;
            NFS_CFG_MAX_WRITE_QUEUE_SIZE = 0;
            NFS_CFG_MAX_WRITE_QUEUE_CNT = 0;
        }

        let buf140 = vec![0u8; 140];

        let mut ft = FileTransferTracker::new();
        // one 140-byte OOO chunk already queued (limit is 150)
        ft.new_chunk(&TEST_FC, b"f", &buf140, 128, 140, 0, false, &xid);
        assert_eq!(ft.get_inflight_size(), 140);

        // An in-order append (offset == tracked) can only drain the queue: never
        // reject it, even though the naive projection (in_flight + len > limit) would.
        assert!(read_queue_limit_event(&ft, 0, 140).is_none());

        // a genuinely new OOO append would grow the queue past the limit:
        // rejected
        assert!(matches!(
            read_queue_limit_event(&ft, 268, 140),
            Some(NFSEvent::ReadQueueSizeExceeded)
        ));

        // the chunk path (continuation of the active chunk) only sees the
        // byte limit: 140 + 11 > 150
        assert!(read_chunk_queue_limit_event(&ft, 11).is_some());
        // exactly at the limit (140 + 10 == 150) is still allowed
        assert!(read_chunk_queue_limit_event(&ft, 10).is_none());

        // count dimension: two queued entries, limit 2
        unsafe {
            NFS_CFG_MAX_READ_QUEUE_SIZE = 0;
            NFS_CFG_MAX_READ_QUEUE_CNT = 2;
        }
        let mut ft2 = FileTransferTracker::new();
        ft2.new_chunk(&TEST_FC, b"f", &buf140, 128, 140, 0, false, &xid);
        ft2.new_chunk(&TEST_FC, b"f", &buf140, 256, 140, 0, false, &xid);
        assert_eq!(ft2.get_inflight_cnt(), 2);

        // a continuation of an already queued chunk adds no map entry:
        // not rejected even though it is OOO
        assert!(read_queue_limit_event(&ft2, 128, 140).is_none());
        // a new chunk would be the third entry: rejected on count
        assert!(matches!(
            read_queue_limit_event(&ft2, 544, 140),
            Some(NFSEvent::ReadQueueCntExceeded)
        ));

        unsafe {
            NFS_CFG_MAX_READ_QUEUE_SIZE = 67108864;
            NFS_CFG_MAX_WRITE_QUEUE_SIZE = 67108864;
            NFS_CFG_MAX_READ_QUEUE_CNT = 64;
            NFS_CFG_MAX_WRITE_QUEUE_CNT = 64;
        }
    }

    #[test]
    fn test_chunk_queue_add() {
        // record tail beyond the file data is fill/slack: it cannot grow the queue
        assert_eq!(chunk_queue_add(1880, 100, 0), 0);
        // plain continuation: all of the input is queued file data
        assert_eq!(chunk_queue_add(1000, 500, 900), 500);
        // the cap that motivated the fix: only the file bytes the chunk still
        // misses may be added, however long the record promise is
        assert_eq!(chunk_queue_add(4096, 4096, 100), 100);
    }

    fn be32(v: u32) -> [u8; 4] {
        v.to_be_bytes()
    }

    /// A complete RPC/nfs v4 COMPOUND request record (AUTH_UNIX creds, NULL
    /// verifier) carrying `compound` as program data, so the record path can be
    /// driven without a stream. The RPC marker excludes itself, so it holds
    /// xid + msgtype + the fixed header body + the program data.
    fn v4_compound_record(xid: u32, compound: &[u8]) -> Vec<u8> {
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(&be32(2)); // rpcver
        body.extend_from_slice(&be32(100003)); // program: NFS
        body.extend_from_slice(&be32(4)); // progver
        body.extend_from_slice(&be32(NFSPROC4_COMPOUND)); // procedure
        body.extend_from_slice(&be32(1)); // creds flavor: AUTH_UNIX
        body.extend_from_slice(&be32(16)); // creds length
        body.extend_from_slice(&[0u8; 16]); // stamp, machine name, uid, gid
        body.extend_from_slice(&be32(0)); // verifier flavor: NULL
        body.extend_from_slice(&be32(0)); // verifier length
        let frag_len = (4 + 4 + body.len() + compound.len()) as u32;
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&(frag_len | 0x8000_0000).to_be_bytes()); // last frag
        buf.extend_from_slice(&be32(xid));
        buf.extend_from_slice(&be32(1)); // msgtype: CALL
        buf.extend_from_slice(&body);
        buf.extend_from_slice(compound);
        buf
    }

    /// v4 compound head: empty XDR string tag + minor version + op count
    fn compound_head(ops_cnt: u32) -> Vec<u8> {
        let mut v = be32(0).to_vec(); // tag length 0
        v.extend_from_slice(&be32(0)); // minor version
        v.extend_from_slice(&be32(ops_cnt));
        v
    }

    /// v4 PUTFH op with a 16 byte handle
    fn putfh_op() -> Vec<u8> {
        let mut v = be32(NFSPROC4_PUTFH).to_vec();
        v.extend_from_slice(&be32(16));
        v.extend_from_slice(&[0u8; 16]);
        v
    }

    /// v4 WRITE op that claims `write_len` bytes but carries none
    fn write_op(write_len: u32) -> Vec<u8> {
        let mut v = be32(NFSPROC4_WRITE).to_vec();
        v.extend_from_slice(&be32(1)); // stateid seqid
        v.extend_from_slice(&[0u8; 12]); // stateid other
        v.extend_from_slice(&[0u8; 8]); // offset
        v.extend_from_slice(&be32(2)); // stable: FILE_SYNC
        v.extend_from_slice(&be32(write_len));
        v
    }

    /// The reject a complete record gets must be observable in the transaction
    /// list: `AppLayerTxData::set_event` is compiled out under cfg(test), so the
    /// tx shape is what names the event (the write-too-large reject is a closed
    /// file tx with the WRITE procedure, the malformed reject a plain tx with
    /// the COMPOUND procedure).
    fn reject_tx(state: &NFSState, expect_file_tx: bool, expect_proc: u32) {
        assert_eq!(
            state.transactions.len(),
            1,
            "expected exactly one tx for the rejected record"
        );
        let tx = &state.transactions[0];
        assert_eq!(tx.is_file_tx, expect_file_tx);
        assert_eq!(tx.procedure, expect_proc);
        assert!(tx.request_done && tx.response_done && tx.is_file_closed);
        assert_eq!(tx.tx_data.0.files_opened, 0);
    }

    #[test]
    fn test_v4_complete_record_write_claim_past_record() {
        let _lock = NFS_CFG_TEST_LOCK.lock().unwrap();
        unsafe {
            NFS_CFG_MAX_WRITE_SIZE = 4096;
        }

        // PUTFH + WRITE whose count runs past the end of the record: the parser
        // stops with Incomplete, the scan sees the claim above the limit
        let mut compound = compound_head(2);
        compound.extend_from_slice(&putfh_op());
        compound.extend_from_slice(&write_op(65536));
        let buf = v4_compound_record(0x1234, &compound);

        let mut state = NFSState::new();
        let (_, pkt) = parse_rpc(&buf, true).expect("record parses");
        state.process_request_record_v4(&pkt);

        reject_tx(&state, true, NFSPROC4_WRITE);
        assert_eq!(state.transactions[0].xid, 0x1234);
        // A complete record leaves no unbuffered tail: nothing may be skipped,
        // and the xid must be registered so the reply still matches the request.
        assert_eq!(state.skip_ts, 0);
        assert_eq!(state.ts_chunk_left, 0);
        assert_eq!(state.ts_chunk_tail, 0);
        assert!(state.requestmap.peek(&0x1234).is_some());

        unsafe {
            NFS_CFG_MAX_WRITE_SIZE = NFS_MAX_RW_SIZE_DEFAULT;
        }
    }

    #[test]
    fn test_v4_complete_record_malformed_compound() {
        let _lock = NFS_CFG_TEST_LOCK.lock().unwrap();
        unsafe {
            NFS_CFG_MAX_WRITE_SIZE = 4096;
        }

        // unknown op in a non-last position: the parser rejects it, and the
        // scan cannot reach a WRITE claim either
        let mut compound = compound_head(2);
        compound.extend_from_slice(&be32(0xffff));
        compound.extend_from_slice(&putfh_op());
        let buf = v4_compound_record(0x4321, &compound);

        let mut state = NFSState::new();
        let (_, pkt) = parse_rpc(&buf, true).expect("record parses");
        state.process_request_record_v4(&pkt);

        reject_tx(&state, false, NFSPROC4_COMPOUND);
        assert_eq!(state.transactions[0].xid, 0x4321);
        assert_eq!(state.skip_ts, 0);
        assert!(state.requestmap.peek(&0x4321).is_some());

        unsafe {
            NFS_CFG_MAX_WRITE_SIZE = NFS_MAX_RW_SIZE_DEFAULT;
        }
    }

    /// A CALL record with RPCSEC_GSS creds (procedure 0 = RPCSEC_GSS_DATA, the
    /// given service) and `envelope` as prog_data.
    fn gss_v4_record(xid: u32, service: u32, envelope: &[u8]) -> Vec<u8> {
        let mut creds: Vec<u8> = Vec::new();
        creds.extend_from_slice(&be32(1)); // rpc_gss_version
        creds.extend_from_slice(&be32(0)); // procedure: RPCSEC_GSS_DATA
        creds.extend_from_slice(&be32(1)); // sequence number
        creds.extend_from_slice(&be32(service));
        creds.extend_from_slice(&be32(16)); // context handle length
        creds.extend_from_slice(&[0u8; 16]);
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(&be32(2)); // rpcver
        body.extend_from_slice(&be32(100003)); // program: NFS
        body.extend_from_slice(&be32(4)); // progver
        body.extend_from_slice(&be32(NFSPROC4_COMPOUND)); // procedure
        body.extend_from_slice(&be32(6)); // creds flavor: RPCSEC_GSS
        body.extend_from_slice(&be32(creds.len() as u32));
        body.extend_from_slice(&creds);
        body.extend_from_slice(&be32(0)); // verifier flavor: NULL
        body.extend_from_slice(&be32(0)); // verifier length
        let frag_len = (4 + 4 + body.len() + envelope.len()) as u32;
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&(frag_len | 0x8000_0000).to_be_bytes());
        buf.extend_from_slice(&be32(xid));
        buf.extend_from_slice(&be32(1)); // msgtype: CALL
        buf.extend_from_slice(&body);
        buf.extend_from_slice(envelope);
        buf
    }

    /// Integrity envelope per RFC 2203 5.3.2.2: length of the wrapped body
    /// (sequence number + arguments), sequence number, arguments, checksum.
    fn gss_envelope(len: u32, data: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&be32(len));
        v.extend_from_slice(&be32(1));
        v.extend_from_slice(data);
        v
    }

    fn gss_v4_reply_record(xid: u32, envelope: &[u8]) -> Vec<u8> {
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(&be32(xid));
        body.extend_from_slice(&be32(1)); // msgtype: REPLY
        body.extend_from_slice(&be32(0)); // reply_state: ACCEPTED
        body.extend_from_slice(&be32(0)); // verifier flavor: NULL
        body.extend_from_slice(&be32(0)); // verifier length
        body.extend_from_slice(&be32(0)); // accept_state
        let frag_len = (body.len() + envelope.len()) as u32;
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&(frag_len | 0x8000_0000).to_be_bytes());
        buf.extend_from_slice(&body);
        buf.extend_from_slice(envelope);
        buf
    }

    #[test]
    fn test_v4_gss_envelope_over_bound_rejected() {
        // The envelope length fails the credentials bound: a definitive
        // malformed record. The arm used to only set_event, which labels the
        // newest tx and does nothing at all when the state has none, so the
        // record left no trace and the compound was never parsed.
        let buf = gss_v4_record(
            0x5101,
            2,
            &gss_envelope(RPC_MAX_CREDS_SIZE, &compound_head(0)),
        );
        let mut state = NFSState::new();
        let (_, pkt) = parse_rpc(&buf, true).expect("record parses");
        state.process_request_record_v4(&pkt);

        reject_tx(&state, false, NFSPROC4_COMPOUND);
        assert_eq!(state.transactions[0].xid, 0x5101);
        assert_eq!(state.skip_ts, 0);
        // the xid stays registered, with its gss combination, so the reply of
        // this call is not taken for a plain compound
        assert!(state.requestmap.peek(&0x5101).is_some());
    }

    #[test]
    fn test_v4_gss_envelope_past_record_rejected() {
        // In range but beyond the record: the unwrap is incomplete and the
        // whole record is in hand, so nothing more can arrive for it
        let buf = gss_v4_record(0x5102, 2, &gss_envelope(3000, &[]));
        let mut state = NFSState::new();
        let (_, pkt) = parse_rpc(&buf, true).expect("record parses");
        state.process_request_record_v4(&pkt);

        reject_tx(&state, false, NFSPROC4_COMPOUND);
        assert_eq!(state.transactions[0].xid, 0x5102);
        assert_eq!(state.skip_ts, 0);
    }

    #[test]
    fn test_v4_gss_reply_unwrap_rejects_its_own_tx() {
        // An async mount has several txs open at once; set_event marks the last,
        // which is a different call than the one being rejected. The shape that
        // names the malformed reject (flags set, list not grown) must land on
        // the tx owning the xid.
        let mut state = NFSState::new();
        for xid in [0x6100u32, 0x6101] {
            let mut tx = state.new_tx();
            tx.xid = xid;
            state.transactions.push(tx);
        }
        let buf = gss_v4_reply_record(0x6100, &gss_envelope(RPC_MAX_CREDS_SIZE, &[]));
        let (_, pkt) = parse_rpc_reply(&buf, true).expect("reply parses");
        state.reject_v4_gss_reply_unwrap(&pkt, NFSPROC4_COMPOUND);

        assert_eq!(state.transactions.len(), 2, "no extra tx for a known xid");
        assert!(
            state.transactions[0].response_done,
            "event on the owning tx"
        );
        assert!(
            !state.transactions[1].response_done,
            "other call left alone"
        );
        assert_eq!(state.skip_tc, 0);
    }

    #[test]
    fn test_v4_gss_reply_unwrap_without_tx() {
        // a compound that opens no request tx (PUTFH+GETATTR, SEQUENCE-led
        // v4.1) takes this branch on every bad reply: the reject tx must carry
        // the procedure from the xidmap, not the 0 that reads as NULL
        let mut state = NFSState::new();
        let buf = gss_v4_reply_record(0x6200, &gss_envelope(8, &[]));
        let (_, pkt) = parse_rpc_reply(&buf, true).expect("reply parses");
        state.reject_v4_gss_reply_unwrap(&pkt, NFSPROC4_COMPOUND);

        reject_tx(&state, false, NFSPROC4_COMPOUND);
        assert_eq!(state.transactions[0].xid, 0x6200);
        assert_eq!(state.skip_tc, 0);
    }

    #[test]
    fn test_write_reply_lands_on_the_open_file_tx() {
        // The reply side finds a write's file tx through the xid of its last
        // chunk. An UNSTABLE write is never marked last, so the xid has to be
        // recorded on every chunk: without it an answered write logs with no
        // status, and the reply must still not close the tx.
        let mut state = NFSState::new();
        let handle = b"handle".to_vec();
        {
            let tx = state.new_file_tx(&handle, b"f", Direction::ToServer);
            tx.procedure = NFSPROC3_WRITE;
            tx.request_done = true;
            if let Some(NFSTransactionTypeData::FILE(ref mut tdf)) = tx.type_data {
                tdf.file_last_xid = 0x99;
            }
        }
        state.mark_response_tx_done(std::ptr::null_mut(), 0x99, 0, 5, true, &[], &[]);
        let tx = &state.transactions[0];
        assert!(tx.nfs_status_set);
        assert_eq!(tx.nfs_response_status, 5);
        assert!(!tx.response_done);

        // A multi-chunk write has several xids in flight, so a reply is also
        // matched through the xids the chunks recorded. An OK must not undo
        // the error already seen, and a reply for a write this transaction
        // never carried must not land on it at all.
        state.mark_response_tx_done(std::ptr::null_mut(), 0x88, 0, 0, true, &[], &handle);
        let tx = &state.transactions[0];
        assert_eq!(tx.nfs_response_status, 5);
        assert!(!tx.response_done);

        if let Some(NFSTransactionTypeData::FILE(ref mut tdf)) = state.transactions[0].type_data {
            tdf.note_write_xid(0x88);
        }
        state.mark_response_tx_done(std::ptr::null_mut(), 0x88, 0, 9, true, &[], &handle);
        assert_eq!(state.transactions[0].nfs_response_status, 5);
        state.mark_response_tx_done(std::ptr::null_mut(), 0x77, 0, 7, true, &[], &handle);
        assert_eq!(state.transactions[0].nfs_response_status, 5);
    }

    #[test]
    fn test_write_reply_does_not_move_onto_another_write() {
        // Two writes to one handle, a FILE_SYNC one settled from its request
        // and an open UNSTABLE one. The reply to the first belongs to the
        // first, and must not be reported for the second, whose own reply
        // said OK.
        let mut state = NFSState::new();
        let handle = b"handle".to_vec();
        for (xid, closed) in [(1u32, true), (2, false)] {
            let tx = state.new_file_tx(&handle, b"f", Direction::ToServer);
            tx.procedure = NFSPROC3_WRITE;
            tx.request_done = true;
            tx.is_file_closed = closed;
            if let Some(NFSTransactionTypeData::FILE(ref mut tdf)) = tx.type_data {
                tdf.file_last_xid = xid;
                tdf.note_write_xid(xid);
            }
        }
        state.mark_response_tx_done(std::ptr::null_mut(), 1, 0, 5, true, &[], &handle);
        assert_eq!(state.transactions[0].nfs_response_status, 5);
        state.mark_response_tx_done(std::ptr::null_mut(), 2, 0, 0, true, &[], &handle);
        assert_eq!(state.transactions[1].nfs_response_status, 0);
        assert!(state.transactions[1].nfs_status_set);
        // the closed write keeps its own error
        assert!(state.transactions[0].nfs_status_set);
        assert_eq!(state.transactions[0].nfs_response_status, 5);
    }

    #[test]
    fn test_nfs_write_extent() {
        // v3 (RFC 1813 3.3.11): fh len + fh + offset(8) + count + stable + data
        // len = 24 + fh_len + file_len
        // v3 (RFC 1813): fh len + fh + offset(8) + count + stable + data
        // len = 24 + fh_len + file_len
        assert_eq!(NFSState::nfs_write_extent(32, 6), 62);
        assert_eq!(NFSState::nfs_write_extent(0, 1024), 1048);
    }

    /// The status of a request answered more than once must not depend on the
    /// order of the replies: a denial is never replaced, and the NFS status is
    /// the first NFS error, else the first status carried.
    #[test]
    fn test_set_reply_status_order_independent() {
        let mut tx = NFSTransaction::new();
        // deny, then accept
        tx.set_reply_status(1, 0, false);
        tx.set_reply_status(0, 0, true);
        assert_eq!(tx.rpc_response_status, 1);
        assert_eq!(tx.nfs_response_status, 0);
        assert!(tx.nfs_status_set);

        // accept, then deny: the denial still appears, the OK survives
        let mut tx = NFSTransaction::new();
        tx.set_reply_status(0, 0, true);
        tx.set_reply_status(1, 0, false);
        assert_eq!(tx.rpc_response_status, 1);
        assert_eq!(tx.nfs_response_status, 0);
        assert!(tx.nfs_status_set);

        // an NFS error wins over an earlier OK, in either order
        let mut tx = NFSTransaction::new();
        tx.set_reply_status(0, 0, true);
        tx.set_reply_status(0, 5, true);
        assert_eq!(tx.nfs_response_status, 5);
        let mut tx = NFSTransaction::new();
        tx.set_reply_status(0, 5, true);
        tx.set_reply_status(0, 0, true);
        assert_eq!(tx.nfs_response_status, 5);

        // a reply without an NFS status leaves a held one alone
        let mut tx = NFSTransaction::new();
        tx.set_reply_status(1, 0, false);
        assert!(!tx.nfs_status_set);
        tx.set_reply_status(1, 0, false);
        assert!(!tx.nfs_status_set);
    }
}

#[test]
fn test_record_tail() {
    // partial record: the tail is what the claim holds beyond the buffer
    assert_eq!(record_tail(1004, 500), 504);
    // an unaligned claim is not padded out: the record ends at the claim and
    // the next one starts there (issue-9196-nfs-filesync-partial-write pcap)
    assert_eq!(record_tail(897, 81), 816);
    // nothing buffered: the whole record body
    assert_eq!(record_tail(1002, 0), 1002);
    // complete record: nothing left to skip
    assert_eq!(record_tail(1002, 1002), 0);
}

#[test]
fn test_nfs_probe_call_header() {
    let w = |v: u32| v.to_be_bytes();
    // a call record header: mark, xid, msgtype, rpcver, program, progver,
    // procedure, AUTH_UNIX creds and a null verifier
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(&w(0x8000_0062)); // last frag, 98 bytes
    buf.extend_from_slice(&w(7));
    buf.extend_from_slice(&w(0)); // msgtype: CALL
    buf.extend_from_slice(&w(2)); // rpcver
    buf.extend_from_slice(&w(100005)); // program: mountd
    buf.extend_from_slice(&w(3)); // progver
    buf.extend_from_slice(&w(1)); // procedure
    buf.extend_from_slice(&w(1)); // creds flavor: AUTH_UNIX
    buf.extend_from_slice(&w(16));
    buf.extend_from_slice(&[0u8; 16]);
    buf.extend_from_slice(&w(0)); // verifier: NULL
    buf.extend_from_slice(&w(0));
    buf.extend_from_slice(&[0u8; 24]);
    // the pattern is anchored on the call header, so a call naming another
    // program reaches the probe and has to be refused there
    assert_eq!(nfs_probe(&buf, Direction::ToServer), -1);
    buf[16..20].copy_from_slice(&w(100003)); // program: NFS
    assert_eq!(nfs_probe(&buf, Direction::ToServer), 1);
}
