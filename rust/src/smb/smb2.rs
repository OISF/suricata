/* Copyright (C) 2017-2026 Open Information Security Foundation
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

use nom8::Err;

use crate::core::sc_app_layer_parser_trigger_raw_stream_inspection;
use crate::direction::Direction;
use crate::flow::Flow;
use crate::smb::dcerpc::*;
use crate::smb::events::*;
use crate::smb::files::*;
use crate::smb::smb::*;
use crate::smb::smb2_ioctl::*;
use crate::smb::smb2_records::*;
use crate::smb::smb2_session::*;
use crate::smb::smb_status::*;

pub const SMB2_COMMAND_NEGOTIATE_PROTOCOL: u16 = 0;
pub const SMB2_COMMAND_SESSION_SETUP: u16 = 1;
pub const SMB2_COMMAND_SESSION_LOGOFF: u16 = 2;
pub const SMB2_COMMAND_TREE_CONNECT: u16 = 3;
pub const SMB2_COMMAND_TREE_DISCONNECT: u16 = 4;
pub const SMB2_COMMAND_CREATE: u16 = 5;
pub const SMB2_COMMAND_CLOSE: u16 = 6;
pub const SMB2_COMMAND_FLUSH: u16 = 7;
pub const SMB2_COMMAND_READ: u16 = 8;
pub const SMB2_COMMAND_WRITE: u16 = 9;
pub const SMB2_COMMAND_LOCK: u16 = 10;
pub const SMB2_COMMAND_IOCTL: u16 = 11;
pub const SMB2_COMMAND_CANCEL: u16 = 12;
pub const SMB2_COMMAND_KEEPALIVE: u16 = 13;
pub const SMB2_COMMAND_FIND: u16 = 14;
pub const SMB2_COMMAND_CHANGE_NOTIFY: u16 = 15;
pub const SMB2_COMMAND_GET_INFO: u16 = 16;
pub const SMB2_COMMAND_SET_INFO: u16 = 17;
pub const SMB2_COMMAND_OPLOCK_BREAK: u16 = 18;

pub fn smb2_command_string(c: u16) -> String {
    match c {
        SMB2_COMMAND_NEGOTIATE_PROTOCOL => "SMB2_COMMAND_NEGOTIATE_PROTOCOL",
        SMB2_COMMAND_SESSION_SETUP => "SMB2_COMMAND_SESSION_SETUP",
        SMB2_COMMAND_SESSION_LOGOFF => "SMB2_COMMAND_SESSION_LOGOFF",
        SMB2_COMMAND_TREE_CONNECT => "SMB2_COMMAND_TREE_CONNECT",
        SMB2_COMMAND_TREE_DISCONNECT => "SMB2_COMMAND_TREE_DISCONNECT",
        SMB2_COMMAND_CREATE => "SMB2_COMMAND_CREATE",
        SMB2_COMMAND_CLOSE => "SMB2_COMMAND_CLOSE",
        SMB2_COMMAND_READ => "SMB2_COMMAND_READ",
        SMB2_COMMAND_FLUSH => "SMB2_COMMAND_FLUSH",
        SMB2_COMMAND_WRITE => "SMB2_COMMAND_WRITE",
        SMB2_COMMAND_LOCK => "SMB2_COMMAND_LOCK",
        SMB2_COMMAND_IOCTL => "SMB2_COMMAND_IOCTL",
        SMB2_COMMAND_CANCEL => "SMB2_COMMAND_CANCEL",
        SMB2_COMMAND_KEEPALIVE => "SMB2_COMMAND_KEEPALIVE",
        SMB2_COMMAND_FIND => "SMB2_COMMAND_FIND",
        SMB2_COMMAND_CHANGE_NOTIFY => "SMB2_COMMAND_CHANGE_NOTIFY",
        SMB2_COMMAND_GET_INFO => "SMB2_COMMAND_GET_INFO",
        SMB2_COMMAND_SET_INFO => "SMB2_COMMAND_SET_INFO",
        SMB2_COMMAND_OPLOCK_BREAK => "SMB2_COMMAND_OPLOCK_BREAK",
        _ => {
            return (c).to_string();
        }
    }
    .to_string()
}

pub fn smb2_dialect_string(d: u16) -> String {
    match d {
        0x0202 => "2.02",
        0x0210 => "2.10",
        0x0222 => "2.22",
        0x0224 => "2.24",
        0x02ff => "2.??",
        0x0300 => "3.00",
        0x0302 => "3.02",
        0x0310 => "3.10",
        0x0311 => "3.11",
        _ => {
            return (d).to_string();
        }
    }
    .to_string()
}

// later we'll use this to determine if we need to
// track a ssn per type
fn smb2_create_new_tx(cmd: u16) -> bool {
    match cmd {
        SMB2_COMMAND_READ | SMB2_COMMAND_WRITE | SMB2_COMMAND_GET_INFO | SMB2_COMMAND_SET_INFO => {
            false
        }
        _ => true,
    }
}

fn smb2_read_response_record_generic(state: &mut SMBState, flow: *mut Flow, r: &Smb2Record) {
    if smb2_create_new_tx(r.command) {
        let tx_hdr = SMBCommonHdr::from2(r, SMBHDR_TYPE_GENERICTX);
        let tx = state.get_generic_tx(2, r.command, &tx_hdr);
        if let Some(tx) = tx {
            tx.set_status(r.nt_status, false);
            tx.response_done = true;
            sc_app_layer_parser_trigger_raw_stream_inspection(flow, Direction::ToClient as i32);
        }
    }
}

pub fn smb2_read_response_record(
    state: &mut SMBState, flow: *mut Flow, r: &Smb2Record, nbss_remaining: u32,
) {
    smb2_read_response_record_generic(state, flow, r);

    match parse_smb2_response_read(r.data) {
        Ok((_, rd)) => {
            if rd.len - rd.data.len() as u32 > nbss_remaining {
                // Record claims more bytes than are in NBSS record...
                state.set_event(SMBEvent::ReadResponseTooLarge);
                // Skip the remaining bytes of the record.
                state.set_skip(Direction::ToClient, nbss_remaining);
                return;
            }
            if r.nt_status == SMB_NTSTATUS_BUFFER_OVERFLOW {
                SCLogDebug!("SMBv2/READ: incomplete record, expecting a follow up");
                // fall through
            } else if r.nt_status != SMB_NTSTATUS_SUCCESS {
                SCLogDebug!("SMBv2: read response error code received: skip record");
                state.set_skip(Direction::ToClient, nbss_remaining);
                return;
            }

            if (state.max_read_size != 0 && rd.len > state.max_read_size)
                || (unsafe { SMB_CFG_MAX_READ_SIZE != 0 && SMB_CFG_MAX_READ_SIZE < rd.len })
            {
                state.set_event(SMBEvent::ReadResponseTooLarge);
                state.set_skip(Direction::ToClient, nbss_remaining);
                return;
            }

            SCLogDebug!("SMBv2: read response => {:?}", rd);

            // get the request info. If we don't have it, there is nothing
            // we can do except skip this record.
            let guid_key = SMBCommonHdr::from2_notree(r, SMBHDR_TYPE_OFFSET);
            let (offset, file_guid) = match state.read_offset_cache.pop(&guid_key) {
                Some(o) => (o.offset, o.guid),
                None => {
                    SCLogDebug!("SMBv2 READ response: reply to unknown request {:?}", rd);
                    state.set_skip(Direction::ToClient, nbss_remaining);
                    return;
                }
            };
            SCLogDebug!("SMBv2 READ: GUID {:?} offset {}", file_guid, offset);

            let mut set_event_fileoverlap = false;
            // set_file_left must not claim bytes a skip already consumed
            let mut rejected = false;
            // look up existing tracker and if we have it update it
            let found = if let Some(tx) =
                state.get_file_tx_by_fuid_with_open_file(&file_guid, Direction::ToClient)
            {
                if let Some(SMBTransactionTypeData::FILE(ref mut tdf)) = tx.type_data {
                    let file_id: u32 = tx.id as u32;
                    if offset < tdf.file_tracker.tracked {
                        set_event_fileoverlap = true;
                    }
                    if let Some(ev) =
                        smb_queue_limit_event(&tdf.file_tracker, offset, rd.len as u64, true)
                    {
                        // Attach to the affected file tx, not the newest tx.
                        tx.set_event(ev);
                        tx.tx_data.0.updated_ts = true;
                        tx.tx_data.0.updated_tc = true;
                        state.set_skip(Direction::ToClient, nbss_remaining);
                        rejected = true;
                    } else {
                        filetracker_newchunk(
                            &mut tdf.file_tracker,
                            &tdf.file_name,
                            rd.data,
                            offset,
                            rd.len,
                            false,
                            &file_id,
                        );
                    }
                }
                true
            } else {
                false
            };
            SCLogDebug!("existing file tx? {}", found);
            if !found {
                let tree_key = SMBCommonHdr::from2(r, SMBHDR_TYPE_SHARE);
                let (share_name, mut is_pipe) = match state.ssn2tree_cache.get(&tree_key) {
                    Some(n) => (n.name.to_vec(), n.is_pipe),
                    _ => (Vec::new(), false),
                };
                let mut is_dcerpc = if is_pipe || share_name.is_empty() {
                    state.get_service_for_guid(&file_guid).1
                } else {
                    false
                };
                SCLogDebug!(
                    "SMBv2/READ: share_name {:?} is_pipe {} is_dcerpc {}",
                    share_name,
                    is_pipe,
                    is_dcerpc
                );

                if share_name.is_empty() && !is_pipe {
                    SCLogDebug!("SMBv2/READ: no tree connect seen, we don't know if we are a pipe");

                    if smb_dcerpc_probe(rd.data) {
                        SCLogDebug!("SMBv2/READ: looks like dcerpc");
                        // insert fake tree to assist in follow up lookups
                        let tree = SMBTree::new(b"suricata::dcerpc".to_vec(), true);
                        state.ssn2tree_cache.put(tree_key, tree);
                        if !is_dcerpc {
                            _ = state
                                .guid2name_cache
                                .put(file_guid.to_vec(), b"suricata::dcerpc".to_vec());
                        }
                        is_pipe = true;
                        is_dcerpc = true;
                    } else {
                        SCLogDebug!("SMBv2/READ: not DCERPC");
                    }
                }

                if is_pipe && is_dcerpc {
                    SCLogDebug!("SMBv2 DCERPC read");
                    let hdr = SMBCommonHdr::from2(r, SMBHDR_TYPE_HEADER);
                    let vercmd = SMBVerCmdStat::new2_with_ntstatus(SMB2_COMMAND_READ, r.nt_status);
                    smb_read_dcerpc_record(state, flow, vercmd, hdr, &file_guid, rd.data);
                    rejected = true;
                } else if is_pipe {
                    SCLogDebug!("non-DCERPC pipe");
                    state.set_skip(Direction::ToClient, nbss_remaining);
                    rejected = true;
                } else {
                    let file_name = match state.guid2name_cache.get(&file_guid) {
                        Some(n) => n.to_vec(),
                        None => b"<unknown>".to_vec(),
                    };

                    let Some(tx) = state.new_file_tx(&file_guid, &file_name, Direction::ToClient)
                    else {
                        return;
                    };
                    tx.vercmd.set_smb2_cmd(SMB2_COMMAND_READ);
                    tx.hdr = SMBCommonHdr::new(SMBHDR_TYPE_HEADER, r.session_id, r.tree_id, 0); // TODO move into new_file_tx
                    if let Some(SMBTransactionTypeData::FILE(ref mut tdf)) = tx.type_data {
                        tdf.share_name = share_name;
                        let file_id: u32 = tx.id as u32;
                        if offset < tdf.file_tracker.tracked {
                            set_event_fileoverlap = true;
                        }
                        if let Some(ev) =
                            smb_queue_limit_event(&tdf.file_tracker, offset, rd.len as u64, true)
                        {
                            // tx just created: set the event on it directly.
                            tx.set_event(ev);
                            tx.tx_data.0.updated_ts = true;
                            tx.tx_data.0.updated_tc = true;
                            // Chunk rejected before the file was opened: complete + close the
                            // tx and zero files_opened, else it dangles until teardown.
                            tx.request_done = true;
                            tx.response_done = true;
                            sc_app_layer_parser_trigger_raw_stream_inspection(
                                flow,
                                Direction::ToServer as i32,
                            );
                            sc_app_layer_parser_trigger_raw_stream_inspection(
                                flow,
                                Direction::ToClient as i32,
                            );
                            tx.tx_data.0.files_opened = 0;
                            state.set_skip(Direction::ToClient, nbss_remaining);
                            rejected = true;
                        } else {
                            filetracker_newchunk(
                                &mut tdf.file_tracker,
                                &file_name,
                                rd.data,
                                offset,
                                rd.len,
                                false,
                                &file_id,
                            );
                        }
                    }
                }
            }

            if set_event_fileoverlap {
                state.set_event(SMBEvent::FileOverlap);
            }
            if !rejected {
                state.set_file_left(
                    Direction::ToClient,
                    rd.len,
                    rd.data.len() as u32,
                    file_guid.to_vec(),
                );
            }
        }
        _ => {
            SCLogDebug!("SMBv2: failed to parse read response");
            state.set_event(SMBEvent::MalformedData);
        }
    }
}

pub fn smb2_write_request_record(
    state: &mut SMBState, flow: *mut Flow, r: &Smb2Record, nbss_remaining: u32,
) {
    SCLogDebug!("SMBv2/WRITE: request record");
    if smb2_create_new_tx(r.command) {
        let tx_key = SMBCommonHdr::from2(r, SMBHDR_TYPE_GENERICTX);
        let Some(tx) = state.new_generic_tx(2, r.command, tx_key) else {
            return;
        };
        tx.request_done = true;
        sc_app_layer_parser_trigger_raw_stream_inspection(flow, Direction::ToServer as i32);
    }
    match parse_smb2_request_write(r.data) {
        Ok((_, wr)) => {
            if wr.wr_len - wr.data.len() as u32 > nbss_remaining {
                // Record claims more bytes than are in NBSS record...
                state.set_event(SMBEvent::WriteRequestTooLarge);
                // Skip the remaining bytes of the record.
                state.set_skip(Direction::ToServer, nbss_remaining);
                return;
            }
            if (state.max_write_size != 0 && wr.wr_len > state.max_write_size)
                || (unsafe { SMB_CFG_MAX_WRITE_SIZE != 0 && SMB_CFG_MAX_WRITE_SIZE < wr.wr_len })
            {
                state.set_event(SMBEvent::WriteRequestTooLarge);
                state.set_skip(Direction::ToServer, nbss_remaining);
                return;
            }

            /* update key-guid map */
            let guid_key = SMBCommonHdr::from2(r, SMBHDR_TYPE_GUID);
            state.ssn2vec_cache.put(guid_key, wr.guid.to_vec());

            let file_guid = wr.guid.to_vec();
            let file_name = match state.guid2name_cache.get(&file_guid) {
                Some(n) => n.to_vec(),
                None => Vec::new(),
            };

            let mut set_event_fileoverlap = false;
            // set_file_left must not claim bytes a skip already consumed
            let mut rejected = false;
            let found = if let Some(tx) =
                state.get_file_tx_by_fuid_with_open_file(&file_guid, Direction::ToServer)
            {
                if let Some(SMBTransactionTypeData::FILE(ref mut tdf)) = tx.type_data {
                    let file_id: u32 = tx.id as u32;
                    if wr.wr_offset < tdf.file_tracker.tracked {
                        set_event_fileoverlap = true;
                    }
                    if let Some(ev) = smb_queue_limit_event(
                        &tdf.file_tracker,
                        wr.wr_offset,
                        wr.wr_len as u64,
                        false,
                    ) {
                        // Attach to the affected file tx, not the newest tx.
                        tx.set_event(ev);
                        tx.tx_data.0.updated_ts = true;
                        tx.tx_data.0.updated_tc = true;
                        state.set_skip(Direction::ToServer, nbss_remaining);
                        rejected = true;
                    } else {
                        filetracker_newchunk(
                            &mut tdf.file_tracker,
                            &file_name,
                            wr.data,
                            wr.wr_offset,
                            wr.wr_len,
                            false,
                            &file_id,
                        );
                    }
                }
                true
            } else {
                false
            };
            if !found {
                let tree_key = SMBCommonHdr::from2(r, SMBHDR_TYPE_SHARE);
                let (share_name, mut is_pipe) = match state.ssn2tree_cache.get(&tree_key) {
                    Some(n) => (n.name.to_vec(), n.is_pipe),
                    _ => (Vec::new(), false),
                };
                let mut is_dcerpc = if is_pipe || share_name.is_empty() {
                    state.get_service_for_guid(wr.guid).1
                } else {
                    false
                };
                SCLogDebug!(
                    "SMBv2/WRITE: share_name {:?} is_pipe {} is_dcerpc {}",
                    share_name,
                    is_pipe,
                    is_dcerpc
                );

                // if we missed the TREE connect we can't be sure if 'is_dcerpc' is correct
                if share_name.is_empty() && !is_pipe {
                    SCLogDebug!(
                        "SMBv2/WRITE: no tree connect seen, we don't know if we are a pipe"
                    );

                    if smb_dcerpc_probe(wr.data) {
                        SCLogDebug!("SMBv2/WRITE: looks like we have dcerpc");

                        let tree = SMBTree::new(b"suricata::dcerpc".to_vec(), true);
                        state.ssn2tree_cache.put(tree_key, tree);
                        if !is_dcerpc {
                            _ = state
                                .guid2name_cache
                                .put(file_guid.to_vec(), b"suricata::dcerpc".to_vec());
                        }
                        is_pipe = true;
                        is_dcerpc = true;
                    } else {
                        SCLogDebug!("SMBv2/WRITE: not DCERPC");
                    }
                }
                if is_pipe && is_dcerpc {
                    SCLogDebug!("SMBv2 DCERPC write");
                    let hdr = SMBCommonHdr::from2(r, SMBHDR_TYPE_HEADER);
                    let vercmd = SMBVerCmdStat::new2(SMB2_COMMAND_WRITE);
                    smb_write_dcerpc_record(state, flow, vercmd, hdr, wr.data);
                    rejected = true;
                } else if is_pipe {
                    SCLogDebug!("non-DCERPC pipe: skip rest of the record");
                    state.set_skip(Direction::ToServer, nbss_remaining);
                    rejected = true;
                } else {
                    let Some(tx) = state.new_file_tx(&file_guid, &file_name, Direction::ToServer)
                    else {
                        return;
                    };
                    tx.vercmd.set_smb2_cmd(SMB2_COMMAND_WRITE);
                    tx.hdr = SMBCommonHdr::new(SMBHDR_TYPE_HEADER, r.session_id, r.tree_id, 0); // TODO move into new_file_tx
                    if let Some(SMBTransactionTypeData::FILE(ref mut tdf)) = tx.type_data {
                        let file_id: u32 = tx.id as u32;
                        if wr.wr_offset < tdf.file_tracker.tracked {
                            set_event_fileoverlap = true;
                        }

                        if let Some(ev) = smb_queue_limit_event(
                            &tdf.file_tracker,
                            wr.wr_offset,
                            wr.wr_len as u64,
                            false,
                        ) {
                            // tx just created: set the event on it directly.
                            tx.set_event(ev);
                            tx.tx_data.0.updated_ts = true;
                            tx.tx_data.0.updated_tc = true;
                            // Chunk rejected before the file was opened: complete + close the
                            // tx and zero files_opened, else it dangles until teardown.
                            tx.request_done = true;
                            tx.response_done = true;
                            sc_app_layer_parser_trigger_raw_stream_inspection(
                                flow,
                                Direction::ToServer as i32,
                            );
                            sc_app_layer_parser_trigger_raw_stream_inspection(
                                flow,
                                Direction::ToClient as i32,
                            );
                            tx.tx_data.0.files_opened = 0;
                            state.set_skip(Direction::ToServer, nbss_remaining);
                            rejected = true;
                        } else {
                            filetracker_newchunk(
                                &mut tdf.file_tracker,
                                &file_name,
                                wr.data,
                                wr.wr_offset,
                                wr.wr_len,
                                false,
                                &file_id,
                            );
                        }
                    }
                }
            }

            if set_event_fileoverlap {
                state.set_event(SMBEvent::FileOverlap);
            }
            if !rejected {
                state.set_file_left(
                    Direction::ToServer,
                    wr.wr_len,
                    wr.data.len() as u32,
                    file_guid.to_vec(),
                );
            }
        }
        _ => {
            state.set_event(SMBEvent::MalformedData);
        }
    }
}

pub fn smb2_request_record(state: &mut SMBState, flow: *mut Flow, r: &Smb2Record) {
    SCLogDebug!(
        "SMBv2 request record, command {} tree {} session {}",
        &smb2_command_string(r.command),
        r.tree_id,
        r.session_id
    );

    let mut events: Vec<SMBEvent> = Vec::new();

    let have_tx = match r.command {
        SMB2_COMMAND_SET_INFO => {
            SCLogDebug!("SMB2_COMMAND_SET_INFO: {:?}", r);
            let have_si_tx = match parse_smb2_request_setinfo(r.data) {
                Ok((_, rd)) => {
                    SCLogDebug!("SMB2_COMMAND_SET_INFO: {:?}", rd);

                    match rd.data {
                        Smb2SetInfoRequestData::RENAME(ref ren) => {
                            let tx_hdr = SMBCommonHdr::from2(r, SMBHDR_TYPE_GENERICTX);
                            let mut newname = ren.name.to_vec();
                            newname.retain(|&i| i != 0x00);
                            let oldname = match state.guid2name_cache.get(rd.guid) {
                                Some(n) => n.to_vec(),
                                None => b"<unknown>".to_vec(),
                            };
                            let Some(tx) = state.new_rename_tx(rd.guid.to_vec(), oldname, newname)
                            else {
                                return;
                            };
                            tx.hdr = tx_hdr;
                            tx.request_done = true;
                            sc_app_layer_parser_trigger_raw_stream_inspection(
                                flow,
                                Direction::ToServer as i32,
                            );
                            tx.vercmd.set_smb2_cmd(SMB2_COMMAND_SET_INFO);
                            true
                        }
                        Smb2SetInfoRequestData::DISPOSITION(ref dis) => {
                            let tx_hdr = SMBCommonHdr::from2(r, SMBHDR_TYPE_GENERICTX);
                            let fname = match state.guid2name_cache.get(rd.guid) {
                                Some(n) => n.to_vec(),
                                None => {
                                    // try to find latest created file in case of chained commands
                                    let mut guid_key =
                                        SMBCommonHdr::from2_notree(r, SMBHDR_TYPE_FILENAME);
                                    if guid_key.msg_id == 0 {
                                        b"<unknown>".to_vec()
                                    } else {
                                        guid_key.msg_id -= 1;
                                        match state.ssn2vec_cache.get(&guid_key) {
                                            Some(n) => n.to_vec(),
                                            None => b"<unknown>".to_vec(),
                                        }
                                    }
                                }
                            };
                            let Some(tx) = state.new_setfileinfo_tx(
                                fname,
                                rd.guid.to_vec(),
                                rd.class as u16,
                                rd.infolvl as u16,
                                dis.delete,
                            ) else {
                                return;
                            };
                            tx.hdr = tx_hdr;
                            tx.request_done = true;
                            sc_app_layer_parser_trigger_raw_stream_inspection(
                                flow,
                                Direction::ToServer as i32,
                            );
                            tx.vercmd.set_smb2_cmd(SMB2_COMMAND_SET_INFO);
                            true
                        }
                        _ => false,
                    }
                }
                Err(Err::Incomplete(_n)) => {
                    SCLogDebug!("SMB2_COMMAND_SET_INFO: {:?}", _n);
                    events.push(SMBEvent::MalformedData);
                    false
                }
                Err(Err::Error(_e)) | Err(Err::Failure(_e)) => {
                    SCLogDebug!("SMB2_COMMAND_SET_INFO: {:?}", _e);
                    events.push(SMBEvent::MalformedData);
                    false
                }
            };
            have_si_tx
        }
        SMB2_COMMAND_IOCTL => {
            smb2_ioctl_request_record(state, flow, r);
            true
        }
        SMB2_COMMAND_TREE_DISCONNECT => {
            let tree_key = SMBCommonHdr::from2(r, SMBHDR_TYPE_SHARE);
            state.ssn2tree_cache.pop(&tree_key);
            false
        }
        SMB2_COMMAND_NEGOTIATE_PROTOCOL => {
            if let Ok((_, rd)) = parse_smb2_request_negotiate_protocol(r.data) {
                let mut dialects: Vec<Vec<u8>> = Vec::new();
                for d in rd.dialects_vec {
                    SCLogDebug!("dialect {:x} => {}", d, &smb2_dialect_string(d));
                    let dvec = smb2_dialect_string(d).as_bytes().to_vec();
                    dialects.push(dvec);
                }

                if state.get_negotiate_tx(2).is_none() {
                    let Some(tx) = state.new_negotiate_tx(2) else {
                        return;
                    };
                    if let Some(SMBTransactionTypeData::NEGOTIATE(ref mut tdn)) = tx.type_data {
                        tdn.dialects2 = dialects;
                        tdn.client_guid = Some(rd.client_guid.to_vec());
                    }
                    tx.request_done = true;
                    sc_app_layer_parser_trigger_raw_stream_inspection(
                        flow,
                        Direction::ToServer as i32,
                    );
                }
                true
            } else {
                events.push(SMBEvent::MalformedData);
                false
            }
        }
        SMB2_COMMAND_SESSION_SETUP => {
            smb2_session_setup_request(state, flow, r);
            true
        }
        SMB2_COMMAND_TREE_CONNECT => {
            if let Ok((_, tr)) = parse_smb2_request_tree_connect(r.data) {
                let name_key = SMBCommonHdr::from2(r, SMBHDR_TYPE_TREE);
                let mut name_val = tr.share_name.to_vec();
                name_val.retain(|&i| i != 0x00);
                if name_val.len() > 1 {
                    name_val = name_val[1..].to_vec();
                }

                let Some(tx) = state.new_treeconnect_tx(name_key, name_val) else {
                    return;
                };
                tx.request_done = true;
                sc_app_layer_parser_trigger_raw_stream_inspection(flow, Direction::ToServer as i32);
                tx.vercmd.set_smb2_cmd(SMB2_COMMAND_TREE_CONNECT);
                true
            } else {
                events.push(SMBEvent::MalformedData);
                false
            }
        }
        SMB2_COMMAND_READ => {
            if let Ok((_, rd)) = parse_smb2_request_read(r.data) {
                if (state.max_read_size != 0 && rd.rd_len > state.max_read_size)
                    || (unsafe { SMB_CFG_MAX_READ_SIZE != 0 && SMB_CFG_MAX_READ_SIZE < rd.rd_len })
                {
                    events.push(SMBEvent::ReadRequestTooLarge);
                } else {
                    SCLogDebug!(
                        "SMBv2 READ: GUID {:?} requesting {} bytes at offset {}",
                        rd.guid,
                        rd.rd_len,
                        rd.rd_offset
                    );

                    // store read guid,offset in map
                    let guid_key = SMBCommonHdr::from2_notree(r, SMBHDR_TYPE_OFFSET);
                    let guidoff = SMBFileGUIDOffset::new(rd.guid.to_vec(), rd.rd_offset);
                    state.read_offset_cache.put(guid_key, guidoff);
                }
            } else {
                events.push(SMBEvent::MalformedData);
            }
            false
        }
        SMB2_COMMAND_CREATE => {
            if let Ok((_, cr)) = parse_smb2_request_create(r.data) {
                let del = cr.create_options & 0x0000_1000 != 0;
                let dir = cr.create_options & 0x0000_0001 != 0;
                SCLogDebug!("create_options {:08x}", cr.create_options);

                let name_key = SMBCommonHdr::from2_notree(r, SMBHDR_TYPE_FILENAME);
                state.ssn2vec_cache.put(name_key, cr.data.to_vec());

                let tx_hdr = SMBCommonHdr::from2(r, SMBHDR_TYPE_GENERICTX);
                let Some(tx) = state.new_create_tx(cr.data, cr.disposition, del, dir, tx_hdr)
                else {
                    return;
                };
                tx.vercmd.set_smb2_cmd(r.command);
                sc_app_layer_parser_trigger_raw_stream_inspection(flow, Direction::ToServer as i32);
                SCLogDebug!("TS CREATE TX {} created", tx.id);
                true
            } else {
                events.push(SMBEvent::MalformedData);
                false
            }
        }
        SMB2_COMMAND_WRITE => {
            smb2_write_request_record(state, flow, r, 0);
            true // write handling creates both file tx and generic tx
        }
        SMB2_COMMAND_CLOSE => {
            if let Ok((_, cd)) = parse_smb2_request_close(r.data) {
                let _name = state.guid2name_cache.pop(cd.guid);

                let found_ts =
                    if let Some(tx) = state.get_file_tx_by_fuid(cd.guid, Direction::ToServer) {
                        if !tx.request_done {
                            if let Some(SMBTransactionTypeData::FILE(ref mut tdf)) = tx.type_data {
                                filetracker_close(&mut tdf.file_tracker);
                            }
                        }
                        tx.request_done = true;
                        sc_app_layer_parser_trigger_raw_stream_inspection(
                            flow,
                            Direction::ToServer as i32,
                        );
                        tx.response_done = true;
                        sc_app_layer_parser_trigger_raw_stream_inspection(
                            flow,
                            Direction::ToClient as i32,
                        );
                        tx.set_status(SMB_NTSTATUS_SUCCESS, false);
                        true
                    } else {
                        false
                    };
                let found_tc =
                    if let Some(tx) = state.get_file_tx_by_fuid(cd.guid, Direction::ToClient) {
                        if !tx.request_done {
                            if let Some(SMBTransactionTypeData::FILE(ref mut tdf)) = tx.type_data {
                                filetracker_close(&mut tdf.file_tracker);
                            }
                        }
                        tx.request_done = true;
                        sc_app_layer_parser_trigger_raw_stream_inspection(
                            flow,
                            Direction::ToServer as i32,
                        );
                        tx.response_done = true;
                        sc_app_layer_parser_trigger_raw_stream_inspection(
                            flow,
                            Direction::ToClient as i32,
                        );
                        tx.set_status(SMB_NTSTATUS_SUCCESS, false);
                        true
                    } else {
                        false
                    };
                if !found_ts && !found_tc {
                    SCLogDebug!("SMBv2: CLOSE(TS): no TX at GUID {:?}", cd.guid);
                }
            } else {
                events.push(SMBEvent::MalformedData);
            }
            false
        }
        _ => false,
    };
    /* if we don't have a tx, create it here (maybe) */
    if !have_tx && smb2_create_new_tx(r.command) {
        let tx_key = SMBCommonHdr::from2(r, SMBHDR_TYPE_GENERICTX);
        let Some(tx) = state.new_generic_tx(2, r.command, tx_key) else {
            return;
        };
        sc_app_layer_parser_trigger_raw_stream_inspection(flow, Direction::ToServer as i32);
        SCLogDebug!(
            "TS TX {} command {} created with session_id {} tree_id {} message_id {}",
            tx.id,
            r.command,
            r.session_id,
            r.tree_id,
            r.message_id
        );
        tx.set_events(events);
    }
}

pub fn smb2_response_record(state: &mut SMBState, flow: *mut Flow, r: &Smb2Record) {
    SCLogDebug!(
        "SMBv2 response record, command {} status {} tree {} session {} message {}",
        &smb2_command_string(r.command),
        r.nt_status,
        r.tree_id,
        r.session_id,
        r.message_id
    );

    let mut events: Vec<SMBEvent> = Vec::new();

    let have_tx = match r.command {
        SMB2_COMMAND_IOCTL => {
            smb2_ioctl_response_record(state, flow, r);
            true
        }
        SMB2_COMMAND_SESSION_SETUP => {
            smb2_session_setup_response(state, flow, r);
            true
        }
        SMB2_COMMAND_WRITE => {
            if r.nt_status == SMB_NTSTATUS_SUCCESS {
                if let Ok((_, _wr)) = parse_smb2_response_write(r.data) {
                    SCLogDebug!("SMBv2: Write response => {:?}", _wr);

                    /* search key-guid map */
                    let guid_key =
                        SMBCommonHdr::new(SMBHDR_TYPE_GUID, r.session_id, r.tree_id, r.message_id);
                    let _guid_vec = state.ssn2vec_cache.pop(&guid_key).unwrap_or_default();
                    SCLogDebug!("SMBv2 write response for GUID {:?}", _guid_vec);
                } else {
                    events.push(SMBEvent::MalformedData);
                }
            }
            false // the request may have created a generic tx, so handle that here
        }
        SMB2_COMMAND_READ => {
            if r.nt_status == SMB_NTSTATUS_SUCCESS || r.nt_status == SMB_NTSTATUS_BUFFER_OVERFLOW {
                smb2_read_response_record(state, flow, r, 0);
            } else if r.nt_status == SMB_NTSTATUS_END_OF_FILE {
                SCLogDebug!("SMBv2: read response => EOF");

                let guid_key = SMBCommonHdr::from2_notree(r, SMBHDR_TYPE_OFFSET);
                let file_guid = if let Some(o) = state.read_offset_cache.pop(&guid_key) {
                    o.guid
                } else {
                    SCLogDebug!("SMBv2 READ response: reply to unknown request");
                    Vec::new()
                };
                if let Some(tx) = state.get_file_tx_by_fuid(&file_guid, Direction::ToClient) {
                    if !tx.request_done {
                        if let Some(SMBTransactionTypeData::FILE(ref mut tdf)) = tx.type_data {
                            filetracker_close(&mut tdf.file_tracker);
                        }
                    }
                    tx.set_status(r.nt_status, false);
                    tx.request_done = true;
                    sc_app_layer_parser_trigger_raw_stream_inspection(
                        flow,
                        Direction::ToServer as i32,
                    );
                }
            } else {
                SCLogDebug!("SMBv2 READ: status {}", r.nt_status);
            }
            false
        }
        SMB2_COMMAND_CREATE => {
            if r.nt_status == SMB_NTSTATUS_SUCCESS {
                if let Ok((_, cr)) = parse_smb2_response_create(r.data) {
                    SCLogDebug!("SMBv2: Create response => {:?}", cr);

                    let guid_key = SMBCommonHdr::from2_notree(r, SMBHDR_TYPE_FILENAME);
                    if let Some(mut p) = state.ssn2vec_cache.pop(&guid_key) {
                        p.retain(|&i| i != 0x00);
                        _ = state.guid2name_cache.put(cr.guid.to_vec(), p);
                    } else {
                        SCLogDebug!("SMBv2 response: GUID NOT FOUND");
                    }

                    let tx_hdr = SMBCommonHdr::from2(r, SMBHDR_TYPE_GENERICTX);
                    if let Some(tx) = state.get_generic_tx(2, r.command, &tx_hdr) {
                        SCLogDebug!(
                            "tx {} with {}/{} marked as done",
                            tx.id,
                            r.command,
                            &smb2_command_string(r.command)
                        );
                        tx.set_status(r.nt_status, false);
                        tx.response_done = true;
                        sc_app_layer_parser_trigger_raw_stream_inspection(
                            flow,
                            Direction::ToClient as i32,
                        );

                        if let Some(SMBTransactionTypeData::CREATE(ref mut tdn)) = tx.type_data {
                            tdn.create_ts = cr.create_ts.as_unix();
                            tdn.last_access_ts = cr.last_access_ts.as_unix();
                            tdn.last_write_ts = cr.last_write_ts.as_unix();
                            tdn.last_change_ts = cr.last_change_ts.as_unix();
                            tdn.size = cr.size;
                            tdn.guid = cr.guid.to_vec();
                        }
                    }
                } else {
                    events.push(SMBEvent::MalformedData);
                }
                true
            } else {
                false
            }
        }
        SMB2_COMMAND_TREE_DISCONNECT => {
            // normally removed when processing request,
            // but in case we missed that try again here
            let tree_key = SMBCommonHdr::from2(r, SMBHDR_TYPE_SHARE);
            state.ssn2tree_cache.pop(&tree_key);
            false
        }
        SMB2_COMMAND_TREE_CONNECT => {
            if r.nt_status == SMB_NTSTATUS_SUCCESS {
                if let Ok((_, tr)) = parse_smb2_response_tree_connect(r.data) {
                    let name_key = SMBCommonHdr::from2(r, SMBHDR_TYPE_TREE);
                    let mut share_name = Vec::new();
                    let is_pipe = tr.share_type == 2;
                    let found = match state.get_treeconnect_tx(name_key) {
                        Some(tx) => {
                            if let Some(SMBTransactionTypeData::TREECONNECT(ref mut tdn)) =
                                tx.type_data
                            {
                                tdn.share_type = tr.share_type;
                                tdn.is_pipe = is_pipe;
                                tdn.tree_id = r.tree_id;
                                share_name = tdn.share_name.to_vec();
                            }
                            // update hdr now that we have a tree_id
                            tx.hdr = SMBCommonHdr::from2(r, SMBHDR_TYPE_HEADER);
                            tx.response_done = true;
                            sc_app_layer_parser_trigger_raw_stream_inspection(
                                flow,
                                Direction::ToClient as i32,
                            );
                            tx.set_status(r.nt_status, false);
                            true
                        }
                        None => false,
                    };
                    if found {
                        let tree = SMBTree::new(share_name.to_vec(), is_pipe);
                        let tree_key = SMBCommonHdr::from2(r, SMBHDR_TYPE_SHARE);
                        state.ssn2tree_cache.put(tree_key, tree);
                    }
                    true
                } else {
                    events.push(SMBEvent::MalformedData);
                    false
                }
            } else {
                let name_key = SMBCommonHdr::from2(r, SMBHDR_TYPE_TREE);
                if let Some(tx) = state.get_treeconnect_tx(name_key) {
                    tx.response_done = true;
                    sc_app_layer_parser_trigger_raw_stream_inspection(
                        flow,
                        Direction::ToClient as i32,
                    );
                    tx.set_status(r.nt_status, false);
                    true
                } else {
                    false
                }
            }
        }
        SMB2_COMMAND_NEGOTIATE_PROTOCOL => {
            let res = if r.nt_status == SMB_NTSTATUS_SUCCESS {
                parse_smb2_response_negotiate_protocol(r.data)
            } else {
                parse_smb2_response_negotiate_protocol_error(r.data)
            };
            if let Ok((_, rd)) = res {
                SCLogDebug!("SERVER dialect => {}", &smb2_dialect_string(rd.dialect));

                let smb_cfg_max_read_size = unsafe { SMB_CFG_MAX_READ_SIZE };
                if smb_cfg_max_read_size != 0 && rd.max_read_size > smb_cfg_max_read_size {
                    state.set_event(SMBEvent::NegotiateMaxReadSizeTooLarge);
                }
                let smb_cfg_max_write_size = unsafe { SMB_CFG_MAX_WRITE_SIZE };
                if smb_cfg_max_write_size != 0 && rd.max_write_size > smb_cfg_max_write_size {
                    state.set_event(SMBEvent::NegotiateMaxWriteSizeTooLarge);
                }

                state.dialect = rd.dialect;
                state.max_read_size = rd.max_read_size;
                state.max_write_size = rd.max_write_size;

                let found2 = match state.get_negotiate_tx(2) {
                    Some(tx) => {
                        if let Some(SMBTransactionTypeData::NEGOTIATE(ref mut tdn)) = tx.type_data {
                            tdn.server_guid = rd.server_guid.to_vec();
                        }
                        tx.set_status(r.nt_status, false);
                        tx.response_done = true;
                        sc_app_layer_parser_trigger_raw_stream_inspection(
                            flow,
                            Direction::ToClient as i32,
                        );
                        true
                    }
                    None => false,
                };
                // SMB2 response to SMB1 request?
                let found1 = !found2
                    && match state.get_negotiate_tx(1) {
                        Some(tx) => {
                            if let Some(SMBTransactionTypeData::NEGOTIATE(ref mut tdn)) =
                                tx.type_data
                            {
                                tdn.server_guid = rd.server_guid.to_vec();
                            }
                            tx.set_status(r.nt_status, false);
                            tx.response_done = true;
                            sc_app_layer_parser_trigger_raw_stream_inspection(
                                flow,
                                Direction::ToClient as i32,
                            );
                            true
                        }
                        None => false,
                    };
                found1 || found2
            } else {
                events.push(SMBEvent::MalformedData);
                false
            }
        }
        _ => {
            SCLogDebug!("default case: no TX");
            false
        }
    };
    if !have_tx {
        let tx_hdr = SMBCommonHdr::from2(r, SMBHDR_TYPE_GENERICTX);
        SCLogDebug!(
            "looking for TX {} with session_id {} tree_id {} message_id {}",
            &smb2_command_string(r.command),
            r.session_id,
            r.tree_id,
            r.message_id
        );
        let _found = match state.get_generic_tx(2, r.command, &tx_hdr) {
            Some(tx) => {
                SCLogDebug!(
                    "tx {} with {}/{} marked as done",
                    tx.id,
                    r.command,
                    &smb2_command_string(r.command)
                );
                if r.nt_status != SMB_NTSTATUS_PENDING {
                    tx.response_done = true;
                    sc_app_layer_parser_trigger_raw_stream_inspection(
                        flow,
                        Direction::ToClient as i32,
                    );
                }
                tx.set_status(r.nt_status, false);
                tx.set_events(events);
                true
            }
            _ => {
                SCLogDebug!("no tx found for {:?}", r);
                false
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // link stub: the C file-flags helper has no Rust definition; the tests
    // never rely on its value
    #[no_mangle]
    pub extern "C" fn SCFileFlowFlagsToFlags(_f: u16, _d: u8) -> u16 {
        0
    }

    // the FFI file ops are no-ops under cfg(test), so a default context is
    // safe (the filetracker needs it set to track chunks)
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

    // SMB2 write body (parse_smb2_request_write layout): skip4, len, offset,
    // guid, channel, remaining, write_flags, skip4, data.
    use crate::core::{StreamingBufferConfig, SuricataFileContext};

    fn write_body(offset: u64, guid: &[u8], data: &[u8], declared: u32) -> Vec<u8> {
        let mut b = vec![0u8; 4];
        b.extend(declared.to_le_bytes());
        b.extend(offset.to_le_bytes());
        b.extend(guid);
        b.extend([0u8; 16]); // channel + remaining + write_flags + skip
        b.extend(data);
        b
    }

    fn write_rec(data: &[u8], mid: u64) -> Smb2Record<'_> {
        Smb2Record {
            direction: 0,
            header_len: 64,
            nt_status: 0,
            command: SMB2_COMMAND_WRITE,
            message_id: mid,
            tree_id: 1,
            async_id: 0,
            session_id: 1,
            data,
        }
    }

    // A queue-limit-rejected record must not arm the trailing file-data
    // promise: its remainder is consumed by the skip, so the promise would
    // otherwise claim the following record's bytes.
    #[test]
    fn test_smb2_write_rejected_partial_arms_no_promise() {
        let _lock = crate::smb::files::SMB_CFG_TEST_LOCK.lock().unwrap();
        // restores the cfg statics this test mutates; leaking them made later
        // write-queue-dependent tests order-dependent
        struct CfgGuard;
        impl Drop for CfgGuard {
            fn drop(&mut self) {
                unsafe {
                    SURICATA_SMB_FILE_CONFIG = None;
                }
                unsafe {
                    SMB_CFG_MAX_WRITE_QUEUE_CNT = 64;
                }
                unsafe {
                    SMB_CFG_MAX_WRITE_QUEUE_SIZE = 67108864;
                }
            }
        }
        let _cfg_guard = CfgGuard;
        unsafe {
            SURICATA_SMB_FILE_CONFIG = Some(&TEST_FC);
        }
        let mut state = SMBState::new();
        let guid: Vec<u8> = [0xAAu8, 0xBB, 0xCC, 0xDD]
            .into_iter()
            .chain(std::iter::repeat_n(0, 12))
            .collect();
        // w1 (200 declared, 100 carried, nbss 0): rejected by the NBSS guard
        // (200 - 100 > 0) before the tracker is fed, so it queues nothing.
        let d1: Vec<u8> = vec![b'A'; 100];
        let b1 = write_body(0, &guid, &d1, 200);
        smb2_write_request_record(&mut state, std::ptr::null_mut(), &write_rec(&b1, 1), 0);
        // w2 (100 declared, 100 carried at offset 300): creates the file tx
        // and queues one OOO chunk (inflight count 1).
        let d2: Vec<u8> = vec![b'B'; 100];
        let b2 = write_body(300, &guid, &d2, 100);
        smb2_write_request_record(&mut state, std::ptr::null_mut(), &write_rec(&b2, 2), 0);
        // w3 (700 declared, 444 carried, 256 nbss, OOO at 600): a new OOO
        // entry would make the inflight count 1 + 1 > 1, so the queue count
        // limit rejects it on the partial path.
        unsafe {
            SMB_CFG_MAX_WRITE_QUEUE_CNT = 1;
        }
        unsafe {
            SMB_CFG_MAX_WRITE_QUEUE_SIZE = 0;
        }
        let d3: Vec<u8> = vec![b'X'; 444];
        let b3 = write_body(600, &guid, &d3, 700);
        // sentinel: a regressed guard would overwrite it with the armed 256
        state.file_ts_left = 0x1234;
        smb2_write_request_record(&mut state, std::ptr::null_mut(), &write_rec(&b3, 3), 256);
        assert_eq!(
            state.file_ts_left, 0x1234,
            "rejected record must not arm the file-data promise"
        );
    }
}
