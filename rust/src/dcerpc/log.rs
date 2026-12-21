/* Copyright (C) 2020-2026 Open Information Security Foundation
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
use crate::dcerpc::dcerpc::*;
use crate::dcerpc::dcerpc_udp::*;
use crate::dcerpc::load_interfaces::DCERPC_INTERFACE_MAP;
use crate::jsonbuilder::{JsonBuilder, JsonError};
use uuid::Uuid;

/// A reply implies a request, so a missing request was lost rather than absent.
fn is_reply(cmd: u8) -> bool {
    matches!(
        cmd,
        DCERPC_TYPE_RESPONSE
            | DCERPC_TYPE_BINDACK
            | DCERPC_TYPE_ALTER_CONTEXT_RESP
            | DCERPC_TYPE_FAULT
            | DCERPC_TYPE_BINDNAK
    )
}

fn log_dcerpc_header_tcp(
    jsb: &mut JsonBuilder, state: &DCERPCState, tx: &DCERPCTransaction,
) -> Result<(), JsonError> {
    if tx.req_seen() && !tx.req_lost {
        jsb.set_string("request", &dcerpc_type_string(tx.req_cmd()))?;
        match tx.req_cmd() {
            DCERPC_TYPE_REQUEST => {
                jsb.open_object("req")?;
                jsb.set_uint("opnum", tx.opnum as u64)?;
                jsb.set_uint("frag_cnt", tx.frag_cnt_ts as u64)?;
                jsb.set_uint("stub_data_size", tx.stub_data_buffer_ts.len() as u64)?;
                jsb.close()?;

                let mut found = false;
                let mark = jsb.get_mark();
                jsb.open_array("interfaces")?;
                for uuid in &state.interface_uuids {
                    if tx.ctxid == uuid.ctxid {
                        found = true;
                        jsb.start_object()?;
                        let ifuuid = Uuid::from_slice(uuid.uuid.as_slice()).unwrap();
                        let ifstr = ifuuid.as_hyphenated().to_string();
                        jsb.set_string("uuid", &ifstr)?;
                        let vstr = format!("{}.{}", uuid.version, uuid.versionminor);
                        jsb.set_string("version", &vstr)?;
                        if uuid.acked {
                            jsb.set_uint("ack_result", uuid.result as u64)?;
                        }
                        if let Some(iface) = DCERPC_INTERFACE_MAP.get(&ifuuid) {
                            jsb.set_string("service", &iface.service)?;
                            if let Some(pname) = iface.opcodes.get(&tx.opnum) {
                                jsb.set_string("procedure", pname)?;
                            }
                        }
                        jsb.close()?;
                    }
                }
                if !found {
                    jsb.restore_mark(&mark)?;
                } else {
                    jsb.close()?;
                }
            }
            DCERPC_TYPE_BIND => {
                let mut found = false;
                let mark = jsb.get_mark();
                jsb.open_array("interfaces")?;
                for uuid in &state.interface_uuids {
                    if tx.call_id() == uuid.call_id {
                        found = true;
                        jsb.start_object()?;
                        let ifuuid = Uuid::from_slice(uuid.uuid.as_slice()).unwrap();
                        let ifstr = ifuuid.as_hyphenated().to_string();
                        jsb.set_string("uuid", &ifstr)?;
                        let vstr = format!("{}.{}", uuid.version, uuid.versionminor);
                        jsb.set_string("version", &vstr)?;
                        if uuid.acked {
                            jsb.set_uint("ack_result", uuid.result as u64)?;
                        }
                        if let Some(iface) = DCERPC_INTERFACE_MAP.get(&ifuuid) {
                            jsb.set_string("service", &iface.service)?;
                        }
                        jsb.close()?;
                    }
                }
                if !found {
                    jsb.restore_mark(&mark)?;
                } else {
                    jsb.close()?;
                }
            }
            _ => {}
        }
    } else if tx.req_lost || is_reply(tx.resp_cmd()) {
        jsb.set_string("request", "REQUEST_LOST")?;
    }

    if tx.resp_seen() && !tx.resp_lost {
        jsb.set_string("response", &dcerpc_type_string(tx.resp_cmd()))?;
        #[allow(clippy::single_match)]
        match tx.resp_cmd() {
            DCERPC_TYPE_RESPONSE => {
                jsb.open_object("res")?;
                jsb.set_uint("frag_cnt", tx.frag_cnt_tc as u64)?;
                jsb.set_uint("stub_data_size", tx.stub_data_buffer_tc.len() as u64)?;
                jsb.close()?;
            }
            _ => {} // replicating behavior from smb
        }
    } else if tx.resp_lost || get_resp_type_for_req(tx.req_cmd()) != DCERPC_TYPE_UNKNOWN {
        jsb.set_string("response", "UNREPLIED")?;
    }

    jsb.set_uint("call_id", tx.call_id() as u64)?;
    let vstr = format!("5.{}", tx.min_version());
    jsb.set_string("rpc_version", &vstr)?;

    return Ok(());
}

fn log_dcerpc_header_udp(
    jsb: &mut JsonBuilder, _state: &DCERPCUDPState, tx: &DCERPCTransaction,
) -> Result<(), JsonError> {
    if tx.req_seen() && !tx.req_lost {
        jsb.set_string("request", &dcerpc_type_string(tx.req_cmd()))?;
        #[allow(clippy::single_match)]
        match tx.req_cmd() {
            DCERPC_TYPE_REQUEST => {
                jsb.open_object("req")?;
                jsb.set_uint("opnum", tx.opnum as u64)?;
                jsb.set_uint("frag_cnt", tx.frag_cnt_ts as u64)?;
                jsb.set_uint("stub_data_size", tx.stub_data_buffer_ts.len() as u64)?;
                jsb.close()?;
            }
            _ => {}
        }
    } else if tx.req_lost || is_reply(tx.resp_cmd()) {
        jsb.set_string("request", "REQUEST_LOST")?;
    }

    if tx.resp_seen() && !tx.resp_lost {
        jsb.set_string("response", &dcerpc_type_string(tx.resp_cmd()))?;
        #[allow(clippy::single_match)]
        match tx.resp_cmd() {
            DCERPC_TYPE_RESPONSE => {
                jsb.open_object("res")?;
                jsb.set_uint("frag_cnt", tx.frag_cnt_tc as u64)?;
                jsb.set_uint("stub_data_size", tx.stub_data_buffer_tc.len() as u64)?;
                jsb.close()?;
            }
            _ => {} // replicating behavior from smb
        }
    } else if tx.resp_lost || get_resp_type_for_req(tx.req_cmd()) != DCERPC_TYPE_UNKNOWN {
        jsb.set_string("response", "UNREPLIED")?;
    }
    let activityuuid = tx.activityuuid().ok_or(JsonError::InvalidState)?;
    let activityuuid = Uuid::from_slice(&activityuuid).map_err(|_| JsonError::InvalidState)?;
    jsb.set_string("activityuuid", &activityuuid.as_hyphenated().to_string())?;
    jsb.set_uint("seqnum", tx.seqnum() as u64)?;
    jsb.set_string("rpc_version", "4.0")?;
    return Ok(());
}

#[no_mangle]
pub extern "C" fn SCDcerpcLogJsonRecordTcp(
    state: &DCERPCState, tx: &DCERPCTransaction, jsb: &mut JsonBuilder,
) -> bool {
    log_dcerpc_header_tcp(jsb, state, tx).is_ok()
}

#[no_mangle]
pub extern "C" fn SCDcerpcLogJsonRecordUdp(
    state: &DCERPCUDPState, tx: &DCERPCTransaction, jsb: &mut JsonBuilder,
) -> bool {
    log_dcerpc_header_udp(jsb, state, tx).is_ok()
}
