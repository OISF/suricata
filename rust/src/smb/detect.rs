/* Copyright (C) 2017-2023 Open Information Security Foundation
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

use super::smb::ALPROTO_SMB;
use crate::core::{STREAM_TOCLIENT, STREAM_TOSERVER};
use crate::dcerpc::dcerpc::DCERPC_TYPE_REQUEST;
use crate::dcerpc::detect::{DCEIfaceData, DCEOpnumData, DETECT_DCE_OPNUM_RANGE_UNINITIALIZED};
use crate::detect::uint::{detect_match_uint, detect_uint_match_at_index, DetectUintArrayData};
use crate::detect::{helper_keyword_register_sticky_buffer, SigTableElmtStickyBuffer};
use crate::direction::Direction;
use crate::smb::smb::*;
use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_uint, c_void};
use std::ptr;
use suricata_sys::sys::{
    DetectEngineCtx, DetectEngineThreadCtx, Flow, SCDetectBufferSetActiveList,
    SCDetectGetLastSMFromLists, SCDetectHelperBufferMpmRegister,
    SCDetectHelperBufferProgressRegister, SCDetectHelperKeywordAliasRegister,
    SCDetectHelperKeywordRegister, SCDetectSignatureSetAppProto, SCSigMatchAppendSMToList,
    SCSigTableAppLiteElmt, SigMatchCtx, Signature,
};

unsafe extern "C" fn smb_tx_get_share(
    tx: *const c_void, _flags: u8, buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, SMBTransaction);
    if let Some(SMBTransactionTypeData::TREECONNECT(ref x)) = tx.type_data {
        SCLogDebug!("is_pipe {}", x.is_pipe);
        if !x.is_pipe {
            *buffer = x.share_name.as_ptr();
            *buffer_len = x.share_name.len() as u32;
            return true;
        }
    }

    *buffer = ptr::null();
    *buffer_len = 0;
    return false;
}

unsafe extern "C" fn smb_tx_get_named_pipe(
    tx: *const c_void, _flags: u8, buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, SMBTransaction);
    if let Some(SMBTransactionTypeData::TREECONNECT(ref x)) = tx.type_data {
        SCLogDebug!("is_pipe {}", x.is_pipe);
        if x.is_pipe {
            *buffer = x.share_name.as_ptr();
            *buffer_len = x.share_name.len() as u32;
            return true;
        }
    }

    *buffer = ptr::null();
    *buffer_len = 0;
    return false;
}

pub(crate) unsafe extern "C" fn smb_tx_get_stub_data(
    tx: *const c_void, direction: u8, buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, SMBTransaction);
    if let Some(SMBTransactionTypeData::DCERPC(ref x)) = tx.type_data {
        let vref = if direction == Direction::ToServer as u8 {
            &x.stub_data_ts
        } else {
            &x.stub_data_tc
        };
        if !vref.is_empty() {
            *buffer = vref.as_ptr();
            *buffer_len = vref.len() as u32;
            return true;
        }
    }

    *buffer = ptr::null();
    *buffer_len = 0;
    return false;
}

pub(crate) unsafe extern "C" fn smb_tx_match_dce_opnum(
    tx: *mut c_void, ctx: *const SigMatchCtx,
) -> u8 {
    let tx = cast_pointer!(tx, SMBTransaction);
    let dce_data = cast_pointer!(ctx, DCEOpnumData);

    SCLogDebug!("smb_tx_match_dce_opnum: start");
    if let Some(SMBTransactionTypeData::DCERPC(ref x)) = tx.type_data {
        if x.req_cmd == DCERPC_TYPE_REQUEST {
            match dce_data {
                DCEOpnumData::Num(ref num_data) => {
                    if detect_match_uint(num_data, x.opnum) {
                        return 1;
                    }
                }
                DCEOpnumData::Ranges(ref ranges_data) => {
                    for range in ranges_data.data.iter() {
                        if range.range2 == DETECT_DCE_OPNUM_RANGE_UNINITIALIZED {
                            if range.range1 == x.opnum as u32 {
                                return 1;
                            }
                        } else if range.range1 <= x.opnum as u32 && range.range2 >= x.opnum as u32 {
                            return 1;
                        }
                    }
                }
            }
        }
    }

    return 0;
}

pub(crate) unsafe extern "C" fn smb_tx_match_dce_flags(
    tx: *mut c_void, ctx: *const SigMatchCtx, flags: u8,
) -> c_int {
    let tx = cast_pointer!(tx, SMBTransaction);
    let ctx = cast_pointer!(ctx, DetectUintArrayData<u16>);

    if let Some(SMBTransactionTypeData::DCERPC(ref x)) = tx.type_data {
        let (frag_flags, done) = if flags & STREAM_TOSERVER != 0 {
            (&x.req_flags, tx.request_done)
        } else {
            (&x.resp_flags, tx.response_done)
        };
        return detect_uint_match_at_index::<u16, u16>(frag_flags, ctx, |v| Some(*v), done);
    }

    return 0;
}

/* mimic logic that is/was in the C code:
 * - match on REQUEST (so not on BIND/BINDACK (probably for mixing with
 *                     dce_opnum and dce_stub_data)
 * - only match on approved ifaces (so ack_result == 0) */
pub(crate) unsafe fn smb_tx_match_dce_iface(
    state: *mut c_void, tx: *mut c_void, dce_data: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, SMBTransaction);
    let state = cast_pointer!(state, SMBState);
    let dce_data = cast_pointer!(dce_data, DCEIfaceData);

    let if_uuid = dce_data.if_uuid.as_slice();
    let is_dcerpc_request = match tx.type_data {
        Some(SMBTransactionTypeData::DCERPC(ref x)) => x.req_cmd == DCERPC_TYPE_REQUEST,
        _ => false,
    };
    if !is_dcerpc_request {
        return 0;
    }
    let ifaces = match state.dcerpc_ifaces {
        Some(ref x) => x,
        _ => {
            return 0;
        }
    };

    SCLogDebug!("looking for UUID {:?}", if_uuid);

    for i in ifaces {
        SCLogDebug!(
            "stored UUID {:?} acked {} ack_result {}",
            i,
            i.acked,
            i.ack_result
        );

        if i.acked && i.ack_result == 0 && i.uuid == if_uuid {
            if let Some(x) = &dce_data.du16 {
                if detect_match_uint(x, i.ver) {
                    return 1;
                }
            } else {
                return 1;
            }
        }
    }
    return 0;
}

unsafe extern "C" fn smb_tx_get_ntlmssp_user(
    tx: *const c_void, _flags: u8, buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, SMBTransaction);
    if let Some(SMBTransactionTypeData::SESSIONSETUP(ref x)) = tx.type_data {
        if let Some(ref ntlmssp) = x.ntlmssp {
            *buffer = ntlmssp.user.as_ptr();
            *buffer_len = ntlmssp.user.len() as u32;
            return true;
        }
    }

    *buffer = ptr::null();
    *buffer_len = 0;
    return false;
}

unsafe extern "C" fn smb_tx_get_ntlmssp_domain(
    tx: *const c_void, _flags: u8, buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, SMBTransaction);
    if let Some(SMBTransactionTypeData::SESSIONSETUP(ref x)) = tx.type_data {
        if let Some(ref ntlmssp) = x.ntlmssp {
            *buffer = ntlmssp.domain.as_ptr();
            *buffer_len = ntlmssp.domain.len() as u32;
            return true;
        }
    }

    *buffer = ptr::null();
    *buffer_len = 0;
    return false;
}

unsafe extern "C" fn smb_version_parse(carg: *const c_char) -> *mut c_void {
    if carg.is_null() {
        return std::ptr::null_mut();
    }

    if let Ok(arg) = CStr::from_ptr(carg).to_str() {
        if let Ok(detect) = parse_version_data(arg) {
            return Box::into_raw(Box::new(detect)) as *mut _;
        }
    }

    return std::ptr::null_mut();
}

fn parse_version_data(arg: &str) -> Result<u8, ()> {
    let arg = arg.trim();
    let version: u8 = arg.parse().map_err(|_| ())?;

    SCLogDebug!("smb_version: sig parse arg: {} version: {}", arg, version);

    if version != 1 && version != 2 {
        return Err(());
    }

    return Ok(version);
}

unsafe extern "C" fn smb_version_free(_de_ctx: *mut DetectEngineCtx, ptr: *mut c_void) {
    std::mem::drop(Box::from_raw(ptr as *mut u8));
}

unsafe extern "C" fn smb_ntlmssp_user_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const std::os::raw::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_SMB) != 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de, s, G_SMB_NTLMSSP_USER_BUFFER_ID) < 0 {
        return -1;
    }
    return 0;
}

unsafe extern "C" fn smb_ntlmssp_domain_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const std::os::raw::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_SMB) != 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de, s, G_SMB_NTLMSSP_DOMAIN_BUFFER_ID) < 0 {
        return -1;
    }
    return 0;
}

unsafe extern "C" fn smb_share_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const std::os::raw::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_SMB) != 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de, s, G_SMB_SHARE_BUFFER_ID) < 0 {
        return -1;
    }
    return 0;
}

unsafe extern "C" fn smb_named_pipe_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const std::os::raw::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_SMB) != 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de, s, G_SMB_NAMED_PIPE_BUFFER_ID) < 0 {
        return -1;
    }
    return 0;
}

unsafe extern "C" fn smb_version_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const std::os::raw::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_SMB) != 0 {
        return -1;
    }

    if !SCDetectGetLastSMFromLists(s, G_SMB_VERSION_KW_ID as c_uint, -1).is_null() {
        SCLogError!(
            "Can't use 2 or more smb.version declarations in the same sig. Invalidating signature."
        );
        return -1;
    }

    let dod = smb_version_parse(raw);
    if dod.is_null() {
        return -1;
    }

    if SCSigMatchAppendSMToList(
        de,
        s,
        G_SMB_VERSION_KW_ID,
        dod as *mut SigMatchCtx,
        G_SMB_VERSION_BUFFER_ID,
    )
    .is_null()
    {
        smb_version_free(std::ptr::null_mut(), dod);
        return -1;
    }

    return 0;
}

unsafe extern "C" fn smb_version_match(
    _det_ctx: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _s: *const Signature, m: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, SMBTransaction);
    let version_data = m as *const u8;

    let version = tx.vercmd.get_version();
    SCLogDebug!("smb_version: version returned: {}", version);
    if version == *version_data {
        return 1;
    }

    return 0;
}

static mut G_SMB_NTLMSSP_USER_BUFFER_ID: c_int = 0;
static mut G_SMB_NTLMSSP_DOMAIN_BUFFER_ID: c_int = 0;
static mut G_SMB_SHARE_BUFFER_ID: c_int = 0;
static mut G_SMB_NAMED_PIPE_BUFFER_ID: c_int = 0;
static mut G_SMB_VERSION_KW_ID: u16 = 0;
static mut G_SMB_VERSION_BUFFER_ID: c_int = 0;

#[no_mangle]
pub unsafe extern "C" fn SCDetectSmbRegister() {
    let kw_user = SigTableElmtStickyBuffer {
        name: String::from("smb.ntlmssp_user"),
        desc: String::from("sticky buffer to match on SMB ntlmssp user in session setup"),
        url: String::from("/rules/smb-keywords.html#smb-ntlmssp-user"),
        setup: smb_ntlmssp_user_setup,
    };
    helper_keyword_register_sticky_buffer(&kw_user);
    G_SMB_NTLMSSP_USER_BUFFER_ID = SCDetectHelperBufferMpmRegister(
        b"smb_ntlmssp_user\0".as_ptr() as *const libc::c_char,
        b"smb ntlmssp user\0".as_ptr() as *const libc::c_char,
        ALPROTO_SMB,
        STREAM_TOSERVER,
        Some(smb_tx_get_ntlmssp_user),
    );

    let kw_domain = SigTableElmtStickyBuffer {
        name: String::from("smb.ntlmssp_domain"),
        desc: String::from("sticky buffer to match on SMB ntlmssp domain in session setup"),
        url: String::from("/rules/smb-keywords.html#smb-ntlmssp-domain"),
        setup: smb_ntlmssp_domain_setup,
    };
    helper_keyword_register_sticky_buffer(&kw_domain);
    G_SMB_NTLMSSP_DOMAIN_BUFFER_ID = SCDetectHelperBufferMpmRegister(
        b"smb_ntlmssp_domain\0".as_ptr() as *const libc::c_char,
        b"smb ntlmssp domain\0".as_ptr() as *const libc::c_char,
        ALPROTO_SMB,
        STREAM_TOSERVER,
        Some(smb_tx_get_ntlmssp_domain),
    );

    let kw_share = SigTableElmtStickyBuffer {
        name: String::from("smb.share"),
        desc: String::from("sticky buffer to match on SMB share name in tree connect"),
        url: String::from("/rules/smb-keywords.html#smb-share"),
        setup: smb_share_setup,
    };
    let share_keyword_id = helper_keyword_register_sticky_buffer(&kw_share);
    G_SMB_SHARE_BUFFER_ID = SCDetectHelperBufferMpmRegister(
        b"smb_share\0".as_ptr() as *const libc::c_char,
        b"smb share\0".as_ptr() as *const libc::c_char,
        ALPROTO_SMB,
        STREAM_TOSERVER,
        Some(smb_tx_get_share),
    );
    SCDetectHelperKeywordAliasRegister(
        share_keyword_id,
        b"smb_share\0".as_ptr() as *const libc::c_char,
    );

    let kw_named_pipe = SigTableElmtStickyBuffer {
        name: String::from("smb.named_pipe"),
        desc: String::from("sticky buffer to match on SMB named pipe in tree connect"),
        url: String::from("/rules/smb-keywords.html#smb-named-pipe"),
        setup: smb_named_pipe_setup,
    };
    let named_pipe_keyword_id = helper_keyword_register_sticky_buffer(&kw_named_pipe);
    G_SMB_NAMED_PIPE_BUFFER_ID = SCDetectHelperBufferMpmRegister(
        b"smb_named_pipe\0".as_ptr() as *const libc::c_char,
        b"smb named pipe\0".as_ptr() as *const libc::c_char,
        ALPROTO_SMB,
        STREAM_TOSERVER,
        Some(smb_tx_get_named_pipe),
    );
    SCDetectHelperKeywordAliasRegister(
        named_pipe_keyword_id,
        b"smb_named_pipe\0".as_ptr() as *const libc::c_char,
    );

    // Register smb.version keyword (match function)
    let version_kw = SCSigTableAppLiteElmt {
        name: b"smb.version\0".as_ptr() as *const libc::c_char,
        desc: b"smb keyword to match on SMB version\0".as_ptr() as *const libc::c_char,
        url: b"/rules/smb-keywords.html#smb-version\0".as_ptr() as *const libc::c_char,
        Setup: Some(smb_version_setup),
        flags: 0,
        AppLayerTxMatch: Some(smb_version_match),
        Free: Some(smb_version_free),
    };

    G_SMB_VERSION_KW_ID = SCDetectHelperKeywordRegister(&version_kw);

    G_SMB_VERSION_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"smb_version\0".as_ptr() as *const libc::c_char,
        ALPROTO_SMB,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cmd_data() {
        assert_eq!(Err(()), parse_version_data("0"));
        assert_eq!(1u8, parse_version_data("1").unwrap());
        assert_eq!(2u8, parse_version_data("2").unwrap());
        assert_eq!(Err(()), parse_version_data("3"));
    }

    #[test]
    fn test_parse_cmd_data_with_spaces() {
        assert_eq!(1u8, parse_version_data(" 1").unwrap());
        assert_eq!(2u8, parse_version_data(" 2 ").unwrap());
    }
}
