/* Copyright (C) 2026 Open Information Security Foundation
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

// Author: Giuseppe Longo <glongo@oisf.net>

use std::os::raw::{c_char, c_int, c_void};

use suricata_sys::sys::{
    DetectEngineCtx, DetectEngineThreadCtx, SCDetectBufferSetActiveList,
    SCDetectHelperBufferProgressMpmRegister, SCDetectHelperMultiBufferProgressMpmRegister,
    SCDetectSignatureSetAppProto, Signature,
};

use super::parser::SSDPMessage;
use super::ssdp::{SSDPTransaction, ALPROTO_SSDP};
use crate::core::{STREAM_TOCLIENT, STREAM_TOSERVER};
use crate::detect::{
    helper_keyword_register_multi_buffer, helper_keyword_register_sticky_buffer,
    SigTableElmtStickyBuffer,
};

static mut G_SSDP_METHOD_BUFFER_ID: c_int = 0;

fn method(message: Option<&SSDPMessage>) -> Option<&str> {
    match message {
        Some(SSDPMessage::Request(request)) => Some(request.method),
        _ => None,
    }
}

fn header_value<'a>(
    message: Option<&'a SSDPMessage>, name: &str, local_id: u32,
) -> Option<&'a [u8]> {
    message?.headers().get_value(name, local_id)
}

unsafe fn set_buffer(value: Option<&[u8]>, buffer: *mut *const u8, buffer_len: *mut u32) -> bool {
    if let Some(value) = value {
        *buffer = value.as_ptr();
        *buffer_len = value.len() as u32;
        true
    } else {
        *buffer = std::ptr::null();
        *buffer_len = 0;
        false
    }
}

unsafe fn buffer_setup(de: *mut DetectEngineCtx, s: *mut Signature, buffer_id: c_int) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_SSDP) != 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de, s, buffer_id) < 0 {
        return -1;
    }
    0
}

unsafe extern "C" fn method_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const c_char,
) -> c_int {
    buffer_setup(de, s, G_SSDP_METHOD_BUFFER_ID)
}

unsafe extern "C" fn method_get_data(
    tx: *const c_void, _flow_flags: u8, buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, SSDPTransaction);
    set_buffer(
        method(tx.message.as_ref()).map(str::as_bytes),
        buffer,
        buffer_len,
    )
}

unsafe fn header_get_data(
    tx: *const c_void, local_id: u32, name: &str, buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, SSDPTransaction);
    set_buffer(
        header_value(tx.message.as_ref(), name, local_id),
        buffer,
        buffer_len,
    )
}

static mut G_SSDP_ST_BUFFER_ID: c_int = 0;
static mut G_SSDP_NT_BUFFER_ID: c_int = 0;
static mut G_SSDP_NTS_BUFFER_ID: c_int = 0;
static mut G_SSDP_USN_BUFFER_ID: c_int = 0;
static mut G_SSDP_LOCATION_BUFFER_ID: c_int = 0;
static mut G_SSDP_SERVER_BUFFER_ID: c_int = 0;
static mut G_SSDP_USER_AGENT_BUFFER_ID: c_int = 0;

unsafe extern "C" fn st_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const c_char,
) -> c_int {
    buffer_setup(de, s, G_SSDP_ST_BUFFER_ID)
}

unsafe extern "C" fn st_get_data(
    _det_ctx: *mut DetectEngineThreadCtx, tx: *const c_void, _flow_flags: u8, local_id: u32,
    buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    header_get_data(tx, local_id, "ST", buffer, buffer_len)
}

unsafe extern "C" fn nt_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const c_char,
) -> c_int {
    buffer_setup(de, s, G_SSDP_NT_BUFFER_ID)
}

unsafe extern "C" fn nt_get_data(
    _det_ctx: *mut DetectEngineThreadCtx, tx: *const c_void, _flow_flags: u8, local_id: u32,
    buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    header_get_data(tx, local_id, "NT", buffer, buffer_len)
}

unsafe extern "C" fn nts_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const c_char,
) -> c_int {
    buffer_setup(de, s, G_SSDP_NTS_BUFFER_ID)
}

unsafe extern "C" fn nts_get_data(
    _det_ctx: *mut DetectEngineThreadCtx, tx: *const c_void, _flow_flags: u8, local_id: u32,
    buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    header_get_data(tx, local_id, "NTS", buffer, buffer_len)
}

unsafe extern "C" fn usn_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const c_char,
) -> c_int {
    buffer_setup(de, s, G_SSDP_USN_BUFFER_ID)
}

unsafe extern "C" fn usn_get_data(
    _det_ctx: *mut DetectEngineThreadCtx, tx: *const c_void, _flow_flags: u8, local_id: u32,
    buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    header_get_data(tx, local_id, "USN", buffer, buffer_len)
}

unsafe extern "C" fn location_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const c_char,
) -> c_int {
    buffer_setup(de, s, G_SSDP_LOCATION_BUFFER_ID)
}

unsafe extern "C" fn location_get_data(
    _det_ctx: *mut DetectEngineThreadCtx, tx: *const c_void, _flow_flags: u8, local_id: u32,
    buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    header_get_data(tx, local_id, "LOCATION", buffer, buffer_len)
}

unsafe extern "C" fn server_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const c_char,
) -> c_int {
    buffer_setup(de, s, G_SSDP_SERVER_BUFFER_ID)
}

unsafe extern "C" fn server_get_data(
    _det_ctx: *mut DetectEngineThreadCtx, tx: *const c_void, _flow_flags: u8, local_id: u32,
    buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    header_get_data(tx, local_id, "SERVER", buffer, buffer_len)
}

unsafe extern "C" fn user_agent_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const c_char,
) -> c_int {
    buffer_setup(de, s, G_SSDP_USER_AGENT_BUFFER_ID)
}

unsafe extern "C" fn user_agent_get_data(
    _det_ctx: *mut DetectEngineThreadCtx, tx: *const c_void, _flow_flags: u8, local_id: u32,
    buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    header_get_data(tx, local_id, "USER-AGENT", buffer, buffer_len)
}

pub(super) unsafe extern "C" fn detect_ssdp_register() {
    let kw = SigTableElmtStickyBuffer {
        name: String::from("ssdp.method"),
        desc: String::from("sticky buffer to match on the SSDP request method"),
        url: String::from("/rules/ssdp-keywords.html#ssdp-method"),
        setup: method_setup,
    };
    let _ = helper_keyword_register_sticky_buffer(&kw);
    G_SSDP_METHOD_BUFFER_ID = SCDetectHelperBufferProgressMpmRegister(
        b"ssdp.method\0".as_ptr() as *const c_char,
        b"SSDP request method\0".as_ptr() as *const c_char,
        ALPROTO_SSDP,
        STREAM_TOSERVER,
        Some(method_get_data),
        1,
    );

    let kw = SigTableElmtStickyBuffer {
        name: String::from("ssdp.st"),
        desc: String::from("sticky buffer to match on SSDP ST header values"),
        url: String::from("/rules/ssdp-keywords.html#ssdp-st"),
        setup: st_setup,
    };
    let _ = helper_keyword_register_multi_buffer(&kw);
    G_SSDP_ST_BUFFER_ID = SCDetectHelperMultiBufferProgressMpmRegister(
        b"ssdp.st\0".as_ptr() as *const c_char,
        b"SSDP ST header value\0".as_ptr() as *const c_char,
        ALPROTO_SSDP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(st_get_data),
        1,
    );

    let kw = SigTableElmtStickyBuffer {
        name: String::from("ssdp.nt"),
        desc: String::from("sticky buffer to match on SSDP NT header values"),
        url: String::from("/rules/ssdp-keywords.html#ssdp-nt"),
        setup: nt_setup,
    };
    let _ = helper_keyword_register_multi_buffer(&kw);
    G_SSDP_NT_BUFFER_ID = SCDetectHelperMultiBufferProgressMpmRegister(
        b"ssdp.nt\0".as_ptr() as *const c_char,
        b"SSDP NT header value\0".as_ptr() as *const c_char,
        ALPROTO_SSDP,
        STREAM_TOSERVER,
        Some(nt_get_data),
        1,
    );

    let kw = SigTableElmtStickyBuffer {
        name: String::from("ssdp.nts"),
        desc: String::from("sticky buffer to match on SSDP NTS header values"),
        url: String::from("/rules/ssdp-keywords.html#ssdp-nts"),
        setup: nts_setup,
    };
    let _ = helper_keyword_register_multi_buffer(&kw);
    G_SSDP_NTS_BUFFER_ID = SCDetectHelperMultiBufferProgressMpmRegister(
        b"ssdp.nts\0".as_ptr() as *const c_char,
        b"SSDP NTS header value\0".as_ptr() as *const c_char,
        ALPROTO_SSDP,
        STREAM_TOSERVER,
        Some(nts_get_data),
        1,
    );

    let kw = SigTableElmtStickyBuffer {
        name: String::from("ssdp.usn"),
        desc: String::from("sticky buffer to match on SSDP USN header values"),
        url: String::from("/rules/ssdp-keywords.html#ssdp-usn"),
        setup: usn_setup,
    };
    let _ = helper_keyword_register_multi_buffer(&kw);
    G_SSDP_USN_BUFFER_ID = SCDetectHelperMultiBufferProgressMpmRegister(
        b"ssdp.usn\0".as_ptr() as *const c_char,
        b"SSDP USN header value\0".as_ptr() as *const c_char,
        ALPROTO_SSDP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(usn_get_data),
        1,
    );

    let kw = SigTableElmtStickyBuffer {
        name: String::from("ssdp.location"),
        desc: String::from("sticky buffer to match on SSDP LOCATION header values"),
        url: String::from("/rules/ssdp-keywords.html#ssdp-location"),
        setup: location_setup,
    };
    let _ = helper_keyword_register_multi_buffer(&kw);
    G_SSDP_LOCATION_BUFFER_ID = SCDetectHelperMultiBufferProgressMpmRegister(
        b"ssdp.location\0".as_ptr() as *const c_char,
        b"SSDP LOCATION header value\0".as_ptr() as *const c_char,
        ALPROTO_SSDP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(location_get_data),
        1,
    );

    let kw = SigTableElmtStickyBuffer {
        name: String::from("ssdp.server"),
        desc: String::from("sticky buffer to match on SSDP SERVER header values"),
        url: String::from("/rules/ssdp-keywords.html#ssdp-server"),
        setup: server_setup,
    };
    let _ = helper_keyword_register_multi_buffer(&kw);
    G_SSDP_SERVER_BUFFER_ID = SCDetectHelperMultiBufferProgressMpmRegister(
        b"ssdp.server\0".as_ptr() as *const c_char,
        b"SSDP SERVER header value\0".as_ptr() as *const c_char,
        ALPROTO_SSDP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(server_get_data),
        1,
    );

    let kw = SigTableElmtStickyBuffer {
        name: String::from("ssdp.user_agent"),
        desc: String::from("sticky buffer to match on SSDP USER-AGENT header values"),
        url: String::from("/rules/ssdp-keywords.html#ssdp-user-agent"),
        setup: user_agent_setup,
    };
    let _ = helper_keyword_register_multi_buffer(&kw);
    G_SSDP_USER_AGENT_BUFFER_ID = SCDetectHelperMultiBufferProgressMpmRegister(
        b"ssdp.user_agent\0".as_ptr() as *const c_char,
        b"SSDP USER-AGENT header value\0".as_ptr() as *const c_char,
        ALPROTO_SSDP,
        STREAM_TOSERVER,
        Some(user_agent_get_data),
        1,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssdp::parser::{parse_message, MAX_HEADERS};

    fn parse(input: &[u8]) -> SSDPMessage {
        let (rem, message) = parse_message(input).unwrap();
        assert!(rem.is_empty());
        message
    }

    #[test]
    fn test_method() {
        let msearch = parse(b"M-SEARCH * HTTP/1.1\r\n\r\n");
        assert_eq!(method(Some(&msearch)), Some("M-SEARCH"));

        let notify = parse(b"NOTIFY * HTTP/1.1\r\n\r\n");
        assert_eq!(method(Some(&notify)), Some("NOTIFY"));

        let response = parse(b"HTTP/1.1 200 OK\r\n\r\n");
        assert_eq!(method(Some(&response)), None);
        assert_eq!(method(None), None);
    }

    #[test]
    fn test_header_values_are_case_insensitive_and_ordered() {
        let message = parse(
            b"M-SEARCH * HTTP/1.1\r\n\
              st:\tupnp:rootdevice \t\r\n\
              ST: uuid:device-1\r\n\
              St: uuid:device-2\r\n\
              User-Agent: Test/1.0\r\n\
              \r\n",
        );

        assert_eq!(
            header_value(Some(&message), "ST", 0),
            Some(b"upnp:rootdevice".as_slice())
        );
        assert_eq!(
            header_value(Some(&message), "ST", 1),
            Some(b"uuid:device-1".as_slice())
        );
        assert_eq!(
            header_value(Some(&message), "ST", 2),
            Some(b"uuid:device-2".as_slice())
        );
        assert_eq!(header_value(Some(&message), "ST", 3), None);
        assert_eq!(
            header_value(Some(&message), "USER-AGENT", 0),
            Some(b"Test/1.0".as_slice())
        );
        assert_eq!(header_value(Some(&message), "LOCATION", 0), None);
        assert_eq!(header_value(None, "ST", 0), None);
    }

    #[test]
    fn test_response_header_values() {
        let message = parse(
            b"HTTP/1.1 200 OK\r\n\
              LOCATION: http://192.0.2.1/device.xml\r\n\
              SERVER: TestOS/1.0 UPnP/1.1 Test/1.0\r\n\
              USN: uuid:device-1::upnp:rootdevice\r\n\
              \r\n",
        );

        assert_eq!(
            header_value(Some(&message), "LOCATION", 0),
            Some(b"http://192.0.2.1/device.xml".as_slice())
        );
        assert_eq!(
            header_value(Some(&message), "SERVER", 0),
            Some(b"TestOS/1.0 UPnP/1.1 Test/1.0".as_slice())
        );
        assert_eq!(
            header_value(Some(&message), "USN", 0),
            Some(b"uuid:device-1::upnp:rootdevice".as_slice())
        );
    }

    #[test]
    fn test_repeated_header_values() {
        let mut input = b"M-SEARCH * HTTP/1.1\r\n".to_vec();
        for index in 0..(MAX_HEADERS + 10) {
            input.extend_from_slice(format!("ST: value-{index}\r\n").as_bytes());
        }
        input.extend_from_slice(b"\r\n");

        let message = parse(&input);
        assert!(message.headers().too_many_headers());
        for index in 0..MAX_HEADERS {
            let expected = format!("value-{index}");
            assert_eq!(
                header_value(Some(&message), "ST", index as u32),
                Some(expected.as_bytes())
            );
        }
        assert_eq!(header_value(Some(&message), "ST", MAX_HEADERS as u32), None);
    }
}
