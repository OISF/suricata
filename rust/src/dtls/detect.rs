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

//! DTLS detection keywords.

use super::dtls::{DtlsTransaction, ALPROTO_DTLS};
use super::parser::{DTLS_HS_CLIENT_HELLO, DTLS_HS_SERVER_HELLO};
use crate::core::{STREAM_TOCLIENT, STREAM_TOSERVER};
use crate::detect::{
    helper_keyword_register_multi_buffer, helper_keyword_register_sticky_buffer,
    SigTableElmtStickyBuffer,
};
use std::os::raw::{c_int, c_void};
use std::ptr;
use suricata_sys::sys::{
    DetectEngineCtx, DetectEngineThreadCtx, SCDetectBufferSetActiveList,
    SCDetectHelperBufferMpmRegister, SCDetectHelperMultiBufferMpmRegister,
    SCDetectRegisterBufferLowerMd5Callbacks, SCDetectSignatureSetAppProto, Signature,
};
use tls_parser::TlsExtensionType;

unsafe extern "C" fn dtls_tx_get_sni(
    tx: *const c_void, _flags: u8, buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, DtlsTransaction);
    if let Some(sni) = tx.hello.as_ref().and_then(|h| h.sni.as_ref()) {
        *buffer = sni.as_ptr();
        *buffer_len = sni.len() as u32;
        true
    } else {
        *buffer = ptr::null();
        *buffer_len = 0;
        false
    }
}

/// The buffer is the 2 byte negotiated DTLS version, in big endian
/// order, like the tls.version buffer. It is compared as stored, which
/// is the supported_versions result for a DTLS 1.3 handshake.
unsafe extern "C" fn dtls_tx_get_version(
    tx: *const c_void, _flags: u8, buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, DtlsTransaction);
    if tx.version.is_some() {
        *buffer = tx.version_buf.as_ptr();
        *buffer_len = tx.version_buf.len() as u32;
        true
    } else {
        *buffer = ptr::null();
        *buffer_len = 0;
        false
    }
}

/// The buffer is the JA4 fingerprint of a DTLS ClientHello. Only client
/// hellos populate it, so the buffer is unset for the other messages.
unsafe extern "C" fn dtls_tx_get_ja4(
    tx: *const c_void, _flags: u8, buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, DtlsTransaction);
    if let Some(ja4) = tx.hello.as_ref().and_then(|h| h.ja4.as_ref()) {
        let ja4: &str = ja4.as_ref();
        *buffer = ja4.as_ptr();
        *buffer_len = ja4.len() as u32;
        true
    } else {
        *buffer = ptr::null();
        *buffer_len = 0;
        false
    }
}

unsafe extern "C" fn dtls_tx_get_ja3(
    tx: *const c_void, _flags: u8, buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, DtlsTransaction);
    // Keyed on the message type, not the stream, and registered in both
    // directions: which transaction yields to which keyword is decided
    // here alone, so the buffers mirror exactly what the eve logger
    // labels — including the `dtls-toserver-sh` case, whose ServerHello
    // is logged as ja3s and matches `dtls.ja3s` to-server.
    if let Some(hello) = tx
        .hello
        .as_ref()
        .filter(|h| h.msg_type == DTLS_HS_CLIENT_HELLO)
    {
        if let Some(ja3) = &hello.ja3 {
            *buffer = ja3.as_ptr();
            *buffer_len = ja3.len() as u32;
            return true;
        }
    }
    *buffer = ptr::null();
    *buffer_len = 0;
    false
}

unsafe extern "C" fn dtls_tx_get_ja3s(
    tx: *const c_void, _flags: u8, buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, DtlsTransaction);
    // Message type keyed, like dtls_tx_get_ja3; see that comment.
    if let Some(hello) = tx
        .hello
        .as_ref()
        .filter(|h| h.msg_type == DTLS_HS_SERVER_HELLO)
    {
        if let Some(ja3) = &hello.ja3 {
            *buffer = ja3.as_ptr();
            *buffer_len = ja3.len() as u32;
            return true;
        }
    }
    *buffer = ptr::null();
    *buffer_len = 0;
    false
}

unsafe extern "C" fn dtls_tx_get_ja3_hash(
    tx: *const c_void, _flags: u8, buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, DtlsTransaction);
    // The buffer yields the lowercase hex MD5 of the JA3 string, like
    // the tls ja3.hash keyword; the rules match the hash logged in eve
    // directly.
    if let Some(hello) = tx
        .hello
        .as_ref()
        .filter(|h| h.msg_type == DTLS_HS_CLIENT_HELLO)
    {
        if let Some(hash) = &hello.ja3_hash {
            *buffer = hash.as_ptr();
            *buffer_len = hash.len() as u32;
            return true;
        }
    }
    *buffer = ptr::null();
    *buffer_len = 0;
    false
}

unsafe extern "C" fn dtls_tx_get_ja3s_hash(
    tx: *const c_void, _flags: u8, buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, DtlsTransaction);
    if let Some(hello) = tx
        .hello
        .as_ref()
        .filter(|h| h.msg_type == DTLS_HS_SERVER_HELLO)
    {
        if let Some(hash) = &hello.ja3_hash {
            *buffer = hash.as_ptr();
            *buffer_len = hash.len() as u32;
            return true;
        }
    }
    *buffer = ptr::null();
    *buffer_len = 0;
    false
}

/// The buffer yields the ALPN protocol list one entry at a time, like
/// the tls.alpn keyword; a ClientHello carries the offered list, and a
/// DTLS 1.2 ServerHello echoes the selected protocol (in DTLS 1.3 the
/// selection is in the encrypted extensions, which are not parsed).
unsafe extern "C" fn dtls_tx_get_alpn(
    _det: *mut DetectEngineThreadCtx, tx: *const c_void, _flags: u8, local_id: u32,
    buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, DtlsTransaction);
    if let Some(hello) = &tx.hello {
        for e in &hello.extv {
            if e.etype == TlsExtensionType::ApplicationLayerProtocolNegotiation {
                if let Some(value) = e.values.get(local_id as usize) {
                    *buffer = value.as_ptr();
                    *buffer_len = value.len() as u32;
                    return true;
                }
                break;
            }
        }
    }
    *buffer = ptr::null();
    *buffer_len = 0;
    false
}

unsafe extern "C" fn dtls_sni_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const std::os::raw::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_DTLS) != 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de, s, G_DTLS_SNI_BUFFER_ID) < 0 {
        return -1;
    }
    return 0;
}

unsafe extern "C" fn dtls_ja4_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const std::os::raw::c_char,
) -> c_int {
    if !cfg!(feature = "ja4") {
        SCLogError!("no JA4 support built in");
        return -1;
    }
    if SCDetectSignatureSetAppProto(s, ALPROTO_DTLS) != 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de, s, G_DTLS_JA4_BUFFER_ID) < 0 {
        return -1;
    }
    return 0;
}

unsafe extern "C" fn dtls_version_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const std::os::raw::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_DTLS) != 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de, s, G_DTLS_VERSION_BUFFER_ID) < 0 {
        return -1;
    }
    return 0;
}

unsafe extern "C" fn dtls_ja3_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const std::os::raw::c_char,
) -> c_int {
    if !cfg!(feature = "ja3") {
        SCLogError!("no JA3 support built in");
        return -1;
    }
    if SCDetectSignatureSetAppProto(s, ALPROTO_DTLS) != 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de, s, G_DTLS_JA3_BUFFER_ID) < 0 {
        return -1;
    }
    return 0;
}

unsafe extern "C" fn dtls_ja3s_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const std::os::raw::c_char,
) -> c_int {
    if !cfg!(feature = "ja3") {
        SCLogError!("no JA3 support built in");
        return -1;
    }
    if SCDetectSignatureSetAppProto(s, ALPROTO_DTLS) != 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de, s, G_DTLS_JA3S_BUFFER_ID) < 0 {
        return -1;
    }
    return 0;
}

unsafe extern "C" fn dtls_ja3_hash_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const std::os::raw::c_char,
) -> c_int {
    if !cfg!(feature = "ja3") {
        SCLogError!("no JA3 support built in");
        return -1;
    }
    if SCDetectSignatureSetAppProto(s, ALPROTO_DTLS) != 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de, s, G_DTLS_JA3_HASH_BUFFER_ID) < 0 {
        return -1;
    }
    return 0;
}

unsafe extern "C" fn dtls_ja3s_hash_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const std::os::raw::c_char,
) -> c_int {
    if !cfg!(feature = "ja3") {
        SCLogError!("no JA3 support built in");
        return -1;
    }
    if SCDetectSignatureSetAppProto(s, ALPROTO_DTLS) != 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de, s, G_DTLS_JA3S_HASH_BUFFER_ID) < 0 {
        return -1;
    }
    return 0;
}

unsafe extern "C" fn dtls_alpn_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const std::os::raw::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_DTLS) != 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de, s, G_DTLS_ALPN_BUFFER_ID) < 0 {
        return -1;
    }
    return 0;
}

static mut G_DTLS_SNI_BUFFER_ID: c_int = 0;
static mut G_DTLS_VERSION_BUFFER_ID: c_int = 0;
static mut G_DTLS_JA4_BUFFER_ID: c_int = 0;
static mut G_DTLS_JA3_BUFFER_ID: c_int = 0;
static mut G_DTLS_JA3_HASH_BUFFER_ID: c_int = 0;
static mut G_DTLS_JA3S_BUFFER_ID: c_int = 0;
static mut G_DTLS_JA3S_HASH_BUFFER_ID: c_int = 0;
static mut G_DTLS_ALPN_BUFFER_ID: c_int = 0;

#[no_mangle]
pub unsafe extern "C" fn SCDetectDtlsRegister() {
    let kw = SigTableElmtStickyBuffer {
        name: String::from("dtls.sni"),
        desc: String::from("sticky buffer to match on the DTLS SNI"),
        url: String::from("/rules/dtls-keywords.html#dtls-sni"),
        setup: dtls_sni_setup,
    };
    helper_keyword_register_sticky_buffer(&kw);
    G_DTLS_SNI_BUFFER_ID = SCDetectHelperBufferMpmRegister(
        b"dtls.sni\0".as_ptr() as *const libc::c_char,
        b"DTLS SNI\0".as_ptr() as *const libc::c_char,
        ALPROTO_DTLS,
        STREAM_TOSERVER,
        Some(dtls_tx_get_sni),
    );

    let kw = SigTableElmtStickyBuffer {
        name: String::from("dtls.version"),
        desc: String::from("sticky buffer to match on the DTLS version"),
        url: String::from("/rules/dtls-keywords.html#dtls-version"),
        setup: dtls_version_setup,
    };
    helper_keyword_register_sticky_buffer(&kw);
    G_DTLS_VERSION_BUFFER_ID = SCDetectHelperBufferMpmRegister(
        b"dtls.version\0".as_ptr() as *const libc::c_char,
        b"DTLS version\0".as_ptr() as *const libc::c_char,
        ALPROTO_DTLS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(dtls_tx_get_version),
    );

    let kw = SigTableElmtStickyBuffer {
        name: String::from("dtls.ja4"),
        desc: String::from("sticky buffer to match on the DTLS JA4 fingerprint"),
        url: String::from("/rules/dtls-keywords.html#dtls-ja4"),
        setup: dtls_ja4_setup,
    };
    helper_keyword_register_sticky_buffer(&kw);
    G_DTLS_JA4_BUFFER_ID = SCDetectHelperBufferMpmRegister(
        b"dtls.ja4\0".as_ptr() as *const libc::c_char,
        b"DTLS JA4\0".as_ptr() as *const libc::c_char,
        ALPROTO_DTLS,
        STREAM_TOSERVER,
        Some(dtls_tx_get_ja4),
    );

    let kw = SigTableElmtStickyBuffer {
        name: String::from("dtls.ja3"),
        desc: String::from("sticky buffer to match on the DTLS JA3 string"),
        url: String::from("/rules/dtls-keywords.html#dtls-ja3"),
        setup: dtls_ja3_setup,
    };
    helper_keyword_register_sticky_buffer(&kw);
    G_DTLS_JA3_BUFFER_ID = SCDetectHelperBufferMpmRegister(
        b"dtls.ja3\0".as_ptr() as *const libc::c_char,
        b"DTLS JA3\0".as_ptr() as *const libc::c_char,
        ALPROTO_DTLS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(dtls_tx_get_ja3),
    );

    let kw = SigTableElmtStickyBuffer {
        name: String::from("dtls.ja3.hash"),
        desc: String::from("sticky buffer to match on the DTLS JA3 hash"),
        url: String::from("/rules/dtls-keywords.html#dtls-ja3"),
        setup: dtls_ja3_hash_setup,
    };
    helper_keyword_register_sticky_buffer(&kw);
    G_DTLS_JA3_HASH_BUFFER_ID = SCDetectHelperBufferMpmRegister(
        b"dtls.ja3.hash\0".as_ptr() as *const libc::c_char,
        b"DTLS JA3 hash\0".as_ptr() as *const libc::c_char,
        ALPROTO_DTLS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(dtls_tx_get_ja3_hash),
    );
    SCDetectRegisterBufferLowerMd5Callbacks(b"dtls.ja3.hash\0".as_ptr() as *const libc::c_char);

    let kw = SigTableElmtStickyBuffer {
        name: String::from("dtls.ja3s"),
        desc: String::from("sticky buffer to match on the DTLS JA3S string"),
        url: String::from("/rules/dtls-keywords.html#dtls-ja3s"),
        setup: dtls_ja3s_setup,
    };
    helper_keyword_register_sticky_buffer(&kw);
    G_DTLS_JA3S_BUFFER_ID = SCDetectHelperBufferMpmRegister(
        b"dtls.ja3s\0".as_ptr() as *const libc::c_char,
        b"DTLS JA3S\0".as_ptr() as *const libc::c_char,
        ALPROTO_DTLS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(dtls_tx_get_ja3s),
    );

    let kw = SigTableElmtStickyBuffer {
        name: String::from("dtls.ja3s.hash"),
        desc: String::from("sticky buffer to match on the DTLS JA3S hash"),
        url: String::from("/rules/dtls-keywords.html#dtls-ja3s"),
        setup: dtls_ja3s_hash_setup,
    };
    helper_keyword_register_sticky_buffer(&kw);
    G_DTLS_JA3S_HASH_BUFFER_ID = SCDetectHelperBufferMpmRegister(
        b"dtls.ja3s.hash\0".as_ptr() as *const libc::c_char,
        b"DTLS JA3S hash\0".as_ptr() as *const libc::c_char,
        ALPROTO_DTLS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(dtls_tx_get_ja3s_hash),
    );
    SCDetectRegisterBufferLowerMd5Callbacks(b"dtls.ja3s.hash\0".as_ptr() as *const libc::c_char);

    let kw = SigTableElmtStickyBuffer {
        name: String::from("dtls.alpn"),
        desc: String::from("sticky buffer to match on the DTLS ALPN protocols"),
        url: String::from("/rules/dtls-keywords.html#dtls-alpn"),
        setup: dtls_alpn_setup,
    };
    helper_keyword_register_multi_buffer(&kw);
    G_DTLS_ALPN_BUFFER_ID = SCDetectHelperMultiBufferMpmRegister(
        b"dtls.alpn\0".as_ptr() as *const libc::c_char,
        b"DTLS ALPN\0".as_ptr() as *const libc::c_char,
        ALPROTO_DTLS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(dtls_tx_get_alpn),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dtls::parser::{DtlsHelloParsed, DTLS_HS_CLIENT_HELLO, DTLS_HS_SERVER_HELLO};
    use crate::tls::ParsedTlsExtension;
    use digest::{Digest, Update};
    use md5::Md5;

    fn hello_with(ja3: Option<&str>, alpn: Option<Vec<Vec<u8>>>) -> DtlsHelloParsed {
        let mut extv = vec![];
        if let Some(values) = alpn {
            extv.push(ParsedTlsExtension {
                etype: TlsExtensionType::ApplicationLayerProtocolNegotiation,
                values,
            });
        }
        let ja3_hash = ja3.map(|s| format!("{:x}", Md5::new().chain(s).finalize()));
        DtlsHelloParsed {
            msg_type: DTLS_HS_CLIENT_HELLO,
            is_retry: false,
            message_seq: 0,
            version: Some(0xfefd),
            ciphers: vec![],
            sni: None,
            extv,
            ja3: ja3.map(String::from),
            ja3_hash,
            ja4: None,
        }
    }

    #[test]
    fn ja3_buffer_returns_the_string() {
        let tx = DtlsTransaction::new(
            None,
            Some(hello_with(Some("65277,49195,0,0,1"), None)),
            true,
        );
        let mut buffer = ptr::null();
        let mut buffer_len = 0;
        assert!(unsafe {
            dtls_tx_get_ja3(
                &tx as *const _ as *const c_void,
                0,
                &mut buffer,
                &mut buffer_len,
            )
        });
        assert_eq!(
            std::str::from_utf8(unsafe { std::slice::from_raw_parts(buffer, buffer_len as usize) })
                .unwrap(),
            "65277,49195,0,0,1"
        );
    }

    #[test]
    fn a_server_hello_on_a_client_transaction_yields_no_ja3() {
        // The dtls-toserver-sh case: a ServerHello coalesced into the
        // to-server stream must not feed the `dtls.ja3` buffer, and
        // does feed the `dtls.ja3s` one.
        let mut hello = hello_with(Some("65277,49199,16"), None);
        hello.msg_type = DTLS_HS_SERVER_HELLO;
        let tx = DtlsTransaction::new(None, Some(hello), true);
        let mut buffer = ptr::null();
        let mut buffer_len = 0;
        assert!(!unsafe {
            dtls_tx_get_ja3(
                &tx as *const _ as *const c_void,
                0,
                &mut buffer,
                &mut buffer_len,
            )
        });
        assert!(!unsafe {
            dtls_tx_get_ja3_hash(
                &tx as *const _ as *const c_void,
                0,
                &mut buffer,
                &mut buffer_len,
            )
        });
        assert!(unsafe {
            dtls_tx_get_ja3s(
                &tx as *const _ as *const c_void,
                0,
                &mut buffer,
                &mut buffer_len,
            )
        });
        assert_eq!(
            std::str::from_utf8(unsafe { std::slice::from_raw_parts(buffer, buffer_len as usize) })
                .unwrap(),
            "65277,49199,16"
        );
        assert!(unsafe {
            dtls_tx_get_ja3s_hash(
                &tx as *const _ as *const c_void,
                0,
                &mut buffer,
                &mut buffer_len,
            )
        });
    }

    #[test]
    fn ja3_hash_buffer_yields_the_digest_of_the_string() {
        let tx = DtlsTransaction::new(
            None,
            Some(hello_with(Some("65277,49195,0,0,1"), None)),
            true,
        );
        let mut buffer = ptr::null();
        let mut buffer_len = 0;
        assert!(unsafe {
            dtls_tx_get_ja3_hash(
                &tx as *const _ as *const c_void,
                0,
                &mut buffer,
                &mut buffer_len,
            )
        });
        let expected = hello_with(Some("65277,49195,0,0,1"), None)
            .ja3_hash
            .unwrap();
        assert_eq!(expected.len(), buffer_len as usize);
        assert_eq!(
            std::str::from_utf8(unsafe { std::slice::from_raw_parts(buffer, buffer_len as usize) })
                .unwrap(),
            expected
        );
    }

    #[test]
    fn ja3_buffer_unset_without_a_hello() {
        let tx = DtlsTransaction::new(None, None, true);
        let mut buffer = ptr::null();
        let mut buffer_len = 0;
        assert!(!unsafe {
            dtls_tx_get_ja3(
                &tx as *const _ as *const c_void,
                0,
                &mut buffer,
                &mut buffer_len,
            )
        });
    }

    #[test]
    fn alpn_buffer_iterates_the_offered_protocols() {
        let tx = DtlsTransaction::new(
            None,
            Some(hello_with(
                None,
                Some(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
            )),
            true,
        );
        let mut buffer = ptr::null();
        let mut buffer_len = 0;
        for (i, expected) in [(0, "h2"), (1, "http/1.1")] {
            assert!(unsafe {
                dtls_tx_get_alpn(
                    ptr::null_mut(),
                    &tx as *const _ as *const c_void,
                    0,
                    i,
                    &mut buffer,
                    &mut buffer_len,
                )
            });
            assert_eq!(
                std::str::from_utf8(unsafe {
                    std::slice::from_raw_parts(buffer, buffer_len as usize)
                })
                .unwrap(),
                expected
            );
        }
        // past the end of the list the getter reports no data
        assert!(!unsafe {
            dtls_tx_get_alpn(
                ptr::null_mut(),
                &tx as *const _ as *const c_void,
                0,
                2,
                &mut buffer,
                &mut buffer_len,
            )
        });
    }
}
