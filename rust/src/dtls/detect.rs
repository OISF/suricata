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
use crate::core::{STREAM_TOCLIENT, STREAM_TOSERVER};
use crate::detect::{helper_keyword_register_sticky_buffer, SigTableElmtStickyBuffer};
use std::os::raw::{c_int, c_void};
use std::ptr;
use suricata_sys::sys::{
    DetectEngineCtx, SCDetectBufferSetActiveList, SCDetectHelperBufferMpmRegister,
    SCDetectSignatureSetAppProto, Signature,
};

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

static mut G_DTLS_SNI_BUFFER_ID: c_int = 0;
static mut G_DTLS_VERSION_BUFFER_ID: c_int = 0;
static mut G_DTLS_JA4_BUFFER_ID: c_int = 0;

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
}
