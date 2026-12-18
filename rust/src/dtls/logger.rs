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

use super::dtls::DtlsTransaction;
use super::parser::DTLS_HS_SERVER_HELLO;
use crate::jsonbuilder::{JsonBuilder, JsonError};
use crate::tls::tls_extension_name;
use crate::tls_version::SCTlsVersion;
use tls_parser::TlsExtensionType;

/// Log a DTLS transaction in the "dtls" eve-log object.
///
/// The fields follow the "tls" eve-log object where they make sense.
fn log_dtls(tx: &DtlsTransaction, js: &mut JsonBuilder) -> Result<(), JsonError> {
    js.open_object("dtls")?;

    // What this transaction describes: a handshake message type, or
    // the content type of a record carrying no handshake message.
    if let Some(t) = tx.log_type() {
        js.set_string("type", t)?;
    }

    // Log the DTLS version: resolved by the parser, see the
    // DtlsTransaction::version docs.
    if let Some(v) = tx.version {
        if let Ok(vers) = SCTlsVersion::try_from(v) {
            js.set_string("version", vers.as_str())?;
        }
    }

    if let Some(hello) = &tx.hello {
        if let Some(sni) = &hello.sni {
            js.set_string("sni", &String::from_utf8_lossy(sni))?;
        }

        if let Some(ref ja3) = hello.ja3 {
            // The JA3 is the client hello fingerprint and the JA3S the
            // server hello one, keyed on the message type: a peer that
            // puts the other side's hello on its own stream still
            // lands in the right object, and the `dtls.ja3` and
            // `dtls.ja3s` buffers apply the same rule.
            if hello.msg_type == DTLS_HS_SERVER_HELLO {
                js.open_object("ja3s")?;
            } else {
                js.open_object("ja3")?;
            }
            // The parser stores the hash next to the string, so the
            // value logged here is the one the `dtls.ja3.hash` and
            // `dtls.ja3s.hash` buffers match against. With
            // --disable-hashing nothing was hashed and the field
            // stays out of the log, as it does for TLS.
            if let Some(ref hash) = hello.ja3_hash {
                js.set_string("hash", hash)?;
            }
            js.set_string("string", ja3)?;
            js.close()?;
        }

        if let Some(ref ja4) = hello.ja4 {
            js.set_string("ja4", ja4.as_ref())?;
        }

        if !hello.extv.is_empty() {
            js.open_array("extensions")?;
            let mut alpns: Vec<String> = Vec::new();
            for e in &hello.extv {
                let etype = u16::from(e.etype);
                // The object is opened for every extension, listed or
                // not: "type" and "values" are always logged, only "name"
                // needs a known type (GREASE and ECH have none).
                js.start_object()?;
                if let Some(s) = tls_extension_name(etype) {
                    if e.etype == TlsExtensionType::ApplicationLayerProtocolNegotiation {
                        for v in &e.values {
                            alpns.push(String::from_utf8_lossy(v).to_string());
                        }
                    }
                    js.set_string("name", &s)?;
                }
                js.set_uint("type", etype)?;

                if !e.values.is_empty() {
                    js.open_array("values")?;
                    for v in &e.values {
                        js.append_string(&String::from_utf8_lossy(v))?;
                    }
                    js.close()?;
                }
                js.close()?;
            }
            js.close()?;

            if !alpns.is_empty() {
                js.open_array("alpn")?;
                for a in &alpns {
                    js.append_string(a)?;
                }
                js.close()?;
            }
        }
    }

    js.close()?;
    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn SCDtlsLogJson(
    tx: *mut std::os::raw::c_void, js: &mut JsonBuilder,
) -> bool {
    let tx = cast_pointer!(tx, DtlsTransaction);
    log_dtls(tx, js).is_ok()
}
