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

//! Shared TLS helpers, used by the QUIC and DTLS parsers.
//!
//! These functions were originally written for the QUIC parser and are
//! shared now that DTLS reuses them. They operate on the parsed
//! handshakes of the `tls_parser` crate, which supports both TLS and
//! DTLS messages.

use crate::handshake::HandshakeParams;
use tls_parser::{parse_tls_extensions, TlsCipherSuiteID, TlsExtension, TlsExtensionType};

/// A parsed TLS/DTLS extension with the interesting values extracted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTlsExtension {
    pub etype: TlsExtensionType,
    pub values: Vec<Vec<u8>>,
}

/// Return the name of a TLS extension type, if known.
pub fn tls_extension_name(e: u16) -> Option<String> {
    match e {
        0 => Some("server_name".to_string()),
        1 => Some("max_fragment_length".to_string()),
        2 => Some("client_certificate_url".to_string()),
        3 => Some("trusted_ca_keys".to_string()),
        4 => Some("truncated_hmac".to_string()),
        5 => Some("status_request".to_string()),
        6 => Some("user_mapping".to_string()),
        7 => Some("client_authz".to_string()),
        8 => Some("server_authz".to_string()),
        9 => Some("cert_type".to_string()),
        10 => Some("supported_groups".to_string()),
        11 => Some("ec_point_formats".to_string()),
        12 => Some("srp".to_string()),
        13 => Some("signature_algorithms".to_string()),
        14 => Some("use_srtp".to_string()),
        15 => Some("heartbeat".to_string()),
        16 => Some("alpn".to_string()),
        17 => Some("status_request_v2".to_string()),
        18 => Some("signed_certificate_timestamp".to_string()),
        19 => Some("client_certificate_type".to_string()),
        20 => Some("server_certificate_type".to_string()),
        21 => Some("padding".to_string()),
        22 => Some("encrypt_then_mac".to_string()),
        23 => Some("extended_master_secret".to_string()),
        24 => Some("token_binding".to_string()),
        25 => Some("cached_info".to_string()),
        26 => Some("tls_lts".to_string()),
        27 => Some("compress_certificate".to_string()),
        28 => Some("record_size_limit".to_string()),
        29 => Some("pwd_protect".to_string()),
        30 => Some("pwd_clear".to_string()),
        31 => Some("password_salt".to_string()),
        32 => Some("ticket_pinning".to_string()),
        33 => Some("tls_cert_with_extern_psk".to_string()),
        34 => Some("delegated_credentials".to_string()),
        35 => Some("session_ticket".to_string()),
        36 => Some("tlmsp".to_string()),
        37 => Some("tlmsp_proxying".to_string()),
        38 => Some("tlmsp_delegate".to_string()),
        39 => Some("supported_ekt_ciphers".to_string()),
        41 => Some("pre_shared_key".to_string()),
        42 => Some("early_data".to_string()),
        43 => Some("supported_versions".to_string()),
        44 => Some("cookie".to_string()),
        45 => Some("psk_key_exchange_modes".to_string()),
        47 => Some("certificate_authorities".to_string()),
        48 => Some("oid_filters".to_string()),
        49 => Some("post_handshake_auth".to_string()),
        50 => Some("signature_algorithms_cert".to_string()),
        51 => Some("key_share".to_string()),
        52 => Some("transparency_info".to_string()),
        53 => Some("connection_id_deprecated".to_string()),
        54 => Some("connection_id".to_string()),
        55 => Some("external_id_hash".to_string()),
        56 => Some("external_session_id".to_string()),
        57 => Some("quic_transport_parameters".to_string()),
        58 => Some("ticket_request".to_string()),
        59 => Some("dnssec_chain".to_string()),
        13172 => Some("next_protocol_negotiation".to_string()),
        65281 => Some("renegotiation_info".to_string()),
        _ => None,
    }
}

/// Append the client hello specific part of the JA3 string:
/// GREASE values (the exact sixteen of RFC 8701, via
/// HandshakeParams::is_grease) are skipped as in the C TLS decoder;
/// the logged extension values keep them.
/// supported groups and EC point formats.
pub(crate) fn tls_ja3_client_extends(ja3: &mut String, exts: Vec<TlsExtension>) {
    ja3.push(',');
    let mut dash = false;
    for e in &exts {
        if let TlsExtension::EllipticCurves(x) = e {
            for ec in x {
                if HandshakeParams::is_grease(ec.0) {
                    continue;
                }
                if dash {
                    ja3.push('-');
                } else {
                    dash = true;
                }
                ja3.push_str(&ec.0.to_string());
            }
        }
    }
    ja3.push(',');
    dash = false;
    for e in &exts {
        if let TlsExtension::EcPointFormats(x) = e {
            for ec in *x {
                if dash {
                    ja3.push('-');
                } else {
                    dash = true;
                }
                ja3.push_str(&ec.to_string());
            }
        }
    }
}

/// Extract the extensions from a TLS/DTLS hello, appending the
/// extension part of the JA3 string, and optionally filling in the
/// `HandshakeParams` used for JA4.
pub(crate) fn tls_extract_handshake_extensions(
    input: Option<&[u8]>, ja3: &mut String, mut hs: Option<&mut HandshakeParams>, client: bool,
) -> Vec<ParsedTlsExtension> {
    let mut extv = Vec::new();
    if let Some(extr) = input {
        if let Ok((_, exts)) = parse_tls_extensions(extr) {
            let mut dash = false;
            for e in &exts {
                let etype = TlsExtensionType::from(e);
                // tls-parser folds every 0xXaYa value into the
                // Grease variant, which is wider than the sixteen
                // real GREASE values of RFC 8701. Recover the wire
                // code so only those sixteen drop out of the JA3
                // string, as in the C TLS decoder; the parsed list
                // keeps them all (they belong in eve).
                let code = match e {
                    TlsExtension::Grease(c, _) => *c,
                    _ => u16::from(etype),
                };
                if !HandshakeParams::is_grease(code) {
                    if dash {
                        ja3.push('-');
                    } else {
                        dash = true;
                    }
                    ja3.push_str(&code.to_string());
                    if let Some(ref mut hs) = hs {
                        // The recovered code, not the folded etype:
                        // add_extension filters the exact sixteen
                        // GREASE values, and the fold would have it
                        // drop 0xXaYa look-alikes from the JA4
                        // extension set as if they were GREASE.
                        hs.add_extension(TlsExtensionType(code))
                    }
                }
                let mut values = Vec::new();
                match e {
                    TlsExtension::SupportedVersions(x) => {
                        for version in x {
                            let mut value = Vec::new();
                            value.extend_from_slice(version.to_string().as_bytes());
                            values.push(value);
                            if let Some(ref mut hs) = hs {
                                hs.set_tls_version(*version);
                            }
                        }
                    }
                    TlsExtension::SNI(x) => {
                        for sni in x {
                            let mut value = Vec::new();
                            value.extend_from_slice(sni.1);
                            values.push(value);
                        }
                    }
                    TlsExtension::SignatureAlgorithms(x) => {
                        for sigalgo in x {
                            let mut value = Vec::new();
                            value.extend_from_slice(sigalgo.to_string().as_bytes());
                            values.push(value);
                            if let Some(ref mut hs) = hs {
                                hs.add_signature_algorithm(*sigalgo)
                            }
                        }
                    }
                    TlsExtension::ALPN(x) => {
                        if !x.is_empty() {
                            if let Some(ref mut hs) = hs {
                                hs.add_alpn(x[0]);
                            }
                        }
                        for alpn in x {
                            let mut value = Vec::new();
                            value.extend_from_slice(alpn);
                            values.push(value);
                        }
                    }
                    _ => {}
                }
                extv.push(ParsedTlsExtension { etype, values })
            }
            if client {
                tls_ja3_client_extends(ja3, exts);
            }
        }
    }
    return extv;
}

/// Build the JA3 string for a TLS/DTLS client hello, from the
/// already-parsed version, cipher suites and extension data.
///
/// Returns the JA3 string and the parsed extensions.
pub(crate) fn tls_client_hello_ja3(
    version: u16, ciphers: &[TlsCipherSuiteID], ext: Option<&[u8]>,
    mut hs: Option<&mut HandshakeParams>,
) -> (String, Vec<ParsedTlsExtension>) {
    let mut ja3 = String::with_capacity(256);
    ja3.push_str(&version.to_string());
    ja3.push(',');
    let mut dash = false;
    for c in ciphers {
        if HandshakeParams::is_grease(u16::from(*c)) {
            continue;
        }
        if dash {
            ja3.push('-');
        } else {
            dash = true;
        }
        ja3.push_str(&u16::from(*c).to_string());
        if let Some(ref mut hs) = hs {
            hs.add_cipher_suite(*c);
        }
    }
    ja3.push(',');
    let extv = tls_extract_handshake_extensions(ext, &mut ja3, hs, true);
    if ext.is_none() {
        // A hello without the extensions block: the extension list,
        // the elliptic curve point formats and the curves fields are
        // still there, empty - the five fields the C TLS decoder
        // produces, so the hash matches TLS convention.
        ja3.push_str(",,");
    }
    (ja3, extv)
}

/// Build the JA3s string for a TLS/DTLS server hello, from the
/// already-parsed version, cipher suite and extension data.
///
/// Returns the JA3s string and the parsed extensions.
pub(crate) fn tls_server_hello_ja3(
    version: u16, cipher: TlsCipherSuiteID, ext: Option<&[u8]>,
) -> (String, Vec<ParsedTlsExtension>) {
    let mut ja3 = String::with_capacity(256);
    ja3.push_str(&version.to_string());
    ja3.push(',');
    ja3.push_str(&u16::from(cipher).to_string());
    ja3.push(',');
    let extv = tls_extract_handshake_extensions(ext, &mut ja3, None, false);
    (ja3, extv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ja3_string_without_extensions_block() {
        // A hello with no extensions block still yields the five
        // JA3 fields, the empty ones included, as the C TLS decoder
        // does: version, ciphers, "", "", "".
        let (ja3, extv) = tls_client_hello_ja3(0xfefd, &[TlsCipherSuiteID(49195)], None, None);
        assert_eq!(ja3, "65277,49195,,,");
        assert_eq!(ja3.split(',').count(), 5);
        assert!(extv.is_empty());
    }
}
