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

use suricata_sys::sys::{
    DetectEngineCtx, DetectEngineThreadCtx, InspectionBuffer, SCDetectHelperTransformRegister,
    SCDetectSignatureAddTransform, SCInspectionBufferCheckAndExpand, SCInspectionBufferTruncate,
    SCTransformTableElmt, Signature, SIGMATCH_QUOTES_OPTIONAL,
};

use super::varkey::{
    byte_var_key_bytes, parse_byte_var, parse_key_location, resolve_byte_var, strip_keyword_prefix,
    variable_key_bytes, ByteVarKey, ByteVarSpec, VariableKeyLocation,
};
use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_void};
use std::sync::atomic::{AtomicU64, Ordering};

static mut G_TRANSFORM_XOR_ID: c_int = 0;

/// Counter that gives each `var` key transform its own identity. The key
/// value is only known at inspection time and can differ between signatures,
/// so two `var` transforms must never share a transformed buffer.
static XOR_BYTE_VAR_INSTANCE: AtomicU64 = AtomicU64::new(0);

/// Where to obtain the XOR key at transform time.
#[derive(Debug)]
enum XorKeySource {
    /// A static hex key provided in the rule.
    Static(Vec<u8>),
    /// Key read directly from the inspection buffer at a fixed location.
    Variable(VariableKeyLocation),
    /// Key read from a byte_extract/byte_math variable at inspection time.
    ByteVar(ByteVarKey),
}

#[derive(Debug)]
struct DetectTransformXorData {
    key_source: XorKeySource,
    /// Offset in the buffer where XOR decoding starts. Bytes before this
    /// offset are copied unchanged. This allows skipping embedded key bytes.
    xor_offset: u32,
    /// Precomputed identity bytes returned by xor_id. Layout:
    ///   Static:   [0x00, key_bytes..., xor_offset_le4]
    ///   Variable: [0x01, key_offset_lo, key_offset_hi, nbytes, xor_offset_le4]
    ///   ByteVar:  [0x02, instance_le8, xor_offset_le4]
    /// The leading kind byte keeps the three key kinds apart. Including
    /// xor_offset gives rules with the same key but different decode-start
    /// positions independent buffers. A ByteVar identity carries a unique
    /// instance number, because its key is read from a byte_extract or
    /// byte_math variable at inspection time and can differ between
    /// signatures that use the same variable slot.
    id_buf: Vec<u8>,
}

/// Parsed key specifier: decoded key bytes, an inline buffer location, or the
/// name of a byte_extract/byte_math variable.
#[derive(Debug, PartialEq)]
enum XorKeySpec {
    Hex(Vec<u8>),
    Var(VariableKeyLocation),
    /// `var <name> [<width>]`, resolved against the signature at setup time.
    ByteVar(ByteVarSpec),
}

/// Intermediate parse result.
#[derive(Debug, PartialEq)]
struct XorParseResult {
    key_spec: XorKeySpec,
    /// Optional offset where XOR decoding starts.
    xor_offset: Option<u32>,
}

/// Try to decode a string as a hex key. Returns `None` if the string is not
/// valid hexadecimal, is empty, or exceeds 255 bytes.
fn try_parse_hex_key(s: &str) -> Option<Vec<u8>> {
    hex::decode(s)
        .ok()
        .filter(|k| !k.is_empty() && k.len() <= usize::from(u8::MAX))
}

/// Parse a key specifier: `extract <nbytes> <offset>`, `var <name> [<width>]`,
/// or a hex string.
fn parse_key_part(s: &str) -> Option<XorKeySpec> {
    if let Some(rest) = strip_keyword_prefix(s, "extract") {
        if let Some(loc) = parse_key_location(rest) {
            return Some(XorKeySpec::Var(loc));
        }
        SCLogError!("XOR transform: 'extract' requires format 'extract <nbytes> <offset>'");
        return None;
    }
    if let Some(rest) = strip_keyword_prefix(s, "var") {
        return parse_byte_var(rest).map(XorKeySpec::ByteVar);
    }
    let s = strip_quotes(s);
    if s.is_empty() {
        SCLogError!("XOR transform: missing hex key");
        return None;
    }
    match try_parse_hex_key(s) {
        Some(key) => Some(XorKeySpec::Hex(key)),
        None => {
            SCLogError!("XOR transform: '{}' is not a valid hex key", s);
            None
        }
    }
}

/// Parse the xor option string. Accepts:
///   - `<hex_key>`
///   - `extract <nbytes> <offset>`
///   - `var <name> [<width>]`
///   - `offset <N>,<hex_key>`
///   - `offset <N>,extract <nbytes> <offset>`
///   - `offset <N>,var <name> [<width>]`
fn xor_parse_options(input: &str) -> Option<XorParseResult> {
    let input = input.trim();
    if input.is_empty() {
        SCLogError!("XOR transform: empty argument");
        return None;
    }

    if let Some(rest) = strip_keyword_prefix(input, "offset") {
        let (offset_str, key_part) = match rest.split_once(',') {
            Some(pair) => pair,
            None => {
                SCLogError!("XOR transform: 'offset' requires format 'offset <N>,<key>'");
                return None;
            }
        };
        let xor_offset: u32 = match offset_str.trim().parse() {
            Ok(v) => v,
            Err(_) => {
                SCLogError!(
                    "XOR transform: invalid offset value '{}'",
                    offset_str.trim()
                );
                return None;
            }
        };
        return Some(XorParseResult {
            key_spec: parse_key_part(key_part.trim())?,
            xor_offset: Some(xor_offset),
        });
    }

    Some(XorParseResult {
        key_spec: parse_key_part(input)?,
        xor_offset: None,
    })
}

/// Strip surrounding double quotes from a string if present.
fn strip_quotes(s: &str) -> &str {
    s.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(s)
}

/// Build the transform context (including the xor_id identity) from a
/// resolved key source and decode offset.
fn build_xor_data(key_source: XorKeySource, xor_offset: u32) -> DetectTransformXorData {
    // Each arm builds the discriminant + key-specific prefix; the xor_offset
    // suffix is invariant across kinds, so append it once after the match.
    let mut id_buf = match &key_source {
        XorKeySource::Static(key) => {
            let mut buf = vec![0x00];
            buf.extend_from_slice(key);
            buf
        }
        XorKeySource::Variable(loc) => {
            let [lo, hi] = loc.offset.to_le_bytes();
            vec![0x01, lo, hi, loc.nbytes]
        }
        XorKeySource::ByteVar(_) => {
            let instance = XOR_BYTE_VAR_INSTANCE.fetch_add(1, Ordering::Relaxed);
            let mut buf = vec![0x02];
            buf.extend_from_slice(&instance.to_le_bytes());
            buf
        }
    };
    id_buf.extend_from_slice(&xor_offset.to_le_bytes());
    DetectTransformXorData {
        key_source,
        xor_offset,
        id_buf,
    }
}

unsafe extern "C" fn xor_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, opt_str: *const c_char,
) -> c_int {
    let input = match CStr::from_ptr(opt_str).to_str() {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let parsed = match xor_parse_options(input) {
        Some(p) => p,
        None => return -1,
    };
    let xor_offset = parsed.xor_offset.unwrap_or(0);
    let key_source = match parsed.key_spec {
        XorKeySpec::Hex(key) => XorKeySource::Static(key),
        XorKeySpec::Var(loc) => XorKeySource::Variable(loc),
        XorKeySpec::ByteVar(spec) => match resolve_byte_var(s, &spec) {
            Some(key) => XorKeySource::ByteVar(key),
            None => return -1,
        },
    };

    let ctx = Box::into_raw(Box::new(build_xor_data(key_source, xor_offset))) as *mut c_void;

    let r = SCDetectSignatureAddTransform(s, G_TRANSFORM_XOR_ID, ctx);
    if r != 0 {
        xor_free(de, ctx);
    }
    r
}

/// Report the byte variable a transform reads its key from.
///
/// Returns true and sets `local_id` for an `xor` transform with a
/// `var <name>` key; returns false for any other transform.
///
/// # Safety
///
/// `options` must be null or the options of a transform with id `transform`,
/// and `local_id` must be a valid pointer.
#[no_mangle]
pub unsafe extern "C" fn SCDetectTransformByteVar(
    transform: c_int, options: *const c_void, local_id: *mut u8,
) -> bool {
    if transform != G_TRANSFORM_XOR_ID || options.is_null() {
        return false;
    }
    let ctx = &*(options as *const DetectTransformXorData);
    if let XorKeySource::ByteVar(key) = &ctx.key_source {
        *local_id = key.local_id;
        return true;
    }
    false
}

/// Apply XOR to `input[xor_offset..]`, copying `input[..xor_offset]` unchanged.
/// The copy is required because the output is a freshly allocated buffer that
/// must contain the complete result at the same length as input.
fn xor_transform_do(input: &[u8], output: &mut [u8], key: &[u8], xor_offset: usize) {
    output[..xor_offset].copy_from_slice(&input[..xor_offset]);
    for (i, (inp, out)) in input[xor_offset..]
        .iter()
        .zip(output[xor_offset..].iter_mut())
        .enumerate()
    {
        *out = *inp ^ key[i % key.len()];
    }
}

unsafe extern "C" fn xor_transform(
    det: *mut DetectEngineThreadCtx, buffer: *mut InspectionBuffer, ctx: *const c_void,
) {
    let input = (*buffer).inspect;
    let input_len = (*buffer).inspect_len;
    if input.is_null() || input_len == 0 {
        return;
    }
    let input = build_slice!(input, input_len as usize);

    let output = SCInspectionBufferCheckAndExpand(buffer, input_len);
    if output.is_null() {
        // allocation failure
        return;
    }
    let output = std::slice::from_raw_parts_mut(output, input_len as usize);

    let ctx = cast_pointer!(ctx, DetectTransformXorData);
    let xor_offset = ctx.xor_offset as usize;

    if xor_offset > input.len() {
        return;
    }

    // `output` is buffer->buf, which aliases `input` once any prior transform
    // has run (SCInspectionBufferTruncate points `inspect` at `buf`). For a
    // variable key the key bytes live inside `input`, so an in-place XOR would
    // overwrite them mid-pass when the key overlaps the decoded region. Copy
    // the key out first; nbytes is at most u8::MAX, so it stays on the stack.
    let mut var_key = [0u8; u8::MAX as usize];
    let key: &[u8] = match &ctx.key_source {
        XorKeySource::Static(key) => key,
        XorKeySource::Variable(location) => match variable_key_bytes(input, location) {
            Some(k) => {
                var_key[..k.len()].copy_from_slice(k);
                &var_key[..k.len()]
            }
            None => return,
        },
        XorKeySource::ByteVar(key) => match byte_var_key_bytes(det, key, &mut var_key) {
            Some(k) => k,
            None => return,
        },
    };

    xor_transform_do(input, output, key, xor_offset);
    SCInspectionBufferTruncate(buffer, input_len);
}

unsafe extern "C" fn xor_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    drop(Box::from_raw(ctx as *mut DetectTransformXorData));
}

unsafe extern "C" fn xor_id(data: *mut *const u8, length: *mut u32, ctx: *const c_void) {
    if data.is_null() || length.is_null() || ctx.is_null() {
        return;
    }

    let ctx = cast_pointer!(ctx, DetectTransformXorData);
    *data = ctx.id_buf.as_ptr();
    *length = ctx.id_buf.len() as u32;
}

#[no_mangle]
pub unsafe extern "C" fn DetectTransformXorRegister() {
    let kw = SCTransformTableElmt {
        name: b"xor\0".as_ptr() as *const libc::c_char,
        desc: b"modify buffer via XOR decoding before inspection\0".as_ptr() as *const libc::c_char,
        url: b"/rules/transforms.html#xor\0".as_ptr() as *const libc::c_char,
        Setup: Some(xor_setup),
        flags: SIGMATCH_QUOTES_OPTIONAL,
        Transform: Some(xor_transform),
        Free: Some(xor_free),
        TransformValidate: None,
        TransformId: Some(xor_id),
    };
    unsafe {
        G_TRANSFORM_XOR_ID = SCDetectHelperTransformRegister(&kw);
        if G_TRANSFORM_XOR_ID < 0 {
            SCLogWarning!("Failed registering transform xor");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_hex_key() {
        let r = xor_parse_options("0a0DC8ff").unwrap();
        assert_eq!(r.key_spec, XorKeySpec::Hex(vec![0x0a, 0x0d, 0xc8, 0xff]));
        assert_eq!(r.xor_offset, None);
        assert_eq!(
            try_parse_hex_key("0a0DC8ff"),
            Some(vec![0x0a, 0x0d, 0xc8, 0xff])
        );
    }

    #[test]
    fn test_parse_variable() {
        let r = xor_parse_options("extract 1 0").unwrap();
        assert_eq!(
            r.key_spec,
            XorKeySpec::Var(VariableKeyLocation {
                nbytes: 1,
                offset: 0
            })
        );
        assert_eq!(r.xor_offset, None);
    }

    #[test]
    fn test_parse_variable_large_offset() {
        let r = xor_parse_options("extract 4 1024").unwrap();
        assert_eq!(
            r.key_spec,
            XorKeySpec::Var(VariableKeyLocation {
                nbytes: 4,
                offset: 1024
            })
        );
    }

    #[test]
    fn test_parse_offset_variable() {
        let r = xor_parse_options("offset 1,extract 1 0").unwrap();
        assert_eq!(
            r.key_spec,
            XorKeySpec::Var(VariableKeyLocation {
                nbytes: 1,
                offset: 0
            })
        );
        assert_eq!(r.xor_offset, Some(1));
    }

    #[test]
    fn test_parse_offset_hex() {
        let r = xor_parse_options("offset 4,0d0ac8ff").unwrap();
        assert_eq!(r.key_spec, XorKeySpec::Hex(vec![0x0d, 0x0a, 0xc8, 0xff]));
        assert_eq!(r.xor_offset, Some(4));
    }

    #[test]
    fn test_parse_byte_var() {
        // The `var` form is recognized and produces a ByteVarSpec; detailed
        // spec parsing is covered in the varkey module's tests.
        let r = xor_parse_options("var xkey").unwrap();
        assert_eq!(
            r.key_spec,
            XorKeySpec::ByteVar(ByteVarSpec {
                name: "xkey".to_string(),
                width: None
            })
        );
        assert_eq!(r.xor_offset, None);
        // explicit width, with a decode offset preceding the variable key
        let r = xor_parse_options("offset 2,var xkey 4").unwrap();
        assert_eq!(
            r.key_spec,
            XorKeySpec::ByteVar(ByteVarSpec {
                name: "xkey".to_string(),
                width: Some(4)
            })
        );
        assert_eq!(r.xor_offset, Some(2));
        // malformed var specs are rejected (details tested in varkey)
        assert!(xor_parse_options("var").is_none());
        assert!(xor_parse_options("var xkey wide").is_none());
        // no separating whitespace is not a var spec; falls through to hex
        assert!(xor_parse_options("varxkey").is_none());
    }

    #[test]
    fn test_parse_empty() {
        assert!(xor_parse_options("").is_none());
    }

    #[test]
    fn test_parse_offset_missing_key() {
        assert!(xor_parse_options("offset 1,").is_none());
    }

    #[test]
    fn test_parse_offset_no_comma() {
        assert!(xor_parse_options("offset 1").is_none());
    }

    #[test]
    fn test_parse_empty_hex_key() {
        assert!(try_parse_hex_key("").is_none());
    }

    #[test]
    fn test_parse_hex_key_odd_length() {
        assert!(try_parse_hex_key("abc").is_none());
    }

    #[test]
    fn test_parse_variable_missing_offset() {
        assert!(xor_parse_options("extract 1").is_none());
    }

    #[test]
    fn test_parse_variable_nbytes_overflow() {
        // 256 does not fit in u8.
        assert!(xor_parse_options("extract 256 0").is_none());
    }

    #[test]
    fn test_xor_transform_no_offset() {
        let input = b"example.com";
        let mut out = vec![0u8; input.len()];
        let key = hex::decode("0a0DC8ff").unwrap();
        xor_transform_do(input, &mut out, &key, 0);
        assert_eq!(out, b"ou\xa9\x92za\xad\xd1ib\xa5");
    }

    #[test]
    fn test_xor_transform_with_offset() {
        let key_byte = 0x42u8;
        let plaintext = b"hello";
        let mut body = vec![key_byte];
        for &b in plaintext {
            body.push(b ^ key_byte);
        }
        let mut out = vec![0u8; body.len()];
        xor_transform_do(&body, &mut out, &[key_byte], 1);
        assert_eq!(out[0], key_byte);
        assert_eq!(&out[1..], plaintext);
    }

    #[test]
    fn test_xor_transform_roundtrip() {
        // XOR is its own inverse: applying the same key twice recovers the original.
        let input = b"example.com";
        let key = hex::decode("0a0DC8ff").unwrap();
        let mut encrypted = vec![0u8; input.len()];
        xor_transform_do(input, &mut encrypted, &key, 0);
        let mut recovered = vec![0u8; encrypted.len()];
        xor_transform_do(&encrypted, &mut recovered, &key, 0);
        assert_eq!(recovered, input);
    }

    // Build an id_buf for a variable (in-buffer) key the same way build_xor_data does.
    fn make_id_buf_var(key_offset: u16, nbytes: u8, xor_offset: u32) -> Vec<u8> {
        let [lo, hi] = key_offset.to_le_bytes();
        let mut buf = vec![0x01, lo, hi, nbytes];
        buf.extend_from_slice(&xor_offset.to_le_bytes());
        buf
    }

    // Build an id_buf for a static key the same way build_xor_data does.
    fn make_id_buf_static(key: &[u8], xor_offset: u32) -> Vec<u8> {
        let mut buf = vec![0x00];
        buf.extend_from_slice(key);
        buf.extend_from_slice(&xor_offset.to_le_bytes());
        buf
    }

    #[test]
    fn test_xor_id_variable_key() {
        // key_offset=0, nbytes=1, xor_offset=0 → [0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]
        let data = build_xor_data(
            XorKeySource::Variable(VariableKeyLocation {
                offset: 0,
                nbytes: 1,
            }),
            0,
        );
        assert_eq!(data.id_buf, make_id_buf_var(0, 1, 0));
        let ctx_ptr: *const c_void = &data as *const _ as *const c_void;
        let mut data_ptr: *const u8 = std::ptr::null();
        let mut length: u32 = 0;
        unsafe {
            xor_id(&mut data_ptr, &mut length, ctx_ptr as *mut c_void);
            assert!(!data_ptr.is_null());
            assert_eq!(length, 8);
            assert_eq!(
                std::slice::from_raw_parts(data_ptr, 8),
                &[0x01u8, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]
            );
        }
    }

    #[test]
    fn test_xor_id_variable_key_large_offset() {
        // key_offset=300 (0x012c LE = [0x2c, 0x01]), nbytes=4, xor_offset=0
        let data = build_xor_data(
            XorKeySource::Variable(VariableKeyLocation {
                offset: 300,
                nbytes: 4,
            }),
            0,
        );
        assert_eq!(
            data.id_buf,
            &[0x01u8, 0x2c, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn test_xor_id_variable_key_nonzero_xor_offset() {
        // Two rules with the same key location but different xor_offset must
        // produce distinct id_bufs and therefore get independent buffers.
        let id_a = make_id_buf_var(0, 1, 0);
        let id_b = make_id_buf_var(0, 1, 5);
        assert_ne!(id_a, id_b);
    }

    #[test]
    fn test_xor_id_byte_var() {
        // byte_extract/byte_math key: kind 0x02, a unique instance number,
        // xor_offset. Two transforms using the same slot and width must not
        // share an identity, since their key values can differ at runtime.
        let key = ByteVarKey {
            local_id: 3,
            nbytes: 4,
        };
        let data = build_xor_data(XorKeySource::ByteVar(key), 0);
        assert_eq!(data.id_buf.len(), 1 + 8 + 4);
        assert_eq!(data.id_buf[0], 0x02);
        assert_eq!(&data.id_buf[9..], &[0x00, 0x00, 0x00, 0x00]);
        let other = build_xor_data(XorKeySource::ByteVar(key), 0);
        assert_ne!(data.id_buf, other.id_buf);
        // distinct from a static key whose bytes happen to match
        let stat = build_xor_data(XorKeySource::Static(vec![0x03, 0x04]), 0);
        assert_ne!(data.id_buf, stat.id_buf);
        // distinct from an in-buffer variable key with matching numbers
        let var = build_xor_data(
            XorKeySource::Variable(VariableKeyLocation {
                offset: 3,
                nbytes: 4,
            }),
            0,
        );
        assert_ne!(data.id_buf, var.id_buf);
    }

    #[test]
    fn test_var_key_transform() {
        // Buffer: [key_byte, encoded[0], encoded[1], ...]
        // Key is 1 byte at offset 0; XOR starts at offset 1.
        let key_byte = 0x42u8;
        let plaintext = b"world";
        let mut buf = vec![key_byte];
        buf.extend(plaintext.iter().map(|&b| b ^ key_byte));

        let loc = VariableKeyLocation {
            offset: 0,
            nbytes: 1,
        };
        let key = variable_key_bytes(&buf, &loc).expect("key should be in bounds");

        let mut out = vec![0u8; buf.len()];
        xor_transform_do(&buf, &mut out, key, 1);

        assert_eq!(out[0], key_byte);
        assert_eq!(&out[1..], plaintext.as_ref());
    }

    #[test]
    fn test_xor_id() {
        // Static key [1,2,3,4,5] with xor_offset=0: id = [0x00, key_bytes..., 0,0,0,0]
        let key = vec![1u8, 2, 3, 4, 5];
        let data = build_xor_data(XorKeySource::Static(key.clone()), 0);
        assert_eq!(data.id_buf, make_id_buf_static(&key, 0));

        let ctx_ptr: *const c_void = &data as *const _ as *const c_void;
        let mut data_ptr: *const u8 = std::ptr::null();
        let mut length: u32 = 0;

        unsafe {
            xor_id(&mut data_ptr, &mut length, ctx_ptr as *mut c_void);
            assert!(!data_ptr.is_null());
            assert_eq!(length, 10);
            let actual = std::slice::from_raw_parts(data_ptr, length as usize);
            assert_eq!(actual, &[0, 1, 2, 3, 4, 5, 0, 0, 0, 0]);
        }
    }

    #[test]
    fn test_xor_id_static_key_nonzero_xor_offset() {
        // Two rules with the same static key but different xor_offset must
        // produce distinct identities.
        let key = vec![0x42u8];
        let id_a = make_id_buf_static(&key, 0);
        let id_b = make_id_buf_static(&key, 1);
        assert_ne!(id_a, id_b);
    }

    #[test]
    fn test_xor_id_static_vs_variable_no_collision() {
        // A 3-byte static key whose bytes happen to equal [offset_lo, offset_hi, nbytes]
        // of a variable key must still produce a distinct identity.
        let key = vec![0x00u8, 0x00, 0x01];
        let static_id = make_id_buf_static(&key, 0);
        let var_id = make_id_buf_var(0, 1, 0);
        assert_ne!(static_id, var_id);
    }

    #[test]
    fn test_var_key_inplace_overlap() {
        // Reproduces the in-place case: the key (offset 0, 1 byte) lies inside
        // the decoded region (xor_offset 0). The key must be copied before
        // decoding -- otherwise writing out[0] corrupts the key for every
        // subsequent byte and the plaintext is never recovered.
        let key_byte = 0x42u8;
        let plaintext = b"infected";
        let mut buf = vec![key_byte];
        buf.extend(plaintext.iter().map(|&b| b ^ key_byte));

        let loc = VariableKeyLocation {
            offset: 0,
            nbytes: 1,
        };
        let key = variable_key_bytes(&buf, &loc).unwrap().to_vec(); // copy, as the fix does

        for i in 0..buf.len() {
            buf[i] ^= key[i % key.len()]; // XOR in place over the whole buffer
        }
        assert_eq!(buf[0], 0x00);
        assert_eq!(&buf[1..], plaintext);
    }

    #[test]
    fn test_parse_offset_hex_quoted() {
        // The inner hex key in "offset N,..." may be quoted; strip_quotes must handle it.
        let r = xor_parse_options("offset 4,\"0d0ac8ff\"").unwrap();
        assert_eq!(r.key_spec, XorKeySpec::Hex(vec![0x0d, 0x0a, 0xc8, 0xff]));
        assert_eq!(r.xor_offset, Some(4));
    }
}
