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

//! # Windows PE Detection Module
//!
//! This module provides the `exec.windows` detection keyword for identifying Windows Portable
//! Executable (PE) files in network traffic. The keyword inspects file data buffers to validate
//! PE structure and match on header metadata.
//!
//! ## Overview
//!
//! Windows PE files are the standard executable format for Windows operating systems. They consist of:
//! - A DOS header beginning with the "MZ" signature (0x5A4D)
//! - A DOS stub program
//! - A PE header beginning with the "PE\0\0" signature (0x00004550)
//! - COFF header and optional header containing metadata
//! - Section headers and section data
//!
//! ## PE File Structure Validation
//!
//! A valid PE file must satisfy:
//! 1. **DOS Header Magic**: First 2 bytes must be "MZ" (0x4D 0x5A)
//! 2. **Minimum Size**: At least 64 bytes for the DOS header
//! 3. **PE Offset**: Valid offset at bytes 60-63 (little-endian) pointing to PE signature
//! 4. **PE Signature**: "PE\0\0" (0x50 0x45 0x00 0x00) at the PE offset location
//! 5. **Reasonable Bounds**: PE offset must be within file size and not exceed
//!    1 MiB (`PE_HOLD_MAX`)
//!
//! ## Use Cases
//!
//! - **Malware Detection**: Identify potential malware executables in HTTP/SMTP traffic
//! - **Policy Enforcement**: Block executable downloads in corporate environments
//! - **Threat Hunting**: Track PE file transfers for forensic analysis
//! - **File Classification**: Categorize and log Windows executable traffic
//!
//! ## Performance Considerations
//!
//! - The keyword works best when combined with content matches to pre-filter data
//! - Use with `file.data` buffer for HTTP/SMTP file transfers
//! - Consider file size limits to avoid processing very large files
//!
//! ## References
//!
//! - Microsoft PE/COFF Specification
//! - [PE Format Documentation](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

use crate::detect::uint::{detect_match_uint, detect_parse_uint, DetectUintData};
#[cfg(test)]
use crate::jsonbuilder::{JsonBuilder, JsonError};
use der_parser::asn1_rs::{Any, Class, FromDer};
use regex::{Regex, RegexBuilder};
use sha1::{Digest, Sha1};
use std::collections::HashSet;
use std::ffi::CStr;
use std::fmt::Write as _;
use std::os::raw::{c_char, c_int};
use suricata_sys::sys::{
    DetectEngineCtx, DetectEngineThreadCtx, File, Flow, SCDetectHelperFileKeywordRegister,
    SCDetectHelperGetFilesBufferId, SCDetectSignatureSetFileInspect, SCFileGetData,
    SCSigMatchAppendSMToList, SCSigTableFileLiteElmt, SigMatchCtx, Signature,
    SIGMATCH_OPTIONAL_OPT,
};
use x509_parser::prelude::X509Certificate;

extern "C" {
    fn SCFilePeCacheGet(file: *const File) -> *mut std::os::raw::c_void;
    fn SCFilePeCacheSet(file: *mut File, cache: *mut std::os::raw::c_void);
    fn SCFileIsClosed(file: *const File) -> bool;
    fn SCFileEnablePeCacheUpdate();
    fn SCFilePeHoldRef();
    fn SCFilePeHoldUnref();
}

/// Result of looking for a table or resource in the data seen so far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Located<T> {
    /// Present and read.
    Found(T),
    /// Not in the file.
    Absent,
    /// Not decidable yet: it lies past the data seen so far.
    Unknown,
}

impl<T> Located<T> {
    pub(crate) fn is_unknown(&self) -> bool {
        matches!(self, Located::Unknown)
    }

    /// Treat `Unknown` as `Absent` once no more data will arrive.
    fn settle(self, closed: bool) -> Located<T> {
        match self {
            Located::Unknown if closed => Located::Absent,
            other => other,
        }
    }
}

/// Whether the data seen so far starts with a valid PE header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PeStatus {
    /// Valid MZ + PE\0\0 pair; holds the PE header offset.
    Valid(usize),
    /// Not a PE file.
    Invalid,
    /// Too little data to tell yet.
    NeedMore,
}

/// Check whether `data` starts with a valid MZ + PE\0\0 header pair.
///
/// Returns `NeedMore` while `data` is too short to decide.
pub(crate) fn pe_validate_status(data: &[u8]) -> PeStatus {
    if data.len() < 2 {
        return PeStatus::NeedMore;
    }
    if data[0] != b'M' || data[1] != b'Z' {
        return PeStatus::Invalid;
    }
    if data.len() < 64 {
        return PeStatus::NeedMore;
    }
    let pe_offset = u32::from_le_bytes([data[60], data[61], data[62], data[63]]) as usize;
    // The loader accepts a PE header far into the file; past what is kept of
    // a file for the parse it can never be read.
    if pe_offset > PE_HOLD_MAX {
        return PeStatus::Invalid;
    }
    if pe_offset + 4 > data.len() {
        return PeStatus::NeedMore;
    }
    if &data[pe_offset..pe_offset + 4] != b"PE\0\0" {
        return PeStatus::Invalid;
    }
    PeStatus::Valid(pe_offset)
}

/// Validate a PE file and return the PE header offset on success.
///
/// Returns `Some(pe_offset)` when the data contains a valid MZ + PE\0\0
/// signature pair, `None` otherwise.  Callers should reuse the returned
/// offset instead of re-reading bytes 60-63.
pub(crate) fn pe_validate(data: &[u8]) -> Option<usize> {
    match pe_validate_status(data) {
        PeStatus::Valid(pe_offset) => Some(pe_offset),
        _ => None,
    }
}

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Read optional-header data directory entry `index` as `(address, size)`.
///
/// `Absent` when the optional header has no such entry: the magic is not
/// PE32 or PE32+, NumberOfRvaAndSizes does not reach `index`, or the entry
/// lies past SizeOfOptionalHeader. `Unknown` when the entry is past the data.
fn data_dir_entry(data: &[u8], pe_offset: usize, index: usize) -> Located<(u32, u32)> {
    let opt = pe_offset + 24;
    let (opt_size, magic) = match (read_u16(data, pe_offset + 20), read_u16(data, opt)) {
        (Some(size), Some(magic)) => (size as usize, magic),
        _ => return Located::Unknown,
    };
    let (num_off, dir_off) = match magic {
        0x10b => (opt + 0x5C, opt + 0x60), // PE32
        0x20b => (opt + 0x6C, opt + 0x70), // PE32+
        _ => return Located::Absent,
    };
    let entry = dir_off + index * 8;
    if entry + 8 > opt + opt_size {
        return Located::Absent;
    }
    match read_u32(data, num_off) {
        Some(n) if (n as usize) <= index => return Located::Absent,
        Some(_) => {}
        None => return Located::Unknown,
    }
    match (read_u32(data, entry), read_u32(data, entry + 4)) {
        (Some(addr), Some(size)) => Located::Found((addr, size)),
        _ => Located::Unknown,
    }
}

/// Parse PE header and extract metadata.
///
/// Extracts COFF and Optional header information from a validated PE file.
/// Uses bounds-checked reads so truncated files return zero for missing fields.
/// Returns None if the data is not a valid PE.
///
/// Fields that require deep parsing (`num_imports`, `num_exports`,
/// `has_wx_section`) are initialized to zero/false and must be filled
/// by the caller if needed.
pub(crate) fn parse_pe_metadata(data: &[u8]) -> Option<SCDetectPeMetadata> {
    let pe_offset = pe_validate(data)?;

    let safe_u16_at = |offset: usize| -> u16 {
        if offset + 2 <= data.len() {
            u16::from_le_bytes([data[offset], data[offset + 1]])
        } else {
            0
        }
    };
    let safe_u32_at = |offset: usize| -> u32 {
        if offset + 4 <= data.len() {
            u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ])
        } else {
            0
        }
    };

    let optional_header_offset = pe_offset + 24;

    Some(SCDetectPeMetadata {
        valid: true,
        pe_offset: pe_offset as u32,
        architecture: safe_u16_at(pe_offset + 4),
        num_sections: safe_u16_at(pe_offset + 6),
        timestamp: safe_u32_at(pe_offset + 8),
        characteristics: safe_u16_at(pe_offset + 22),
        magic: safe_u16_at(optional_header_offset),
        entry_point_rva: safe_u32_at(optional_header_offset + 0x10),
        size_of_image: safe_u32_at(optional_header_offset + 0x38),
        size_of_headers: safe_u32_at(optional_header_offset + 0x3C),
        checksum: safe_u32_at(optional_header_offset + 0x40),
        subsystem: safe_u16_at(optional_header_offset + 0x44),
        dll_characteristics: safe_u16_at(optional_header_offset + 0x46),
        num_imports: 0,
        num_exports: 0,
        has_wx_section: false,
        has_signature: parse_pe_cert_table(data, pe_offset).is_some(),
        imports_unknown: false,
        exports_unknown: false,
    })
}

/// Locate the Certificate Table (optional-header data directory entry 4).
///
/// Unlike every other data directory entry, the Certificate Table's first
/// dword is a **file offset** (not an RVA) to the `WIN_CERTIFICATE` structure,
/// and the second dword is its total size.  Because the entry lives in the
/// optional header near the front of the file, presence is detectable even on
/// a partial capture (the certificate bytes themselves sit at the file's end).
///
/// Returns `Some((file_offset, size))` when a non-empty certificate table is
/// present, `None` otherwise.
pub(crate) fn parse_pe_cert_table(data: &[u8], pe_offset: usize) -> Option<(usize, usize)> {
    // Certificate Table is data directory entry 4.
    match data_dir_entry(data, pe_offset, 4) {
        Located::Found((off, size)) if off != 0 && size != 0 => Some((off as usize, size as usize)),
        _ => None,
    }
}

// ============================================================================
// Authenticode signing-certificate parsing
// ============================================================================

/// Identity fields extracted from one embedded signing certificate.
///
/// `serial` is colon-separated uppercase hex of the serial bytes with the
/// leading ASN.1 sign byte removed, and `thumbprint` is the uppercase hex
/// SHA-1 of the DER certificate with no separators (the Windows
/// "thumbprint"). Both differ from the TLS logger, which keeps the sign byte
/// in the serial and separates the fingerprint with colons.
/// `subject`/`issuer` are the names as x509-parser prints them, in
/// certificate order.
#[derive(Debug, Clone)]
pub(crate) struct PeCertInfo {
    pub(crate) subject: String,
    pub(crate) issuer: String,
    pub(crate) serial: String,
    pub(crate) thumbprint: String,
}

fn cert_info_from_x509(cert: &X509Certificate, der: &[u8]) -> PeCertInfo {
    // Strip the leading ASN.1 sign byte so the serial matches the display form
    // used by openssl, Windows, and threat-intel feeds (a leading 0x00 is only
    // present to keep the DER INTEGER positive).
    let mut raw = cert.raw_serial();
    while raw.len() > 1 && raw[0] == 0 {
        raw = &raw[1..];
    }
    let serial = raw
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":");
    let mut thumbprint = String::new();
    for b in Sha1::digest(der).iter() {
        let _ = write!(thumbprint, "{:02X}", b);
    }
    PeCertInfo {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        serial,
        thumbprint,
    }
}

/// Extract the embedded X.509 certificates from a PKCS#7 SignedData blob.
///
/// Authenticode wraps a PKCS#7 `SignedData` whose `certificates [0] IMPLICIT
/// SET OF Certificate` field carries the signing cert (and usually its chain).
/// x509-parser 0.16 has no PKCS#7 helper, so `der-parser` walks the ASN.1
/// to reach that SET, and each concatenated `Certificate` is parsed with
/// `X509Certificate::from_der`.  Structure:
///
/// ```text
/// ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT SignedData }
/// SignedData  ::= SEQUENCE { version, digestAlgorithms SET, encapContentInfo,
///                            certificates [0] IMPLICIT SET OPTIONAL, ... }
/// ```
///
/// The certificates borrow `p7`, so it must outlive the returned `X509Certificate`
/// values; each is converted into an owned [`PeCertInfo`] before returning.
pub(crate) fn parse_pkcs7_certs(p7: &[u8]) -> Vec<PeCertInfo> {
    let mut out = Vec::new();

    // ContentInfo SEQUENCE.
    let ci = match Any::from_der(p7) {
        Ok((_, a)) if a.header.tag().0 == 16 => a,
        _ => return out,
    };
    // contentType OID, then content [0] EXPLICIT.
    let (rem, _oid) = match Any::from_der(ci.data) {
        Ok(v) => v,
        Err(_) => return out,
    };
    let c0 = match Any::from_der(rem) {
        Ok((_, a)) if a.header.class() == Class::ContextSpecific && a.header.tag().0 == 0 => a,
        _ => return out,
    };
    // Inside [0] EXPLICIT is the SignedData SEQUENCE.
    let sd = match Any::from_der(c0.data) {
        Ok((_, a)) if a.header.tag().0 == 16 => a,
        _ => return out,
    };
    // Walk SignedData fields, capturing the [0] IMPLICIT certificates SET and the
    // signerInfos SET (the trailing universal SET; digestAlgorithms is an earlier
    // SET, so keeping the last one selects signerInfos).
    let mut rem = sd.data;
    let mut cert_bytes: Option<&[u8]> = None;
    let mut signer_infos: Option<&[u8]> = None;
    while let Ok((next, elem)) = Any::from_der(rem) {
        if elem.header.class() == Class::ContextSpecific && elem.header.tag().0 == 0 {
            cert_bytes = Some(elem.data);
        } else if elem.header.class() == Class::Universal && elem.header.tag().0 == 17 {
            signer_infos = Some(elem.data);
        }
        if next.len() >= rem.len() {
            break; // no forward progress; bail
        }
        rem = next;
    }
    let mut certs = match cert_bytes {
        Some(b) => b,
        None => return out,
    };

    // The signer's issuerAndSerialNumber identifies the leaf certificate.
    let signer_serial = signer_infos.and_then(parse_signer_serial);
    let mut signer_idx: Option<usize> = None;

    // The SET content is concatenated Certificate SEQUENCEs.
    let mut guard = 0;
    while !certs.is_empty() && guard < 64 {
        guard += 1;
        let before = certs.len();
        match X509Certificate::from_der(certs) {
            Ok((rest, cert)) => {
                let der = &certs[..before - rest.len()];
                if signer_idx.is_none() {
                    if let Some(ref s) = signer_serial {
                        if cert.raw_serial() == s.as_slice() {
                            signer_idx = Some(out.len());
                        }
                    }
                }
                out.push(cert_info_from_x509(&cert, der));
                certs = rest;
            }
            Err(_) => break,
        }
    }

    // Put the signer (leaf) certificate first so logging reports the actual
    // signer rather than an arbitrary chain/root certificate.
    if let Some(i) = signer_idx {
        if i != 0 {
            out.swap(0, i);
        }
    }
    out
}

/// Extract the signer's certificate serial number from a PKCS#7 `signerInfos`
/// SET, via the first `SignerInfo`'s `issuerAndSerialNumber`.
///
/// ```text
/// SignerInfo ::= SEQUENCE { version, sid SignerIdentifier, ... }
/// SignerIdentifier ::= CHOICE { issuerAndSerialNumber IssuerAndSerialNumber,
///                               subjectKeyIdentifier [0] ... }
/// IssuerAndSerialNumber ::= SEQUENCE { issuer Name, serialNumber INTEGER }
/// ```
///
/// Returns the raw serial INTEGER bytes (comparable to `X509Certificate::raw_serial`),
/// or `None` for the `subjectKeyIdentifier` choice or on any parse error.
fn parse_signer_serial(signer_infos: &[u8]) -> Option<Vec<u8>> {
    // First SignerInfo (SEQUENCE).
    let (_, si) = Any::from_der(signer_infos).ok()?;
    if si.header.tag().0 != 16 {
        return None;
    }
    // version INTEGER, then sid.
    let (rem, _ver) = Any::from_der(si.data).ok()?;
    let (_, sid) = Any::from_der(rem).ok()?;
    // issuerAndSerialNumber is a universal SEQUENCE; the SKI choice is [0] context.
    if sid.header.class() != Class::Universal || sid.header.tag().0 != 16 {
        return None;
    }
    // issuer Name, then serialNumber INTEGER.
    let (rem2, _issuer) = Any::from_der(sid.data).ok()?;
    let (_, serial) = Any::from_der(rem2).ok()?;
    if serial.header.tag().0 != 2 {
        return None;
    }
    Some(serial.data.to_vec())
}

/// Locate and parse the Authenticode signing certificates of a PE.
///
/// Returns `Absent` when the file is unsigned or the table cannot be parsed,
/// and `Unknown` while the certificate bytes are not all in `data` yet.
pub(crate) fn extract_pe_signature(data: &[u8], pe_offset: usize) -> Located<Vec<PeCertInfo>> {
    let (cert_off, cert_size) = match data_dir_entry(data, pe_offset, 4) {
        Located::Found((off, size)) if off != 0 && size != 0 => (off as usize, size as usize),
        Located::Unknown => return Located::Unknown,
        _ => return Located::Absent,
    };
    // WIN_CERTIFICATE: dwLength(4) + wRevision(2) + wCertificateType(2) + PKCS#7 DER.
    if cert_size < 8 {
        return Located::Absent;
    }
    let end = match cert_off.checked_add(cert_size) {
        Some(end) => end,
        None => return Located::Absent,
    };
    if end > data.len() {
        return Located::Unknown;
    }
    let certs = parse_pkcs7_certs(&data[cert_off + 8..end]);
    if certs.is_empty() {
        Located::Absent
    } else {
        Located::Found(certs)
    }
}

// ============================================================================
// VERSIONINFO resource parsing (file_version)
// ============================================================================

/// Find a child entry in an `IMAGE_RESOURCE_DIRECTORY` at `dir_off`.
///
/// When `want_id` is set, returns the ID entry matching it; otherwise the first
/// entry.  Returns `(child_offset_relative_to_resource_base, is_subdirectory)`,
/// or `Unknown` when the directory runs past the data.
fn resource_dir_find(data: &[u8], dir_off: usize, want_id: Option<u16>) -> Located<(u32, bool)> {
    // IMAGE_RESOURCE_DIRECTORY: 12-byte header, then NamedEntries/IdEntries counts.
    // Offsets come from the file: saturate so a 32-bit build reads past the
    // data instead of wrapping.
    let (named, ids) = match (
        read_u16(data, dir_off.saturating_add(12)),
        read_u16(data, dir_off.saturating_add(14)),
    ) {
        (Some(n), Some(i)) => (n, i),
        _ => return Located::Unknown,
    };
    let total = (named as usize + ids as usize).min(1024);
    let entries = dir_off.saturating_add(16);
    for i in 0..total {
        let e = entries.saturating_add(i * 8);
        let (name, offset) = match (read_u32(data, e), read_u32(data, e.saturating_add(4))) {
            (Some(n), Some(o)) => (n, o),
            _ => return Located::Unknown,
        };
        let is_subdir = offset & 0x8000_0000 != 0;
        let child = offset & 0x7fff_ffff;
        match want_id {
            // ID entries have the high bit of `name` clear (named entries set it).
            Some(id) => {
                if name & 0x8000_0000 == 0 && (name as u16) == id {
                    return Located::Found((child, is_subdir));
                }
            }
            None => return Located::Found((child, is_subdir)),
        }
    }
    Located::Absent
}

/// Locate the `VS_VERSIONINFO` blob in the resource directory.
///
/// Walks data directory entry 2 (resources) down `RT_VERSION` (16) → name →
/// language to the leaf `IMAGE_RESOURCE_DATA_ENTRY`, and returns the file
/// `(start, end)` of the `VS_VERSIONINFO` structure. `Unknown` while part of
/// that walk or the blob itself is past the data; `sections_complete` tells
/// whether an RVA no section maps means "absent" or "section table not seen".
fn locate_version_resource(
    data: &[u8], pe_offset: usize, sections: &[SectionInfo], sections_complete: bool,
) -> Located<(usize, usize)> {
    let headers = pe_size_of_headers(data, pe_offset);
    let unmapped = || {
        if sections_complete {
            Located::Absent
        } else {
            Located::Unknown
        }
    };
    // Resource Table is data directory entry 2 (an RVA).
    let res_rva = match data_dir_entry(data, pe_offset, 2) {
        Located::Found((rva, _)) if rva != 0 => rva,
        Located::Unknown => return Located::Unknown,
        _ => return Located::Absent,
    };
    let res_base = match rva_to_file_offset(res_rva, sections, headers) {
        Some(o) => o,
        None => return unmapped(),
    };

    // Level 1 (type) → RT_VERSION, Level 2 (name), Level 3 (language) → leaf.
    let (l2, s1) = match resource_dir_find(data, res_base, Some(16)) {
        Located::Found(v) => v,
        Located::Absent => return Located::Absent,
        Located::Unknown => return Located::Unknown,
    };
    if !s1 {
        return Located::Absent;
    }
    let (l3, s2) = match resource_dir_find(data, res_base.saturating_add(l2 as usize), None) {
        Located::Found(v) => v,
        Located::Absent => return Located::Absent,
        Located::Unknown => return Located::Unknown,
    };
    if !s2 {
        return Located::Absent;
    }
    let (leaf, s3) = match resource_dir_find(data, res_base.saturating_add(l3 as usize), None) {
        Located::Found(v) => v,
        Located::Absent => return Located::Absent,
        Located::Unknown => return Located::Unknown,
    };
    if s3 {
        return Located::Absent; // expected a data-entry leaf, not another directory
    }
    // IMAGE_RESOURCE_DATA_ENTRY: OffsetToData (RVA), Size, CodePage, Reserved.
    let leaf_off = res_base.saturating_add(leaf as usize);
    let (data_rva, size) = match (
        read_u32(data, leaf_off),
        read_u32(data, leaf_off.saturating_add(4)),
    ) {
        (Some(r), Some(s)) => (r, s as usize),
        _ => return Located::Unknown,
    };
    let vi_off = match rva_to_file_offset(data_rva, sections, headers) {
        Some(o) => o,
        None => return unmapped(),
    };
    let end = vi_off.saturating_add(size);
    if size == 0 {
        return Located::Absent;
    }
    if end > data.len() {
        return Located::Unknown;
    }
    Located::Found((vi_off, end))
}

/// Parse the FileVersion from the PE's VERSIONINFO resource, packed into a u64
/// (major<<48 | minor<<32 | build<<16 | revision).
///
/// Finds the `VS_VERSIONINFO` blob with [`locate_version_resource`], scans it
/// for the `VS_FIXEDFILEINFO` signature `0xFEEF04BD` and reads
/// `dwFileVersionMS/LS`. The `.rsrc` section typically sits near the end of the
/// file, so this returns `Unknown` on a partially reassembled buffer.
pub(crate) fn parse_pe_file_version(
    data: &[u8], pe_offset: usize, sections: &[SectionInfo], sections_complete: bool,
) -> Located<u64> {
    let (vi_off, end) = match locate_version_resource(data, pe_offset, sections, sections_complete)
    {
        Located::Found(v) => v,
        Located::Absent => return Located::Absent,
        Located::Unknown => return Located::Unknown,
    };
    // Scan the VS_VERSIONINFO blob for the VS_FIXEDFILEINFO signature.
    let sig = 0xFEEF_04BDu32.to_le_bytes();
    let blob = &data[vi_off..end];
    let pos = match blob.windows(4).position(|w| w == sig) {
        Some(p) => p,
        None => return Located::Absent,
    };
    // dwFileVersionMS at +8, dwFileVersionLS at +12 from the signature.
    let fixed = vi_off + pos;
    match (read_u32(data, fixed + 8), read_u32(data, fixed + 12)) {
        (Some(ms), Some(ls)) if fixed + 16 <= end => {
            Located::Found(((ms as u64) << 32) | (ls as u64))
        }
        _ => Located::Absent,
    }
}

/// Round `x` up to a 4-byte boundary (VERSIONINFO nodes are DWORD-aligned).
fn align4(x: usize) -> usize {
    (x + 3) & !3
}

/// Decode a little-endian UTF-16 byte slice to a String, stopping at the first
/// NUL. Lossy on malformed input so a hostile resource cannot cause an error.
fn utf16le_to_string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

/// Longest VERSIONINFO key kept, in UTF-16 units. Real keys such as
/// OriginalFilename are well under this.
const VI_KEY_MAX: usize = 64;
/// Longest VERSIONINFO value kept, in UTF-16 units.
const VI_VALUE_MAX: usize = 512;
/// Most decoded VERSIONINFO string bytes kept per file.
const VI_TOTAL_MAX: usize = 16 * 1024;

/// Parse one VERSIONINFO node header at `p` (bounded by `end` and by the
/// node's own `wLength`).
///
/// Every node is `wLength(2) wValueLength(2) wType(2)` then a NUL-terminated
/// UTF-16 `szKey`, padded to a DWORD. Returns
/// `(w_length, w_value_length, key, value_offset)` where `value_offset` is the
/// DWORD-aligned start of the node's Value/children.
fn vi_node_header(data: &[u8], p: usize, end: usize) -> Option<(usize, usize, String, usize)> {
    if p + 6 > end {
        return None;
    }
    let w_length = u16::from_le_bytes([data[p], data[p + 1]]) as usize;
    let w_value_length = u16::from_le_bytes([data[p + 2], data[p + 3]]) as usize;
    let node_end = end.min(p + w_length.max(6));
    let key_start = p + 6;
    let mut k = key_start;
    while k + 2 <= node_end {
        if u16::from_le_bytes([data[k], data[k + 1]]) == 0 {
            break;
        }
        k += 2;
    }
    let key = utf16le_to_string(&data[key_start..k.min(key_start + VI_KEY_MAX * 2)]);
    Some((w_length, w_value_length, key, align4(k + 2)))
}

/// Parse the StringFileInfo key/value strings from the PE VERSIONINFO resource.
///
/// Walks `VS_VERSIONINFO` → `StringFileInfo` → `StringTable`(s) → `String`
/// entries, returning `(key, value)` pairs (e.g. `("CompanyName", "...")`).
/// Values are read as NUL-terminated UTF-16 (this avoids relying on
/// `wValueLength`, which some producers count in words and others in
/// bytes). Everything is bounds-checked and capped.
pub(crate) fn parse_pe_version_strings(
    data: &[u8], pe_offset: usize, sections: &[SectionInfo], sections_complete: bool,
) -> Located<Vec<(String, String)>> {
    let mut out = Vec::new();
    let (vi_off, end) = match locate_version_resource(data, pe_offset, sections, sections_complete)
    {
        Located::Found(v) => v,
        Located::Absent => return Located::Absent,
        Located::Unknown => return Located::Unknown,
    };
    // VS_VERSIONINFO node: Value is VS_FIXEDFILEINFO (w_value_length bytes).
    let (vi_len, vi_vlen, _vi_key, vi_after_key) = match vi_node_header(data, vi_off, end) {
        Some(v) => v,
        None => return Located::Found(out),
    };
    let vi_end = (vi_off + vi_len).min(end);
    // Children (StringFileInfo / VarFileInfo) follow the fixed-info value.
    let mut cp = align4(vi_after_key + vi_vlen);
    let mut cg = 0;
    let mut total = 0;
    'children: while cp + 6 <= vi_end && cg < 32 {
        cg += 1;
        let (clen, _cvlen, ckey, cafter) = match vi_node_header(data, cp, vi_end) {
            Some(v) => v,
            None => break,
        };
        if clen == 0 {
            break;
        }
        let cend = (cp + clen).min(vi_end);
        if ckey == "StringFileInfo" {
            // Children are StringTable nodes (one per language/codepage).
            let mut tp = cafter;
            let mut tg = 0;
            while tp + 6 <= cend && tg < 64 {
                tg += 1;
                let (tlen, _tvlen, _tkey, tafter) = match vi_node_header(data, tp, cend) {
                    Some(v) => v,
                    None => break,
                };
                if tlen == 0 {
                    break;
                }
                let tend = (tp + tlen).min(cend);
                // Children are String nodes: szKey = name, Value = UTF-16 string.
                let mut sp = tafter;
                let mut sg = 0;
                while sp + 6 <= tend && sg < 256 && out.len() < 256 {
                    sg += 1;
                    let (slen, _svlen, skey, safter) = match vi_node_header(data, sp, tend) {
                        Some(v) => v,
                        None => break,
                    };
                    if slen == 0 {
                        break;
                    }
                    let send = (sp + slen).min(tend);
                    let value = if safter < send {
                        utf16le_to_string(&data[safter..send.min(safter + VI_VALUE_MAX * 2)])
                    } else {
                        String::new()
                    };
                    if !skey.is_empty() {
                        total += skey.len() + value.len();
                        if total > VI_TOTAL_MAX {
                            break 'children;
                        }
                        out.push((skey, value));
                    }
                    sp = align4(sp + slen);
                }
                tp = align4(tp + tlen);
            }
        }
        cp = align4(cp + clen);
    }
    Located::Found(out)
}

/// A string-match filter: a case-insensitive substring or a compiled regex.
///
/// Rule values wrapped as `/pattern/flags` (flags `i`/`s`/`m`/`x`) compile to a
/// regex; anything else is a lowercased substring. Used by `version_info`.
pub(crate) enum StrMatch {
    Substr(String),
    Regex(Regex),
}

impl StrMatch {
    fn parse(val: &str) -> Option<StrMatch> {
        let v = val.trim().trim_matches('"');
        // Regex form: /pattern/flags with at least the two delimiters.
        if v.len() >= 2 && v.starts_with('/') {
            if let Some(last) = v.rfind('/') {
                if last >= 1 {
                    let pattern = &v[1..last];
                    let mut b = RegexBuilder::new(pattern);
                    for f in v[last + 1..].chars() {
                        match f {
                            'i' => {
                                b.case_insensitive(true);
                            }
                            's' => {
                                b.dot_matches_new_line(true);
                            }
                            'm' => {
                                b.multi_line(true);
                            }
                            'x' => {
                                b.ignore_whitespace(true);
                            }
                            _ => return None,
                        }
                    }
                    return b.build().ok().map(StrMatch::Regex);
                }
            }
        }
        Some(StrMatch::Substr(v.to_lowercase()))
    }

    fn is_match(&self, haystack: &str) -> bool {
        match self {
            StrMatch::Substr(s) => haystack.to_lowercase().contains(s.as_str()),
            StrMatch::Regex(re) => re.is_match(haystack),
        }
    }
}

// ============================================================================
// PE Import Table Parsing
// ============================================================================

/// Minimal section header info needed for RVA-to-file-offset conversion.
pub(crate) struct SectionInfo {
    pub(crate) name: [u8; 8],
    pub(crate) virtual_address: u32,
    pub(crate) virtual_size: u32,
    pub(crate) raw_data_offset: u32,
    pub(crate) raw_data_size: u32,
    pub(crate) characteristics: u32,
}

/// Convert an RVA to a file offset using section headers.
///
/// Walks the section table to find which section contains the RVA, then
/// computes the file offset as: `rva - section.virtual_address + section.raw_data_offset`.
fn rva_to_file_offset(rva: u32, sections: &[SectionInfo], size_of_headers: u32) -> Option<usize> {
    // The loader maps the headers at RVA 0 as they are in the file and the
    // sections over them, so an RVA no section covers but below
    // SizeOfHeaders, such as a table in a PE whose headers span the image, is
    // at the same offset.
    rva_to_offset(rva, sections).or((rva < size_of_headers).then_some(rva as usize))
}

/// SizeOfHeaders from the optional header, or 0 when it is not in the data.
fn pe_size_of_headers(data: &[u8], pe_offset: usize) -> u32 {
    pe_offset
        .checked_add(24 + 0x3C)
        .and_then(|o| read_u32(data, o))
        .unwrap_or(0)
}

/// Convert an RVA to a file offset through the section headers only.
fn rva_to_offset(rva: u32, sections: &[SectionInfo]) -> Option<usize> {
    if sections.len() > RVA_LINEAR_MAX {
        // The loader requires sections in ascending address order, so a
        // long table is searched by address: a file cannot make each lookup
        // walk thousands of sections.
        let i = sections.partition_point(|s| s.virtual_address <= rva);
        return i
            .checked_sub(1)
            .and_then(|i| section_rva_offset(&sections[i], rva));
    }
    sections.iter().find_map(|s| section_rva_offset(s, rva))
}

/// Sections up to this many are searched in table order by [`rva_to_offset`].
const RVA_LINEAR_MAX: usize = 96;

/// File offset of `rva` within `section`, if the section covers it.
fn section_rva_offset(section: &SectionInfo, rva: u32) -> Option<usize> {
    // The loader uses SizeOfRawData when VirtualSize is 0.
    let extent = if section.virtual_size == 0 {
        section.raw_data_size
    } else {
        section.virtual_size
    };
    if rva >= section.virtual_address && rva < section.virtual_address.saturating_add(extent) {
        let delta = rva - section.virtual_address;
        if delta < section.raw_data_size {
            return (section.raw_data_offset as usize).checked_add(delta as usize);
        }
    }
    None
}

/// Parse section headers from a validated PE file.
///
/// Section headers start immediately after the optional header:
/// `pe_offset + 24 + SizeOfOptionalHeader`.
pub(crate) fn parse_section_headers(
    data: &[u8], pe_offset: usize, num_sections: u16,
) -> Vec<SectionInfo> {
    if pe_offset + 24 > data.len() {
        return Vec::new();
    }
    let size_of_optional_header =
        u16::from_le_bytes([data[pe_offset + 20], data[pe_offset + 21]]) as usize;
    let sections_start = pe_offset + 24 + size_of_optional_header;
    // Every header present in the data is read: a cap would let a file hide
    // a section, or a table in it, past the cap. Each header is 40 bytes of
    // data already held, so the table cannot outgrow the data.
    let count = num_sections as usize;
    let mut out = Vec::with_capacity(count.min((data.len() - sections_start.min(data.len())) / 40));
    for i in 0..count {
        let base = sections_start + i * 40;
        if base + 40 > data.len() {
            break;
        }
        let mut name = [0u8; 8];
        name.copy_from_slice(&data[base..base + 8]);
        out.push(SectionInfo {
            name,
            virtual_size: u32::from_le_bytes([
                data[base + 8],
                data[base + 9],
                data[base + 10],
                data[base + 11],
            ]),
            virtual_address: u32::from_le_bytes([
                data[base + 12],
                data[base + 13],
                data[base + 14],
                data[base + 15],
            ]),
            raw_data_size: u32::from_le_bytes([
                data[base + 16],
                data[base + 17],
                data[base + 18],
                data[base + 19],
            ]),
            raw_data_offset: u32::from_le_bytes([
                data[base + 20],
                data[base + 21],
                data[base + 22],
                data[base + 23],
            ]),
            characteristics: u32::from_le_bytes([
                data[base + 36],
                data[base + 37],
                data[base + 38],
                data[base + 39],
            ]),
        });
    }
    out
}

/// Inner import parser that takes a pre-validated PE offset and section headers.
///
/// Avoids redundant `pe_validate` and `parse_section_headers` when the caller
/// has already performed them. Returns an empty list when the PE has no
/// import directory, and `None` when the import table cannot be read: it is
/// malformed, or it or one of its DLL names lies past the end of `data`.
pub(crate) fn parse_pe_imports_with_offset(
    data: &[u8], pe_offset: usize, sections: &[SectionInfo],
) -> Option<ImportList> {
    // Import Directory is data directory entry 1.
    let (import_rva, import_size) = match data_dir_entry(data, pe_offset, 1) {
        Located::Found(v) => v,
        Located::Absent => return Some(ImportList::default()), // no import directory entry
        Located::Unknown => return None,
    };
    if import_rva == 0 || import_size == 0 {
        return Some(ImportList::default()); // PE has no imports
    }

    let headers = pe_size_of_headers(data, pe_offset);
    let import_off = rva_to_file_offset(import_rva, sections, headers)?;

    let mut dlls = ImportList::default();

    // Every entry up to the terminator is read: a cap would let a file hide
    // a DLL past it. The table is bounded by the data.
    for i in 0usize.. {
        // import_off comes from the file; check the sums for 32-bit builds.
        let ent = match import_off.checked_add(i * 20) {
            Some(e) if e.checked_add(20).is_some_and(|end| end <= data.len()) => e,
            _ => return None, // table runs past the data
        };

        // Import Directory entry bytes 12..16 = Name RVA
        let name_rva = u32::from_le_bytes([
            data[ent + 12],
            data[ent + 13],
            data[ent + 14],
            data[ent + 15],
        ]);

        // All-zero entry terminates the table
        if data[ent..ent + 20].iter().all(|&b| b == 0) {
            break;
        }
        if name_rva == 0 {
            continue;
        }

        let name_off = match rva_to_file_offset(name_rva, sections, headers) {
            Some(o) => o,
            None => continue,
        };
        if name_off >= data.len() {
            return None; // name lies past the data
        }

        // Read null-terminated ASCII DLL name (max 260 chars)
        let max_len = 260.min(data.len() - name_off);
        let name_bytes = &data[name_off..name_off + max_len];
        let end = match name_bytes.iter().position(|&b| b == 0) {
            Some(e) => e,
            None if max_len < 260 => return None, // name runs past the data
            None => max_len,
        };
        if end > 0 && std::str::from_utf8(&name_bytes[..end]).is_ok() {
            dlls.push(&name_bytes[..end]);
        }
    }

    dlls.finish();
    Some(dlls)
}

/// Most distinct DLL names an [`ImportList`] keeps as text, for EVE.
pub(crate) const IMPORT_NAMES_KEPT: usize = 256;

/// The DLL names of a PE's import table.
///
/// Every name is matched, but only the first [`IMPORT_NAMES_KEPT`] distinct
/// names are kept as text: a crafted table can point thousands of entries at
/// different offsets of one long string, and a string for each would hold far
/// more memory than the file data.
#[derive(Default)]
pub(crate) struct ImportList {
    /// The first distinct names, lowercase, in table order.
    pub(crate) names: Vec<String>,
    /// Hash of every name, lowercase; sorted and deduplicated by `finish`.
    hashes: Vec<u64>,
    /// Hashes of the names in `names` while parsing, so a repeated name costs
    /// one lookup; emptied by `finish`.
    kept: HashSet<u64>,
    /// Number of import entries with a name, repeats included.
    pub(crate) count: usize,
}

fn import_name_hash(name: &[u8]) -> u64 {
    use std::hash::Hasher;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    let mut buf = [0u8; 64];
    for chunk in name.chunks(buf.len()) {
        let lower = &mut buf[..chunk.len()];
        lower.copy_from_slice(chunk);
        lower.make_ascii_lowercase();
        h.write(lower);
    }
    h.finish()
}

impl ImportList {
    fn push(&mut self, name: &[u8]) {
        let hash = import_name_hash(name);
        self.count += 1;
        self.hashes.push(hash);
        if self.names.len() < IMPORT_NAMES_KEPT && self.kept.insert(hash) {
            self.names
                .push(String::from_utf8_lossy(name).to_ascii_lowercase());
        }
    }

    fn finish(&mut self) {
        self.hashes.sort_unstable();
        self.hashes.dedup();
        self.kept = HashSet::new();
    }

    #[cfg(test)]
    pub(crate) fn from_names(names: &[&str]) -> ImportList {
        let mut l = ImportList::default();
        for n in names {
            l.push(n.as_bytes());
        }
        l.finish();
        l
    }

    /// True when the import table names `name`, compared case-insensitively.
    pub(crate) fn contains(&self, name: &str) -> bool {
        self.hashes
            .binary_search(&import_name_hash(name.as_bytes()))
            .is_ok()
    }
}

/// Parse the export directory to extract the DLL name and number of exported functions.
///
/// Returns `Some((export_name, num_exports))`, with `(None, 0)` when the PE
/// has no export directory, or `None` when the export directory cannot be
/// read: it is malformed or lies past the end of `data`. The export name is
/// the internal DLL name from the export directory (lowercased).
pub(crate) fn parse_pe_exports(
    data: &[u8], pe_offset: usize, sections: &[SectionInfo],
) -> Option<(Option<String>, u32)> {
    // Export directory is data directory entry 0.
    let export_rva = match data_dir_entry(data, pe_offset, 0) {
        Located::Found((rva, _)) => rva,
        Located::Absent => return Some((None, 0)),
        Located::Unknown => return None,
    };
    if export_rva == 0 {
        return Some((None, 0));
    }

    let headers = pe_size_of_headers(data, pe_offset);
    let export_off = rva_to_file_offset(export_rva, sections, headers)?;

    // Export directory table: 40 bytes minimum
    if export_off
        .checked_add(40)
        .is_none_or(|end| end > data.len())
    {
        return None;
    }

    let num_functions = u32::from_le_bytes([
        data[export_off + 20],
        data[export_off + 21],
        data[export_off + 22],
        data[export_off + 23],
    ]);
    let name_rva = u32::from_le_bytes([
        data[export_off + 12],
        data[export_off + 13],
        data[export_off + 14],
        data[export_off + 15],
    ]);

    let export_name = match (name_rva != 0)
        .then(|| rva_to_file_offset(name_rva, sections, headers))
        .flatten()
    {
        None => None,
        Some(off) if off >= data.len() => return None, // name lies past the data
        Some(off) => {
            let max_len = 260.min(data.len() - off);
            let end = match data[off..off + max_len].iter().position(|&b| b == 0) {
                Some(e) => e,
                None if max_len < 260 => return None, // name runs past the data
                None => max_len,
            };
            if end > 0 {
                std::str::from_utf8(&data[off..off + end])
                    .ok()
                    .map(|s| s.to_ascii_lowercase())
            } else {
                None
            }
        }
    };

    Some((export_name, num_functions))
}

/// Check if any section has both WRITE and EXECUTE characteristics.
pub(crate) const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub(crate) const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

pub(crate) fn has_wx_section(sections: &[SectionInfo]) -> bool {
    sections.iter().any(|s| {
        s.characteristics & IMAGE_SCN_MEM_WRITE != 0
            && s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
    })
}

/// Get the printable name of a section header (up to 8 bytes, null-trimmed).
pub(crate) fn section_name_str(name: &[u8; 8]) -> &str {
    let end = name.iter().position(|&b| b == 0).unwrap_or(8);
    std::str::from_utf8(&name[..end]).unwrap_or("")
}

/// Cached PE metadata used to avoid redundant header parsing across
/// multiple sub-keyword evaluations on the same file.
#[repr(C)]
#[derive(Copy, Clone)]
pub(crate) struct SCDetectPeMetadata {
    pub(crate) valid: bool,
    pub(crate) architecture: u16,
    pub(crate) num_sections: u16,
    pub(crate) subsystem: u16,
    pub(crate) characteristics: u16,
    pub(crate) dll_characteristics: u16,
    pub(crate) magic: u16,
    pub(crate) num_imports: u16,
    pub(crate) size_of_image: u32,
    pub(crate) entry_point_rva: u32,
    pub(crate) pe_offset: u32,
    pub(crate) timestamp: u32,
    pub(crate) checksum: u32,
    pub(crate) size_of_headers: u32,
    pub(crate) num_exports: u32,
    pub(crate) has_wx_section: bool,
    pub(crate) has_signature: bool,
    /// True when the import table was not in the data, so `num_imports`
    /// is not known.
    pub(crate) imports_unknown: bool,
    /// True when the export directory was not in the data, so
    /// `num_exports` is not known.
    pub(crate) exports_unknown: bool,
}

impl Default for SCDetectPeMetadata {
    fn default() -> Self {
        Self {
            valid: false,
            architecture: 0,
            num_sections: 0,
            subsystem: 0,
            characteristics: 0,
            dll_characteristics: 0,
            magic: 0,
            num_imports: 0,
            size_of_image: 0,
            entry_point_rva: 0,
            pe_offset: 0,
            timestamp: 0,
            checksum: 0,
            size_of_headers: 0,
            num_exports: 0,
            has_wx_section: false,
            has_signature: false,
            imports_unknown: false,
            exports_unknown: false,
        }
    }
}

// ============================================================================
// Keyword context: parsed options for the exec.windows keyword
// ============================================================================

/// Context structure for the `exec.windows` keyword.
///
/// All options are parsed in Rust by [`SCDetectWindowsPEParse`].
/// The C `FileMatch` callback calls matching logic in Rust.
///
/// Uint filter data is owned by this struct and stored as boxed types.
/// Using `detect_parse_uint::<T>()` directly avoids FFI overhead.
pub struct DetectWindowsPEData {
    architecture: u16,
    pe_type: u16, // magic filter: 0x10b=PE32, 0x20b=PE32+ (0 = no filter)
    size: *mut DetectUintData<u32>,
    sections: *mut DetectUintData<u16>,
    entry_point: *mut DetectUintData<u32>,
    subsystem: *mut DetectUintData<u16>,
    characteristics: *mut DetectUintData<u16>,
    dll_characteristics: *mut DetectUintData<u16>,
    timestamp: *mut DetectUintData<u32>,
    checksum: *mut DetectUintData<u32>,
    size_of_headers: *mut DetectUintData<u32>,
    num_imports: *mut DetectUintData<u16>,
    num_exports: *mut DetectUintData<u32>,
    /// Packed FileVersion filter (VERSIONINFO resource); see `parse_version_filter`.
    file_version: *mut DetectUintData<u64>,
    import_dlls: Option<Vec<String>>,
    section_name: Option<String>,
    export_name: Option<String>,
    section_wx: bool,
    /// Bare flag: require the PE to be Authenticode-signed (non-empty cert table).
    signature: bool,
    /// Signing-certificate identity filters (matched against any embedded cert).
    cert_thumbprint: Option<String>,
    cert_serial: Option<String>,
    cert_subject: Option<String>,
    cert_issuer: Option<String>,
    /// VERSIONINFO StringFileInfo filters (each must match a "Key: Value" entry).
    version_info: Vec<StrMatch>,
    has_filters: bool,
    /// True when the rule uses options beyond the COFF and optional header
    /// fields: the section, import and export tables, the certificate table
    /// or the version resource.
    needs_deep_parse: bool,
}

impl Default for DetectWindowsPEData {
    fn default() -> Self {
        Self {
            architecture: 0,
            pe_type: 0,
            size: std::ptr::null_mut(),
            sections: std::ptr::null_mut(),
            entry_point: std::ptr::null_mut(),
            subsystem: std::ptr::null_mut(),
            characteristics: std::ptr::null_mut(),
            dll_characteristics: std::ptr::null_mut(),
            timestamp: std::ptr::null_mut(),
            checksum: std::ptr::null_mut(),
            size_of_headers: std::ptr::null_mut(),
            num_imports: std::ptr::null_mut(),
            num_exports: std::ptr::null_mut(),
            file_version: std::ptr::null_mut(),
            import_dlls: None,
            section_name: None,
            export_name: None,
            section_wx: false,
            signature: false,
            cert_thumbprint: None,
            cert_serial: None,
            cert_subject: None,
            cert_issuer: None,
            version_info: Vec::new(),
            has_filters: false,
            needs_deep_parse: false,
        }
    }
}

impl Drop for DetectWindowsPEData {
    fn drop(&mut self) {
        unsafe {
            if !self.size.is_null() {
                let _ = Box::from_raw(self.size);
            }
            if !self.sections.is_null() {
                let _ = Box::from_raw(self.sections);
            }
            if !self.entry_point.is_null() {
                let _ = Box::from_raw(self.entry_point);
            }
            if !self.subsystem.is_null() {
                let _ = Box::from_raw(self.subsystem);
            }
            if !self.characteristics.is_null() {
                let _ = Box::from_raw(self.characteristics);
            }
            if !self.dll_characteristics.is_null() {
                let _ = Box::from_raw(self.dll_characteristics);
            }
            if !self.timestamp.is_null() {
                let _ = Box::from_raw(self.timestamp);
            }
            if !self.checksum.is_null() {
                let _ = Box::from_raw(self.checksum);
            }
            if !self.size_of_headers.is_null() {
                let _ = Box::from_raw(self.size_of_headers);
            }
            if !self.num_imports.is_null() {
                let _ = Box::from_raw(self.num_imports);
            }
            if !self.num_exports.is_null() {
                let _ = Box::from_raw(self.num_exports);
            }
            if !self.file_version.is_null() {
                let _ = Box::from_raw(self.file_version);
            }
            // import_dlls, section_name, export_name are Option types and drop automatically
        }
    }
}

/// Parse a uint value and store it as a boxed raw pointer in the given field.
macro_rules! parse_uint_field {
    ($data:expr, $field:ident, $ty:ty, $val:expr) => {{
        if !$data.$field.is_null() {
            return None;
        }
        if let Ok((_, ctx)) = detect_parse_uint::<$ty>($val) {
            $data.$field = Box::into_raw(Box::new(ctx));
        } else {
            return None;
        }
    }};
}

/// Normalize a hex identifier (thumbprint/serial) to uppercase with all
/// non-alphanumeric separators (colons, spaces) removed, so a rule value
/// pasted in any common form compares equal to the parsed certificate value.
fn normalize_hex(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase()
}

/// Drop a `0X` prefix from a normalized hex string.
fn strip_hex_prefix(h: String) -> String {
    match h.strip_prefix("0X") {
        Some(rest) => rest.to_string(),
        None => h,
    }
}

/// Normalize a certificate serial for comparison: separators and a `0x`
/// prefix removed, uppercase, and leading `00` bytes dropped. DER adds a
/// `00` byte to keep a serial with its high bit set positive; the TLS logger
/// keeps that byte, while the PE certificate parser removes it.
fn normalize_serial(s: &str) -> String {
    let mut h = strip_hex_prefix(normalize_hex(s));
    while h.len() > 2 && h.starts_with("00") {
        h.drain(..2);
    }
    h
}

/// Pack a dotted "major.minor.build.revision" string into the same u64 layout
/// used for the parsed FileVersion (missing components default to 0).
fn parse_dotted_version(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let mut nums = [0u16; 4];
    for (i, part) in s.split('.').enumerate() {
        if i >= 4 {
            return None;
        }
        nums[i] = part.trim().parse::<u16>().ok()?;
    }
    Some(
        ((nums[0] as u64) << 48)
            | ((nums[1] as u64) << 32)
            | ((nums[2] as u64) << 16)
            | (nums[3] as u64),
    )
}

/// Parse a `file_version` filter value into `DetectUintData<u64>`.
///
/// Accepts the standard uint operators/ranges but with dotted version operands,
/// e.g. `>6.1.0.0`, `<10.0.0.0`, `6.0.0.0-7.0.0.0`, `=6.1.7601.17514`, or a bare
/// version (equality).  Each dotted operand is packed to its u64 value and the
/// result reassembled into the canonical decimal form understood by
/// [`detect_parse_uint`], reusing its operator/range logic.
fn parse_version_filter(val: &str) -> Option<DetectUintData<u64>> {
    let v = val.trim();
    let (op, rest) = if let Some(r) = v.strip_prefix(">=") {
        (">=", r)
    } else if let Some(r) = v.strip_prefix("<=") {
        ("<=", r)
    } else if let Some(r) = v.strip_prefix("!=") {
        ("!=", r)
    } else if let Some(r) = v.strip_prefix('>') {
        (">", r)
    } else if let Some(r) = v.strip_prefix('<') {
        ("<", r)
    } else if let Some(r) = v.strip_prefix('=') {
        ("=", r)
    } else {
        ("", v)
    };

    let canon = if op.is_empty() {
        if let Some((a, b)) = rest.split_once("<>").or_else(|| rest.split_once('-')) {
            format!("{}-{}", parse_dotted_version(a)?, parse_dotted_version(b)?)
        } else {
            format!("{}", parse_dotted_version(rest)?)
        }
    } else {
        format!("{}{}", op, parse_dotted_version(rest)?)
    };

    detect_parse_uint::<u64>(&canon).ok().map(|(_, ctx)| ctx)
}

fn process_executable_option(data: &mut DetectWindowsPEData, key: &str, val: &str) -> Option<()> {
    match key {
        "arch" => {
            let v = val.to_ascii_lowercase();
            data.architecture = match v.as_str() {
                "x86" | "i386" | "i686" => 0x014C,
                "x86_64" | "x64" | "amd64" => 0x8664,
                "arm" => 0x01C0,
                "arm64" | "aarch64" => 0xAA64,
                _ => return None,
            };
        }
        "size" => parse_uint_field!(data, size, u32, val),
        "sections" => parse_uint_field!(data, sections, u16, val),
        "entry_point" => parse_uint_field!(data, entry_point, u32, val),
        "subsystem" => parse_uint_field!(data, subsystem, u16, val),
        "characteristics" => parse_uint_field!(data, characteristics, u16, val),
        "dll_characteristics" => parse_uint_field!(data, dll_characteristics, u16, val),
        "timestamp" => parse_uint_field!(data, timestamp, u32, val),
        "checksum" => parse_uint_field!(data, checksum, u32, val),
        "size_of_headers" => parse_uint_field!(data, size_of_headers, u32, val),
        "num_imports" => parse_uint_field!(data, num_imports, u16, val),
        "num_exports" => parse_uint_field!(data, num_exports, u32, val),
        "file_version" if !data.file_version.is_null() => return None,
        "file_version" => match parse_version_filter(val) {
            Some(ctx) => data.file_version = Box::into_raw(Box::new(ctx)),
            None => return None,
        },
        "pe_type" => {
            let v = val.trim().to_ascii_lowercase();
            data.pe_type = match v.as_str() {
                "pe32" => 0x10b,
                "pe32+" | "pe32plus" | "pe64" => 0x20b,
                _ => return None,
            };
        }
        "section_name" => {
            data.section_name = Some(val.trim().to_lowercase());
        }
        "export_name" => {
            data.export_name = Some(val.trim().to_ascii_lowercase());
        }
        "section_wx" => {
            data.section_wx = true;
        }
        "signature" => {
            data.signature = true;
        }
        "cert_thumbprint" => {
            data.cert_thumbprint = Some(strip_hex_prefix(normalize_hex(val)));
        }
        "cert_serial" => {
            data.cert_serial = Some(normalize_serial(val));
        }
        "cert_subject" => {
            data.cert_subject = Some(val.trim().trim_matches('"').to_lowercase());
        }
        "cert_issuer" => {
            data.cert_issuer = Some(val.trim().trim_matches('"').to_lowercase());
        }
        "version_info" => {
            data.version_info.push(StrMatch::parse(val)?);
        }
        _ => return None,
    }
    Some(())
}

/// Split the option string on commas that are not inside double quotes.
/// Returns `None` when a quote is not closed.
fn split_options(input: &str) -> Option<Vec<&str>> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    for (i, c) in input.char_indices() {
        match c {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                out.push(&input[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if in_quotes {
        return None;
    }
    out.push(&input[start..]);
    Some(out)
}

/// Parse all options from the exec.windows keyword argument string.
///
/// Handles comma-separated `key value` pairs (standard Suricata style), bare
/// flags (`section_wx`, `signature`) and bare DLL names. A comma inside a
/// double-quoted value does not end the option. An option other than
/// `version_info` or a DLL name may appear once.
///
/// Returns `None` on any parse error; partially allocated uint data
/// is freed automatically via the `Drop` impl on [`DetectWindowsPEData`].
fn parse_executable_options(input: &str) -> Option<DetectWindowsPEData> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Some(DetectWindowsPEData::default());
    }

    let mut data = DetectWindowsPEData::default();
    let mut seen: HashSet<String> = HashSet::new();

    for tok_raw in split_options(trimmed)? {
        let tok = tok_raw.trim();
        if tok.is_empty() {
            continue;
        }
        if !tok.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            return None;
        }
        let (key, val) = match tok.find(|c: char| c.is_ascii_whitespace()) {
            Some(pos) => (tok[..pos].to_ascii_lowercase(), tok[pos..].trim()),
            None => (tok.to_ascii_lowercase(), ""),
        };
        if val.is_empty() && key != "section_wx" && key != "signature" {
            // A bare token containing a dot (e.g. "kernel32.dll") is a
            // DLL import name to match in the PE Import Directory Table.
            if !key.contains('.') {
                return None;
            }
            match &mut data.import_dlls {
                Some(dlls) => dlls.push(key),
                None => data.import_dlls = Some(vec![key]),
            }
            continue;
        }
        if key != "version_info" && !seen.insert(key.clone()) {
            return None;
        }
        process_executable_option(&mut data, &key, val)?;
    }

    data.has_filters = data.architecture != 0
        || !data.size.is_null()
        || !data.sections.is_null()
        || !data.entry_point.is_null()
        || !data.subsystem.is_null()
        || !data.characteristics.is_null()
        || !data.dll_characteristics.is_null()
        || data.import_dlls.is_some()
        || data.pe_type != 0
        || !data.timestamp.is_null()
        || !data.checksum.is_null()
        || !data.size_of_headers.is_null()
        || !data.num_imports.is_null()
        || !data.num_exports.is_null()
        || data.section_name.is_some()
        || data.export_name.is_some()
        || data.section_wx
        || data.signature
        || data.cert_thumbprint.is_some()
        || data.cert_serial.is_some()
        || data.cert_subject.is_some()
        || data.cert_issuer.is_some()
        || !data.file_version.is_null()
        || !data.version_info.is_empty();

    data.needs_deep_parse = data.import_dlls.is_some()
        || !data.num_imports.is_null()
        || !data.num_exports.is_null()
        || data.export_name.is_some()
        || data.section_name.is_some()
        || data.section_wx
        || data.cert_thumbprint.is_some()
        || data.cert_serial.is_some()
        || data.cert_subject.is_some()
        || data.cert_issuer.is_some()
        || !data.file_version.is_null()
        || !data.version_info.is_empty();

    Some(data)
}

/// Parse exec.windows keyword options from a C string.
///
/// Rust owns the context struct: `windows_pe_setup` calls this and attaches
/// the returned pointer to the rule, and `windows_pe_free` frees it with
/// [`SCDetectWindowsPEFree`].
///
/// A NULL `c_arg` means bare `exec.windows;` with no options (default PE
/// validation, no metadata filters).
#[no_mangle]
pub unsafe extern "C" fn SCDetectWindowsPEParse(c_arg: *const c_char) -> *mut DetectWindowsPEData {
    if c_arg.is_null() {
        // No options -> default PE validation only
        return Box::into_raw(Box::new(DetectWindowsPEData::default()));
    }

    let arg = match CStr::from_ptr(c_arg).to_str() {
        Ok(s) => s,
        Err(_) => return std::ptr::null_mut(),
    };

    match parse_executable_options(arg) {
        Some(data) => Box::into_raw(Box::new(data)),
        None => std::ptr::null_mut(),
    }
}

/// Free a [`DetectWindowsPEData`] allocated by [`SCDetectWindowsPEParse`].
///
/// The `Drop` impl on `DetectWindowsPEData` takes care of freeing any
/// boxed uint filter data (`DetectUintData<u32>`, `DetectUintData<u16>`).
#[no_mangle]
pub unsafe extern "C" fn SCDetectWindowsPEFree(ptr: *mut DetectWindowsPEData) {
    if !ptr.is_null() {
        let _ = Box::from_raw(ptr);
    }
}

/// Fill supplementary fields (sections, imports, exports) on an existing metadata struct.
///
/// `None` for a count means its table was not in the data; the count is
/// then marked unknown.
pub(crate) fn detect_meta_full(
    meta: &mut SCDetectPeMetadata, sections: &[SectionInfo], num_imports: Option<u16>,
    num_exports: Option<u32>,
) {
    meta.has_wx_section = has_wx_section(sections);
    meta.num_imports = num_imports.unwrap_or(0);
    meta.imports_unknown = num_imports.is_none();
    meta.num_exports = num_exports.unwrap_or(0);
    meta.exports_unknown = num_exports.is_none();
}

/// Count the parsed import list, saturating at `u16::MAX`.
pub(crate) fn import_count(imports: &Option<ImportList>) -> Option<u16> {
    imports
        .as_ref()
        .map(|v| v.count.min(u16::MAX as usize) as u16)
}

// ============================================================================
// Per-file cache
// ============================================================================

/// Headers and tables of one file, parsed from the data seen so far.
pub(crate) struct PeCore {
    pub(crate) meta: SCDetectPeMetadata,
    pub(crate) sections: Vec<SectionInfo>,
    /// True when the whole section table was in the data.
    pub(crate) sections_complete: bool,
    /// Imported DLL names; `None` while the import table is unknown.
    pub(crate) imports: Option<ImportList>,
    /// Internal DLL name from the export directory, if any.
    pub(crate) export_name: Option<String>,
}

impl PeCore {
    fn invalid() -> PeCore {
        PeCore {
            meta: SCDetectPeMetadata::default(),
            sections: Vec::new(),
            sections_complete: true,
            imports: None,
            export_name: None,
        }
    }
}

/// How much offset-0 data a cached entry was parsed from.
#[derive(Default, Clone, Copy)]
struct Seen {
    len: usize,
    /// No later data can change the entry: the file was closed, or
    /// everything the entry needs was in the data.
    done: bool,
}

impl Seen {
    /// Parse again once the data has doubled since the last parse, or when
    /// the file is closed, so a large file is parsed a few times rather than
    /// on every packet.
    fn stale(&self, len: usize, closed: bool) -> bool {
        !self.done && (closed || len >= self.len.saturating_mul(2).max(1))
    }
}

/// PE data cached on a `File`. Rust owns it; C keeps an opaque pointer and
/// frees it with [`SCFilePeCacheFree`]. Each entry is parsed once and parsed
/// again only when more data from offset 0 can change it.
#[derive(Default)]
pub(crate) struct PeFileCache {
    core: Option<PeCore>,
    core_seen: Seen,
    signature: Option<Located<Vec<PeCertInfo>>>,
    signature_seen: Seen,
    file_version: Option<Located<u64>>,
    file_version_seen: Seen,
    version_info: Option<Located<Vec<(String, String)>>>,
    version_info_seen: Seen,
    /// Version of the detect engine whose exec.windows prefilter last added
    /// its rules for this file. A reloaded engine has not seen the file and
    /// starts with no stored state, so it adds the rules again.
    prefiltered: Option<u32>,
}

/// Which entries besides the headers and tables a caller needs.
#[derive(Clone, Copy, Default)]
pub(crate) struct PeWant {
    pub(crate) signature: bool,
    pub(crate) file_version: bool,
    pub(crate) version_info: bool,
}

impl PeWant {
    pub(crate) const ALL: PeWant = PeWant {
        signature: true,
        file_version: true,
        version_info: true,
    };
}

/// A shared view of one file's cache. An entry the caller did not ask for,
/// or that is not decided yet, is `Unknown` (`Absent` once the file is
/// closed).
pub(crate) struct PeView<'a> {
    pub(crate) core: &'a PeCore,
    pub(crate) signature: Located<&'a [PeCertInfo]>,
    pub(crate) file_version: Located<u64>,
    pub(crate) version_info: Located<&'a [(String, String)]>,
}

/// Parse the headers and tables. `None` while `data` is too short to tell
/// whether this is a PE.
fn parse_core(data: &[u8], closed: bool) -> Option<(PeCore, bool)> {
    let mut meta = match pe_validate_status(data) {
        PeStatus::Valid(_) => parse_pe_metadata(data)?,
        PeStatus::Invalid => return Some((PeCore::invalid(), true)),
        PeStatus::NeedMore if closed => return Some((PeCore::invalid(), true)),
        PeStatus::NeedMore => return None,
    };
    let pe_offset = meta.pe_offset as usize;
    // The header fields and the signature flag come from the COFF and
    // optional headers: while the file is open, wait until both are in the
    // data instead of deciding on the zeros parse_pe_metadata leaves for
    // bytes it could not read.
    if !closed {
        match read_u16(data, pe_offset + 20) {
            Some(opt_size) if pe_offset + 24 + opt_size as usize <= data.len() => {}
            _ => return None,
        }
    }
    let sections = parse_section_headers(data, pe_offset, meta.num_sections);
    let sections_complete = sections.len() == meta.num_sections as usize;
    // Once the section table is complete, a table whose address lies in no
    // section can never be read: count it as absent, not unknown.
    let unmapped = |index: usize| {
        sections_complete
            && matches!(data_dir_entry(data, pe_offset, index),
                Located::Found((rva, _)) if rva != 0 && rva_to_file_offset(rva, &sections, meta.size_of_headers).is_none())
    };
    let imports = parse_pe_imports_with_offset(data, pe_offset, &sections)
        .or_else(|| unmapped(1).then(ImportList::default));
    let exports =
        parse_pe_exports(data, pe_offset, &sections).or_else(|| unmapped(0).then_some((None, 0)));
    let num_exports = exports.as_ref().map(|e| e.1);
    let export_name = exports.and_then(|e| e.0);
    detect_meta_full(&mut meta, &sections, import_count(&imports), num_exports);
    let done = closed || (sections_complete && !meta.imports_unknown && !meta.exports_unknown);
    Some((
        PeCore {
            meta,
            sections,
            sections_complete,
            imports,
            export_name,
        },
        done,
    ))
}

/// Re-parse one cached entry when it is missing or more data can change it.
fn refresh<T>(
    entry: &mut Option<Located<T>>, seen: &mut Seen, len: usize, closed: bool,
    parse: impl FnOnce() -> Located<T>,
) {
    if entry.is_none() || seen.stale(len, closed) {
        let found = parse().settle(closed);
        *seen = Seen {
            len,
            done: !found.is_unknown(),
        };
        *entry = Some(found);
    }
}

impl PeFileCache {
    /// Parse every entry again from `data`, whatever was parsed before.
    fn refresh(&mut self, data: &[u8], closed: bool, want: PeWant) {
        for seen in [
            &mut self.core_seen,
            &mut self.signature_seen,
            &mut self.file_version_seen,
            &mut self.version_info_seen,
        ] {
            seen.len = 0;
        }
        self.update(data, closed, want);
    }

    /// Parse `data` (the file's buffer from offset 0) into the entries
    /// `want` names, where it can add to them.
    fn update(&mut self, data: &[u8], closed: bool, want: PeWant) {
        if self.core.is_none() || self.core_seen.stale(data.len(), closed) {
            if let Some((core, done)) = parse_core(data, closed) {
                self.core = Some(core);
                self.core_seen = Seen {
                    len: data.len(),
                    done,
                };
            }
        }
        let PeFileCache {
            core,
            signature,
            signature_seen,
            file_version,
            file_version_seen,
            version_info,
            version_info_seen,
            ..
        } = self;
        let core = match core {
            Some(c) if c.meta.valid => c,
            _ => return,
        };
        let pe_offset = core.meta.pe_offset as usize;
        if want.signature {
            if core.meta.has_signature {
                refresh(signature, signature_seen, data.len(), closed, || {
                    extract_pe_signature(data, pe_offset)
                });
            } else {
                *signature = Some(Located::Absent);
            }
        }
        if want.file_version {
            refresh(file_version, file_version_seen, data.len(), closed, || {
                parse_pe_file_version(data, pe_offset, &core.sections, core.sections_complete)
            });
        }
        if want.version_info {
            refresh(version_info, version_info_seen, data.len(), closed, || {
                parse_pe_version_strings(data, pe_offset, &core.sections, core.sections_complete)
            });
        }
    }
}

unsafe fn pe_cache<'a>(file: *const File, create: bool) -> Option<&'a mut PeFileCache> {
    if file.is_null() {
        return None;
    }
    if create && SCFilePeCacheGet(file).is_null() {
        let cache = Box::into_raw(Box::<PeFileCache>::default());
        SCFilePeCacheSet(file as *mut File, cache as *mut std::os::raw::c_void);
    }
    let ptr = SCFilePeCacheGet(file) as *mut PeFileCache;
    if ptr.is_null() {
        None
    } else {
        Some(&mut *ptr)
    }
}

/// Free a `PeFileCache` attached to a `File`. Called from C's `FileFree`.
#[no_mangle]
pub unsafe extern "C" fn SCFilePeCacheFree(ptr: *mut std::os::raw::c_void) {
    if !ptr.is_null() {
        drop(Box::from_raw(ptr as *mut PeFileCache));
    }
}

/// True when no more data will arrive for `file`.
pub(crate) unsafe fn file_closed(file: *const File) -> bool {
    SCFileIsClosed(file)
}

fn view_of<T>(entry: &Option<Located<Vec<T>>>, closed: bool) -> Located<&[T]> {
    match entry {
        Some(Located::Found(v)) => Located::Found(v.as_slice()),
        Some(Located::Absent) => Located::Absent,
        _ if closed => Located::Absent,
        _ => Located::Unknown,
    }
}

/// Update the file's cache from `data` (its buffer from offset 0, when still
/// available) and return a view of it. `None` while too little data has been
/// seen to tell whether this is a PE. Without `data`, only an existing cache
/// is read; none is created.
///
/// All updates happen through one borrow of the cache before the shared
/// view is taken, so the view's references stay valid.
pub(crate) unsafe fn pe_view<'a>(
    file: *const File, data: Option<&[u8]>, closed: bool, want: PeWant,
) -> Option<PeView<'a>> {
    let cache = pe_cache(file, data.is_some())?;
    if let Some(d) = data {
        cache.update(d, closed, want);
    }
    let cache: &'a PeFileCache = cache;
    Some(PeView {
        core: cache.core.as_ref()?,
        signature: view_of(&cache.signature, closed),
        file_version: match cache.file_version {
            Some(Located::Found(v)) => Located::Found(v),
            Some(Located::Absent) => Located::Absent,
            _ if closed => Located::Absent,
            _ => Located::Unknown,
        },
        version_info: view_of(&cache.version_info, closed),
    })
}

/// Most of the start of a file that FilePruneFile keeps for the PE tables:
/// the default stream.reassembly.depth.
const PE_HOLD_MAX: usize = 1 << 20;

/// True while the headers, section table, import table or export directory
/// of the cached PE can still be completed by data up to `len` bytes: all of
/// them lie before the end of the last section.
fn pe_hold(cache: &PeFileCache, len: usize) -> bool {
    if cache.core_seen.done {
        return false;
    }
    let core = match &cache.core {
        Some(c) => c,
        // The PE headers are not complete yet.
        None => return true,
    };
    if !core.meta.valid {
        return false;
    }
    if !core.sections_complete {
        return true;
    }
    let image_end = core
        .sections
        .iter()
        .map(|s| (s.raw_data_offset as usize).saturating_add(s.raw_data_size as usize))
        .max()
        .unwrap_or(0);
    len < image_end
}

/// Parse the PE at the start of `file`'s buffer into its cache. Called from
/// C's `FilePruneFile` just before the buffer moves past offset 0.
///
/// Returns true when the buffer should keep offset 0 for now, see
/// `pe_hold`, up to `PE_HOLD_MAX` bytes. That needs `allow_hold`, which
/// C sets while an `exec.windows` rule is loaded: logging alone parses what
/// the buffer holds and never keeps it. Before it returns false, every entry
/// is parsed from the data at hand, as the start of the file is about to go.
#[no_mangle]
pub unsafe extern "C" fn SCFilePeCacheUpdate(file: *mut File, allow_hold: bool) -> bool {
    let mut data_len: u32 = 0;
    let mut offset: u64 = 0;
    let data = SCFileGetData(file as *const File, &mut data_len, &mut offset);
    if data.is_null() || offset != 0 || data_len < 2 {
        return false;
    }
    let buf = std::slice::from_raw_parts(data, data_len as usize);
    if &buf[..2] != b"MZ" {
        return false;
    }
    let closed = file_closed(file);
    let _ = pe_view(file, Some(buf), closed, PeWant::ALL);
    let cache = match pe_cache(file, false) {
        Some(c) => c,
        None => return false,
    };
    let hold = allow_hold && buf.len() < PE_HOLD_MAX && pe_hold(cache, buf.len());
    if !hold {
        cache.refresh(buf, closed, PeWant::ALL);
    }
    hold
}

/// Check the `version_info` filters against the parsed StringFileInfo entries.
///
/// Each filter must match at least one `"Key: Value"` entry (AND across filters).
fn version_info_matches(entries: &[(String, String)], filters: &[StrMatch]) -> bool {
    filters.iter().all(|f| {
        entries
            .iter()
            .any(|(k, v)| f.is_match(&format!("{}: {}", k, v)))
    })
}

/// Check the certificate-identity filters against the embedded certificates.
///
/// Thumbprint and serial are matched exactly (after normalizing separators);
/// subject and issuer are case-insensitive substring matches.  A filter is
/// satisfied when *any* embedded certificate matches, so tracking a known-bad
/// cert works whether it is the signer or elsewhere in the embedded chain.
fn signature_matches(certs: &[PeCertInfo], ctx: &DetectWindowsPEData) -> bool {
    if let Some(ref tp) = ctx.cert_thumbprint {
        if !certs.iter().any(|c| &c.thumbprint == tp) {
            return false;
        }
    }
    if let Some(ref sn) = ctx.cert_serial {
        if !certs.iter().any(|c| normalize_serial(&c.serial) == *sn) {
            return false;
        }
    }
    if let Some(ref sub) = ctx.cert_subject {
        if !certs
            .iter()
            .any(|c| c.subject.to_lowercase().contains(sub.as_str()))
        {
            return false;
        }
    }
    if let Some(ref iss) = ctx.cert_issuer {
        if !certs
            .iter()
            .any(|c| c.issuer.to_lowercase().contains(iss.as_str()))
        {
            return false;
        }
    }
    true
}

// SCPeLogJsonByFile lives in windows_pe_logger.rs.

/// Outcome of matching a rule against the data seen so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    Match,
    NoMatch,
    /// The data that decides is not in the buffer yet.
    Undecided,
}

/// Combine one filter's result into the running verdict (AND semantics).
fn and_verdict(acc: Verdict, next: Verdict) -> Verdict {
    match (acc, next) {
        (Verdict::NoMatch, _) | (_, Verdict::NoMatch) => Verdict::NoMatch,
        (Verdict::Undecided, _) | (_, Verdict::Undecided) => Verdict::Undecided,
        _ => Verdict::Match,
    }
}

fn verdict(ok: bool) -> Verdict {
    if ok {
        Verdict::Match
    } else {
        Verdict::NoMatch
    }
}

/// Match the filters on header fields. These are decided as soon as the
/// headers are in the data.
///
/// # Safety
/// All `*mut DetectUintData<T>` pointers in `ctx` must be valid or null.
unsafe fn pe_match_headers(meta: &SCDetectPeMetadata, ctx: &DetectWindowsPEData) -> bool {
    if !meta.valid {
        return false;
    }

    if ctx.architecture != 0 && !arch_matches(ctx.architecture, meta.architecture) {
        return false;
    }

    macro_rules! check_uint {
        ($ptr:expr, $val:expr) => {
            if !$ptr.is_null() && !detect_match_uint(&*$ptr, $val) {
                return false;
            }
        };
    }

    check_uint!(ctx.size, meta.size_of_image);
    check_uint!(ctx.sections, meta.num_sections);
    check_uint!(ctx.entry_point, meta.entry_point_rva);
    check_uint!(ctx.subsystem, meta.subsystem);
    check_uint!(ctx.characteristics, meta.characteristics);
    check_uint!(ctx.dll_characteristics, meta.dll_characteristics);

    if ctx.pe_type != 0 && meta.magic != ctx.pe_type {
        return false;
    }

    check_uint!(ctx.timestamp, meta.timestamp);
    check_uint!(ctx.checksum, meta.checksum);
    check_uint!(ctx.size_of_headers, meta.size_of_headers);

    if ctx.signature && !meta.has_signature {
        return false;
    }
    true
}

/// Machine types that each `arch` value selects. `arm` covers both the
/// classic ARM machine type and ARMNT (Thumb-2), which Windows on ARM32 uses.
fn arch_matches(want: u16, have: u16) -> bool {
    match want {
        IMAGE_FILE_MACHINE_ARM => {
            have == IMAGE_FILE_MACHINE_ARM || have == IMAGE_FILE_MACHINE_ARMNT
        }
        _ => want == have,
    }
}

pub(crate) const IMAGE_FILE_MACHINE_ARM: u16 = 0x01C0;
pub(crate) const IMAGE_FILE_MACHINE_ARMNT: u16 = 0x01C4;

/// Match the filters that read the section, import and export tables and
/// the version resource.
///
/// # Safety
/// All `*mut DetectUintData<T>` pointers in `ctx` must be valid or null.
unsafe fn pe_match_tables(view: &PeView, ctx: &DetectWindowsPEData) -> Verdict {
    let core = view.core;
    let meta = &core.meta;
    let mut v = Verdict::Match;

    if !ctx.num_imports.is_null() {
        v = and_verdict(
            v,
            if meta.imports_unknown {
                Verdict::Undecided
            } else {
                verdict(detect_match_uint(&*ctx.num_imports, meta.num_imports))
            },
        );
    }
    if !ctx.num_exports.is_null() {
        v = and_verdict(
            v,
            if meta.exports_unknown {
                Verdict::Undecided
            } else {
                verdict(detect_match_uint(&*ctx.num_exports, meta.num_exports))
            },
        );
    }
    if !ctx.file_version.is_null() {
        v = and_verdict(
            v,
            match view.file_version {
                Located::Found(fv) => verdict(detect_match_uint(&*ctx.file_version, fv)),
                Located::Absent => Verdict::NoMatch,
                Located::Unknown => Verdict::Undecided,
            },
        );
    }
    // A section found in a partial section table settles the filter; its
    // absence only counts once the whole table was seen.
    let partial_sections = if core.sections_complete {
        Verdict::NoMatch
    } else {
        Verdict::Undecided
    };
    if ctx.section_wx {
        v = and_verdict(
            v,
            if meta.has_wx_section {
                Verdict::Match
            } else {
                partial_sections
            },
        );
    }
    if let Some(ref needle) = ctx.section_name {
        let found = core
            .sections
            .iter()
            .any(|s| section_name_str(&s.name).eq_ignore_ascii_case(needle.as_str()));
        v = and_verdict(
            v,
            if found {
                Verdict::Match
            } else {
                partial_sections
            },
        );
    }
    if let Some(ref needle) = ctx.export_name {
        v = and_verdict(
            v,
            if meta.exports_unknown {
                Verdict::Undecided
            } else {
                verdict(core.export_name.as_deref() == Some(needle.as_str()))
            },
        );
    }
    if let Some(ref needles) = ctx.import_dlls {
        v = and_verdict(
            v,
            match core.imports {
                Some(ref dlls) => verdict(imports_contain_all(dlls, needles)),
                None => Verdict::Undecided,
            },
        );
    }
    v
}

/// True when every needle is in the import list.
fn imports_contain_all(dlls: &ImportList, needles: &[String]) -> bool {
    needles.iter().all(|n| dlls.contains(n))
}

/// Value a `FileMatch` callback returns when the data seen so far cannot
/// decide; the file is inspected again when more data arrives.
pub(crate) const FILE_MATCH_NEED_MORE: i32 = -1;

/// Match a rule against a file's data from offset 0.
///
/// Header filters are decided as soon as the headers are in the data. The
/// tables, certificates and version resource are parsed once per file, kept
/// on the `File`, and parsed again only when more data can change them.
/// While the file is open and a filter's data has not arrived, the result is
/// `FILE_MATCH_NEED_MORE`; once the file is closed it is 0.
///
/// Returns 1 on match, 0 on no match, or `FILE_MATCH_NEED_MORE`.
///
/// # Safety
/// - `file_ptr` must be a valid non-null pointer to a File object
/// - `data` must point to `data_len` valid bytes from the start of the file
/// - `ctx` must point to a valid `DetectWindowsPEData` struct
#[no_mangle]
pub unsafe extern "C" fn SCDetectWindowsPEFileMatch(
    file_ptr: *mut File, data: *const u8, data_len: u32, ctx: *const DetectWindowsPEData,
) -> i32 {
    if file_ptr.is_null() || ctx.is_null() {
        return 0;
    }
    let file_data = if data.is_null() {
        None
    } else {
        Some(std::slice::from_raw_parts(data, data_len as usize))
    };
    file_match(file_ptr, file_data, file_closed(file_ptr), &*ctx)
}

/// Match a rule against the file. `data` is the file's buffer from offset 0,
/// or `None` once the start of the file is gone; `closed` means no more data
/// from offset 0 will be seen.
unsafe fn file_match(
    file: *mut File, data: Option<&[u8]>, closed: bool, ctx: &DetectWindowsPEData,
) -> i32 {
    let need_more = if closed { 0 } else { FILE_MATCH_NEED_MORE };

    // No filters: validate the PE signature only.
    if !ctx.has_filters {
        if let Some(d) = data {
            return match pe_validate_status(d) {
                PeStatus::Valid(_) => 1,
                PeStatus::Invalid => 0,
                PeStatus::NeedMore => need_more,
            };
        }
    }

    let want = PeWant {
        signature: ctx.cert_thumbprint.is_some()
            || ctx.cert_serial.is_some()
            || ctx.cert_subject.is_some()
            || ctx.cert_issuer.is_some(),
        file_version: !ctx.file_version.is_null(),
        version_info: !ctx.version_info.is_empty(),
    };
    let view = match pe_view(file, data, closed, want) {
        Some(v) => v,
        None => return need_more,
    };
    if !pe_match_headers(&view.core.meta, ctx) {
        return 0;
    }
    if !ctx.needs_deep_parse {
        return 1;
    }

    let mut v = pe_match_tables(&view, ctx);
    if v != Verdict::NoMatch && want.signature {
        v = and_verdict(
            v,
            match view.signature {
                Located::Found(certs) => verdict(signature_matches(certs, ctx)),
                Located::Absent => Verdict::NoMatch,
                Located::Unknown => Verdict::Undecided,
            },
        );
    }
    if v != Verdict::NoMatch && want.version_info {
        v = and_verdict(
            v,
            match view.version_info {
                Located::Found(entries) => {
                    verdict(version_info_matches(entries, &ctx.version_info))
                }
                Located::Absent => Verdict::NoMatch,
                Located::Unknown => Verdict::Undecided,
            },
        );
    }
    match v {
        Verdict::Match => 1,
        Verdict::NoMatch => 0,
        Verdict::Undecided => need_more,
    }
}

// ============================================================================
// Keyword registration
// ============================================================================

static mut G_WINDOWS_PE_KW_ID: u16 = 0;
static mut G_WINDOWS_PE_FILE_LIST_ID: c_int = 0;

unsafe extern "C" fn windows_pe_file_match(
    _det_ctx: *mut DetectEngineThreadCtx, _flow: *mut Flow, _flags: u8, file: *mut File,
    _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let pe_ctx = ctx as *const DetectWindowsPEData;
    let mut data_len: u32 = 0;
    let mut offset: u64 = 0;
    let data = SCFileGetData(file as *const File, &mut data_len, &mut offset);
    if file.is_null() || pe_ctx.is_null() {
        return 0;
    }
    if offset != 0 {
        // The start of the file is gone: decide from what the cache holds,
        // as no more data from offset 0 will arrive.
        return file_match(file, None, true, &*pe_ctx);
    }
    SCDetectWindowsPEFileMatch(file, data, data_len, pe_ctx)
}

unsafe extern "C" fn windows_pe_setup(
    de_ctx: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    let data = SCDetectWindowsPEParse(raw);
    if data.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de_ctx,
        s,
        G_WINDOWS_PE_KW_ID,
        data as *mut SigMatchCtx,
        G_WINDOWS_PE_FILE_LIST_ID,
    )
    .is_null()
    {
        SCDetectWindowsPEFree(data);
        return -1;
    }
    SCDetectSignatureSetFileInspect(s);
    // Have FilePruneFile parse the PE and keep the start of the file for its
    // tables while this rule is loaded; windows_pe_free drops the reference.
    SCFileEnablePeCacheUpdate();
    SCFilePeHoldRef();
    0
}

unsafe extern "C" fn windows_pe_free(
    _de_ctx: *mut DetectEngineCtx, ptr: *mut std::os::raw::c_void,
) {
    if !ptr.is_null() {
        SCDetectWindowsPEFree(ptr as *mut DetectWindowsPEData);
        SCFilePeHoldUnref();
    }
}

/// True the first time the detect engine `engine_version` sees `cache`.
fn prefilter_once(cache: &mut PeFileCache, engine_version: u32) -> bool {
    if cache.prefiltered == Some(engine_version) {
        return false;
    }
    cache.prefiltered = Some(engine_version);
    true
}

/// True the first time the detect engine `engine_version` sees `file` as a
/// possible PE, so the prefilter adds the `exec.windows` rules once per file
/// and engine: its data starts with "MZ", or the start of the file is gone
/// and it has a PE cache. A rule that needs more of the file stays in the
/// transaction's stored state. A file that is not a PE fails every
/// `exec.windows` rule.
#[no_mangle]
pub unsafe extern "C" fn SCDetectWindowsPEFileMayMatch(
    file: *mut File, engine_version: u32,
) -> bool {
    if file.is_null() {
        return false;
    }
    let mut data_len: u32 = 0;
    let mut offset: u64 = 0;
    let data = SCFileGetData(file, &mut data_len, &mut offset);
    if offset != 0 {
        // A cache means the file was parsed from offset 0; one that is not a
        // PE fails every rule.
        if SCFilePeCacheGet(file).is_null() {
            return false;
        }
    } else if data.is_null() || data_len < 2 || std::slice::from_raw_parts(data, 2) != b"MZ" {
        return false;
    }
    match pe_cache(file, true) {
        Some(cache) => prefilter_once(cache, engine_version),
        None => false,
    }
}

/// Register the `exec.windows` keyword and its file-match callback, and
/// return its keyword id.
///
/// Called from `DetectWindowsPERegister` in detect-windows-pe.c during
/// engine initialization.
#[no_mangle]
pub unsafe extern "C" fn SCDetectWindowsPERegister() -> u16 {
    G_WINDOWS_PE_FILE_LIST_ID = SCDetectHelperGetFilesBufferId();

    let kw = SCSigTableFileLiteElmt {
        name: b"exec.windows\0".as_ptr() as *const c_char,
        desc: b"match Windows PE files on header fields, imports, exports, sections, signing certificate and version info\0".as_ptr() as *const c_char,
        url: b"/rules/file-keywords.html#exec-windows\0".as_ptr() as *const c_char,
        FileMatch: Some(windows_pe_file_match),
        Setup: Some(windows_pe_setup),
        Free: Some(windows_pe_free),
        flags: SIGMATCH_OPTIONAL_OPT,
    };
    G_WINDOWS_PE_KW_ID = SCDetectHelperFileKeywordRegister(&kw);
    G_WINDOWS_PE_KW_ID
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse the list of imported DLL names from a PE file's Import Directory.
    fn parse_pe_imports(data: &[u8]) -> Option<Vec<String>> {
        parse_pe_import_list(data).map(|l| l.names)
    }

    fn parse_pe_import_list(data: &[u8]) -> Option<ImportList> {
        let pe_offset = pe_validate(data)?;
        let num_sections = u16::from_le_bytes([data[pe_offset + 6], data[pe_offset + 7]]);
        let sections = parse_section_headers(data, pe_offset, num_sections);
        parse_pe_imports_with_offset(data, pe_offset, &sections)
    }

    /// Parse raw PE bytes and log all metadata as JSON (test helper).
    fn pe_log_json(data: &[u8], js: &mut JsonBuilder) -> Result<(), JsonError> {
        let mut meta = match parse_pe_metadata(data) {
            Some(m) => m,
            None => return Ok(()),
        };
        let sections = parse_section_headers(data, meta.pe_offset as usize, meta.num_sections);
        let imports = parse_pe_imports_with_offset(data, meta.pe_offset as usize, &sections);
        let exports = parse_pe_exports(data, meta.pe_offset as usize, &sections);
        let num_exports = exports.as_ref().map(|e| e.1);
        let export_name = exports.and_then(|e| e.0);
        detect_meta_full(&mut meta, &sections, import_count(&imports), num_exports);
        crate::detect::windows_pe_logger::pe_log_json_fields(
            &meta,
            imports.as_ref().map(|i| i.names.as_slice()),
            Some(&sections),
            export_name.as_deref(),
            None,
            match parse_pe_file_version(data, meta.pe_offset as usize, &sections, true) {
                Located::Found(v) => Some(v),
                _ => None,
            },
            None,
            js,
        )
    }
    use std::collections::HashSet;

    #[test]
    fn test_pe_validate_minimal_pe() {
        // Minimal valid PE: DOS header with MZ and PE offset pointing to a valid PE
        let mut buf = vec![0u8; 100];

        // Set DOS header magic "MZ"
        buf[0] = b'M';
        buf[1] = b'Z';

        // Set PE offset (at bytes 60-63) to point to byte 64
        let pe_offset = 64u32;
        buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());

        // Set PE signature at offset 64
        buf[64..68].copy_from_slice(b"PE\0\0");

        assert!(pe_validate(&buf).is_some());
    }

    #[test]
    fn test_pe_validate_real_pe_structure() {
        // Simulate a more realistic PE structure
        let mut buf = vec![0u8; 512];

        // DOS header
        buf[0..2].copy_from_slice(b"MZ");

        // PE offset at 60-63: point to offset 128
        let pe_offset = 128u32;
        buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());

        // DOS stub (PE offset - 64 bytes of DOS header)
        for (i, b) in buf[64..128].iter_mut().enumerate() {
            *b = ((i + 64) % 256) as u8;
        }

        // PE header at offset 128
        buf[128..132].copy_from_slice(b"PE\0\0");
        // Machine type (little-endian, e.g., 0x014C for x86)
        buf[132..134].copy_from_slice(&0x014Cu32.to_le_bytes()[..2]);

        assert!(pe_validate(&buf).is_some());
    }

    #[test]
    fn test_pe_validate_no_mz() {
        let mut buf = vec![0u8; 100];
        buf[0] = b'Z';
        buf[1] = b'M'; // Wrong order

        let pe_offset = 64u32;
        buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());

        buf[64..68].copy_from_slice(b"PE\0\0");

        assert!(pe_validate(&buf).is_none());
    }

    #[test]
    fn test_pe_validate_no_pe_signature() {
        let mut buf = vec![0u8; 100];

        buf[0..2].copy_from_slice(b"MZ");

        let pe_offset = 64u32;
        buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());

        buf[64..68].copy_from_slice(b"XX\0\0"); // Wrong signature

        assert!(pe_validate(&buf).is_none());
    }

    #[test]
    fn test_pe_validate_invalid_pe_offset() {
        let mut buf = vec![0u8; 100];

        buf[0..2].copy_from_slice(b"MZ");

        // PE offset past the most of a file kept for the parse
        let pe_offset = (PE_HOLD_MAX + 1) as u32;
        buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());

        assert!(pe_validate(&buf).is_none());
        assert!(matches!(pe_validate_status(&buf), PeStatus::Invalid));
    }

    #[test]
    fn test_pe_validate_large_pe_offset() {
        // The PE header 128 KiB into the file, past a padded DOS stub.
        let mut buf = build_pe_with_imports(&["KERNEL32.dll"]);
        let mut big = vec![0u8; 0x20000];
        big[0..2].copy_from_slice(b"MZ");
        big[60..64].copy_from_slice(&0x20000u32.to_le_bytes());
        big.extend_from_slice(&buf.split_off(0x40));
        assert_eq!(pe_validate(&big), Some(0x20000));
        let meta = parse_pe_metadata(&big).unwrap();
        assert_eq!(meta.pe_offset, 0x20000);
        assert_eq!(meta.architecture, 0x014C);
        // Before the header arrives the file is undecided, not invalid.
        assert!(matches!(
            pe_validate_status(&big[..0x10000]),
            PeStatus::NeedMore
        ));
        // Exactly PE_HOLD_MAX is still accepted.
        let mut edge = vec![0u8; 100];
        edge[0..2].copy_from_slice(b"MZ");
        edge[60..64].copy_from_slice(&(PE_HOLD_MAX as u32).to_le_bytes());
        assert!(matches!(pe_validate_status(&edge), PeStatus::NeedMore));
    }

    #[test]
    fn test_pe_validate_pe_offset_past_eof() {
        let mut buf = vec![0u8; 100];

        buf[0..2].copy_from_slice(b"MZ");

        // PE offset beyond buffer size
        let pe_offset = 200u32;
        buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());

        assert!(pe_validate(&buf).is_none());
    }

    #[test]
    fn test_pe_validate_too_small() {
        let buf = vec![0u8; 63]; // Less than 64 bytes
        assert!(pe_validate(&buf).is_none());
    }

    #[test]
    fn test_pe_validate_exact_boundary() {
        let mut buf = vec![0u8; 68]; // Exactly 68 bytes (64 + 4 for signature)

        buf[0..2].copy_from_slice(b"MZ");

        let pe_offset = 64u32;
        buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());

        buf[64..68].copy_from_slice(b"PE\0\0");

        assert!(pe_validate(&buf).is_some());
    }

    #[test]
    fn test_parse_pe_metadata_minimal() {
        let mut buf = vec![0u8; 300];

        // DOS header
        buf[0] = b'M';
        buf[1] = b'Z';

        // PE offset (64 bytes)
        let pe_offset = 64u32;
        buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());

        // PE signature
        buf[64..68].copy_from_slice(b"PE\0\0");

        // Machine type (x86)
        buf[68..70].copy_from_slice(&0x014Cu16.to_le_bytes());

        // Number of sections
        buf[70..72].copy_from_slice(&0x0003u16.to_le_bytes());

        // Characteristics (executable)
        buf[86..88].copy_from_slice(&0x0102u16.to_le_bytes());

        let metadata = parse_pe_metadata(&buf).unwrap();
        assert_eq!(metadata.architecture, 0x014C);
        assert_eq!(metadata.num_sections, 3);
        assert_eq!(metadata.pe_offset, 64);
    }

    #[test]
    fn test_parse_pe_metadata_with_optional_header() {
        let mut buf = vec![0u8; 400];

        // DOS header
        buf[0..2].copy_from_slice(b"MZ");

        // PE offset
        let pe_offset = 128u32;
        buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());

        // PE signature at offset 128
        buf[128..132].copy_from_slice(b"PE\0\0");

        // Machine type (x64)
        buf[132..134].copy_from_slice(&0x8664u16.to_le_bytes());

        // Number of sections
        buf[134..136].copy_from_slice(&0x0005u16.to_le_bytes());

        // Characteristics
        buf[150..152].copy_from_slice(&0x0022u16.to_le_bytes());

        // SizeOfOptionalHeader
        buf[148..150].copy_from_slice(&0x00F0u16.to_le_bytes());

        // Optional header starts at 152 (128 + 24)
        // SizeOfImage at optional_header + 0x38 = 152 + 56 = offset 208
        buf[208..212].copy_from_slice(&0x10000u32.to_le_bytes());

        // AddressOfEntryPoint at optional_header + 0x10 = 152 + 16 = offset 168
        buf[168..172].copy_from_slice(&0x4000u32.to_le_bytes());

        let metadata = parse_pe_metadata(&buf).unwrap();
        assert_eq!(metadata.architecture, 0x8664);
        assert_eq!(metadata.num_sections, 5);
        assert_eq!(metadata.size_of_image, 0x10000);
        assert_eq!(metadata.entry_point_rva, 0x4000);
    }

    #[test]
    fn test_parse_pe_metadata_invalid() {
        let buf = vec![0u8; 100];
        let metadata = parse_pe_metadata(&buf);
        assert!(metadata.is_none());
    }

    #[test]
    fn test_parse_machine_types() {
        // Test common machine types
        let machine_types: [(u16, &str); 4] = [
            (0x014C, "x86"),
            (0x8664, "x64"),
            (0x01C0, "ARM"),
            (0xAA64, "ARM64"),
        ];

        for (machine_type, _arch) in &machine_types {
            let mut buf = vec![0u8; 300];
            buf[0..2].copy_from_slice(b"MZ");
            buf[60..64].copy_from_slice(&64u32.to_le_bytes());
            buf[64..68].copy_from_slice(b"PE\0\0");
            buf[68..70].copy_from_slice(&(*machine_type).to_le_bytes());
            buf[70..72].copy_from_slice(&0x0001u16.to_le_bytes());

            let metadata = parse_pe_metadata(&buf).unwrap();
            assert_eq!(metadata.architecture, *machine_type);
        }
    }

    #[test]
    fn test_pe_log_json_type_field() {
        // Build a minimal valid PE buffer that pe_log_json can parse.
        let mut buf = vec![0u8; 300];

        // DOS header: MZ magic
        buf[0..2].copy_from_slice(b"MZ");
        // e_lfanew = 64 (PE header at offset 64)
        let pe_offset = 64u32;
        buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());

        // PE signature at offset 64
        buf[64..68].copy_from_slice(b"PE\0\0");

        // COFF header: machine = 0x014C (x86), num_sections = 1
        buf[68..70].copy_from_slice(&0x014Cu16.to_le_bytes());
        buf[70..72].copy_from_slice(&0x0001u16.to_le_bytes());

        // Run pe_log_json and capture output
        let mut js = JsonBuilder::try_new_object().expect("JsonBuilder::try_new_object failed");
        pe_log_json(&buf, &mut js).expect("pe_log_json failed");
        js.close().expect("close failed");
        let output = unsafe {
            let ptr = crate::jsonbuilder::SCJbPtr(&mut js);
            let len = crate::jsonbuilder::SCJbLen(&js);
            std::str::from_utf8(std::slice::from_raw_parts(ptr, len))
                .unwrap()
                .to_string()
        };

        // Verify the `type` field is present and set to "windows_pe"
        assert!(
            output.contains("\"type\":\"windows_pe\""),
            "Expected '\"type\":\"windows_pe\"' in JSON output, got: {}",
            output
        );
    }

    /// Helper: build a minimal PE32 buffer with an import table that imports
    /// the given list of DLL names.  The buffer layout is:
    ///
    ///   0x000  DOS header (64 bytes, MZ magic, e_lfanew = 0x40)
    ///   0x040  PE signature + COFF header (24 bytes)
    ///   0x058  PE32 Optional header (0x60 = 96 bytes standard fields)
    ///          • Magic = 0x10b (PE32)
    ///          • NumberOfRvaAndSizes = 16 at +0x5C
    ///          • Import Directory RVA/Size at data dir index 1
    ///   0x0B8  Data directories (16 × 8 = 128 bytes)
    ///   0x138  Section headers (1 section, 40 bytes)
    ///          • VirtualAddress = 0x1000, VirtualSize = 0x2000
    ///          • PointerToRawData = 0x200, SizeOfRawData = 0x2000
    ///   0x200  Raw section data
    ///          • Import Directory entries at section-relative offset 0
    ///          • DLL name strings placed after the entries
    fn build_pe_with_imports(dll_names: &[&str]) -> Vec<u8> {
        let mut buf = vec![0u8; 0x2200]; // plenty of room

        // DOS header
        buf[0..2].copy_from_slice(b"MZ");
        let pe_offset: u32 = 0x40;
        buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());

        // PE signature
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");

        // COFF header
        buf[0x44..0x46].copy_from_slice(&0x014Cu16.to_le_bytes()); // Machine: x86
        buf[0x46..0x48].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections
                                                              // SizeOfOptionalHeader: 96 standard + 128 data dirs = 224 = 0xE0
        buf[0x54..0x56].copy_from_slice(&0x00E0u16.to_le_bytes());
        buf[0x56..0x58].copy_from_slice(&0x0102u16.to_le_bytes()); // Characteristics

        // Optional header
        let opt = 0x58usize; // pe_offset + 24
        buf[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes()); // Magic: PE32

        // NumberOfRvaAndSizes at opt + 0x5C
        buf[opt + 0x5C..opt + 0x60].copy_from_slice(&16u32.to_le_bytes());

        // Data directory index 1 = Import Directory (each entry 8 bytes, index 1 starts at opt+0x60+8)
        let import_dd = opt + 0x60 + 8;
        // Import table lives at the start of our section: RVA = 0x1000
        let import_rva: u32 = 0x1000;
        let num_entries = dll_names.len();
        let import_size: u32 = ((num_entries + 1) * 20) as u32; // +1 for null terminator entry
        buf[import_dd..import_dd + 4].copy_from_slice(&import_rva.to_le_bytes());
        buf[import_dd + 4..import_dd + 8].copy_from_slice(&import_size.to_le_bytes());

        // Section header at 0x138 (opt + 0xE0)
        let sh = opt + 0xE0;
        buf[sh..sh + 8].copy_from_slice(b".idata\0\0");
        buf[sh + 8..sh + 12].copy_from_slice(&0x2000u32.to_le_bytes()); // VirtualSize
        buf[sh + 12..sh + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        buf[sh + 16..sh + 20].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfRawData
        buf[sh + 20..sh + 24].copy_from_slice(&0x0200u32.to_le_bytes()); // PointerToRawData

        // Section raw data starts at file offset 0x200.
        // Import directory entries at the beginning, names follow after.
        let raw_base = 0x200usize;
        let names_start_rva = import_rva + import_size; // right after entries
        let mut name_cursor = (import_size) as usize; // section-relative offset for names

        for (i, dll) in dll_names.iter().enumerate() {
            let ent = raw_base + i * 20;
            // Bytes 12..16 = Name RVA
            let name_rva = names_start_rva + (name_cursor - import_size as usize) as u32;
            buf[ent + 12..ent + 16].copy_from_slice(&name_rva.to_le_bytes());

            // Write the DLL name string at the computed offset
            let name_file_off = raw_base + name_cursor;
            buf[name_file_off..name_file_off + dll.len()].copy_from_slice(dll.as_bytes());
            buf[name_file_off + dll.len()] = 0; // null terminator
            name_cursor += dll.len() + 1;
        }
        // The null terminator entry (all zeros) is already present since buf is zero-initialized.

        buf
    }

    #[test]
    fn test_parse_core_waits_for_optional_header() {
        let buf = build_pe_with_imports(&["KERNEL32.dll"]);
        // The optional header (0xE0 bytes) ends at 0x58 + 0xE0 = 0x138.
        for len in [0x44, 0x58, 0x60, 0x137] {
            assert!(parse_core(&buf[..len], false).is_none(), "len {:#x}", len);
        }
        let (core, _) = parse_core(&buf[..0x138], false).unwrap();
        assert!(core.meta.valid);
        assert_eq!(core.meta.magic, 0x10b);
        // A closed file is decided on what it has.
        assert!(parse_core(&buf[..0x60], true).is_some());
    }

    #[test]
    fn test_parse_core_unmapped_import_is_absent() {
        let mut buf = build_pe_with_imports(&["KERNEL32.dll"]);
        // Point the import directory at an RVA no section covers.
        let import_dd = 0x58 + 0x60 + 8;
        buf[import_dd..import_dd + 4].copy_from_slice(&0x9000u32.to_le_bytes());
        let (core, done) = parse_core(&buf, false).unwrap();
        assert!(done);
        assert!(!core.meta.imports_unknown);
        assert_eq!(core.meta.num_imports, 0);
        // While the section table is incomplete the RVA stays unknown.
        assert!(parse_core(&buf[..0x150], false).map_or(true, |(c, _)| !c.sections_complete));
    }

    #[test]
    fn test_pe_hold() {
        let buf = build_pe_with_imports(&["KERNEL32.dll"]);
        // The import table starts at 0x200; the section ends at 0x2200.
        let mut cache = PeFileCache::default();
        cache.update(&buf[..0x200], false, PeWant::default());
        assert!(pe_hold(&cache, 0x200));
        assert!(!pe_hold(&cache, 0x2200));
        cache.refresh(&buf, false, PeWant::default());
        assert!(!pe_hold(&cache, buf.len()));

        // A huge last section with an unmapped import table: the table is
        // absent once the section table is complete, so nothing is held.
        let mut bad = build_pe_with_imports(&["KERNEL32.dll"]);
        let sh = 0x58 + 0xE0;
        bad[sh + 16..sh + 20].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let import_dd = 0x58 + 0x60 + 8;
        bad[import_dd..import_dd + 4].copy_from_slice(&0x9000u32.to_le_bytes());
        let mut cache = PeFileCache::default();
        cache.update(&bad[..0x200], false, PeWant::default());
        assert!(!pe_hold(&cache, 0x200));
    }

    /// A PE32 with `n` sections of 0x200 bytes each, in ascending address
    /// order. Section `wx` is writable and executable and named ".evil". The
    /// import directory and its one DLL name, "evil.dll", lie in section
    /// `imp`.
    fn build_pe_many_sections(n: usize, wx: usize, imp: usize) -> Vec<u8> {
        let opt = 0x58usize;
        let sh = opt + 0xE0;
        let raw_base = (sh + n * 40 + 0x1FF) & !0x1FF;
        let mut buf = vec![0u8; raw_base + n * 0x200];
        buf[0..2].copy_from_slice(b"MZ");
        buf[60..64].copy_from_slice(&0x40u32.to_le_bytes());
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");
        buf[0x44..0x46].copy_from_slice(&0x014Cu16.to_le_bytes());
        buf[0x46..0x48].copy_from_slice(&(n as u16).to_le_bytes());
        buf[0x54..0x56].copy_from_slice(&0x00E0u16.to_le_bytes());
        buf[0x56..0x58].copy_from_slice(&0x0102u16.to_le_bytes());
        buf[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes());
        buf[opt + 0x5C..opt + 0x60].copy_from_slice(&16u32.to_le_bytes());
        let va = |i: usize| 0x1000u32 * (i as u32 + 1);
        for i in 0..n {
            let h = sh + i * 40;
            let name: &[u8; 8] = if i == wx {
                b".evil\0\0\0"
            } else {
                b".data\0\0\0"
            };
            buf[h..h + 8].copy_from_slice(name);
            buf[h + 8..h + 12].copy_from_slice(&0x200u32.to_le_bytes());
            buf[h + 12..h + 16].copy_from_slice(&va(i).to_le_bytes());
            buf[h + 16..h + 20].copy_from_slice(&0x200u32.to_le_bytes());
            buf[h + 20..h + 24].copy_from_slice(&((raw_base + i * 0x200) as u32).to_le_bytes());
            let ch: u32 = if i == wx {
                IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE
            } else {
                0
            };
            buf[h + 36..h + 40].copy_from_slice(&ch.to_le_bytes());
        }
        // One import entry and its terminator, then the name, in section imp.
        let import_dd = opt + 0x60 + 8;
        buf[import_dd..import_dd + 4].copy_from_slice(&va(imp).to_le_bytes());
        buf[import_dd + 4..import_dd + 8].copy_from_slice(&40u32.to_le_bytes());
        let raw = raw_base + imp * 0x200;
        buf[raw + 12..raw + 16].copy_from_slice(&(va(imp) + 40).to_le_bytes());
        buf[raw + 40..raw + 48].copy_from_slice(b"EVIL.dll");
        buf
    }

    #[test]
    fn test_pe_many_sections() {
        let m = |core: &PeCore, opts| unsafe {
            let c = test_ctx(opts);
            let v = pe_match_tables(&test_view(core, Located::Absent), &*c);
            SCDetectWindowsPEFree(c);
            v
        };
        // Below, at and past the old 96-section cap, and with the table
        // searched by address (more than RVA_LINEAR_MAX sections).
        for (n, wx, imp) in [(3, 1, 2), (96, 95, 94), (100, 97, 98), (1000, 999, 998)] {
            let buf = build_pe_many_sections(n, wx, imp);
            let (core, done) = parse_core(&buf, false).unwrap();
            assert!(done, "n {}", n);
            assert!(core.sections_complete, "n {}", n);
            assert_eq!(core.sections.len(), n);
            assert!(core.meta.has_wx_section, "n {}", n);
            assert_eq!(
                core.imports.as_ref().map(|i| i.names.as_slice()),
                Some(&["evil.dll".to_string()][..]),
                "n {}",
                n
            );
            assert_eq!(m(&core, "section_wx"), Verdict::Match, "n {}", n);
            assert_eq!(m(&core, "section_name .evil"), Verdict::Match, "n {}", n);
            assert_eq!(m(&core, "evil.dll"), Verdict::Match, "n {}", n);
        }
        // A section table cut short by the data is not complete, also when
        // exactly 96 of its headers have arrived.
        let buf = build_pe_many_sections(100, 97, 98);
        for headers in [50, 96] {
            let (core, _) = parse_core(&buf[..0x138 + headers * 40], false).unwrap();
            assert!(!core.sections_complete, "{} headers", headers);
            assert_eq!(
                m(&core, "evil.dll"),
                Verdict::Undecided,
                "{} headers",
                headers
            );
        }
    }

    #[test]
    fn test_parse_pe_imports_in_headers() {
        // build_pe_with_imports: optional header at 0x58, one section header
        // at 0x138; the import directory entry is at 0x58 + 0x68.
        let opt = 0x58usize;
        let import_dd = opt + 0x60 + 8;
        let set_headers = |buf: &mut Vec<u8>, size: u32| {
            buf[opt + 0x3C..opt + 0x40].copy_from_slice(&size.to_le_bytes());
        };
        let table_in_headers = |buf: &mut Vec<u8>| {
            // One descriptor at 0x160 and its name at 0x190, both before the
            // section's raw data at 0x200.
            buf[import_dd..import_dd + 4].copy_from_slice(&0x160u32.to_le_bytes());
            buf[0x160..0x188].fill(0);
            buf[0x160 + 12..0x160 + 16].copy_from_slice(&0x190u32.to_le_bytes());
            buf[0x190..0x198].copy_from_slice(b"HDR.dll\0");
        };
        // The table lies in the headers the loader maps.
        let mut buf = build_pe_with_imports(&["KERNEL32.dll"]);
        table_in_headers(&mut buf);
        set_headers(&mut buf, 0x200);
        let dlls = parse_pe_import_list(&buf).unwrap();
        assert_eq!(dlls.names, vec!["hdr.dll"]);
        // The same addresses past SizeOfHeaders are in no section.
        set_headers(&mut buf, 0x160);
        let (core, _) = parse_core(&buf, true).unwrap();
        assert_eq!(core.meta.num_imports, 0);
        assert!(!core.meta.imports_unknown);
        // The header area ends before SizeOfHeaders: the name at 0x190 is
        // in it only once SizeOfHeaders is past 0x190.
        let mut buf = build_pe_with_imports(&["KERNEL32.dll"]);
        table_in_headers(&mut buf);
        set_headers(&mut buf, 0x190);
        assert!(parse_pe_imports(&buf).unwrap().is_empty());
        set_headers(&mut buf, 0x191);
        assert_eq!(parse_pe_imports(&buf).unwrap(), vec!["hdr.dll"]);
        // A section over the header area wins: the import table at RVA 0x1000
        // is read from the section's raw data at 0x200, not file offset 0x1000.
        let mut buf = build_pe_with_imports(&["KERNEL32.dll"]);
        set_headers(&mut buf, 0x3000);
        assert_eq!(parse_pe_imports(&buf).unwrap(), vec!["kernel32.dll"]);
        // A PE with no sections whose headers span the file.
        let mut buf = build_pe_with_imports(&["KERNEL32.dll"]);
        buf[0x46..0x48].copy_from_slice(&0u16.to_le_bytes());
        table_in_headers(&mut buf);
        let len = buf.len() as u32;
        set_headers(&mut buf, len);
        let (core, _) = parse_core(&buf, true).unwrap();
        assert_eq!(
            core.imports.as_ref().map(|i| i.names.clone()),
            Some(vec!["hdr.dll".to_string()])
        );
    }

    #[test]
    fn test_import_list_repeated_long_names() {
        // 255 distinct 259-byte names sharing a prefix, then 50000 repeats of
        // the last one: each repeat is one hash and one set lookup.
        let names: Vec<Vec<u8>> = (0..255)
            .map(|i| {
                let mut n = vec![b'a'; 255];
                n.extend_from_slice(format!("{:04}", i).as_bytes());
                n
            })
            .collect();
        let mut l = ImportList::default();
        for n in &names {
            l.push(n);
        }
        for _ in 0..50_000 {
            l.push(names.last().unwrap());
        }
        l.finish();
        assert_eq!(l.count, 50_255);
        assert_eq!(l.names.len(), 255);
        assert!(l.contains(std::str::from_utf8(names.last().unwrap()).unwrap()));
        assert!(l.contains(std::str::from_utf8(&names[0]).unwrap()));
    }

    #[test]
    fn test_parse_pe_imports_overlapping_names() {
        // 300 entries whose names start at successive offsets of one 600-byte
        // string: every name is distinct, but the text kept stays capped.
        let mut buf = build_pe_with_imports(&["x.dll"]);
        let (raw, rva, s_off) = (0x200usize, 0x1000u32, 6100usize);
        let mut x: u32 = 12345;
        let name: Vec<u8> = (0..600)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                b'a' + ((x >> 16) % 26) as u8
            })
            .collect();
        buf[raw + s_off..raw + s_off + 600].copy_from_slice(&name);
        buf[raw + s_off + 600] = 0;
        for i in 0..300 {
            let ent = raw + i * 20;
            buf[ent..ent + 20].fill(0);
            buf[ent + 12..ent + 16].copy_from_slice(&(rva + (s_off + i) as u32).to_le_bytes());
        }
        buf[raw + 300 * 20..raw + 301 * 20].fill(0);
        let dlls = parse_pe_import_list(&buf).unwrap();
        assert_eq!(dlls.count, 300);
        assert_eq!(dlls.names.len(), IMPORT_NAMES_KEPT);
        assert!(dlls.names.iter().map(|n| n.len()).sum::<usize>() <= IMPORT_NAMES_KEPT * 260);
        let last = std::str::from_utf8(&name[299..299 + 260]).unwrap();
        assert!(dlls.contains(last));
    }

    #[test]
    fn test_parse_pe_imports_past_256() {
        let names: Vec<String> = (0..260).map(|i| format!("d{:03}.dll", i)).collect();
        let refs: Vec<&str> = names.iter().map(|n| n.as_str()).collect();
        let buf = build_pe_with_imports(&refs);
        let dlls = parse_pe_import_list(&buf).unwrap();
        assert_eq!(dlls.count, 260);
        // Only the first IMPORT_NAMES_KEPT names are kept as text, but every
        // name matches.
        assert_eq!(dlls.names.len(), IMPORT_NAMES_KEPT);
        assert_eq!(dlls.names.last().map(|d| d.as_str()), Some("d255.dll"));
        assert!(dlls.contains("d259.dll"));
        assert!(dlls.contains("d000.dll"));
        assert!(!dlls.contains("d260.dll"));
    }

    #[test]
    fn test_pe_log_json_list_limits() {
        let count = |data: &[u8], key: &str| {
            let mut js = JsonBuilder::try_new_object().unwrap();
            pe_log_json(data, &mut js).unwrap();
            js.close().unwrap();
            let out = unsafe {
                let ptr = crate::jsonbuilder::SCJbPtr(&mut js);
                std::slice::from_raw_parts(ptr, crate::jsonbuilder::SCJbLen(&js))
            };
            let v: serde_json::Value = serde_json::from_slice(out).unwrap();
            v["executable"][key].as_array().map_or(0, |a| a.len())
        };
        let buf = build_pe_many_sections(100, 97, 98);
        assert_eq!(count(&buf, "sections_detail"), 96);
        assert_eq!(
            count(&build_pe_many_sections(3, 1, 2), "sections_detail"),
            3
        );
        let names: Vec<String> = (0..260).map(|i| format!("d{:03}.dll", i)).collect();
        let refs: Vec<&str> = names.iter().map(|n| n.as_str()).collect();
        let buf = build_pe_with_imports(&refs);
        assert_eq!(count(&buf, "imports"), 256);
        assert_eq!(
            count(&build_pe_with_imports(&["a.dll", "b.dll"]), "imports"),
            2
        );
    }

    #[test]
    fn test_rva_to_offset_long_table() {
        let buf = build_pe_many_sections(200, 0, 150);
        let (core, _) = parse_core(&buf, true).unwrap();
        let s = &core.sections;
        for i in [0usize, 1, 99, 150, 199] {
            let want = s[i].raw_data_offset as usize + 0x10;
            assert_eq!(rva_to_offset(s[i].virtual_address + 0x10, s), Some(want));
        }
        assert_eq!(rva_to_offset(0x10, s), None);
        assert_eq!(rva_to_offset(s[199].virtual_address + 0x200, s), None);
    }

    #[test]
    fn test_prefilter_once_per_engine() {
        let mut cache = PeFileCache::default();
        assert!(prefilter_once(&mut cache, 1));
        assert!(!prefilter_once(&mut cache, 1));
        // A reloaded engine adds the rules again, once.
        assert!(prefilter_once(&mut cache, 2));
        assert!(!prefilter_once(&mut cache, 2));
        // So does an engine with version 0.
        let mut cache = PeFileCache::default();
        assert!(prefilter_once(&mut cache, 0));
        assert!(!prefilter_once(&mut cache, 0));
    }

    #[test]
    fn test_seen_stale_doubles() {
        let seen = Seen {
            len: 1000,
            done: false,
        };
        assert!(!seen.stale(1999, false));
        assert!(seen.stale(2000, false));
        assert!(seen.stale(1000, true));
        assert!(Seen::default().stale(1, false));
        assert!(!Seen {
            len: 1000,
            done: true
        }
        .stale(5000, true));
    }

    #[test]
    fn test_parse_pe_imports_basic() {
        let buf = build_pe_with_imports(&["KERNEL32.dll", "USER32.dll", "WS2_32.dll"]);
        let imports = parse_pe_imports(&buf).expect("should parse imports");
        assert_eq!(imports.len(), 3);
        assert!(imports.contains(&"kernel32.dll".to_string()));
        assert!(imports.contains(&"user32.dll".to_string()));
        assert!(imports.contains(&"ws2_32.dll".to_string()));
    }

    #[test]
    fn test_parse_pe_imports_empty() {
        // Build a PE with import directory RVA=0 (no imports)
        let mut buf = vec![0u8; 0x400];
        buf[0..2].copy_from_slice(b"MZ");
        buf[60..64].copy_from_slice(&0x40u32.to_le_bytes());
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");
        buf[0x44..0x46].copy_from_slice(&0x014Cu16.to_le_bytes());
        buf[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
        buf[0x54..0x56].copy_from_slice(&0x00E0u16.to_le_bytes());
        let opt = 0x58usize;
        buf[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes());
        buf[opt + 0x5C..opt + 0x60].copy_from_slice(&16u32.to_le_bytes());
        // Import dir RVA = 0 → no imports
        let imports = parse_pe_imports(&buf).expect("should return empty vec");
        assert!(imports.is_empty());
    }

    #[test]
    fn test_parse_pe_imports_case_insensitive() {
        let buf = build_pe_with_imports(&["Kernel32.DLL"]);
        let imports = parse_pe_imports(&buf).unwrap();
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0], "kernel32.dll"); // lowercased
    }

    #[test]
    fn test_parse_pe_imports_not_pe() {
        let buf = vec![0u8; 100];
        assert!(parse_pe_imports(&buf).is_none());
    }

    #[test]
    fn test_rva_to_offset_basic() {
        let sections = vec![SectionInfo {
            name: [0; 8],
            virtual_address: 0x1000,
            virtual_size: 0x2000,
            raw_data_offset: 0x400,
            raw_data_size: 0x2000,
            characteristics: 0,
        }];
        assert_eq!(rva_to_offset(0x1000, &sections), Some(0x400));
        assert_eq!(rva_to_offset(0x1100, &sections), Some(0x500));
        assert_eq!(rva_to_offset(0x0FFF, &sections), None); // before section
        assert_eq!(rva_to_offset(0x3000, &sections), None); // after section
    }

    #[test]
    fn test_parse_option_import_bare() {
        // Bare DLL name (new syntax)
        let data = parse_executable_options("kernel32.dll").unwrap();
        let dlls = data.import_dlls.as_ref().unwrap();
        assert_eq!(dlls.as_slice(), &["kernel32.dll"]);
    }

    #[test]
    fn test_parse_option_import_bare_mixed_case() {
        let data = parse_executable_options("WS2_32.DLL").unwrap();
        let dlls = data.import_dlls.as_ref().unwrap();
        assert_eq!(dlls.as_slice(), &["ws2_32.dll"]); // lowercased
    }

    #[test]
    fn test_parse_option_import_bare_combined() {
        // Bare DLL name combined with other options
        let data = parse_executable_options("arch x86, ws2_32.dll").unwrap();
        let dlls = data.import_dlls.as_ref().unwrap();
        assert_eq!(dlls.as_slice(), &["ws2_32.dll"]);
    }

    #[test]
    fn test_parse_option_import_multi_bare() {
        // Multiple DLL names comma-separated
        let data = parse_executable_options("ws2_32.dll, wininet.dll, kernel32.dll").unwrap();
        let dlls = data.import_dlls.as_ref().unwrap();
        assert_eq!(dlls.len(), 3);
        assert!(dlls.contains(&"ws2_32.dll".to_string()));
        assert!(dlls.contains(&"wininet.dll".to_string()));
        assert!(dlls.contains(&"kernel32.dll".to_string()));
    }

    #[test]
    fn test_parse_option_import_multi_with_options() {
        // Multiple DLLs mixed with other keyword options
        let data = parse_executable_options("arch x86, ws2_32.dll, wininet.dll").unwrap();
        assert_eq!(data.architecture, 0x014C);
        let dlls = data.import_dlls.as_ref().unwrap();
        assert_eq!(dlls.len(), 2);
        assert!(dlls.contains(&"ws2_32.dll".to_string()));
        assert!(dlls.contains(&"wininet.dll".to_string()));
    }

    #[test]
    fn test_parse_option_import_prefix_rejected() {
        // The "import" prefix is no longer supported; use bare DLL names.
        assert!(parse_executable_options("import kernel32.dll").is_none());
    }

    #[test]
    fn test_pe_log_json_includes_imports() {
        let buf = build_pe_with_imports(&["KERNEL32.dll", "ADVAPI32.dll"]);
        let mut js = JsonBuilder::try_new_object().expect("JsonBuilder::try_new_object failed");
        pe_log_json(&buf, &mut js).expect("pe_log_json failed");
        js.close().expect("close failed");
        let output = unsafe {
            let ptr = crate::jsonbuilder::SCJbPtr(&mut js);
            let len = crate::jsonbuilder::SCJbLen(&js);
            std::str::from_utf8(std::slice::from_raw_parts(ptr, len))
                .unwrap()
                .to_string()
        };
        assert!(
            output.contains("\"imports\""),
            "Expected 'imports' array in JSON output, got: {}",
            output
        );
        assert!(
            output.contains("kernel32.dll"),
            "Expected 'kernel32.dll' in imports, got: {}",
            output
        );
        assert!(
            output.contains("advapi32.dll"),
            "Expected 'advapi32.dll' in imports, got: {}",
            output
        );
    }

    // ================================================================
    // PE32+ (64-bit) import parsing tests
    // ================================================================

    /// Build a PE32+ (x86_64) binary with the given import DLL names.
    fn build_pe32plus_with_imports(dll_names: &[&str]) -> Vec<u8> {
        let mut buf = vec![0u8; 0x2200];

        // DOS header
        buf[0..2].copy_from_slice(b"MZ");
        let pe_offset: u32 = 0x40;
        buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());

        // PE signature
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");

        // COFF header
        buf[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes()); // Machine: x86_64
        buf[0x46..0x48].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections
                                                              // SizeOfOptionalHeader: 112 standard + 128 data dirs = 240 = 0xF0
        buf[0x54..0x56].copy_from_slice(&0x00F0u16.to_le_bytes());
        buf[0x56..0x58].copy_from_slice(&0x0022u16.to_le_bytes()); // Characteristics

        // Optional header
        let opt = 0x58usize;
        buf[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes()); // Magic: PE32+

        // NumberOfRvaAndSizes at opt + 0x6C (PE32+)
        buf[opt + 0x6C..opt + 0x70].copy_from_slice(&16u32.to_le_bytes());

        // Import directory data directory at opt + 0x70 + 8 (index 1)
        let import_dd = opt + 0x70 + 8;
        let import_rva: u32 = 0x1000;
        let num_entries = dll_names.len();
        let import_size: u32 = ((num_entries + 1) * 20) as u32;
        buf[import_dd..import_dd + 4].copy_from_slice(&import_rva.to_le_bytes());
        buf[import_dd + 4..import_dd + 8].copy_from_slice(&import_size.to_le_bytes());

        // Section header at opt + 0xF0
        let sh = opt + 0xF0;
        buf[sh..sh + 8].copy_from_slice(b".idata\0\0");
        buf[sh + 8..sh + 12].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[sh + 12..sh + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sh + 16..sh + 20].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[sh + 20..sh + 24].copy_from_slice(&0x0200u32.to_le_bytes());

        let raw_base = 0x200usize;
        let names_start_rva = import_rva + import_size;
        let mut name_cursor = import_size as usize;

        for (i, dll) in dll_names.iter().enumerate() {
            let ent = raw_base + i * 20;
            let name_rva = names_start_rva + (name_cursor - import_size as usize) as u32;
            buf[ent + 12..ent + 16].copy_from_slice(&name_rva.to_le_bytes());

            let name_file_off = raw_base + name_cursor;
            buf[name_file_off..name_file_off + dll.len()].copy_from_slice(dll.as_bytes());
            buf[name_file_off + dll.len()] = 0;
            name_cursor += dll.len() + 1;
        }

        buf
    }

    #[test]
    fn test_parse_pe_imports_pe32plus() {
        let buf = build_pe32plus_with_imports(&["KERNEL32.dll", "ntdll.dll"]);
        let imports = parse_pe_imports(&buf).expect("PE32+ imports should parse");
        assert_eq!(imports.len(), 2);
        assert!(imports.contains(&"kernel32.dll".to_string()));
        assert!(imports.contains(&"ntdll.dll".to_string()));
    }

    #[test]
    fn test_parse_pe_imports_pe32plus_single() {
        let buf = build_pe32plus_with_imports(&["VCRUNTIME140.dll"]);
        let imports = parse_pe_imports(&buf).expect("single PE32+ import");
        assert_eq!(imports, vec!["vcruntime140.dll"]);
    }

    #[test]
    fn test_parse_pe_imports_pe32plus_many() {
        // 10 DLLs in a PE32+ binary
        let names: Vec<&str> = vec![
            "KERNEL32.dll",
            "ntdll.dll",
            "USER32.dll",
            "GDI32.dll",
            "ADVAPI32.dll",
            "SHELL32.dll",
            "ole32.dll",
            "OLEAUT32.dll",
            "WS2_32.dll",
            "WININET.dll",
        ];
        let buf = build_pe32plus_with_imports(&names);
        let imports = parse_pe_imports(&buf).expect("many PE32+ imports");
        assert_eq!(imports.len(), 10);
        assert!(imports.contains(&"kernel32.dll".to_string()));
        assert!(imports.contains(&"wininet.dll".to_string()));
        assert!(imports.contains(&"oleaut32.dll".to_string()));
    }

    // ================================================================
    // Single-import and DLL name edge cases
    // ================================================================

    #[test]
    fn test_parse_pe_imports_single_dll() {
        let buf = build_pe_with_imports(&["msvcrt.dll"]);
        let imports = parse_pe_imports(&buf).unwrap();
        assert_eq!(imports, vec!["msvcrt.dll"]);
    }

    #[test]
    fn test_parse_pe_imports_duplicate_dlls() {
        // A PE with the same DLL listed twice (unusual, but valid per format)
        let buf = build_pe_with_imports(&["KERNEL32.dll", "KERNEL32.dll"]);
        let imports = parse_pe_import_list(&buf).unwrap();
        // Both entries count; the name is kept once and matches in any case.
        assert_eq!(imports.count, 2);
        assert_eq!(imports.names, vec!["kernel32.dll"]);
        assert!(imports.contains("kernel32.dll"));
        assert!(imports.contains("Kernel32.DLL"));
    }

    #[test]
    fn test_parse_pe_imports_long_dll_name() {
        // DLL name near the 260-char max
        let long_name = format!("{}.dll", "A".repeat(250));
        let buf = build_pe_with_imports(&[&long_name]);
        let imports = parse_pe_imports(&buf).unwrap();
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0], long_name.to_ascii_lowercase());
    }

    // ================================================================
    // Invalid / truncated PE import table scenarios
    // ================================================================

    #[test]
    fn test_parse_pe_imports_bad_magic() {
        // Valid MZ+PE signature, but bogus optional header magic
        let mut buf = build_pe_with_imports(&["KERNEL32.dll"]);
        buf[0x58..0x5A].copy_from_slice(&0xFFFFu16.to_le_bytes()); // corrupt magic
                                                                   // No valid optional header means no data directories, so no imports.
        assert_eq!(parse_pe_imports(&buf), Some(Vec::new()));
    }

    #[test]
    fn test_parse_pe_imports_import_size_zero() {
        // import_rva is nonzero but import_size is zero → no imports
        let mut buf = build_pe_with_imports(&["KERNEL32.dll"]);
        // Import DD size field: opt(0x58) + 0x60 + 8 + 4 = 0xC4
        let import_dd_size = 0x58 + 0x60 + 8 + 4;
        buf[import_dd_size..import_dd_size + 4].copy_from_slice(&0u32.to_le_bytes());
        let imports = parse_pe_imports(&buf).unwrap();
        assert!(imports.is_empty());
    }

    #[test]
    fn test_parse_pe_imports_num_rva_too_small() {
        // NumberOfRvaAndSizes < 2: the PE has no import directory entry, so
        // it has no imports.
        let mut buf = build_pe_with_imports(&["KERNEL32.dll"]);
        // NumberOfRvaAndSizes at opt + 0x5C = 0x58 + 0x5C = 0xB4
        buf[0xB4..0xB8].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(parse_pe_imports(&buf), Some(Vec::new()));
    }

    #[test]
    fn test_parse_pe_imports_past_data() {
        // Two DLLs: entries plus terminator fill 0x200..0x23C, names follow.
        let buf = build_pe_with_imports(&["KERNEL32.dll", "USER32.dll"]);
        assert_eq!(parse_pe_imports(&buf).map(|v| v.len()), Some(2));
        // Table cut in the middle of the first entry.
        assert!(parse_pe_imports(&buf[..0x200 + 10]).is_none());
        // Table cut before the terminating entry.
        assert!(parse_pe_imports(&buf[..0x200 + 50]).is_none());
        // Table complete but the DLL names are past the data.
        assert!(parse_pe_imports(&buf[..0x200 + 60]).is_none());
        // First name cut before its terminating NUL.
        assert!(parse_pe_imports(&buf[..0x200 + 60 + 4]).is_none());
        // Everything up to the end of the last name's NUL is enough.
        let end = 0x200 + 60 + "KERNEL32.dll".len() + 1 + "USER32.dll".len() + 1;
        assert_eq!(parse_pe_imports(&buf[..end]).map(|v| v.len()), Some(2));
        // Only the last name cut before its NUL.
        assert!(parse_pe_imports(&buf[..end - 3]).is_none());
    }

    #[test]
    fn test_parse_pe_imports_truncated_at_entries() {
        // Truncate the file so import directory entries are partially present
        let buf = build_pe_with_imports(&["KERNEL32.dll", "USER32.dll"]);
        // Import entries start at file offset 0x200; truncate in the middle
        let truncated = buf[..0x210].to_vec(); // only 16 bytes of first entry (need 20)
                                               // rva_to_offset will resolve, but entry will be cut short → loop breaks
        let imports = parse_pe_imports(&truncated);
        // May return Some with 0 entries or None depending on section bounds
        if let Some(dlls) = imports {
            // Should have parsed 0 entries since first entry is incomplete
            assert!(dlls.is_empty());
        }
    }

    #[test]
    fn test_parse_pe_imports_name_rva_unresolvable() {
        // Set a DLL's Name RVA to a value outside any section
        let mut buf = build_pe_with_imports(&["KERNEL32.dll", "USER32.dll"]);
        // First entry Name RVA at file offset 0x200 + 12
        // Point it to an RVA that doesn't map to any section
        buf[0x200 + 12..0x200 + 16].copy_from_slice(&0xFFFF0000u32.to_le_bytes());
        let imports = parse_pe_imports(&buf).unwrap();
        // First entry skipped (bad RVA), second entry still parsed
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0], "user32.dll");
    }

    // ================================================================
    // rva_to_offset with multiple sections
    // ================================================================

    #[test]
    fn test_rva_to_offset_multiple_sections() {
        let sections = vec![
            SectionInfo {
                name: [0; 8],
                virtual_address: 0x1000,
                virtual_size: 0x1000,
                raw_data_offset: 0x400,
                raw_data_size: 0x1000,
                characteristics: 0,
            },
            SectionInfo {
                name: [0; 8],
                virtual_address: 0x2000,
                virtual_size: 0x2000,
                raw_data_offset: 0x1400,
                raw_data_size: 0x2000,
                characteristics: 0,
            },
            SectionInfo {
                name: [0; 8],
                virtual_address: 0x5000,
                virtual_size: 0x1000,
                raw_data_offset: 0x3400,
                raw_data_size: 0x800,
                characteristics: 0,
            },
        ];
        // First section
        assert_eq!(rva_to_offset(0x1000, &sections), Some(0x400));
        assert_eq!(rva_to_offset(0x1FFF, &sections), Some(0x13FF));
        // Second section
        assert_eq!(rva_to_offset(0x2000, &sections), Some(0x1400));
        assert_eq!(rva_to_offset(0x2500, &sections), Some(0x1900));
        // Third section
        assert_eq!(rva_to_offset(0x5000, &sections), Some(0x3400));
        // Third section: delta exceeds raw_data_size (0x800)
        assert_eq!(rva_to_offset(0x5900, &sections), None);
        // Gap between sections
        assert_eq!(rva_to_offset(0x4000, &sections), None);
        // Before all sections
        assert_eq!(rva_to_offset(0x0500, &sections), None);
    }

    #[test]
    fn test_rva_to_offset_empty_sections() {
        let sections: Vec<SectionInfo> = vec![];
        assert_eq!(rva_to_offset(0x1000, &sections), None);
    }

    // ================================================================
    // parse_section_headers edge cases
    // ================================================================

    #[test]
    fn test_parse_section_headers_multiple() {
        let buf = build_pe_with_imports(&["KERNEL32.dll"]);
        // This PE has 1 section; verify parsing returns it
        let pe_offset = u32::from_le_bytes([buf[60], buf[61], buf[62], buf[63]]) as usize;
        let num_sections = u16::from_le_bytes([buf[pe_offset + 6], buf[pe_offset + 7]]);
        let sections = parse_section_headers(&buf, pe_offset, num_sections);
        assert_eq!(sections.len(), 1);
        assert_eq!(sections[0].virtual_address, 0x1000);
        assert_eq!(sections[0].raw_data_offset, 0x200);
    }

    #[test]
    fn test_parse_section_headers_truncated() {
        // Build a PE but truncate before section headers complete
        let buf = build_pe_with_imports(&["KERNEL32.dll"]);
        let pe_offset = u32::from_le_bytes([buf[60], buf[61], buf[62], buf[63]]) as usize;
        // Claim 5 sections but only provide data for 1
        let sections = parse_section_headers(&buf[..0x160], pe_offset, 5);
        // Should parse only 1 section (the one that fits)
        assert_eq!(sections.len(), 1);
    }

    #[test]
    fn test_parse_section_headers_zero_sections() {
        let buf = build_pe_with_imports(&["KERNEL32.dll"]);
        let pe_offset = u32::from_le_bytes([buf[60], buf[61], buf[62], buf[63]]) as usize;
        let sections = parse_section_headers(&buf, pe_offset, 0);
        assert!(sections.is_empty());
    }

    // ================================================================
    // Parser + parsed-object matching integration tests
    // ================================================================

    /// Helper: parse options and return whether a PE with the given DLLs
    /// would match the import filter (simulates detection logic).
    fn imports_match(option_str: &str, pe_dlls: &[&str]) -> bool {
        let data = match parse_executable_options(option_str) {
            Some(d) => d,
            None => return false,
        };
        let needles = match &data.import_dlls {
            None => return true, // no import filter
            Some(dlls) => dlls,
        };
        let lowered: Vec<String> = pe_dlls.iter().map(|s| s.to_ascii_lowercase()).collect();
        let import_set: HashSet<&str> = lowered.iter().map(|s| s.as_str()).collect();
        needles.iter().all(|n| import_set.contains(n.as_str()))
    }

    #[test]
    fn test_match_single_dll_present() {
        assert!(imports_match(
            "kernel32.dll",
            &["kernel32.dll", "user32.dll"]
        ));
    }

    #[test]
    fn test_match_single_dll_absent() {
        assert!(!imports_match(
            "ws2_32.dll",
            &["kernel32.dll", "user32.dll"]
        ));
    }

    #[test]
    fn test_match_multi_dll_all_present() {
        assert!(imports_match(
            "ws2_32.dll, wininet.dll",
            &["kernel32.dll", "ws2_32.dll", "wininet.dll", "advapi32.dll"],
        ));
    }

    #[test]
    fn test_match_multi_dll_one_missing() {
        assert!(!imports_match(
            "ws2_32.dll, urlmon.dll",
            &["kernel32.dll", "ws2_32.dll", "wininet.dll"],
        ));
    }

    #[test]
    fn test_match_multi_dll_all_missing() {
        assert!(!imports_match(
            "urlmon.dll, wldap32.dll",
            &["kernel32.dll", "user32.dll"],
        ));
    }

    #[test]
    fn test_match_case_insensitive() {
        assert!(imports_match("KERNEL32.DLL", &["kernel32.dll"]));
        assert!(imports_match("kernel32.dll", &["KERNEL32.DLL"]));
    }

    #[test]
    fn test_match_no_import_filter() {
        // No DLLs in keyword → matches any PE
        assert!(imports_match("arch x86", &["kernel32.dll"]));
    }

    #[test]
    fn test_match_against_empty_imports() {
        // PE has no imports, but rule requires one
        assert!(!imports_match("kernel32.dll", &[]));
    }

    #[test]
    fn test_match_combined_options_with_dlls() {
        // Verifies parsed object has both arch and DLL filters populated
        let data = parse_executable_options("arch x86_64, ws2_32.dll, advapi32.dll, sections <10")
            .unwrap();
        assert_eq!(data.architecture, 0x8664);
        assert!(!data.sections.is_null());
        let dlls = data.import_dlls.as_ref().unwrap();
        assert_eq!(dlls.len(), 2);
        assert_eq!(dlls[0], "ws2_32.dll");
        assert_eq!(dlls[1], "advapi32.dll");
    }

    #[test]
    fn test_match_dlls_interspersed_with_options() {
        // DLLs interspersed with keyword options
        let data =
            parse_executable_options("kernel32.dll, arch x86, ws2_32.dll, subsystem 3").unwrap();
        assert_eq!(data.architecture, 0x014C);
        assert!(!data.subsystem.is_null());
        let dlls = data.import_dlls.as_ref().unwrap();
        assert_eq!(dlls.len(), 2);
        assert!(dlls.contains(&"kernel32.dll".to_string()));
        assert!(dlls.contains(&"ws2_32.dll".to_string()));
    }

    #[test]
    fn test_parse_and_check_pe32_imports() {
        // End-to-end: build a PE32, parse its imports, match against parsed options
        let pe = build_pe_with_imports(&["KERNEL32.dll", "WS2_32.dll", "ADVAPI32.dll"]);
        let imports = parse_pe_imports(&pe).unwrap();

        // Rule: ws2_32.dll, advapi32.dll should match
        let data = parse_executable_options("ws2_32.dll, advapi32.dll").unwrap();
        let needles = data.import_dlls.as_ref().unwrap();
        let import_set: HashSet<&str> = imports.iter().map(|s| s.as_str()).collect();
        assert!(needles.iter().all(|n| import_set.contains(n.as_str())));
    }

    #[test]
    fn test_parse_and_check_pe32plus_imports() {
        // End-to-end: build a PE32+, parse its imports, match against parsed options
        let pe = build_pe32plus_with_imports(&["ntdll.dll", "KERNEL32.dll", "WININET.dll"]);
        let imports = parse_pe_imports(&pe).unwrap();

        // Rule: wininet.dll should match
        let data = parse_executable_options("wininet.dll").unwrap();
        let needles = data.import_dlls.as_ref().unwrap();
        let import_set: HashSet<&str> = imports.iter().map(|s| s.as_str()).collect();
        assert!(needles.iter().all(|n| import_set.contains(n.as_str())));

        // Rule: urlmon.dll should NOT match
        let data2 = parse_executable_options("urlmon.dll").unwrap();
        let needles2 = data2.import_dlls.as_ref().unwrap();
        assert!(!needles2.iter().all(|n| import_set.contains(n.as_str())));
    }

    #[test]
    fn test_parse_and_check_partial_match_fails() {
        // Only 2 of 3 requested DLLs are present → must fail
        let pe = build_pe_with_imports(&["KERNEL32.dll", "WS2_32.dll"]);
        let imports = parse_pe_imports(&pe).unwrap();
        let data = parse_executable_options("kernel32.dll, ws2_32.dll, wininet.dll").unwrap();
        let needles = data.import_dlls.as_ref().unwrap();
        let import_set: HashSet<&str> = imports.iter().map(|s| s.as_str()).collect();
        assert!(!needles.iter().all(|n| import_set.contains(n.as_str())));
    }

    // ================================================================
    // New fields: parsing and option tests
    // ================================================================

    #[test]
    fn test_parse_pe_metadata_new_fields() {
        let mut buf = vec![0u8; 300];
        buf[0..2].copy_from_slice(b"MZ");
        let pe_offset = 64u32;
        buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());
        buf[64..68].copy_from_slice(b"PE\0\0");
        buf[68..70].copy_from_slice(&0x014Cu16.to_le_bytes()); // machine
        buf[70..72].copy_from_slice(&1u16.to_le_bytes()); // num_sections

        // Timestamp at pe_offset+8
        buf[72..76].copy_from_slice(&0x5F3B4C00u32.to_le_bytes());
        // Characteristics
        buf[86..88].copy_from_slice(&0x0102u16.to_le_bytes());

        // Optional header at pe_offset+24 = 88
        let opt = 88;
        buf[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes()); // magic PE32
                                                                     // SizeOfHeaders at opt+0x3C
        buf[opt + 0x3C..opt + 0x40].copy_from_slice(&0x400u32.to_le_bytes());
        // Checksum at opt+0x40
        buf[opt + 0x40..opt + 0x44].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());

        let meta = parse_pe_metadata(&buf).unwrap();
        assert_eq!(meta.magic, 0x10b);
        assert_eq!(meta.timestamp, 0x5F3B4C00);
        assert_eq!(meta.checksum, 0xDEADBEEF);
        assert_eq!(meta.size_of_headers, 0x400);
    }

    #[test]
    fn test_parse_option_pe_type() {
        let data = parse_executable_options("pe_type pe32").unwrap();
        assert_eq!(data.pe_type, 0x10b);

        let data = parse_executable_options("pe_type pe32+").unwrap();
        assert_eq!(data.pe_type, 0x20b);

        let data = parse_executable_options("pe_type pe64").unwrap();
        assert_eq!(data.pe_type, 0x20b);

        assert!(parse_executable_options("pe_type invalid").is_none());
    }

    #[test]
    fn test_parse_option_timestamp() {
        let data = parse_executable_options("timestamp >0").unwrap();
        assert!(!data.timestamp.is_null());
    }

    #[test]
    fn test_parse_option_checksum() {
        let data = parse_executable_options("checksum 0").unwrap();
        assert!(!data.checksum.is_null());
    }

    #[test]
    fn test_parse_option_size_of_headers() {
        let data = parse_executable_options("size_of_headers >0x200").unwrap();
        assert!(!data.size_of_headers.is_null());
    }

    #[test]
    fn test_parse_option_num_imports() {
        let data = parse_executable_options("num_imports >5").unwrap();
        assert!(!data.num_imports.is_null());
    }

    #[test]
    fn test_parse_option_num_exports() {
        let data = parse_executable_options("num_exports >0").unwrap();
        assert!(!data.num_exports.is_null());
    }

    #[test]
    fn test_parse_option_section_name() {
        let data = parse_executable_options("section_name .text").unwrap();
        assert_eq!(data.section_name.as_deref(), Some(".text"));

        // Verify case-insensitive: needle is lowercased at parse time
        let data2 = parse_executable_options("section_name .UPX0").unwrap();
        assert_eq!(data2.section_name.as_deref(), Some(".upx0"));
    }

    #[test]
    fn test_parse_option_export_name() {
        let data = parse_executable_options("export_name mydll.dll").unwrap();
        assert_eq!(data.export_name.as_deref(), Some("mydll.dll"));
    }

    #[test]
    fn test_parse_option_section_wx() {
        let data = parse_executable_options("section_wx").unwrap();
        assert!(data.section_wx);
    }

    #[test]
    fn test_parse_option_combined_new_fields() {
        let data = parse_executable_options(
            "arch x86, pe_type pe32, timestamp >0, section_wx, num_imports >3",
        )
        .unwrap();
        assert_eq!(data.architecture, 0x014C);
        assert_eq!(data.pe_type, 0x10b);
        assert!(!data.timestamp.is_null());
        assert!(data.section_wx);
        assert!(!data.num_imports.is_null());
    }

    #[test]
    fn test_has_wx_section_true() {
        let sections = vec![SectionInfo {
            name: *b".text\0\0\0",
            virtual_address: 0x1000,
            virtual_size: 0x1000,
            raw_data_offset: 0x400,
            raw_data_size: 0x1000,
            characteristics: IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE,
        }];
        assert!(has_wx_section(&sections));
    }

    #[test]
    fn test_has_wx_section_false() {
        let sections = vec![
            SectionInfo {
                name: *b".text\0\0\0",
                virtual_address: 0x1000,
                virtual_size: 0x1000,
                raw_data_offset: 0x400,
                raw_data_size: 0x1000,
                characteristics: IMAGE_SCN_MEM_EXECUTE, // execute only, no write
            },
            SectionInfo {
                name: *b".data\0\0\0",
                virtual_address: 0x2000,
                virtual_size: 0x1000,
                raw_data_offset: 0x1400,
                raw_data_size: 0x1000,
                characteristics: IMAGE_SCN_MEM_WRITE, // write only, no execute
            },
        ];
        assert!(!has_wx_section(&sections));
    }

    #[test]
    fn test_section_name_str() {
        assert_eq!(section_name_str(b".text\0\0\0"), ".text");
        assert_eq!(section_name_str(b".reloc\0\0"), ".reloc");
        assert_eq!(section_name_str(b"12345678"), "12345678"); // full 8 chars, no null
        assert_eq!(section_name_str(b"\0\0\0\0\0\0\0\0"), "");
    }

    #[test]
    fn test_parse_section_headers_names_and_characteristics() {
        // Build a PE with imports and check section name/characteristics parsing
        let buf = build_pe_with_imports(&["KERNEL32.dll"]);
        let pe_offset = u32::from_le_bytes([buf[60], buf[61], buf[62], buf[63]]) as usize;
        let num_sections = u16::from_le_bytes([buf[pe_offset + 6], buf[pe_offset + 7]]);
        let sections = parse_section_headers(&buf, pe_offset, num_sections);
        assert_eq!(sections.len(), 1);
        assert_eq!(section_name_str(&sections[0].name), ".idata");
    }

    /// Build a PE32 with an export directory.
    fn build_pe_with_exports(dll_name: &str, num_functions: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 0x2200];

        // DOS header
        buf[0..2].copy_from_slice(b"MZ");
        let pe_offset: u32 = 0x40;
        buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());

        // PE signature
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");

        // COFF header
        buf[0x44..0x46].copy_from_slice(&0x014Cu16.to_le_bytes()); // Machine: x86
        buf[0x46..0x48].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections
        buf[0x54..0x56].copy_from_slice(&0x00E0u16.to_le_bytes()); // SizeOfOptionalHeader
        buf[0x56..0x58].copy_from_slice(&0x0102u16.to_le_bytes()); // Characteristics

        // Optional header
        let opt = 0x58usize;
        buf[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes()); // Magic: PE32
        buf[opt + 0x5C..opt + 0x60].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

        // Export directory data directory at index 0 (opt+0x60)
        let export_dd = opt + 0x60;
        let export_rva: u32 = 0x1000;
        buf[export_dd..export_dd + 4].copy_from_slice(&export_rva.to_le_bytes());
        buf[export_dd + 4..export_dd + 8].copy_from_slice(&40u32.to_le_bytes()); // size

        // Section header at opt+0xE0
        let sh = opt + 0xE0;
        buf[sh..sh + 8].copy_from_slice(b".edata\0\0");
        buf[sh + 8..sh + 12].copy_from_slice(&0x2000u32.to_le_bytes()); // VirtualSize
        buf[sh + 12..sh + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        buf[sh + 16..sh + 20].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfRawData
        buf[sh + 20..sh + 24].copy_from_slice(&0x0200u32.to_le_bytes()); // PointerToRawData

        // Export directory at file offset 0x200 (section base)
        let exp = 0x200usize;
        // NumberOfFunctions at +20
        buf[exp + 20..exp + 24].copy_from_slice(&num_functions.to_le_bytes());
        // Name RVA at +12: point to after the export dir table
        let name_rva: u32 = 0x1000 + 40; // section_va + 40
        buf[exp + 12..exp + 16].copy_from_slice(&name_rva.to_le_bytes());

        // Write DLL name at file offset 0x200 + 40
        let name_off = exp + 40;
        buf[name_off..name_off + dll_name.len()].copy_from_slice(dll_name.as_bytes());
        buf[name_off + dll_name.len()] = 0;

        buf
    }

    #[test]
    fn test_parse_pe_exports_basic() {
        let buf = build_pe_with_exports("mylib.dll", 42);
        let pe_offset = 0x40;
        let sections = parse_section_headers(&buf, pe_offset, 1);
        let (name, count) = parse_pe_exports(&buf, pe_offset, &sections).unwrap();
        assert_eq!(name.as_deref(), Some("mylib.dll"));
        assert_eq!(count, 42);
    }

    #[test]
    fn test_parse_pe_exports_no_exports() {
        // Build a PE with no export directory (RVA=0)
        let mut buf = vec![0u8; 0x400];
        buf[0..2].copy_from_slice(b"MZ");
        buf[60..64].copy_from_slice(&0x40u32.to_le_bytes());
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");
        buf[0x44..0x46].copy_from_slice(&0x014Cu16.to_le_bytes());
        buf[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
        buf[0x54..0x56].copy_from_slice(&0x00E0u16.to_le_bytes());
        let opt = 0x58usize;
        buf[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes());
        buf[opt + 0x5C..opt + 0x60].copy_from_slice(&16u32.to_le_bytes());
        let sections = parse_section_headers(&buf, 0x40, 1);
        let (name, count) = parse_pe_exports(&buf, 0x40, &sections).unwrap();
        assert!(name.is_none());
        assert_eq!(count, 0);
    }

    #[test]
    fn test_parse_pe_exports_past_data() {
        let buf = build_pe_with_exports("mylib.dll", 7);
        let sections = parse_section_headers(&buf, 0x40, 1);
        let export_off = rva_to_offset(0x1000, &sections).unwrap();
        let name_rva =
            u32::from_le_bytes(buf[export_off + 12..export_off + 16].try_into().unwrap());
        let name_off = rva_to_offset(name_rva, &sections).unwrap();
        let name_end = name_off + "mylib.dll".len() + 1;
        assert_eq!(
            parse_pe_exports(&buf[..name_end], 0x40, &sections),
            Some((Some("mylib.dll".to_string()), 7))
        );
        // Directory complete, name past the data or cut before its NUL.
        assert!(parse_pe_exports(&buf[..name_off], 0x40, &sections).is_none());
        assert!(parse_pe_exports(&buf[..name_end - 1], 0x40, &sections).is_none());
        // Export directory cut short: count unknown.
        assert!(parse_pe_exports(&buf[..export_off + 39], 0x40, &sections).is_none());
        assert!(parse_pe_exports(&buf[..export_off], 0x40, &sections).is_none());
    }

    #[test]
    fn test_detect_meta_full_unknown_counts() {
        let mut meta = SCDetectPeMetadata::default();
        detect_meta_full(&mut meta, &[], None, Some(3));
        assert!(meta.imports_unknown);
        assert_eq!(meta.num_imports, 0);
        assert!(!meta.exports_unknown);
        assert_eq!(meta.num_exports, 3);
        detect_meta_full(&mut meta, &[], Some(2), None);
        assert!(!meta.imports_unknown);
        assert_eq!(meta.num_imports, 2);
        assert!(meta.exports_unknown);
    }

    unsafe fn test_ctx(opts: &str) -> *mut DetectWindowsPEData {
        let c = std::ffi::CString::new(opts).unwrap();
        let p = SCDetectWindowsPEParse(c.as_ptr());
        assert!(!p.is_null(), "parse failed: {}", opts);
        p
    }

    fn test_core(meta: SCDetectPeMetadata) -> PeCore {
        PeCore {
            meta,
            sections: Vec::new(),
            sections_complete: true,
            imports: Some(ImportList::default()),
            export_name: None,
        }
    }

    fn test_view(core: &PeCore, file_version: Located<u64>) -> PeView<'_> {
        PeView {
            core,
            signature: Located::Absent,
            file_version,
            version_info: Located::Absent,
        }
    }

    #[test]
    fn test_parse_options_quotes_and_repeats() {
        // A comma inside a quoted value stays in the value.
        let d =
            parse_executable_options(r#"cert_subject "CN=Acme, O=Acme Corp", arch x86"#).unwrap();
        assert_eq!(d.cert_subject.as_deref(), Some("cn=acme, o=acme corp"));
        assert_eq!(d.architecture, 0x014C);
        assert!(d.import_dlls.is_none());
        let d = parse_executable_options(r#"cert_subject "Acme, Inc.""#).unwrap();
        assert_eq!(d.cert_subject.as_deref(), Some("acme, inc."));
        assert!(d.import_dlls.is_none());
        let d = parse_executable_options(r#"version_info "/a{1,3}/""#).unwrap();
        assert_eq!(d.version_info.len(), 1);
        // Unclosed quote.
        assert!(parse_executable_options(r#"cert_subject "Acme, arch x86"#).is_none());
        // A token that is not an option, flag or DLL name.
        assert!(parse_executable_options("size >1000, <5000").is_none());
        assert!(parse_executable_options("size >1000, bogus").is_none());
        // Options other than version_info and DLL names may appear once.
        assert!(parse_executable_options("size >1000, size <5000").is_none());
        assert!(parse_executable_options("sections 1, sections 5").is_none());
        assert!(parse_executable_options("file_version >1.0.0.0, file_version <2.0.0.0").is_none());
        assert!(parse_executable_options("arch x86, arch arm").is_none());
        assert!(parse_executable_options("section_wx, section_wx").is_none());
        let d =
            parse_executable_options(r#"version_info "Acme", version_info "acme_update""#).unwrap();
        assert_eq!(d.version_info.len(), 2);
        let d = parse_executable_options("kernel32.dll, 7z.dll, KERNEL32.DLL").unwrap();
        assert_eq!(
            d.import_dlls.as_deref(),
            Some(
                &[
                    "kernel32.dll".to_string(),
                    "7z.dll".to_string(),
                    "kernel32.dll".to_string()
                ][..]
            )
        );
    }

    #[test]
    fn test_normalize_serial_and_thumbprint() {
        assert_eq!(normalize_serial("00:8F:AB:01"), "8FAB01");
        assert_eq!(normalize_serial("8f:ab:01"), "8FAB01");
        assert_eq!(normalize_serial("0x008FAB01"), "8FAB01");
        assert_eq!(normalize_serial("00"), "00");
        assert_eq!(normalize_serial("00:00"), "00");
        let d = parse_executable_options("cert_serial 00:0A:1B, cert_thumbprint 0x29d4").unwrap();
        assert_eq!(d.cert_serial.as_deref(), Some("0A1B"));
        assert_eq!(d.cert_thumbprint.as_deref(), Some("29D4"));
        let cert = PeCertInfo {
            subject: String::new(),
            issuer: String::new(),
            serial: "8F:AB:01".to_string(),
            thumbprint: String::new(),
        };
        let d = parse_executable_options("cert_serial 00:8F:AB:01").unwrap();
        assert!(signature_matches(std::slice::from_ref(&cert), &d));
        let d = parse_executable_options("cert_serial 8F:AB:02").unwrap();
        assert!(!signature_matches(std::slice::from_ref(&cert), &d));
    }

    #[test]
    fn test_pe_match_unknown_counts() {
        let known = SCDetectPeMetadata {
            valid: true,
            ..Default::default()
        };
        let imports_unknown = SCDetectPeMetadata {
            imports_unknown: true,
            ..known
        };
        let exports_unknown = SCDetectPeMetadata {
            exports_unknown: true,
            ..known
        };
        let m = |meta, opts| unsafe {
            let c = test_ctx(opts);
            let core = test_core(meta);
            let v = pe_match_tables(&test_view(&core, Located::Absent), &*c);
            SCDetectWindowsPEFree(c);
            v
        };
        // A count whose table has not been seen is undecided, not 0.
        assert_eq!(m(known, "num_imports 0"), Verdict::Match);
        assert_eq!(m(known, "num_imports >0"), Verdict::NoMatch);
        assert_eq!(m(imports_unknown, "num_imports 0"), Verdict::Undecided);
        assert_eq!(m(imports_unknown, "num_imports >0"), Verdict::Undecided);
        assert_eq!(m(exports_unknown, "num_imports 0"), Verdict::Match);
        assert_eq!(m(known, "num_exports 0"), Verdict::Match);
        assert_eq!(m(exports_unknown, "num_exports 0"), Verdict::Undecided);
        assert_eq!(
            m(exports_unknown, "export_name foo.dll"),
            Verdict::Undecided
        );
        assert_eq!(m(imports_unknown, "num_exports 0"), Verdict::Match);
        // A filter known to fail decides the rule even if another is undecided.
        assert_eq!(
            m(imports_unknown, "num_imports 0, num_exports >0"),
            Verdict::NoMatch
        );
    }

    #[test]
    fn test_pe_match_tables_partial_data() {
        let meta = SCDetectPeMetadata {
            valid: true,
            ..Default::default()
        };
        let mf = |core: &PeCore, fv: Located<u64>, opts| unsafe {
            let c = test_ctx(opts);
            let v = pe_match_tables(&test_view(core, fv), &*c);
            SCDetectWindowsPEFree(c);
            v
        };
        let m = |core: &PeCore, opts| unsafe {
            let c = test_ctx(opts);
            let v = pe_match_tables(&test_view(core, Located::Absent), &*c);
            SCDetectWindowsPEFree(c);
            v
        };
        let mut core = test_core(meta);
        core.imports = None;
        assert_eq!(m(&core, "kernel32.dll"), Verdict::Undecided);
        core.imports = Some(ImportList::from_names(&["kernel32.dll"]));
        assert_eq!(m(&core, "kernel32.dll"), Verdict::Match);
        assert_eq!(m(&core, "kernel32.dll, ws2_32.dll"), Verdict::NoMatch);

        let mut name = [0u8; 8];
        name[..5].copy_from_slice(b".text");
        core.sections = vec![SectionInfo {
            name,
            virtual_address: 0x1000,
            virtual_size: 0x100,
            raw_data_offset: 0x200,
            raw_data_size: 0x100,
            characteristics: 0,
        }];
        core.sections_complete = false;
        assert_eq!(m(&core, "section_name .text"), Verdict::Match);
        assert_eq!(m(&core, "section_name .rsrc"), Verdict::Undecided);
        assert_eq!(m(&core, "section_wx"), Verdict::Undecided);
        core.sections_complete = true;
        assert_eq!(m(&core, "section_name .rsrc"), Verdict::NoMatch);
        assert_eq!(m(&core, "section_wx"), Verdict::NoMatch);

        assert_eq!(
            mf(&core, Located::Unknown, "file_version >1.0.0.0"),
            Verdict::Undecided
        );
        assert_eq!(
            mf(&core, Located::Absent, "file_version >1.0.0.0"),
            Verdict::NoMatch
        );
        let fv = Located::Found(0x0006_0001_1DB1_4A4E);
        assert_eq!(
            mf(&core, fv.clone(), "file_version >6.0.0.0"),
            Verdict::Match
        );
        assert_eq!(mf(&core, fv, "file_version <6.0.0.0"), Verdict::NoMatch);
        // A file whose version is 0.0.0.0 still has a version resource.
        assert_eq!(
            mf(&core, Located::Found(0), "file_version <1.0.0.0"),
            Verdict::Match
        );
    }

    #[test]
    fn test_arch_arm_matches_armnt() {
        unsafe {
            let c = test_ctx("arch arm");
            for (machine, want) in [
                (0x01C0u16, true),
                (0x01C4, true),
                (0xAA64, false),
                (0x014C, false),
            ] {
                let meta = SCDetectPeMetadata {
                    valid: true,
                    architecture: machine,
                    ..Default::default()
                };
                assert_eq!(pe_match_headers(&meta, &*c), want, "machine {:#x}", machine);
            }
            SCDetectWindowsPEFree(c);
        }
    }

    /// Build one VERSIONINFO node: header, UTF-16 key, value, children.
    fn vi_node(key: &str, value: &[u8], w_value_length: u16, children: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0u8; 6];
        for u in key.encode_utf16() {
            b.extend_from_slice(&u.to_le_bytes());
        }
        b.extend_from_slice(&[0, 0]);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b.extend_from_slice(value);
        for c in children {
            while b.len() % 4 != 0 {
                b.push(0);
            }
            b.extend_from_slice(c);
        }
        let len = b.len() as u16;
        b[0..2].copy_from_slice(&len.to_le_bytes());
        b[2..4].copy_from_slice(&w_value_length.to_le_bytes());
        b
    }

    fn utf16z(s: &str) -> Vec<u8> {
        let mut v: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        v.extend_from_slice(&[0, 0]);
        v
    }

    /// Build a PE32 whose only section (.rsrc, file offset 0x200) holds a
    /// VERSIONINFO resource with FileVersion 6.1.7601.17514 and one
    /// StringTable per entry of `tables`.
    fn build_pe_with_version_info(tables: &[(&str, &[(&str, &str)])]) -> Vec<u8> {
        let mut fixed = vec![0u8; 52];
        fixed[0..4].copy_from_slice(&0xFEEF_04BDu32.to_le_bytes());
        fixed[8..12].copy_from_slice(&((6u32 << 16) | 1).to_le_bytes());
        fixed[12..16].copy_from_slice(&((7601u32 << 16) | 17514).to_le_bytes());
        let string_tables: Vec<Vec<u8>> = tables
            .iter()
            .map(|(lang, strings)| {
                let nodes: Vec<Vec<u8>> = strings
                    .iter()
                    .map(|(k, v)| vi_node(k, &utf16z(v), (v.len() + 1) as u16, &[]))
                    .collect();
                vi_node(lang, &[], 0, &nodes)
            })
            .collect();
        let sfi = vi_node("StringFileInfo", &[], 0, &string_tables);
        let vi = vi_node("VS_VERSION_INFO", &fixed, 52, &[sfi]);

        // Resource directory: type 16 -> name 1 -> language 0x409 -> data entry.
        let mut rsrc = vec![0u8; 0x60];
        let dir = |r: &mut Vec<u8>, at: usize, id: u32, target: u32| {
            r[at + 14..at + 16].copy_from_slice(&1u16.to_le_bytes());
            r[at + 16..at + 20].copy_from_slice(&id.to_le_bytes());
            r[at + 20..at + 24].copy_from_slice(&target.to_le_bytes());
        };
        dir(&mut rsrc, 0, 16, 0x8000_0018);
        dir(&mut rsrc, 0x18, 1, 0x8000_0030);
        dir(&mut rsrc, 0x30, 0x409, 0x48);
        rsrc[0x48..0x4C].copy_from_slice(&(0x1000u32 + 0x60).to_le_bytes());
        rsrc[0x4C..0x50].copy_from_slice(&(vi.len() as u32).to_le_bytes());
        rsrc.extend_from_slice(&vi);

        let mut buf = vec![0u8; 0x200];
        buf[0..2].copy_from_slice(b"MZ");
        buf[60..64].copy_from_slice(&0x40u32.to_le_bytes());
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");
        buf[0x44..0x46].copy_from_slice(&0x014Cu16.to_le_bytes());
        buf[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
        buf[0x54..0x56].copy_from_slice(&0x00E0u16.to_le_bytes());
        let opt = 0x58usize;
        buf[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes());
        buf[opt + 0x5C..opt + 0x60].copy_from_slice(&16u32.to_le_bytes());
        let res_dd = opt + 0x60 + 2 * 8;
        buf[res_dd..res_dd + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[res_dd + 4..res_dd + 8].copy_from_slice(&(rsrc.len() as u32).to_le_bytes());
        let sh = opt + 0xE0;
        buf[sh..sh + 5].copy_from_slice(b".rsrc");
        buf[sh + 8..sh + 12].copy_from_slice(&(rsrc.len() as u32).to_le_bytes());
        buf[sh + 12..sh + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sh + 16..sh + 20].copy_from_slice(&(rsrc.len() as u32).to_le_bytes());
        buf[sh + 20..sh + 24].copy_from_slice(&0x200u32.to_le_bytes());
        buf.extend_from_slice(&rsrc);
        buf
    }

    #[test]
    fn test_vi_node_key_bounded_by_node() {
        // An 8-byte node followed by 4000 bytes without a NUL: the key scan
        // stops at the node's own end, not at the parent's.
        let mut data = vec![0u8; 8 + 4000];
        data[0..2].copy_from_slice(&8u16.to_le_bytes());
        for b in data[6..].iter_mut() {
            *b = 0x41;
        }
        let (_, _, key, _) = vi_node_header(&data, 0, data.len()).unwrap();
        assert_eq!(key.chars().count(), 1);
        // A long node keeps at most VI_KEY_MAX units of its key.
        data[0..2].copy_from_slice(&4000u16.to_le_bytes());
        let (_, _, key, _) = vi_node_header(&data, 0, data.len()).unwrap();
        assert_eq!(key.chars().count(), VI_KEY_MAX);
    }

    #[test]
    fn test_version_info_size_caps() {
        // Three string tables of 15 entries with 600-unit values: each node
        // length is 16 bits, so the whole VS_VERSIONINFO stays under 64 KB,
        // while 45 entries of VI_VALUE_MAX units exceed VI_TOTAL_MAX.
        let long = "x".repeat(600);
        let keys: Vec<String> = (0..15).map(|i| format!("Key{}", i)).collect();
        let strings: Vec<(&str, &str)> = keys.iter().map(|k| (k.as_str(), long.as_str())).collect();
        let buf = build_pe_with_version_info(&[
            ("040904b0", &strings),
            ("040704b0", &strings),
            ("040c04b0", &strings),
        ]);
        let sections = parse_section_headers(&buf, 0x40, 1);
        let entries = match parse_pe_version_strings(&buf, 0x40, &sections, true) {
            Located::Found(v) => v,
            other => panic!("{:?}", other),
        };
        assert!(entries.iter().all(|(_, v)| v.len() == VI_VALUE_MAX));
        let total: usize = entries.iter().map(|(k, v)| k.len() + v.len()).sum();
        assert!(total <= VI_TOTAL_MAX);
        assert!(entries.len() > keys.len() && entries.len() < 3 * keys.len());
    }

    #[test]
    fn test_version_info_two_languages() {
        let buf = build_pe_with_version_info(&[
            (
                "040904b0",
                &[("CompanyName", "Acme"), ("ProductName", "Widget")],
            ),
            ("040704b0", &[("CompanyName", "Acme GmbH")]),
        ]);
        let sections = parse_section_headers(&buf, 0x40, 1);
        assert_eq!(
            parse_pe_file_version(&buf, 0x40, &sections, true),
            Located::Found(0x0006_0001_1DB1_446A)
        );
        let entries = match parse_pe_version_strings(&buf, 0x40, &sections, true) {
            Located::Found(e) => e,
            other => panic!("{:?}", other),
        };
        assert_eq!(
            entries,
            vec![
                ("CompanyName".to_string(), "Acme".to_string()),
                ("ProductName".to_string(), "Widget".to_string()),
                ("CompanyName".to_string(), "Acme GmbH".to_string()),
            ]
        );
        // Both CompanyName strings are logged; no JSON key is repeated.
        let meta = parse_pe_metadata(&buf).unwrap();
        let mut js = JsonBuilder::try_new_object().expect("new");
        crate::detect::windows_pe_logger::pe_log_json_fields(
            &meta,
            None,
            None,
            None,
            None,
            None,
            Some(&entries),
            &mut js,
        )
        .expect("log");
        js.close().expect("close");
        let out = unsafe {
            let ptr = crate::jsonbuilder::SCJbPtr(&mut js);
            let len = crate::jsonbuilder::SCJbLen(&js);
            std::str::from_utf8(std::slice::from_raw_parts(ptr, len))
                .unwrap()
                .to_string()
        };
        assert!(
            out.contains(r#""version_info":[{"name":"CompanyName","value":"Acme"},{"name":"ProductName","value":"Widget"},{"name":"CompanyName","value":"Acme GmbH"}]"#),
            "{}",
            out
        );
    }

    #[test]
    fn test_version_resource_past_data() {
        let buf = build_pe_with_version_info(&[("040904b0", &[("CompanyName", "Acme")])]);
        let sections = parse_section_headers(&buf, 0x40, 1);
        // Resource directory not reached yet.
        assert_eq!(
            parse_pe_file_version(&buf[..0x210], 0x40, &sections, true),
            Located::Unknown
        );
        // Directory read, VS_VERSIONINFO blob cut short.
        assert_eq!(
            parse_pe_version_strings(&buf[..0x200 + 0x70], 0x40, &sections, true),
            Located::Unknown
        );
        // Section table not seen: an unmapped RVA is not proof of absence.
        assert_eq!(
            parse_pe_file_version(&buf, 0x40, &[], false),
            Located::Unknown
        );
        assert_eq!(
            parse_pe_file_version(&buf, 0x40, &[], true),
            Located::Absent
        );
        // No resource directory entry at all.
        let mut no_res = buf.clone();
        no_res[0x58 + 0x5C..0x58 + 0x60].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            parse_pe_file_version(&no_res, 0x40, &sections, true),
            Located::Absent
        );
    }

    #[test]
    fn test_data_dir_entry_bounds() {
        // NumberOfRvaAndSizes = 2: entries 2 (resources) and 4 (certificates)
        // do not exist even if the bytes where they would be are non-zero.
        let mut buf = build_pe_with_imports(&["KERNEL32.dll"]);
        let opt = 0x58usize;
        buf[opt + 0x5C..opt + 0x60].copy_from_slice(&2u32.to_le_bytes());
        let cert = opt + 0x60 + 4 * 8;
        buf[cert..cert + 4].copy_from_slice(&0x100u32.to_le_bytes());
        buf[cert + 4..cert + 8].copy_from_slice(&0x40u32.to_le_bytes());
        assert_eq!(data_dir_entry(&buf, 0x40, 4), Located::Absent);
        assert!(parse_pe_cert_table(&buf, 0x40).is_none());
        assert!(!parse_pe_metadata(&buf).unwrap().has_signature);
        // The same entry is read once NumberOfRvaAndSizes covers it...
        buf[opt + 0x5C..opt + 0x60].copy_from_slice(&16u32.to_le_bytes());
        assert_eq!(data_dir_entry(&buf, 0x40, 4), Located::Found((0x100, 0x40)));
        // ...but not when SizeOfOptionalHeader ends before it.
        buf[0x54..0x56].copy_from_slice(&0x0070u16.to_le_bytes());
        assert_eq!(data_dir_entry(&buf, 0x40, 4), Located::Absent);
        // Entry past the data.
        assert_eq!(
            data_dir_entry(&buf[..0x58 + 0x60], 0x40, 0),
            Located::Unknown
        );
    }

    #[test]
    fn test_extract_pe_signature_past_data() {
        let mut buf = build_pe_with_imports(&["KERNEL32.dll"]);
        let cert = 0x58 + 0x60 + 4 * 8;
        let len = buf.len() as u32;
        buf[cert..cert + 4].copy_from_slice(&len.to_le_bytes());
        buf[cert + 4..cert + 8].copy_from_slice(&64u32.to_le_bytes());
        // Certificate table starts at the end of the data seen so far.
        assert!(extract_pe_signature(&buf, 0x40).is_unknown());
        // Extreme offset and size: no panic, and absent once the file is closed.
        buf[cert..cert + 4].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
        buf[cert + 4..cert + 8].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
        assert!(matches!(
            extract_pe_signature(&buf, 0x40).settle(true),
            Located::Absent
        ));
        // A table shorter than the WIN_CERTIFICATE header is not a signature.
        buf[cert..cert + 4].copy_from_slice(&0x100u32.to_le_bytes());
        buf[cert + 4..cert + 8].copy_from_slice(&4u32.to_le_bytes());
        assert!(matches!(extract_pe_signature(&buf, 0x40), Located::Absent));
    }

    #[test]
    fn test_rva_to_offset_virtual_size_zero() {
        let mut name = [0u8; 8];
        name[..6].copy_from_slice(b".idata");
        let mut sec = SectionInfo {
            name,
            virtual_address: 0x2000,
            virtual_size: 0,
            raw_data_offset: 0x400,
            raw_data_size: 0x200,
            characteristics: 0,
        };
        // VirtualSize 0: the loader uses SizeOfRawData.
        assert_eq!(
            rva_to_offset(0x2010, std::slice::from_ref(&sec)),
            Some(0x410)
        );
        assert_eq!(rva_to_offset(0x2200, std::slice::from_ref(&sec)), None);
        sec.virtual_size = 0x100;
        assert_eq!(rva_to_offset(0x2100, std::slice::from_ref(&sec)), None);
    }

    #[test]
    fn test_cache_update_entries() {
        let buf = build_pe_with_version_info(&[("040904b0", &[("CompanyName", "Acme")])]);
        // Headers and section table seen, resource directory not yet.
        let mut cache = PeFileCache::default();
        cache.update(&buf[..0x210], false, PeWant::ALL);
        assert!(cache.core.as_ref().unwrap().meta.valid);
        // The tables are decided, so the core is not parsed again...
        assert!(cache.core_seen.done);
        // ...while the version resource waits for more data.
        assert_eq!(cache.file_version, Some(Located::Unknown));
        assert!(!cache.file_version_seen.done);
        assert!(matches!(cache.version_info, Some(Located::Unknown)));
        // Unsigned: the signature is settled without parsing.
        assert!(matches!(cache.signature, Some(Located::Absent)));
        // The rest of the file arrives and the file closes (growth short of
        // double the data last parsed waits for the close).
        cache.update(&buf, true, PeWant::ALL);
        assert_eq!(
            cache.file_version,
            Some(Located::Found(0x0006_0001_1DB1_446A))
        );
        assert!(cache.file_version_seen.done);
        assert!(matches!(cache.version_info, Some(Located::Found(ref v)) if v.len() == 1));
        // Closed with the resource never seen: settled as absent.
        let mut cache = PeFileCache::default();
        cache.update(&buf[..0x210], true, PeWant::ALL);
        assert_eq!(cache.file_version, Some(Located::Absent));
        // Entries not asked for are left alone.
        let mut cache = PeFileCache::default();
        cache.update(&buf, false, PeWant::default());
        assert!(cache.file_version.is_none() && cache.version_info.is_none());
    }

    #[test]
    fn test_pe_validate_status() {
        let buf = build_pe_with_imports(&["KERNEL32.dll"]);
        assert_eq!(pe_validate_status(&buf), PeStatus::Valid(0x40));
        assert_eq!(pe_validate_status(&buf[..1]), PeStatus::NeedMore);
        assert_eq!(pe_validate_status(&buf[..32]), PeStatus::NeedMore);
        assert_eq!(pe_validate_status(&buf[..0x42]), PeStatus::NeedMore);
        assert_eq!(pe_validate_status(b"ZM"), PeStatus::Invalid);
        let mut bad = buf.clone();
        bad[0x40] = b'X';
        assert_eq!(pe_validate_status(&bad), PeStatus::Invalid);
        let mut far = buf.clone();
        far[60..64].copy_from_slice(&0x20000u32.to_le_bytes());
        assert_eq!(pe_validate_status(&far), PeStatus::NeedMore);
        far[60..64].copy_from_slice(&((PE_HOLD_MAX + 1) as u32).to_le_bytes());
        assert_eq!(pe_validate_status(&far), PeStatus::Invalid);
    }

    #[test]
    fn test_parse_core_done() {
        let buf = build_pe_with_imports(&["KERNEL32.dll"]);
        // Headers only: not a final answer while the file is open.
        assert!(parse_core(&buf[..32], false).is_none());
        let (core, done) = parse_core(&buf[..32], true).unwrap();
        assert!(!core.meta.valid && done);
        let (core, done) = parse_core(&buf[..0x200 + 10], false).unwrap();
        assert!(core.meta.valid && core.meta.imports_unknown && !done);
        let (core, done) = parse_core(&buf, false).unwrap();
        assert!(!core.meta.imports_unknown && done);
        assert_eq!(
            core.imports.as_ref().map(|i| i.names.as_slice()),
            Some(&["kernel32.dll".to_string()][..])
        );
    }

    #[test]
    fn test_pe_log_json_unknown_counts() {
        let log = |data: &[u8]| -> String {
            let mut js = JsonBuilder::try_new_object().expect("new");
            pe_log_json(data, &mut js).expect("log");
            js.close().expect("close");
            unsafe {
                let ptr = crate::jsonbuilder::SCJbPtr(&mut js);
                let len = crate::jsonbuilder::SCJbLen(&js);
                std::str::from_utf8(std::slice::from_raw_parts(ptr, len))
                    .unwrap()
                    .to_string()
            }
        };
        // Import table complete, DLL names past the data: the import count
        // is unknown; there is no export directory, so that count is 0.
        let buf = build_pe_with_imports(&["KERNEL32.dll", "USER32.dll"]);
        let out = log(&buf);
        assert!(out.contains("\"num_imports\":2"), "{}", out);
        let out = log(&buf[..0x200 + 60]);
        assert!(!out.contains("num_imports"), "{}", out);
        assert!(out.contains("\"num_exports\":0"), "{}", out);
        // Export directory cut short: the export count is unknown.
        let buf = build_pe_with_exports("mylib.dll", 7);
        let sections = parse_section_headers(&buf, 0x40, 1);
        let export_off = rva_to_offset(0x1000, &sections).unwrap();
        let out = log(&buf);
        assert!(out.contains("\"num_exports\":7"), "{}", out);
        let out = log(&buf[..export_off + 20]);
        assert!(!out.contains("num_exports"), "{}", out);
        assert!(out.contains("\"num_imports\":0"), "{}", out);
    }

    #[test]
    fn test_pe_log_json_new_fields() {
        let mut buf = vec![0u8; 300];
        buf[0..2].copy_from_slice(b"MZ");
        buf[60..64].copy_from_slice(&64u32.to_le_bytes());
        buf[64..68].copy_from_slice(b"PE\0\0");
        buf[68..70].copy_from_slice(&0x014Cu16.to_le_bytes());
        buf[70..72].copy_from_slice(&1u16.to_le_bytes());
        // timestamp
        buf[72..76].copy_from_slice(&12345u32.to_le_bytes());
        // optional header at 88
        let opt = 88;
        buf[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes()); // PE32
        buf[opt + 0x3C..opt + 0x40].copy_from_slice(&0x200u32.to_le_bytes()); // size_of_headers
        buf[opt + 0x40..opt + 0x44].copy_from_slice(&0xABCDu32.to_le_bytes()); // checksum

        let mut js = JsonBuilder::try_new_object().expect("new");
        pe_log_json(&buf, &mut js).expect("log");
        js.close().expect("close");
        let output = unsafe {
            let ptr = crate::jsonbuilder::SCJbPtr(&mut js);
            let len = crate::jsonbuilder::SCJbLen(&js);
            std::str::from_utf8(std::slice::from_raw_parts(ptr, len))
                .unwrap()
                .to_string()
        };
        assert!(
            output.contains("\"pe_type\":\"PE32\""),
            "pe_type missing: {}",
            output
        );
        assert!(
            output.contains("\"magic\":267"),
            "magic missing: {}",
            output
        ); // 0x10b = 267
        assert!(
            output.contains("\"timestamp\":12345"),
            "timestamp missing: {}",
            output
        );
        assert!(
            output.contains("\"checksum\":43981"),
            "checksum missing: {}",
            output
        ); // 0xABCD
        assert!(
            output.contains("\"size_of_headers\":512"),
            "size_of_headers missing: {}",
            output
        );
        assert!(
            output.contains("\"has_wx_section\":false"),
            "has_wx_section missing: {}",
            output
        );
    }
}
