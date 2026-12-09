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

//! Windows PE JSON logging.
//!
//! Separated from the detection module (`windows_pe`) so that detection
//! and output concerns do not mix.

use crate::detect::windows_pe::{
    file_closed, pe_view, section_name_str, Located, PeCertInfo, PeWant, SCDetectPeMetadata,
    SectionInfo, IMAGE_FILE_MACHINE_ARMNT, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE,
};
use crate::jsonbuilder::{JsonBuilder, JsonError};
use suricata_sys::sys::File;

/// Most imported DLL names logged per file. Detection matches all of them.
const IMPORTS_LOG_MAX: usize = 256;
/// Most entries logged in `sections_detail` per file. Detection checks all
/// sections.
const SECTIONS_LOG_MAX: usize = 96;

/// Build JSON representation of PE metadata.
///
/// Called from [`SCPeLogJsonByFile`] and the unit tests.
pub(crate) fn pe_log_json_fields(
    meta: &SCDetectPeMetadata, imports: Option<&[String]>, sections: Option<&[SectionInfo]>,
    export_name: Option<&str>, signature: Option<&[PeCertInfo]>, file_version: Option<u64>,
    version_info: Option<&[(String, String)]>, js: &mut JsonBuilder,
) -> Result<(), JsonError> {
    js.open_object("executable")?;
    js.set_string("type", "windows_pe")?;

    // Architecture (machine type) - hex value and human-readable name
    let (arch_hex, arch_name) = match meta.architecture {
        0x014C => ("0x014c", "x86"),
        0x8664 => ("0x8664", "x86-64"),
        0x01C0 => ("0x01c0", "ARM"),
        IMAGE_FILE_MACHINE_ARMNT => ("0x01c4", "ARMNT"),
        0xAA64 => ("0xaa64", "ARM64"),
        _ => ("", "unknown"),
    };
    if arch_hex.is_empty() {
        let s = format!("0x{:04x}", meta.architecture);
        js.set_string("arch", &s)?;
    } else {
        js.set_string("arch", arch_hex)?;
    }
    js.set_string("arch_name", arch_name)?;

    js.set_uint("sections", meta.num_sections as u64)?;

    let subsystem_name = match meta.subsystem {
        0 => "UNKNOWN",
        1 => "NATIVE",
        2 => "WINDOWS_GUI",
        3 => "WINDOWS_CUI",
        5 => "OS2_CUI",
        7 => "POSIX_CUI",
        9 => "WINDOWS_CE_GUI",
        10 => "EFI_APPLICATION",
        11 => "EFI_BOOT_SERVICE_DRIVER",
        12 => "EFI_RUNTIME_DRIVER",
        13 => "EFI_ROM",
        14 => "XBOX",
        16 => "WINDOWS_BOOT_APPLICATION",
        _ => "UNKNOWN",
    };
    js.set_string("subsystem", subsystem_name)?;
    js.set_uint("subsystem_id", meta.subsystem as u64)?;

    js.set_uint("characteristics", meta.characteristics as u64)?;
    let mut char_traits: [&str; 5] = [""; 5];
    let mut char_count = 0;
    if meta.characteristics & 0x0002 != 0 {
        char_traits[char_count] = "EXECUTABLE_IMAGE";
        char_count += 1;
    }
    if meta.characteristics & 0x2000 != 0 {
        char_traits[char_count] = "DLL";
        char_count += 1;
    }
    if meta.characteristics & 0x0020 != 0 {
        char_traits[char_count] = "LARGE_ADDRESS_AWARE";
        char_count += 1;
    }
    if meta.characteristics & 0x0100 != 0 {
        char_traits[char_count] = "32BIT_MACHINE";
        char_count += 1;
    }
    if char_count > 0 {
        js.open_array("characteristics_names")?;
        for trait_name in &char_traits[..char_count] {
            js.append_string(trait_name)?;
        }
        js.close()?;
    }

    js.set_uint("dll_characteristics", meta.dll_characteristics as u64)?;
    let mut sec_features: [&str; 5] = [""; 5];
    let mut sec_count = 0;
    if meta.dll_characteristics & 0x0020 != 0 {
        sec_features[sec_count] = "HIGH_ENTROPY_VA";
        sec_count += 1;
    }
    if meta.dll_characteristics & 0x0040 != 0 {
        sec_features[sec_count] = "DYNAMIC_BASE";
        sec_count += 1;
    }
    if meta.dll_characteristics & 0x0100 != 0 {
        sec_features[sec_count] = "NX_COMPAT";
        sec_count += 1;
    }
    if meta.dll_characteristics & 0x0400 != 0 {
        sec_features[sec_count] = "NO_SEH";
        sec_count += 1;
    }
    if meta.dll_characteristics & 0x4000 != 0 {
        sec_features[sec_count] = "GUARD_CF";
        sec_count += 1;
    }
    if sec_count > 0 {
        js.open_array("security_features")?;
        for feature in &sec_features[..sec_count] {
            js.append_string(feature)?;
        }
        js.close()?;
    }

    js.set_uint("entry_point", meta.entry_point_rva as u64)?;
    js.set_uint("size_of_image", meta.size_of_image as u64)?;
    js.set_uint("pe_offset", meta.pe_offset as u64)?;

    let pe_type_name = match meta.magic {
        0x10b => "PE32",
        0x20b => "PE32+",
        _ => "unknown",
    };
    js.set_string("pe_type", pe_type_name)?;
    js.set_uint("magic", meta.magic as u64)?;

    js.set_uint("timestamp", meta.timestamp as u64)?;
    js.set_uint("checksum", meta.checksum as u64)?;
    js.set_uint("size_of_headers", meta.size_of_headers as u64)?;

    // Counts whose table was not in the data are left out, not logged as 0.
    if !meta.imports_unknown {
        js.set_uint("num_imports", meta.num_imports as u64)?;
    }
    if !meta.exports_unknown {
        js.set_uint("num_exports", meta.num_exports as u64)?;
    }

    js.set_bool("has_wx_section", meta.has_wx_section)?;

    js.set_bool("signed", meta.has_signature)?;

    // Signing-certificate identity (first embedded certificate).
    if let Some(cert) = signature.and_then(|c| c.first()) {
        js.set_string("cert_subject", &cert.subject)?;
        js.set_string("cert_issuer", &cert.issuer)?;
        js.set_string("cert_serial", &cert.serial)?;
        js.set_string("cert_thumbprint", &cert.thumbprint)?;
    }

    // FileVersion from the VERSIONINFO resource (dotted form), if present.
    if let Some(v) = file_version {
        let ver = format!(
            "{}.{}.{}.{}",
            (v >> 48) & 0xffff,
            (v >> 32) & 0xffff,
            (v >> 16) & 0xffff,
            v & 0xffff
        );
        js.set_string("file_version", &ver)?;
    }

    // VERSIONINFO StringFileInfo strings (CompanyName, OriginalFilename, ...),
    // as name/value pairs: the names come from the file and a PE can carry
    // the same name once per language.
    if let Some(entries) = version_info {
        if !entries.is_empty() {
            js.open_array("version_info")?;
            for (k, v) in entries {
                js.start_object()?;
                js.set_string("name", k)?;
                js.set_string("value", v)?;
                js.close()?;
            }
            js.close()?;
        }
    }

    if let Some(name) = export_name {
        js.set_string("export_name", name)?;
    }

    if let Some(dlls) = imports {
        if !dlls.is_empty() {
            js.open_array("imports")?;
            for dll in dlls.iter().take(IMPORTS_LOG_MAX) {
                js.append_string(dll)?;
            }
            js.close()?;
        }
    }

    if let Some(secs) = sections {
        if !secs.is_empty() {
            js.open_array("sections_detail")?;
            for s in secs.iter().take(SECTIONS_LOG_MAX) {
                js.start_object()?;
                js.set_string("name", section_name_str(&s.name))?;
                js.set_uint("virtual_size", s.virtual_size as u64)?;
                js.set_uint("virtual_address", s.virtual_address as u64)?;
                js.set_uint("raw_data_size", s.raw_data_size as u64)?;
                js.set_uint("characteristics", s.characteristics as u64)?;
                let wx = s.characteristics & IMAGE_SCN_MEM_WRITE != 0
                    && s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0;
                js.set_bool("wx", wx)?;
                js.close()?;
            }
            js.close()?;
        }
    }

    js.close()?;
    Ok(())
}

/// FFI entry point: log PE metadata as JSON for a given file.
///
/// Parses the file into its `File` cache when the buffer still starts at
/// offset 0 and the cache can gain from it, then logs from the cache, so the
/// record does not depend on which rules looked at the file first.
///
/// # Safety
/// - `file` must be a valid non-null pointer to the File object
/// - `data` / `data_len` / `offset` come from `StreamingBufferGetData` on the file's sb
/// - `js` must be a valid `JsonBuilder`
#[no_mangle]
pub unsafe extern "C" fn SCPeLogJsonByFile(
    file: *const File, data: *const u8, data_len: u32, offset: u64, js: &mut JsonBuilder,
) -> bool {
    let buf = if offset == 0 && !data.is_null() {
        Some(std::slice::from_raw_parts(data, data_len as usize))
    } else {
        None
    };
    // Skip files that cannot be PEs without attaching a cache to them.
    if let Some(b) = buf {
        if b.len() >= 2 && &b[..2] != b"MZ" {
            return false;
        }
    }
    // Once the start of the file is gone, no more of it will be seen.
    let closed = file_closed(file) || buf.is_none();
    let view = match pe_view(file, buf, closed, PeWant::ALL) {
        Some(v) if v.core.meta.valid => v,
        _ => return false,
    };
    pe_log_json_fields(
        &view.core.meta,
        view.core.imports.as_ref().map(|i| i.names.as_slice()),
        Some(&view.core.sections),
        view.core.export_name.as_deref(),
        match view.signature {
            Located::Found(v) => Some(v),
            _ => None,
        },
        match view.file_version {
            Located::Found(v) => Some(v),
            _ => None,
        },
        match view.version_info {
            Located::Found(v) => Some(v),
            _ => None,
        },
        js,
    )
    .is_ok()
}
