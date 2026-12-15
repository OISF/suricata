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

//! Build information about the Rust components.

use std::os::raw::c_char;

include!(concat!(env!("OUT_DIR"), "/rust-crate-versions.rs"));

/// Returns the Rust crates Suricata was built with, one `name version`
/// pair per line, terminated by a NUL byte. Empty when built without a
/// workspace lockfile.
///
/// The string is statically allocated and must not be freed by the caller.
#[no_mangle]
pub extern "C" fn SCRustCrateVersions() -> *const c_char {
    SCRUST_CRATE_VERSIONS.as_ptr() as *const c_char
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn test_rust_crate_versions() {
        let versions = unsafe { CStr::from_ptr(SCRustCrateVersions()) }
            .to_str()
            .expect("crate versions should be UTF-8");
        for line in versions.lines() {
            let mut fields = line.split(' ');
            assert!(fields.next().is_some());
            assert!(fields.next().is_some());
            assert!(fields.next().is_none());
        }
    }
}
