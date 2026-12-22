/* Copyright (C) 2025 Open Information Security Foundation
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

// Author: Shivani Bhardwaj <shivani@oisf.net>

//! This module exposes items from the datasets C code to Rust.

use crate::ffi::hashing::{SC_MD5_LEN, SC_SHA256_LEN};
use base64::{self, Engine};
use std::ffi::{c_char, CStr};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead};
use std::mem::transmute;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;

#[derive(Debug)]
#[repr(C)]
pub enum DatasetType {
    DSString = 0,
    DSMd5,
    DSSha256,
    DSIpv4,
    DSIpv6,
}

use suricata_sys::sys::{Dataset, SCDatasetAdd, SCDatasetAddwRep};

#[no_mangle]
pub unsafe extern "C" fn ParseDatasets(
    set: &mut Dataset, name: *const c_char, fname: *const c_char, fmode: *const c_char,
    dstype: DatasetType,
) -> i32 {
    let file_string = unwrap_or_return!(CStr::from_ptr(fname).to_str(), -2);
    let mode = unwrap_or_return!(CStr::from_ptr(fmode).to_str(), -2);
    let set_name = unwrap_or_return!(CStr::from_ptr(name).to_str(), -2);
    let filename = Path::new(file_string);
    let mut no_rep = false;
    let mut with_rep = false;
    let mut lines = match read_or_create_file(filename, mode) {
        Ok(lines) => lines,
        Err(_) => return -1,
    };
    loop {
        let line = match lines.next() {
            Some(Ok(line)) => line,
            Some(Err(err)) => {
                SCFatalErrorOnInit!(
                    "dataset {} load from {} failed: {}",
                    set_name,
                    filename.display(),
                    err
                );
                return -1;
            }
            None => break,
        };
        let v: Vec<&str> = line.split(',').collect();
        // Ignore empty and invalid lines in dataset/rep file
        if v.is_empty() || v.len() > 2 {
            continue;
        }

        if v.len() == 1 {
            if with_rep {
                SCLogError!(
                    "Cannot mix dataset and datarep values for set {} in {}",
                    set_name,
                    filename.display()
                );
                return -2;
            }
            // Dataset
            no_rep = true;
        } else {
            if no_rep {
                SCLogError!(
                    "Cannot mix dataset and datarep values for set {} in {}",
                    set_name,
                    filename.display()
                );
                return -2;
            }
            // Datarep
            with_rep = true;
        }
        match dstype {
            DatasetType::DSString => {
                if process_string_set(set, v, set_name, filename, no_rep) == -1 {
                    continue;
                }
            }
            DatasetType::DSMd5 => {
                if process_md5_set(set, v, set_name, filename, no_rep) == -1 {
                    continue;
                }
            }
            DatasetType::DSSha256 => {
                if process_sha256_set(set, v, set_name, filename, no_rep) == -1 {
                    continue;
                }
            }
            DatasetType::DSIpv4 => {
                if process_ipv4_set(set, v, set_name, filename, no_rep) == -1 {
                    continue;
                }
            }
            DatasetType::DSIpv6 => {
                if process_ipv6_set(set, v, set_name, filename, no_rep) == -1 {
                    continue;
                }
            }
        }
    }

    0
}

unsafe fn process_string_set(
    set: &mut Dataset, v: Vec<&str>, set_name: &str, filename: &Path, no_rep: bool,
) -> i32 {
    let mut decoded: Vec<u8> = vec![];
    if base64::engine::general_purpose::STANDARD
        .decode_vec(v[0], &mut decoded)
        .is_err()
    {
        SCFatalErrorOnInit!("bad base64 encoding {} in {}", set_name, filename.display());
        return -1;
    }
    if no_rep {
        SCDatasetAdd(set, decoded.as_ptr(), decoded.len() as u32);
    } else if let Ok(val) = v[1].to_string().parse::<u16>() {
        SCDatasetAddwRep(set, decoded.as_ptr(), decoded.len() as u32, &val);
    } else {
        SCFatalErrorOnInit!(
            "invalid datarep value {} in {}",
            set_name,
            filename.display()
        );
        return -1;
    }
    0
}

unsafe fn process_md5_set(
    set: &mut Dataset, v: Vec<&str>, set_name: &str, filename: &Path, no_rep: bool,
) -> i32 {
    let md5_string = match hex::decode(v[0]) {
        Ok(rs) => rs,
        Err(_) => return -1,
    };
    if md5_string.len() != SC_MD5_LEN {
        return -1;
    }

    if no_rep {
        SCDatasetAdd(set, md5_string.as_ptr(), SC_MD5_LEN as u32);
    } else if let Ok(val) = v[1].to_string().parse::<u16>() {
        SCDatasetAddwRep(set, md5_string.as_ptr(), SC_MD5_LEN as u32, &val);
    } else {
        SCFatalErrorOnInit!(
            "invalid datarep value {} in {}",
            set_name,
            filename.display()
        );
        return -1;
    }
    0
}

unsafe fn process_sha256_set(
    set: &mut Dataset, v: Vec<&str>, set_name: &str, filename: &Path, no_rep: bool,
) -> i32 {
    let sha256_string = match hex::decode(v[0]) {
        Ok(rs) => rs,
        Err(_) => return -1,
    };
    if sha256_string.len() != SC_SHA256_LEN {
        return -1;
    }

    if no_rep {
        SCDatasetAdd(set, sha256_string.as_ptr(), SC_SHA256_LEN as u32);
    } else if let Ok(val) = v[1].to_string().parse::<u16>() {
        SCDatasetAddwRep(set, sha256_string.as_ptr(), SC_SHA256_LEN as u32, &val);
    } else {
        SCFatalErrorOnInit!(
            "invalid datarep value {} in {}",
            set_name,
            filename.display()
        );
        return -1;
    }
    0
}

unsafe fn process_ipv4_set(
    set: &mut Dataset, v: Vec<&str>, set_name: &str, filename: &Path, no_rep: bool,
) -> i32 {
    let ipv4 = match Ipv4Addr::from_str(v[0]) {
        Ok(a) => a,
        Err(_) => {
            SCFatalErrorOnInit!("invalid Ipv4 value {} in {}", set_name, filename.display());
            return -1;
        }
    };
    if no_rep {
        SCDatasetAdd(set, ipv4.octets().as_ptr(), 4);
    } else if let Ok(val) = v[1].to_string().parse::<u16>() {
        SCDatasetAddwRep(set, ipv4.octets().as_ptr(), 4, &val);
    } else {
        SCFatalErrorOnInit!(
            "invalid datarep value {} in {}",
            set_name,
            filename.display()
        );
        return -1;
    }
    0
}

unsafe fn process_ipv6_set(
    set: &mut Dataset, v: Vec<&str>, set_name: &str, filename: &Path, no_rep: bool,
) -> i32 {
    let ipv6 = match Ipv6Addr::from_str(v[0]) {
        Ok(a) => a,
        Err(_) => match Ipv4Addr::from_str(v[0]) {
            Ok(a) => a.to_ipv6_mapped(),
            Err(_) => {
                SCFatalErrorOnInit!("invalid Ipv6 value {} in {}", set_name, filename.display());
                return -1;
            }
        },
    };
    let mut fin_ipv6 = ipv6;

    if ipv6.to_ipv4_mapped().is_some() {
        let ipv6_octets = ipv6.octets();
        let mut internal_ipv6: [u8; 16] = [0; 16];
        internal_ipv6[0] = ipv6_octets[12];
        internal_ipv6[1] = ipv6_octets[13];
        internal_ipv6[2] = ipv6_octets[14];
        internal_ipv6[3] = ipv6_octets[15];

        // [u8; 16] is always safe to transmute to [u16; 8]
        let [s0, s1, s2, s3, s4, s5, s6, s7] =
            unsafe { transmute::<[u8; 16], [u16; 8]>(internal_ipv6) };
        fin_ipv6 = [
            u16::from_be(s0),
            u16::from_be(s1),
            u16::from_be(s2),
            u16::from_be(s3),
            u16::from_be(s4),
            u16::from_be(s5),
            u16::from_be(s6),
            u16::from_be(s7),
        ]
        .into();
    }
    if no_rep {
        SCDatasetAdd(set, fin_ipv6.octets().as_ptr(), 16);
    } else if let Ok(val) = v[1].to_string().parse::<u16>() {
        SCDatasetAddwRep(set, fin_ipv6.octets().as_ptr(), 16, &val);
    } else {
        SCFatalErrorOnInit!(
            "invalid datarep value {} in {}",
            set_name,
            filename.display()
        );
        return -1;
    }
    0
}

fn read_or_create_file<P>(filename: P, fmode: &str) -> io::Result<io::Lines<io::BufReader<File>>>
where
    P: AsRef<Path>,
{
    let mut opts = OpenOptions::new();
    if fmode == "r" {
        opts.read(true);
    } else {
        opts.append(true).create(true).read(true);
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts.open(filename)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        return Err(io::Error::other("Can only read from a regular file"));
    }

    Ok(io::BufReader::new(file).lines())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_file(name: &str, content: &[u8]) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("suricata-datasets-{}-{}", std::process::id(), name));
        let mut file = File::create(&path).unwrap();
        file.write_all(content).unwrap();
        path
    }

    /// A well formed file keeps loading record by record, including a last
    /// record that the file does not terminate.
    #[test]
    fn test_records_are_read_in_order() {
        let path = temp_file("records", b"one\ntwo,3\nthree\nfour");
        let records: Vec<String> = read_or_create_file(&path, "r")
            .unwrap()
            .map_while(Result::ok)
            .collect();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(records, vec!["one", "two,3", "three", "four"]);
    }

    /// A fifo hands out data with no end in sight. It is refused at open
    /// rather than buffered, so a load can never grow until it is killed.
    #[cfg(unix)]
    #[test]
    fn test_record_without_end_is_not_buffered() {
        let mut path = std::env::temp_dir();
        path.push(format!("suricata-datasets-{}-fifo", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let c_path =
            std::ffi::CString::new(path.as_os_str().to_string_lossy().into_owned()).unwrap();
        assert_eq!(
            unsafe { libc::mkfifo(c_path.as_ptr(), 0o600 as libc::mode_t) },
            0
        );
        assert!(read_or_create_file(&path, "r").is_err());
        std::fs::remove_file(&path).unwrap();
    }

    /// A regular file has no per record length limit: a string entry is not
    /// length bounded, so a state file this build saves can hold a record of
    /// any size and has to load back.
    #[test]
    fn test_long_record_in_a_regular_file_is_read() {
        let path = temp_file("long-record", &vec![b'a'; 256 * 1024]);
        let mut records = read_or_create_file(&path, "r").unwrap();
        let line = records.next();
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(&line, Some(Ok(line)) if line.len() == 256 * 1024));
    }

    /// A record that is not valid UTF-8 is an error from the reader, not the
    /// end of the records: the load can fail loudly instead of finishing
    /// silently with a truncated dataset.
    #[test]
    fn test_record_that_is_not_valid_utf8_is_an_error() {
        let path = temp_file("not-utf8", b"ok\n\xff\xff\nmore\n");
        let mut records = read_or_create_file(&path, "r").unwrap();
        let first = records.next();
        let second = records.next();
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(&first, Some(Ok(line)) if line == "ok"));
        assert!(matches!(&second, Some(Err(_))));
    }

    #[test]
    fn test_empty_file_has_no_records() {
        let path = temp_file("empty", b"");
        let count = read_or_create_file(&path, "r").unwrap().count();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(count, 0);
    }
}
