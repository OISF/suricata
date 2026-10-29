/* Copyright (C) 2024 Open Information Security Foundation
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

use super::mime;
use crate::core::StreamingBufferConfig;
use crate::utils::base64;
use digest::Digest;
use md5::Md5;
use std::collections::HashSet;
use std::ffi::CStr;
use suricata_sys::sys::{FileAppendData, FileContainer, SCBasicSearchNocaseIndex};

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialOrd, PartialEq, Eq)]
pub enum MimeSmtpParserState {
    MimeSmtpStart = 0,
    MimeSmtpHeader = 1,
    MimeSmtpBody = 2,
    MimeSmtpParserError = 3,
}

impl Default for MimeSmtpParserState {
    fn default() -> Self {
        MimeSmtpParserState::MimeSmtpStart
    }
}

#[derive(Debug, Default)]
pub struct MimeHeader {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
    // the value was cut at the limit, and the long value event raised
    truncated: bool,
    // the decoder reads this header: until it is processed, its value is
    // kept up to MIME_PROCESSED_HEADER_VALUE_MIN even past the stored limit
    to_process: bool,
    // the value was cut before it was processed, and its event raised
    process_cut: bool,
}

impl MimeHeader {
    fn new(name: &[u8]) -> Self {
        MimeHeader {
            name: name.to_vec(),
            to_process: mime_smtp_header_name_to_process(name),
            ..Default::default()
        }
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialOrd, PartialEq, Eq)]
pub enum MimeSmtpMd5State {
    MimeSmtpMd5Disabled = 0,
    MimeSmtpMd5Inited = 1,
    MimeSmtpMd5Started = 2,
    MimeSmtpMd5Completed = 3,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialOrd, PartialEq, Eq)]
enum MimeSmtpContentType {
    Message = 0,
    PlainText = 1,
    Html = 2,
    Unknown = 3,
}

impl Default for MimeSmtpContentType {
    fn default() -> Self {
        MimeSmtpContentType::Message
    }
}

#[derive(Debug)]
pub struct MimeStateSMTP<'a> {
    pub(crate) state_flag: MimeSmtpParserState,
    pub(crate) headers: Vec<MimeHeader>,
    // the current header line is past the cap: it is not stored but still
    // processed, once complete, with its folded lines
    dropped_header: Option<MimeHeader>,
    // MIME_ANOM_MAX_HEADERS was already raised for this message
    max_headers_raised: bool,
    // the current header was not processed yet, its value may be folded
    header_pending: bool,
    // the retained header names (lowercase) stored in this section
    retained_stored: HashSet<Vec<u8>>,
    // a processed Content-Type of the section is an encapsulated message
    encap: bool,
    pub(crate) main_headers_nb: usize,
    // set once the max-urls event has been raised for this message
    max_urls_raised: bool,
    // set once the boundary or attachment bound was reached
    max_boundaries_raised: bool,
    max_attachments_raised: bool,
    filename: Vec<u8>,
    pub(crate) attachments: Vec<Vec<u8>>,
    pub(crate) urls: Vec<Vec<u8>>,
    boundaries: Vec<Vec<u8>>,
    encoding: MimeSmtpEncoding,
    decoder: Option<base64::Decoder>,
    content_type: MimeSmtpContentType,
    decoded_line: Vec<u8>,
    // small buffer for end of line
    // waiting to see if it is part of the boundary
    bufeol: [u8; 2],
    bufeolen: u8,
    files: &'a mut FileContainer,
    sbcfg: *const StreamingBufferConfig,
    md5: md5::Md5,
    pub(crate) md5_state: MimeSmtpMd5State,
    pub(crate) md5_result: String,
}

// Keep a boundary for a section, up to the bound; the event is raised once
// per message, like the header and URL caps.
fn mime_smtp_add_boundary(
    boundaries: &mut Vec<Vec<u8>>, raised: &mut bool, boundary: Vec<u8>, warnings: &mut u32,
) {
    if boundaries.len() >= MAX_MIME_BOUNDARIES {
        if !*raised {
            *warnings |= MIME_ANOM_MAX_BOUNDARIES;
            *raised = true;
        }
        return;
    }
    boundaries.push(boundary);
}

// Keep an attachment name for the log, up to the bound.
fn mime_smtp_add_attachment(
    attachments: &mut Vec<Vec<u8>>, raised: &mut bool, name: Vec<u8>, warnings: &mut u32,
) {
    if attachments.len() >= MAX_MIME_ATTACHMENTS {
        if !*raised {
            *warnings |= MIME_ANOM_MAX_ATTACHMENTS;
            *raised = true;
        }
        return;
    }
    attachments.push(name);
}

impl MimeStateSMTP<'_> {
    fn restart(&mut self) {
        self.state_flag = MimeSmtpParserState::MimeSmtpStart;
        self.headers.truncate(self.main_headers_nb);
        self.dropped_header = None;
        self.header_pending = false;
        self.retained_stored.clear();
        self.encap = false;
        self.encoding = MimeSmtpEncoding::Plain;
        self.decoder = None;
        self.filename.clear();
        self.bufeolen = 0;
        self.content_type = MimeSmtpContentType::Message;
        self.decoded_line.clear();
    }
}

pub fn mime_smtp_state_init(
    files: &mut FileContainer, sbcfg: *const StreamingBufferConfig,
) -> Option<MimeStateSMTP<'_>> {
    let r = MimeStateSMTP {
        state_flag: MimeSmtpParserState::MimeSmtpStart,
        headers: Vec::new(),
        main_headers_nb: 0,
        dropped_header: None,
        max_headers_raised: false,
        header_pending: false,
        retained_stored: HashSet::new(),
        encap: false,
        max_urls_raised: false,
        max_boundaries_raised: false,
        max_attachments_raised: false,
        filename: Vec::new(),
        attachments: Vec::new(),
        urls: Vec::new(),
        boundaries: Vec::new(),
        decoded_line: Vec::new(),
        encoding: MimeSmtpEncoding::Plain,
        decoder: None,
        content_type: MimeSmtpContentType::Message,
        bufeol: [0; 2],
        bufeolen: 0,
        files,
        sbcfg,
        md5: Md5::new(),
        md5_state: MimeSmtpMd5State::MimeSmtpMd5Disabled,
        md5_result: String::new(),
    };
    return Some(r);
}

#[no_mangle]
pub unsafe extern "C" fn SCMimeSmtpStateInit(
    files: &mut FileContainer, sbcfg: *const StreamingBufferConfig,
) -> *mut MimeStateSMTP<'_> {
    if let Some(ctx) = mime_smtp_state_init(files, sbcfg) {
        let boxed = Box::new(ctx);
        return Box::into_raw(boxed) as *mut _;
    }
    return std::ptr::null_mut();
}

#[no_mangle]
pub unsafe extern "C" fn SCMimeSmtpStateFree(ctx: &mut MimeStateSMTP) {
    // Just unbox...
    std::mem::drop(Box::from_raw(ctx));
}

#[repr(u8)]
#[derive(Copy, Clone, PartialOrd, PartialEq, Eq)]
pub enum MimeSmtpParserResult {
    MimeSmtpNeedsMore = 0,
    MimeSmtpFileOpen = 1,
    MimeSmtpFileClose = 2,
    MimeSmtpFileChunk = 3,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialOrd, PartialEq, Eq)]
pub enum MimeSmtpEncoding {
    Plain = 0,
    Base64 = 1,
    QuotedPrintable = 2,
}

impl Default for MimeSmtpEncoding {
    fn default() -> Self {
        MimeSmtpEncoding::Plain
    }
}

// Cannot use BIT_U32 macros as they do not get exported by cbindgen :-/
pub const MIME_ANOM_INVALID_BASE64: u32 = 0x1;
pub const MIME_ANOM_INVALID_QP: u32 = 0x2;
pub const MIME_ANOM_LONG_LINE: u32 = 0x4;
pub const MIME_ANOM_LONG_ENC_LINE: u32 = 0x8;
pub const MIME_ANOM_LONG_HEADER_NAME: u32 = 0x10;
pub const MIME_ANOM_LONG_HEADER_VALUE: u32 = 0x20;
//unused pub const MIME_ANOM_MALFORMED_MSG: u32 = 0x40;
pub const MIME_ANOM_LONG_BOUNDARY: u32 = 0x80;
pub const MIME_ANOM_LONG_FILENAME: u32 = 0x100;
pub const MIME_ANOM_MAX_HEADERS: u32 = 0x200;
pub const MIME_ANOM_MAX_URLS: u32 = 0x400;
pub const MIME_ANOM_MAX_BOUNDARIES: u32 = 0x800;
pub const MIME_ANOM_MAX_ATTACHMENTS: u32 = 0x1000;
pub const MIME_ANOM_TRUNCATED_HEADER_VALUE: u32 = 0x2000;

// Process the current header, once it is complete: the next header line
// or the end of the headers ends it, as folded lines extend it until then.
fn mime_smtp_process_last_header(ctx: &mut MimeStateSMTP) -> u32 {
    if !ctx.header_pending {
        return 0;
    }
    ctx.header_pending = false;
    if let Some(h) = ctx.dropped_header.take() {
        return mime_smtp_process_header(ctx, &h);
    }
    // the stored header is taken out to be read while ctx is updated
    let Some(mut h) = ctx.headers.pop() else {
        return 0;
    };
    let warnings = mime_smtp_process_header(ctx, &h);
    // the stored value is cut at the limit once it was read
    if h.value.len() > unsafe { MIME_SMTP_CONFIG_HEADER_VALUE_DEPTH as usize } {
        h.value
            .truncate(unsafe { MIME_SMTP_CONFIG_HEADER_VALUE_DEPTH as usize });
        h.value.shrink_to_fit();
    }
    ctx.headers.push(h);
    return warnings;
}

fn mime_smtp_process_header(ctx: &mut MimeStateSMTP, h: &MimeHeader) -> u32 {
    let mut warnings = 0;
    if mime::slice_equals_lowercase(&h.name, b"content-disposition") {
        if ctx.filename.is_empty() {
            if let Some(mut value) = mime::mime_find_header_token(&h.value, b"filename") {
                if value.len() > mime::RS_MIME_MAX_TOKEN_LEN {
                    warnings |= MIME_ANOM_LONG_FILENAME;
                    value.truncate(mime::RS_MIME_MAX_TOKEN_LEN);
                    value.shrink_to_fit();
                }
                ctx.filename.extend_from_slice(&value);
                mime_smtp_add_attachment(
                    &mut ctx.attachments,
                    &mut ctx.max_attachments_raised,
                    value,
                    &mut warnings,
                );
            }
        }
    } else if mime::slice_equals_lowercase(&h.name, b"content-transfer-encoding") {
        if mime::slice_equals_lowercase(&h.value, b"base64") {
            ctx.encoding = MimeSmtpEncoding::Base64;
            ctx.decoder = Some(base64::Decoder::new());
        } else if mime::slice_equals_lowercase(&h.value, b"quoted-printable") {
            ctx.encoding = MimeSmtpEncoding::QuotedPrintable;
        }
    } else if mime::slice_equals_lowercase(&h.name, b"content-type") {
        if ctx.filename.is_empty() {
            if let Some(mut value) = mime::mime_find_header_token(&h.value, b"name") {
                if value.len() > mime::RS_MIME_MAX_TOKEN_LEN {
                    warnings |= MIME_ANOM_LONG_FILENAME;
                    value.truncate(mime::RS_MIME_MAX_TOKEN_LEN);
                    value.shrink_to_fit();
                }
                ctx.filename.extend_from_slice(&value);
                mime_smtp_add_attachment(
                    &mut ctx.attachments,
                    &mut ctx.max_attachments_raised,
                    value,
                    &mut warnings,
                );
            }
        }
        if let Some(value) = mime::mime_find_header_token(&h.value, b"boundary") {
            // start wih 2 additional hyphens
            let mut boundary = Vec::new();
            boundary.push(b'-');
            boundary.push(b'-');
            boundary.extend_from_slice(&value);
            mime_smtp_add_boundary(
                &mut ctx.boundaries,
                &mut ctx.max_boundaries_raised,
                boundary,
                &mut warnings,
            );
            if value.len() > MAX_BOUNDARY_LEN {
                warnings |= MIME_ANOM_LONG_BOUNDARY;
            }
        }
        let ct = if let Some(x) = h.value.iter().position(|&x| x == b';') {
            &h.value[..x]
        } else {
            &h.value
        };
        match ct {
            b"text/plain" => {
                ctx.content_type = MimeSmtpContentType::PlainText;
            }
            b"text/html" => {
                ctx.content_type = MimeSmtpContentType::Html;
            }
            _ => {
                if ct.starts_with(b"message/") {
                    ctx.encap = true;
                }
                ctx.content_type = MimeSmtpContentType::Unknown;
            }
        }
    }
    return warnings;
}

fn hex(i: u8) -> Option<u8> {
    if i.is_ascii_digit() {
        return Some(i - b'0');
    }
    if (b'A'..=b'F').contains(&i) {
        return Some(i - b'A' + 10);
    }
    return None;
}

const SMTP_MIME_MAX_DECODED_LINE_LENGTH: usize = 8192;

fn mime_smtp_finish_url(input: &[u8]) -> &[u8] {
    if let Some(x) = input.iter().position(|&x| {
        x == b' ' || x == b'"' || x == b'\'' || x == b'<' || x == b'>' || x == b']' || x == b'\t'
    }) {
        return &input[..x];
    }
    return input;
}

#[allow(static_mut_refs)]
fn mime_smtp_extract_urls(urls: &mut Vec<Vec<u8>>, input_start: &[u8]) -> u32 {
    //TODO optimize later : use mpm
    for s in unsafe { MIME_SMTP_CONFIG_EXTRACT_URL_SCHEMES.iter() } {
        let mut input = input_start;
        let mut start = unsafe {
            SCBasicSearchNocaseIndex(
                input.as_ptr(),
                input.len() as u32,
                s.as_ptr(),
                s.len() as u16,
            )
        };
        while (start as usize) < input.len() {
            // a URL was found but the limit leaves no room to store it
            if urls.len() >= MAX_MIME_URLS {
                return MIME_ANOM_MAX_URLS;
            }
            let url = mime_smtp_finish_url(&input[start as usize..]);
            let mut urlv = Vec::with_capacity(url.len());
            if unsafe { !MIME_SMTP_CONFIG_LOG_URL_SCHEME } {
                urlv.extend_from_slice(&url[s.len()..]);
            } else {
                urlv.extend_from_slice(url);
            }
            urls.push(urlv);
            input = &input[start as usize + url.len()..];
            start = unsafe {
                SCBasicSearchNocaseIndex(
                    input.as_ptr(),
                    input.len() as u32,
                    s.as_ptr(),
                    s.len() as u16,
                )
            };
        }
    }
    return 0;
}

fn mime_smtp_find_url_strings(ctx: &mut MimeStateSMTP, input_new: &[u8]) -> u32 {
    let mut warnings = 0;
    if unsafe { !MIME_SMTP_CONFIG_EXTRACT_URLS } {
        return warnings;
    }

    let mut input = input_new;
    let new_len = input.len();
    // use previously buffered beginning of line if any
    if !ctx.decoded_line.is_empty() {
        ctx.decoded_line.extend_from_slice(input_new);
        input = &ctx.decoded_line;
    }
    // no input, no url
    if input.is_empty() {
        return warnings;
    }

    if input[input.len() - 1] == b'\n' || input.len() > SMTP_MIME_MAX_DECODED_LINE_LENGTH {
        // easy case, no buffering to do
        let w = mime_smtp_extract_urls(&mut ctx.urls, input);
        if w != 0 && !ctx.max_urls_raised {
            ctx.max_urls_raised = true;
            warnings |= w;
        }
        if !ctx.decoded_line.is_empty() {
            ctx.decoded_line.clear()
        }
    } else if let Some(x) = input.iter().rev().take(new_len).position(|&x| x == b'\n') {
        // take the position in the not-reversed list
        let x = input.len() - 1 - x;
        input = &input[..x];
        let w = mime_smtp_extract_urls(&mut ctx.urls, input);
        if w != 0 && !ctx.max_urls_raised {
            ctx.max_urls_raised = true;
            warnings |= w;
        }
        if !ctx.decoded_line.is_empty() {
            ctx.decoded_line.drain(0..x);
        } else {
            ctx.decoded_line.extend_from_slice(&input_new[x..]);
        }
    } else if ctx.decoded_line.is_empty() {
        ctx.decoded_line.extend_from_slice(input_new);
    }
    return warnings;
}

const MAX_LINE_LEN: u32 = 998; // Def in RFC 2045, excluding CRLF sequence
const MAX_ENC_LINE_LEN: usize = 76; /* Def in RFC 2045, excluding CRLF sequence */
const MAX_HEADER_NAME: usize = 75; /* 75 + ":" = 76 */
const MAX_HEADER_VALUE: usize = 2000; /* Default - arbitrary limit */
const MAX_BOUNDARY_LEN: usize = 254;
// Maximum number of headers stored per message section, besides the first
// of each header name the decoder reads, or the EVE email log reads
const MAX_MIME_HEADERS: usize = 100;
/* Maximum number of URLs stored per message. Further URLs are dropped;
 * the max-urls event is raised once per message. */
const MAX_MIME_URLS: usize = 1000;
/* Maximum number of open MIME boundaries and of attachment names kept per
 * message: a nested body pushes one boundary per Content-Type that only a
 * closing delimiter pops, and every named part adds one. */
const MAX_MIME_BOUNDARIES: usize = 100;
const MAX_MIME_ATTACHMENTS: usize = 100;

// The headers the decoder reads: their value is read in full up to
// MIME_PROCESSED_HEADER_VALUE_MIN, so that a boundary or a filename past the
// stored limit is still seen.
const MIME_TO_PROCESS_NAMES: [&[u8]; 3] = [
    b"content-type",
    b"content-transfer-encoding",
    b"content-disposition",
];

fn mime_smtp_header_name_to_process(name: &[u8]) -> bool {
    MIME_TO_PROCESS_NAMES
        .iter()
        .any(|n| mime::slice_equals_lowercase(name, n))
}

// The names the EVE email log reads, from email_fields[] in
// src/output-json-email-common.c plus the from/to/cc it opens with.
const MIME_EMAIL_NAMES: [&[u8]; 19] = [
    b"from",
    b"to",
    b"cc",
    b"reply-to",
    b"bcc",
    b"message-id",
    b"subject",
    b"x-mailer",
    b"user-agent",
    b"received",
    b"x-originating-ip",
    b"in-reply-to",
    b"references",
    b"importance",
    b"priority",
    b"sensitivity",
    b"organization",
    b"content-md5",
    b"date",
];

// The names kept past the per-section cap: the ones the decoder reads and the
// ones the email keywords and log fields read.
fn mime_smtp_retained_header_name(name: &[u8]) -> bool {
    mime_smtp_header_name_to_process(name)
        || MIME_EMAIL_NAMES
            .iter()
            .any(|n| mime::slice_equals_lowercase(name, n))
}

const MIME_PROCESSED_HEADER_VALUE_MIN: usize = 64 * 1024;

// Append to a header value, keeping at most the processing limit for the
// headers the decoder reads, and the stored value limit for the others.
// Each event is raised once per header; the truncated one only when a value
// the decoder reads is cut before it is processed.
fn mime_smtp_append_header_value(h: &mut MimeHeader, add: &[u8]) -> u32 {
    let depth = unsafe { MIME_SMTP_CONFIG_HEADER_VALUE_DEPTH as usize };
    let limit = if h.to_process {
        depth.max(MIME_PROCESSED_HEADER_VALUE_MIN)
    } else {
        depth
    };
    let room = limit.saturating_sub(h.value.len());
    let past_limit = add.len() > room;
    h.value.extend_from_slice(&add[..add.len().min(room)]);
    let mut warnings = 0;
    if (past_limit || h.value.len() > depth) && !h.truncated {
        h.truncated = true;
        warnings |= MIME_ANOM_LONG_HEADER_VALUE;
    }
    if past_limit && h.to_process && !h.process_cut {
        h.process_cut = true;
        warnings |= MIME_ANOM_TRUNCATED_HEADER_VALUE;
    }
    warnings
}

// Past the per-section cap, the first header of each retained name is still
// stored, so the stored set stays bounded.
fn mime_smtp_cap_keeps(ctx: &MimeStateSMTP, h: &MimeHeader) -> bool {
    mime_smtp_retained_header_name(&h.name)
        && !ctx.retained_stored.contains(&h.name.to_ascii_lowercase())
}

fn mime_smtp_store_header(ctx: &mut MimeStateSMTP, h: MimeHeader) {
    if mime_smtp_retained_header_name(&h.name) {
        ctx.retained_stored.insert(h.name.to_ascii_lowercase());
    }
    ctx.headers.push(h);
}

fn mime_smtp_parse_line(
    ctx: &mut MimeStateSMTP, i: &[u8], full: &[u8], continuation: bool,
) -> (MimeSmtpParserResult, u32) {
    if ctx.md5_state == MimeSmtpMd5State::MimeSmtpMd5Started {
        ctx.md5.update(full);
    }
    let mut warnings = 0;
    match ctx.state_flag {
        MimeSmtpParserState::MimeSmtpStart => {
            if unsafe { MIME_SMTP_CONFIG_ENABLE_BODY_MD5 }
                && ctx.md5_state != MimeSmtpMd5State::MimeSmtpMd5Started
            {
                ctx.md5 = Md5::new();
                ctx.md5_state = MimeSmtpMd5State::MimeSmtpMd5Inited;
            }
            if i.is_empty() {
                // no header line was seen: there is nothing to process
                ctx.state_flag = MimeSmtpParserState::MimeSmtpBody;
                return (MimeSmtpParserResult::MimeSmtpFileOpen, warnings);
            } else if let Ok((value, name)) = mime::mime_parse_header_line(i) {
                ctx.state_flag = MimeSmtpParserState::MimeSmtpHeader;
                let mut h = MimeHeader::new(name);
                if h.name.len() > MAX_HEADER_NAME {
                    warnings |= MIME_ANOM_LONG_HEADER_NAME;
                }
                warnings |= mime_smtp_append_header_value(&mut h, value);
                mime_smtp_store_header(ctx, h);
                ctx.header_pending = true;
            } // else event ?
        }
        MimeSmtpParserState::MimeSmtpHeader => {
            if i.is_empty() {
                warnings |= mime_smtp_process_last_header(ctx);
                if ctx.main_headers_nb == 0 {
                    ctx.main_headers_nb = ctx.headers.len();
                }
                if ctx.encap {
                    ctx.restart();
                    return (MimeSmtpParserResult::MimeSmtpNeedsMore, warnings);
                }
                ctx.state_flag = MimeSmtpParserState::MimeSmtpBody;
                return (MimeSmtpParserResult::MimeSmtpFileOpen, warnings);
            } else if i[0] == b' ' || i[0] == b'\t' {
                let h = match ctx.dropped_header.as_mut() {
                    Some(h) => h,
                    None => {
                        let last = ctx.headers.len() - 1;
                        &mut ctx.headers[last]
                    }
                };
                warnings |= mime_smtp_append_header_value(h, &i[1..]);
            } else if let Ok((value, name)) = mime::mime_parse_header_line(i) {
                warnings |= mime_smtp_process_last_header(ctx);
                let mut h = MimeHeader::new(name);
                if h.name.len() > MAX_HEADER_NAME {
                    warnings |= MIME_ANOM_LONG_HEADER_NAME;
                }
                warnings |= mime_smtp_append_header_value(&mut h, value);
                if ctx.headers.len() >= ctx.main_headers_nb + MAX_MIME_HEADERS {
                    if !ctx.max_headers_raised {
                        ctx.max_headers_raised = true;
                        warnings |= MIME_ANOM_MAX_HEADERS;
                    }
                    if mime_smtp_cap_keeps(ctx, &h) {
                        mime_smtp_store_header(ctx, h);
                    } else {
                        ctx.dropped_header = Some(h);
                    }
                } else {
                    mime_smtp_store_header(ctx, h);
                }
                ctx.header_pending = true;
            }
        }
        MimeSmtpParserState::MimeSmtpBody => {
            if ctx.md5_state == MimeSmtpMd5State::MimeSmtpMd5Inited {
                ctx.md5_state = MimeSmtpMd5State::MimeSmtpMd5Started;
                ctx.md5.update(full);
            }
            let boundary = ctx.boundaries.last();
            if let Some(b) = boundary {
                if !continuation && i.len() >= b.len() && &i[..b.len()] == b {
                    if ctx.encoding == MimeSmtpEncoding::Base64
                        && unsafe { MIME_SMTP_CONFIG_DECODE_BASE64 }
                    {
                        if let Some(ref mut decoder) = &mut ctx.decoder {
                            if decoder.nb > 0 {
                                // flush the base64 buffer with padding
                                let mut v = Vec::new();
                                for _i in 0..4 - decoder.nb {
                                    v.push(b'=');
                                }
                                let dec_size = base64::get_decoded_buffer_size(
                                    (decoder.nb as usize + v.len()) as u32,
                                );
                                let mut dec = vec![0; dec_size as usize];
                                let mut dec_len = 0;
                                if base64::decode_rfc2045(decoder, &v, &mut dec, &mut dec_len)
                                    .is_ok()
                                {
                                    unsafe {
                                        FileAppendData(ctx.files, ctx.sbcfg, dec.as_ptr(), dec_len);
                                    }
                                }
                            }
                        }
                    }
                    let toclose = !ctx.filename.is_empty();
                    if i.len() >= b.len() + 2 && i[b.len()] == b'-' && i[b.len() + 1] == b'-' {
                        ctx.boundaries.pop();
                    }
                    ctx.restart();
                    if toclose {
                        return (MimeSmtpParserResult::MimeSmtpFileClose, 0);
                    }
                    return (MimeSmtpParserResult::MimeSmtpNeedsMore, 0);
                }
            }
            if ctx.filename.is_empty() {
                if ctx.content_type == MimeSmtpContentType::PlainText
                    || ctx.content_type == MimeSmtpContentType::Html
                    || ctx.content_type == MimeSmtpContentType::Message
                {
                    match ctx.encoding {
                        MimeSmtpEncoding::Plain => {
                            warnings |= mime_smtp_find_url_strings(ctx, full);
                        }
                        MimeSmtpEncoding::QuotedPrintable => {
                            warnings |= mime_smtp_find_url_strings(ctx, full);
                        }
                        MimeSmtpEncoding::Base64 => {
                            if unsafe { MIME_SMTP_CONFIG_DECODE_BASE64 } {
                                if let Some(ref mut decoder) = &mut ctx.decoder {
                                    if i.len() > MAX_ENC_LINE_LEN {
                                        warnings |= MIME_ANOM_LONG_ENC_LINE;
                                    }
                                    let dec_size = base64::get_decoded_buffer_size(
                                        (decoder.nb as usize + i.len()) as u32,
                                    );
                                    let mut dec = vec![0; dec_size as usize];
                                    let mut dec_len = 0; // unnecessary but required by fn args
                                    if base64::decode_rfc2045(decoder, i, &mut dec, &mut dec_len)
                                        .is_ok()
                                    {
                                        warnings |= mime_smtp_find_url_strings(
                                            ctx,
                                            &dec[..dec_len as usize],
                                        );
                                    } else {
                                        warnings |= MIME_ANOM_INVALID_BASE64;
                                    }
                                }
                            }
                        }
                    }
                }
                return (MimeSmtpParserResult::MimeSmtpNeedsMore, warnings);
            }
            match ctx.encoding {
                MimeSmtpEncoding::Plain => {
                    warnings |= mime_smtp_find_url_strings(ctx, full);
                    if ctx.bufeolen > 0 {
                        unsafe {
                            FileAppendData(
                                ctx.files,
                                ctx.sbcfg,
                                ctx.bufeol.as_ptr(),
                                ctx.bufeolen as u32,
                            );
                        }
                    }
                    unsafe {
                        FileAppendData(ctx.files, ctx.sbcfg, i.as_ptr(), i.len() as u32);
                    }
                    ctx.bufeolen = (full.len() - i.len()) as u8;
                    if ctx.bufeolen > 0 {
                        ctx.bufeol[..ctx.bufeolen as usize].copy_from_slice(&full[i.len()..]);
                    }
                }
                MimeSmtpEncoding::Base64 => {
                    if unsafe { MIME_SMTP_CONFIG_DECODE_BASE64 } {
                        if let Some(ref mut decoder) = &mut ctx.decoder {
                            if i.len() > MAX_ENC_LINE_LEN {
                                warnings |= MIME_ANOM_LONG_ENC_LINE;
                            }
                            let dec_size = base64::get_decoded_buffer_size(
                                (decoder.nb as usize + i.len()) as u32,
                            );
                            let mut dec = vec![0; dec_size as usize];
                            let mut dec_len = 0;
                            if base64::decode_rfc2045(decoder, i, &mut dec, &mut dec_len).is_ok() {
                                warnings |=
                                    mime_smtp_find_url_strings(ctx, &dec[..dec_len as usize]);
                                unsafe {
                                    FileAppendData(ctx.files, ctx.sbcfg, dec.as_ptr(), dec_len);
                                }
                            } else {
                                warnings |= MIME_ANOM_INVALID_BASE64;
                            }
                        }
                    }
                }
                MimeSmtpEncoding::QuotedPrintable => {
                    if unsafe { MIME_SMTP_CONFIG_DECODE_QUOTED } {
                        if i.len() > MAX_ENC_LINE_LEN {
                            warnings |= MIME_ANOM_LONG_ENC_LINE;
                        }
                        let mut c = 0usize;
                        let mut eol_equal = false;
                        let mut quoted_buffer = Vec::with_capacity(i.len());
                        if ctx.bufeolen > 0 && ctx.bufeol[0] == b'=' {
                            // we were escaping
                            if i.len() >= 2 {
                                let (h1, h2) = if ctx.bufeolen == 1 {
                                    (i[0], i[1])
                                } else {
                                    (ctx.bufeol[1], i[0])
                                };
                                if let Some(v) = hex(h1) {
                                    if let Some(v2) = hex(h2) {
                                        quoted_buffer.push((v << 4) | v2);
                                    }
                                }
                            }
                            if quoted_buffer.is_empty() {
                                warnings |= MIME_ANOM_INVALID_QP;
                            }
                            c = 3 - ctx.bufeolen as usize;
                            ctx.bufeolen = 0;
                        } else if ctx.bufeolen > 0 {
                            quoted_buffer.extend_from_slice(&ctx.bufeol[..ctx.bufeolen as usize]);
                            ctx.bufeolen = 0;
                        }
                        while c < i.len() {
                            if i[c] == b'=' {
                                if c == i.len() - 1 && full.len() > i.len() {
                                    eol_equal = true;
                                    break;
                                } else if c + 2 >= i.len() {
                                    if full.len() > i.len() {
                                        // log event ?
                                        warnings |= MIME_ANOM_INVALID_QP;
                                    } else {
                                        // keep in state the bytes to unescape
                                        ctx.bufeolen = (i.len() - c) as u8;
                                        ctx.bufeol[0] = b'=';
                                        if ctx.bufeolen == 2 {
                                            ctx.bufeol[1] = i[c + 1];
                                        }
                                    }
                                    break;
                                }
                                if let Some(v) = hex(i[c + 1]) {
                                    if let Some(v2) = hex(i[c + 2]) {
                                        quoted_buffer.push((v << 4) | v2);
                                    } else {
                                        warnings |= MIME_ANOM_INVALID_QP;
                                    }
                                } else {
                                    warnings |= MIME_ANOM_INVALID_QP;
                                }
                                c += 3;
                            } else {
                                quoted_buffer.push(i[c]);
                                c += 1;
                            }
                        }
                        if i.is_empty() {
                            ctx.bufeolen = (full.len() - i.len()) as u8;
                            if ctx.bufeolen > 0 {
                                ctx.bufeol[..ctx.bufeolen as usize]
                                    .copy_from_slice(&full[i.len()..]);
                            }
                        } else if !eol_equal {
                            quoted_buffer.extend_from_slice(&full[i.len()..]);
                        }
                        warnings |= mime_smtp_find_url_strings(ctx, &quoted_buffer);
                        unsafe {
                            FileAppendData(
                                ctx.files,
                                ctx.sbcfg,
                                quoted_buffer.as_ptr(),
                                quoted_buffer.len() as u32,
                            );
                        }
                    }
                }
            }
            return (MimeSmtpParserResult::MimeSmtpFileChunk, warnings);
        }
        _ => {}
    }
    return (MimeSmtpParserResult::MimeSmtpNeedsMore, warnings);
}

#[no_mangle]
pub unsafe extern "C" fn SCSmtpMimeParseLine(
    input: *const u8, input_len: u32, delim_len: u8, warnings: *mut u32, ctx: &mut MimeStateSMTP,
) -> MimeSmtpParserResult {
    SCSmtpMimeParseLineEx(input, input_len, delim_len, warnings, ctx, false)
}

#[no_mangle]
pub unsafe extern "C" fn SCSmtpMimeParseLineEx(
    input: *const u8, input_len: u32, delim_len: u8, warnings: *mut u32, ctx: &mut MimeStateSMTP,
    continuation: bool,
) -> MimeSmtpParserResult {
    let full_line = build_slice!(input, input_len as usize + delim_len as usize);
    let line = &full_line[..input_len as usize];
    let (r, w) = mime_smtp_parse_line(ctx, line, full_line, continuation);
    *warnings = w;
    if input_len > MAX_LINE_LEN {
        *warnings |= MIME_ANOM_LONG_LINE;
    }
    return r;
}

// End of the message: the last line the decoder produced need not carry a
// newline, so it is read here. The warnings of that read go back to the
// caller, which raises them like the ones a line reports.
fn mime_smtp_complete(ctx: &mut MimeStateSMTP) -> u32 {
    if ctx.md5_state == MimeSmtpMd5State::MimeSmtpMd5Started {
        ctx.md5_state = MimeSmtpMd5State::MimeSmtpMd5Completed;
        let hash = ctx.md5.finalize_reset();
        ctx.md5_result = hex::encode(hash);
    }
    let mut r = 0;
    // the last header was not processed, it is stored cut at the limit
    if ctx.header_pending && ctx.dropped_header.is_none() {
        if let Some(h) = ctx.headers.last_mut() {
            if h.value.len() > unsafe { MIME_SMTP_CONFIG_HEADER_VALUE_DEPTH as usize } {
                h.value
                    .truncate(unsafe { MIME_SMTP_CONFIG_HEADER_VALUE_DEPTH as usize });
                h.value.shrink_to_fit();
            }
        }
    }
    // look for url in the last unfinished line
    r |= mime_smtp_find_url_strings(ctx, b"\n");
    return r;
}

#[no_mangle]
pub unsafe extern "C" fn SCSmtpMimeComplete(ctx: &mut MimeStateSMTP, events: &mut u32) {
    *events = mime_smtp_complete(ctx);
}

#[no_mangle]
pub unsafe extern "C" fn SCMimeSmtpGetState(ctx: &mut MimeStateSMTP) -> MimeSmtpParserState {
    return ctx.state_flag;
}

#[no_mangle]
pub unsafe extern "C" fn SCMimeSmtpGetFilename(
    ctx: &mut MimeStateSMTP, buffer: *mut *const u8, filename_len: *mut u16,
) {
    if !ctx.filename.is_empty() {
        *buffer = ctx.filename.as_ptr();
        if ctx.filename.len() < usize::from(u16::MAX) {
            *filename_len = ctx.filename.len() as u16;
        } else {
            *filename_len = u16::MAX;
        }
    } else {
        *buffer = std::ptr::null_mut();
        *filename_len = 0;
    }
}

#[no_mangle]
pub unsafe extern "C" fn SCMimeSmtpGetHeader(
    ctx: &mut MimeStateSMTP, str: *const std::os::raw::c_char, buffer: *mut *const u8,
    buffer_len: *mut u32,
) -> bool {
    let name: &CStr = CStr::from_ptr(str); //unsafe

    // Convert to lowercase, mime::slice_equals_lowercase expects it.
    let name: Vec<u8> = name
        .to_bytes()
        .iter()
        .map(|b| b.to_ascii_lowercase())
        .collect();
    for h in &ctx.headers[ctx.main_headers_nb..] {
        if mime::slice_equals_lowercase(&h.name, &name) {
            *buffer = h.value.as_ptr();
            *buffer_len = h.value.len() as u32;
            return true;
        }
    }
    *buffer = std::ptr::null_mut();
    *buffer_len = 0;
    return false;
}

#[no_mangle]
pub unsafe extern "C" fn SCMimeSmtpGetHeaderName(
    ctx: &mut MimeStateSMTP, buffer: *mut *const u8, buffer_len: *mut u32, num: u32,
) -> bool {
    if num as usize + ctx.main_headers_nb < ctx.headers.len() {
        *buffer = ctx.headers[ctx.main_headers_nb + num as usize]
            .name
            .as_ptr();
        *buffer_len = ctx.headers[ctx.main_headers_nb + num as usize].name.len() as u32;
        return true;
    }
    *buffer = std::ptr::null_mut();
    *buffer_len = 0;
    return false;
}

static mut MIME_SMTP_CONFIG_DECODE_BASE64: bool = true;
static mut MIME_SMTP_CONFIG_DECODE_QUOTED: bool = true;
static mut MIME_SMTP_CONFIG_ENABLE_BODY_MD5: bool = false;
static mut MIME_SMTP_CONFIG_DISABLE_BODY_MD5: bool = false;
static mut MIME_SMTP_CONFIG_HEADER_VALUE_DEPTH: u32 = MAX_HEADER_VALUE as u32;
static mut MIME_SMTP_CONFIG_EXTRACT_URLS: bool = true;
static mut MIME_SMTP_CONFIG_LOG_URL_SCHEME: bool = false;
static mut MIME_SMTP_CONFIG_EXTRACT_URL_SCHEMES: Vec<&str> = Vec::new();

#[no_mangle]
pub unsafe extern "C" fn SCMimeSmtpConfigDecodeBase64(val: std::os::raw::c_int) {
    MIME_SMTP_CONFIG_DECODE_BASE64 = val != 0;
}

#[no_mangle]
pub unsafe extern "C" fn SCMimeSmtpConfigDecodeQuoted(val: std::os::raw::c_int) {
    MIME_SMTP_CONFIG_DECODE_QUOTED = val != 0;
}

#[no_mangle]
pub unsafe extern "C" fn SCMimeSmtpConfigExtractUrls(val: std::os::raw::c_int) {
    MIME_SMTP_CONFIG_EXTRACT_URLS = val != 0;
}

#[no_mangle]
pub unsafe extern "C" fn SCMimeSmtpConfigLogUrlScheme(val: std::os::raw::c_int) {
    MIME_SMTP_CONFIG_LOG_URL_SCHEME = val != 0;
}

#[no_mangle]
pub unsafe extern "C" fn SCMimeSmtpConfigBodyMd5(val: bool) {
    if val {
        MIME_SMTP_CONFIG_ENABLE_BODY_MD5 = true;
    } else {
        MIME_SMTP_CONFIG_DISABLE_BODY_MD5 = true;
    }
}

#[no_mangle]
pub unsafe extern "C" fn MimeBodyMd5IsEnabled() -> bool {
    MIME_SMTP_CONFIG_ENABLE_BODY_MD5
}

#[no_mangle]
pub unsafe extern "C" fn MimeBodyMd5IsDisabled() -> bool {
    MIME_SMTP_CONFIG_DISABLE_BODY_MD5
}

#[no_mangle]
pub unsafe extern "C" fn SCMimeSmtpConfigHeaderValueDepth(val: u32) {
    MIME_SMTP_CONFIG_HEADER_VALUE_DEPTH = val;
}

#[no_mangle]
#[allow(static_mut_refs)]
pub unsafe extern "C" fn SCMimeSmtpConfigExtractUrlsSchemeAdd(
    str: *const std::os::raw::c_char,
) -> std::os::raw::c_int {
    let scheme: &CStr = CStr::from_ptr(str); //unsafe
    if let Ok(s) = scheme.to_str() {
        MIME_SMTP_CONFIG_EXTRACT_URL_SCHEMES.push(s);
        return 0;
    }
    return -1;
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_truncated_header_value_only_at_the_processing_cut() {
        let mut h = MimeHeader::new(b"Content-Type");
        let fold = [b'a'; 1024];
        // past header-value-depth, inside the processing window
        let mut w = 0;
        for _ in 0..63 {
            w |= mime_smtp_append_header_value(&mut h, &fold);
        }
        assert_eq!(w, MIME_ANOM_LONG_HEADER_VALUE);
        // filling the window exactly cuts nothing
        assert_eq!(mime_smtp_append_header_value(&mut h, &fold), 0);
        assert_eq!(h.value.len(), MIME_PROCESSED_HEADER_VALUE_MIN);
        assert_eq!(
            mime_smtp_append_header_value(&mut h, b"b"),
            MIME_ANOM_TRUNCATED_HEADER_VALUE
        );
        assert_eq!(mime_smtp_append_header_value(&mut h, &fold), 0);
        assert_eq!(h.value.len(), MIME_PROCESSED_HEADER_VALUE_MIN);
    }

    #[test]
    fn test_truncated_header_value_not_for_stored_only_headers() {
        let mut h = MimeHeader::new(b"Subject");
        let mut w = 0;
        for _ in 0..80 {
            w |= mime_smtp_append_header_value(&mut h, &[b'a'; 1024]);
        }
        assert_eq!(w, MIME_ANOM_LONG_HEADER_VALUE);
        assert_eq!(h.value.len(), unsafe {
            MIME_SMTP_CONFIG_HEADER_VALUE_DEPTH as usize
        });
    }
}
