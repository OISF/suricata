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

// Author: Giuseppe Longo <glongo@oisf.net>

use std::ops::Deref;

use nom8::branch::alt;
use nom8::bytes::complete::{tag, take_till, take_while, take_while1};
use nom8::character::complete::{char, line_ending};
use nom8::combinator::{eof, map, value};
use nom8::{IResult, Parser};

pub const MSEARCH_LINE: &[u8] = b"M-SEARCH * HTTP/1.1";
pub const NOTIFY_LINE: &[u8] = b"NOTIFY * HTTP/1.1";
pub const RESPONSE_LINE: &[u8] = b"HTTP/1.1 200 OK";
pub const MAX_HEADERS: usize = 64;

#[derive(Debug, PartialEq, Eq)]
pub enum SSDPMessage {
    Request(SSDPRequest),
    Response(SSDPResponse),
}

impl SSDPMessage {
    pub fn headers(&self) -> &SSDPHeaders {
        match self {
            SSDPMessage::Request(request) => &request.headers,
            SSDPMessage::Response(response) => &response.headers,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct SSDPRequest {
    pub method: &'static str,
    pub uri: &'static str,
    pub version: &'static str,
    pub headers: SSDPHeaders,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SSDPResponse {
    pub version: &'static str,
    pub status: u16,
    pub reason: &'static str,
    pub headers: SSDPHeaders,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SSDPHeader {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SSDPHeaders {
    inner: Vec<SSDPHeader>,
    invalid_header: bool,
    too_many_headers: bool,
}

impl SSDPHeaders {
    pub fn get_value(&self, name: &str, local_id: u32) -> Option<&[u8]> {
        let name = name.as_bytes();
        self.inner
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name))
            .nth(local_id as usize)
            .map(|h| h.value.as_slice())
    }

    pub fn invalid_header(&self) -> bool {
        self.invalid_header
    }

    pub fn too_many_headers(&self) -> bool {
        self.too_many_headers
    }
}

impl Deref for SSDPHeaders {
    type Target = [SSDPHeader];

    fn deref(&self) -> &Self::Target {
        self.inner.as_slice()
    }
}

#[inline]
fn is_header_name_char(c: u8) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[inline]
fn is_ows(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

fn parse_header(i: &[u8]) -> IResult<&[u8], (&[u8], &[u8])> {
    let (i, n) = take_while1(is_header_name_char).parse(i)?;
    let (i, _) = char(':').parse(i)?;
    let (i, _) = take_while(is_ows).parse(i)?;
    let (i, v) = take_till(|c| c == b'\n').parse(i)?;
    let v = v.strip_suffix(b"\r").unwrap_or(v);

    let value_end = v
        .iter()
        .rposition(|byte| !is_ows(*byte))
        .map_or(0, |position| position + 1);
    Ok((i, (n, &v[..value_end])))
}

fn parse_headers(mut i: &[u8]) -> IResult<&[u8], SSDPHeaders> {
    let mut headers = Vec::new();
    let mut invalid_header = false;
    let mut too_many_headers = false;
    loop {
        let end: IResult<&[u8], &[u8]> = alt((line_ending, eof)).parse(i);
        if let Ok((rem, _)) = end {
            return Ok((
                rem,
                SSDPHeaders {
                    inner: headers,
                    invalid_header,
                    too_many_headers,
                },
            ));
        }
        let (rem, line) = take_till(|c| c == b'\n').parse(i)?;
        i = rem.strip_prefix(b"\n").unwrap_or(rem);
        match parse_header(line) {
            Ok((_, (name, value))) => {
                if headers.len() < MAX_HEADERS {
                    headers.push(SSDPHeader {
                        name: name.to_vec(),
                        value: value.to_vec(),
                    });
                } else {
                    too_many_headers = true;
                }
            }
            Err(_) => invalid_header = true,
        }
    }
}

fn parse_request(i: &[u8]) -> IResult<&[u8], SSDPRequest> {
    let (i, method) = alt((
        value("M-SEARCH", tag(MSEARCH_LINE)),
        value("NOTIFY", tag(NOTIFY_LINE)),
    ))
    .parse(i)?;
    let (i, _) = line_ending.parse(i)?;
    let (i, headers) = parse_headers(i)?;

    let request = SSDPRequest {
        method,
        uri: "*",
        version: "HTTP/1.1",
        headers,
    };
    Ok((i, request))
}

fn parse_response(i: &[u8]) -> IResult<&[u8], SSDPResponse> {
    let (i, _) = tag(RESPONSE_LINE).parse(i)?;
    let (i, _) = line_ending.parse(i)?;
    let (i, headers) = parse_headers(i)?;

    let response = SSDPResponse {
        version: "HTTP/1.1",
        status: 200,
        reason: "OK",
        headers,
    };
    Ok((i, response))
}

pub fn parse_message(i: &[u8]) -> IResult<&[u8], SSDPMessage> {
    alt((
        map(parse_response, SSDPMessage::Response),
        map(parse_request, SSDPMessage::Request),
    ))
    .parse(i)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_msearch() {
        let buf: &[u8] = b"M-SEARCH * HTTP/1.1\r\n\
            HOST: 239.255.255.250:1900\r\n\
            MAN: \"ssdp:discover\"\r\n\
            MX: 1\r\n\
            ST: ssdp:all\r\n\
            \r\n";

        let (rem, msg) = parse_message(buf).unwrap();
        assert!(rem.is_empty());

        let req = match msg {
            SSDPMessage::Request(r) => r,
            _ => panic!("expected a request"),
        };
        assert_eq!(req.method, "M-SEARCH");
        assert_eq!(req.uri, "*");
        assert_eq!(req.version, "HTTP/1.1");
        assert_eq!(req.headers.len(), 4);
        assert_eq!(
            req.headers[0],
            SSDPHeader {
                name: b"HOST".to_vec(),
                value: b"239.255.255.250:1900".to_vec()
            }
        );
        assert_eq!(req.headers[1].name, b"MAN");
        assert_eq!(req.headers[1].value, b"\"ssdp:discover\"");
    }

    #[test]
    fn test_parse_notify_byebye() {
        let buf: &[u8] = b"NOTIFY * HTTP/1.1\r\n\
            HOST: 239.255.255.250:1900\r\n\
            NT: upnp:rootdevice\r\n\
            NTS: ssdp:byebye\r\n\
            USN: uuid:1234abcd::upnp:rootdevice\r\n\
            \r\n";

        let (rem, msg) = parse_message(buf).unwrap();
        assert!(rem.is_empty());

        let req = match msg {
            SSDPMessage::Request(r) => r,
            _ => panic!("expected a request"),
        };
        assert_eq!(req.method, "NOTIFY");
        assert_eq!(req.headers.len(), 4);
        assert_eq!(req.headers[2].name, b"NTS");
        assert_eq!(req.headers[2].value, b"ssdp:byebye");
    }

    #[test]
    fn test_parse_response() {
        let buf: &[u8] = b"HTTP/1.1 200 OK\r\n\
            CACHE-CONTROL: max-age=1800\r\n\
            EXT:\r\n\
            LOCATION: http://192.168.1.1:80/desc.xml\r\n\
            SERVER: Linux/3.14 UPnP/1.0 Foo/1.0\r\n\
            ST: upnp:rootdevice\r\n\
            USN: uuid:1234abcd::upnp:rootdevice\r\n\
            \r\n";

        let (rem, msg) = parse_message(buf).unwrap();
        assert!(rem.is_empty());

        let resp = match msg {
            SSDPMessage::Response(r) => r,
            _ => panic!("expected a response"),
        };
        assert_eq!(resp.version, "HTTP/1.1");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.reason, "OK");
        assert_eq!(resp.headers.len(), 6);
        assert_eq!(
            resp.headers[1],
            SSDPHeader {
                name: b"EXT".to_vec(),
                value: Vec::new()
            }
        );
        assert_eq!(resp.headers[3].value, b"Linux/3.14 UPnP/1.0 Foo/1.0");
    }

    #[test]
    fn test_missing_trailing_blank_line() {
        let bufs: &[&[u8]] = &[
            b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nST: ssdp:all\r\n",
            b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nST: ssdp:all",
        ];

        for buf in bufs {
            let (_, msg) = parse_message(buf).unwrap();
            let req = match msg {
                SSDPMessage::Request(r) => r,
                _ => panic!("expected a request"),
            };
            assert_eq!(req.headers.len(), 2);
            assert_eq!(req.headers.get_value("ST", 0), Some(b"ssdp:all".as_slice()));
        }
    }

    #[test]
    fn test_header_value_preserves_bytes_and_trims_only_ows() {
        let buf: &[u8] = b"M-SEARCH * HTTP/1.1\r\n\
            X-RAW: \xffraw \t\r\n\
            X-UTF8: value\xc2\xa0 \t\r\n\
            \r\n";

        let (_, msg) = parse_message(buf).unwrap();
        let req = match msg {
            SSDPMessage::Request(r) => r,
            _ => panic!("expected a request"),
        };
        assert_eq!(req.headers[0].value, b"\xffraw");
        assert_eq!(req.headers[1].value, b"value\xc2\xa0");
    }

    #[test]
    fn test_header_name_uses_http_token_grammar() {
        let allowed = b"abcdefghijklmnopqrstuvwxyz\
            ABCDEFGHIJKLMNOPQRSTUVWXYZ\
            0123456789!#$%&'*+-.^_`|~";
        for byte in allowed {
            assert!(
                is_header_name_char(*byte),
                "rejected HTTP token byte: {byte:#04x}"
            );
        }

        let separators = b"()<>@,;:\\\"/[]?={} \t";
        for byte in separators {
            assert!(
                !is_header_name_char(*byte),
                "accepted HTTP separator: {byte:#04x}"
            );
        }

        for byte in [0x00, 0x1f, 0x7f, 0x80, 0xff] {
            assert!(
                !is_header_name_char(byte),
                "accepted non-token byte: {byte:#04x}"
            );
        }

        let (rem, (name, value)) = parse_header(b"!#$%&'*+-.^_`|~: value\r").unwrap();
        assert!(rem.is_empty());
        assert_eq!(name, b"!#$%&'*+-.^_`|~");
        assert_eq!(value, b"value");
    }

    #[test]
    fn test_request_not_misread_as_response() {
        let buf: &[u8] = b"NOTIFY * HTTP/1.1\r\nHOST: x\r\n\r\n";
        match parse_message(buf).unwrap().1 {
            SSDPMessage::Request(_) => {}
            _ => panic!("a NOTIFY must parse as a request"),
        }
    }

    #[test]
    fn test_reject_invalid_request_line() {
        let invalid_lines: &[&[u8]] = &[
            b"BOGUS * HTTP/1.1\r\n\r\n",
            b"M-SEARCH / HTTP/1.1\r\n\r\n",
            b"M-SEARCH * HTTP/1.0\r\n\r\n",
            b"M-SEARCH\t*\tHTTP/1.1\r\n\r\n",
            b"M-SEARCH  * HTTP/1.1\r\n\r\n",
        ];

        for buf in invalid_lines {
            assert!(
                parse_message(buf).is_err(),
                "accepted invalid request line: {:?}",
                String::from_utf8_lossy(buf)
            );
        }
    }

    #[test]
    fn test_skip_malformed_header() {
        let malformed_lines: &[&[u8]] = &[
            b"HOST x",
            b"BROKEN",
            b": x",
            b"BAD/NAME: x",
            b"BAD NAME: x",
            b"BAD\tNAME: x",
            b"BAD\x7fNAME: x",
            b"BAD\xffNAME: x",
        ];

        for line in malformed_lines {
            let buf = [
                b"M-SEARCH * HTTP/1.1\r\n",
                *line,
                b"\r\nST: ssdp:all\r\n\r\n",
            ]
            .concat();
            let (_, msg) = parse_message(&buf).unwrap();
            assert!(
                msg.headers().invalid_header(),
                "accepted malformed header: {:?}",
                String::from_utf8_lossy(line)
            );
            assert_eq!(msg.headers().len(), 1);
            assert_eq!(
                msg.headers().get_value("ST", 0),
                Some(b"ssdp:all".as_slice())
            );
        }
    }

    #[test]
    fn test_reject_invalid_response_line() {
        let invalid_lines: &[&[u8]] = &[
            b"HTTP/1.0 200 OK\r\n\r\n",
            b"HTTP/2.0 200 OK\r\n\r\n",
            b"HTTP/1.1 404 Not Found\r\n\r\n",
            b"HTTP/1.1 200 Nope\r\n\r\n",
            b"HTTP/1.1 70000 OK\r\n\r\n",
            b"HTTP/1.1\t200\tOK\r\n\r\n",
            b"HTTP/1.1  200 OK\r\n\r\n",
            b"http/1.1 200 OK\r\n\r\n",
        ];

        for buf in invalid_lines {
            assert!(
                parse_message(buf).is_err(),
                "accepted invalid response line: {:?}",
                String::from_utf8_lossy(buf)
            );
        }
    }

    #[test]
    fn test_bare_lf_line_endings() {
        let buf: &[u8] = b"NOTIFY * HTTP/1.1\n\
            HOST: x\n\
            LOCATION: http://192.0.2.1/desc.xml \r\n\
            \n";

        let (rem, msg) = parse_message(buf).unwrap();
        assert!(rem.is_empty());
        let req = match msg {
            SSDPMessage::Request(r) => r,
            _ => panic!("expected a request"),
        };
        assert_eq!(req.headers.len(), 2);
        assert_eq!(req.headers[0].value, b"x");
        assert_eq!(req.headers[1].value, b"http://192.0.2.1/desc.xml");
    }

    #[test]
    fn test_too_many_headers_capped() {
        let mut buf = b"M-SEARCH * HTTP/1.1\r\n".to_vec();
        for i in 0..(MAX_HEADERS + 10) {
            buf.extend_from_slice(format!("X-HDR-{i}: val-{i}\r\n").as_bytes());
        }
        buf.extend_from_slice(b"\r\n");

        let (rem, msg) = parse_message(&buf).unwrap();
        assert!(rem.is_empty());
        assert_eq!(msg.headers().len(), MAX_HEADERS);
        assert!(msg.headers().too_many_headers());
        assert!(!msg.headers().invalid_header());
        assert_eq!(
            msg.headers().get_value("X-HDR-0", 0),
            Some(b"val-0".as_slice())
        );
        assert_eq!(
            msg.headers()
                .get_value(&format!("X-HDR-{}", MAX_HEADERS - 1), 0),
            Some(format!("val-{}", MAX_HEADERS - 1).as_bytes())
        );
        assert_eq!(
            msg.headers().get_value(&format!("X-HDR-{MAX_HEADERS}"), 0),
            None
        );
    }

    #[test]
    fn test_exact_max_headers_not_flagged() {
        let mut buf = b"M-SEARCH * HTTP/1.1\r\n".to_vec();
        for i in 0..MAX_HEADERS {
            buf.extend_from_slice(format!("X-HDR-{i}: val-{i}\r\n").as_bytes());
        }
        buf.extend_from_slice(b"\r\n");

        let (rem, msg) = parse_message(&buf).unwrap();
        assert!(rem.is_empty());
        assert_eq!(msg.headers().len(), MAX_HEADERS);
        assert!(!msg.headers().too_many_headers());
    }
}
