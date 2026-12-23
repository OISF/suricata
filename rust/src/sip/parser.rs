/* Copyright (C) 2019-2026 Open Information Security Foundation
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

// written by Giuseppe Longo <giuseppe@glongo.it>

use crate::sdp::parser::{sdp_parse_message, SdpMessage};
use nom8::branch::alt;
use nom8::bytes::streaming::{tag, tag_no_case, take, take_until, take_while, take_while1};
use nom8::character::streaming::{char, crlf, space1};
use nom8::combinator::{map, map_res, opt};
use nom8::error::Error;
use nom8::sequence::delimited;
use nom8::{AsChar, Err, IResult, Needed, Parser};
use std;
use std::collections::HashMap;

pub type SipHeaders = HashMap<String, Vec<Vec<u8>>>;

#[derive(Debug)]
pub struct Header {
    pub name: String,
    pub value: Vec<u8>,
}

#[derive(Debug)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub version: String,
    pub headers: SipHeaders,

    pub request_line_len: u32,
    pub headers_len: u32,
    pub body_offset: u32,
    pub body_len: u32,
    pub body: Option<SdpMessage>,
    pub invalid_header_value: bool,
}

#[derive(Debug)]
pub struct Response {
    pub version: String,
    pub code: String,
    pub reason: String,
    pub headers: SipHeaders,
    pub response_line_len: u32,
    pub headers_len: u32,
    pub body_offset: u32,
    pub body_len: u32,
    pub body: Option<SdpMessage>,
    pub invalid_header_value: bool,
}

/**
 * Valid tokens and chars are defined in RFC3261:
 * https://www.rfc-editor.org/rfc/rfc3261#section-25.1
 */
#[inline]
fn is_token_char(b: u8) -> bool {
    b.is_alphanum() || b"!%'*+-._`~".contains(&b)
}

#[inline]
fn is_method_char(b: u8) -> bool {
    b.is_alpha()
}

#[inline]
fn is_request_uri_char(b: u8) -> bool {
    is_token_char(b) || b"~#@:;=?+&$,/".contains(&b)
}

#[inline]
fn is_version_char(b: u8) -> bool {
    b.is_dec_digit() || b".".contains(&b)
}

#[inline]
fn is_reason_phrase(b: u8) -> bool {
    is_token_char(b) || b"$&(),/:;=?@[\\]^ ".contains(&b)
}

fn is_header_name(b: u8) -> bool {
    is_token_char(b)
}

#[inline]
fn is_header_value(b: u8) -> bool {
    b.is_ascii_graphic() || !b.is_ascii() || matches!(b, b' ' | b'\t')
}

/**
 * Chars that can follow a backslash in a quoted-pair, as defined in RFC3261:
 * https://www.rfc-editor.org/rfc/rfc3261#section-25.1
 * A quoted-pair is accepted anywhere in a header value, not only in a
 * quoted-string or in a comment.
 */
#[inline]
fn is_quoted_pair_char(b: u8) -> bool {
    matches!(b, 0x00..=0x09 | 0x0B..=0x0C | 0x0E..=0x7F)
}

fn expand_header_name(h: &str) -> &str {
    match h {
        "i" => "Call-ID",
        "m" => "Contact",
        "e" => "Content-Encoding",
        "l" => "Content-Length",
        "c" => "Content-Type",
        "f" => "From",
        "s" => "Subject",
        "k" => "Supported",
        "t" => "To",
        "v" => "Via",
        _ => h,
    }
}

pub fn sip_is_response(i: &[u8]) -> bool {
    tag::<_, _, Error<&[u8]>>("SIP/").parse(i).is_ok()
}

pub fn sip_probe_protocol(input: &[u8]) -> IResult<&[u8], ()> {
    let len = std::cmp::min(input.len(), 65536);
    let i = &input[..len];

    if sip_is_response(i) {
        return Ok((input, ()));
    }

    // a request: a method followed by a Request-URI with a scheme used in SIP
    let (i, _) = parse_method(i)?;
    let (i, _) = space1(i)?;
    alt((
        tag_no_case::<_, _, Error<&[u8]>>("sip:"),
        tag_no_case("sips:"),
        tag_no_case("tel:"),
        tag_no_case("urn:"),
        tag_no_case("pres:"),
        tag_no_case("im:"),
    ))
    .parse(i)?;
    Ok((input, ()))
}

pub fn parse_request(oi: &[u8]) -> IResult<&[u8], Request> {
    let (i, method) = parse_method(oi)?;
    let (i, _) = take_while1(|c: u8| c == b' ').parse(i)?;
    let (i, path) = parse_request_uri(i)?;
    let (i, _) = take_while1(|c: u8| c == b' ').parse(i)?;
    let (i, version) = parse_version(i)?;
    let (hi, _) = crlf.parse(i)?;
    let request_line_len = oi.len() - hi.len();
    let (phi, (headers, invalid_header_value)) = parse_headers(hi)?;
    let headers_len = hi.len() - phi.len();
    let (bi, _) = crlf.parse(phi)?;
    let body_offset = oi.len() - bi.len();
    let (i, body) = opt(sdp_parse_message).parse(bi)?;
    Ok((
        i,
        Request {
            method: method.into(),
            path: path.into(),
            version,
            headers,

            request_line_len: request_line_len as u32,
            headers_len: headers_len as u32,
            body_offset: body_offset as u32,
            body_len: bi.len() as u32,
            body,
            invalid_header_value,
        },
    ))
}

pub fn parse_response(oi: &[u8]) -> IResult<&[u8], Response> {
    let (i, version) = parse_version(oi)?;
    let (i, _) = take_while1(|c: u8| c == b' ').parse(i)?;
    let (i, code) = parse_code(i)?;
    let (i, _) = take_while1(|c: u8| c == b' ').parse(i)?;
    let (i, reason) = parse_reason(i)?;
    let (hi, _) = crlf.parse(i)?;
    let response_line_len = oi.len() - hi.len();
    let (phi, (headers, invalid_header_value)) = parse_headers(hi)?;
    let headers_len = hi.len() - phi.len();
    let (bi, _) = crlf.parse(phi)?;
    let body_offset = oi.len() - bi.len();
    let (i, body) = opt(sdp_parse_message).parse(bi)?;
    Ok((
        i,
        Response {
            version,
            code: code.into(),
            reason: reason.into(),
            headers,

            response_line_len: response_line_len as u32,
            headers_len: headers_len as u32,
            body_offset: body_offset as u32,
            body_len: bi.len() as u32,
            body,
            invalid_header_value,
        },
    ))
}

#[inline]
fn parse_method(i: &[u8]) -> IResult<&[u8], &str> {
    map_res(take_while(is_method_char), std::str::from_utf8).parse(i)
}

#[inline]
fn parse_request_uri(i: &[u8]) -> IResult<&[u8], &str> {
    map_res(take_while1(is_request_uri_char), std::str::from_utf8).parse(i)
}

#[inline]
fn parse_version(i: &[u8]) -> IResult<&[u8], String> {
    let (i, prefix) = map_res(tag("SIP/"), std::str::from_utf8).parse(i)?;
    let (i, version) = map_res(take_while1(is_version_char), std::str::from_utf8).parse(i)?;
    Ok((i, format!("{}{}", prefix, version)))
}

#[inline]
fn parse_code(i: &[u8]) -> IResult<&[u8], &str> {
    map_res(take(3_usize), std::str::from_utf8).parse(i)
}

#[inline]
fn parse_reason(i: &[u8]) -> IResult<&[u8], &str> {
    map_res(take_while(is_reason_phrase), std::str::from_utf8).parse(i)
}

#[inline]
fn header_name(i: &[u8]) -> IResult<&[u8], &str> {
    map_res(take_while(is_header_name), std::str::from_utf8).parse(i)
}

#[inline]
fn hcolon(i: &[u8]) -> IResult<&[u8], char> {
    delimited(
        take_while(|c: u8| c.is_space()),
        char(':'),
        take_while(|c: u8| c.is_space()),
    )
    .parse(i)
}

fn message_header(i: &[u8]) -> IResult<&[u8], (Header, bool)> {
    let (i, n) = map(header_name, expand_header_name).parse(i)?;
    let (i, _) = hcolon(i)?;
    let (i, (v, invalid)) = parse_header_value(i)?;
    let (i, _) = crlf.parse(i)?;
    Ok((
        i,
        (
            Header {
                name: String::from(n),
                value: v.to_vec(),
            },
            invalid,
        ),
    ))
}

pub fn sip_take_line(i: &[u8]) -> IResult<&[u8], Option<String>> {
    let (i, line) = map_res(take_while1(is_reason_phrase), std::str::from_utf8).parse(i)?;
    Ok((i, Some(line.into())))
}

pub fn sip_headers_complete(i: &[u8]) -> bool {
    take_until::<_, _, Error<&[u8]>>("\r\n\r\n")
        .parse(i)
        .is_ok()
}

pub fn parse_headers(mut input: &[u8]) -> IResult<&[u8], (SipHeaders, bool)> {
    let mut headers_map: SipHeaders = HashMap::new();
    let mut invalid_value = false;
    loop {
        match crlf.parse(input) as IResult<&[u8], _> {
            Ok((_, _)) => {
                break;
            }
            Err(Err::Error(_)) => {}
            Err(Err::Failure(_)) => {}
            Err(Err::Incomplete(e)) => return Err(Err::Incomplete(e)),
        };
        let (rest, (header, invalid)) = message_header(input)?;
        invalid_value |= invalid;
        headers_map
            .entry(header.name)
            .or_default()
            .push(header.value);
        input = rest;
    }

    Ok((input, (headers_map, invalid_value)))
}

fn parse_header_value(buf: &[u8]) -> IResult<&[u8], (&[u8], bool)> {
    let mut end_pos = 0;
    let mut idx = 0;
    let mut invalid = false;
    let mut non_ascii = false;
    while idx < buf.len() {
        match buf[idx] {
            b'\n' if idx > 0 && buf[idx - 1] == b'\r' => match buf.get(idx + 1) {
                None => return Err(Err::Incomplete(Needed::new(1))),
                Some(b' ' | b'\t') => {}
                Some(_) => {
                    let value = &buf[..end_pos];
                    if non_ascii && std::str::from_utf8(value).is_err() {
                        invalid = true;
                    }
                    return Ok((&buf[idx - 1..], (value, invalid)));
                }
            },
            b' ' | b'\t' => {}
            b'\r' if matches!(buf.get(idx + 1), Some(b'\n') | None) => {}
            b'\\' => {
                if idx + 1 < buf.len() && is_quoted_pair_char(buf[idx + 1]) {
                    idx += 1;
                }
                end_pos = idx + 1;
            }
            b => {
                // a CR or LF that is not part of a CRLF belongs to the value
                if !b.is_ascii() {
                    non_ascii = true;
                } else if !is_header_value(b) {
                    invalid = true;
                }
                end_pos = idx + 1;
            }
        }
        idx += 1;
    }
    Err(Err::Incomplete(Needed::new(1)))
}

#[cfg(test)]
mod tests {

    use crate::sip::parser::*;

    #[test]
    fn test_parse_request() {
        let buf: &[u8] = "REGISTER sip:sip.cybercity.dk SIP/2.0\r\n\
                          From: <sip:voi18063@sip.cybercity.dk>;tag=903df0a\r\n\
                          To: <sip:voi18063@sip.cybercity.dk>\r\n\
                          Content-Length: 0\r\n\
                          \r\n"
            .as_bytes();

        let (_, req) = parse_request(buf).unwrap();
        assert_eq!(req.method, "REGISTER");
        assert_eq!(req.path, "sip:sip.cybercity.dk");
        assert_eq!(req.version, "SIP/2.0");
        assert_eq!(req.headers["Content-Length"].first().unwrap(), b"0");
    }

    #[test]
    fn test_parse_request_trail_space_header() {
        let buf: &[u8] = "REGISTER sip:sip.cybercity.dk SIP/2.0\r\n\
                          From: <sip:voi18063@sip.cybercity.dk>;tag=903df0a\r\n\
                          To: <sip:voi18063@sip.cybercity.dk>\r\n\
                          Content-Length: 4  \r\n\
                          \r\nABCD"
            .as_bytes();

        let (body, req) = parse_request(buf).expect("parsing failed");
        assert_eq!(req.method, "REGISTER");
        assert_eq!(req.path, "sip:sip.cybercity.dk");
        assert_eq!(req.version, "SIP/2.0");
        assert_eq!(req.headers["Content-Length"].first().unwrap(), b"4");
        assert_eq!(body, "ABCD".as_bytes());
    }

    #[test]
    fn test_parse_request_invalid_header_value() {
        let buf: &[u8] = b"REGISTER sip:sip.cybercity.dk SIP/2.0\r\n\
                          From: <sip:voi18063@sip.cybercity.dk>\x00\r\n\
                          \r\n";

        let (_, req) = parse_request(buf).expect("parsing failed");
        assert!(req.invalid_header_value);
        assert_eq!(req.method, "REGISTER");
    }

    #[test]
    fn test_parse_request_header_value_stray_cr() {
        let buf: &[u8] = b"REGISTER sip:sip.cybercity.dk SIP/2.0\r\n\
                          X-First: a\r\r\n\
                          X-Second: a\r \r\n\
                          Content-Length: 0\r\n\
                          \r\n";

        let (rem, req) = parse_request(buf).expect("parsing failed");
        assert!(req.invalid_header_value);
        assert_eq!(req.headers["X-First"].first().unwrap(), b"a\r");
        assert_eq!(req.headers["X-Second"].first().unwrap(), b"a\r");
        assert_eq!(req.headers["Content-Length"].first().unwrap(), b"0");
        assert!(rem.is_empty());
    }

    #[test]
    fn test_parse_request_header_value_bare_lf() {
        let buf: &[u8] = b"REGISTER sip:sip.cybercity.dk SIP/2.0\r\n\
                          X-First: a\nY: b\r\n\
                          X-Second: a\r\n \r\n\
                          Content-Length: 0\r\n\
                          \r\n";

        let (rem, req) = parse_request(buf).expect("parsing failed");
        assert!(req.invalid_header_value);
        assert_eq!(req.headers["X-First"].first().unwrap(), b"a\nY: b");
        assert_eq!(req.headers["X-Second"].first().unwrap(), b"a");
        assert_eq!(req.headers["Content-Length"].first().unwrap(), b"0");
        assert!(rem.is_empty());
    }

    #[test]
    fn test_parse_request_utf8_header_value() {
        let buf: &[u8] = "REGISTER sip:sip.cybercity.dk SIP/2.0\r\n\
                          From: \"M\u{fc}ller\" <sip:voi18063@sip.cybercity.dk>\r\n\
                          \r\n"
            .as_bytes();

        let (_, req) = parse_request(buf).expect("parsing failed");
        assert!(!req.invalid_header_value);
    }

    #[test]
    fn test_parse_header_value_bare_cr_lf() {
        // a folded value is valid
        let (rem, (v, invalid)) = parse_header_value(b"a\r\n b\r\nTo: x").unwrap();
        assert_eq!(v, b"a\r\n b");
        assert_eq!(rem, b"\r\nTo: x");
        assert!(!invalid);

        // bare CR
        let (_, (v, invalid)) = parse_header_value(b"a\rInjected: x\r\nTo: x").unwrap();
        assert_eq!(v, b"a\rInjected: x");
        assert!(invalid);

        // bare CR right before the line end
        let (rem, (v, invalid)) = parse_header_value(b"a\r\r\nTo: x").unwrap();
        assert_eq!(v, b"a\r");
        assert_eq!(rem, b"\r\nTo: x");
        assert!(invalid);

        // bare CR followed by a trailing space
        let (rem, (v, invalid)) = parse_header_value(b"a\r \r\nTo: x").unwrap();
        assert_eq!(v, b"a\r");
        assert_eq!(rem, b"\r\nTo: x");
        assert!(invalid);

        // a whitespace-only continuation line is a valid fold
        let (rem, (v, invalid)) = parse_header_value(b"a\r\n \r\nTo: x").unwrap();
        assert_eq!(v, b"a");
        assert_eq!(rem, b"\r\nTo: x");
        assert!(!invalid);

        // a bare LF doesn't end the value
        let (rem, (v, invalid)) = parse_header_value(b"a\nY: b\r\nTo: x").unwrap();
        assert_eq!(v, b"a\nY: b");
        assert_eq!(rem, b"\r\nTo: x");
        assert!(invalid);

        // fold with a bare LF
        let (_, (v, invalid)) = parse_header_value(b"a\n b\r\nTo: x").unwrap();
        assert_eq!(v, b"a\n b");
        assert!(invalid);
    }

    #[test]
    fn test_parse_response_invalid_header_value() {
        let buf: &[u8] = b"SIP/2.0 200 OK\r\n\
                          X-Bad: \xff\xfe\r\n\
                          Content-Length: 0\r\n\
                          \r\n";

        let (rem, resp) = parse_response(buf).expect("parsing failed");
        assert!(resp.invalid_header_value);
        assert_eq!(resp.headers["X-Bad"].first().unwrap(), b"\xff\xfe");
        assert_eq!(resp.code, "200");
        assert_eq!(resp.headers["Content-Length"].first().unwrap(), b"0");
        assert!(rem.is_empty());
    }

    #[test]
    fn test_parse_header_value_quoted_pair() {
        let valid: [(&[u8], &[u8]); 5] = [
            // a quoted-pair can escape a control char or a backslash
            (b"\"a\\\x00\\\x7f\\\\\"\r\nX", b"\"a\\\x00\\\x7f\\\\\""),
            // an escaped trailing space is part of the value
            (b"a\\ \r\nX", b"a\\ "),
            // a backslash does not escape CR or a non-ASCII byte
            (b"C:\\\r\nX", b"C:\\"),
            (b"C:\\\xc3\xa9\r\nX", b"C:\\\xc3\xa9"),
            // non-ASCII bytes that are valid UTF-8
            (b"caf\xc3\xa9\r\nX", b"caf\xc3\xa9"),
        ];
        for (i, val) in valid {
            let (rem, (v, invalid)) = parse_header_value(i).expect("parsing failed");
            assert_eq!(v, val);
            assert_eq!(rem, &i[val.len()..]);
            assert!(!invalid);
        }

        let bad: [(&[u8], &[u8]); 6] = [
            // control chars that are not escaped are invalid
            (b"\"a\\\\\x00\"\r\nX", b"\"a\\\\\x00\""),
            (b"a\x01\r\nX", b"a\x01"),
            (b"a\x7f\r\nX", b"a\x7f"),
            // a backslash does not escape LF
            (b"C:\\\nX\r\nY", b"C:\\\nX"),
            // non-ASCII bytes must be valid UTF-8
            (b"caf\xe9\r\nX", b"caf\xe9"),
            (b"a\\\xff\r\nX", b"a\\\xff"),
        ];
        for (i, val) in bad {
            let (rem, (v, invalid)) = parse_header_value(i).expect("parsing failed");
            assert_eq!(v, val);
            assert_eq!(rem, &i[val.len()..]);
            assert!(invalid);
        }
    }

    #[test]
    fn test_parse_response() {
        let buf: &[u8] = "SIP/2.0 401 Unauthorized\r\n\
                          \r\n"
            .as_bytes();

        let (_, resp) = parse_response(buf).unwrap();
        assert_eq!(resp.version, "SIP/2.0");
        assert_eq!(resp.code, "401");
        assert_eq!(resp.reason, "Unauthorized");
    }

    #[test]
    fn test_parse_invalid_version() {
        let buf: &[u8] = "HTTP/1.1\r\n".as_bytes();

        // This test must fail if 'HTTP/1.1' is accepted
        assert!(parse_version(buf).is_err());
    }

    #[test]
    fn test_parse_valid_version() {
        let buf: &[u8] = "SIP/2.0\r\n".as_bytes();

        let (_rem, result) = parse_version(buf).unwrap();
        assert_eq!(result, "SIP/2.0");
    }

    #[test]
    fn test_probe_sip_request() {
        let buf = b"REGISTER sip:sip.example.com SIP/2.0\r\n";
        assert!(sip_probe_protocol(buf).is_ok());
    }

    #[test]
    fn test_probe_sip_request_scheme() {
        let buf = b"OPTIONS sip:bob@example.com SIP/2.0\r\n";
        assert!(sip_probe_protocol(&buf[..12]).is_ok());
        assert!(matches!(
            sip_probe_protocol(&buf[..8]),
            Err(Err::Incomplete(_))
        ));
        assert!(matches!(
            sip_probe_protocol(&buf[..10]),
            Err(Err::Incomplete(_))
        ));
        let buf = b"UPDATE SIPS:bob@example.com SIP/2.0\r\n";
        assert!(sip_probe_protocol(buf).is_ok());
        let buf = b"OPTIONS tel:+15551234567 SIP/2.0\r\n";
        assert!(sip_probe_protocol(buf).is_ok());
        assert!(matches!(
            sip_probe_protocol(&buf[..10]),
            Err(Err::Incomplete(_))
        ));
        let buf = b"SUBSCRIBE urn:service:sos SIP/2.0\r\n";
        assert!(sip_probe_protocol(buf).is_ok());
        let buf = b"SUBSCRIBE pres:bob@example.com SIP/2.0\r\n";
        assert!(sip_probe_protocol(buf).is_ok());
        let buf = b"OPTIONS im:bob@example.com SIP/2.0\r\n";
        assert!(sip_probe_protocol(buf).is_ok());
        let buf = b"OPTIONS sipx:bob@example.com SIP/2.0\r\n";
        assert!(matches!(sip_probe_protocol(buf), Err(Err::Error(_))));
        let buf = b"OPTIONS imap://example.com/ SIP/2.0\r\n";
        assert!(matches!(sip_probe_protocol(buf), Err(Err::Error(_))));
    }

    #[test]
    fn test_probe_http_request() {
        let buf = b"OPTIONS * HTTP/1.1\r\n";
        assert!(matches!(sip_probe_protocol(&buf[..9]), Err(Err::Error(_))));
        let buf = b"UPDATE /SIP/2.0 HTTP/1.1\r\n";
        assert!(matches!(sip_probe_protocol(&buf[..8]), Err(Err::Error(_))));
        let buf = b"UPDATE http://example.com/ SIP/2.0\r\n";
        assert!(matches!(sip_probe_protocol(&buf[..8]), Err(Err::Error(_))));
        let buf = b"OPTIONS\t/ HTTP/1.1\r\n";
        assert!(matches!(sip_probe_protocol(&buf[..9]), Err(Err::Error(_))));
        let buf = b"OPTIONS rtsp://example.com/ RTSP/1.0\r\n";
        assert!(matches!(sip_probe_protocol(buf), Err(Err::Error(_))));
        let buf = b"ACK\x00\x01";
        assert!(matches!(sip_probe_protocol(buf), Err(Err::Error(_))));
    }

    #[test]
    fn test_probe_sip_request_non_ascii() {
        let buf = b"ACKSIP\xff";
        assert!(matches!(sip_probe_protocol(buf), Err(Err::Error(_))));
        let buf = b"OPTIONS \x80";
        assert!(matches!(sip_probe_protocol(buf), Err(Err::Error(_))));
    }

    #[test]
    fn test_probe_sip_request_separator() {
        let buf = b"OPTIONS\tsip:sip.example.com SIP/2.0\r\n";
        assert!(sip_probe_protocol(buf).is_ok());
        let buf = b"OPTIONS  sip:sip.example.com SIP/2.0\r\n";
        assert!(sip_probe_protocol(buf).is_ok());
        let buf = b"OPTIONSsip:sip.example.com SIP/2.0\r\n";
        assert!(sip_probe_protocol(buf).is_err());
    }

    #[test]
    fn test_probe_sip_response() {
        let buf = b"SIP/2.0 200 OK\r\n";
        assert!(sip_probe_protocol(buf).is_ok());
    }

    #[test]
    fn test_header_multi_value() {
        let buf: &[u8] = "REGISTER sip:sip.cybercity.dk SIP/2.0\r\n\
                          From: <sip:voi18063@sip.cybercity.dk>;tag=903df0a\r\n\
                          To: <sip:voi18063@sip.cybercity.dk>\r\n\
                          Route: <sip:bob@biloxi.com>\r\n\
                          Route: <sip:carol@chicago.com>\r\n\
                          \r\n"
            .as_bytes();

        let (_, req) = parse_request(buf).unwrap();
        assert_eq!(req.method, "REGISTER");
        assert_eq!(req.path, "sip:sip.cybercity.dk");
        assert_eq!(req.version, "SIP/2.0");
        assert_eq!(
            req.headers["Route"].first().unwrap(),
            b"<sip:bob@biloxi.com>"
        );
        assert_eq!(
            req.headers["Route"].get(1).unwrap(),
            b"<sip:carol@chicago.com>"
        );
    }

    #[test]
    fn test_parse_request_large_body() {
        let body = vec![b'X'; 65536];
        let mut buf: Vec<u8> = b"INVITE sip:bob@target.com SIP/2.0\r\n\
                                 From: <sip:alice@attacker.com>;tag=abc123\r\n\
                                 To: <sip:bob@target.com>\r\n\
                                 Content-Type: application/sdp\r\n\
                                 Content-Length: 65536\r\n\
                                 \r\n"
            .to_vec();
        let body_offset = buf.len();
        buf.extend_from_slice(&body);

        let (rem, req) = parse_request(&buf).expect("parsing failed");
        assert_eq!(req.method, "INVITE");
        assert_eq!(req.body_offset as usize, body_offset);
        assert_eq!(req.body_len, 65536);
        assert_eq!(rem, &body[..]);
    }

    #[test]
    fn test_parse_response_large_body() {
        let body = vec![b'X'; 65536];
        let mut buf: Vec<u8> = b"SIP/2.0 200 OK\r\n\
                                 Content-Type: application/sdp\r\n\
                                 Content-Length: 65536\r\n\
                                 \r\n"
            .to_vec();
        let body_offset = buf.len();
        buf.extend_from_slice(&body);

        let (rem, resp) = parse_response(&buf).expect("parsing failed");
        assert_eq!(resp.code, "200");
        assert_eq!(resp.body_offset as usize, body_offset);
        assert_eq!(resp.body_len, 65536);
        assert_eq!(rem, &body[..]);
    }

    #[test]
    fn test_parse_request_many_spaces() {
        let buf: &[u8] = b"UPDATE sip:192.168.43.100;transport=TCP   SIP/2.0\r\n\
                          Content-Length: 0\r\n\
                          \r\n";

        let (_, req) = parse_request(buf).expect("parsing failed");
        assert_eq!(req.method, "UPDATE");
        assert_eq!(req.path, "sip:192.168.43.100;transport=TCP");
        assert_eq!(req.version, "SIP/2.0");
    }

    #[test]
    fn test_parse_response_many_spaces() {
        let buf: &[u8] = b"SIP/2.0  200  OK\r\n\r\n";

        let (_, resp) = parse_response(buf).expect("parsing failed");
        assert_eq!(resp.code, "200");
        assert_eq!(resp.reason, "OK");
    }
}
