/* Copyright (C) 2021 Open Information Security Foundation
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

use crate::common::nom8::take_until_and_consume;
use nom8::bytes::streaming::{tag, take};
use nom8::combinator::peek;
use nom8::number::streaming::le_u8;
use nom8::{IResult, Parser};

pub fn peek_message_is_ctl(i: &[u8]) -> IResult<&[u8], bool> {
    let (i, v) = peek(le_u8).parse(i)?;
    Ok((i, v == b'\xff'))
}

#[derive(Debug, PartialEq)]
pub enum TelnetMessageType<'a> {
    Control(&'a [u8]),
    Data(&'a [u8]),
}

/// Parse a single IAC control message.
///
/// `oi` starts at the IAC (0xff) byte. The returned slice is the whole
/// message, IAC included, and the remaining input starts right after it.
///
/// Sizes per RFC 854:
/// - 251..=254 (WILL/WONT/DO/DONT): IAC cmd option, 3 bytes
/// - 250 (SB): suboption, terminated by IAC SE (0xff 0xf0)
/// - 255 (IAC): escaped IAC, 2 bytes
/// - 240 (SE) and all other commands: 1 byte, no argument
pub fn parse_ctl_message(oi: &[u8]) -> IResult<&[u8], &[u8]> {
    let (i, _iac) = tag(&b"\xff"[..])(oi)?;
    let (i, cmd) = le_u8(i)?;
    let (i, _arg) = match cmd {
        // WILL/WONT/DO/DONT: IAC cmd option
        251..=254 => {
            let (i, _o) = take(1_usize).parse(i)?;
            (i, &b""[..])
        }
        // SB: suboption data up to IAC SE. An IAC IAC pair inside the
        // data is an escaped IAC, not the start of the terminator.
        250 => {
            let mut pos = 0;
            let mut found = false;
            while pos < i.len() {
                if i[pos] != 0xff {
                    pos += 1;
                    continue;
                }
                if pos + 1 >= i.len() {
                    break;
                }
                if i[pos + 1] == 0xf0 {
                    pos += 2;
                    found = true;
                    break;
                }
                pos += 2;
            }
            if !found {
                return Err(nom8::Err::Incomplete(nom8::Needed::new(1)));
            }
            let (_sub, rem) = i.split_at(pos);
            (rem, &b""[..])
        }
        // SE, the IAC IAC escape and all other 1-byte commands,
        // invalid commands: no argument
        _ => (i, &b""[..]),
    };
    let msg = &oi[..oi.len() - i.len()];
    Ok((i, msg))
}

/// Login prompts a server sends without a line end and then waits for
/// the client. Longest first.
const LOGIN_PROMPTS: &[&[u8]] = &[
    b"username: ",
    b"username:",
    b"user: ",
    b"user:",
    b"login: ",
    b"login:",
];
const PASSWD_PROMPTS: &[&[u8]] = &[
    b"passphrase: ",
    b"passphrase:",
    b"password: ",
    b"password:",
    b"passwd: ",
    b"passwd:",
];

fn prompt_prefix<'a>(i: &'a [u8], prompts: &'static [&'static [u8]]) -> Option<&'a [u8]> {
    let n = i.len().min(20);
    let mut lower = [0u8; 20];
    for (d, s) in lower.iter_mut().zip(&i[..n]) {
        *d = s.to_ascii_lowercase();
    }
    let s = &lower[..n];
    for p in prompts {
        if !s.starts_with(p) {
            continue;
        }
        // the colon-only variants are words unless followed by a
        // space, line end or end of input
        if !(*p).ends_with(b" ") {
            match i.get(p.len()).copied() {
                Some(b' ') | Some(b'\r') | Some(b'\n') | None => {}
                _ => continue,
            }
        }
        return Some(&i[..p.len().min(i.len())]);
    }
    None
}

/// The prompt a pending (line-end-less) data line starts with, if any.
pub fn parse_prompt(i: &[u8]) -> Option<&[u8]> {
    prompt_prefix(i, LOGIN_PROMPTS).or_else(|| prompt_prefix(i, PASSWD_PROMPTS))
}

fn prompt_line_match(line: &[u8], prompts: &[&[u8]]) -> bool {
    let Ok(mut s) = std::str::from_utf8(line) else {
        return false;
    };
    while s.ends_with('\n') || s.ends_with('\r') {
        s = &s[..s.len() - 1];
    }
    let s = s.trim().to_ascii_lowercase();
    prompts
        .iter()
        .any(|p| s.as_bytes() == *p || s.as_bytes() == (*p).strip_suffix(b" ").unwrap_or(*p))
}

/// A complete line that is exactly a login prompt.
pub fn is_login_prompt(line: &[u8]) -> bool {
    prompt_line_match(line, LOGIN_PROMPTS)
}

/// A complete line that is exactly a password prompt.
pub fn is_password_prompt(line: &[u8]) -> bool {
    prompt_line_match(line, PASSWD_PROMPTS)
}

pub fn parse_message(i: &[u8]) -> IResult<&[u8], TelnetMessageType<'_>> {
    let (i, v) = peek(le_u8).parse(i)?;
    if v == b'\xff' {
        let (i, c) = parse_ctl_message(i)?;
        Ok((i, TelnetMessageType::Control(c)))
    } else if let Ok((i, line)) =
        take_until_and_consume::<nom8::error::Error<&[u8]>>(b"\n").parse(i)
    {
        Ok((i, TelnetMessageType::Data(line)))
    } else if let Some(prompt) = parse_prompt(i) {
        // pending login/password prompt: consumed now, the client
        // answers before the line end arrives
        Ok((&i[prompt.len()..], TelnetMessageType::Data(prompt)))
    } else {
        Err(nom8::Err::Incomplete(nom8::Needed::new(1)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ctl_will() {
        // IAC WILL ECHO
        let (rem, msg) = parse_ctl_message(b"\xff\xfb\x01").unwrap();
        assert!(rem.is_empty());
        assert_eq!(msg, b"\xff\xfb\x01");
    }

    #[test]
    fn test_ctl_do() {
        // IAC DO ECHO
        let (rem, msg) = parse_ctl_message(b"\xff\xfd\x1e").unwrap();
        assert!(rem.is_empty());
        assert_eq!(msg, b"\xff\xfd\x1e");
    }

    #[test]
    fn test_ctl_nop() {
        // IAC NOP: 1-byte command
        let (rem, msg) = parse_ctl_message(b"\xff\xf1").unwrap();
        assert!(rem.is_empty());
        assert_eq!(msg, b"\xff\xf1");
    }

    #[test]
    fn test_ctl_iac_escape() {
        // IAC IAC: escaped IAC
        let (rem, msg) = parse_ctl_message(b"\xff\xff").unwrap();
        assert!(rem.is_empty());
        assert_eq!(msg, b"\xff\xff");
    }

    #[test]
    fn test_ctl_suboption() {
        // IAC SB TERMINAL-TYPE SEND ... IAC SE
        let (rem, msg) = parse_ctl_message(b"\xff\xfa\x18\x01\x00\x15\x00\xff\xf0").unwrap();
        assert!(rem.is_empty());
        assert_eq!(msg, b"\xff\xfa\x18\x01\x00\x15\x00\xff\xf0");
    }

    #[test]
    fn test_ctl_suboption_escaped_iac() {
        // IAC IAC in the suboption data is not the terminator
        let (rem, msg) = parse_ctl_message(b"\xff\xfa\x01\xff\xff\xff\xf0").unwrap();
        assert!(rem.is_empty());
        assert_eq!(msg, b"\xff\xfa\x01\xff\xff\xff\xf0");
    }

    #[test]
    fn test_ctl_suboption_truncated() {
        // no IAC SE yet: incomplete
        assert!(matches!(
            parse_ctl_message(b"\xff\xfa\x18"),
            Err(nom8::Err::Incomplete(_))
        ));
    }

    #[test]
    fn test_ctl_suboption_trailing_iac() {
        // trailing IAC: the next byte decides
        assert!(matches!(
            parse_ctl_message(b"\xff\xfa\x01\xff"),
            Err(nom8::Err::Incomplete(_))
        ));
    }

    #[test]
    fn test_ctl_will_truncated() {
        // option byte missing: incomplete
        assert!(matches!(
            parse_ctl_message(b"\xff\xfb"),
            Err(nom8::Err::Incomplete(_))
        ));
    }

    #[test]
    fn test_ctl_invalid_cmd() {
        // IAC followed by a byte < 240 is not a valid command; consumed
        // to stay in sync
        let (rem, msg) = parse_ctl_message(b"\xff\x00rest").unwrap();
        assert_eq!(rem, b"rest");
        assert_eq!(msg, b"\xff\x00");
    }

    #[test]
    fn test_message_data_line() {
        // the trailing newline is consumed, not part of the line
        let (rem, msg) = parse_message(b"victor\nand more").unwrap();
        assert_eq!(rem, b"and more");
        assert_eq!(msg, TelnetMessageType::Data(b"victor"));
    }

    #[test]
    fn test_message_data_incomplete() {
        assert!(matches!(
            parse_message(b"victo"),
            Err(nom8::Err::Incomplete(_))
        ));
    }

    #[test]
    fn test_message_pending_prompt() {
        // a prompt without a line end is consumed as its own message
        let (rem, msg) = parse_message(b"login: ").unwrap();
        assert!(rem.is_empty());
        assert_eq!(msg, TelnetMessageType::Data(b"login: "));

        let (rem, msg) = parse_message(b"Password: x").unwrap();
        assert_eq!(rem, b"x");
        assert_eq!(msg, TelnetMessageType::Data(b"Password: "));
    }

    #[test]
    fn test_message_mixed() {
        let input = b"\xff\xfb\x01\xff\xfa\x18\x01\xff\xf0user\n";
        let (rem, m1) = parse_message(input).unwrap();
        assert_eq!(m1, TelnetMessageType::Control(b"\xff\xfb\x01"));
        let (rem, m2) = parse_message(rem).unwrap();
        assert_eq!(m2, TelnetMessageType::Control(b"\xff\xfa\x18\x01\xff\xf0"));
        let (rem, m3) = parse_message(rem).unwrap();
        assert!(rem.is_empty());
        assert_eq!(m3, TelnetMessageType::Data(b"user"));
    }

    #[test]
    fn test_peek_message_is_ctl() {
        let (_, is_ctl) = peek_message_is_ctl(b"\xff\xfb\x01").unwrap();
        assert!(is_ctl);
        let (_, is_ctl) = peek_message_is_ctl(b"user\n").unwrap();
        assert!(!is_ctl);
    }

    #[test]
    fn test_prompt_matching() {
        assert!(is_login_prompt(b"login: "));
        assert!(is_login_prompt(b"LOGIN: \r"));
        assert!(is_login_prompt(b"username:  "));
        assert!(is_login_prompt(b"user:"));
        assert!(!is_login_prompt(b"Login failed"));
        assert!(!is_login_prompt(b"Login incorrect"));
        assert!(!is_login_prompt(b"login: victor"));
        assert!(is_password_prompt(b"Password: "));
        assert!(is_password_prompt(b"passwd: \r\n"));
        assert!(!is_password_prompt(b"password required"));
    }
}
