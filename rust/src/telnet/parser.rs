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

use nom8::bytes::streaming::{tag, take};
use nom8::combinator::peek;
use nom8::number::streaming::le_u8;
use nom8::{IResult, Parser};

pub fn peek_message_is_ctl(i: &[u8]) -> IResult<&[u8], bool> {
    let (i, v) = peek(le_u8).parse(i)?;
    Ok((i, v == b'\xff'))
}

/// Cap for suboption data without an IAC SE: a well-formed suboption
/// is a few bytes, so past this the SB is declared broken and its
/// rest is discarded as it arrives, up to the IAC SE.
pub const TELNET_SB_MAX: usize = 1024;

#[derive(Debug, PartialEq)]
pub enum TelnetMessageType<'a> {
    Control(&'a [u8]),
    /// A complete data line; the terminator is consumed.
    Data(&'a [u8]),
    /// A data line ended by a bare CR that is the buffer's last byte.
    /// The CR is Enter (servers run it that way for BINARY-mode
    /// clients), so the line is complete now and nothing waits for
    /// the next byte; the caller notes the end and swallows a LF or
    /// NUL that arrives first next time, which would only be the
    /// second half of the same terminator.
    TrailingCr(&'a [u8]),
    /// The discarded rest of a suboption that went past TELNET_SB_MAX:
    /// (open, pending IAC). `open`: its IAC SE was not in sight, the
    /// discard continues; `pending`: the consumed bytes ended on an IAC
    /// whose command byte is in the next call, so a split terminator is
    /// still recognised. The server reads suboption parameters until
    /// the IAC SE (RFC 855), so the discard ends there and nowhere
    /// else: the close point is a position in the stream, independent
    /// of how the stream is cut into calls, and what the parser hides
    /// while the suboption runs, the server never runs either. Nothing
    /// is held: the payload is consumed as it arrives, one scan per
    /// byte.
    SubDiscard(bool, bool),
    /// A data line clipped at max-line-length. `open`: no line end was in
    /// the buffer; the tail is discarded as it arrives, up to the next
    /// line end (the FTP max-line-length semantics).
    TruncatedData(&'a [u8], bool),
    /// The discarded tail of an over-long line. `open`: no line end in
    /// this buffer - it is consumed and the tail continues, so nothing
    /// is held and each byte is scanned once.
    TailDiscard(bool),
    /// Line bytes before a control sequence inside the line: the
    /// line continues after the control (RFC 854: a doubled IAC is
    /// data, a single one is negotiation).
    PartialData(&'a [u8]),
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

/// (start, end) of the prompt a pending line starts with, blanks that
/// pad it included in the range. `eos` says the input ends the stream,
/// the only case where a colon with no byte after it settles a prompt.
fn prompt_prefix(i: &[u8], prompts: &'static [&'static [u8]], eos: bool) -> Option<(usize, usize)> {
    // the blank trailing a prompt split at its colon is held and
    // prepended to the next data, so a pending prompt can start blanks
    let off = i.iter().position(|&b| b != b' ')?;
    let rest = &i[off..];
    let n = rest.len().min(20);
    let mut lower = [0u8; 20];
    for (d, s) in lower.iter_mut().zip(&rest[..n]) {
        *d = s.to_ascii_lowercase();
    }
    let s = &lower[..n];
    for p in prompts {
        if !s.starts_with(p) {
            continue;
        }
        // the colon-only variants are words unless a space or a line
        // end decides; the end of a segment decides nothing, so the
        // caller holds the line and asks again with the next data
        if !(*p).ends_with(b" ") {
            match rest.get(p.len()).copied() {
                Some(b' ') | Some(b'\r') | Some(b'\n') => {}
                None if eos => {}
                _ => continue,
            }
        }
        return Some((off, off + p.len()));
    }
    None
}

/// The prompt a pending (line-end-less) data line starts with, and how
/// much input it covers: the line without its padding blanks, the
/// range with them.
pub fn parse_prompt(i: &[u8], eos: bool) -> Option<(&[u8], usize)> {
    prompt_prefix(i, LOGIN_PROMPTS, eos)
        .or_else(|| prompt_prefix(i, PASSWD_PROMPTS, eos))
        .map(|(s, e)| (&i[s..e], e))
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

/// A complete line that is exactly a login prompt, or one that ends
/// with a `login:` token: util-linux and BusyBox login print
/// `<hostname> login: `, so the prompt is what the line ends with,
/// not what it starts with. A `Last login:` stamp is output, not a
/// prompt, and a `login:` glued to a word (`motelogin:`) is neither.
pub fn is_login_prompt(line: &[u8]) -> bool {
    if prompt_line_match(line, LOGIN_PROMPTS) {
        return true;
    }
    let Ok(s) = std::str::from_utf8(line) else {
        return false;
    };
    let lower = s.trim_end_matches(['\r', '\n']).to_ascii_lowercase();
    let Some(rest) = lower
        .strip_suffix("login:")
        .or_else(|| lower.strip_suffix("login: "))
    else {
        return false;
    };
    !rest.is_empty()
        && !rest.ends_with("last ")
        && rest.as_bytes()[rest.len() - 1].is_ascii_whitespace()
}

/// Stricter re-login evidence for a session that already reached an
/// auth result: the line must sit at column 0 and end in the waiting
/// form of a login prompt (the colon-space the server sends when it
/// stops and waits). It is consulted only for a held line, one that
/// arrived without a line end: a completed line is printed output
/// whatever it looks like, so `echo login: ` and indented keys
/// (`  user:`) stay data and do not reset the session.
pub fn is_relogin_prompt(line: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(line) else {
        return false;
    };
    let s = s.trim_end_matches(['\r', '\n']);
    if s.starts_with([' ', '\t']) {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    let waiting = ["login: ", "user: ", "username: "];
    if waiting.contains(&lower.as_str()) {
        return true;
    }
    match lower.strip_suffix("login: ") {
        Some(rest) => {
            !rest.is_empty()
                && !rest.ends_with("last ")
                && rest.as_bytes()[rest.len() - 1].is_ascii_whitespace()
        }
        None => false,
    }
}

/// A complete line that is exactly a password prompt.
pub fn is_password_prompt(line: &[u8]) -> bool {
    prompt_line_match(line, PASSWD_PROMPTS)
}

/// Loose password-prompt shape used only to decide redaction of the
/// next client line inside a session: sudo's `[sudo] password for
/// user: `, passwd's `New password: `, ssh's `user@host's password: `
/// and friends all carry a password word without matching the exact
/// prompt shape. Over-matching redacts one command line; under-
/// matching logs a password in clear.
pub fn is_password_prompt_loose(line: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(line) else {
        return false;
    };
    // the prompt stems per language, as sudo and PAM translate them;
    // a word list always trails the translations, so extend it from
    // the prompt strings themselves, not from guesswork
    const STEMS: [&str; 27] = [
        "password",
        "passwd",
        "passphrase",
        "passcode",
        "passwort",
        "wachtwoord",
        "kennwort",
        "mot de passe",
        "contraseña",
        "senha",
        "hasło",
        "heslo",
        "lösenord",
        "salasana",
        "adgangskode",
        "jelszó",
        "jelszava",
        "пароль",
        "密码",
        "パスワード",
        "암호",
        // challenge-response secrets: an OTP or PIN answer is
        // payload, not a command, whatever the server called it
        "pin",
        "otp",
        "verification code",
        "security code",
        "access code",
        "one-time",
    ];
    let lower = s.to_lowercase();
    // a prompt waits for a line: it ends in the colon, in either
    // width (zh_CN asks with U+FF1A). Without that anchor any output
    // line naming a password would redact the client line that
    // follows it
    let trimmed = lower.trim_end();
    (trimmed.ends_with(':') || trimmed.ends_with('\u{ff1a}'))
        && STEMS.iter().any(|stem| lower.contains(stem))
}

/// The end (exclusive) of a data line: a line ends at LF, CR NUL,
/// CR LF or a bare CR. RFC 854 says a client sends CR NUL, but
/// servers run a bare CR as Enter too (FreeBSD telnetd passes the CR
/// to the pty, and BINARY-mode clients send it), so a CR followed by
/// any byte other than LF or NUL terminates the line and that next
/// byte starts the following line. A CR at the buffer end decides
/// with the byte that follows: it returns None and the caller keeps
/// or holds as the surrounding paths prescribe.
fn line_terminator_end(i: &[u8]) -> Option<usize> {
    i.iter().enumerate().find_map(|(pos, &b)| match b {
        b'\n' => Some(pos + 1),
        b'\r' => match i.get(pos + 1) {
            Some(&b'\n') | Some(&b'\x00') => Some(pos + 2),
            Some(_) => Some(pos + 1),
            None => None,
        },
        _ => None,
    })
}

/// What decides a data line, in one pass: its terminator end, or the
/// start of a control sequence before `max_line`. The scan stops at
/// the first of the two, so a chunk of short pieces stays linear.
fn scan_line(i: &[u8], max_line: usize) -> (Option<usize>, Option<usize>) {
    let mut k = 0;
    while k < i.len() {
        match i[k] {
            b'\xff' if k < max_line => {
                if i.get(k + 1) != Some(&b'\xff') {
                    return (None, Some(k));
                }
                // the escaped data byte 255: it stays in the line
                k += 2;
                continue;
            }
            b'\n' | b'\r' => return (line_terminator_end(&i[k..]).map(|e| k + e), None),
            _ => {}
        }
        k += 1;
    }
    (None, None)
}

/// The end (exclusive) of an IAC SE, past doubled IAC escapes, or
/// None when the buffer holds no terminator. The second value says
/// the buffer ends with an IAC whose command byte has not arrived:
/// the caller keeps that flag and hands it back on the next call,
/// so a terminator split across segments is still seen.
fn find_se_end(i: &[u8], prev_iac: bool) -> (Option<usize>, bool) {
    if i.is_empty() {
        // nothing arrived yet: the pending IAC is still pending
        return (None, prev_iac);
    }
    let mut pos = 0;
    if prev_iac {
        match i.first() {
            // the pending IAC plus this SE completes the suboption
            Some(&0xf0) => return (Some(1), false),
            // IAC IAC: an escaped data byte, scanned from the next
            Some(&0xff) => pos = 1,
            // IAC and some other command: payload either way
            _ => {}
        }
    }
    while pos < i.len() {
        if i[pos] != 0xff {
            pos += 1;
            continue;
        }
        if pos + 1 >= i.len() {
            return (None, true);
        }
        if i[pos + 1] == 0xf0 {
            return (Some(pos + 2), false);
        }
        pos += 2;
    }
    (None, false)
}

/// Discard mode: consume the rest of a capped suboption. The server
/// is inside the suboption until its IAC SE (RFC 855), so the discard
/// ends there and nowhere else: no buffer is held, each byte is
/// scanned once, and the close point is a position in the stream, the
/// same in every segmentation. The pending-IAC flag carries a split
/// terminator across calls.
fn scan_discard(i: &[u8], prev_iac: bool) -> (&[u8], TelnetMessageType<'_>) {
    let (se, pending) = find_se_end(i, prev_iac);
    match se {
        Some(end) => (&i[end..], TelnetMessageType::SubDiscard(false, false)),
        None => (&i[i.len()..], TelnetMessageType::SubDiscard(true, pending)),
    }
}

pub fn parse_message(
    i: &[u8], max_line: usize, tail_discard: bool, tail_prev_cr: bool, sb_discard: bool,
    sb_prev_iac: bool,
) -> IResult<&[u8], TelnetMessageType<'_>> {
    if sb_discard {
        // the rest of a capped suboption: the IAC SE is the only
        // end, this call extends the scan
        let (rem, m) = scan_discard(i, sb_prev_iac);
        return Ok((rem, m));
    }
    let (i, v) = peek(le_u8).parse(i)?;
    if tail_discard {
        // the tail of an over-long line is dropped as it arrives, up
        // to its line end, byte by byte, ctl or not
        if tail_prev_cr {
            if i.first() == Some(&b'\x00') || i.first() == Some(&b'\n') {
                // the NUL (or LF) of a terminator split across the
                // chunks: consumed, the line is over
                return Ok((&i[1..], TelnetMessageType::TailDiscard(false)));
            }
            // a bare CR ended the over-long line at the previous
            // chunk's last byte: this byte already starts the next
            // line, the tail is done and nothing is consumed here
            return Ok((i, TelnetMessageType::TailDiscard(false)));
        }
        return match line_terminator_end(i) {
            Some(end) => Ok((&i[end..], TelnetMessageType::TailDiscard(false))),
            None => Ok((&i[i.len()..], TelnetMessageType::TailDiscard(true))),
        };
    }
    if v == b'\xff' {
        match parse_ctl_message(i) {
            Ok((rem, c)) => {
                // a suboption whose span passes the cap runs the
                // same stream-position decision as a split
                // delivery: the outcome must not depend on how the
                // bytes were segmented
                if i.len() > 2 && i[1] == 250 && i.len() - rem.len() > TELNET_SB_MAX + 2 {
                    let (rem, m) = scan_discard(i, false);
                    return Ok((rem, m));
                }
                Ok((rem, TelnetMessageType::Control(c)))
            }
            Err(nom8::Err::Incomplete(_))
                if i.len() > 2 && i[1] == 250 && i.len() - 2 >= TELNET_SB_MAX =>
            {
                // stop buffering: the discard runs from here, it
                // ends at the first stream event that closes it
                let (rem, m) = scan_discard(i, false);
                Ok((rem, m))
            }
            Err(e) => Err(e),
        }
    } else {
        // a control sequence is not line data: an IAC that is not an
        // escape ends the line region here, the line continues after
        // the control message
        let (term, ctl) = scan_line(i, max_line);
        if let Some(p) = ctl.filter(|p| *p > 0) {
            return Ok((&i[p..], TelnetMessageType::PartialData(&i[..p])));
        }
        // the terminator is consumed
        match term {
            Some(end) => {
                let line_end = if end >= 2 && i[end - 2] == b'\r' {
                    end - 2
                } else {
                    end - 1
                };
                if line_end > max_line {
                    // the line is long and ends in this buffer:
                    // clip it, its terminator is consumed: no tail is open
                    Ok((
                        &i[end..],
                        TelnetMessageType::TruncatedData(&i[..max_line], false),
                    ))
                } else {
                    Ok((&i[end..], TelnetMessageType::Data(&i[..line_end])))
                }
            }
            None => {
                if i.last() == Some(&b'\r') && i.len() - 1 <= max_line {
                    // the buffer ends on a CR within the cap: the
                    // line is over, the CR was Enter; a LF or NUL
                    // that arrives next is the tail of this same
                    // terminator and is swallowed by the caller
                    return Ok((
                        &i[i.len()..],
                        TelnetMessageType::TrailingCr(&i[..i.len() - 1]),
                    ));
                }
                if i.len() > max_line {
                    if i[max_line] == b'\r' {
                        // a full line terminated at the cap, by the
                        // CR itself whatever follows
                        return Ok((&i[max_line + 1..], TelnetMessageType::Data(&i[..max_line])));
                    }
                    // a data byte past the cap: the line is clipped
                    // here, the tail is discarded as it arrives, up
                    // to the next line end
                    Ok((
                        &i[i.len()..],
                        TelnetMessageType::TruncatedData(&i[..max_line], true),
                    ))
                } else {
                    // not settled yet, prompt shapes included: a
                    // line end, the client answer or EOF decides,
                    // so segmentation cannot change the outcome
                    Err(nom8::Err::Incomplete(nom8::Needed::new(1)))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_data_line_ends() {
        // line ends: LF, CR NUL, CR LF and a bare CR all end a data
        // line, the terminator is consumed; whatever follows a bare
        // CR starts the next line (servers run the CR as Enter)
        let cases: [(&[u8], &[u8], usize); 6] = [
            (b"abc\r\x00", b"abc", 0),
            (b"abc\r\n", b"abc", 0),
            (b"abc\n", b"abc", 0),
            (b"abc\rd\r\n", b"abc", 3),
            (b"abc\r\x00def\r\n", b"abc", 5),
            (b"\r\n", b"", 0),
        ];
        for (data, line, expect) in cases {
            let (rem, msg) = parse_message(data, 4096, false, false, false, false).unwrap();
            match msg {
                TelnetMessageType::Data(l) => assert_eq!(l, line),
                _ => panic!("expected a data line"),
            }
            assert_eq!(rem.len(), expect, "unexpected remainder");
        }
        // a trailing bare CR: BINARY-mode clients send Enter as a
        // lone CR, so the line is complete now; the caller swallows
        // a LF or NUL that starts the next call
        let (rem, msg) = parse_message(b"abc\r", 4096, false, false, false, false).unwrap();
        assert!(rem.is_empty());
        assert_eq!(msg, TelnetMessageType::TrailingCr(b"abc".as_slice()));
        // no line end at all: not a data line
        match parse_message(b"abc", 4096, false, false, false, false) {
            Err(nom8::Err::Incomplete(_)) => {}
            _ => panic!("expected incomplete for a line without an end"),
        }
    }

    #[test]
    fn test_message_max_line() {
        // a complete line over the limit is clipped; the line end
        // terminates it and nothing carries over
        let mut over = b"A".repeat(4100);
        over.push(b'\n');
        let (rem, msg) = parse_message(&over, 4096, false, false, false, false).unwrap();
        assert!(rem.is_empty());
        let clipped = b"A".repeat(4096);
        assert_eq!(
            msg,
            TelnetMessageType::TruncatedData(clipped.as_slice(), false)
        );

        // a line at exactly the limit is not truncated
        let mut at = b"A".repeat(4096);
        at.push(b'\n');
        let (rem, msg) = parse_message(&at, 4096, false, false, false, false).unwrap();
        assert!(rem.is_empty());
        let full = b"A".repeat(4096);
        assert_eq!(msg, TelnetMessageType::Data(full.as_slice()));

        // no line end at the limit: held. What follows the limit
        // decides whether the line ends there or runs past it
        let open = b"A".repeat(4096);
        assert!(matches!(
            parse_message(open.as_slice(), 4096, false, false, false, false),
            Err(nom8::Err::Incomplete(_))
        ));

        // the terminator can arrive as a lone CR at the limit: the
        // line is complete, a following LF or NUL is swallowed by
        // the caller
        let mut at_cr = b"A".repeat(4096);
        at_cr.push(b'\r');
        assert_eq!(
            parse_message(at_cr.as_slice(), 4096, false, false, false, false)
                .unwrap()
                .1,
            TelnetMessageType::TrailingCr(full.as_slice())
        );

        // CR LF or CR NUL after a full-length line end it at the
        // limit, untruncated
        let mut at_crlf = b"A".repeat(4096);
        at_crlf.extend_from_slice(b"\r\n");
        let (rem, msg) =
            parse_message(at_crlf.as_slice(), 4096, false, false, false, false).unwrap();
        assert!(rem.is_empty());
        assert_eq!(msg, TelnetMessageType::Data(b"A".repeat(4096).as_slice()));

        let mut at_crnul = b"A".repeat(4096);
        at_crnul.extend_from_slice(b"\r\x00");
        let (rem, msg) =
            parse_message(at_crnul.as_slice(), 4096, false, false, false, false).unwrap();
        assert!(rem.is_empty());
        assert_eq!(msg, TelnetMessageType::Data(b"A".repeat(4096).as_slice()));

        // a bare CR right after a full-length line ends it: the CR
        // is Enter, so this is a complete line and A starts the next
        let mut over_cr = b"A".repeat(4096);
        over_cr.extend_from_slice(b"\rA");
        let (rem, msg) =
            parse_message(over_cr.as_slice(), 4096, false, false, false, false).unwrap();
        assert_eq!(rem, b"A");
        assert_eq!(msg, TelnetMessageType::Data(b"A".repeat(4096).as_slice()));
        // a data byte past the limit clips: with a line end in this
        // buffer the line is simply long and nothing carries over
        let mut over = b"A".repeat(4096);
        over.extend_from_slice(b"AB\r\n");
        let (rem, msg) = parse_message(over.as_slice(), 4096, false, false, false, false).unwrap();
        assert!(rem.is_empty());
        assert_eq!(
            msg,
            TelnetMessageType::TruncatedData(b"A".repeat(4096).as_slice(), false)
        );
        // and a line with no end anywhere in the buffer clips open:
        // the tail is discarded as it arrives
        let open_over = b"A".repeat(4596);
        let (rem, msg) =
            parse_message(open_over.as_slice(), 4096, false, false, false, false).unwrap();
        assert!(rem.is_empty());
        assert_eq!(
            msg,
            TelnetMessageType::TruncatedData(b"A".repeat(4096).as_slice(), true)
        );

        // the tail is consumed as it arrives: nothing is held, each
        // byte is scanned once
        let tail = b"A".repeat(100);
        let (rem, msg) = parse_message(tail.as_slice(), 4096, true, false, false, false).unwrap();
        assert!(rem.is_empty());
        assert_eq!(msg, TelnetMessageType::TailDiscard(true));

        // the tail discard runs to the line end, ctl or not
        let (rem, msg) =
            parse_message(b"\xff\xf1tail\r\nrest", 4096, true, false, false, false).unwrap();
        assert_eq!(rem, b"rest");
        assert_eq!(msg, TelnetMessageType::TailDiscard(false));

        // a CR NUL terminator split across calls: the CR alone
        // already ends the line (servers run it as Enter), the NUL
        // arriving next is swallowed by the caller's flag; either
        // way the line is complete, never held
        let mut split = b"A".repeat(4095);
        split.push(b'\r');
        let (rem, msg) = parse_message(split.as_slice(), 4096, false, false, false, false).unwrap();
        assert!(rem.is_empty());
        assert_eq!(
            msg,
            TelnetMessageType::TrailingCr(b"A".repeat(4095).as_slice())
        );
        let mut whole = split.clone();
        whole.push(b'\x00');
        let (rem, msg) = parse_message(whole.as_slice(), 4096, false, false, false, false).unwrap();
        assert!(rem.is_empty());
        assert_eq!(msg, TelnetMessageType::Data(b"A".repeat(4095).as_slice()));

        // a tail chunk ending in a bare CR: the NUL alone ends the tail
        let (rem, msg) = parse_message(b"xy\r", 4096, true, false, false, false).unwrap();
        assert!(rem.is_empty());
        assert_eq!(msg, TelnetMessageType::TailDiscard(true));
        let (rem, msg) = parse_message(b"\x00rest", 4096, true, true, false, false).unwrap();
        assert_eq!(rem, b"rest");
        assert_eq!(msg, TelnetMessageType::TailDiscard(false));
        // a tail that ended on a bare CR: the next chunk already
        // holds the following line, the tail is over and the byte
        // is not consumed by the discard
        let (rem, msg) = parse_message(b"abc", 4096, true, true, false, false).unwrap();
        assert_eq!(rem, b"abc");
        assert_eq!(msg, TelnetMessageType::TailDiscard(false));
    }

    #[test]
    fn test_iac_pieces_before_a_late_line_end_stay_linear() {
        // control sequences and no line end for hundreds of kilobytes:
        // the scan must stop at the next control, not at the end of
        // the buffer, so a whole delivery stays linear in time
        let mut buf: Vec<u8> = Vec::new();
        for _ in 0..100_000 {
            buf.extend_from_slice(&[b'a', 0xff, 0xf1]); // "a" IAC NOP
        }
        let t0 = std::time::Instant::now();
        let mut rem = buf.as_slice();
        while let Ok((r, msg)) = parse_message(rem, 4096, false, false, false, false) {
            if matches!(
                msg,
                TelnetMessageType::Data(_) | TelnetMessageType::PartialData(_)
            ) {
                // no line end: the data message runs to the clip cap
            }
            if r.len() == rem.len() {
                break;
            }
            rem = r;
        }
        // quadratic would need minutes at this size; allow generously
        assert!(t0.elapsed().as_secs() < 10, "parse scaled badly");
    }

    #[test]

    fn test_many_lines_stay_linear() {
        // a chunk of one-byte lines must parse in linear time: no
        // per-line scan may run past the line's own terminator,
        // whatever the chunk behind it holds
        let nl = vec![b'\n'; 65536];
        let mut pos = 0usize;
        let mut n = 0usize;
        while pos < nl.len() {
            parse_message(&nl[pos..], 4096, false, false, false, false).unwrap();
            pos += 1;
            n += 1;
        }
        assert_eq!(n, 65536);
        // CR x pairs: every CR ends its line, so no line is ever
        // unterminated and no scan runs long
        let mut buf = Vec::new();
        for k in 0..32768 {
            buf.extend_from_slice(if k % 2 == 0 { b"\r" } else { b"\n" });
        }
        let mut pos = 0usize;
        while pos < buf.len() {
            let (rem, _) = parse_message(&buf[pos..], 4096, false, false, false, false).unwrap();
            assert!(rem.len() < buf.len() - pos);
            pos = buf.len() - rem.len();
        }
    }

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
        let (rem, msg) =
            parse_message(b"victor\nand more", 4096, false, false, false, false).unwrap();
        assert_eq!(rem, b"and more");
        assert_eq!(msg, TelnetMessageType::Data(b"victor"));
    }

    #[test]
    fn test_message_ctl_splits_line() {
        // RFC 854: a single IAC inside a line is negotiation, not
        // data: the line bytes up to it are a partial line, the
        // control message follows as the next message
        let (rem, msg) =
            parse_message(b"Passwort: \xff\xfb\x01", 4096, false, false, false, false).unwrap();
        assert_eq!(msg, TelnetMessageType::PartialData(b"Passwort: "));
        assert_eq!(rem, b"\xff\xfb\x01");
        let (rem, msg) = parse_message(rem, 4096, false, false, false, false).unwrap();
        assert!(matches!(msg, TelnetMessageType::Control(_)));
        assert!(rem.is_empty());

        // a doubled IAC is the data byte 255: it stays in the line,
        // un-decoded here, the record decodes it
        let (rem, msg) =
            parse_message(b"AB\xff\xffCD\r\n", 4096, false, false, false, false).unwrap();
        assert_eq!(msg, TelnetMessageType::Data(b"AB\xff\xffCD"));
        assert!(rem.is_empty());

        // a line end before the control: the line is complete and
        // the control follows it as its own message
        let (rem, msg) =
            parse_message(b"AB\r\n\xff\xfb\x01", 4096, false, false, false, false).unwrap();
        assert_eq!(msg, TelnetMessageType::Data(b"AB"));
        let (_, msg) = parse_message(rem, 4096, false, false, false, false).unwrap();
        assert!(matches!(msg, TelnetMessageType::Control(_)));

        // a trailing lone IAC: partial line bytes and an incomplete
        // control, decided together when the command byte arrives
        let (rem, msg) = parse_message(b"AB\xff", 4096, false, false, false, false).unwrap();
        assert_eq!(msg, TelnetMessageType::PartialData(b"AB"));
        assert_eq!(rem, b"\xff");
        match parse_message(rem, 4096, false, false, false, false) {
            Err(nom8::Err::Incomplete(_)) => {}
            _ => panic!("expected incomplete for a split IAC"),
        }
    }

    #[test]
    fn test_message_data_incomplete() {
        assert!(matches!(
            parse_message(b"victo", 4096, false, false, false, false),
            Err(nom8::Err::Incomplete(_))
        ));
    }

    #[test]
    fn test_message_pending_prompt() {
        // a prompt without a line end is not a message yet: it is
        // held, and the line end, a client answer or the end of the
        // stream decides it, so the segmentation cannot change the
        // outcome
        assert!(matches!(
            parse_message(b"login: ", 4096, false, false, false, false),
            Err(nom8::Err::Incomplete(_))
        ));
        assert!(matches!(
            parse_message(b"Password: x", 4096, false, false, false, false),
            Err(nom8::Err::Incomplete(_))
        ));
        // blanks that pad a prompt are not part of the line: the
        // blank trailing a prompt split at its colon arrives as the
        // next segment, and the settle still recognizes the prompt
        assert!(matches!(
            parse_message(b" Password: ", 4096, false, false, false, false),
            Err(nom8::Err::Incomplete(_))
        ));
        assert_eq!(
            parse_prompt(b" Password: ", true),
            Some((&b"Password: "[..], 11))
        );
    }

    #[test]
    fn test_message_prompt_split_at_colon() {
        // the colon-only match waits for the byte that tells a prompt
        // from a word: a segment boundary tells nothing, so how the
        // segments fall cannot decide whether a prompt is recognised
        assert!(matches!(
            parse_message(b"login:", 4096, false, false, false, false),
            Err(nom8::Err::Incomplete(_))
        ));
        // undecided as a word, held until the line end decides
        assert!(matches!(
            parse_message(b"login:admin", 4096, false, false, false, false),
            Err(nom8::Err::Incomplete(_))
        ));
        // at the end of the stream the deciding byte never arrives
        assert_eq!(parse_prompt(b"login:", true), Some((&b"login:"[..], 6)));
        assert_eq!(parse_prompt(b"login:", false), None);
        assert_eq!(parse_prompt(b" login: ", true), Some((&b"login: "[..], 8)));
        assert_eq!(parse_prompt(b"loginfoo", true), None);
    }

    #[test]
    fn test_message_mixed() {
        let input = b"\xff\xfb\x01\xff\xfa\x18\x01\xff\xf0user\n";
        let (rem, m1) = parse_message(input, 4096, false, false, false, false).unwrap();
        assert_eq!(m1, TelnetMessageType::Control(b"\xff\xfb\x01"));
        let (rem, m2) = parse_message(rem, 4096, false, false, false, false).unwrap();
        assert_eq!(m2, TelnetMessageType::Control(b"\xff\xfa\x18\x01\xff\xf0"));
        let (rem, m3) = parse_message(rem, 4096, false, false, false, false).unwrap();
        assert!(rem.is_empty());
        assert_eq!(m3, TelnetMessageType::Data(b"user"));
    }

    #[test]
    fn test_ctl_suboption_capped() {
        // an SB with no IAC SE past the cap is not held: it is
        // discarded as it arrives, scanned once per byte
        let mut msg = b"\xff\xfa".to_vec();
        msg.extend_from_slice(&[b'A'; TELNET_SB_MAX]);
        let (rem, m) = parse_message(&msg, 4096, false, false, false, false).unwrap();
        assert!(rem.is_empty());
        assert_eq!(m, TelnetMessageType::SubDiscard(true, false));
        // the discard continues over the next segments without
        // holding anything: the suboption is still open
        let tail = vec![b'B'; 2000];
        let (rem, m) = parse_message(&tail, 4096, false, false, true, false).unwrap();
        assert!(rem.is_empty());
        assert_eq!(m, TelnetMessageType::SubDiscard(true, false));
        // the IAC SE ends the discard, the data after it parses
        let (rem, m) =
            parse_message(b"junk\xff\xf0user\n", 4096, false, false, true, false).unwrap();
        assert_eq!(m, TelnetMessageType::SubDiscard(false, false));
        assert_eq!(rem, b"user\n");
        // an escaped IAC inside the discarded data is not the SE, and
        // a trailing lone IAC decides with the next segment
        let (rem, m) =
            parse_message(b"\xff\xff\xf0data\xff", 4096, false, false, true, false).unwrap();
        assert!(rem.is_empty());
        assert_eq!(m, TelnetMessageType::SubDiscard(true, true));
        // the same, with the SE itself split across the segment cut:
        // the pending IAC is carried into the next call and the
        // discard closes, it does not swallow what follows
        let (rem, m) = parse_message(b"junk\xff", 4096, false, false, true, false).unwrap();
        assert!(rem.is_empty());
        assert_eq!(m, TelnetMessageType::SubDiscard(true, true));
        let (rem, m) = parse_message(b"\xf0user\n", 4096, false, false, true, true).unwrap();
        assert_eq!(m, TelnetMessageType::SubDiscard(false, false));
        assert_eq!(rem, b"user\n");
        // the close of the discard is a stream position: line ends
        // inside the payload do not end it. The server is still in
        // the suboption at those bytes and runs no commands there,
        // so the parser logs none either - the same in every
        // delivery, and with no bytes held
        let mut big: Vec<u8> = vec![0xff, 0xfa, 0x18, 0x00];
        big.extend_from_slice(&[b'Q'; 1100]);
        for n in 0..600 {
            big.extend_from_slice(format!("echo bulk{n}\r\n").as_bytes());
        }
        big.extend_from_slice(&[0xff, 0xf0]);
        big.extend_from_slice(b"cat /etc/shadow\r\n");
        // one call: the SE closes it wherever it lies, and what
        // sits behind it parses
        let (rem, m) = parse_message(&big, 4096, false, false, false, false).unwrap();
        assert_eq!(m, TelnetMessageType::SubDiscard(false, false));
        assert_eq!(rem, b"cat /etc/shadow\r\n");
        // the same bytes delivered in pieces: the discard stays
        // open across every call that holds no SE and closes at
        // the same offset, whatever the piece size
        for step_i in [2000usize, 1, 137] {
            let mut anchor = 0;
            let mut end = 0;
            let mut disc = false;
            let mut pend = false;
            let mut m = TelnetMessageType::Control(&[][..]);
            loop {
                end = (end + step_i).min(big.len());
                match parse_message(&big[anchor..end], 4096, false, false, disc, pend) {
                    Ok((rem_x, mx)) => {
                        anchor = end - rem_x.len();
                        disc = matches!(mx, TelnetMessageType::SubDiscard(true, _));
                        pend = matches!(mx, TelnetMessageType::SubDiscard(true, true));
                        let closed = matches!(mx, TelnetMessageType::SubDiscard(false, _));
                        m = mx;
                        if closed {
                            break;
                        }
                    }
                    Err(nom8::Err::Incomplete(_)) if end == big.len() => break,
                    Err(nom8::Err::Incomplete(_)) => {}
                    Err(_) => break,
                }
                if end == big.len() {
                    break;
                }
            }
            assert_eq!(m, TelnetMessageType::SubDiscard(false, false));
        }
        // a suboption that never closes consumes what follows as
        // payload: nothing is logged and nothing is held; behind a
        // later IAC SE the stream is clean again
        let mut sb2: Vec<u8> = vec![0xff, 0xfa, 0x18, 0x00];
        sb2.extend_from_slice(&[b'Z'; 5000]);
        sb2.extend_from_slice(b"no line ends here at all");
        let (rem, m) = parse_message(&sb2, 4096, false, false, false, false).unwrap();
        assert!(rem.is_empty());
        assert_eq!(m, TelnetMessageType::SubDiscard(true, false));
        // a late IAC SE still closes it at its position in the stream
        let (rem, m) = parse_message(b"\xff\xf0ok\r\n", 4096, false, false, true, false).unwrap();
        assert_eq!(m, TelnetMessageType::SubDiscard(false, false));
        assert_eq!(rem, b"ok\r\n");
        // the SE split across the call boundary carries its pending
        // IAC across and closes at the identical position
        let mut sb3: Vec<u8> = vec![0xff, 0xfa, 0x18, 0x00];
        sb3.extend_from_slice(&[b'Q'; 4100]);
        sb3.extend_from_slice(b"\r\n");
        sb3.extend_from_slice(&[b'Q'; 5000]);
        sb3.extend_from_slice(&[0xff, 0xf0]);
        sb3.extend_from_slice(b"cat /etc/shadow\r\n");
        let (rem, m) = parse_message(&sb3, 4096, false, false, false, false).unwrap();
        assert_eq!(m, TelnetMessageType::SubDiscard(false, false));
        assert_eq!(rem, b"cat /etc/shadow\r\n");
        let (rem_x, m_x) = parse_message(&sb3[..4096], 4096, false, false, false, false).unwrap();
        assert!(rem_x.is_empty());
        assert_eq!(m_x, TelnetMessageType::SubDiscard(true, false));
        let (rem_y, m_y) = parse_message(&sb3[4096..], 4096, false, false, true, false).unwrap();
        assert_eq!(m_y, TelnetMessageType::SubDiscard(false, false));
        assert_eq!(rem_y, b"cat /etc/shadow\r\n");
        // the IAC of a split SE as the last delivered byte: the
        // pending flag carries it and the SE closes the discard
        let mut sb4: Vec<u8> = vec![0xff, 0xfa, 0x18, 0x00];
        sb4.extend_from_slice(&[b'W'; 4091]);
        sb4.extend_from_slice(&[0xff]);
        sb4.extend_from_slice(&[0xf0]);
        sb4.extend_from_slice(b"ls\r\n");
        let (rem_p, m_p) = parse_message(&sb4[..4096], 4096, false, false, false, false).unwrap();
        assert!(rem_p.is_empty());
        assert_eq!(m_p, TelnetMessageType::SubDiscard(true, true));
        let (rem_q, m_q) = parse_message(&sb4[4096..], 4096, false, false, true, true).unwrap();
        assert_eq!(m_q, TelnetMessageType::SubDiscard(false, false));
        assert_eq!(rem_q, b"ls\r\n");
        // below the cap the SB is still held (legit split suboptions)
        let small = b"\xff\xfa\x18\x01".to_vec();
        assert!(matches!(
            parse_message(&small, 4096, false, false, false, false),
            Err(nom8::Err::Incomplete(_))
        ));
    }

    #[test]
    fn test_login_prompt_suffix() {
        // util-linux / BusyBox login: the hostname precedes the prompt
        assert!(is_login_prompt(b"host1 login: "));
        assert!(is_login_prompt(b"host1 login:"));
        assert!(is_login_prompt(b"Debian GNU/Linux 12\r\nhost login: "));
        // a Last login stamp is output, not a prompt
        assert!(!is_login_prompt(b"Last login: Mon Jan 5 09:12"));
        assert!(!is_login_prompt(b"devbox last login:"));
        // glued words are not hostname prompts
        assert!(!is_login_prompt(b"motelogin:"));
        assert!(!is_login_prompt(b"xlogin:"));
        // user:/username: keep the exact shapes only
        assert!(!is_login_prompt(b"ftp user: "));
        // the pending form settles through the same predicate
        assert!(is_login_prompt(b"host1 login: \r"));
    }

    #[test]
    fn test_relogin_prompt_strict() {
        // waiting form: trailing space, column 0
        assert!(is_relogin_prompt(b"login: "));
        assert!(is_relogin_prompt(b"login: \r"));
        assert!(is_relogin_prompt(b"Debian login: "));
        assert!(is_relogin_prompt(b"username: "));
        // `echo login:` printed inside command output
        assert!(!is_relogin_prompt(b"login:"));
        assert!(!is_relogin_prompt(b"login:\r"));
        // indented YAML keys and printed text
        assert!(!is_relogin_prompt(b"  user:"));
        assert!(!is_relogin_prompt(b"  user: "));
        assert!(!is_relogin_prompt(b"Last login: "));
    }

    #[test]
    fn test_password_prompt_loose() {
        assert!(is_password_prompt_loose(b"[sudo] password for user: "));
        assert!(is_password_prompt_loose(b"New password: "));
        assert!(is_password_prompt_loose(b"victor@host's password: "));
        assert!(is_password_prompt_loose(b"Passphrase: "));
        assert!(is_password_prompt_loose(b"Password:"));
        assert!(!is_password_prompt_loose(b"login: "));
        assert!(!is_password_prompt_loose(b"the password file was updated"));
        // the localized shapes: a missed match logs the password in
        // clear, so the stems carry the common languages
        assert!(is_password_prompt_loose(
            "[sudo] Passwort für alice: ".as_bytes()
        ));
        assert!(is_password_prompt_loose(
            "Mot de passe de alice :".as_bytes()
        ));
        assert!(is_password_prompt_loose("contraseña: ".as_bytes()));
        assert!(is_password_prompt_loose("Пароль: ".as_bytes()));
        assert!(is_password_prompt_loose("Password: ".as_bytes()));
        assert!(is_password_prompt_loose("Passcode: ".as_bytes()));
        // the shapes the list claims, one assertion each, from the
        // strings sudo ships in plugins/sudoers/po
        assert!(is_password_prompt_loose("[sudo] alice 的密码：".as_bytes()));
        assert!(is_password_prompt_loose(
            "[sudo] alice のパスワード:".as_bytes()
        ));
        assert!(is_password_prompt_loose("[sudo] alice 암호: ".as_bytes()));
        assert!(is_password_prompt_loose(
            "[sudo] hasło użytkownika alice: ".as_bytes()
        ));
        assert!(is_password_prompt_loose(
            "[sudo] alice lösenord: ".as_bytes()
        ));
        assert!(is_password_prompt_loose(
            "[sudo] heslo pro alice: ".as_bytes()
        ));
        assert!(is_password_prompt_loose(
            "[sudo] salasana alice: ".as_bytes()
        ));
        assert!(is_password_prompt_loose(
            "[sudo] adgangskode for alice: ".as_bytes()
        ));
        assert!(is_password_prompt_loose(
            "[sudo] alice jelszava: ".as_bytes()
        ));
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
