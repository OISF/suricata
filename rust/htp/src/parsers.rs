use crate::{
    bstr::Bstr,
    error::Result,
    log::Logger,
    transaction::{Header, HtpAuthType, HtpProtocol, HtpResponseNumber, Transaction},
    util::{
        ascii_digits, convert_port, hex_digits, take_ascii_whitespace, take_chunked_ctl_chars,
        validate_hostname,
    },
    HtpStatus,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use nom::{
    branch::alt,
    bytes::complete::{is_not, tag, tag_no_case, take_till, take_until, take_while},
    combinator::{map, not, opt, peek},
    multi::many0,
    IResult, Parser as _,
};

/// Parses the content type header, trimming any leading whitespace.
/// Finds the end of the MIME type, using the same approach PHP 5.4.3 uses.
///
/// Returns a tuple of the remaining unparsed header data and the content type
fn content_type() -> impl Fn(&[u8]) -> IResult<&[u8], &[u8]> {
    move |input| {
        map(
            (
                take_ascii_whitespace(),
                take_till(|c| c == b';' || c == b',' || c == b' '),
            ),
            |(_, content_type)| content_type,
        )
        .parse(input)
    }
}

/// Parses the content type header from the given header value, lowercases it, and stores it in the provided ct bstr.
/// Finds the end of the MIME type, using the same approach PHP 5.4.3 uses.
pub(crate) fn parse_content_type(header: &[u8]) -> Result<Bstr> {
    let (_, content_type) = content_type()(header)?;
    let mut ct = Bstr::from(content_type);
    ct.make_ascii_lowercase();
    Ok(ct)
}

/// Parses Content-Length string (positive decimal number). White space is
/// allowed before and after the number.
///
/// Returns content length, or None if input is not valid.
pub(crate) fn parse_content_length(input: &[u8], logger: Option<&mut Logger>) -> Option<u64> {
    let (trailing_data, (leading_data, content_length)) = ascii_digits(input).ok()?;
    if let Some(logger) = logger {
        if !leading_data.is_empty() {
            // Contains invalid characters! But still attempt to process
            htp_warn!(
                logger,
                HtpLogCode::CONTENT_LENGTH_EXTRA_DATA_START,
                "C-L value with extra data in the beginning"
            );
        }

        if !trailing_data.is_empty() {
            // Ok to have junk afterwards
            htp_warn!(
                logger,
                HtpLogCode::CONTENT_LENGTH_EXTRA_DATA_END,
                "C-L value with extra data in the end"
            );
        }
    }
    std::str::from_utf8(content_length)
        .ok()?
        .parse::<u64>()
        .ok()
}

/// Chunk size carries leading zeros.
pub(crate) const CHUNK_ZEROS: u8 = 0x01;
/// Chunk size carries whitespace, beyond the BWS an extension may be preceded by.
pub(crate) const CHUNK_WS: u8 = 0x02;
/// A chunk line ends with a bare LF.
pub(crate) const CHUNK_LF: u8 = 0x04;
/// Chunk data is not followed by CRLF.
pub(crate) const CHUNK_SEP: u8 = 0x08;
/// Chunk size carries an extension.
pub(crate) const CHUNK_EXT: u8 = 0x10;
/// Data follows the chunk size that is neither BWS nor an extension.
pub(crate) const CHUNK_TRAILING: u8 = 0x20;

/// Chunk-data terminator state across segments: nothing seen yet.
pub(crate) const TERM_NONE: u8 = 0;
/// A lone CR arrived without its LF.
pub(crate) const TERM_CR: u8 = 1;
/// Anything else arrived without an LF.
pub(crate) const TERM_JUNK: u8 = 2;

/// Folds terminator bytes that arrived without their LF into the state.
pub(crate) fn chunk_term_partial(state: u8, data: &[u8]) -> u8 {
    if data.is_empty() {
        state
    } else if state == TERM_NONE && data == b"\r" {
        TERM_CR
    } else {
        TERM_JUNK
    }
}

/// The condition of a chunk-data terminator ending with `line` (up to its LF),
/// given what arrived before it in earlier segments.
pub(crate) fn chunk_term_condition(state: u8, line: &[u8]) -> u8 {
    match state {
        TERM_NONE if line == b"\r\n" => 0,
        TERM_NONE if line == b"\n" => CHUNK_LF,
        TERM_CR if line == b"\n" => 0,
        _ => CHUNK_SEP,
    }
}

/// Whitespace that has no place in chunked framing.
fn is_chunk_ws(c: u8) -> bool {
    matches!(c, 0x09 | 0x0b | 0x0c | 0x20)
}

/// Parses a chunk size line, which runs up to and including its line ending.
/// White space is tolerated around the number.
///
/// Returns the size (None when absent or out of range) and the conditions which
/// a front end and a back end can read differently.
pub(crate) fn parse_chunked_length(input: &[u8]) -> Result<(Option<u64>, u8)> {
    let mut conditions = 0u8;
    if input.ends_with(b"\n") && !input.ends_with(b"\r\n") {
        conditions |= CHUNK_LF;
    }
    let field_end = match input.iter().position(|&c| c == b';') {
        Some(i) => input[..i]
            .iter()
            .rposition(|&c| !is_chunk_ws(c))
            .map_or(0, |j| j + 1),
        None => input.len(),
    };
    if input[..field_end].iter().any(|&c| is_chunk_ws(c)) {
        conditions |= CHUNK_WS;
    }

    let (rest, _) = take_chunked_ctl_chars(input)?;
    let (trailing_data, chunked_length) = hex_digits().parse(rest)?;
    if chunked_length.len() > 1 && chunked_length.starts_with(b"0") {
        conditions |= CHUNK_ZEROS;
    }
    let after_digits = match trailing_data.iter().position(|&c| c == b';') {
        Some(i) => {
            conditions |= CHUNK_EXT;
            &trailing_data[..i]
        }
        None => trailing_data,
    };
    let after_digits = match after_digits {
        [rest @ .., b'\r', b'\n'] => rest,
        [rest @ .., b'\n'] => rest,
        rest => rest,
    };
    // A CR at the very end may be a terminator whose LF has not arrived yet.
    let cr_pending = trailing_data.ends_with(b"\r");
    if !after_digits
        .iter()
        .all(|&c| is_chunk_ws(c) || (cr_pending && c == b'\r'))
    {
        conditions |= CHUNK_TRAILING;
    }
    if trailing_data.is_empty() && chunked_length.is_empty() {
        return Ok((None, conditions));
    }
    let chunked_len = u64::from_str_radix(
        std::str::from_utf8(chunked_length).map_err(|_| HtpStatus::ERROR)?,
        16,
    )
    .map_err(|_| HtpStatus::ERROR)?;
    //TODO: remove this limit and update appropriate tests after differential fuzzing
    if chunked_len > i32::MAX as u64 {
        return Ok((None, conditions));
    }
    Ok((Some(chunked_len), conditions))
}

/// Attempts to extract the scheme from a given input URI.
///
/// Returns a tuple of the unconsumed data and the matched scheme.
pub(crate) fn scheme() -> impl Fn(&[u8]) -> IResult<&[u8], &[u8]> {
    move |input| {
        // Scheme test: if it doesn't start with a forward slash character (which it must
        // for the contents to be a path or an authority), then it must be the scheme part
        map(
            (peek(not(tag("/"))), take_until(":"), tag(":")),
            |(_, scheme, _)| scheme,
        )
        .parse(input)
    }
}

/// Helper for parsed credentials (username, Option<password>)
pub(crate) type ParsedCredentials<'a> = (&'a [u8], Option<&'a [u8]>);

/// Attempts to extract the credentials from a given input URI, assuming the scheme has already been extracted.
///
/// Returns a tuple of the remaining unconsumed data and a tuple of the matched username and password.
pub(crate) fn credentials() -> impl Fn(&[u8]) -> IResult<&[u8], ParsedCredentials> {
    move |input| {
        // Authority test: two forward slash characters and it's an authority.
        // One, three or more slash characters, and it's a path.
        // Note: we only attempt to parse authority if we've seen a scheme.
        let (input, (_, _, credentials, _)) =
            (tag("//"), peek(not(tag("/"))), take_until("@"), tag("@")).parse(input)?;
        let (password, username) = opt((take_until(":"), tag(":"))).parse(credentials)?;
        if let Some((username, _)) = username {
            Ok((input, (username, Some(password))))
        } else {
            Ok((input, (credentials, None)))
        }
    }
}

/// Attempts to extract an IPv6 hostname from a given input URI,
/// assuming any scheme, credentials, hostname, port, and path have been already parsed out.
///
/// Returns a tuple of the remaining unconsumed data and the matched ipv6 hostname.
pub(crate) fn ipv6() -> impl Fn(&[u8]) -> IResult<&[u8], &[u8]> {
    move |input| -> IResult<&[u8], &[u8]> {
        let (rest, _) = (tag("["), is_not("/?#]"), opt(tag("]"))).parse(input)?;
        Ok((rest, &input[..input.len() - rest.len()]))
    }
}

/// Attempts to extract the hostname from a given input URI
///
/// Returns a tuple of the remaining unconsumed data and the matched hostname.
pub(crate) fn hostname() -> impl Fn(&[u8]) -> IResult<&[u8], &[u8]> {
    move |input| {
        let (input, mut hostname) = map(
            (
                opt(tag("//")), //If it starts with "//", skip (might have parsed a scheme and no creds)
                peek(not(tag("/"))), //If it starts with '/', this is a path, not a hostname
                many0(tag(" ")),
                alt((ipv6(), is_not("/?#:"))),
            ),
            |(_, _, _, hostname)| hostname,
        )
        .parse(input)?;
        //There may be spaces in the middle of a hostname, so much trim only at the end
        while hostname.ends_with(b" ") {
            hostname = &hostname[..hostname.len() - 1];
        }
        Ok((input, hostname))
    }
}

/// Attempts to extract the port from a given input URI,
/// assuming any scheme, credentials, or hostname have been already parsed out.
///
/// Returns a tuple of the remaining unconsumed data and the matched port.
pub(crate) fn port() -> impl Fn(&[u8]) -> IResult<&[u8], &[u8]> {
    move |input| {
        // Must start with ":" for there to be a port to parse
        let (input, (_, _, port, _)) =
            (tag(":"), many0(tag(" ")), is_not("/?#"), many0(tag(" "))).parse(input)?;
        let (_, port) = is_not(" ")(port)?; //we assume there never will be a space in the middle of a port
        Ok((input, port))
    }
}

/// Attempts to extract the path from a given input URI,
/// assuming any scheme, credentials, hostname, and port have been already parsed out.
///
/// Returns a tuple of the remaining unconsumed data and the matched path.
pub(crate) fn path() -> impl Fn(&[u8]) -> IResult<&[u8], &[u8]> {
    move |input| is_not("#?").parse(input)
}

/// Attempts to extract the query from a given input URI,
/// assuming any scheme, credentials, hostname, port, and path have been already parsed out.
///
/// Returns a tuple of the remaining unconsumed data and the matched query.
pub(crate) fn query() -> impl Fn(&[u8]) -> IResult<&[u8], &[u8]> {
    move |input| {
        // Skip the starting '?'
        map((tag("?"), take_till(|c| c == b'#')), |(_, query)| query).parse(input)
    }
}

/// Attempts to extract the fragment from a given input URI,
/// assuming any other components have been parsed out.
///
/// Returns a tuple of the remaining unconsumed data and the matched fragment.
pub(crate) fn fragment() -> impl Fn(&[u8]) -> IResult<&[u8], &[u8]> {
    move |input| {
        // Skip the starting '#'
        let (input, _) = tag("#").parse(input)?;
        Ok((b"", input))
    }
}

type parsed_port<'a> = Option<(&'a [u8], Option<u16>)>;
type parsed_hostport<'a> = (&'a [u8], parsed_port<'a>, bool);

/// Parses an authority string, which consists of a hostname with an optional port number
///
/// Returns a remaining unparsed data, parsed hostname, parsed port, converted port number,
/// and a flag indicating whether the parsed data is valid.
pub(crate) fn parse_hostport(input: &[u8]) -> IResult<&[u8], parsed_hostport<'_>> {
    let (input, host) = hostname().parse(input)?;
    let mut valid = validate_hostname(host);
    if let Ok((_, p)) = port().parse(input) {
        if let Some(port) = convert_port(p) {
            return Ok((input, (host, Some((p, Some(port))), valid)));
        } else {
            return Ok((input, (host, Some((p, None)), false)));
        }
    } else if !input.is_empty() {
        //Trailing data after the hostname that is invalid e.g. [::1]xxxxx
        valid = false;
    }
    Ok((input, (host, None, valid)))
}

/// Extracts the version protocol from the input slice.
///
/// Returns (any unparsed trailing data, (version_number, flag indicating whether input contains trailing and/or leading whitespace and/or leading zeros))
fn protocol_version(input: &[u8]) -> IResult<&[u8], (&[u8], bool)> {
    map(
        (
            take_ascii_whitespace(),
            tag_no_case("HTTP"),
            take_ascii_whitespace(),
            tag("/"),
            take_while(|c: u8| c.is_ascii_whitespace() || c == b'0'),
            alt((tag(".9"), tag("1.0"), tag("1.1"))),
            take_ascii_whitespace(),
        ),
        |(_, _, leading, _, trailing, version, _)| {
            (version, !leading.is_empty() || !trailing.is_empty())
        },
    )
    .parse(input)
}

/// Determines protocol number from a textual representation (i.e., "HTTP/1.1"). This
/// function tries to be flexible, allowing whitespace before and after the forward slash,
/// as well as allowing leading zeros in the version number. If such leading/trailing
/// characters are discovered, however, a warning will be logged.
///
/// Returns HtpProtocol version or invalid.
pub(crate) fn parse_protocol(input: &[u8], logger: &mut Logger) -> HtpProtocol {
    if let Ok((remaining, (version, contains_trailing))) = protocol_version(input) {
        if !remaining.is_empty() {
            return HtpProtocol::Invalid;
        }
        if contains_trailing {
            htp_warn!(
                    logger,
                    HtpLogCode::PROTOCOL_CONTAINS_EXTRA_DATA,
                    "HtpProtocol version contains leading and/or trailing whitespace and/or leading zeros"
                );
        }
        match version {
            b".9" => HtpProtocol::V0_9,
            b"1.0" => HtpProtocol::V1_0,
            b"1.1" => HtpProtocol::V1_1,
            _ => HtpProtocol::Invalid,
        }
    } else {
        HtpProtocol::Invalid
    }
}

/// Determines the numerical value of a response status given as a string.
pub(crate) fn parse_status(status: &[u8]) -> HtpResponseNumber {
    if let Ok((trailing_data, (leading_data, status_code))) = ascii_digits(status) {
        if !trailing_data.is_empty() || !leading_data.is_empty() {
            //There are invalid characters in the status code
            return HtpResponseNumber::Invalid;
        }
        if let Ok(status_code) = std::str::from_utf8(status_code) {
            if let Ok(status_code) = status_code.parse::<u16>() {
                if (100..=999).contains(&status_code) {
                    return HtpResponseNumber::Valid(status_code);
                }
            }
        }
    }
    HtpResponseNumber::Invalid
}

/// Parses Digest Authorization request header.
fn parse_authorization_digest(auth_header_value: &[u8]) -> IResult<&[u8], Vec<u8>> {
    // Extract the username
    let (mut remaining_input, _) = (
        take_until("username="),
        tag("username="),
        take_ascii_whitespace(), // allow lws
        tag("\""),               // First character after LWS must be a double quote
    )
        .parse(auth_header_value)?;
    let mut result = Vec::new();
    // Unescape any escaped double quotes and find the closing quote
    loop {
        let (remaining, (auth_header, _)) = (take_until("\""), tag("\"")).parse(remaining_input)?;
        remaining_input = remaining;
        result.extend_from_slice(auth_header);
        if result.last() == Some(&(b'\\')) {
            // Remove the escape and push back the double quote
            result.pop();
            result.push(b'\"');
        } else {
            // We found the closing double quote!
            break;
        }
    }
    Ok((remaining_input, result))
}

/// Parses Basic Authorization request header.
fn parse_authorization_basic(request_tx: &mut Transaction, auth_header: &Header) -> Result<()> {
    // Skip 'Basic<lws>'
    let (remaining_input, _) = (tag_no_case("basic"), take_ascii_whitespace())
        .parse(auth_header.value.as_slice())
        .map_err(|_| HtpStatus::DECLINED)?;
    // Decode base64-encoded data
    let decoded = STANDARD
        .decode(remaining_input)
        .map_err(|_| HtpStatus::DECLINED)?;
    #[allow(clippy::type_complexity)]
    let result: nom::IResult<&[u8], (&[u8], &[u8]), nom::error::Error<&[u8]>> =
        (take_until(":"), tag(":")).parse(decoded.as_slice());
    let (remaining, (username, _)) = result.map_err(|_| HtpStatus::DECLINED)?;
    let password = remaining;
    request_tx.request_auth_username = Some(Bstr::from(username));
    request_tx.request_auth_password = Some(Bstr::from(password));
    Ok(())
}

/// Parses Authorization request header.
pub(crate) fn parse_authorization(request_tx: &mut Transaction) -> Result<()> {
    let auth_header = if let Some(auth_header) = request_tx
        .request_headers
        .get_nocase_nozero("authorization")
    {
        auth_header.clone()
    } else {
        request_tx.request_auth_type = HtpAuthType::NONE;
        return Ok(());
    };
    // TODO Need a flag to raise when failing to parse authentication headers.
    if auth_header.value.starts_with_nocase("basic") {
        // Basic authentication
        request_tx.request_auth_type = HtpAuthType::BASIC;
        return parse_authorization_basic(request_tx, &auth_header);
    } else if auth_header.value.starts_with_nocase("digest") {
        // Digest authentication
        request_tx.request_auth_type = HtpAuthType::DIGEST;
        let (_, auth_username) = parse_authorization_digest(auth_header.value.as_slice())
            .map_err(|_| HtpStatus::DECLINED)?;
        if let Some(username) = &mut request_tx.request_auth_username {
            username.clear();
            username.add(auth_username);
        } else {
            request_tx.request_auth_username = Some(Bstr::from(auth_username));
        }
    } else if auth_header.value.starts_with_nocase("bearer") {
        request_tx.request_auth_type = HtpAuthType::BEARER;
        let (token, _) = (
            tag_no_case("bearer"),
            take_ascii_whitespace(), // allow lws
        )
            .parse(auth_header.value.as_slice())
            .map_err(|_| HtpStatus::DECLINED)?;
        request_tx.request_auth_token = Some(Bstr::from(token));
    } else {
        // Unrecognized authentication method
        request_tx.request_auth_type = HtpAuthType::UNRECOGNIZED
    }
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case("   username=   \"ivan\\\"r\\\"\"", "ivan\"r\"", "")]
    #[case("username=\"ivan\\\"r\\\"\"", "ivan\"r\"", "")]
    #[case("username=\"ivan\\\"r\\\"\"   ", "ivan\"r\"", "   ")]
    #[case("username=\"ivanr\"   ", "ivanr", "   ")]
    #[case("username=   \"ivanr\"   ", "ivanr", "   ")]
    #[should_panic]
    #[case("username=ivanr\"   ", "", "")]
    #[should_panic]
    #[case("username=\"ivanr   ", "", "")]
    fn test_parse_authorization_digest(
        #[case] input: &str, #[case] username: &str, #[case] remaining: &str,
    ) {
        assert_eq!(
            parse_authorization_digest(input.as_bytes()).unwrap(),
            (remaining.as_bytes(), username.as_bytes().to_vec())
        );
    }

    #[rstest]
    #[case("   200    ", HtpResponseNumber::Valid(200))]
    #[case("  \t 404    ", HtpResponseNumber::Valid(404))]
    #[case("123", HtpResponseNumber::Valid(123))]
    #[case("99", HtpResponseNumber::Invalid)]
    #[case("1000", HtpResponseNumber::Invalid)]
    #[case("200 OK", HtpResponseNumber::Invalid)]
    #[case("NOT 200", HtpResponseNumber::Invalid)]
    fn test_parse_status(#[case] input: &str, #[case] expected: HtpResponseNumber) {
        assert_eq!(parse_status(&Bstr::from(input)), expected);
    }

    #[rstest]
    #[case(
        "http://user:pass@www.example.com:1234/path1/path2?a=b&c=d#frag",
        "http",
        "//user:pass@www.example.com:1234/path1/path2?a=b&c=d#frag"
    )]
    #[should_panic]
    #[case(
        "/http://user:pass@www.example.com:1234/path1/path2?a=b&c=d#frag",
        "",
        ""
    )]
    fn test_scheme(#[case] input: &str, #[case] s: &str, #[case] remaining: &str) {
        assert_eq!(
            scheme()(input.as_bytes()).unwrap(),
            (remaining.as_bytes(), s.as_bytes())
        );
    }

    #[rstest]
    #[case(
        "//user:pass@www.example.com:1234/path1/path2?a=b&c=d#frag",
        "user",
        Some("pass"),
        "www.example.com:1234/path1/path2?a=b&c=d#frag"
    )]
    #[case(
        "//user@www.example.com:1234/path1/path2?a=b&c=d#frag",
        "user",
        None,
        "www.example.com:1234/path1/path2?a=b&c=d#frag"
    )]
    #[should_panic]
    #[case(
        "http://user:pass@www.example.com:1234/path1/path2?a=b&c=d#frag",
        "",
        None,
        ""
    )]
    fn test_credentials(
        #[case] input: &str, #[case] username: &str, #[case] password: Option<&str>,
        #[case] remaining: &str,
    ) {
        assert_eq!(
            credentials()(input.as_bytes()).unwrap(),
            (
                remaining.as_bytes(),
                (username.as_bytes(), password.map(|i| i.as_bytes()))
            )
        );
    }

    #[rstest]
    #[case(
        "www.example.com:1234/path1/path2?a=b&c=d#frag",
        "www.example.com",
        ":1234/path1/path2?a=b&c=d#frag"
    )]
    #[case(
        "www.example.com/path1/path2?a=b&c=d#frag",
        "www.example.com",
        "/path1/path2?a=b&c=d#frag"
    )]
    #[case("www.example.com?a=b&c=d#frag", "www.example.com", "?a=b&c=d#frag")]
    #[case("www.example.com#frag", "www.example.com", "#frag")]
    #[case("[::1]:8080", "[::1]", ":8080")]
    #[case("[::1", "[::1", "")]
    #[case("[::1/path1[0]", "[::1", "/path1[0]")]
    #[case("[::1]xxxx", "[::1]", "xxxx")]
    #[should_panic]
    #[case("/www.example.com/path1/path2?a=b&c=d#frag", "", "")]
    fn test_hostname(#[case] input: &str, #[case] host: &str, #[case] remaining: &str) {
        assert_eq!(
            hostname()(input.as_bytes()).unwrap(),
            (remaining.as_bytes(), host.as_bytes())
        );
    }

    #[rstest]
    #[case(":1234/path1/path2?a=b&c=d#frag", "1234", "/path1/path2?a=b&c=d#frag")]
    #[case(":1234?a=b&c=d#frag", "1234", "?a=b&c=d#frag")]
    #[case(":1234#frag", "1234", "#frag")]
    #[should_panic]
    #[case("1234/path1/path2?a=b&c=d#frag", "", "")]
    fn test_port(#[case] input: &str, #[case] p: &str, #[case] remaining: &str) {
        assert_eq!(
            port()(input.as_bytes()).unwrap(),
            (remaining.as_bytes(), p.as_bytes())
        );
    }

    #[rstest]
    #[case("/path1/path2?a=b&c=d#frag", "/path1/path2", "?a=b&c=d#frag")]
    #[case("/path1/path2#frag", "/path1/path2", "#frag")]
    #[case("path1/path2?a=b&c=d#frag", "path1/path2", "?a=b&c=d#frag")]
    #[case("//", "//", "")]
    #[case(
        "/uid=0(root) gid=0(root) groups=0(root)asdf",
        "/uid=0(root) gid=0(root) groups=0(root)asdf",
        ""
    )]
    fn test_path(#[case] input: &str, #[case] p: &str, #[case] remaining: &str) {
        assert_eq!(
            path()(input.as_bytes()).unwrap(),
            (remaining.as_bytes(), p.as_bytes())
        );
    }

    #[rstest]
    #[case("?a=b&c=d#frag", "a=b&c=d", "#frag")]
    #[case("?a=b&c=d", "a=b&c=d", "")]
    #[case("?", "", "")]
    fn test_query(#[case] input: &str, #[case] q: &str, #[case] remaining: &str) {
        assert_eq!(
            query()(input.as_bytes()).unwrap(),
            (remaining.as_bytes(), q.as_bytes())
        );
    }

    #[rstest]
    #[case("#frag", "frag")]
    #[case("##frag", "#frag")]
    #[should_panic]
    #[case("frag", "")]
    #[should_panic]
    #[case("/path#frag", "")]
    fn test_fragment(#[case] input: &str, #[case] frag: &str) {
        assert_eq!(
            fragment()(input.as_bytes()).unwrap(),
            ("".as_bytes(), frag.as_bytes())
        );
    }

    #[rstest]
    #[case("www.example.com", "www.example.com", None, true, "")]
    #[case(" www.example.com ", "www.example.com", None, true, "")]
    #[case(" www.example.com:8001 ", "www.example.com", Some(("8001", Some(8001))), true, ":8001 ")]
    #[case(" www.example.com :  8001 ", "www.example.com", Some(("8001", Some(8001))), true, ":  8001 ")]
    #[case("www.example.com.", "www.example.com.", None, true, "")]
    #[case("www.example.com.", "www.example.com.", None, true, "")]
    #[case("www.example.com:", "www.example.com", None, false, ":")]
    #[case("www.example.com:ff", "www.example.com", Some(("ff", None)), false, ":ff")]
    #[case("www.example.com:0", "www.example.com", Some(("0", None)), false, ":0")]
    #[case("www.example.com:65536", "www.example.com", Some(("65536", None)), false, ":65536")]
    #[case("[::1]:8080", "[::1]", Some(("8080", Some(8080))), true, ":8080")]
    #[case("[::1]:", "[::1]", None, false, ":")]
    #[case("[::1]x", "[::1]", None, false, "x")]
    #[case("[::1", "[::1", None, false, "")]
    fn test_parse_hostport(
        #[case] input: &str, #[case] hostname: &str,
        #[case] parsed_port: Option<(&str, Option<u16>)>, #[case] valid: bool,
        #[case] remaining: &str,
    ) {
        assert_eq!(
            parse_hostport(input.as_bytes()).unwrap(),
            (
                remaining.as_bytes(),
                (
                    hostname.as_bytes(),
                    parsed_port.map(|(port, port_nmb)| (port.as_bytes(), port_nmb)),
                    valid
                )
            )
        );
    }

    #[rstest]
    #[case("134", Some(134))]
    #[case("    \t134    ", Some(134))]
    #[case("abcd134    ", Some(134))]
    #[case("abcd    ", None)]
    fn test_parse_content_length(#[case] input: &str, #[case] expected: Option<u64>) {
        assert_eq!(parse_content_length(input.as_bytes(), None), expected);
    }

    #[rstest]
    #[case("0 ; qw3=asd3; zc3=\"rt\"y3\"", (Some(0), CHUNK_EXT))]
    #[case("12a5", (Some(0x12a5), 0))]
    #[case("12a5;ext=value", (Some(0x12a5), CHUNK_EXT))]
    #[case("    \t12a5    ", (Some(0x12a5), CHUNK_WS))]
    #[case("    \t    ", (None, CHUNK_WS))]
    #[case("00012a5\r\n", (Some(0x12a5), CHUNK_ZEROS))]
    #[case("12a5\n", (Some(0x12a5), CHUNK_LF))]
    #[case("12a5\r\n", (Some(0x12a5), 0))]
    #[case("0\r\n", (Some(0), 0))]
    #[case("0x5\r\n", (Some(0), CHUNK_TRAILING))]
    #[case("5garbage\r\n", (Some(5), CHUNK_TRAILING))]
    #[case("5 \t\r\n", (Some(5), CHUNK_WS))]
    #[case("5\r\r\n", (Some(5), CHUNK_TRAILING))]
    #[case("5\r", (Some(5), 0))]
    #[case("5;a=b\r\n", (Some(5), CHUNK_EXT))]
    #[case("fffffffff\r\n", (None, 0))]
    fn test_parse_chunked_length(#[case] input: &str, #[case] expected: (Option<u64>, u8)) {
        assert_eq!(parse_chunked_length(input.as_bytes()).unwrap(), expected);
    }

    #[rstest]
    #[case("multipart/form-data", "multipart/form-data")]
    #[case("multipart/form-data;boundary=X", "multipart/form-data")]
    #[case("multipart/form-data boundary=X", "multipart/form-data")]
    #[case("multipart/form-data,boundary=X", "multipart/form-data")]
    #[case("multipart/FoRm-data", "multipart/form-data")]
    #[case("multipart/form-data\t boundary=X", "multipart/form-data\t")]
    #[case("   \tmultipart/form-data boundary=X", "multipart/form-data")]
    #[case("", "")]
    fn test_parse_content_type(#[case] input: &str, #[case] expected: &str) {
        assert_eq!(
            parse_content_type(input.as_bytes()).unwrap(),
            Bstr::from(expected)
        );
    }
}
