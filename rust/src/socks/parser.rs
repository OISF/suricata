/* Copyright (C) 2024-2026 Open Information Security Foundation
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

//! SOCKS5 message parsing (RFC 1928, with RFC 1929 for username/password).

use nom7::{
    bytes::streaming::take,
    combinator::verify,
    error::{make_error, ErrorKind},
    number::streaming::{be_u16, be_u8},
    Err, IResult,
};

/// Address the tunnel is to be established to. Kept as a wire slice so a
/// frame can point at it without a copy.
#[derive(Debug, PartialEq, Eq)]
pub enum SocksTarget<'a> {
    Ipv4(&'a [u8]),
    Domain(&'a [u8]),
    Ipv6(&'a [u8]),
}

/// Message version, 5 for SOCKS5.
fn version(i: &[u8]) -> IResult<&[u8], u8> {
    verify(be_u8, |&v| v == 5)(i)
}

/// Probe for a message start: every SOCKS5 message begins with version 5.
///
/// Used for protocol detection and for syncing up again after a gap, where
/// the buffer at hand is all there is to go by.
pub fn probe(i: &[u8]) -> IResult<&[u8], u8> {
    verify(nom7::number::complete::be_u8, |&v| v == 5)(i)
}

/// Client greeting: version, number of methods, methods.
pub fn parse_connect_request(i: &[u8]) -> IResult<&[u8], Vec<u8>> {
    let (i, _) = version(i)?;
    let (i, n) = be_u8(i)?;
    // streaming take, so a greeting cut off by a segment boundary reports
    // Incomplete instead of an error
    let (i, methods) = take(n as usize)(i)?;
    Ok((i, methods.to_vec()))
}

/// Server method selection: version, chosen method.
pub fn parse_connect_response(i: &[u8]) -> IResult<&[u8], u8> {
    let (i, _) = version(i)?;
    be_u8(i)
}

#[derive(Debug)]
pub struct SocksAuthRequest<'a> {
    pub subver: u8,
    pub user: &'a [u8],
    pub pass: &'a [u8],
}

/// Username/password request (RFC 1929): subnegotiation version, then
/// length prefixed user and password.
pub fn parse_auth_request(i: &[u8]) -> IResult<&[u8], SocksAuthRequest<'_>> {
    let (i, subver) = verify(be_u8, |&v| v == 1)(i)?;
    let (i, len) = be_u8(i)?;
    let (i, user) = take(len)(i)?;
    let (i, len) = be_u8(i)?;
    let (i, pass) = take(len)(i)?;
    Ok((i, SocksAuthRequest { subver, user, pass }))
}

/// Username/password reply: subnegotiation version, then status.
pub fn parse_auth_response(i: &[u8]) -> IResult<&[u8], u8> {
    let (i, _subver) = be_u8(i)?;
    be_u8(i)
}

pub struct SocksConnectCommandRequest<'a> {
    pub target: SocksTarget<'a>,
    pub port: u16,
}

/// Client CONNECT request. Only the CONNECT command (1) is parsed, BIND (2)
/// and UDP_ASSOCIATE (3) are not supported yet.
pub fn parse_connect_command_request(i: &[u8]) -> IResult<&[u8], SocksConnectCommandRequest<'_>> {
    let (i, _ver) = version(i)?;
    let (i, cmd) = be_u8(i)?;
    if cmd != 1 {
        // BIND and UDP_ASSOCIATE are not parsed yet
        return Err(Err::Error(make_error(i, ErrorKind::Verify)));
    }
    let (i, _) = verify(be_u8, |&v| v == 0)(i)?; // RSV
    let (i, atyp) = be_u8(i)?;
    // RFC 1928 defines 1: ipv4, 3: domain, 4: ipv6. Everything else is invalid.
    let (i, target) = match atyp {
        1 => {
            let (i, addr) = take(4_usize)(i)?;
            (i, SocksTarget::Ipv4(addr))
        }
        3 => {
            let (i, len) = be_u8(i)?;
            let (i, domain) = take(len)(i)?;
            (i, SocksTarget::Domain(domain))
        }
        4 => {
            let (i, addr) = take(16_usize)(i)?;
            (i, SocksTarget::Ipv6(addr))
        }
        _ => return Err(Err::Error(make_error(i, ErrorKind::Verify))),
    };
    let (i, port) = be_u16(i)?;
    Ok((i, SocksConnectCommandRequest { target, port }))
}

/// Commands the parser does not follow: BIND (2) and UDP_ASSOCIATE (3).
/// Recognizing the framing lets the flow stop without a parser error, since
/// this is valid SOCKS5 that simply is not implemented. The whole header
/// must be there and coherent (RSV zero, a defined address type): greeting
/// bytes can look like the first two bytes of one, and a two-byte match
/// would misread a segmented greeting as a command.
pub fn parse_unsupported_command_request(i: &[u8]) -> IResult<&[u8], u8> {
    let (i, _ver) = version(i)?;
    let (i, cmd) = verify(be_u8, |&c| c == 2 || c == 3)(i)?;
    let (i, _) = verify(be_u8, |&v| v == 0)(i)?; // RSV
    let (i, atyp) = be_u8(i)?;
    let (i, _) = match atyp {
        1 => take(4_usize)(i)?,
        3 => {
            let (i, len) = be_u8(i)?;
            take(len)(i)?
        }
        4 => take(16_usize)(i)?,
        _ => return Err(Err::Error(make_error(i, ErrorKind::Verify))),
    };
    let (i, _) = take(2_usize)(i)?; // port
    Ok((i, cmd))
}

/// Server CONNECT reply: version, status, RSV, bound address and port. Only
/// the status is returned: the bound address is not logged yet.
pub fn parse_connect_command_response(i: &[u8]) -> IResult<&[u8], u8> {
    let (i, _ver) = version(i)?;
    let (i, status) = be_u8(i)?;
    let (i, _) = verify(be_u8, |&v| v == 0)(i)?; // RSV
    let (i, atyp) = be_u8(i)?;
    let (i, _bnd) = match atyp {
        1 => take(4_usize)(i)?,
        3 => {
            let (i, len) = be_u8(i)?;
            take(len)(i)?
        }
        4 => take(16_usize)(i)?,
        _ => return Err(Err::Error(make_error(i, ErrorKind::Verify))),
    };
    let (i, _port) = be_u16(i)?;
    Ok((i, status))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nom7::Err;

    /// Greeting offering two methods.
    #[test]
    fn test_parse_connect_request() {
        let (rem, methods) = parse_connect_request(&[0x05, 0x02, 0x00, 0x02]).unwrap();
        assert_eq!(rem.len(), 0);
        assert_eq!(methods, vec![0, 2]);
    }

    /// Too little data is incomplete, not invalid, so the caller gets called
    /// again once more has arrived.
    #[test]
    fn test_parse_connect_request_incomplete() {
        match parse_connect_request(&[0x05, 0x03, 0x00]) {
            Err(Err::Incomplete(_)) => {}
            r => panic!("expected incomplete, got {r:?}"),
        }
    }

    /// CONNECT to a domain name target.
    #[test]
    fn test_parse_connect_command_request_domain() {
        let buf = [0x05, 0x01, 0x00, 0x03, 0x03, b'a', b'b', b'c', 0x00, 0x50];
        let (rem, req) = parse_connect_command_request(&buf).unwrap();
        assert_eq!(rem.len(), 0);
        assert_eq!(req.port, 80);
        match req.target {
            SocksTarget::Domain(domain) => assert_eq!(domain, b"abc"),
            _ => panic!("expected a domain target"),
        }
    }

    /// An address type other than the three defined ones is invalid.
    #[test]
    fn test_parse_unsupported_command_request() {
        // BIND and UDP_ASSOCIATE are recognized by their framing only
        let buf = [5u8, 3, 0, 1, 10, 0, 0, 2, 0, 53];
        let (rem, cmd) = parse_unsupported_command_request(&buf).unwrap();
        assert_eq!(cmd, 3);
        assert!(rem.is_empty());
        // a two-byte greeting prefix is not a UDP_ASSOCIATE either
        assert!(parse_unsupported_command_request(&[5, 2]).is_err());
        // five bytes of a BIND never read as one
        assert!(parse_unsupported_command_request(&buf[..5]).is_err());
        let buf = [5u8, 2, 0, 1, 10, 0, 0, 2, 0, 80];
        let (_, cmd) = parse_unsupported_command_request(&buf).unwrap();
        assert_eq!(cmd, 2);
        // a CONNECT is not an unsupported command
        let buf = [5u8, 1, 0, 1, 10, 0, 0, 2, 0, 80];
        assert!(parse_unsupported_command_request(&buf).is_err());
    }

    #[test]
    fn test_parse_connect_command_request_unknown_atyp() {
        let buf = [0x05, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00];
        assert!(parse_connect_command_request(&buf).is_err());
    }

    /// The bound address of a reply can have any address type, so a domain
    /// name must be parsed and not rejected.
    #[test]
    fn test_parse_connect_command_response_bind_domain() {
        let buf = [0x05, 0x00, 0x00, 0x03, 0x03, b'a', b'b', b'c', 0x00, 0x00];
        let (rem, status) = parse_connect_command_response(&buf).unwrap();
        assert_eq!(rem.len(), 0);
        assert_eq!(status, 0);
    }

    /// Username/password subnegotiation (RFC 1929).
    #[test]
    fn test_parse_auth_request() {
        let buf = [0x01, 0x02, b'j', b'o', 0x03, b's', b'e', b'c'];
        let (rem, auth) = parse_auth_request(&buf).unwrap();
        assert_eq!(rem.len(), 0);
        assert_eq!(auth.user, b"jo");
        assert_eq!(auth.pass, b"sec");
    }
}
