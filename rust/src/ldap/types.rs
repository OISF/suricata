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

// Author: Giuseppe Longo <giuseppe@glongo.it>
// Author: Pierre Chifflier <chifflier@wzdftpd.net>

use ldap_parser::asn1_rs::{FromBer, Header, Length, ParseResult};
use ldap_parser::error::LdapError;
use ldap_parser::ldap::{LdapMessage, Operation, ProtocolOp};
use nom7 as nom;

#[derive(Clone, Debug, EnumStringU32)]
#[repr(u32)]
pub enum LdapResultCode {
    Success = 0,
    OperationsError = 1,
    ProtocolError = 2,
    TimeLimitExceeded = 3,
    SizeLimitExceeded = 4,
    CompareFalse = 5,
    CompareTrue = 6,
    AuthMethodNotSupported = 7,
    StrongerAuthRequired = 8,
    Referral = 10,
    AdminLimitExceeded = 11,
    UnavailableCriticalExtension = 12,
    ConfidentialityRequired = 13,
    SaslBindInProgress = 14,
    NoSuchAttribute = 16,
    UndefinedAttributeType = 17,
    InappropriateMatching = 18,
    ConstraintViolation = 19,
    AttributeOrValueExists = 20,
    InvalidAttributeSyntax = 21,
    NoSuchObject = 32,
    AliasProblem = 33,
    InvalidDnsSyntax = 34,
    IsLeaf = 35,
    AliasDereferencingProblem = 36,
    InappropriateAuthentication = 48,
    InvalidCredentials = 49,
    InsufficientAccessRights = 50,
    Busy = 51,
    Unavailable = 52,
    UnwillingToPerform = 53,
    LoopDetect = 54,
    SortControlMissing = 60,
    OffsetRangeError = 61,
    NamingViolation = 64,
    ObjectClassViolation = 65,
    NotAllowedOnNonLeaf = 66,
    NotAllowedOnRdn = 67,
    EntryAlreadyExists = 68,
    ObjectClassModsProhibited = 69,
    ResultsTooLarge = 70,
    AffectsMultipleDsas = 71,
    ControlError = 76,
    Other = 80,
    ServerDown = 81,
    LocalError = 82,
    EncodingError = 83,
    DecodingError = 84,
    Timeout = 85,
    AuthUnknown = 86,
    FilterError = 87,
    UserCanceled = 88,
    ParamError = 89,
    NoMemory = 90,
    ConnectError = 91,
    NotSupported = 92,
    ControlNotFound = 93,
    NoResultsReturned = 94,
    MoreResultsToReturn = 95,
    ClientLoop = 96,
    ReferralLimitExceeded = 97,
    InvalidResponse = 100,
    AmbiguousResponse = 101,
    TlsNotSupported = 112,
    IntermediateResponse = 113,
    UnknownType = 114,
    Canceled = 118,
    NoSuchOperation = 119,
    TooLate = 120,
    CannotCancel = 121,
    AssertionFailed = 122,
    AuthorizationDenied = 123,
    ESyncRefreshRequired = 4096,
    NoOperation = 16654,
}

#[derive(Clone, Debug, Default, EnumStringU8)]
#[repr(u8)]
pub enum ProtocolOpCode {
    #[default]
    BindRequest = 0,
    BindResponse = 1,
    UnbindRequest = 2,
    SearchRequest = 3,
    SearchResultEntry = 4,
    SearchResultDone = 5,
    SearchResultReference = 19,
    ModifyRequest = 6,
    ModifyResponse = 7,
    AddRequest = 8,
    AddResponse = 9,
    DelRequest = 10,
    DelResponse = 11,
    ModDnRequest = 12,
    ModDnResponse = 13,
    CompareRequest = 14,
    CompareResponse = 15,
    AbandonRequest = 16,
    ExtendedRequest = 23,
    ExtendedResponse = 24,
    IntermediateResponse = 25,
}

#[derive(Clone, Debug, EnumStringU8)]
#[repr(u8)]
pub enum BindAuthenticationChoice {
    Simple = 0,
    Sasl = 3,
}

pub fn ldap_operation_to_string(op: &Operation) -> String {
    match op.0 {
        0 => "add".to_string(),
        1 => "delete".to_string(),
        2 => "replace".to_string(),
        _ => op.0.to_string(),
    }
}

pub fn ldap_protocol_op_as_str(op: &ProtocolOp) -> &'static str {
    match op {
        ProtocolOp::BindRequest(_) => "bind_request",
        ProtocolOp::BindResponse(_) => "bind_response",
        ProtocolOp::UnbindRequest => "unbind_request",
        ProtocolOp::SearchRequest(_) => "search_request",
        ProtocolOp::SearchResultEntry(_) => "search_result_entry",
        ProtocolOp::SearchResultDone(_) => "search_result_done",
        ProtocolOp::SearchResultReference(_) => "search_result_reference",
        ProtocolOp::ModifyRequest(_) => "modify_request",
        ProtocolOp::ModifyResponse(_) => "modify_response",
        ProtocolOp::AddRequest(_) => "add_request",
        ProtocolOp::AddResponse(_) => "add_response",
        ProtocolOp::DelRequest(_) => "del_request",
        ProtocolOp::DelResponse(_) => "del_response",
        ProtocolOp::ModDnRequest(_) => "mod_dn_request",
        ProtocolOp::ModDnResponse(_) => "mod_dn_response",
        ProtocolOp::CompareRequest(_) => "compare_request",
        ProtocolOp::CompareResponse(_) => "compare_response",
        ProtocolOp::AbandonRequest(_) => "abandon_request",
        ProtocolOp::ExtendedRequest(_) => "extended_request",
        ProtocolOp::ExtendedResponse(_) => "extended_response",
        ProtocolOp::IntermediateResponse(_) => "intermediate_response",
    }
}

pub fn ldap_is_request(message: &LdapMessage) -> bool {
    match message.protocol_op {
        ProtocolOp::BindRequest(_)
        | ProtocolOp::UnbindRequest
        | ProtocolOp::SearchRequest(_)
        | ProtocolOp::ModifyRequest(_)
        | ProtocolOp::AddRequest(_)
        | ProtocolOp::DelRequest(_)
        | ProtocolOp::ModDnRequest(_)
        | ProtocolOp::CompareRequest(_)
        | ProtocolOp::AbandonRequest(_)
        | ProtocolOp::ExtendedRequest(_) => {
            return true;
        }
        _ => {
            return false;
        }
    }
}

pub fn ldap_is_response(message: &LdapMessage) -> bool {
    // it is either a response or a request
    return !ldap_is_request(message);
}

pub fn ldap_parse_msg(input: &[u8]) -> ParseResult<'_, LdapMessage<'_>, LdapError> {
    // A header failure is a message failure (strict prefix); convert it
    // directly with the decoder's own conversion.
    let (_, hdr) = match Header::from_ber(input) {
        Ok(h) => h,
        Err(e) => return Err(e.map(Into::into)),
    };
    // RFC 4511 5.1: only the definite form is valid. The header parser
    // accepts an indefinite outer for any tag and class (the sequence
    // tag check compares tag number only), so such a message either
    // decodes when complete or re-walks the nested elements looking
    // for the end-of-contents on every appended byte - quadratic CPU
    // on attacker input.
    if hdr.length() == Length::Indefinite {
        return Err(nom::Err::Error(LdapError::InvalidMessageType));
    }
    LdapMessage::from_ber(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nom::Err;

    fn bytes(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn is_invalid_msg_type(r: &ParseResult<LdapMessage, LdapError>) -> bool {
        matches!(r, Err(Err::Error(LdapError::InvalidMessageType)))
    }

    fn is_incomplete(r: &ParseResult<LdapMessage, LdapError>) -> bool {
        matches!(r, Err(Err::Incomplete(_)))
    }

    // valid: LDAPMessage { messageID 1, bindRequest { version 3, "", simple "" } }
    const BIND: &str = "300c020101600702010304008000";
    // same bind with an indefinite-length outer SEQUENCE and end-of-contents
    const BIND_INDEFINITE: &str = "30800201016007020103040080000000";
    // definite outer, SearchRequest whose AND filter (A0) is indefinite length
    // and never gets its end-of-contents marker
    const NESTED_INDEFINITE: &str = concat!(
        "3034020101632f04022e2e0a01000a010002020000020200000101ffa080",
        "a306040141040142a306040141040142a306040141040142",
    );
    // same content under a zero-padded 5-octet long-form outer length
    const ZERO_PADDED_OUTER: &str = concat!(
        "30850000000034",
        "020101632f04022e2e0a01000a010002020000020200000101ffa080",
        "a306040141040142a306040141040142a306040141040142",
    );

    #[test]
    fn parse_valid_bind() {
        let b = bytes(BIND);
        let r = ldap_parse_msg(&b);
        assert!(matches!(r, Ok((_, _))));
    }

    #[test]
    fn parse_valid_bind_zero_padded_outer() {
        // long form with leading zero octets: BER-legal, and the guard
        // must not reject it - the rules key on the length form's kind
        // and on completeness, not on the encoding
        let b = bytes("3085000000000c020101600702010304008000");
        assert!(matches!(ldap_parse_msg(&b), Ok((_, _))));
    }

    #[test]
    fn parse_bind_truncated() {
        // definite outer, content not fully present: incomplete, not rejected
        let b = bytes(BIND);
        assert!(is_incomplete(&ldap_parse_msg(&b[..8])));
    }

    #[test]
    fn malformed_header_is_hard_error() {
        // 30 ff: reserved leading octet in long-form length; 1f 80:
        // universal tag 31 is invalid. Neither can be fixed by data.
        for h in ["30ff", "1f80"] {
            let e = ldap_parse_msg(&bytes(h)).unwrap_err();
            assert!(matches!(e, Err::Error(LdapError::Ber(_))), "{h}");
        }
    }

    #[test]
    fn reject_indefinite_top_level() {
        // protocol-invalid (RFC 4511 5.1) whether or not complete: the
        // header parser accepts the indefinite form for any tag and class
        // and the sequence tag check compares tag number only, so 30 80,
        // 70 80 and 3f 10 80 decode when complete and re-walk when not,
        // while 31 80 / a0 80 fail the tag check only when complete. The
        // exact variant pins that the rule, not the decoder, decides
        for (prefix, content) in [
            ("3080", "0201016007020103040080000000"),   // SEQUENCE
            ("3180", "0201016007020103040080000000"),   // SET
            ("7080", "0201016007020103040080000000"),   // application class
            ("a080", "0201016007020103040080000000"),   // context class
            ("3f1080", "0201016007020103040080000000"), // high-tag form
        ] {
            let full = bytes(&format!("{prefix}{content}"));
            assert!(
                is_invalid_msg_type(&ldap_parse_msg(&full)),
                "full: {prefix}"
            );
            // complete header only: already decidable as indefinite
            assert!(
                is_invalid_msg_type(&ldap_parse_msg(&bytes(prefix))),
                "header only: {prefix}"
            );
        }
        // not enough to see the length octet yet: incomplete
        assert!(is_incomplete(&ldap_parse_msg(&bytes(BIND_INDEFINITE)[..1])));
        // high-tag form, length octet still missing
        assert!(is_incomplete(&ldap_parse_msg(&bytes("3f10"))));
        // content-independent decision: the reject is the same with or
        // without 50 KB of trailing bytes - it does not walk the content,
        // which is what bounds the cost of an incomplete message
        let big: Vec<u8> = [bytes("3080"), vec![0u8; 51200]].concat();
        assert!(is_invalid_msg_type(&ldap_parse_msg(&big)));
    }
}
