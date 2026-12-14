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

use ldap_parser::asn1_rs::{FromBer, Header, Length, ParseResult, Tag};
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

pub fn ldap_parse_msg(
    input: &[u8], max_message_size: usize,
) -> ParseResult<'_, LdapMessage<'_>, LdapError> {
    // Parse the outer header with the decoder's own header parser: short
    // form, long form with any number of length octets (zero padding
    // allowed), high-tag form, any class. A header failure is a message
    // failure (strict prefix); convert it directly with the same
    // conversion the decoder applies.
    let (after, hdr) = match Header::from_ber(input) {
        Ok(h) => h,
        Err(e) => return Err(e.map(Into::into)),
    };
    match hdr.length() {
        // RFC 4511 5.1: only the definite form is valid. The header parser
        // accepts an indefinite outer for any tag and class (the sequence
        // tag check compares tag number only), so such a message either
        // decodes when complete or re-walks the nested elements looking
        // for the end-of-contents on every appended byte - quadratic CPU
        // on attacker input.
        Length::Indefinite => Err(nom::Err::Error(LdapError::InvalidMessageType)),
        Length::Definite(len) => {
            // cap: a declared outer above the allowed message size can
            // never complete in the retained buffer - reject on the
            // header alone (O(1)), before any content is awaited
            if len > max_message_size {
                return Err(nom::Err::Error(LdapError::InvalidMessageType));
            }
            // All declared bytes present: the content is fixed, so an
            // Incomplete persisting at that boundary (a nested indefinite
            // element without its end-of-contents, or a structurally short
            // message) cannot be resolved by more bytes - and each would
            // restart the walk over the whole message.
            if after.len() >= len {
                return match LdapMessage::from_ber(input) {
                    Err(nom::Err::Incomplete(_)) => {
                        Err(nom::Err::Error(LdapError::InvalidMessageType))
                    }
                    res => res,
                };
            }
            LdapMessage::from_ber(input)
        }
    }
}

/// Header and total bytes of an over-cap message: its header length and
/// header plus declared content. `None` unless the input starts with a
/// complete definite-length constructed SEQUENCE header over the cap.
pub fn ldap_oversize_skip(input: &[u8], max_message_size: usize) -> Option<(usize, usize)> {
    let (after, hdr) = Header::from_ber(input).ok()?;
    // Mirror the checks LdapMessage::from_ber makes (Sequence::try_from:
    // tag number 16, constructed), so a header the parser rejects is never
    // skipped as merely over-cap.
    if hdr.tag() != Tag::Sequence || !hdr.constructed() {
        return None;
    }
    match hdr.length() {
        // a total that does not fit is not skippable: the parser rejects
        // the declaration as over-cap instead of skipping a short region
        Length::Definite(len) if len > max_message_size => {
            let hdr_len = input.len() - after.len();
            hdr_len.checked_add(len).map(|total| (hdr_len, total))
        }
        _ => None,
    }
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

    // hard error, whatever its variant: pins that the message is not
    // awaited. The exact variant is rule-dependent today (InvalidMessageType
    // via the rule) but would become the crate's own Ber error once
    // ldap-parser rejects the nested shape itself.
    fn is_hard_error(r: &ParseResult<LdapMessage, LdapError>) -> bool {
        matches!(r, Err(Err::Error(_)))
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
        let r = ldap_parse_msg(&b, usize::MAX);
        assert!(matches!(r, Ok((_, _))));
    }

    #[test]
    fn parse_valid_bind_zero_padded_outer() {
        // long form with leading zero octets: BER-legal, and the guard
        // must not reject it - the rules key on the length form's kind
        // and on completeness, not on the encoding
        let b = bytes("3085000000000c020101600702010304008000");
        assert!(matches!(ldap_parse_msg(&b, usize::MAX), Ok((_, _))));
    }

    #[test]
    fn parse_bind_truncated() {
        // definite outer, content not fully present: incomplete, not rejected
        let b = bytes(BIND);
        assert!(is_incomplete(&ldap_parse_msg(&b[..8], usize::MAX)));
    }

    #[test]
    fn malformed_header_is_hard_error() {
        // 30 ff: reserved leading octet in long-form length; 1f 80:
        // universal tag 31 is invalid. Neither can be fixed by data.
        for h in ["30ff", "1f80"] {
            let e = ldap_parse_msg(&bytes(h), usize::MAX).unwrap_err();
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
                is_invalid_msg_type(&ldap_parse_msg(&full, usize::MAX)),
                "full: {prefix}"
            );
            // complete header only: already decidable as indefinite
            assert!(
                is_invalid_msg_type(&ldap_parse_msg(&bytes(prefix), usize::MAX)),
                "header only: {prefix}"
            );
        }
        // not enough to see the length octet yet: incomplete
        assert!(is_incomplete(&ldap_parse_msg(
            &bytes(BIND_INDEFINITE)[..1],
            usize::MAX
        )));
        // high-tag form, length octet still missing
        assert!(is_incomplete(&ldap_parse_msg(&bytes("3f10"), usize::MAX)));
        // content-independent decision: the reject is the same with or
        // without 50 KB of trailing bytes - it does not walk the content,
        // which is what bounds the cost of an incomplete message
        let big: Vec<u8> = [bytes("3080"), vec![0u8; 51200]].concat();
        assert!(is_invalid_msg_type(&ldap_parse_msg(&big, usize::MAX)));
    }

    #[test]
    fn reject_nested_indefinite() {
        // full definite-length message present: the missing end-of-contents
        // can never arrive - pin the property (hard error, not awaited),
        // not the variant: after the crate fix the error is the crate's
        // own, passed through by the rule
        let b = bytes(NESTED_INDEFINITE);
        assert!(is_hard_error(&ldap_parse_msg(&b, usize::MAX)));
        // outer content not fully present yet: incomplete, not rejected
        assert!(is_incomplete(&ldap_parse_msg(&b[..30], usize::MAX)));
    }

    #[test]
    fn reject_zero_padded_nested_indefinite() {
        // same shape as NESTED_INDEFINITE under a zero-padded 5-octet
        // outer length: content present - hard error although the long
        // form exceeds 4 octets
        let b = bytes(ZERO_PADDED_OUTER);
        assert!(is_hard_error(&ldap_parse_msg(&b, usize::MAX)));
        // outer content not fully present: incomplete, not rejected
        assert!(is_incomplete(&ldap_parse_msg(&b[..20], usize::MAX)));
    }

    #[test]
    fn huge_definite_outer_stays_incomplete() {
        // 2 GiB declared outer: cannot be assembled within the stream depth.
        // The decoder short-circuits at the outer boundary without descending
        // (O(1) per call), so the rule must not fire: the message is awaited.
        let b = bytes("30847fffffff0201016380a080040004000400");
        assert!(is_incomplete(&ldap_parse_msg(&b, usize::MAX)));
        assert!(is_incomplete(&ldap_parse_msg(&b[..8], usize::MAX)));
    }

    #[test]
    fn reject_oversized_declared_outer() {
        // 2 GiB declared outer above the cap: rejected on the header
        // alone - hard error, not incomplete, with no content present.
        // A usize::MAX cap is unlimited: the same message stays awaited.
        let b = bytes("30847fffffff");
        assert!(is_invalid_msg_type(&ldap_parse_msg(&b, 1024)));
        assert!(is_incomplete(&ldap_parse_msg(&b, usize::MAX)));
        // a complete primitive-form tag 16 under the cap is a parse error
        // (Sequence::try_from asserts constructed), so the same header
        // over the cap must not be skipped either
        assert!(is_hard_error(&ldap_parse_msg(
            &bytes("100c020101600702010304008000"),
            1024
        )));
    }

    #[test]
    fn declared_outer_at_cap_is_not_rejected() {
        // a cap exactly at the declared outer must not reject (the
        // message decodes); one byte below it must
        let b = bytes(BIND);
        let (_, hdr) = Header::from_ber(&b).unwrap();
        let len = match hdr.length() {
            Length::Definite(l) => l,
            _ => panic!("BIND outer must be definite"),
        };
        assert!(ldap_parse_msg(&b, len).is_ok());
        assert!(is_invalid_msg_type(&ldap_parse_msg(&b, len - 1)));
        assert!(is_invalid_msg_type(&ldap_parse_msg(&b, 0)));
    }

    #[test]
    fn oversize_skip_len_and_shapes() {
        // 2 GiB declared outer, header only: 6 header octets plus the
        // declared content - the skip consumes the declaration, not the
        // bytes still to come
        let b = bytes("30847fffffff");
        assert_eq!(ldap_oversize_skip(&b, 1024), Some((6, 6 + 0x7fffffff)));
        // an unlimited cap rejects nothing as over-cap
        assert_eq!(ldap_oversize_skip(&b, usize::MAX), None);
        // exactly at the cap is not over-cap; one byte below is
        let bind = bytes(BIND);
        let (_, hdr) = Header::from_ber(&bind).unwrap();
        let len = match hdr.length() {
            Length::Definite(l) => l,
            _ => panic!("BIND outer must be definite"),
        };
        assert_eq!(ldap_oversize_skip(&bind, len), None);
        assert_eq!(ldap_oversize_skip(&bind, len - 1), Some((2, 2 + len)));
        // an indefinite outer has no length to skip: stays an error
        assert_eq!(ldap_oversize_skip(&bytes("3080"), usize::MAX), None);
        assert_eq!(ldap_oversize_skip(&bytes("308000"), 1), None);
        // header incomplete: the message may yet turn out within cap
        assert_eq!(ldap_oversize_skip(&bytes("3084"), 1024), None);
        // a normal message under the cap
        assert_eq!(ldap_oversize_skip(&bytes(BIND), 1024), None);
        // only a SEQUENCE outer is skippable: LdapMessage::from_ber
        // asserts tag number 16 and constructed, so another encoding
        // stays a parse error at any declared size (0x04 OCTET STRING,
        // 0x31 SET, 0x10 primitive tag 16)
        assert_eq!(ldap_oversize_skip(&bytes("04847fffffff"), 1024), None);
        assert_eq!(ldap_oversize_skip(&bytes("31847fffffff"), 1024), None);
        assert_eq!(ldap_oversize_skip(&bytes("10847fffffff"), 1024), None);
        // a total that does not fit in usize (8-octet length) is not
        // skippable: the parser rejects it as over-cap
        assert_eq!(
            ldap_oversize_skip(&bytes("3088ffffffffffffffff"), 1024),
            None
        );
    }
}
