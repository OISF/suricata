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

use super::parser::{SSDPHeaders, SSDPMessage};
use super::ssdp::SSDPEvent;

const HOST: &str = "HOST";
const MAN: &str = "MAN";
const MX: &str = "MX";
const ST: &str = "ST";
const USER_AGENT: &str = "USER-AGENT";
const CACHE_CONTROL: &str = "CACHE-CONTROL";
const LOCATION: &str = "LOCATION";
const NT: &str = "NT";
const NTS: &str = "NTS";
const SERVER: &str = "SERVER";
const USN: &str = "USN";
const EXT: &str = "EXT";
const BOOTID: &str = "BOOTID.UPNP.ORG";
const CONFIGID: &str = "CONFIGID.UPNP.ORG";
const NEXTBOOTID: &str = "NEXTBOOTID.UPNP.ORG";
const SEARCHPORT: &str = "SEARCHPORT.UPNP.ORG";

const KNOWN_HEADERS: [&str; 16] = [
    HOST,
    MAN,
    MX,
    ST,
    USER_AGENT,
    CACHE_CONTROL,
    LOCATION,
    NT,
    NTS,
    SERVER,
    USN,
    EXT,
    BOOTID,
    CONFIGID,
    NEXTBOOTID,
    SEARCHPORT,
];

pub fn validate_message(message: &SSDPMessage) -> Vec<SSDPEvent> {
    let mut violations = Vec::new();
    let headers = message.headers();

    if KNOWN_HEADERS
        .iter()
        .any(|name| headers.get_value(name, 1).is_some())
    {
        violations.push(SSDPEvent::DuplicateHeader);
    }

    let (required, profile): (&[&'static str], &[&'static str]) = match message {
        SSDPMessage::Request(request) if request.method == "M-SEARCH" => (&[HOST, MAN, ST], &[]),
        SSDPMessage::Request(_) => (
            &[HOST, NT, NTS, USN],
            notify_profile(headers, &mut violations),
        ),
        SSDPMessage::Response(_) => (&[CACHE_CONTROL, EXT, LOCATION, SERVER, ST, USN], &[]),
    };
    if required
        .iter()
        .chain(profile)
        .any(|name| headers.get_value(name, 0).is_none())
    {
        violations.push(SSDPEvent::MissingRequiredHeader);
    }
    violations
}

fn notify_profile(
    headers: &SSDPHeaders, violations: &mut Vec<SSDPEvent>,
) -> &'static [&'static str] {
    match headers.get_value(NTS, 0) {
        Some(b"ssdp:alive") => &[CACHE_CONTROL, LOCATION, SERVER],
        Some(b"ssdp:update") => &[LOCATION, BOOTID, CONFIGID, NEXTBOOTID],
        Some(b"ssdp:byebye") | None => &[],
        Some(_) => {
            violations.push(SSDPEvent::InvalidNotificationSubtype);
            &[]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssdp::parser::parse_message;

    fn parse(input: &[u8]) -> SSDPMessage {
        let (remaining, message) = parse_message(input).unwrap();
        assert!(remaining.is_empty());
        message
    }

    #[test]
    fn test_valid_profiles() {
        let messages: &[&[u8]] = &[
            b"M-SEARCH * HTTP/1.1\r\n\
                HOST: 239.255.255.250:1900\r\n\
                MAN: \"ssdp:discover\"\r\n\
                MX: 1\r\n\
                ST: roku:ecp\r\n\
                USER-AGENT: Google Chrome/120.0 Windows\r\n\r\n",
            b"NOTIFY * HTTP/1.1\r\n\
                HOST: 239.255.255.250:1900\r\n\
                CACHE-CONTROL: max-age=1800\r\n\
                LOCATION: http://192.168.1.1/device.xml\r\n\
                NT: upnp:rootdevice\r\n\
                NTS: ssdp:alive\r\n\
                SERVER: Linux/5.10, UPnP/1.0, Portable SDK for UPnP devices/1.14\r\n\
                USN: uuid:device-1::upnp:rootdevice\r\n\r\n",
            b"NOTIFY * HTTP/1.1\r\n\
                HOST: 239.255.255.250:1900\r\n\
                NT: upnp:rootdevice\r\n\
                NTS: ssdp:byebye\r\n\
                USN: uuid:device-1::upnp:rootdevice\r\n\r\n",
            b"NOTIFY * HTTP/1.1\r\n\
                HOST: 239.255.255.250:1900\r\n\
                LOCATION: http://192.168.1.1/device.xml\r\n\
                NT: upnp:rootdevice\r\n\
                NTS: ssdp:update\r\n\
                USN: uuid:device-1::upnp:rootdevice\r\n\
                BOOTID.UPNP.ORG: 2147483647\r\n\
                CONFIGID.UPNP.ORG: 2\r\n\
                NEXTBOOTID.UPNP.ORG: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n\
                CACHE-CONTROL: no-cache=\"Ext\", max-age=5000\r\n\
                EXT:\r\n\
                LOCATION: http://192.168.1.1:8060/\r\n\
                SERVER: Roku/12.0.0 UPnP/1.0 Roku/12.0.0\r\n\
                ST: roku:ecp\r\n\
                USN: uuid:roku:ecp:P0A070000007\r\n\r\n",
        ];

        for input in messages {
            let message = parse(input);
            assert_eq!(validate_message(&message), Vec::new());
        }
    }

    #[test]
    fn test_case_insensitive_names_and_unknown_extensions() {
        let message = parse(
            b"M-SEARCH * HTTP/1.1\r\n\
                host: target:1900\r\n\
                Man: \"ssdp:discover\"\r\n\
                st: upnp:rootdevice\r\n\
                x-vendor.example: one\r\n\
                X-VENDOR.EXAMPLE: two\r\n\r\n",
        );

        assert_eq!(validate_message(&message), Vec::new());

        let dup = parse(
            b"M-SEARCH * HTTP/1.1\r\n\
                HOST: target:1900\r\n\
                MAN: \"ssdp:discover\"\r\n\
                ST: upnp:rootdevice\r\n\
                st: ssdp:all\r\n\r\n",
        );

        assert_eq!(validate_message(&dup), vec![SSDPEvent::DuplicateHeader]);
    }

    #[test]
    fn test_known_headers_are_singleton_in_every_profile() {
        let message = parse(
            b"M-SEARCH * HTTP/1.1\r\n\
                HOST: target:1900\r\n\
                MAN: \"ssdp:discover\"\r\n\
                ST: ssdp:all\r\n\
                BOOTID.UPNP.ORG: 1\r\n\
                BOOTID.UPNP.ORG: 2\r\n\r\n",
        );
        let violations = validate_message(&message);

        assert_eq!(violations, vec![SSDPEvent::DuplicateHeader]);
    }

    #[test]
    fn test_missing_and_duplicate_headers() {
        let message = parse(
            b"M-SEARCH * HTTP/1.1\r\n\
                HOST: target:1900\r\n\
                MAN: \"ssdp:discover\"\r\n\
                MAN: \"ssdp:discover\"\r\n\r\n",
        );
        let violations = validate_message(&message);

        assert_eq!(
            violations,
            vec![SSDPEvent::DuplicateHeader, SSDPEvent::MissingRequiredHeader]
        );
    }

    #[test]
    fn test_required_headers_by_profile() {
        let cases: &[&[u8]] = &[
            b"NOTIFY * HTTP/1.1\r\n\
                HOST: x\r\n\
                LOCATION: http://x/device.xml\r\n\
                NT: uuid:device-1\r\n\
                NTS: ssdp:alive\r\n\
                SERVER: OS/1 UPnP/1.0 Product/1\r\n\
                USN: uuid:device-1\r\n\r\n",
            b"NOTIFY * HTTP/1.1\r\n\
                HOST: x\r\n\
                NT: uuid:device-1\r\n\
                NTS: ssdp:byebye\r\n\r\n",
            b"NOTIFY * HTTP/1.1\r\n\
                HOST: x\r\n\
                LOCATION: http://x/device.xml\r\n\
                NT: uuid:device-1\r\n\
                NTS: ssdp:update\r\n\
                USN: uuid:device-1\r\n\
                BOOTID.UPNP.ORG: 1\r\n\
                CONFIGID.UPNP.ORG: 1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n\
                CACHE-CONTROL: max-age=10\r\n\
                LOCATION: http://x/device.xml\r\n\
                SERVER: OS/1 UPnP/1.0 Product/1\r\n\
                ST: uuid:device-1\r\n\
                USN: uuid:device-1\r\n\r\n",
        ];

        for input in cases {
            assert_eq!(
                validate_message(&parse(input)),
                vec![SSDPEvent::MissingRequiredHeader]
            );
        }
    }

    #[test]
    fn test_invalid_notification_subtype() {
        let message = parse(
            b"NOTIFY * HTTP/1.1\r\n\
                HOST: x\r\n\
                NT: uuid:device-1\r\n\
                NTS: ssdp:unknown\r\n\
                USN: uuid:device-1\r\n\r\n",
        );
        let violations = validate_message(&message);

        assert_eq!(violations, vec![SSDPEvent::InvalidNotificationSubtype]);
    }

    #[test]
    fn test_semantic_violation_does_not_reject_message() {
        let message = parse(b"M-SEARCH * HTTP/1.1\r\nHOST: x\r\n\r\n");
        let violations = validate_message(&message);

        assert_eq!(violations, vec![SSDPEvent::MissingRequiredHeader]);
        match message {
            SSDPMessage::Request(request) => assert_eq!(request.headers.len(), 1),
            SSDPMessage::Response(_) => panic!("expected request"),
        }
    }
}
