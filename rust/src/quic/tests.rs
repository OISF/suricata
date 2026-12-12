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

use super::{QuicState, QuicType, QUIC_MAX_CRYPTO_BYTES, QUIC_MAX_RETAINED_HELLOS};
use crate::encryption::EncryptionHandling;
use crate::quic::crypto::test_packets::{
    initial, initial_plain, initial_with_token, retry, retry_with_version, varint,
};
use crate::quic::parser::QuicVersion;
use std::{ptr, time::Duration};

fn hello_with_snis(names: &[&str]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([0; 32]);
    body.extend([0, 0, 2, 0x13, 1, 1, 0]); // session, cipher, compression
    let mut ext = Vec::new();
    for name in names {
        let mut sni = ((name.len() + 3) as u16).to_be_bytes().to_vec();
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name.as_bytes());
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend(sni);
    }
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend(ext);
    let mut result = vec![1, 0, 0, body.len() as u8];
    result.extend(body);
    result
}

fn hello(name: &str) -> Vec<u8> {
    hello_with_snis(&[name])
}

fn padded_hello(name: &str, pad: usize) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([0; 32]);
    body.extend([0, 0, 2, 0x13, 1, 1, 0]);
    let name = name.as_bytes();
    let mut sni = ((name.len() + 3) as u16).to_be_bytes().to_vec();
    sni.push(0);
    sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni.extend_from_slice(name);
    let mut ext = vec![0, 0];
    ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    ext.extend_from_slice(&sni);
    ext.extend_from_slice(&[0, 21]);
    ext.extend_from_slice(&(pad as u16).to_be_bytes());
    ext.extend(std::iter::repeat_n(0, pad));
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut result = vec![1];
    result.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    result.extend_from_slice(&body);
    result
}

fn server_hello() -> Vec<u8> {
    let mut b = vec![2, 0, 0, 40, 3, 3];
    b.extend([0; 32]);
    b.extend([0, 0x13, 1, 0, 0, 0]);
    b
}

fn parse(state: &mut QuicState, packet: &[u8], client: bool, time: u64) {
    assert!(state.parse(packet, client, ptr::null_mut(), Duration::from_secs(time)));
}

fn names(state: &QuicState) -> Vec<&[u8]> {
    state
        .transactions
        .iter()
        .filter_map(|tx| tx.sni.as_deref())
        .collect()
}

fn run_packets(packets: Vec<(bool, Vec<u8>)>) -> QuicState {
    let mut state = QuicState::new();
    for (i, (client, packet)) in packets.iter().enumerate() {
        parse(&mut state, packet, *client, i as u64 + 1);
    }
    state
}

#[test]
fn three_interleaved_connections_reassemble_independently() {
    let mut s = QuicState::new();
    let messages = [hello("a.example"), hello("b.example"), hello("c.example")];
    for (i, message) in messages.iter().enumerate() {
        let d = [i as u8 + 1; 8];
        let c = [i as u8 + 11; 8];
        parse(
            &mut s,
            &initial(1, &d, &d, &c, 0, true, 0, &message[..20]),
            true,
            1,
        );
    }
    assert!(names(&s).is_empty());
    // A repeated tail cannot fill the gap between its first and last fragments.
    let a_tail = initial(
        1,
        &[1; 8],
        &[1; 8],
        &[11; 8],
        1,
        true,
        40,
        &messages[0][40..],
    );
    parse(&mut s, &a_tail, true, 2);
    parse(&mut s, &a_tail, true, 2);
    assert!(names(&s).is_empty());
    for (i, message) in messages.iter().enumerate().rev() {
        let d = [i as u8 + 1; 8];
        let c = [i as u8 + 11; 8];
        parse(
            &mut s,
            &initial(1, &d, &d, &c, 2, true, 20, &message[20..]),
            true,
            3,
        );
    }
    assert_eq!(
        names(&s),
        vec![b"c.example".as_slice(), b"b.example", b"a.example"]
    );
    assert_eq!(s.connections.len(), 3);
}

#[test]
fn server_cid_switch_preserves_initial_keys_and_other_connections() {
    let mut s = QuicState::new();
    let a = hello("a.example");
    let b = hello("b.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &a[..20]),
        true,
        1,
    );
    parse(
        &mut s,
        &initial(1, &[2; 8], &[2; 8], &[12; 8], 0, true, 0, &b[..20]),
        true,
        1,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
        false,
        2,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[21; 8], &[11; 8], 1, true, 20, &a[20..]),
        true,
        3,
    );
    assert!(s.connections[0].complete());
    assert!(!s.connections[1].complete());
    assert_eq!(
        s.encryption_flags(EncryptionHandling::ENCRYPTION_HANDLING_BYPASS),
        0
    );
    parse(
        &mut s,
        &initial(1, &[2; 8], &[2; 8], &[12; 8], 1, true, 20, &b[20..]),
        true,
        4,
    );
    assert_eq!(names(&s), vec![b"a.example".as_slice(), b"b.example"]);
}

#[test]
fn zero_length_client_ids_use_the_correct_server_initial_keys() {
    let mut s = QuicState::new();
    for i in 1..=2 {
        parse(
            &mut s,
            &initial(1, &[i; 8], &[i; 8], &[], 0, true, 0, &hello("zero.example")),
            true,
            1,
        );
    }
    for i in 1..=2 {
        parse(
            &mut s,
            &initial(1, &[i; 8], &[], &[i + 20; 8], 0, false, 0, &server_hello()),
            false,
            2,
        );
    }
    assert_eq!(s.connections.len(), 2);
    assert!(s.connections.iter().all(|c| c.complete()));
}

#[test]
fn retry_resets_only_its_connection_and_requires_integrity() {
    let mut s = QuicState::new();
    let a = hello("retry.example");
    let b = hello("other.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &a[..20]),
        true,
        1,
    );
    parse(
        &mut s,
        &initial(1, &[2; 8], &[2; 8], &[12; 8], 0, true, 0, &b[..20]),
        true,
        1,
    );
    let good = retry(&[11; 8], &[31; 8], &[1; 8]);
    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 1;
    parse(&mut s, &bad, false, 2);
    // Invalid Retry must not discard the original CRYPTO prefix.
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 1, true, 20, &a[20..]),
        true,
        3,
    );
    parse(&mut s, &good, false, 4);
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 2, true, 0, &a),
        true,
        5,
    );
    parse(
        &mut s,
        &initial(1, &[2; 8], &[2; 8], &[12; 8], 1, true, 20, &b[20..]),
        true,
        5,
    );
    assert_eq!(s.connections.len(), 2);
    assert_eq!(
        names(&s),
        vec![
            b"retry.example".as_slice(),
            b"retry.example",
            b"other.example"
        ]
    );
}

#[test]
fn forged_retry_does_not_strand_the_ignoring_client() {
    let mut s = QuicState::new();
    let h = hello("forged-retry.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    // A valid Retry, its tag is computable from the observed DCID, that the
    // real client never sees or honours: it keeps sending under its keys.
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 1, true, 0, &h),
        true,
        3,
    );
    assert_eq!(names(&s), vec![b"forged-retry.example".as_slice()]);
    assert_eq!(s.connections.len(), 1);
    // With the pre-Retry keys restored, a later genuine Retry still applies.
    parse(&mut s, &retry(&[11; 8], &[41; 8], &[1; 8]), false, 4);
    parse(
        &mut s,
        &initial(1, &[41; 8], &[41; 8], &[11; 8], 2, true, 0, &h),
        true,
        5,
    );
    assert_eq!(
        names(&s),
        vec![b"forged-retry.example".as_slice(), b"forged-retry.example"]
    );
}

#[test]
fn invalid_initial_and_capacity_limit_preserve_unfinished_connections() {
    let mut s = QuicState::new();
    s.max_connections = 2;
    let h = hello("bounded.example");
    for i in 1..=2 {
        parse(
            &mut s,
            &initial(1, &[i; 8], &[i; 8], &[i + 10; 8], 0, true, 0, &h[..20]),
            true,
            1,
        );
    }
    let mut invalid = initial(1, &[3; 8], &[3; 8], &[13; 8], 0, true, 0, &h);
    *invalid.last_mut().unwrap() ^= 1;
    parse(&mut s, &invalid, true, 2);
    parse(
        &mut s,
        &initial(1, &[3; 8], &[3; 8], &[13; 8], 1, true, 0, &h),
        true,
        2,
    );
    assert_eq!(s.connections.len(), 2);
    for i in 1..=2 {
        parse(
            &mut s,
            &initial(1, &[i; 8], &[i; 8], &[i + 10; 8], 1, true, 20, &h[20..]),
            true,
            3,
        );
    }
    assert_eq!(names(&s).len(), 2);
}

#[test]
fn idle_contexts_expire_without_expiring_active_connections() {
    let mut s = QuicState::new();
    s.idle_timeout = Duration::from_secs(10);
    let h = hello("expiry.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    parse(
        &mut s,
        &initial(1, &[2; 8], &[2; 8], &[12; 8], 0, true, 0, &h[..20]),
        true,
        8,
    );
    parse(
        &mut s,
        &initial(1, &[2; 8], &[2; 8], &[12; 8], 1, true, 20, &h[20..]),
        true,
        12,
    );
    assert_eq!(s.connections.len(), 1);
    assert_eq!(s.connections[0].client_scid, [12; 8]);
    assert_eq!(names(&s), vec![b"expiry.example".as_slice()]);
}

#[test]
fn greased_packets_are_ignored_after_ietf_context_expires() {
    let mut s = QuicState::new();
    s.idle_timeout = Duration::from_secs(10);
    let h = hello("grease.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    // A fixed-bit-cleared public header would look like gQUIC if the flow
    // forgot that it previously carried IETF QUIC.
    let mut packet = vec![0x09];
    packet.extend_from_slice(&[1; 8]);
    packet.extend_from_slice(&QuicVersion::Q043.0.to_be_bytes());
    packet.push(0);
    packet.extend_from_slice(&[0; 12]);
    packet.extend_from_slice(&[0; 16]);
    let before = s.transactions.len();
    parse(&mut s, &packet, true, 20);
    assert!(s.connections.is_empty());
    assert_eq!(s.transactions.len(), before);
}

#[test]
fn quic_v2_connections_are_independent() {
    let mut s = QuicState::new();
    let h = hello("v2.example");
    for i in 1..=2 {
        parse(
            &mut s,
            &initial(
                0x6b3343cf,
                &[i; 8],
                &[i; 8],
                &[i + 10; 8],
                0,
                true,
                0,
                &h[..20],
            ),
            true,
            1,
        );
    }
    for i in 1..=2 {
        parse(
            &mut s,
            &initial(
                0x6b3343cf,
                &[i; 8],
                &[i; 8],
                &[i + 10; 8],
                1,
                true,
                20,
                &h[20..],
            ),
            true,
            2,
        );
    }
    assert_eq!(names(&s).len(), 2);
    assert_eq!(s.connections.len(), 2);
}

#[test]
fn high_offset_fragment_only_buffers_its_bytes() {
    let mut s = QuicState::new();
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 16383, &[0x41]),
        true,
        1,
    );
    assert_eq!(s.connections.len(), 1);
    assert_eq!(s.connections[0].buffered_crypto(), 1);
    assert!(names(&s).is_empty());
}

#[test]
fn flow_crypto_budget_bounds_unfinished_connections() {
    let mut s = QuicState::new();
    let h = hello("budget.example");
    let tail = [0x41u8; 1100];
    for i in 0u8..64 {
        for (number, offset) in [(0u32, 0usize), (1, 2000), (2, 4000)] {
            let data = if offset == 0 { &h[..20] } else { &tail[..] };
            // The gap at offset 20 keeps the Hello unfinished while the flow fills up.
            parse(
                &mut s,
                &initial(
                    1,
                    &[i; 8],
                    &[i; 8],
                    &[i + 20; 8],
                    number,
                    true,
                    offset,
                    data,
                ),
                true,
                1,
            );
            let stored: usize = s.connections.iter().map(|c| c.buffered_crypto()).sum();
            assert!(stored <= QUIC_MAX_CRYPTO_BYTES);
        }
    }
    let stored: usize = s.connections.iter().map(|c| c.buffered_crypto()).sum();
    assert!(stored + 4096 > QUIC_MAX_CRYPTO_BYTES);
    assert!(s.connections.len() < 64);
    assert!(names(&s).is_empty());
}

#[test]
fn shared_client_ids_trial_decrypt_oldest_unfinished_first() {
    let mut s = QuicState::new();
    let h = hello("trial.example");
    for i in 0u8..5 {
        parse(
            &mut s,
            &initial(1, &[i; 8], &[i; 8], &[9; 8], 0, true, 0, &h[..20]),
            true,
            u64::from(i) + 1,
        );
    }
    assert_eq!(s.connections.len(), 5);
    // The oldest unfinished connection is tried first and completes.
    parse(
        &mut s,
        &initial(1, &[0; 8], &[99; 8], &[9; 8], 1, true, 20, &h[20..]),
        true,
        10,
    );
    assert_eq!(names(&s), vec![b"trial.example".as_slice()]);
    assert_eq!(s.connections.len(), 5);
    // The most recent connection can still be tried afterwards.
    parse(
        &mut s,
        &initial(1, &[4; 8], &[98; 8], &[9; 8], 1, true, 20, &h[20..]),
        true,
        11,
    );
    assert_eq!(names(&s).len(), 2);
    assert_eq!(s.connections.len(), 5);
}

#[test]
fn trial_failure_limit_allows_real_tail_and_new_connection() {
    let h = hello("limit-tail.example");
    let mut s = QuicState::new();
    s.max_failed_trials = 2;
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..45]),
        true,
        1,
    );
    for pn in 1..=2u32 {
        let mut bad = initial(1, &[1; 8], &[1; 8], &[11; 8], pn, true, 0, &h[..20]);
        *bad.last_mut().unwrap() ^= 1;
        parse(&mut s, &bad, true, u64::from(pn) + 1);
    }
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 3, true, 45, &h[45..]),
        true,
        4,
    );
    assert!(names(&s).contains(&b"limit-tail.example".as_slice()));

    let other = hello("limit-new.example");
    parse(
        &mut s,
        &initial(1, &[2; 8], &[2; 8], &[12; 8], 0, true, 0, &other[..20]),
        true,
        5,
    );
    for pn in 1..=2u32 {
        let mut bad = initial(1, &[2; 8], &[2; 8], &[12; 8], pn, true, 20, &other[20..]);
        *bad.last_mut().unwrap() ^= 1;
        parse(&mut s, &bad, true, u64::from(pn) + 5);
    }
    parse(
        &mut s,
        &initial(1, &[3; 8], &[3; 8], &[13; 8], 0, true, 0, &other),
        true,
        8,
    );
    assert!(names(&s).contains(&b"limit-new.example".as_slice()));
}

#[test]
fn trial_limit_caps_loose_candidates_after_threshold() {
    let h = hello("bounded-trials.example");
    let mut s = QuicState::new();
    s.max_failed_trials = 1;
    // Give every connection the same client SCID but a different Initial
    // DCID. A server Initial therefore has eight loose matches, but no exact
    // server SCID match until a server packet has been accepted.
    for i in 0u8..8 {
        let d = [i + 100; 8];
        parse(
            &mut s,
            &initial(1, &d, &d, &[7; 8], 0, true, 0, &h[..45]),
            true,
            u64::from(i) + 1,
        );
    }
    assert_eq!(s.connections.len(), 8);

    let mut bad = initial(
        1,
        &[7; 8],
        &[7; 8],
        &[99; 8],
        0,
        false,
        0,
        &server_hello()[..20],
    );
    *bad.last_mut().unwrap() ^= 1;
    parse(&mut s, &bad, false, 20);
    assert!(s.trial_limit_reached);

    let before = s.failed_trials;
    let mut bad = initial(
        1,
        &[7; 8],
        &[7; 8],
        &[99; 8],
        1,
        false,
        0,
        &server_hello()[..20],
    );
    *bad.last_mut().unwrap() ^= 1;
    parse(&mut s, &bad, false, 20);
    // The post-limit path tries at most four recent loose candidates.
    assert_eq!(s.failed_trials, before + 4);
    assert_eq!(s.connections.len(), 8);
}

#[test]
fn coalesced_failed_initials_raise_one_event_per_datagram() {
    let mut s = QuicState::new();
    let mut datagram = Vec::new();
    for i in 1..=5u8 {
        let mut packet = initial(
            1,
            &[i; 8],
            &[i; 8],
            &[i + 10; 8],
            0,
            true,
            0,
            &hello("x.example"),
        );
        // Break the AEAD tag so every coalesced Initial fails authentication.
        *packet.last_mut().unwrap() ^= 1;
        datagram.extend_from_slice(&packet);
    }
    parse(&mut s, &datagram, true, 1);
    assert_eq!(s.transactions.len(), 1);
    assert!(s.connections.is_empty());
}

#[test]
fn large_retained_hellos_do_not_hide_later_connections() {
    let mut s = QuicState::new();
    // Two maximum-size ClientHellos would exhaust a shared 128 KiB budget.
    let big = padded_hello("b.budget.example", 9000);
    for i in 1..=2u8 {
        parse(
            &mut s,
            &initial(1, &[i; 8], &[i; 8], &[i + 10; 8], 0, true, 0, &big),
            true,
            1,
        );
    }
    for c in &s.connections {
        assert_eq!(c.recorded_client_hello_len(), big.len());
    }
    // A later connection must still be reassembled and inspected.
    parse(
        &mut s,
        &initial(
            1,
            &[3; 8],
            &[3; 8],
            &[13; 8],
            0,
            true,
            0,
            &hello("eeee.budget.example"),
        ),
        true,
        2,
    );
    assert_eq!(s.connections.len(), 3);
    assert_eq!(names(&s).len(), 3);
}

#[test]
fn reused_ids_with_the_server_scid_as_dcid_start_a_new_connection() {
    let mut s = QuicState::new();
    let first = hello("aaaa.cidreuse.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &first),
        true,
        1,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
        false,
        2,
    );
    // The new connection uses the old server SCID as its DCID, so its Initial
    // keys derive from that DCID.
    let second = hello("eeee.cidreuse.example");
    parse(
        &mut s,
        &initial(1, &[21; 8], &[21; 8], &[11; 8], 1, true, 0, &second),
        true,
        3,
    );
    assert_eq!(
        names(&s),
        vec![
            b"aaaa.cidreuse.example".as_slice(),
            b"eeee.cidreuse.example"
        ]
    );
    assert_eq!(s.connections.len(), 1);
}

#[test]
fn server_initials_never_take_the_client_reuse_path() {
    let mut s = QuicState::new();
    let h = hello("spoofed-initial.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
        false,
        1,
    );
    // A forged server Initial sealed with keys derived from its own DCID
    // (the client's SCID). It authenticates nothing on this side and must
    // not touch the ClientHello still being reassembled.
    parse(
        &mut s,
        &initial(
            1,
            &[11; 8],
            &[11; 8],
            &[21; 8],
            0,
            false,
            0,
            &server_hello(),
        ),
        false,
        2,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 1, true, 20, &h[20..]),
        true,
        3,
    );
    assert_eq!(names(&s), vec![b"spoofed-initial.example".as_slice()]);
    assert_eq!(s.connections.len(), 1);
}

#[test]
fn shuffled_packet_frames_are_coalesced_before_limits() {
    let mut s = QuicState::new();
    let h = padded_hello("shuffled.example", 100);
    let mut offsets: Vec<usize> = (0..h.len()).collect();
    // Even offsets first create more than 32 disjoint ranges one at a time;
    // odd offsets then complete the same contiguous ClientHello.
    offsets.sort_by_key(|offset| (offset % 2, *offset));
    let mut plain = Vec::new();
    for offset in offsets {
        plain.push(6);
        plain.extend(varint(offset));
        plain.extend(varint(1));
        plain.push(h[offset]);
    }
    let packet = initial_plain(1, &[1; 8], &[1; 8], &[11; 8], 0, true, plain, &[]);
    parse(&mut s, &packet, true, 1);
    assert_eq!(names(&s), vec![b"shuffled.example".as_slice()]);
}

#[test]
fn conflicting_crypto_restarts_unfinished_hello() {
    let mut s = QuicState::new();
    let h = hello("conflict-restart.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 1, true, 0, &[0xff]),
        true,
        2,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 2, true, 0, &h),
        true,
        3,
    );
    assert_eq!(names(&s), vec![b"conflict-restart.example".as_slice()]);
}

#[test]
fn decoy_packets_preserve_real_hello_in_both_orders() {
    let h = hello("real.example");
    let d = [1u8; 8];
    let c = [11u8; 8];
    let ci = |pn, off: usize, bytes: &[u8]| (true, initial(1, &d, &d, &c, pn, true, off, bytes));
    let cases = vec![
        vec![ci(0, 10, &[0xff]), ci(1, 0, &h)],
        vec![ci(0, 0, &h[..45]), ci(1, 10, &[0xff]), ci(2, 45, &h[45..])],
        vec![
            ci(0, 45, &h[45..]),
            ci(1, h.len() - 1, &[0xff]),
            ci(2, 0, &h[..45]),
        ],
        vec![ci(0, 10, &[0xff]), ci(1, 0, &h[..45]), ci(2, 45, &h[45..])],
        vec![
            ci(0, 0, &h[..45]),
            ci(1, 0, &[1, 0, 1, 0, 3, 3]),
            ci(2, 45, &h[45..]),
        ],
        vec![
            ci(0, 45, &h[45..]),
            ci(1, 0, &[1, 0, 1, 0, 3, 3]),
            ci(2, 0, &h[..45]),
        ],
    ];
    for (case_index, packets) in cases.into_iter().enumerate() {
        let state = run_packets(packets);
        assert!(
            names(&state).contains(&b"real.example".as_slice()),
            "case {case_index} names: {:?}",
            names(&state)
        );
    }

    let decoy_hello = hello("decoy.example");
    for n in [4u8, 6] {
        for after in [false, true] {
            let dec = |i: u8| {
                (
                    true,
                    initial(
                        1,
                        &[i + 100; 8],
                        &[i + 100; 8],
                        &[],
                        0,
                        true,
                        0,
                        &decoy_hello[..20],
                    ),
                )
            };
            let mut packets = Vec::new();
            if !after {
                packets.extend((0..n).map(dec));
            }
            packets.push((true, initial(1, &d, &d, &[], 0, true, 0, &h[..45])));
            if after {
                packets.extend((0..n).map(dec));
            }
            packets.push((
                false,
                initial(1, &d, &[], &[99; 8], 0, false, 0, &server_hello()),
            ));
            packets.push((true, initial(1, &d, &[99; 8], &[], 1, true, 45, &h[45..])));
            let state = run_packets(packets);
            assert!(
                names(&state).contains(&b"real.example".as_slice()),
                "fan {} after {}: {:?}",
                n,
                after,
                names(&state)
            );
        }
    }
}

#[test]
fn matched_failed_initial_does_not_hide_coalesced_hello() {
    let mut s = QuicState::new();
    let h = hello("matched-coalesce.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    let mut junk = initial(1, &[1; 8], &[1; 8], &[11; 8], 1, true, 0, &h[..20]);
    *junk.last_mut().unwrap() ^= 1;
    let tail = initial(1, &[1; 8], &[1; 8], &[11; 8], 2, true, 20, &h[20..]);
    let mut datagram = junk;
    datagram.extend_from_slice(&tail);
    let before = s.transactions.len();
    parse(&mut s, &datagram, true, 2);
    assert_eq!(names(&s), vec![b"matched-coalesce.example".as_slice()]);
    assert_eq!(s.transactions.len(), before + 2);
}

#[test]
fn reused_ids_with_the_pre_retry_dcid_start_a_new_connection() {
    let mut s = QuicState::new();
    let first = hello("aaaa.cidreuse.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &first),
        true,
        1,
    );
    let good = retry(&[11; 8], &[31; 8], &[1; 8]);
    parse(&mut s, &good, false, 2);
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 1, true, 0, &first),
        true,
        3,
    );
    parse(
        &mut s,
        &initial(
            1,
            &[31; 8],
            &[11; 8],
            &[21; 8],
            0,
            false,
            0,
            &server_hello(),
        ),
        false,
        4,
    );
    // The new connection reuses the client's pre-Retry DCID.
    let second = hello("eeee.cidreuse.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 1, true, 0, &second),
        true,
        5,
    );
    // `aaaa` is logged for CH1 and for the post-Retry resend, then `eeee`.
    assert_eq!(
        names(&s),
        vec![
            b"aaaa.cidreuse.example".as_slice(),
            b"aaaa.cidreuse.example",
            b"eeee.cidreuse.example"
        ]
    );
    assert_eq!(s.connections.len(), 1);
}

#[test]
fn retransmitted_initial_refreshes_the_idle_timeout() {
    let mut s = QuicState::new();
    s.idle_timeout = Duration::from_secs(10);
    let h = hello("alive.example");
    let first = initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h);
    parse(&mut s, &first, true, 1);
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
        false,
        2,
    );
    parse(&mut s, &first, true, 8);
    assert_eq!(s.connections.len(), 1);
    parse(&mut s, &first, true, 15);
    assert_eq!(s.connections.len(), 1);
    assert_eq!(names(&s).len(), 1);
    let _ = h;
}

#[test]
fn coalesced_junk_initial_does_not_hide_the_real_one() {
    let mut s = QuicState::new();
    let real = hello("coalesce.example");
    let mut junk = initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &real);
    *junk.last_mut().unwrap() ^= 1;
    // Same DCID and SCID in one datagram: the keys derived for the junk
    // Initial are reused for the real one behind it.
    let mut datagram = junk;
    datagram.extend_from_slice(&initial(1, &[1; 8], &[1; 8], &[11; 8], 1, true, 0, &real));
    parse(&mut s, &datagram, true, 1);
    assert_eq!(names(&s), vec![b"coalesce.example".as_slice()]);
    assert_eq!(s.connections.len(), 1);
}

#[test]
fn same_key_reuse_with_a_changed_client_hello_is_flagged() {
    let mut s = QuicState::new();
    let first = hello("aaaa.cidreuse.example");
    let second = hello("eeee.cidreuse.example");
    let packet = initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &first);
    parse(&mut s, &packet, true, 1);
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
        false,
        2,
    );
    parse(&mut s, &packet, true, 3);
    // RFC 9000 2.2: changed CRYPTO data under the retained keys is a
    // protocol violation, not a new handshake.
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 1, true, 0, &second),
        true,
        4,
    );
    // The reusing Hello assembles from its own bytes.
    assert_eq!(
        names(&s),
        vec![
            b"aaaa.cidreuse.example".as_slice(),
            b"eeee.cidreuse.example"
        ]
    );
    assert_eq!(s.connections.len(), 1);
}

#[test]
fn same_key_reuse_without_its_own_bytes_does_not_mix_the_old_hello() {
    let mut s = QuicState::new();
    let first = hello("aaaa.cidreuse.example");
    let second = hello("eeee.cidreuse.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &first),
        true,
        1,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
        false,
        2,
    );
    // Retransmit the old Hello, then a reusing tail that needs its head.
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 1, true, 0, &first),
        true,
        3,
    );
    let split = second.len() - 10;
    parse(
        &mut s,
        &initial(
            1,
            &[1; 8],
            &[1; 8],
            &[11; 8],
            2,
            true,
            split,
            &second[split..],
        ),
        true,
        4,
    );
    // Only the old SNI: the new Hello cannot borrow the old transcript.
    assert_eq!(names(&s), vec![b"aaaa.cidreuse.example".as_slice()]);
}

#[test]
fn retransmitted_client_hello_does_not_start_a_new_connection() {
    let mut s = QuicState::new();
    let hello = hello("same.example");
    let packet = initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &hello);
    parse(&mut s, &packet, true, 1);
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[1; 8], 0, false, 0, &server_hello()),
        false,
        2,
    );
    parse(&mut s, &packet, true, 3);
    assert_eq!(names(&s), vec![b"same.example".as_slice()]);
    assert_eq!(s.connections.len(), 1);
}

#[test]
fn hello_retry_request_frame_crossing_the_first_hello_is_a_continuation() {
    let mut s = QuicState::new();
    let first = hello("hrr.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &first),
        true,
        1,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
        false,
        2,
    );
    // One CRYPTO frame resends CH1's last 20 bytes and starts CH2.
    let mut stream = first[first.len() - 20..].to_vec();
    stream.extend_from_slice(&hello("hrr2.example"));
    parse(
        &mut s,
        &initial(
            1,
            &[1; 8],
            &[21; 8],
            &[11; 8],
            1,
            true,
            first.len() - 20,
            &stream,
        ),
        true,
        3,
    );
    assert_eq!(s.connections.len(), 1);
    assert_eq!(names(&s), vec![b"hrr.example".as_slice()]);
    assert_eq!(s.transactions.len(), 2);
}

#[test]
fn hello_retry_request_continues_the_client_hello_stream() {
    let mut s = QuicState::new();
    let first = hello("hrr.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &first),
        true,
        1,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
        false,
        2,
    );
    // The second ClientHello continues the CRYPTO stream after the first one,
    // still protected with the original Initial keys.
    let second = hello("hrr2.example");
    parse(
        &mut s,
        &initial(
            1,
            &[1; 8],
            &[21; 8],
            &[11; 8],
            1,
            true,
            first.len(),
            &second,
        ),
        true,
        3,
    );
    assert_eq!(s.connections.len(), 1);
    assert_eq!(names(&s), vec![b"hrr.example".as_slice()]);
    // CH1 and the HRR transaction, no failed_decrypt for the continuation.
    assert_eq!(s.transactions.len(), 2);
    // The same second ClientHello split over two Initials is still a
    // continuation of the stream, not a new connection.
    let mut s = QuicState::new();
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &first),
        true,
        1,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
        false,
        2,
    );
    parse(
        &mut s,
        &initial(
            1,
            &[1; 8],
            &[21; 8],
            &[11; 8],
            1,
            true,
            first.len(),
            &second[..10],
        ),
        true,
        3,
    );
    parse(
        &mut s,
        &initial(
            1,
            &[1; 8],
            &[21; 8],
            &[11; 8],
            2,
            true,
            first.len() + 10,
            &second[10..],
        ),
        true,
        4,
    );
    assert_eq!(s.connections.len(), 1);
    assert_eq!(s.transactions.len(), 2);
}

#[test]
fn gquic_public_header_initial_keeps_being_tracked() {
    // Public headers carry the DCID before the version and have no
    // long-header form bit. Cover both Q043 and the older Q039 version.
    for version in [QuicVersion::Q043, QuicVersion::Q039] {
        let mut packet = vec![0x09];
        packet.extend_from_slice(&[1; 8]); // DCID
        packet.extend_from_slice(&version.0.to_be_bytes());
        packet.push(0); // packet number
        packet.extend_from_slice(&[0; 12]); // message authentication hash
        packet.extend_from_slice(&[0; 16]); // padding
        let mut s = QuicState::new();
        parse(&mut s, &packet, true, 1);
        assert_eq!(s.transactions.len(), 1);
        let tx = s.transactions.back().unwrap();
        assert_eq!(tx.header.ty, QuicType::Initial);
        assert_eq!(tx.header.version, version);
        assert!(!tx.header.flags.is_long);
    }
}

fn gquic_initial(dcid: &[u8], hello: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x09];
    packet.extend_from_slice(dcid);
    packet.extend_from_slice(&QuicVersion::Q043.0.to_be_bytes());
    packet.push(0);
    packet.extend_from_slice(&[0; 12]);
    packet.push(6);
    packet.extend(varint(0));
    packet.extend(varint(hello.len()));
    packet.extend_from_slice(hello);
    packet.extend_from_slice(&[0; 16]);
    packet
}

#[test]
fn keyless_contexts_are_evictable_at_capacity() {
    let mut s = QuicState::new();
    s.max_connections = 2;
    for i in 0..2u8 {
        let h = hello("gquic-keyless.example");
        parse(
            &mut s,
            &gquic_initial(&[i + 1; 8], &h),
            true,
            u64::from(i) + 1,
        );
    }
    assert_eq!(s.connections.len(), 2);
    let real = hello("real-ietf.example");
    parse(
        &mut s,
        &initial(1, &[9; 8], &[9; 8], &[19; 8], 0, true, 0, &real),
        true,
        3,
    );
    assert!(names(&s).contains(&b"real-ietf.example".as_slice()));
    assert_eq!(s.connections.len(), 2);
}

// Rust-only tests pass a null parser state. End-to-end tests exercise the real C API.
#[no_mangle]
extern "C" fn SCAppLayerParserStateSetFlag(_: *mut suricata_sys::sys::AppLayerParserState, _: u16) {
    panic!("Rust tests must not call the C parser-state API");
}

#[test]
fn encrypted_cid_rotation_after_hello_does_not_create_new_transactions() {
    let mut s = QuicState::new();
    parse(
        &mut s,
        &initial(
            1,
            &[1; 8],
            &[1; 8],
            &[11; 8],
            0,
            true,
            0,
            &hello("done.example"),
        ),
        true,
        1,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
        false,
        2,
    );
    let count = s.transactions.len();
    let mut handshake = vec![0xe0, 0, 0, 0, 1, 8];
    handshake.extend([99; 8]);
    handshake.push(8);
    handshake.extend([11; 8]);
    handshake.push(20);
    handshake.extend([0; 20]);
    parse(&mut s, &handshake, true, 3);
    assert_eq!(s.transactions.len(), count);
    assert_eq!(
        s.encryption_flags(EncryptionHandling::ENCRYPTION_HANDLING_TRACK_ONLY),
        crate::applayer::APP_LAYER_PARSER_NO_INSPECTION_PAYLOAD
    );
    assert_eq!(
        s.encryption_flags(EncryptionHandling::ENCRYPTION_HANDLING_FULL),
        0
    );
}

#[test]
fn missing_server_initial_uses_retained_keys_with_shared_client_ids() {
    for version in [1, 0x6b3343cf] {
        for client in [vec![11; 8], Vec::new()] {
            let mut s = QuicState::new();
            let messages = [hello("a.example"), hello("b.example")];
            for (i, h) in messages.iter().enumerate() {
                let dcid = [i as u8 + 1; 8];
                parse(
                    &mut s,
                    &initial(version, &dcid, &dcid, &client, 0, true, 0, &h[..20]),
                    true,
                    1,
                );
            }
            // Both server Initials are absent. Each client has changed its DCID,
            // but still protects Initials with the original connection's keys.
            for (i, h) in messages.iter().enumerate().rev() {
                parse(
                    &mut s,
                    &initial(
                        version,
                        &[i as u8 + 1; 8],
                        &[i as u8 + 21; 8],
                        &client,
                        1,
                        true,
                        20,
                        &h[20..],
                    ),
                    true,
                    2,
                );
            }
            assert_eq!(names(&s), vec![b"b.example".as_slice(), b"a.example"]);
            assert_eq!(s.connections.len(), 2);
        }
    }
}

#[test]
fn shared_client_id_trial_failure_still_admits_new_connections() {
    for complete_client in [false, true] {
        let mut s = QuicState::new();
        let a = hello("old.example");
        let b = hello("new.example");
        let first = if complete_client { &a[..] } else { &a[..20] };
        parse(
            &mut s,
            &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, first),
            true,
            1,
        );
        parse(
            &mut s,
            &initial(1, &[2; 8], &[2; 8], &[11; 8], 0, true, 0, &b),
            true,
            2,
        );
        assert_eq!(s.connections.len(), 2);
        // Completed loose candidates must still be decrypted before ignoring a
        // retransmission, and must not suppress a new connection with this SCID.
        parse(
            &mut s,
            &initial(1, &[1; 8], &[21; 8], &[11; 8], 1, true, 20, &a[20..]),
            true,
            3,
        );
        let expected = if complete_client {
            vec![b"old.example".as_slice(), b"new.example"]
        } else {
            vec![b"new.example".as_slice(), b"old.example"]
        };
        assert_eq!(names(&s), expected);
        assert_eq!(s.connections.len(), 2);
    }
}

#[test]
fn learned_server_id_keeps_strict_client_initial_matching() {
    let mut s = QuicState::new();
    let h = hello("strict.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
        false,
        2,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[99; 8], &[11; 8], 1, true, 20, &h[20..]),
        true,
        3,
    );
    assert!(names(&s).is_empty());
    parse(
        &mut s,
        &initial(1, &[1; 8], &[21; 8], &[11; 8], 2, true, 20, &h[20..]),
        true,
        4,
    );
    assert_eq!(names(&s), vec![b"strict.example".as_slice()]);
    assert_eq!(s.connections.len(), 1);
}

#[test]
fn legacy_retry_reuses_the_only_context() {
    for version in [0xff00_001b, 0xff00_001c] {
        let mut s = QuicState::new();
        s.max_connections = 1;
        let h = hello("draft-retry.example");
        parse(
            &mut s,
            &initial(version, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h),
            true,
            1,
        );
        let good = retry_with_version(version, &[11; 8], &[31; 8], &[1; 8]);
        parse(&mut s, &good, false, 2);
        parse(
            &mut s,
            &initial_with_token(
                version,
                &[31; 8],
                &[31; 8],
                &[11; 8],
                1,
                true,
                0,
                &h,
                b"retry-token",
            ),
            true,
            3,
        );
        parse(
            &mut s,
            &initial(
                version,
                &[31; 8],
                &[11; 8],
                &[21; 8],
                0,
                false,
                0,
                &server_hello(),
            ),
            false,
            4,
        );
        assert_eq!(
            names(&s),
            vec![b"draft-retry.example".as_slice(), b"draft-retry.example"]
        );
        assert_eq!(s.connections.len(), 1);
        assert!(s.connections[0].complete());
    }
}

#[test]
fn legacy_retry_integrity_failures_preserve_parallel_handshakes() {
    for version in [0xff00_001b, 0xff00_001c] {
        let mut s = QuicState::new();
        let a = hello("retry.example");
        let b = hello("other.example");
        // The same client SCID requires the original DCID to disambiguate Retry.
        parse(
            &mut s,
            &initial(version, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &a[..20]),
            true,
            1,
        );
        parse(
            &mut s,
            &initial(version, &[2; 8], &[2; 8], &[11; 8], 0, true, 0, &b[..20]),
            true,
            1,
        );
        let good = retry_with_version(version, &[11; 8], &[31; 8], &[1; 8]);
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 1;
        let wrong_odcid = retry_with_version(version, &[11; 8], &[31; 8], &[99; 8]);
        parse(&mut s, &bad, false, 2);
        parse(&mut s, &wrong_odcid, false, 2);
        // Both rejected Retry packets leave the buffered prefix intact.
        parse(
            &mut s,
            &initial(version, &[1; 8], &[1; 8], &[11; 8], 1, true, 20, &a[20..]),
            true,
            3,
        );
        assert_eq!(names(&s), vec![b"retry.example".as_slice()]);
        parse(&mut s, &good, false, 4);
        parse(
            &mut s,
            &initial_with_token(
                version,
                &[31; 8],
                &[31; 8],
                &[11; 8],
                2,
                true,
                0,
                &a[..20],
                b"retry-token",
            ),
            true,
            5,
        );
        // A repeated Retry must not clear the post-Retry CRYPTO prefix.
        parse(&mut s, &good, false, 6);
        parse(
            &mut s,
            &initial_with_token(
                version,
                &[31; 8],
                &[31; 8],
                &[11; 8],
                3,
                true,
                20,
                &a[20..],
                b"retry-token",
            ),
            true,
            7,
        );
        parse(
            &mut s,
            &initial(version, &[2; 8], &[2; 8], &[11; 8], 1, true, 20, &b[20..]),
            true,
            8,
        );
        assert_eq!(
            names(&s),
            vec![
                b"retry.example".as_slice(),
                b"retry.example",
                b"other.example"
            ]
        );
        assert_eq!(s.connections.len(), 2);
    }
}

#[test]
fn version_negotiation_after_initial_remains_visible() {
    use crate::quic::parser::QuicType;
    for version in [1, 0x6b3343cf] {
        let mut s = QuicState::new();
        parse(
            &mut s,
            &initial(
                version,
                &[1; 8],
                &[1; 8],
                &[11; 8],
                0,
                true,
                0,
                &hello("vn.example"),
            ),
            true,
            1,
        );
        let mut vn = vec![0x80, 0, 0, 0, 0, 8];
        vn.extend([11; 8]);
        vn.push(8);
        vn.extend([1; 8]);
        vn.extend(1u32.to_be_bytes());
        let n = s.transactions.len();
        parse(&mut s, &vn, false, 2);
        assert_eq!(s.transactions.len(), n + 1);
        let tx = s.transactions.back().unwrap();
        assert_eq!(tx.header.ty, QuicType::VersionNegotiation);
        assert_eq!(tx.header.version_buf, [0; 4]);
        assert!(!tx.client);
        assert_eq!(s.connections.len(), 1);
    }
}

/// A Retry is only evidence of the server's intent until a packet
/// authenticates with its keys: the tag is computable by anyone who saw the
/// original DCID. When a forged Retry (valid tag, unseen by both endpoints)
/// is adopted before the real server's first Initial, that Initial and the
/// client's continuation authenticate with the pre-Retry keys, revoke the
/// Retry, and complete the split ClientHello without waiting for a
/// retransmission. Regression probe from the MR 378 review.
#[test]
fn forged_retry_before_the_real_server_initial_does_not_blind_the_flow() {
    let mut s = QuicState::new();
    let h = hello("forged-retry.example");
    // ClientHello split over two Initials (e.g. a post-quantum key share).
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    // Valid-tag Retry seen only by the sensor; client and server never see it.
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    // The real server answers under the original keys and sets its SCID ...
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
        false,
        3,
    );
    // ... and the client sends the rest of its ClientHello to that SCID.
    parse(
        &mut s,
        &initial(1, &[1; 8], &[21; 8], &[11; 8], 1, true, 20, &h[20..]),
        true,
        4,
    );
    assert_eq!(names(&s), vec![b"forged-retry.example".as_slice()]);
}

/// The same flow without the Retry, as the control for the probe above.
#[test]
fn split_hello_answered_by_server_without_retry() {
    let mut s = QuicState::new();
    let h = hello("forged-retry.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
        false,
        3,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[21; 8], &[11; 8], 1, true, 20, &h[20..]),
        true,
        4,
    );
    assert_eq!(names(&s), vec![b"forged-retry.example".as_slice()]);
}

/// A single Initial under the Retry keys is not evidence of the Retry: the
/// keys derive from the Retry SCID, which the forger chose. The snapshot of
/// the pre-Retry state must therefore survive such a packet, and the real
/// server's (or client's) original-keys packet still revokes the Retry.
/// Regression probes from the MR 378 review (`forged-retry-confirm`).
#[test]
fn forged_retry_not_confirmed_by_a_forged_client_initial() {
    let mut s = QuicState::new();
    let h = hello("forged-retry.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    // A forged empty Initial under the Retry keys.
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 9, true, 0, &[]),
        true,
        3,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
        false,
        4,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[21; 8], &[11; 8], 1, true, 20, &h[20..]),
        true,
        5,
    );
    assert_eq!(names(&s), vec![b"forged-retry.example".as_slice()]);
}

#[test]
fn client_revoke_restores_real_server_matching() {
    let mut s = QuicState::new();
    let h = hello("revoke-server.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    // A forged server Initial learns an attacker-chosen server SCID.
    parse(
        &mut s,
        &initial(1, &[31; 8], &[11; 8], &[31; 8], 9, false, 0, &[]),
        false,
        3,
    );
    // A client retransmission under the original keys revokes the Retry.
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 1, true, 0, &h[..20]),
        true,
        4,
    );
    // The real server must still match after that client-triggered revoke.
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
        false,
        5,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[21; 8], &[11; 8], 1, true, 20, &h[20..]),
        true,
        6,
    );
    assert_eq!(names(&s), vec![b"revoke-server.example".as_slice()]);
    assert!(s
        .transactions
        .iter()
        .any(|tx| !tx.client && tx.header.scid == vec![21; 8]));
}

#[test]
fn forged_retry_not_confirmed_by_a_forged_server_initial() {
    let mut s = QuicState::new();
    let h = hello("forged-retry.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    parse(
        &mut s,
        &initial(1, &[31; 8], &[11; 8], &[31; 8], 9, false, 0, &[]),
        false,
        3,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
        false,
        4,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[21; 8], &[11; 8], 1, true, 20, &h[20..]),
        true,
        5,
    );
    assert_eq!(names(&s), vec![b"forged-retry.example".as_slice()]);
}

/// The decoy case: a complete ClientHello under the forged Retry keys is
/// inspected and flagged while unconfirmed. A later pre-Retry Initial must
/// still recover the real hello as an additional record.
#[test]
fn forged_retry_decoy_hello_is_logged_and_real_hello_recovers() {
    let mut s = QuicState::new();
    let h = hello("forged-retry.example");
    let d = hello("decoy.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 9, true, 0, &d),
        true,
        3,
    );
    assert_eq!(names(&s), vec![b"decoy.example".as_slice()]);
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
        false,
        4,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[21; 8], &[11; 8], 1, true, 20, &h[20..]),
        true,
        5,
    );
    let got: Vec<String> = names(&s)
        .iter()
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .collect();
    assert_eq!(
        got,
        vec![
            "decoy.example".to_string(),
            "forged-retry.example".to_string()
        ],
        "logged: {:?}",
        got
    );
}

/// A ClientHello under the Retry keys that repeats the pre-Retry server
/// name is what a real client's post-Retry retransmission looks like: it
/// must be recorded at once, with no server packet and no revoke waiting.
#[test]
fn same_length_decoy_with_incomplete_retry_snapshot_is_inspected() {
    let mut s = QuicState::new();
    let h = hello("forged-retry.example");
    let d = hello("attacker.example.com");
    assert_eq!(h.len(), d.len());
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 9, true, 0, &d),
        true,
        3,
    );
    assert_eq!(names(&s), vec![b"attacker.example.com".as_slice()]);
    assert!(!s.connections[0].retry_released());
}

#[test]
fn incomplete_retry_snapshot_inspects_complete_hello() {
    let mut s = QuicState::new();
    let h = hello("forged-retry.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 9, true, 0, &h),
        true,
        3,
    );
    assert_eq!(names(&s), vec![b"forged-retry.example".as_slice()]);
    assert!(!s.connections[0].retry_released());
}

#[test]
fn forged_retry_ping_does_not_release_complete_hello_hold() {
    let mut s = QuicState::new();
    let h = hello("forged-retry.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    let transactions = s.transactions.len();
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 9, true, 0, &[]),
        true,
        3,
    );
    // A partial held record does not itself raise retry_unconfirmed.
    assert_eq!(s.transactions.len(), transactions);
    assert!(!s.connections[0].retry_released());
}

#[test]
fn same_length_decoy_with_complete_retry_snapshot_is_inspected() {
    let mut s = QuicState::new();
    let h = hello("forged-retry.example");
    let d = hello("attacker.example.com");
    assert_eq!(h.len(), d.len());
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 9, true, 0, &d),
        true,
        3,
    );
    assert_eq!(
        names(&s),
        vec![b"forged-retry.example".as_slice(), b"attacker.example.com"]
    );
    assert!(!s.connections[0].retry_released());
}

#[test]
fn split_retransmit_with_certified_sni_releases_the_hold() {
    let mut s = QuicState::new();
    let h = hello("honored-retry.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 1, true, 0, &h[..20]),
        true,
        3,
    );
    assert!(!s.connections[0].retry_released());
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 2, true, 20, &h[20..]),
        true,
        4,
    );
    assert!(s.connections[0].retry_released());
    assert_eq!(
        names(&s),
        vec![
            b"honored-retry.example".as_slice(),
            b"honored-retry.example"
        ]
    );
}

#[test]
fn incomplete_post_retry_hello_does_not_hide_server_hello() {
    let mut s = QuicState::new();
    let h = hello("missing-fragment.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 1, true, 0, &h[..20]),
        true,
        3,
    );
    parse(
        &mut s,
        &initial(
            1,
            &[31; 8],
            &[11; 8],
            &[21; 8],
            0,
            false,
            0,
            &server_hello(),
        ),
        false,
        4,
    );
    assert!(s
        .transactions
        .iter()
        .any(|tx| !tx.client && tx.header.scid == vec![21; 8]));
    // Completing the client hello still inspects it after the server record.
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 2, true, 0, &h),
        true,
        5,
    );
    assert!(names(&s).contains(&b"missing-fragment.example".as_slice()));
}

#[test]
fn honest_split_retry_releases_server_without_extra_event() {
    let mut s = QuicState::new();
    let h = hello("honest-split-server.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 1, true, 0, &h[..20]),
        true,
        3,
    );
    parse(
        &mut s,
        &initial(
            1,
            &[31; 8],
            &[11; 8],
            &[21; 8],
            0,
            false,
            0,
            &server_hello(),
        ),
        false,
        4,
    );
    assert!(s
        .transactions
        .iter()
        .any(|tx| !tx.client && tx.header.scid == vec![21; 8]));
    let before = s.transactions.len();
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 2, true, 20, &h[20..]),
        true,
        5,
    );
    // The held fragment and completed hello are recorded; no separate
    // retry_unconfirmed transaction is added for this honest Retry.
    assert_eq!(s.transactions.len(), before + 2);
    assert_eq!(names(&s).len(), 2);
}

#[test]
fn uncertified_hello_settles_policy_and_retransmission() {
    let mut s = QuicState::new();
    let h = hello("settled-retry.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 1, true, 0, &h),
        true,
        3,
    );
    assert!(!s.connections[0].retry_released());
    parse(
        &mut s,
        &initial(
            1,
            &[31; 8],
            &[11; 8],
            &[21; 8],
            0,
            false,
            0,
            &server_hello(),
        ),
        false,
        4,
    );
    assert!(s.connections[0].settled());
    assert!(!s.connections[0].complete());
    assert_eq!(
        s.encryption_flags(EncryptionHandling::ENCRYPTION_HANDLING_TRACK_ONLY),
        0
    );
    assert_eq!(
        s.encryption_flags(EncryptionHandling::ENCRYPTION_HANDLING_BYPASS),
        0
    );
    let before = s.transactions.len();
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 2, true, 0, &h),
        true,
        5,
    );
    assert_eq!(s.transactions.len(), before);
    s.connections[0].release_retry();
    assert!(s.connections[0].complete());
    assert_ne!(
        s.encryption_flags(EncryptionHandling::ENCRYPTION_HANDLING_TRACK_ONLY),
        0
    );
    assert_ne!(
        s.encryption_flags(EncryptionHandling::ENCRYPTION_HANDLING_BYPASS),
        0
    );
}

#[test]
fn forged_retry_server_hello_does_not_hide_real_hello() {
    for (server_first, tail_dcid) in [(false, 1), (true, 21), (false, 21)] {
        let mut s = QuicState::new();
        let h = hello("evil.example");
        let d = hello("decoy.example");
        parse(
            &mut s,
            &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
            true,
            1,
        );
        parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
        parse(
            &mut s,
            &initial(1, &[31; 8], &[31; 8], &[11; 8], 9, true, 0, &d),
            true,
            3,
        );
        parse(
            &mut s,
            &initial(
                1,
                &[31; 8],
                &[11; 8],
                &[41; 8],
                0,
                false,
                0,
                &server_hello(),
            ),
            false,
            3,
        );
        let bypass = s.encryption_flags(EncryptionHandling::ENCRYPTION_HANDLING_BYPASS) != 0;
        if server_first {
            parse(
                &mut s,
                &initial(1, &[1; 8], &[11; 8], &[21; 8], 0, false, 0, &server_hello()),
                false,
                4,
            );
        }
        parse(
            &mut s,
            &initial(1, &[1; 8], &[tail_dcid; 8], &[11; 8], 1, true, 20, &h[20..]),
            true,
            5,
        );
        assert!(
            names(&s).contains(&b"evil.example".as_slice()),
            "server_first={server_first}, tail_dcid={tail_dcid}: {:?}",
            names(&s)
        );
        assert!(!bypass, "uncertified hello enabled bypass");
    }
}

#[test]
fn duplicate_original_initial_is_compared_before_restart() {
    let mut s = QuicState::new();
    let h = hello("duplicate-original.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 1, true, 0, &h),
        true,
        3,
    );
    let before = s.transactions.len();
    // A delayed copy of the original Initial must not restart the context.
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 2, true, 0, &h),
        true,
        4,
    );
    assert_eq!(s.transactions.len(), before);
    // The following ServerHello still uses the Retry keys and is inspected.
    parse(
        &mut s,
        &initial(
            1,
            &[31; 8],
            &[11; 8],
            &[21; 8],
            0,
            false,
            0,
            &server_hello(),
        ),
        false,
        5,
    );
    assert!(s
        .transactions
        .iter()
        .any(|tx| !tx.client && tx.header.scid == vec![21; 8]));
}

#[test]
fn held_retry_transactions_share_flow_byte_budget() {
    let mut s = QuicState::new();
    let h = hello("budget-retry.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    // The pre-Retry CRYPTO snapshot is retained even though the current
    // reassembly was reset by Retry.
    assert_eq!(s.connections[0].buffered_crypto(), 20);
    let mut data = vec![0u8; 5000];
    // A ClientHello whose declared length exceeds these bytes keeps
    // reassembly from parsing them while making each held packet large enough
    // to exercise the byte budget before the 32-entry limit.
    data[..4].copy_from_slice(&[1, 0, 0x13, 0x88]);
    for number in 0..40 {
        parse(
            &mut s,
            &initial(1, &[31; 8], &[11; 8], &[31; 8], number, false, 0, &data),
            false,
            3,
        );
        let retained: usize = s.connections.iter().map(|c| c.retained_bytes()).sum();
        assert!(
            retained <= QUIC_MAX_CRYPTO_BYTES,
            "retained {retained} bytes exceeds {}",
            QUIC_MAX_CRYPTO_BYTES
        );
    }
}

#[test]
fn forged_retry_revokes_after_complete_hello_decoy() {
    let mut s = QuicState::new();
    let h = hello("forged-retry.example");
    let d = hello("attacker.example.com");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    assert!(s.connections[0].unconfirmed());
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 0, true, 0, &d),
        true,
        3,
    );
    assert!(!s.connections[0].retry_released());
    assert_eq!(
        names(&s),
        vec![b"forged-retry.example".as_slice(), b"attacker.example.com"]
    );
    let transactions = s.transactions.len();
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 1, true, 0, &h),
        true,
        4,
    );
    assert!(!s.connections[0].unconfirmed());
    // The already logged real hello is not duplicated; the flagged decoy
    // remains as an additional record.
    assert_eq!(
        names(&s),
        vec![b"forged-retry.example".as_slice(), b"attacker.example.com"]
    );
    // The uncertified decoy inspection already emitted the one event.
    assert_eq!(s.transactions.len(), transactions);
}

#[test]
fn duplicate_server_name_after_certified_prefix_is_inspected() {
    let mut s = QuicState::new();
    let name = "forged-retry.example";
    let attacker = "attacker.example.com";
    // The padding makes the real hello and the duplicate-SNI decoy the same
    // total length. Only the prefix through the real SNI was seen before
    // Retry; the decoy replaces the unseen suffix with an attacker SNI.
    let real = padded_hello(name, attacker.len() + 5);
    let decoy = hello_with_snis(&[name, attacker]);
    assert_eq!(real.len(), decoy.len());
    let prefix_len = hello(name).len();
    assert_eq!(&real[..prefix_len], &decoy[..prefix_len]);
    parse(
        &mut s,
        &initial(
            1,
            &[1; 8],
            &[1; 8],
            &[11; 8],
            0,
            true,
            0,
            &real[..prefix_len],
        ),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 9, true, 0, &decoy),
        true,
        3,
    );
    assert_eq!(names(&s), vec![b"attacker.example.com".as_slice()]);
    assert!(!s.connections[0].retry_released());
}

#[test]
fn truncated_post_retry_hello_is_inspected() {
    let mut s = QuicState::new();
    let name = "forged-retry.example";
    let attacker = "attacker.example.com";
    let real = padded_hello(name, attacker.len() + 5);
    let decoy = hello_with_snis(&[name, attacker]);
    let prefix_len = hello(name).len();
    assert_eq!(real.len(), decoy.len());
    assert_eq!(&real[..prefix_len], &decoy[..prefix_len]);
    parse(
        &mut s,
        &initial(
            1,
            &[1; 8],
            &[1; 8],
            &[11; 8],
            0,
            true,
            0,
            &real[..prefix_len],
        ),
        true,
        1,
    );

    // Fill the retained-hello budget so the post-Retry copy stops exactly at
    // the certified prefix, before the decoy's second SNI extension.
    let mut remaining = QUIC_MAX_RETAINED_HELLOS - prefix_len;
    let mut id = 2u8;
    while remaining > 0 {
        let wanted = remaining.min(50000);
        let big_name = format!("budget-{id}.example");
        let base = hello(&big_name).len();
        assert!(wanted >= base + 4);
        let big = padded_hello(&big_name, wanted - base - 4);
        assert_eq!(big.len(), wanted);
        parse(
            &mut s,
            &initial(1, &[id; 8], &[id; 8], &[id + 10; 8], 0, true, 0, &big),
            true,
            2,
        );
        remaining -= wanted;
        id += 1;
    }
    let retained: usize = s
        .connections
        .iter()
        .map(|c| c.recorded_client_hello_len())
        .sum();
    assert_eq!(QUIC_MAX_RETAINED_HELLOS - retained, prefix_len);
    let visible = names(&s).len();

    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 3);
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 9, true, 0, &decoy),
        true,
        4,
    );
    assert_eq!(names(&s).len(), visible + 1);
    assert!(names(&s).contains(&b"attacker.example.com".as_slice()));
    assert!(!s.connections[0].retry_released());
}

#[test]
fn pending_tx_budget_counts_frame_allocations() {
    let mut s = QuicState::new();
    let h = hello("memory.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    let before = s.connections[0].retained_bytes();
    parse(
        &mut s,
        &initial(1, &[31; 8], &[31; 8], &[11; 8], 9, true, 0, &[]),
        true,
        3,
    );
    let after = s.connections[0].retained_bytes();
    assert!(after - before >= std::mem::size_of::<crate::quic::frames::Frame>());
}

#[test]
fn large_pieces_with_swapped_tail_preserve_real_hello() {
    let h = padded_hello("real.example", 1628);
    assert_eq!(h.len(), 1700);
    let mut order: Vec<usize> = (0..34).collect();
    order.swap(32, 33);
    let mut packets = Vec::new();
    for (pn, i) in order.into_iter().enumerate() {
        packets.push((
            true,
            initial(
                1,
                &[1; 8],
                &[1; 8],
                &[11; 8],
                pn as u32,
                true,
                i * 50,
                &h[i * 50..(i + 1) * 50],
            ),
        ));
    }
    let state = run_packets(packets);
    assert!(names(&state).contains(&b"real.example".as_slice()));
}

#[test]
fn single_decoy_at_each_piece_boundary_preserves_real_hello() {
    let h = hello("real.example");
    let dec = hello("decoy.example");
    let d = [1u8; 8];
    let c = [11u8; 8];
    for (name, pieces) in [
        ("whole", vec![(0usize, h.len())]),
        ("halves", vec![(0, 45), (45, h.len())]),
        ("tail-first", vec![(45, h.len()), (0, 45)]),
        ("three", vec![(0, 45), (45, 60), (60, h.len())]),
        ("three:1,3,2", vec![(0, 45), (60, h.len()), (45, 60)]),
        ("three:3,2,1", vec![(60, h.len()), (45, 60), (0, 45)]),
    ] {
        for dl in [20usize, 44, 45, 60, 70, 100] {
            for decoy_position in 0..pieces.len() {
                let mut packets = Vec::new();
                for (k, (a, b)) in pieces.iter().enumerate() {
                    if k == decoy_position {
                        let mut x = dec[..dl.min(dec.len() - 1)].to_vec();
                        x[10] = k as u8 + 1;
                        packets.push((true, initial(1, &d, &d, &c, 100 + k as u32, true, 0, &x)));
                    }
                    packets.push((
                        true,
                        initial(1, &d, &d, &c, k as u32, true, *a as u64 as _, &h[*a..*b]),
                    ));
                }
                let state = run_packets(packets);
                assert!(
                    names(&state).contains(&b"real.example".as_slice()),
                    "{name} decoy={dl} position={decoy_position}: {:?}",
                    names(&state)
                );
            }
        }
    }
}

#[test]
fn trial_limit_reset_is_time_bounded() {
    let mut s = QuicState::new();
    s.trial_limit_reached = true;
    s.failed_trials = 128;
    s.trial_limit_reset_at = Some(Duration::from_secs(1));
    s.maybe_reset_trial_limit(Duration::from_millis(999));
    assert!(s.trial_limit_reached);
    s.maybe_reset_trial_limit(Duration::from_secs(1));
    assert!(!s.trial_limit_reached);
    assert_eq!(s.failed_trials, 0);
    assert_eq!(s.trial_limit_reset_at, None);
}

#[test]
fn long_decoys_and_tail_first_preserve_real_hello() {
    let h = hello("real.example");
    let dec = hello("decoy.example");
    let d = [1u8; 8];
    let c = [11u8; 8];
    for n in [1u32, 9, 20] {
        for kind in [
            "decoys,halves",
            "decoys,tail-first",
            "decoys,whole",
            "half,decoys,tail",
        ] {
            let decoy = |i: u32| {
                let mut x = dec[..60].to_vec();
                x[10] = i as u8 + 1;
                x[11] = 0x80 | (i >> 8) as u8;
                initial(1, &d, &d, &c, 100 + i, true, 0, &x)
            };
            let i = |pn: u32, off: usize, b: &[u8]| initial(1, &d, &d, &c, pn, true, off, b);
            let mut packets = Vec::new();
            if kind.starts_with("half") {
                packets.push((true, i(0, 0, &h[..45])));
            }
            for k in 0..n {
                packets.push((true, decoy(k)));
            }
            match kind {
                "decoys,whole" => packets.push((true, i(1, 0, &h))),
                "decoys,halves" => {
                    packets.push((true, i(1, 0, &h[..45])));
                    packets.push((true, i(2, 45, &h[45..])));
                }
                "decoys,tail-first" => {
                    packets.push((true, i(1, 45, &h[45..])));
                    packets.push((true, i(2, 0, &h[..45])));
                }
                _ => packets.push((true, i(2, 45, &h[45..]))),
            }
            let state = run_packets(packets);
            assert!(
                names(&state).contains(&b"real.example".as_slice()),
                "decoys={n} {kind}: {:?}",
                names(&state)
            );
        }
    }
}

#[test]
fn trial_limit_recovers_real_connection_after_newer_connections() {
    let h = hello("real.example");
    let dec = hello("decoy.example");
    let d = [1u8; 8];
    for fan in [4u8, 8] {
        for order in ["bad first", "bad last"] {
            let mut s = QuicState::new();
            let mut t = 1u64;
            let mut parse_at = |s: &mut QuicState, b: &[u8], c: bool| {
                t += 1;
                parse(s, b, c, t / 50 + 1);
            };
            let run_bad = |p: &mut dyn FnMut(&mut QuicState, &[u8], bool), s: &mut QuicState| {
                for i in 0..128u32 {
                    let mut b = initial(1, &d, &d, &[], 2 + i % 60, true, 45, &h[45..]);
                    *b.last_mut().unwrap() ^= 0xff;
                    p(s, &b, true);
                }
            };
            parse_at(&mut s, &initial(1, &d, &d, &[], 0, true, 0, &h[..45]), true);
            if order == "bad first" {
                run_bad(&mut parse_at, &mut s);
            }
            for i in 0..fan {
                parse_at(
                    &mut s,
                    &initial(1, &[i + 100; 8], &[i + 100; 8], &[], 0, true, 0, &dec[..20]),
                    true,
                );
            }
            if order == "bad last" {
                run_bad(&mut parse_at, &mut s);
            }
            parse_at(
                &mut s,
                &initial(1, &d, &[], &[99; 8], 0, false, 0, &server_hello()),
                false,
            );
            parse_at(
                &mut s,
                &initial(1, &d, &[99; 8], &[], 1, true, 45, &h[45..]),
                true,
            );
            assert!(
                names(&s).contains(&b"real.example".as_slice()),
                "fan={fan} {order}: {:?}",
                names(&s)
            );
        }
    }
}

#[test]
fn retry_retransmit_with_matching_sni_is_recorded_at_once() {
    let mut s = QuicState::new();
    let h = hello("honored-retry.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h),
        true,
        1,
    );
    parse(&mut s, &retry(&[11; 8], &[31; 8], &[1; 8]), false, 2);
    parse(
        &mut s,
        &initial_with_token(
            1,
            &[31; 8],
            &[31; 8],
            &[11; 8],
            1,
            true,
            0,
            &h,
            b"retry-token",
        ),
        true,
        3,
    );
    assert_eq!(
        names(&s),
        vec![
            b"honored-retry.example".as_slice(),
            b"honored-retry.example"
        ]
    );
}
