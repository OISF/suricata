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

use super::{QuicState, QuicType, QUIC_MAX_CRYPTO_BYTES};
use crate::encryption::EncryptionHandling;
use crate::quic::crypto::test_packets::{initial, initial_with_token, retry, retry_with_version};
use crate::quic::parser::QuicVersion;
use std::{ptr, time::Duration};

fn hello(name: &str) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([0; 32]);
    body.extend([0, 0, 2, 0x13, 1, 1, 0]); // session, cipher, compression
    let mut sni = ((name.len() + 3) as u16).to_be_bytes().to_vec();
    sni.push(0);
    sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni.extend_from_slice(name.as_bytes());
    let mut ext = vec![0, 0];
    ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    ext.extend(sni);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend(ext);
    let mut result = vec![1, 0, 0, body.len() as u8];
    result.extend(body);
    result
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
fn shared_client_ids_trial_decrypt_recent_connections_only() {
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
    // The Initial of the oldest connection is not trial-decrypted anymore.
    parse(
        &mut s,
        &initial(1, &[0; 8], &[99; 8], &[9; 8], 1, true, 20, &h[20..]),
        true,
        10,
    );
    assert!(names(&s).is_empty());
    assert_eq!(s.connections.len(), 5);
    // The most recent one still is.
    parse(
        &mut s,
        &initial(1, &[4; 8], &[98; 8], &[9; 8], 1, true, 20, &h[20..]),
        true,
        11,
    );
    assert_eq!(names(&s), vec![b"trial.example".as_slice()]);
    assert_eq!(s.connections.len(), 5);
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
fn reusing_connection_ids_with_a_longer_hello_tail_first_keeps_it() {
    let mut s = QuicState::new();
    let first = hello("a.example");
    // Longer ClientHello: the tail lies past the recorded end.
    let second = hello("bbbbbbbb.example");
    let split = first.len();
    assert!(second.len() > split);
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
    // Tail first: it continues the recorded stream. The head then differs and
    // starts a new connection that must inherit the held tail.
    parse(
        &mut s,
        &initial(
            1,
            &[1; 8],
            &[21; 8],
            &[11; 8],
            1,
            true,
            split,
            &second[split..],
        ),
        true,
        3,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[21; 8], &[11; 8], 2, true, 0, &second[..split]),
        true,
        4,
    );
    assert_eq!(
        names(&s),
        vec![b"a.example".as_slice(), b"bbbbbbbb.example"]
    );
    assert_eq!(s.connections.len(), 1);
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
fn crossing_tail_first_fragment_still_starts_the_new_connection() {
    let mut s = QuicState::new();
    let first = padded_hello("aaaa.cross.example", 9000);
    let second = padded_hello("bbbb.cross.example", 9600);
    // The crossing fragment starts inside the first hello's padding (zeros in
    // both hellos) and extends past its end, so its inside part matches.
    let split = first.len() - 500;
    assert!(second.len() > first.len());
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
            split,
            &second[split..],
        ),
        true,
        3,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[21; 8], &[11; 8], 2, true, 0, &second[..split]),
        true,
        4,
    );
    assert_eq!(
        names(&s),
        vec![b"aaaa.cross.example".as_slice(), b"bbbb.cross.example"]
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
fn reused_connection_ids_with_a_new_client_hello_start_a_new_connection() {
    let mut s = QuicState::new();
    let first = hello("first.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &first),
        true,
        1,
    );
    parse(
        &mut s,
        &initial(1, &[1; 8], &[11; 8], &[1; 8], 0, false, 0, &server_hello()),
        false,
        2,
    );
    assert_eq!(names(&s), vec![b"first.example".as_slice()]);
    let second = hello("second.example");
    parse(
        &mut s,
        &initial(1, &[1; 8], &[1; 8], &[11; 8], 1, true, 0, &second),
        true,
        3,
    );
    assert_eq!(
        names(&s),
        vec![b"first.example".as_slice(), b"second.example"]
    );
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
    // Q043 uses the public-header layout: no long-header form bit. That
    // layout carries the DCID before the version.
    let mut packet = vec![0x09];
    packet.extend_from_slice(&[1; 8]); // DCID
    packet.extend_from_slice(&[0x51, 0x30, 0x34, 0x33]); // Q043
    packet.push(0); // packet number
    packet.extend_from_slice(&[0; 12]); // message authentication hash
    packet.extend_from_slice(&[0; 16]); // padding
    let mut s = QuicState::new();
    parse(&mut s, &packet, true, 1);
    assert_eq!(s.transactions.len(), 1);
    let tx = s.transactions.back().unwrap();
    assert_eq!(tx.header.ty, QuicType::Initial);
    assert_eq!(tx.header.version, QuicVersion::Q043);
    assert!(!tx.header.flags.is_long);
}

#[test]
fn reused_connection_ids_with_a_shared_hello_prefix_start_a_new_connection() {
    let mut s = QuicState::new();
    let first = hello("aaaaaaaa.example");
    let second = hello("bbbbbbbb.example");
    let split = first
        .iter()
        .zip(second.iter())
        .position(|(a, b)| a != b)
        .unwrap();
    assert!(split > 4 && split < first.len());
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
    // The first fragment of the second ClientHello is byte-identical to the
    // recorded one, so it is only a retransmission. The differing fragment
    // then identifies the new connection and must be able to complete.
    parse(
        &mut s,
        &initial(1, &[1; 8], &[21; 8], &[11; 8], 1, true, 0, &second[..split]),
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
            split,
            &second[split..],
        ),
        true,
        4,
    );
    assert_eq!(
        names(&s),
        vec![b"aaaaaaaa.example".as_slice(), b"bbbbbbbb.example"]
    );
    assert_eq!(s.connections.len(), 1);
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
            &initial(version, &[1; 8], &[1; 8], &[11; 8], 0, true, 0, &h[..20]),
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
        assert_eq!(names(&s), vec![b"draft-retry.example".as_slice()]);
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
#[test]
fn reused_ids_after_the_retained_hello_budget_is_spent_start_a_new_connection() {
    let mut s = QuicState::new();
    // Nine near-maximum hellos, each in two Initials, overrun the 512 KiB budget.
    let big = padded_hello("big.budget.example", 65400);
    for i in 1..=9u8 {
        for (number, offset) in [(0u32, 0usize), (1, 33000)] {
            let end = (offset + 33000).min(big.len());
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
                    &big[offset..end],
                ),
                true,
                1,
            );
        }
    }
    let first = hello("first.budget.example");
    parse(
        &mut s,
        &initial(1, &[40; 8], &[40; 8], &[41; 8], 0, true, 0, &first),
        true,
        2,
    );
    let last = s
        .connections
        .iter()
        .find(|c| c.recorded_client_hello_len() == 0);
    assert!(last.is_some());
    let second = hello("second.budget.example");
    parse(
        &mut s,
        &initial(1, &[40; 8], &[40; 8], &[41; 8], 1, true, 0, &second),
        true,
        3,
    );
    let n = names(&s);
    assert!(n.contains(&b"first.budget.example".as_slice()));
    assert!(n.contains(&b"second.budget.example".as_slice()));
}

/// A ClientHello with the padding extension first, so its SNI lies past the
/// first `pad` bytes.
fn late_sni_hello(name: &str, pad: usize) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([0; 32]);
    body.extend([0, 0, 2, 0x13, 1, 1, 0]);
    let name = name.as_bytes();
    let mut sni = ((name.len() + 3) as u16).to_be_bytes().to_vec();
    sni.push(0);
    sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni.extend_from_slice(name);
    let mut ext = vec![0, 21];
    ext.extend_from_slice(&(pad as u16).to_be_bytes());
    ext.extend(std::iter::repeat_n(0, pad));
    ext.extend_from_slice(&[0, 0]);
    ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    ext.extend_from_slice(&sni);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut result = vec![1];
    result.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    result.extend_from_slice(&body);
    result
}

/// Eight near-maximum hellos leave less of the 512 KiB budget than the next
/// hello needs, so the copy of `first.cut.example` is cut short. Returns the
/// state and the length of that copy.
fn state_with_cut_hello_copy() -> (QuicState, usize) {
    let mut s = QuicState::new();
    let big = padded_hello("big.budget.example", 65400);
    for i in 1..=8u8 {
        for (number, offset) in [(0u32, 0usize), (1, 33000)] {
            let end = (offset + 33000).min(big.len());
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
                    &big[offset..end],
                ),
                true,
                1,
            );
        }
    }
    let first = late_sni_hello("first.cut.example", 1000);
    parse(
        &mut s,
        &initial(1, &[40; 8], &[40; 8], &[41; 8], 0, true, 0, &first),
        true,
        2,
    );
    let cut = s
        .connections
        .iter()
        .map(|c| c.recorded_client_hello_len())
        .find(|&n| n > 0 && n < first.len());
    let cut = cut.expect("copy of the first hello is cut short");
    // The SNI lies past the kept copy.
    assert!(cut < first.len() - "first.cut.example".len());
    (s, cut)
}

#[test]
fn reused_ids_differing_past_a_cut_hello_copy_start_a_new_connection() {
    let (mut s, _) = state_with_cut_hello_copy();
    // Equal to the first hello up to its SNI, which lies past the kept copy.
    let second = late_sni_hello("other.cut.example", 1000);
    parse(
        &mut s,
        &initial(1, &[40; 8], &[40; 8], &[41; 8], 1, true, 0, &second),
        true,
        3,
    );
    let n = names(&s);
    assert!(n.contains(&b"first.cut.example".as_slice()));
    assert!(n.contains(&b"other.cut.example".as_slice()));
}

#[test]
fn reused_ids_split_at_a_cut_hello_copy_start_a_new_connection() {
    let (mut s, cut) = state_with_cut_hello_copy();
    let second = late_sni_hello("other.cut.example", 1000);
    parse(
        &mut s,
        &initial(1, &[40; 8], &[40; 8], &[41; 8], 1, true, 0, &second[..cut]),
        true,
        3,
    );
    parse(
        &mut s,
        &initial(
            1,
            &[40; 8],
            &[40; 8],
            &[41; 8],
            2,
            true,
            cut,
            &second[cut..],
        ),
        true,
        3,
    );
    let n = names(&s);
    assert!(n.contains(&b"other.cut.example".as_slice()));
}
