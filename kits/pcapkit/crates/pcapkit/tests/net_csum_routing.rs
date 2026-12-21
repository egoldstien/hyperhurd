//! `csum.verify` with a routing header that has segments left (RFC 8200 8.1), and `udp.header`'s
//! rule that the checksum stops at UDP Length (RFC 9868 9).

mod net_common;

use net_common::{DST6, SRC6, checksum, ip4, ip6, seal4, seal6, tcp, udp};
use pcapkit::net::{self, Flags, Transport, ip6};

/// The final destination, different from the header's destination in every half.
const FINAL: [u8; 16] = [
    0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0x99,
];
const OTHER: [u8; 16] = [0xfd; 16];

/// A UDP datagram sealed with `dst` in the pseudo-header.
fn sealed_udp(dst: [u8; 16]) -> Vec<u8> {
    let mut segment = udp(b"routed");
    let mut all = SRC6.to_vec();
    all.extend(dst);
    all.extend(u32::try_from(segment.len()).unwrap().to_be_bytes());
    all.extend([0, 0, 0, 17]);
    all.extend_from_slice(&segment);
    let sum = checksum(&all);
    segment[6..8].copy_from_slice(&sum.to_be_bytes());
    segment
}

/// A routing header. `rest` is everything after the first four octets.
fn route(next: u8, kind: u8, left: u8, rest: &[u8]) -> Vec<u8> {
    let mut h = vec![next, 0, kind, left];
    h.extend_from_slice(rest);
    assert_eq!(h.len() % 8, 0);
    h[1] = u8::try_from(h.len() / 8 - 1).unwrap();
    h
}

/// Four octets of type-specific words and then the addresses.
fn with_addresses(word: [u8; 4], addresses: &[[u8; 16]]) -> Vec<u8> {
    let mut rest = word.to_vec();
    for a in addresses {
        rest.extend(a);
    }
    rest
}

fn packet(routing: &[u8], segment: &[u8]) -> Vec<u8> {
    let mut payload = routing.to_vec();
    payload.extend_from_slice(segment);
    ip6(43, &payload)
}

fn verified(bytes: &[u8]) -> Flags {
    net::decode_verifying(bytes, None).flags
}

/// The header verifies against `FINAL`, and against nothing else.
fn assert_final(routing: &[u8]) {
    let good = packet(routing, &sealed_udp(FINAL));
    assert_eq!(verified(&good), Flags::EMPTY, "{routing:?}");
    let parsed = ip6::parse(&good).unwrap();
    assert_ne!(parsed.segments_left, 0);
    assert_eq!(
        verified(&packet(routing, &sealed_udp(DST6))),
        Flags::BAD_CHECKSUM,
        "{routing:?}"
    );
}

#[test]
fn csum_verify_routing_type_2_uses_the_home_address() {
    assert_final(&route(17, 2, 1, &with_addresses([0; 4], &[FINAL])));
}

#[test]
fn csum_verify_routing_type_0_uses_the_last_address() {
    assert_final(&route(17, 0, 1, &with_addresses([0; 4], &[OTHER, FINAL])));
}

#[test]
fn csum_verify_routing_type_3_rebuilds_the_compressed_address() {
    // Uncompressed: two whole addresses.
    assert_final(&route(17, 3, 2, &with_addresses([0; 4], &[OTHER, FINAL])));
    // CmprI 14, CmprE 8, Pad 6: the first eight octets of the last address are the destination's.
    assert_eq!(FINAL[..8], DST6[..8]);
    let mut rest = vec![0xe8, 0x60, 0, 0, 0x11, 0x11];
    rest.extend_from_slice(&FINAL[8..]);
    rest.extend([0; 6]);
    assert_final(&route(17, 3, 2, &rest));
}

#[test]
fn csum_verify_routing_type_4_uses_segment_list_0_and_doubts_a_mismatch() {
    for left in [1, 2] {
        // Last Entry 1; Segments Left 2 is the reduced form.
        let routing = route(17, 4, left, &with_addresses([1, 0, 0, 0], &[FINAL, OTHER]));
        assert_eq!(
            verified(&packet(&routing, &sealed_udp(FINAL))),
            Flags::EMPTY
        );
        // RFC 9800 6.5: the entry may be a compressed container, so a mismatch proves nothing.
        assert_eq!(
            verified(&packet(&routing, &sealed_udp(DST6))),
            Flags::CHECKSUM_UNVERIFIABLE
        );
        // Zero is wrong for every destination.
        assert_eq!(verified(&packet(&routing, &udp(b"q"))), Flags::BAD_CHECKSUM);
    }
}

#[test]
fn csum_verify_routing_tcp_uses_the_final_destination() {
    let routing = route(6, 2, 1, &with_addresses([0; 4], &[FINAL]));
    let mut segment = tcp(&[], b"abc");
    let mut all = SRC6.to_vec();
    all.extend(FINAL);
    all.extend(u32::try_from(segment.len()).unwrap().to_be_bytes());
    all.extend([0, 0, 0, 6]);
    all.extend_from_slice(&segment);
    let sum = checksum(&all);
    segment[16..18].copy_from_slice(&sum.to_be_bytes());
    assert_eq!(verified(&packet(&routing, &segment)), Flags::EMPTY);
}

#[test]
fn csum_verify_routing_without_segments_left_uses_the_header_destination() {
    let routing = route(17, 2, 0, &with_addresses([0; 4], &[FINAL]));
    assert_eq!(
        verified(&packet(&routing, &seal6(17, udp(b"routed"), 6))),
        Flags::EMPTY
    );
}

#[test]
fn csum_verify_routing_takes_the_last_header_with_segments_left() {
    let outer = route(43, 2, 1, &with_addresses([0; 4], &[OTHER]));
    let mut both = outer.clone();
    both.extend(route(17, 2, 1, &with_addresses([0; 4], &[FINAL])));
    let good = packet(&both, &sealed_udp(FINAL));
    assert!(!verified(&good).contains(Flags::BAD_CHECKSUM));
    assert!(!verified(&good).contains(Flags::CHECKSUM_UNVERIFIABLE));

    // A later header with nothing left does not hide the earlier one.
    let mut both = route(43, 2, 1, &with_addresses([0; 4], &[FINAL]));
    both.extend(route(17, 2, 0, &with_addresses([0; 4], &[OTHER])));
    let bytes = packet(&both, &sealed_udp(FINAL));
    let flags = verified(&bytes);
    assert!(!flags.contains(Flags::BAD_CHECKSUM), "{flags:?}");
    assert!(!flags.contains(Flags::CHECKSUM_UNVERIFIABLE), "{flags:?}");
    assert_eq!(ip6::parse(&bytes).unwrap().segments_left, 1);
}

#[test]
fn csum_verify_routing_that_cannot_be_read_is_unverifiable() {
    let two = with_addresses([0; 4], &[FINAL, OTHER]);
    let cases = [
        // Types with no address this crate reads.
        route(17, 253, 1, &[0; 4]),
        route(17, 1, 1, &with_addresses([0; 4], &[FINAL])),
        // Type 0: more segments left than addresses, no addresses, an odd length.
        route(17, 0, 3, &two),
        route(17, 0, 1, &[0; 4]),
        route(17, 0, 1, &[0; 12]),
        // Type 2: wrong length, wrong Segments Left.
        route(17, 2, 1, &two),
        route(17, 2, 2, &with_addresses([0; 4], &[FINAL])),
        // Type 3: pad and last address longer than the header, a part address, too many left.
        route(17, 3, 1, &[0, 0, 0, 0]),
        route(17, 3, 1, &[0, 0xf0, 0, 0]),
        route(17, 3, 1, &[0; 28]),
        route(17, 3, 3, &two),
        // Type 4: Last Entry past the header, too many left.
        route(17, 4, 1, &with_addresses([2, 0, 0, 0], &[FINAL, OTHER])),
        route(17, 4, 3, &with_addresses([1, 0, 0, 0], &[FINAL, OTHER])),
        route(17, 4, 1, &[0; 4]),
    ];
    for routing in cases {
        let bytes = packet(&routing, &sealed_udp(FINAL));
        assert_eq!(
            verified(&bytes),
            Flags::CHECKSUM_UNVERIFIABLE,
            "{routing:?}"
        );
        assert_eq!(
            ip6::parse(&bytes).unwrap().final_destination(),
            ip6::FinalDestination::Unknown
        );
    }
}

#[test]
fn udp_header_checksum_stops_at_udp_length() {
    // A surplus area (RFC 9868 7) whose octets would change any sum that took them in.
    let surplus = [0xde, 0xad, 0xbe];
    let mut over4 = seal4(17, udp(b"data"), 6);
    over4.extend(surplus);
    let mut over6 = seal6(17, udp(b"data"), 6);
    over6.extend(surplus);
    for bytes in [ip4(17, &over4), ip6(17, &over6)] {
        let view = net::decode_verifying(&bytes, None);
        assert_eq!(view.flags, Flags::EMPTY);
        let Some(Transport::Udp(datagram)) = view.transport else {
            panic!()
        };
        assert_eq!(datagram.trailer, surplus);
    }
}
