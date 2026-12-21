//! What the anomaly flags mean: a zero UDP checksum (RFC 768, RFC 8200 8.1), a first fragment (RFC 791 3.2),
//! and a capture that is cut as against a datagram that is wrong (RFC 791 3.1, RFC 9868 10).

mod net_common;

use net_common::{ext, frag, ip4, ip4_with, ip6, routing, seal4, seal6, udp};
use pcapkit::net::{self, Flags};

fn verified(bytes: &[u8]) -> Flags {
    net::decode_verifying(bytes, None).flags
}

/// A UDP datagram that states `length` octets, whatever it holds.
fn udp_stating(length: u16, payload: &[u8]) -> Vec<u8> {
    let mut datagram = udp(payload);
    datagram[4..6].copy_from_slice(&length.to_be_bytes());
    datagram
}

#[test]
fn a_zero_udp_checksum_over_ipv6_is_bad_whatever_the_routing_or_home_address() {
    // RFC 8200 8.1: a receiver discards a zero checksum, so no destination or source can redeem it.
    let mut unknown_routing = routing(17, 1);
    unknown_routing.extend(udp(b"q"));
    // Home Address option (type 0xc9) that claims more than its header holds.
    let mut bad_home = ext(17, &[0xc9, 40, 0, 0]);
    bad_home.extend(udp(b"q"));
    for bytes in [ip6(43, &unknown_routing), ip6(60, &bad_home)] {
        let flags = verified(&bytes);
        assert!(flags.contains(Flags::BAD_CHECKSUM), "{flags:?}");
        assert!(!flags.contains(Flags::CHECKSUM_UNVERIFIABLE), "{flags:?}");
    }
    let mut unknown_routing = routing(17, 1);
    unknown_routing.extend(udp(b"q"));
    assert_eq!(verified(&ip6(43, &unknown_routing)), Flags::BAD_CHECKSUM);
    // A checksum that is there but cannot be judged stays unverifiable.
    let mut sealed = routing(17, 1);
    sealed.extend(seal6(17, udp(b"q"), 6));
    assert_eq!(verified(&ip6(43, &sealed)), Flags::CHECKSUM_UNVERIFIABLE);
}

#[test]
fn a_zero_udp_checksum_over_ipv6_is_bad_in_a_fragment_or_a_cut_capture_too() {
    let mut payload = frag(17, 0, true);
    payload.extend(udp(b"12345678"));
    let flags = verified(&ip6(44, &payload));
    assert!(flags.contains(Flags::BAD_CHECKSUM), "{flags:?}");
    assert!(!flags.contains(Flags::CHECKSUM_UNVERIFIABLE), "{flags:?}");

    let bytes = ip6(17, &udp(b"abcdef"));
    let flags = verified(&bytes[..bytes.len() - 2]);
    assert!(flags.contains(Flags::BAD_CHECKSUM), "{flags:?}");
    assert!(!flags.contains(Flags::CHECKSUM_UNVERIFIABLE), "{flags:?}");
}

#[test]
fn a_zero_udp_checksum_over_ipv4_is_not_unverifiable_for_being_cut_or_fragmented() {
    // RFC 768: zero means the sender generated none, and nothing in the datagram could make one wrong.
    let first = ip4_with(17, 0x2000, &[], &udp(b"12345678"));
    let cut = ip4(17, &udp(b"abcdef"));
    let long = ip4(17, &udp_stating(200, b"abcd"));
    assert_eq!(verified(&first), Flags::FRAGMENT | Flags::INCOMPLETE);
    assert_eq!(verified(&cut[..cut.len() - 2]), Flags::TRUNCATED);
    assert_eq!(verified(&long), Flags::BAD_LENGTH);

    // With a checksum that was generated, the same states cannot be judged.
    let first = ip4_with(17, 0x2000, &[], &seal4(17, udp(b"12345678"), 6));
    let cut = ip4(17, &seal4(17, udp(b"abcdef"), 6));
    let long = ip4(17, &seal4(17, udp_stating(200, b"abcd"), 6));
    assert!(verified(&first).contains(Flags::CHECKSUM_UNVERIFIABLE));
    assert!(verified(&cut[..cut.len() - 2]).contains(Flags::CHECKSUM_UNVERIFIABLE));
    assert!(verified(&long).contains(Flags::CHECKSUM_UNVERIFIABLE));
}

#[test]
fn a_first_fragment_is_not_truncated_for_being_a_fragment() {
    // The datagram states more than this fragment holds, which is what a first fragment is.
    let datagram = udp_stating(100, b"12345678");
    let mut payload = frag(17, 0, true);
    payload.extend(&datagram);
    let v4 = ip4_with(17, 0x2000, &[], &datagram);
    let v6 = ip6(44, &payload);
    for bytes in [v4, v6] {
        assert_eq!(
            net::decode(&bytes, None).flags,
            Flags::FRAGMENT | Flags::INCOMPLETE
        );
        // Cut as well, the capture is what the flag reports.
        let cut = &bytes[..bytes.len() - 3];
        assert!(net::decode(cut, None).flags.contains(Flags::TRUNCATED));
    }
}
