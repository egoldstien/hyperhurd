//! `csum.verify`: known answers from RFC 1071 3, and the pseudo-headers of RFC 9293 3.1 and RFC
//! 8200 8.1.

mod net_common;

use net_common::{DST4, DST6, SRC4, SRC6, ip4, ip6, seal4, seal6, tcp, udp};
use pcapkit::net::{self, Flags, csum};

/// The octets of the numerical example in RFC 1071 3.
const RFC1071: [u8; 8] = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];

#[test]
fn csum_verify_rfc1071_known_answer() {
    // RFC 1071 3: the sum of these octets is ddf2.
    assert_eq!(csum::sum(&RFC1071), 0xddf2);
    // The checksum field is its complement, and summing it in gives all ones (RFC 1071 1).
    let mut sealed = RFC1071.to_vec();
    sealed.extend([0x22, 0x0d]);
    assert!(csum::verify(&sealed));
    sealed[0] ^= 1;
    assert!(!csum::verify(&sealed));
}

#[test]
fn csum_verify_odd_length_pads_with_zero() {
    // RFC 1071 3, the example split at an odd boundary: 00 01 f2 (00) sums to f201.
    assert_eq!(csum::sum(&[0x00, 0x01, 0xf2]), 0xf201);
    // And 03 f4 f5 f6 f7 (00), after the end-around carry, to f0eb.
    assert_eq!(csum::sum(&[0x03, 0xf4, 0xf5, 0xf6, 0xf7]), 0xf0eb);
}

#[test]
fn csum_verify_pseudo_header_layouts() {
    let v4 = csum::pseudo_header_v4(SRC4, DST4, 6, 0x0102);
    assert_eq!(v4[..4], SRC4);
    assert_eq!(v4[4..8], DST4);
    assert_eq!(v4[8..], [0, 6, 1, 2]);
    let v6 = csum::pseudo_header_v6(SRC6, DST6, 17, 0x0102_0304);
    assert_eq!(v6[..16], SRC6);
    assert_eq!(v6[16..32], DST6);
    assert_eq!(v6[32..], [1, 2, 3, 4, 0, 0, 0, 17]);
}

#[test]
fn csum_verify_flags_each_layer_without_rejecting() {
    let tcp4 = ip4(6, &seal4(6, tcp(&[], b"odd"), 16));
    let udp4 = ip4(17, &seal4(17, udp(b"abc"), 6));
    let tcp6 = ip6(6, &seal6(6, tcp(&[], b"abc"), 16));
    let udp6 = ip6(17, &seal6(17, udp(b"a"), 6));
    for good in [tcp4, udp4, tcp6, udp6] {
        let view = net::decode_verifying(&good, None);
        assert!(view.flags.is_empty(), "{:?}", view.flags);
        // The last octet is transport data.
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 0x40;
        let view = net::decode_verifying(&bad, None);
        assert!(view.flags.contains(Flags::BAD_CHECKSUM));
        assert!(view.transport.is_some());
        // Verification is on request only.
        assert!(net::decode(&bad, None).flags.is_empty());
    }
}

#[test]
fn csum_verify_ipv4_header() {
    let mut packet = ip4(17, &udp(b""));
    assert!(net::ip4::parse(&packet).unwrap().header.checksum_ok());
    packet[8] ^= 1;
    assert!(!net::ip4::parse(&packet).unwrap().header.checksum_ok());
    assert!(
        net::decode_verifying(&packet, None)
            .flags
            .contains(Flags::BAD_CHECKSUM)
    );
}

#[test]
fn csum_verify_udp_zero_means_none_over_ipv4_and_invalid_over_ipv6() {
    assert_eq!(
        csum::udp_v4(SRC4, DST4, &udp(b"a")),
        csum::Verdict::NotPresent
    );
    assert_eq!(csum::udp_v6(SRC6, DST6, &udp(b"a")), csum::Verdict::Invalid);
    assert!(
        net::decode_verifying(&ip4(17, &udp(b"a")), None)
            .flags
            .is_empty()
    );
    assert!(
        net::decode_verifying(&ip6(17, &udp(b"a")), None)
            .flags
            .contains(Flags::BAD_CHECKSUM)
    );
}

#[test]
fn csum_verify_is_not_claimed_for_partial_data() {
    let mut short = ip4(6, &seal4(6, tcp(&[], b"abcdef"), 16));
    short.truncate(short.len() - 2);
    let view = net::decode_verifying(&short, None);
    assert!(view.flags.contains(Flags::CHECKSUM_UNVERIFIABLE));
    assert!(!view.flags.contains(Flags::BAD_CHECKSUM));
}
