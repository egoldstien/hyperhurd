//! Findings of the audit of the network decoders against the primary texts: the Destination Options positions of
//! RFC 8200 4.1, the Jumbo Payload option of RFC 2675 3 and the option lengths of RFC 791 3.1.

mod net_common;

use net_common::{ext, ip4_with, ip6, routing, udp};
use pcapkit::net::{self, Error, Flags, Layer, ip4, ip6};

/// A Destination Options header holding only padding.
fn dest(next_header: u8) -> Vec<u8> {
    ext(next_header, &[])
}

fn ext_flags(first: u8, chain: &[Vec<u8>]) -> Flags {
    let bytes = ip6(first, &chain.concat());
    ip6::parse(&bytes).unwrap().flags
}

#[test]
fn a_destination_options_header_repeated_in_one_position_is_flagged() {
    // RFC 8200 4.1: it "should occur at most twice (once before a Routing header and once before the upper-layer
    // header)", so two ahead of the routing header or two behind it are one too many.
    let behind = ext_flags(43, &[routing(60, 0), dest(60), dest(59)]);
    assert!(behind.contains(Flags::EXT_ORDER), "{behind:?}");
    let ahead = ext_flags(60, &[dest(60), dest(43), routing(59, 0)]);
    assert!(ahead.contains(Flags::EXT_ORDER), "{ahead:?}");
    // The recommended pair, one on either side of the routing header, is not a deviation.
    assert_eq!(
        ext_flags(60, &[dest(43), routing(60, 0), dest(59)]),
        Flags::EMPTY
    );
    assert_eq!(ext_flags(60, &[dest(59)]), Flags::EMPTY);
    assert_eq!(ext_flags(43, &[routing(60, 0), dest(59)]), Flags::EMPTY);
}

/// A packet whose Payload Length is zero and whose Hop-by-Hop header holds `options`, as a jumbogram does.
fn zero_length(options: &[u8]) -> Vec<u8> {
    let mut bytes = ip6(0, &ext(17, options));
    bytes[4..6].copy_from_slice(&[0, 0]);
    bytes
}

#[test]
fn a_zero_payload_length_without_a_jumbo_option_is_a_bad_length_not_a_jumbogram() {
    // RFC 2675 3: Payload Length zero, Next Header Hop-by-Hop and "Jumbo Payload option not present" is an error.
    let bad = Err(Error::BadLength {
        layer: Layer::Ip6,
        value: 0,
    });
    assert_eq!(ip6::parse(&zero_length(&[5, 2, 0, 0])), bad);
    // Jumbo Payload Length "must be greater than 65,535": 65,535 is not.
    assert_eq!(ip6::parse(&zero_length(&[0xc2, 4, 0, 0, 0xff, 0xff])), bad);
    // Option Data Length is four.
    assert_eq!(ip6::parse(&zero_length(&[0xc2, 2, 1, 0])), bad);
    // A jumbogram that is well formed stays unsupported, not malformed.
    assert_eq!(
        ip6::parse(&zero_length(&[0xc2, 4, 0, 1, 0, 0])),
        Err(Error::UnsupportedJumbogram)
    );
}

#[test]
fn a_jumbo_option_beside_a_payload_length_is_a_bad_length() {
    // RFC 2675 3: "IPv6 Payload Length != 0 and Jumbo Payload option present" is an error.
    let mut chain = ext(17, &[0xc2, 4, 0, 1, 0, 0]);
    chain.extend(udp(b"x"));
    let flags = ip6::parse(&ip6(0, &chain)).unwrap().flags;
    assert!(flags.contains(Flags::BAD_LENGTH), "{flags:?}");
    // The same option bytes in a Destination Options header are not the Jumbo Payload option (2675 2).
    let mut chain = ext(17, &[0xc2, 4, 0, 1, 0, 0]);
    chain.extend(udp(b"x"));
    let flags = ip6::parse(&ip6(60, &chain)).unwrap().flags;
    assert!(!flags.contains(Flags::BAD_LENGTH), "{flags:?}");
}

#[test]
fn ipv4_options_of_fixed_length_are_checked() {
    // RFC 791 3.1: Security has length 11, Stream Identifier length 4 (erratum 716), and the route options have a
    // pointer octet after the length.
    let flags = |options: &[u8]| {
        ip4::parse(&ip4_with(17, 0x4000, options, &udp(b"")))
            .unwrap()
            .flags
    };
    let mut security = vec![130, 11];
    security.extend([0; 9]);
    assert_eq!(flags(&security), Flags::EMPTY);
    assert_eq!(flags(&[136, 4, 0, 9]), Flags::EMPTY);
    assert_eq!(flags(&[7, 7, 4, 0, 0, 0, 0, 0]), Flags::EMPTY);
    assert_eq!(flags(&[130, 4, 0, 0]), Flags::OPTION_BAD_SIZE);
    assert_eq!(flags(&[136, 3, 0, 0]), Flags::OPTION_BAD_SIZE);
    assert_eq!(flags(&[136, 6, 0, 9, 0, 0, 0, 0]), Flags::OPTION_BAD_SIZE);
    for kind in [7, 131, 137] {
        assert_eq!(flags(&[kind, 2, 0, 0]), Flags::OPTION_BAD_SIZE, "{kind}");
    }
    // A decoded packet keeps the flag: the walk goes on past the option.
    let bytes = ip4_with(17, 0x4000, &[136, 3, 0, 0], &udp(b""));
    let view = net::decode(&bytes, None);
    assert!(view.flags.contains(Flags::OPTION_BAD_SIZE));
}
