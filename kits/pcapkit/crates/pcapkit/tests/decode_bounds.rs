//! What a stated length, or an address the packet does not show, means for the decoded view.

mod net_common;

use net_common::{SRC6, ext, ip4, ip6, seal6, udp};
use pcapkit::link::{Protocol, Unsupported, ethernet};
use pcapkit::net::{self, Flags};

fn frame(type_or_length: u16, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
    bytes.extend(type_or_length.to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

#[test]
fn a_snap_header_is_not_read_out_of_the_padding() {
    // RFC 9542 3: the field is the length of the frame data; RFC 1042: LLC and SNAP are eight octets.
    let mut data = vec![0xAA, 0xAA, 0x03];
    data.resize(46, 0);
    let bytes = frame(3, &data);
    assert_eq!(
        ethernet(&bytes).unwrap().protocol,
        Protocol::Unsupported(Unsupported::Llc)
    );
    let bytes = frame(8, &data);
    assert_eq!(
        ethernet(&bytes).unwrap().protocol,
        Protocol::Unsupported(Unsupported::Snap {
            oui: [0; 3],
            protocol: 0
        })
    );
}

#[test]
fn an_ipv6_chain_that_cannot_be_walked_still_ends_at_the_payload_length() {
    // A hop-by-hop header that is not first, then link padding.
    let mut chain = ext(0, &[]);
    chain.extend(ext(17, &[]));
    let mut bytes = ip6(60, &chain);
    bytes.extend([0; 6]);
    let view = net::decode(&bytes, None);
    assert!(view.error.is_some());
    assert_eq!(view.payload, &chain[..]);

    // A zero length before a hop-by-hop header is a jumbogram's and bounds nothing.
    let mut jumbo = ip6(0, &ext(17, &[0xc2, 4, 0, 1, 0, 0]));
    jumbo[4..6].copy_from_slice(&[0, 0]);
    assert_eq!(net::decode(&jumbo, None).payload, &jumbo[40..]);
}

#[test]
fn a_udp_length_beyond_the_stated_ip_payload_is_bad_in_a_cut_capture_too() {
    // RFC 9868 10: the UDP Length is no larger than the IP transport payload, which the IP header states.
    let mut long = udp(b"0123456789");
    long[5] = 200;
    let mut behind_options = ext(17, &[]);
    behind_options.extend(&long);
    for bytes in [ip4(17, &long), ip6(17, &long), ip6(60, &behind_options)] {
        let flags = net::decode(&bytes[..bytes.len() - 3], None).flags;
        assert!(
            flags.contains(Flags::TRUNCATED | Flags::BAD_LENGTH),
            "{flags:?}"
        );
    }
    // A length the IP header allows is only cut short.
    let bytes = ip4(17, &udp(b"0123456789"));
    let flags = net::decode(&bytes[..bytes.len() - 3], None).flags;
    assert_eq!(flags, Flags::TRUNCATED);
}

#[test]
fn a_home_address_option_is_not_an_unrecognised_option() {
    // RFC 8200 4.2: the action bits are for a node that does not recognise the type.
    let mut option = vec![0xc9, 16];
    option.extend(SRC6);
    let flags = |kind: u8, option: &[u8]| {
        let mut payload = ext(17, option);
        payload.extend(seal6(17, udp(b"mobile"), 6));
        net::decode(&ip6(kind, &payload), None).flags
    };
    assert_eq!(flags(60, &option), Flags::EMPTY);
    // It belongs to destination options and is sixteen octets (RFC 6275 6.3).
    assert_eq!(flags(0, &option), Flags::UNRECOGNISED_OPTION_ACTION);
    assert_eq!(
        flags(60, &[0xc9, 2, 0, 0]),
        Flags::UNRECOGNISED_OPTION_ACTION
    );
}
