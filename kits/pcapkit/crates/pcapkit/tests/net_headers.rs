//! `ip4.*`, `ip6.*`, `udp.header`, `tcp.*` and `decode.layers` on well-formed packets.

mod net_common;

use net_common::{DST4, DST6, SRC4, SRC6, ext, frag, ip4, ip4_with, ip6, routing, tcp, udp};
use pcapkit::net::tcp::{Control, TcpOption};
use pcapkit::net::{self, Error, Flags, IpVersion, Network, Transport, ip4, ip6};

#[test]
fn ip4_header() {
    // Router alert style option, then Stream ID (type 136, length 4 per erratum 716).
    let bytes = ip4_with(17, 0x4000, &[148, 4, 0, 0, 136, 4, 0, 9], &udp(b"hi"));
    let packet = ip4::parse(&bytes).unwrap();
    let h = packet.header;
    assert_eq!((h.raw.len(), h.total_length), (28, 38));
    assert_eq!((h.identification, h.ttl, h.protocol), (0x1234, 64, 17));
    assert_eq!((h.src, h.dst), (SRC4, DST4));
    assert!(h.dont_fragment && h.is_atomic() && packet.fragment.is_none());
    let options: Vec<_> = h.options().map(|o| (o.kind, o.data.to_vec())).collect();
    assert_eq!(options, [(148, vec![0, 0]), (136, vec![0, 9])]);
    assert_eq!(packet.payload, udp(b"hi"));
    assert!(packet.flags.is_empty());
}

#[test]
fn ip4_header_padding_and_reserved_bit() {
    let mut bytes = ip4_with(17, 0x8000, &[], &udp(b""));
    bytes.extend([0; 18]);
    let packet = ip4::parse(&bytes).unwrap();
    assert_eq!(packet.payload.len(), 8, "link padding is not payload");
    assert_eq!(packet.flags, Flags::RESERVED_BITS);
    assert!(!packet.header.is_atomic());
}

#[test]
fn ip4_fragment() {
    let first = ip4_with(17, 0x2000, &[], &udp(b"12345678"));
    let view = net::decode(&first, None);
    let Some(Network::V4(packet)) = view.network else {
        panic!()
    };
    let fragment = packet.fragment.unwrap();
    assert_eq!(
        (fragment.id, fragment.offset, fragment.more),
        (0x1234, 0, true)
    );
    assert_eq!(packet.fragment_key(), Some((SRC4, DST4, 17, 0x1234)));
    assert!(matches!(view.transport, Some(Transport::Udp(_))));
    assert!(view.flags.contains(Flags::FRAGMENT | Flags::INCOMPLETE));

    let later = ip4_with(17, 2, &[], b"tail");
    let view = net::decode(&later, None);
    assert!(view.transport.is_none());
    assert_eq!(view.payload, b"tail");
    assert_eq!(view.flags, Flags::FRAGMENT);
}

#[test]
fn ip6_header() {
    let mut bytes = ip6(17, &udp(b"hi"));
    bytes[0..4].copy_from_slice(&[0x6a, 0xb1, 0x23, 0x45]);
    bytes.extend([0; 4]);
    let packet = ip6::parse(&bytes).unwrap();
    let h = packet.header;
    assert_eq!((h.traffic_class, h.flow_label), (0xab, 0x12345));
    assert_eq!((h.payload_length, h.next_header, h.hop_limit), (10, 17, 64));
    assert_eq!((h.src, h.dst), (SRC6, DST6));
    assert_eq!(packet.payload, udp(b"hi"));
    assert!(packet.flags.is_empty());
}

#[test]
fn ip6_header_jumbogram_is_unsupported() {
    let mut bytes = ip6(0, &ext(17, &[0xc2, 4, 0, 1, 0, 0]));
    bytes[4..6].copy_from_slice(&[0, 0]);
    assert_eq!(ip6::parse(&bytes), Err(Error::UnsupportedJumbogram));
    assert!(matches!(
        net::decode(&bytes, None).network,
        Some(Network::V6Header(_))
    ));
}

#[test]
fn ip6_ext() {
    let mut chain = ext(60, &[5, 2, 0, 0]);
    chain.extend(ext(43, &[0x3e, 2, 9, 9]));
    chain.extend(routing(60, 0));
    chain.extend(ext(17, &[]));
    chain.extend(udp(b"q"));
    let bytes = ip6(0, &chain);
    let packet = ip6::parse(&bytes).unwrap();
    let kinds: Vec<_> = packet.extension_headers().map(|e| e.kind).collect();
    assert_eq!(kinds, [0, 60, 43, 60]);
    let first = packet.extension_headers().next().unwrap();
    let options: Vec<_> = first.options().map(|o| (o.kind, o.data.to_vec())).collect();
    assert_eq!(options, [(5, vec![0, 0])]);
    assert_eq!(packet.upper_protocol, 17);
    assert_eq!(packet.payload, udp(b"q"));
    // Option type 0x3e has action bits 00, so it is only skipped.
    assert!(packet.flags.is_empty(), "{:?}", packet.flags);
}

#[test]
fn ip6_ext_order_and_unknown_option_are_flagged_not_rejected() {
    let mut chain = routing(43, 0);
    chain.extend(routing(60, 0));
    chain.extend(ext(59, &[0x80, 0]));
    let packet_bytes = ip6(43, &chain);
    let packet = ip6::parse(&packet_bytes).unwrap();
    assert!(packet.flags.contains(Flags::EXT_ORDER));
    assert!(packet.flags.contains(Flags::UNRECOGNISED_OPTION_ACTION));
    assert_eq!(packet.upper_protocol, 59);

    let mut chain = frag(43, 0, false);
    chain.extend(routing(59, 0));
    let bytes = ip6(44, &chain);
    assert!(ip6::parse(&bytes).unwrap().flags.contains(Flags::EXT_ORDER));
}

#[test]
fn ip6_routing_with_segments_left_makes_checksum_unverifiable() {
    // The checksum is present: it is a zero one that is wrong whatever the destination (net_flags.rs).
    let mut chain = routing(17, 1);
    chain.extend(net_common::seal6(17, udp(b"q"), 6));
    let bytes = ip6(43, &chain);
    let view = net::decode_verifying(&bytes, None);
    assert_eq!(view.flags, Flags::CHECKSUM_UNVERIFIABLE);
}

#[test]
fn ip6_fragment() {
    let mut payload = frag(17, 0, true);
    payload.extend(udp(b"12345678"));
    let bytes = ip6(44, &payload);
    let view = net::decode(&bytes, None);
    let Some(Network::V6(packet)) = view.network else {
        panic!()
    };
    let fragment = packet.fragment.unwrap();
    assert_eq!((fragment.id, fragment.offset), (0xdead_beef, 0));
    assert_eq!(packet.fragment_key(), Some((SRC6, DST6, 0xdead_beef)));
    assert!(view.flags.contains(Flags::FRAGMENT | Flags::INCOMPLETE));
    assert!(matches!(view.transport, Some(Transport::Udp(_))));

    let mut payload = frag(17, 3, false);
    payload.extend(b"tail");
    let bytes = ip6(44, &payload);
    let view = net::decode(&bytes, None);
    assert!(view.transport.is_none());
    assert_eq!(view.payload, b"tail");

    // Atomic (RFC 6946 4): decoded on its own.
    let mut payload = frag(17, 0, false);
    payload.extend(udp(b"z"));
    let bytes = ip6(44, &payload);
    let view = net::decode(&bytes, None);
    assert!(view.flags.is_empty());
    assert_eq!(view.payload, b"z");
}

#[test]
fn udp_header() {
    let mut segment = udp(b"abc");
    segment.extend(b"surplus");
    let datagram = net::udp::parse(&segment).unwrap();
    assert_eq!(
        (datagram.src_port, datagram.dst_port, datagram.length),
        (68, 67, 11)
    );
    assert_eq!(datagram.payload, b"abc");
    assert_eq!(datagram.trailer, b"surplus");
    assert!(datagram.flags.is_empty());
}

#[test]
fn tcp_header() {
    let mut segment = tcp(&[], b"data");
    segment[12] |= 0x0f;
    segment[13] = 0xff;
    let t = net::tcp::parse(&segment).unwrap();
    assert_eq!((t.src_port, t.dst_port), (1234, 80));
    assert_eq!((t.sequence, t.acknowledgment, t.window), (1, 0, 0xffff));
    assert!(t.control.has(Control::CWR | Control::FIN));
    assert_eq!((t.reserved, t.flags), (0x0f, Flags::RESERVED_BITS));
    assert_eq!((t.header_len(), t.payload), (20, &b"data"[..]));
}

#[test]
fn tcp_options() {
    let raw = [
        2, 4, 0x05, 0xb4, 1, 3, 3, 7, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2, 254, 3, 9, 0,
    ];
    let segment = tcp(&raw, b"");
    let t = net::tcp::parse(&segment).unwrap();
    let options: Vec<_> = t.options().collect();
    assert_eq!(
        options,
        [
            TcpOption::MaximumSegmentSize(1460),
            TcpOption::WindowScale(7),
            TcpOption::Timestamps {
                value: 1,
                echo_reply: 2
            },
            TcpOption::Unknown {
                kind: 254,
                data: &[9]
            },
        ]
    );
    assert!(t.flags.is_empty(), "{:?}", t.flags);
    assert!(options[1].depends_on_connection_state());
    assert!(!options[0].depends_on_connection_state());
}

#[test]
fn tcp_options_anomalies() {
    let flags = |options: &[u8]| net::tcp::parse(&tcp(options, b"")).unwrap().flags;
    assert_eq!(flags(&[3, 3, 14, 0]), Flags::EMPTY);
    assert_eq!(flags(&[3, 3, 15, 0]), Flags::WINDOW_SCALE_TOO_LARGE);
    assert_eq!(flags(&[0, 0, 0, 1]), Flags::NONZERO_PADDING);
    assert_eq!(flags(&[2, 3, 1, 0]), Flags::OPTION_BAD_SIZE);
    let mut no_syn = tcp(&[3, 3, 1, 0], b"");
    no_syn[13] = Control::ACK;
    assert_eq!(
        net::tcp::parse(&no_syn).unwrap().flags,
        Flags::WINDOW_SCALE_WITHOUT_SYN
    );
}

#[test]
fn decode_layers() {
    let bytes = ip4(6, &tcp(&[], b"payload"));
    let view = net::decode(&bytes, Some(IpVersion::V4));
    assert!(matches!(view.network, Some(Network::V4(_))));
    assert!(matches!(view.transport, Some(Transport::Tcp(_))));
    assert_eq!((view.payload, view.error), (&b"payload"[..], None));
    assert!(view.flags.is_empty());

    let wrong = net::decode(&bytes, Some(IpVersion::V6));
    assert_eq!(wrong.error, Some(Error::BadVersion { found: 4 }));
    assert_eq!(wrong.payload, bytes);
    assert_eq!(
        net::decode(&[0x50], None).error,
        Some(Error::BadVersion { found: 5 })
    );
    assert!(net::decode(&[], None).error.is_some());

    // Another protocol is not an error: the IP payload is what there is.
    let icmp = ip4(1, b"echo");
    let view = net::decode(&icmp, None);
    assert_eq!(
        (view.transport, view.payload, view.error),
        (None, &b"echo"[..], None)
    );
}

#[test]
fn flags_debug_names_the_set_bits() {
    let both = Flags::TRUNCATED | Flags::FRAGMENT;
    assert_eq!(format!("{both:?}"), "{TRUNCATED, FRAGMENT}");
}
