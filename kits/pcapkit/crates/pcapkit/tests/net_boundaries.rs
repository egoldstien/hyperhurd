//! Boundaries of the network and transport decoders, found by breaking the code on purpose: the exact lengths and
//! values on either side of each comparison (`ip4.*`, `ip6.*`, `udp.header`, `tcp.*`, `csum.udp`).

mod net_common;

use net_common::{DST6, SRC6, ext, frag, ip4, ip4_with, ip6, seal6, tcp, udp};
use pcapkit::net::tcp::{self as tcp_header, Control, TcpOption};
use pcapkit::net::{self, Flags, FragmentSpan, Transport, csum, ip4, ip6, udp as udp_header};

fn ip4_flags(frag_word: u16, protocol: u8, data_len: usize) -> Flags {
    ip4::parse(&ip4_with(protocol, frag_word, &[], &vec![0; data_len]))
        .unwrap()
        .flags
}

fn ip6_flags(next_header: u8, payload: &[u8]) -> Flags {
    ip6::parse(&ip6(next_header, payload)).unwrap().flags
}

#[test]
fn a_udp_datagram_of_eight_octets_has_a_header_and_no_payload() {
    let header = udp(b"");
    let got = udp_header::parse(&header).unwrap();
    assert_eq!(
        (got.length, got.payload, got.trailer),
        (8, &[][..], &[][..])
    );
    assert!(got.flags.is_empty());
    let bytes = ip4(17, &header);
    let view = net::decode(&bytes, None);
    assert_eq!(view.error, None);
    assert!(matches!(view.transport, Some(Transport::Udp(_))));
    assert!(view.flags.is_empty());
}

#[test]
fn a_tcp_control_has_every_bit_asked_for_not_any_of_them() {
    let syn = Control(Control::SYN);
    assert!(syn.has(Control::SYN));
    assert!(!syn.has(Control::SYN | Control::ACK));
    assert!(Control(Control::SYN | Control::ACK).has(Control::SYN | Control::ACK));
}

#[test]
fn a_zero_udp_checksum_is_invalid_over_ipv6_even_when_the_sum_comes_out_right() {
    // The payload is the complement of the sum of the rest, so that the field of zero is what makes it add up.
    let sealed = seal6(17, udp(&[0, 0]), 6);
    let datagram = udp(&sealed[6..8]);
    assert_eq!(&datagram[6..8], [0, 0]);
    assert!(csum::verify_transport_v6(SRC6, DST6, 17, &datagram));
    assert_eq!(csum::udp_v6(SRC6, DST6, &datagram), csum::Verdict::Invalid);
}

#[test]
fn an_ipv4_fragment_is_misaligned_by_one_octet_as_by_seven() {
    for len in 1..=16 {
        let flags = ip4_flags(0x2000 | 1, 17, len);
        assert_eq!(flags.contains(Flags::MISALIGNED_FRAGMENT), len % 8 != 0);
    }
    // Only a fragment with more to come has to be a multiple of eight octets.
    assert!(!ip4_flags(1, 17, 9).contains(Flags::MISALIGNED_FRAGMENT));
}

#[test]
fn an_ipv4_fragment_overflows_by_the_octet_past_65535() {
    // Offset 8189 is octet 65512; with a twenty octet header three octets of data end at 65535.
    let last = 0x1ffd;
    assert!(!ip4_flags(last, 17, 3).contains(Flags::FRAGMENT_OVERFLOW));
    assert!(ip4_flags(last, 17, 4).contains(Flags::FRAGMENT_OVERFLOW));
}

#[test]
fn a_first_fragment_is_tiny_only_below_the_transport_header() {
    for (protocol, header_len) in [(17, 8), (6, 20)] {
        assert!(!ip4_flags(0x2000, protocol, header_len).contains(Flags::TINY_FRAGMENT));
        assert!(ip4_flags(0x2000, protocol, header_len - 1).contains(Flags::TINY_FRAGMENT));
    }
    assert!(!ip4_flags(0x2000, 1, 0).contains(Flags::TINY_FRAGMENT));
}

#[test]
fn offset_one_is_flagged_for_tcp_alone() {
    assert!(ip4_flags(1, 6, 8).contains(Flags::TCP_FRAGMENT_OFFSET_ONE));
    for protocol in [1, 17] {
        assert!(!ip4_flags(1, protocol, 8).contains(Flags::TCP_FRAGMENT_OFFSET_ONE));
    }
}

#[test]
fn a_source_route_is_unfinished_while_its_pointer_is_within_its_length() {
    // Type 131 (loose), length 7, one address; the pointer names an octet of the option.
    for (pointer, unfinished) in [(4, true), (7, true), (8, false)] {
        let options = [131, 7, pointer, 10, 0, 0, 1];
        let bytes = ip4_with(17, 0x4000, &options, &udp(b""));
        let packet = ip4::parse(&bytes).unwrap();
        assert_eq!(packet.header.has_unfinished_source_route(), unfinished);
    }
}

#[test]
fn a_packet_is_atomic_only_if_it_is_whole_and_may_not_be_fragmented() {
    for (word, atomic) in [(0x4000, true), (0x6000, false), (0x4001, false), (0, false)] {
        let bytes = ip4_with(17, word, &[], &udp(b"12345678"));
        let packet = ip4::parse(&bytes).unwrap();
        assert_eq!(packet.header.is_atomic(), atomic, "{word:#x}");
    }
}

#[test]
fn a_routing_header_of_type_zero_must_have_an_even_length() {
    for (len_field, known) in [(2, true), (3, false)] {
        let mut routing = vec![17, len_field, 0, 1, 0, 0, 0, 0];
        routing.resize((usize::from(len_field) + 1) * 8, 0);
        let bytes = ip6(43, &[routing, udp(b"")].concat());
        let packet = ip6::parse(&bytes).unwrap();
        let known_destination = matches!(
            packet.final_destination(),
            ip6::FinalDestination::Address(_)
        );
        assert_eq!(known_destination, known, "Hdr Ext Len {len_field}");
    }
}

#[test]
fn a_third_destination_options_header_is_out_of_order() {
    let two = [ext(60, &[]), ext(17, &[]), udp(b"")].concat();
    assert!(
        !ip6::parse(&ip6(60, &two))
            .unwrap()
            .flags
            .contains(Flags::EXT_ORDER)
    );
    let three = [ext(60, &[]), ext(60, &[]), ext(17, &[]), udp(b"")].concat();
    assert!(
        ip6::parse(&ip6(60, &three))
            .unwrap()
            .flags
            .contains(Flags::EXT_ORDER)
    );
}

#[test]
fn a_second_fragment_header_is_out_of_order() {
    let one = [frag(17, 0, false), udp(b"")].concat();
    assert!(!ip6_flags(44, &one).contains(Flags::EXT_ORDER));
    let two = [frag(44, 0, false), frag(17, 0, false), udp(b"")].concat();
    assert!(ip6_flags(44, &two).contains(Flags::EXT_ORDER));
}

#[test]
fn an_ipv6_fragment_overflows_by_the_octet_past_65535_counting_the_headers_before_it() {
    // Octet 65512 of the datagram, with the unfragmentable part before it counted in.
    for (first, before, room) in [(44, vec![], 23), (60, ext(44, &[]), 15)] {
        let fits = [before.clone(), frag(17, 8189, false), vec![0; room]].concat();
        assert!(
            !ip6_flags(first, &fits).contains(Flags::FRAGMENT_OVERFLOW),
            "{room}"
        );
        let over = [before, frag(17, 8189, false), vec![0; room + 1]].concat();
        assert!(
            ip6_flags(first, &over).contains(Flags::FRAGMENT_OVERFLOW),
            "{room}"
        );
    }
}

#[test]
fn of_two_fragment_headers_the_last_fragmenting_one_is_the_packets() {
    let payload = [frag(44, 0, true), frag(17, 2, false), vec![0; 8]].concat();
    let bytes = ip6(44, &payload);
    let fragment = ip6::parse(&bytes).unwrap().fragment.unwrap();
    assert_eq!((fragment.offset, fragment.more), (2, false));
    // A header that fragments nothing leaves the one that did.
    let payload = [frag(44, 0, true), frag(17, 0, false), vec![0; 8]].concat();
    let bytes = ip6(44, &payload);
    let fragment = ip6::parse(&bytes).unwrap().fragment.unwrap();
    assert_eq!((fragment.offset, fragment.more), (0, true));
}

#[test]
fn a_zero_payload_length_before_a_hop_by_hop_header_that_is_not_there_is_a_cut_header() {
    // Nothing follows the fixed header, so there is no jumbogram to speak of.
    let bytes = ip6(0, &[]);
    assert_eq!(
        ip6::parse(&bytes),
        Err(net::Error::Truncated {
            layer: net::Layer::Ip6Extension,
            need: 2,
            have: 0
        })
    );
}

#[test]
fn a_first_fragment_cut_by_the_capture_inside_a_header_of_its_chain_is_incomplete() {
    let payload = [frag(60, 0, true), ext(17, &[]), udp(b"")].concat();
    let whole = ip6(44, &payload);
    // The Payload Length states the whole; the capture ends within the destination options header.
    let packet = ip6::parse(&whole[..40 + 8 + 4]).unwrap();
    assert!(packet.flags.contains(Flags::TRUNCATED));
    assert!(packet.flags.contains(Flags::INCOMPLETE_HEADER_CHAIN));
    assert_eq!(
        packet.payload,
        &[][..],
        "what is left of the cut header is not data"
    );
}

#[test]
fn a_udp_length_beyond_the_ipv6_payload_after_its_extension_headers_is_a_bad_length() {
    // The destination options header is part of the Payload Length but not of what the datagram can hold.
    let mut datagram = udp(b"ab");
    datagram[4..6].copy_from_slice(&16u16.to_be_bytes());
    let bytes = ip6(60, &[ext(17, &[]), datagram].concat());
    let view = net::decode(&bytes, None);
    assert!(view.flags.contains(Flags::BAD_LENGTH));
    // Within it, nothing is wrong.
    let bytes = ip6(60, &[ext(17, &[]), udp(b"ab")].concat());
    assert!(net::decode(&bytes, None).flags.is_empty());
}

#[test]
fn only_the_first_fragment_is_read_as_a_transport_header() {
    let datagram = udp(b"12345678");
    for offset in [0, 1, 2] {
        let bytes = ip4_with(17, 0x2000 | offset, &[], &datagram);
        let view = net::decode(&bytes, None);
        assert_eq!(
            view.transport.is_some(),
            offset == 0,
            "IPv4 offset {offset}"
        );
        assert_eq!(view.payload.len(), if offset == 0 { 8 } else { 16 });
        let payload = [frag(17, offset, true), datagram.clone()].concat();
        let bytes = ip6(44, &payload);
        let view = net::decode(&bytes, None);
        assert_eq!(
            view.transport.is_some(),
            offset == 0,
            "IPv6 offset {offset}"
        );
    }
}

#[test]
fn a_set_of_flags_contains_all_of_another_not_any_of_it() {
    let both = Flags::FRAGMENT | Flags::TRUNCATED;
    assert!(both.contains(Flags::FRAGMENT | Flags::TRUNCATED));
    assert!(!Flags::FRAGMENT.contains(both));
    assert!(both.contains(Flags::EMPTY) && Flags::EMPTY.contains(Flags::EMPTY));
}

#[test]
fn spans_that_only_touch_or_hold_nothing_do_not_overlap() {
    let span = |start, len| FragmentSpan { start, len };
    let eight = span(0, 8);
    assert!(eight.overlaps(span(7, 8)) && span(7, 8).overlaps(eight));
    assert!(!eight.overlaps(span(8, 8)) && !span(8, 8).overlaps(eight));
    assert!(eight.overlaps(eight));
    // Nothing in a span that is empty, whichever of the two it is.
    assert!(!eight.overlaps(span(4, 0)) && !span(4, 0).overlaps(eight));
    assert!(!span(4, 0).overlaps(span(4, 0)));
}

#[test]
fn every_flag_is_a_bit_of_its_own() {
    macro_rules! each {
        ($($name:ident)*) => {
            [$((Flags::$name, stringify!($name))),*]
        };
    }
    let all = each![
        TRUNCATED FRAGMENT BAD_LENGTH BAD_CHECKSUM RESERVED_BITS OPTION_LENGTH_TOO_SMALL OPTION_OVERRUN
        OPTION_BAD_SIZE NONZERO_PADDING WINDOW_SCALE_TOO_LARGE WINDOW_SCALE_WITHOUT_SYN MISALIGNED_FRAGMENT
        FRAGMENT_OVERFLOW TINY_FRAGMENT TCP_FRAGMENT_OFFSET_ONE INCOMPLETE INCOMPLETE_HEADER_CHAIN EXT_ORDER
        UNRECOGNISED_OPTION_ACTION CHECKSUM_UNVERIFIABLE OVERLAPPING_FRAGMENT FRAGMENT_STATE_DROPPED
        DUPLICATE_FRAGMENT
    ];
    for (flag, name) in all {
        // Debug lists every name whose bit is set, so a bit shared with another flag shows up as two.
        assert_eq!(format!("{flag:?}"), format!("{{{name}}}"));
    }
}

#[test]
fn the_tcp_control_bits_are_those_of_rfc_9293() {
    let bits = [
        Control::CWR,
        Control::ECE,
        Control::URG,
        Control::ACK,
        Control::PSH,
        Control::RST,
        Control::SYN,
        Control::FIN,
    ];
    assert_eq!(bits, [0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01]);
}

#[test]
fn a_tcp_segment_gives_its_checksum_and_urgent_pointer_from_their_own_octets() {
    let mut bytes = tcp(&[], b"");
    bytes[16..18].copy_from_slice(&[0x12, 0x34]);
    bytes[18..20].copy_from_slice(&[0x56, 0x78]);
    let segment = tcp_header::parse(&bytes).unwrap();
    assert_eq!((segment.checksum, segment.urgent), (0x1234, 0x5678));
}

#[test]
fn a_timestamps_option_of_the_wrong_size_is_a_bad_size_and_not_the_option() {
    // Kind 8 with six octets of option in all, where RFC 7323 3.2 has ten.
    let bytes = tcp(&[8, 6, 0, 0, 0, 0], b"");
    let segment = tcp_header::parse(&bytes).unwrap();
    assert!(segment.flags.contains(Flags::OPTION_BAD_SIZE));
    assert!(matches!(
        segment.options().next(),
        Some(TcpOption::Unknown { kind: 8, .. })
    ));
}

#[test]
fn only_the_options_read_with_the_connection_state_say_so() {
    let options = [
        (TcpOption::MaximumSegmentSize(1460), false),
        (TcpOption::WindowScale(7), true),
        (
            TcpOption::Timestamps {
                value: 1,
                echo_reply: 2,
            },
            true,
        ),
        (TcpOption::Unknown { kind: 4, data: &[] }, false),
    ];
    for (option, depends) in options {
        assert_eq!(option.depends_on_connection_state(), depends, "{option:?}");
    }
}
