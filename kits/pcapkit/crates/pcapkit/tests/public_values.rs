//! Values a caller builds from the public fields rather than getting from a decoder. The accessors on them must
//! answer, not panic, whatever the fields say.

use pcapkit::net::ip4::{Header, Packet};
use pcapkit::net::ip6::ExtHeader;
use pcapkit::net::tcp::{Control, Segment};
use pcapkit::net::{Flags, Fragment, protocol};

fn segment<'a>(raw: &'a [u8], payload: &'a [u8]) -> Segment<'a> {
    Segment {
        src_port: 1,
        dst_port: 2,
        sequence: 0,
        acknowledgment: 0,
        reserved: 0,
        control: Control(0),
        window: 0,
        checksum: 0,
        urgent: 0,
        raw,
        payload,
        flags: Flags::default(),
    }
}

#[test]
fn a_segment_shorter_than_its_payload_has_no_header() {
    let built = segment(b"abc", b"abcdef");
    assert_eq!(built.header_len(), 0);
    assert_eq!(built.options().count(), 0);
}

#[test]
fn a_segment_without_a_fixed_header_has_no_options() {
    let built = segment(b"abcd", b"");
    assert_eq!(built.header_len(), 4);
    assert_eq!(built.options().count(), 0);
}

#[test]
fn an_extension_header_cut_below_its_first_octets_has_no_options() {
    for data in [&[][..], &[7][..]] {
        for kind in [protocol::HOP_BY_HOP, protocol::DESTINATION_OPTIONS] {
            let built = ExtHeader {
                kind,
                next_header: 0,
                data,
            };
            assert_eq!(built.options().count(), 0);
        }
    }
}

#[test]
fn a_total_length_below_the_header_has_no_span_octets() {
    let header = Header {
        raw: &[0; 20],
        tos: 0,
        total_length: 8,
        identification: 1,
        reserved_flag: false,
        dont_fragment: false,
        more_fragments: true,
        fragment_offset: 0,
        ttl: 64,
        protocol: 17,
        checksum: 0,
        src: [10, 0, 0, 1],
        dst: [10, 0, 0, 2],
    };
    let built = Packet {
        header,
        payload: &[],
        fragment: Some(Fragment {
            id: 1,
            offset: 0,
            more: true,
        }),
        flags: Flags::default(),
    };
    assert_eq!(built.fragment_span().map(|span| span.len), Some(0));
}

/// Traits a caller expects of small value types: keys of a map or set, and a comparison in a test.
#[test]
fn small_value_types_can_be_keys() {
    use pcapkit::flow::{Direction, Format};
    use pcapkit::net::IpVersion;
    use pcapkit::net::csum::Verdict;
    use pcapkit::pcapng::{Endian, PacketRecord};
    use std::collections::HashSet;

    let formats = HashSet::from([Format::Pcap, Format::Pcapng, Format::Pcap]);
    assert_eq!(formats.len(), 2);
    let directions = HashSet::from([Direction::Sent, Direction::Received, Direction::Other]);
    assert_eq!(directions.len(), 3);
    assert_eq!(HashSet::from([IpVersion::V4, IpVersion::V6]).len(), 2);
    assert_eq!(HashSet::from([Verdict::Valid, Verdict::Invalid]).len(), 2);
    assert_eq!(HashSet::from([Endian::Little, Endian::Big]).len(), 2);
    assert_eq!(HashSet::from([Control(2), Control::default()]).len(), 2);

    let record = PacketRecord {
        interface: 0,
        ticks: 1,
        original_len: 1,
        data: &[0],
        options: &[],
    };
    assert_eq!(record, record);
    assert_ne!(record, PacketRecord { ticks: 2, ..record });
}
