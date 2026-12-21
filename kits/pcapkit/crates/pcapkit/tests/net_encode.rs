//! `ip4.header` and `ip6.header`: the encoders, held against the decoders.

mod net_common;

use net_common::{DST4, DST6, SRC4, SRC6, ip4_with, ip6, udp};
use pcapkit::net::{ip4, ip6};

/// A header without options, written out by hand from the layout of RFC 791 3.1.
fn plain4() -> ip4::Header<'static> {
    ip4::Header {
        raw: &[],
        tos: 0xb8,
        total_length: 0x0054,
        identification: 0xbeef,
        reserved_flag: false,
        dont_fragment: true,
        more_fragments: false,
        fragment_offset: 0,
        ttl: 63,
        protocol: 17,
        checksum: 0,
        src: SRC4,
        dst: DST4,
    }
}

fn plain6() -> ip6::Header {
    ip6::Header {
        traffic_class: 0xab,
        flow_label: 0x12345,
        payload_length: 10,
        next_header: 17,
        hop_limit: 3,
        src: SRC6,
        dst: DST6,
    }
}

fn encode4(header: &ip4::Header<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    header.encode(&mut out).unwrap();
    out
}

#[test]
fn ip4_header_encode_writes_the_layout_and_the_checksum() {
    let mut expected = vec![
        0x45, 0xb8, 0x00, 0x54, 0xbe, 0xef, 0x40, 0x00, 63, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
    ];
    let sum = net_common::checksum(&expected);
    expected[10..12].copy_from_slice(&sum.to_be_bytes());
    let header = ip4::Header {
        checksum: 0x1111,
        ..plain4()
    };
    assert_eq!(encode4(&header), expected);
}

#[test]
fn ip4_header_encode_round_trips_with_the_decoder() {
    // Flags, offset and options of every shape, padding after end-of-options included.
    let cases: [(u16, &[u8]); 5] = [
        (0x4000, &[]),
        (0x8000, &[148, 4, 0, 0]),
        (0x2000, &[1, 136, 4, 0, 9, 0, 0, 0]),
        (0x1fff, &[68, 1, 0, 7]),
        (0x0001, &[7; 40]),
    ];
    for (word, options) in cases {
        let bytes = ip4_with(17, word, options, &udp(b"x"));
        let parsed = ip4::parse(&bytes).unwrap().header;
        let out = encode4(&parsed);
        assert_eq!(out, parsed.raw, "{word:#x} {options:?}");
        let mut again = out.clone();
        again.extend(udp(b"x"));
        let again = ip4::parse(&again).unwrap().header;
        assert_eq!(again, parsed);
        assert!(again.checksum_ok());
    }
}

#[test]
fn ip4_header_encode_takes_the_fields_over_raw() {
    let bytes = ip4_with(17, 0x4000, &[148, 4, 0, 0], &[]);
    let mut header = ip4::parse(&bytes).unwrap().header;
    header.ttl = 1;
    header.dst = [198, 51, 100, 7];
    let out = encode4(&header);
    let read = ip4::parse(&out).unwrap().header;
    assert_eq!((read.ttl, read.dst), (1, [198, 51, 100, 7]));
    assert_eq!(read.options_area(), [148, 4, 0, 0]);
    assert!(read.checksum_ok());
}

#[test]
fn ip4_header_encode_refuses_and_writes_nothing() {
    use ip4::EncodeError::{FragmentOffset, HeaderLength, TotalLength};
    let zeros = [0; 64];
    for (header, error) in [
        (
            ip4::Header {
                raw: &zeros[..16],
                ..plain4()
            },
            HeaderLength { value: 16 },
        ),
        (
            ip4::Header {
                raw: &zeros[..22],
                ..plain4()
            },
            HeaderLength { value: 22 },
        ),
        (
            ip4::Header {
                raw: &zeros[..64],
                ..plain4()
            },
            HeaderLength { value: 64 },
        ),
        (
            ip4::Header {
                total_length: 19,
                ..plain4()
            },
            TotalLength { value: 19 },
        ),
        (
            ip4::Header {
                raw: &zeros[..24],
                total_length: 23,
                ..plain4()
            },
            TotalLength { value: 23 },
        ),
        (
            ip4::Header {
                fragment_offset: 0x2000,
                ..plain4()
            },
            FragmentOffset { value: 0x2000 },
        ),
    ] {
        let mut out = vec![0xaa];
        assert_eq!(header.encode(&mut out), Err(error));
        assert_eq!(out, [0xaa]);
    }
}

#[test]
fn ip6_header_encode_round_trips_with_the_decoder() {
    let mut out = Vec::new();
    plain6().encode(&mut out).unwrap();
    assert_eq!(out[..8], [0x6a, 0xb1, 0x23, 0x45, 0, 10, 17, 3]);
    assert_eq!(out[8..24], SRC6);
    assert_eq!(out[24..], DST6);

    let extremes = ip6::Header {
        traffic_class: 0xff,
        flow_label: 0x000f_ffff,
        payload_length: u16::MAX,
        next_header: 0xff,
        hop_limit: 0,
        ..plain6()
    };
    for header in [plain6(), extremes] {
        let mut out = Vec::new();
        header.encode(&mut out).unwrap();
        let (read, rest) = ip6::parse_header(&out).unwrap();
        assert_eq!(read, header);
        assert_eq!(rest, [0u8; 0]);
    }

    let bytes = ip6(17, &udp(b"hi"));
    let mut out = Vec::new();
    ip6::parse(&bytes).unwrap().header.encode(&mut out).unwrap();
    assert_eq!(out, bytes[..ip6::HEADER_LEN]);
}

#[test]
fn ip6_header_encode_refuses_and_writes_nothing() {
    let header = ip6::Header {
        flow_label: 0x10_0000,
        ..plain6()
    };
    let mut out = vec![0xaa];
    assert_eq!(
        header.encode(&mut out),
        Err(ip6::EncodeError::FlowLabel { value: 0x10_0000 })
    );
    assert_eq!(out, [0xaa]);
}
