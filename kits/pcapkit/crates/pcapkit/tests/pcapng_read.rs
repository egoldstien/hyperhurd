//! `ng.block`, `ng.shb`, `ng.idb`, `ng.epb`, `ng.spb`, `ng.options`, `ng.tsresol`,
//! `ng.sections` and `ng.unknown`, on hand-built bytes.

#[path = "pcapng_common.rs"]
mod common;

use common::*;
use pcapkit::pcapng::Resolution;
use pcapkit::{LinkType, Timestamp};

#[test]
fn block_frames_are_walked_in_order_in_both_byte_orders() {
    for e in BOTH {
        let file = [shb(e), block(e, 0x99, &[]), block(e, 0x98, &[7; 8])].concat();
        let blocks = read(&file).unwrap();
        assert_eq!(blocks.len(), 3);
        assert!(matches!(
            blocks[2],
            Block::Unknown { kind: 0x98, body, endian } if body == [7; 8] && endian == e
        ));
    }
}

#[test]
fn section_header_gives_byte_order_version_length_and_options() {
    for e in BOTH {
        let options = [opt(e, 3, b"os"), END.to_vec()].concat();
        let interface = idb(e, 1, 0, &[]);
        let length = i64::try_from(interface.len()).unwrap();
        let file = [shb_versioned(e, 1, 0, length, &options), interface].concat();
        let Block::SectionHeader(header) = read(&file).unwrap()[0] else {
            panic!("not a section header");
        };
        assert_eq!((header.endian, header.major, header.minor), (e, 1, 0));
        assert!(header.supported);
        assert_eq!(header.section_length, u64::try_from(length).ok());
        assert_eq!(header.options.get(3), Some(&b"os"[..]));
        assert!(header.options.terminated());
    }
}

#[test]
fn a_file_must_start_with_a_section_header() {
    for e in BOTH {
        let found = error(&idb(e, 1, 0, &[])).kind;
        assert!(matches!(found, ErrorKind::NotSectionHeader { .. }));
    }
    assert!(matches!(
        error(&[0xD4]).kind,
        ErrorKind::Truncated { needed: 12, .. }
    ));
    assert!(matches!(
        error(&[]).kind,
        ErrorKind::Truncated { available: 0, .. }
    ));
}

#[test]
fn a_wrong_byte_order_magic_is_named() {
    let mut file = shb(Endian::Little);
    file[8] = 0;
    assert!(matches!(
        error(&file).kind,
        ErrorKind::BadByteOrderMagic { .. }
    ));
}

#[test]
fn minor_version_2_is_read_as_0() {
    let e = Endian::Little;
    let file = [shb_versioned(e, 1, 2, -1, &[]), idb(e, 1, 0, &[])].concat();
    let blocks = read(&file).unwrap();
    assert!(matches!(blocks[0], Block::SectionHeader(h) if h.supported));
    assert!(matches!(blocks[1], Block::InterfaceDescription(_)));
}

#[test]
fn a_section_of_another_version_is_skipped_up_to_the_next_header() {
    for (major, minor) in [(2, 0), (1, 1)] {
        let e = Endian::Big;
        let file = [
            shb_versioned(e, major, minor, -1, &[]),
            idb(e, 1, 0, &[]),
            epb(e, 9, 0, b"x", &[]),
            shb(e),
            idb(e, 1, 0, &[]),
        ]
        .concat();
        let blocks = read(&file).unwrap();
        assert!(matches!(blocks[0], Block::SectionHeader(h) if !h.supported));
        assert!(matches!(blocks[1], Block::Unknown { kind: 1, .. }));
        assert!(matches!(blocks[2], Block::Unknown { kind: 6, .. }));
        assert!(matches!(blocks[4], Block::InterfaceDescription(_)));
    }
}

#[test]
fn interfaces_are_numbered_in_order_of_appearance() {
    for e in BOTH {
        let file = [
            shb(e),
            idb(e, 1, 96, &[]),
            block(e, 0x99, &[]),
            idb(e, 228, 0, &opt(e, 2, b"eth1")),
        ]
        .concat();
        let blocks = read(&file).unwrap();
        let Block::InterfaceDescription(first) = blocks[1] else {
            panic!("not an interface");
        };
        let Block::InterfaceDescription(second) = blocks[3] else {
            panic!("not an interface");
        };
        assert_eq!(
            (first.id, first.link_type, first.snaplen),
            (0, LinkType(1), 96)
        );
        assert_eq!((second.id, second.link_type), (1, LinkType(228)));
        assert_eq!(second.options.get(2), Some(&b"eth1"[..]));
        assert_eq!(first.resolution, Resolution(6));
        assert_eq!(first.timestamp_offset, 0);
    }
}

#[test]
fn enhanced_packet_has_every_field() {
    for e in BOTH {
        let ticks = (5u64 << 32) + 3;
        let rest = [&b"abcde\0\0\0"[..], &opt(e, 2, &u32b(e, 1)), &END].concat();
        let file = [
            shb(e),
            idb(e, 1, 0, &[]),
            block(e, 6, &epb_body(e, 0, ticks, 5, 1500, &rest)),
        ]
        .concat();
        let Block::EnhancedPacket(packet) = read(&file).unwrap()[2] else {
            panic!("not a packet");
        };
        assert_eq!((packet.interface, packet.link_type), (0, LinkType(1)));
        assert_eq!(packet.ticks, ticks);
        let micros = u32::try_from(ticks % 1_000_000).unwrap();
        assert_eq!(
            packet.timestamp,
            Timestamp::new(ticks / 1_000_000, micros * 1000).unwrap()
        );
        assert_eq!((packet.data, packet.original_len), (&b"abcde"[..], 1500));
        assert_eq!(packet.options.get(2), Some(&u32b(e, 1)[..]));
    }
}

#[test]
fn a_captured_length_beyond_the_block_is_an_error() {
    for e in BOTH {
        for captured in [5, 8, u32::MAX] {
            let file = [
                shb(e),
                idb(e, 1, 0, &[]),
                block(e, 6, &epb_body(e, 0, 0, captured, captured, b"abcd")),
            ]
            .concat();
            assert_eq!(
                error(&file).kind,
                ErrorKind::BadCapturedLength { captured, room: 4 }
            );
        }
    }
}

#[test]
fn a_block_too_short_for_its_fields_is_an_error() {
    for e in BOTH {
        for (kind, len) in [(6, 16), (3, 0), (1, 4)] {
            let file = [shb(e), idb(e, 1, 0, &[]), block(e, kind, &vec![0; len])].concat();
            assert!(matches!(
                error(&file).kind,
                ErrorKind::BadBlockLength { .. }
            ));
        }
    }
}

#[test]
fn simple_packet_length_is_the_smaller_of_snaplen_and_original() {
    for e in BOTH {
        for (snaplen, original, data) in [
            (0, 5, &b"abcde"[..]),
            (100, 5, b"abcde"),
            (3, 5, b"abc"),
            (5, 5, b"abcde"),
        ] {
            let file = [shb(e), idb(e, 1, snaplen, &[]), spb(e, original, data)].concat();
            let packet = read(&file).unwrap()[2].packet().unwrap();
            assert_eq!((packet.data, packet.original_len), (data, original));
            assert_eq!((packet.interface, packet.timestamp), (0, None));
        }
    }
}

#[test]
fn simple_packet_whose_block_disagrees_with_the_derived_length_is_an_error() {
    let e = Endian::Little;
    // Eight octets of data where the lengths say four, and four where they say nine.
    for (original, data) in [(3, &[0u8; 8][..]), (9, &[0u8; 4])] {
        let file = [shb(e), idb(e, 1, 0, &[]), spb(e, original, data)].concat();
        assert!(matches!(
            error(&file).kind,
            ErrorKind::BadCapturedLength { .. }
        ));
    }
}

#[test]
fn unknown_option_codes_are_kept_and_a_list_may_lack_its_end() {
    for e in BOTH {
        let options = [
            opt(e, 0x8001, b"abc"),
            opt(e, 0x8001, b""),
            opt(e, 77, b"z"),
        ]
        .concat();
        let file = [shb(e), idb(e, 1, 0, &options)].concat();
        let Block::InterfaceDescription(interface) = read(&file).unwrap()[1] else {
            panic!("not an interface");
        };
        let seen: Vec<_> = interface
            .options
            .iter()
            .map(|o| (o.code, o.value))
            .collect();
        assert_eq!(seen, [(0x8001, &b"abc"[..]), (0x8001, b""), (77, b"z")]);
        assert!(!interface.options.terminated());
        assert_eq!(interface.options.trailing(), b"");
    }
}

#[test]
fn octets_after_the_end_option_are_kept_apart() {
    let e = Endian::Little;
    let options = [opt(e, 1, b"a"), END.to_vec(), opt(e, 1, b"b")].concat();
    let file = [shb(e), idb(e, 1, 0, &options)].concat();
    let Block::InterfaceDescription(interface) = read(&file).unwrap()[1] else {
        panic!("not an interface");
    };
    assert_eq!(interface.options.iter().count(), 1);
    assert_eq!(interface.options.trailing(), opt(e, 1, b"b"));
}

#[test]
fn time_options_with_a_wrong_length_or_a_second_copy_are_errors() {
    let e = Endian::Big;
    let end_with_a_value = [&u16b(e, 0)[..], &u16b(e, 4), &[0; 4]].concat();
    for options in [
        opt(e, 9, &[]),
        opt(e, 9, &[6, 0]),
        opt(e, 14, &[0; 4]),
        [opt(e, 9, &[6]), opt(e, 9, &[3])].concat(),
        [opt(e, 14, &[0; 8]), opt(e, 14, &[0; 8])].concat(),
        end_with_a_value,
    ] {
        let file = [shb(e), idb(e, 1, 0, &options)].concat();
        assert!(matches!(error(&file).kind, ErrorKind::BadOption { .. }));
    }
}

fn first_timestamp(e: Endian, options: &[u8], ticks: u64) -> Result<Timestamp, ErrorKind> {
    let file = [shb(e), idb(e, 1, 0, options), epb(e, 0, ticks, b"", &[])].concat();
    match read(&file) {
        Ok(blocks) => Ok(blocks[2].packet().unwrap().timestamp.unwrap()),
        Err(error) => Err(error.kind),
    }
}

fn at(secs: u64, nanos: u32) -> Timestamp {
    Timestamp::new(secs, nanos).unwrap()
}

fn seconds(e: Endian, offset: i64) -> Vec<u8> {
    opt(e, 14, &u64b(e, u64::from_ne_bytes(offset.to_ne_bytes())))
}

#[test]
fn resolution_and_offset_convert_the_timestamp() {
    for e in BOTH {
        let with = |r: u8, ticks| first_timestamp(e, &opt(e, 9, &[r]), ticks);
        assert_eq!(first_timestamp(e, &[], 2_000_003), Ok(at(2, 3000)));
        assert_eq!(with(0, 7), Ok(at(7, 0)));
        assert_eq!(with(3, 1234), Ok(at(1, 234_000_000)));
        assert_eq!(with(9, 1_000_000_001), Ok(at(1, 1)));
        assert_eq!(with(12, 1_000_000_001_999), Ok(at(1, 1)));
        // Power of two: 1024 units a second.
        assert_eq!(with(0x8A, 1536), Ok(at(1, 500_000_000)));
        assert_eq!(with(0x80, 9), Ok(at(9, 0)));
        // The finest of each that 64 bits can count.
        assert_eq!(with(19, u64::MAX), Ok(at(1, 844_674_407)));
        assert_eq!(with(0xBF, u64::MAX), Ok(at(1, 999_999_999)));
        assert_eq!(first_timestamp(e, &seconds(e, 100), 1), Ok(at(100, 1000)));
        assert_eq!(first_timestamp(e, &seconds(e, -2), 5_000_000), Ok(at(3, 0)));
    }
}

#[test]
fn a_conversion_that_would_overflow_names_the_interface() {
    for e in BOTH {
        for r in [20, 39, 127, 0xC0, 0xFF] {
            assert_eq!(
                first_timestamp(e, &opt(e, 9, &[r]), 1),
                Err(ErrorKind::TimestampResolution {
                    interface: 0,
                    resolution: r
                })
            );
        }
        let range = Err(ErrorKind::TimestampRange { interface: 0 });
        assert_eq!(first_timestamp(e, &seconds(e, -1), 1), range);
        let huge = [opt(e, 9, &[0]), seconds(e, i64::MAX)].concat();
        assert_eq!(first_timestamp(e, &huge, u64::MAX), range);
    }
}

#[test]
fn an_unusable_resolution_does_not_matter_until_a_packet_needs_it() {
    let e = Endian::Little;
    let file = [shb(e), idb(e, 1, 0, &opt(e, 9, &[0xFF]))].concat();
    assert_eq!(read(&file).unwrap().len(), 2);
}

#[test]
fn each_section_has_its_own_byte_order_and_interfaces() {
    let (a, b) = (Endian::Little, Endian::Big);
    let file = [
        shb(a),
        idb(a, 1, 0, &[]),
        idb(a, 101, 0, &[]),
        epb(a, 1, 1, b"a", &[]),
        shb(b),
        idb(b, 228, 0, &[]),
        epb(b, 0, 2, b"b", &[]),
    ]
    .concat();
    let mut reader = Reader::new(&file);
    let packets: Vec<_> = reader.packets().map(Result::unwrap).collect();
    assert_eq!(packets[0].link_type, LinkType(101));
    assert_eq!(packets[1].link_type, LinkType(228));
    assert_eq!(packets[1].timestamp, Some(at(0, 2000)));
}

#[test]
fn a_section_length_is_checked_against_the_blocks() {
    for e in BOTH {
        let body = [idb(e, 1, 0, &[]), epb(e, 0, 0, b"abcd", &[])].concat();
        let length = i64::try_from(body.len()).unwrap();
        let section = |declared| [shb_versioned(e, 1, 0, declared, &[]), body.clone()].concat();
        let exact = [section(length), section(length), shb(e)].concat();
        assert_eq!(read(&exact).unwrap().len(), 7);
        for declared in [0, 4, length - 4, length + 4] {
            for file in [section(declared), [section(declared), shb(e)].concat()] {
                assert!(
                    matches!(error(&file).kind, ErrorKind::SectionLengthMismatch { .. }),
                    "declared {declared}"
                );
            }
        }
        for declared in [-2, i64::MIN, 6] {
            assert_eq!(
                error(&section(declared)).kind,
                ErrorKind::BadSectionLength { declared }
            );
        }
    }
}

#[test]
fn blocks_that_are_not_interpreted_come_through_raw() {
    for e in BOTH {
        // Name resolution, interface statistics, decryption secrets, custom and a local-use type.
        for kind in [4, 5, 0x0A, 0x0BAD, 0x8000_0001] {
            let file = [shb(e), block(e, kind, &[9, 8, 7, 6]), idb(e, 1, 0, &[])].concat();
            let blocks = read(&file).unwrap();
            assert_eq!(
                blocks[1],
                Block::Unknown {
                    kind,
                    body: &[9, 8, 7, 6],
                    endian: e
                }
            );
            assert_eq!(blocks[1].packet(), None);
            assert_eq!(blocks.len(), 3);
        }
    }
}

#[test]
fn the_reader_stops_at_its_first_error() {
    let e = Endian::Little;
    let file = [shb(e), epb(e, 0, 0, b"", &[]), idb(e, 1, 0, &[])].concat();
    let mut reader = Reader::new(&file);
    assert!(reader.next_block().unwrap().is_ok());
    let failed = reader.next_block().unwrap().unwrap_err();
    assert_eq!(failed.offset, 28);
    assert!(failed.to_string().contains("offset 28"));
    assert!(reader.next_block().is_none());
}
