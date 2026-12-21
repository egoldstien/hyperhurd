//! The file format: header, byte order, resolution, records, snapshot length and link type.

mod pcap_support;

use pcap_support::{MAGICS, file_header, honest, sample, versioned_header};
use pcapkit::pcap::{
    ByteOrder, Error, Header, Options, Reader, Record, RecordFlags, Resolution, linktype,
};
use pcapkit::{LinkType, Timestamp};

fn first(file: &[u8], options: Options) -> Result<Record<'_>, Error> {
    Reader::with_options(file, options)?
        .next()
        .expect("one record")
}

#[test]
fn header_decodes_each_field_and_encodes_the_same_octets() {
    // Little-endian, microseconds, 2.4, non-zero reserved fields, snaplen 65535, P set with FCS length 2.
    let octets: [u8; 24] = [
        0xD4, 0xC3, 0xB2, 0xA1, 0x02, 0x00, 0x04, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0xFF, 0xFF, 0x00, 0x00, 0x01, 0x00, 0x00, 0x24,
    ];
    let header = Header::parse(&octets, Options::strict()).unwrap();
    assert_eq!(header.byte_order, ByteOrder::Little);
    assert_eq!(header.resolution, Resolution::Micros);
    assert_eq!((header.version_major, header.version_minor), (2, 4));
    assert_eq!(header.reserved1, 0x4433_2211);
    assert_eq!(header.reserved2, 0x8877_6655);
    assert_eq!(header.snaplen, 65_535);
    assert_eq!(header.link_type(), linktype::ETHERNET);
    assert_eq!(header.fcs_len_words(), Some(2));
    assert_eq!(header.encode(), octets);
}

#[test]
fn fcs_length_means_nothing_without_the_p_bit() {
    let file = file_header(true, false, 10, 0x2000_0001);
    let header = Header::parse(&file, Options::strict()).unwrap();
    assert_eq!(header.fcs_len_words(), None);
    assert_eq!(header.encode().as_slice(), file);
}

#[test]
fn short_unknown_and_unsupported_are_three_errors() {
    let good = file_header(false, false, 10, 1);
    assert_eq!(
        Reader::new(&good[..23]).err(),
        Some(Error::Truncated {
            offset: 0,
            needed: 24,
            available: 23
        })
    );
    assert_eq!(
        Reader::new(&[0x0A, 0x0D, 0x0D, 0x0A]).err(),
        Some(Error::BadMagic {
            found: [0x0A, 0x0D, 0x0D, 0x0A]
        })
    );
    let other = versioned_header(false, false, (3, 4), 10, 1);
    for options in [Options::strict(), Options::lenient()] {
        assert_eq!(
            Header::parse(&other, options),
            Err(Error::UnsupportedVersion { major: 3, minor: 4 })
        );
    }
    let minor = versioned_header(false, false, (2, 3), 10, 1);
    assert_eq!(
        Header::parse(&minor, Options::strict()),
        Err(Error::UnsupportedVersion { major: 2, minor: 3 })
    );
    let header = Header::parse(&minor, Options::lenient()).unwrap();
    assert!(header.anomalies().minor_version);
}

#[test]
fn reserved_link_bits_are_an_error_or_a_flag() {
    for bit in [0x0800_0000, 0x0200_0000, 0x0001_0000] {
        let file = file_header(false, false, 10, bit | 1);
        assert_eq!(
            Header::parse(&file, Options::strict()),
            Err(Error::ReservedLinkBits { field: bit | 1 })
        );
        let header = Header::parse(&file, Options::lenient()).unwrap();
        assert!(header.anomalies().reserved_link_bits);
        assert_eq!(header.link_type(), linktype::ETHERNET);
    }
}

#[test]
fn all_four_magic_sequences_read_to_the_same_values() {
    for (magic, big, nanos) in MAGICS {
        let file = sample(big, nanos);
        assert_eq!(file[..4], magic);
        let reader = Reader::new(&file).unwrap();
        let header = *reader.header();
        assert_eq!(header.byte_order == ByteOrder::Big, big);
        assert_eq!(header.resolution == Resolution::Nanos, nanos);
        assert_eq!(header.snaplen, 100);
        let records: Vec<_> = reader.map(Result::unwrap).collect();
        let lengths: Vec<_> = records
            .iter()
            .map(|r| (r.captured_len, r.original_len, r.ts_secs, r.ts_frac))
            .collect();
        assert_eq!(lengths, [(5, 5, 1, 2), (0, 0, 3, 4), (3, 90, 5, 6)]);
    }
}

#[test]
fn a_record_in_the_other_byte_order_is_not_special_cased() {
    let mut file = file_header(false, false, 100, 1);
    file.extend(honest(true, 1, 2, b"abc"));
    assert!(matches!(
        first(&file, Options::strict()),
        Err(Error::RecordTooLong {
            captured_len: 0x0300_0000,
            ..
        })
    ));
}

#[test]
fn both_resolutions_give_one_timestamp_type() {
    for (nanos, frac, expected) in [
        (false, 999_999, 999_999_000),
        (true, 999_999_999, 999_999_999),
    ] {
        let mut file = file_header(false, nanos, 100, 1);
        file.extend(honest(false, u32::MAX, frac, b"a"));
        let found = first(&file, Options::strict()).unwrap();
        assert_eq!(
            found.timestamp,
            Timestamp::new(u64::from(u32::MAX), expected)
        );
    }
}

#[test]
fn a_subsecond_value_of_one_second_is_out_of_range() {
    for (nanos, frac, resolution) in [
        (false, 1_000_000, Resolution::Micros),
        (true, 1_000_000_000, Resolution::Nanos),
        (false, u32::MAX, Resolution::Micros),
    ] {
        let mut file = file_header(true, nanos, 100, 1);
        file.extend(honest(true, 7, frac, b"a"));
        assert_eq!(
            first(&file, Options::strict()),
            Err(Error::SubsecondOutOfRange {
                offset: 24,
                value: frac,
                resolution
            })
        );
        let found = first(&file, Options::lenient()).unwrap();
        assert_eq!(found.timestamp, None);
        assert_eq!((found.ts_secs, found.ts_frac), (7, frac));
        assert!(found.flags.subsecond_out_of_range);
    }
}

#[test]
fn records_borrow_the_input_and_are_not_padded() {
    let file = sample(false, false);
    let records: Vec<_> = Reader::new(&file).unwrap().map(Result::unwrap).collect();
    let offsets: Vec<_> = records.iter().map(|r| r.offset).collect();
    assert_eq!(offsets, [24, 45, 61]);
    for (found, expected) in records.iter().zip([&b"abcde"[..], b"", b"xyz"]) {
        assert_eq!(found.data, expected);
        let at = usize::try_from(found.offset).unwrap() + 16;
        assert!(std::ptr::eq(found.data.as_ptr(), file[at..].as_ptr()));
    }
    assert!(!records[0].truncated_by_capture());
    assert!(records[2].truncated_by_capture());
    assert_eq!(records[2].flags, RecordFlags::default());
}

#[test]
fn end_between_records_is_clean_and_within_one_is_an_error() {
    let file = sample(false, false);
    assert_eq!(Reader::new(&file[..24]).unwrap().count(), 0);
    let two: Vec<_> = Reader::new(&file[..61]).unwrap().collect();
    assert_eq!(two.len(), 2);
    assert!(two.iter().all(Result::is_ok));

    let mut reader = Reader::new(&file[..70]).unwrap().skip(2);
    assert_eq!(
        reader.next(),
        Some(Err(Error::Truncated {
            offset: 61,
            needed: 16,
            available: 9
        }))
    );
    assert_eq!(reader.next(), None);
}

#[test]
fn a_record_above_the_snaplen_is_an_error_or_a_flag() {
    let mut file = file_header(false, false, 3, 1);
    file.extend(honest(false, 0, 0, b"abc"));
    file.extend(honest(false, 0, 0, b"abcd"));
    let found: Vec<_> = Reader::new(&file).unwrap().collect();
    assert!(found[0].is_ok(), "a record of exactly snaplen is allowed");
    assert_eq!(
        found[1],
        Err(Error::CapturedExceedsSnapLen {
            offset: 43,
            captured_len: 4,
            snaplen: 3
        })
    );
    let lenient: Vec<_> = Reader::lenient(&file)
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(!lenient[0].flags.exceeds_snaplen);
    assert!(lenient[1].flags.exceeds_snaplen);
    assert_eq!(lenient[1].data, b"abcd");
}

#[test]
fn link_types_are_named_or_preserved() {
    for (number, name) in [
        (0, linktype::NULL),
        (1, linktype::ETHERNET),
        (9, linktype::PPP),
        (101, linktype::RAW),
        (105, linktype::IEEE802_11),
        (108, linktype::LOOP),
        (113, linktype::LINUX_SLL),
        (228, linktype::IPV4),
        (229, linktype::IPV6),
        (276, linktype::LINUX_SLL2),
        (65_535, LinkType(65_535)),
        (11, LinkType(11)),
    ] {
        let file = file_header(true, false, 10, number);
        assert_eq!(Reader::new(&file).unwrap().header().link_type(), name);
        assert_eq!(name.0, number);
    }
}

#[test]
fn the_largest_link_type_that_fits_is_kept_and_the_next_is_refused() {
    let header = Header::new(ByteOrder::Little, Resolution::Micros, 1, LinkType(65_535)).unwrap();
    assert_eq!(header.link_type(), LinkType(65_535));
    assert_eq!(header.encode()[20..24], [0xFF, 0xFF, 0, 0]);
    assert!(Header::new(ByteOrder::Little, Resolution::Micros, 1, LinkType(65_536)).is_err());
}

#[test]
fn a_timestamp_takes_nanoseconds_below_one_second_only() {
    assert_eq!(
        Timestamp::new(7, 999_999_999),
        Some(Timestamp {
            secs: 7,
            nanos: 999_999_999
        })
    );
    assert_eq!(Timestamp::new(7, 1_000_000_000), None);
    assert_eq!(Timestamp::new(7, u32::MAX), None);
}
