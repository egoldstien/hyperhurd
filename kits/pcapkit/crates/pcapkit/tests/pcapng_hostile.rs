//! `hostile.blocklen`, `hostile.optloop`, `hostile.sections`, `hostile.iface`,
//! `hostile.truncate`, `hostile.alloc` and `hostile.noio` for pcapng.

#[path = "pcapng_common.rs"]
mod common;

use common::*;
use pcapkit::pcapng::{MAX_BLOCK_LEN, MAX_INTERFACES, MAX_OPTIONS, MAX_SECTIONS};

/// The error from the whole-input reader, which the chunked one must also give.
fn both_error(file: &[u8], limits: Limits) -> Error {
    let whole = Reader::with_limits(file, limits)
        .find_map(Result::err)
        .expect("the file should be rejected");
    let mut feeder = Feeder::with_limits(limits);
    feeder.push(file);
    assert_eq!(feeder.finish(), Err(whole));
    whole
}

fn kind_of(file: &[u8]) -> ErrorKind {
    both_error(file, Limits::default()).kind
}

#[test]
fn leading_and_trailing_lengths_must_agree() {
    for e in BOTH {
        let file = [shb(e), framed(e, 0x99, 16, &[0; 4], 20)].concat();
        let found = both_error(&file, Limits::default());
        assert_eq!(found.offset, 28);
        assert_eq!(
            found.kind,
            ErrorKind::LengthMismatch {
                leading: 16,
                trailing: 20
            }
        );
        let mut header = shb(e);
        let last = header.len() - 4;
        header[last..].copy_from_slice(&u32b(e, 32));
        assert!(matches!(kind_of(&header), ErrorKind::LengthMismatch { .. }));
    }
}

#[test]
fn a_length_below_the_minimum_or_misaligned_is_rejected() {
    for e in BOTH {
        for length in [0, 4, 8, 11] {
            let file = [shb(e), framed(e, 0x99, length, &[], length)].concat();
            assert_eq!(kind_of(&file), ErrorKind::BadBlockLength { length });
        }
        for length in [13, 14, 15, 17] {
            let file = [shb(e), framed(e, 0x99, length, &[0; 8], length)].concat();
            assert_eq!(kind_of(&file), ErrorKind::Misaligned { length });
        }
        for length in [12, 16, 19] {
            let mut file = shb(e);
            file[4..8].copy_from_slice(&u32b(e, length));
            assert_eq!(kind_of(&file), ErrorKind::BadBlockLength { length });
        }
        // Long enough for the fixed frame, too short for a version 1.0 header.
        for length in [20u32, 24] {
            let mut file = shb(e);
            file.truncate(usize::try_from(length).unwrap() - 4);
            file[4..8].copy_from_slice(&u32b(e, length));
            file.extend(u32b(e, length));
            assert_eq!(kind_of(&file), ErrorKind::BadBlockLength { length });
        }
    }
}

#[test]
fn a_block_that_overlaps_its_neighbour_is_rejected() {
    for e in BOTH {
        // The first block claims four octets fewer, then four octets more, than it has.
        for claimed in [12, 20] {
            let file = [
                shb(e),
                framed(e, 0x99, claimed, &[0; 4], 16),
                block(e, 0x99, &[0; 4]),
            ]
            .concat();
            let found = both_error(&file, Limits::default());
            assert_eq!(found.offset, 28);
            assert!(matches!(found.kind, ErrorKind::LengthMismatch { .. }));
        }
    }
}

#[test]
fn an_option_that_runs_off_its_block_is_rejected() {
    for e in BOTH {
        for length in [1, 4, 5, u16::MAX] {
            let options = [u16b(e, 2), u16b(e, length)].concat();
            let file = [shb(e), idb(e, 1, 0, &options), block(e, 0x99, &[0; 64])].concat();
            assert_eq!(kind_of(&file), ErrorKind::OptionOverrun { code: 2, length });
        }
    }
}

#[test]
fn zero_length_options_advance_and_are_capped() {
    for e in BOTH {
        let many = |n: usize| [shb(e), idb(e, 1, 0, &opt(e, 77, &[]).repeat(n))].concat();
        // No end marker, at the cap: read, flagged, and every one seen.
        let file = many(MAX_OPTIONS);
        let blocks = read(&file).unwrap();
        let Block::InterfaceDescription(interface) = blocks[1] else {
            panic!("not an interface");
        };
        assert_eq!(interface.options.iter().count(), MAX_OPTIONS);
        assert!(!interface.options.terminated());
        assert_eq!(
            kind_of(&many(MAX_OPTIONS + 1)),
            ErrorKind::TooManyOptions { cap: MAX_OPTIONS }
        );
        // Code 0 with length 0 ends the list at once, however many follow. The repeats are an anomaly (3.5: it MUST
        // NOT be repeated): a lenient reader flags it, a strict one refuses.
        let ends = [shb(e), idb(e, 1, 0, &END.repeat(100_000))].concat();
        let blocks: Vec<_> = pcapkit::pcapng::Reader::lenient(&ends)
            .map(Result::unwrap)
            .collect();
        let Block::InterfaceDescription(interface) = blocks[1] else {
            panic!("not an interface");
        };
        assert!(interface.option_anomalies().repeated_end);
        assert_eq!(kind_of(&ends), ErrorKind::BadOption { code: 0, length: 0 });
    }
}

#[test]
fn every_interpreted_block_checks_its_options() {
    let e = Endian::Little;
    let bad = [u16b(e, 1), u16b(e, 100)].concat();
    for file in [
        shb_versioned(e, 1, 0, -1, &bad),
        [shb(e), idb(e, 1, 0, &bad)].concat(),
        [shb(e), idb(e, 1, 0, &[]), epb(e, 0, 0, b"ab", &bad)].concat(),
    ] {
        assert!(matches!(kind_of(&file), ErrorKind::OptionOverrun { .. }));
    }
}

#[test]
fn interfaces_are_capped_per_section() {
    let e = Endian::Little;
    let interfaces = |n: usize| [shb(e), idb(e, 1, 0, &[]).repeat(n)].concat();
    assert_eq!(
        read(&interfaces(MAX_INTERFACES)).unwrap().len(),
        MAX_INTERFACES + 1
    );
    assert_eq!(
        kind_of(&interfaces(MAX_INTERFACES + 1)),
        ErrorKind::TooManyInterfaces {
            cap: MAX_INTERFACES
        }
    );
    let two = [interfaces(MAX_INTERFACES), interfaces(MAX_INTERFACES)].concat();
    assert_eq!(read(&two).unwrap().len(), 2 * MAX_INTERFACES + 2);
}

#[test]
fn a_stream_of_nothing_but_section_headers_is_capped() {
    let count = usize::try_from(MAX_SECTIONS).unwrap();
    let headers = shb(Endian::Big).repeat(count);
    assert_eq!(Reader::new(&headers).flatten().count(), count);
    let more = shb(Endian::Big).repeat(count + 1);
    assert_eq!(
        kind_of(&more),
        ErrorKind::TooManySections { cap: MAX_SECTIONS }
    );
}

#[test]
fn blocks_are_capped() {
    let e = Endian::Little;
    let limits = Limits {
        max_blocks: 3,
        ..Limits::default()
    };
    let file = |n| [shb(e), block(e, 0x99, &[]).repeat(n)].concat();
    assert_eq!(Reader::with_limits(&file(2), limits).count(), 3);
    assert_eq!(
        both_error(&file(3), limits).kind,
        ErrorKind::TooManyBlocks { cap: 3 }
    );
}

#[test]
fn a_section_length_past_the_file_is_rejected() {
    for e in BOTH {
        let file = [shb_versioned(e, 1, 0, i64::MAX - 3, &[]), idb(e, 1, 0, &[])].concat();
        assert!(matches!(
            kind_of(&file),
            ErrorKind::SectionLengthMismatch { actual: 20, .. }
        ));
    }
}

#[test]
fn a_packet_must_name_a_described_interface() {
    for e in BOTH {
        for id in [0, 1, u32::MAX] {
            let described = if id == 0 {
                Vec::new()
            } else {
                idb(e, 1, 0, &[])
            };
            let file = [shb(e), described, epb(e, id, 0, b"", &[])].concat();
            assert_eq!(kind_of(&file), ErrorKind::UnknownInterface { id });
        }
        let restarted = [
            shb(e),
            idb(e, 1, 0, &[]),
            idb(e, 1, 0, &[]),
            shb(e),
            idb(e, 1, 0, &[]),
            epb(e, 1, 0, b"", &[]),
        ]
        .concat();
        assert_eq!(kind_of(&restarted), ErrorKind::UnknownInterface { id: 1 });
        for none in [
            [shb(e), spb(e, 0, b"")].concat(),
            [shb(e), idb(e, 1, 0, &[]), shb(e), spb(e, 0, b"")].concat(),
        ] {
            assert_eq!(kind_of(&none), ErrorKind::UnknownInterface { id: 0 });
        }
    }
}

#[test]
fn every_prefix_of_a_valid_file_reads_short_or_fails() {
    let file = sample();
    let total = read(&file).unwrap().len();
    for cut in 0..file.len() {
        let prefix = &file[..cut];
        let results: Vec<_> = Reader::new(prefix).collect();
        let ok = results.iter().filter(|r| r.is_ok()).count();
        assert!(ok < total, "cut at {cut}");
        let failed = results.last().is_some_and(Result::is_err);
        let mut feeder = Feeder::new();
        feeder.push(prefix);
        assert_eq!(feeder.finish().is_err(), failed, "cut at {cut}");
    }
}

#[test]
fn every_single_octet_change_is_survived() {
    let file = sample();
    for at in 0..file.len() {
        for value in [0x00, 0x01, 0x7F, 0xFF, file[at] ^ 0x04] {
            let mut changed = file.clone();
            changed[at] = value;
            // A block is at least twelve octets, so this many results prove progress.
            assert!(Reader::new(&changed).count() <= changed.len() / 12 + 1);
        }
    }
}

#[test]
fn a_length_of_4_gib_is_refused_from_the_first_octets() {
    for e in BOTH {
        let claim = 0xFFFF_FFFC;
        let file = [shb(e), framed(e, 6, claim, &[0; 60], claim)].concat();
        let too_long = ErrorKind::BlockTooLong {
            length: claim,
            cap: MAX_BLOCK_LEN,
        };
        assert_eq!(kind_of(&file), too_long);
        // The chunked reader says so as soon as it has the length, without waiting for the rest.
        let mut feeder = Feeder::new();
        feeder.push(&file[..36]);
        assert!(feeder.next_block().unwrap().is_some());
        assert_eq!(feeder.next_block().unwrap_err().kind, too_long);
        // With the cap lifted it is merely a file that stops early.
        let open = Limits {
            max_block_len: u32::MAX,
            ..Limits::default()
        };
        assert!(matches!(
            both_error(&file, open).kind,
            ErrorKind::Truncated { needed, .. } if needed == u64::from(claim)
        ));
    }
}

#[test]
fn a_block_at_the_length_cap_is_read_and_one_over_is_not() {
    let e = Endian::Little;
    let limits = Limits {
        max_block_len: 32,
        ..Limits::default()
    };
    let at = [shb(e), block(e, 0x99, &[0; 20])].concat();
    assert_eq!(Reader::with_limits(&at, limits).flatten().count(), 2);
    let over = [shb(e), block(e, 0x99, &[0; 24])].concat();
    assert_eq!(
        both_error(&over, limits).kind,
        ErrorKind::BlockTooLong {
            length: 36,
            cap: 32
        }
    );
}

#[test]
fn the_decode_path_uses_no_io_clock_or_unsafe() {
    let sources = [
        include_str!("../src/pcapng/mod.rs"),
        include_str!("../src/pcapng/error.rs"),
        include_str!("../src/pcapng/options.rs"),
        include_str!("../src/pcapng/reader.rs"),
        include_str!("../src/pcapng/time.rs"),
    ];
    for source in sources {
        for forbidden in [
            "std::fs",
            "std::net",
            "std::io",
            "std::time",
            "std::process",
            "std::env",
            "unsafe ",
        ] {
            assert!(!source.contains(forbidden), "{forbidden}");
        }
    }
}
