//! Options against the option tables of draft-ietf-opsawg-pcapng-06: 3.5 (an option of invalid length is to be
//! reported, a single option may appear at most once, `opt_endofopt` MUST NOT be repeated), Tables 2, 3, 4 and 10.
//! A lenient reader reports them as `OptionAnomalies`; a strict one stops with `BadOption`.

mod pcapng_common;

use pcapkit::pcapng::{Block, Endian, ErrorKind, Feeder, OptionAnomalies, Reader};
use pcapng_common::{BOTH, END, block, idb, opt, pad, shb, shb_versioned, u16b, u32b};

fn lenient(file: &[u8]) -> Vec<Block<'_>> {
    Reader::lenient(file).map(Result::unwrap).collect()
}

fn strict_error(file: &[u8]) -> ErrorKind {
    Reader::new(file)
        .find_map(Result::err)
        .expect("a strict reader should stop")
        .kind
}

fn interface_anomalies(file: &[u8]) -> OptionAnomalies {
    let Block::InterfaceDescription(interface) = lenient(file)[1] else {
        panic!("not an interface");
    };
    interface.option_anomalies()
}

fn bad(code: u16, length: u16) -> ErrorKind {
    ErrorKind::BadOption { code, length }
}

#[test]
fn a_valid_list_is_clean_and_repeatable_options_may_repeat() {
    for e in BOTH {
        let options = [
            opt(e, 1, b"a"),
            opt(e, 1, b"b"),
            opt(e, 4, &[1; 8]),
            opt(e, 4, &[2; 8]),
            opt(e, 13, &[0]),
            opt(e, 2988, &[0; 4]),
            opt(e, 0x8001, b"x"),
            opt(e, 0x8001, b"y"),
            END.to_vec(),
        ]
        .concat();
        let file = [shb(e), idb(e, 1, 0, &options)].concat();
        assert!(interface_anomalies(&file).is_clean());
        assert!(Reader::new(&file).all(|b| b.is_ok()));
    }
}

#[test]
fn an_option_of_invalid_length_is_reported_and_a_strict_reader_stops() {
    // 3.5: readers SHOULD report options of invalid length and MAY ignore them; Table 3 gives if_fcslen 1, if_speed 8.
    for e in BOTH {
        let options = [opt(e, 13, &[0, 0]), opt(e, 8, &[0; 4]), opt(e, 11, b"")].concat();
        let file = [shb(e), idb(e, 1, 0, &options)].concat();
        let found = interface_anomalies(&file);
        assert_eq!(found.invalid_length, 3);
        assert_eq!(found.first_invalid_length, Some(13));
        assert_eq!(found.repeated, 0);
        assert!(!found.is_clean());
        assert_eq!(strict_error(&file), bad(13, 2));
        // The option stays readable and the other fields are unchanged.
        let Block::InterfaceDescription(interface) = lenient(&file)[1] else {
            panic!();
        };
        assert_eq!(interface.options.get(13), Some(&[0, 0][..]));
    }
}

#[test]
fn a_single_option_given_twice_is_reported() {
    // 3.5: some options may appear at most once; Table 3 marks if_name, if_MACaddr and others "no".
    for e in BOTH {
        let options = [
            opt(e, 2, b"eth0"),
            opt(e, 2, b"eth1"),
            opt(e, 6, &[0; 6]),
            opt(e, 6, &[1; 6]),
            opt(e, 2, b"eth2"),
        ]
        .concat();
        let file = [shb(e), idb(e, 1, 0, &options)].concat();
        let found = interface_anomalies(&file);
        assert_eq!((found.repeated, found.first_repeated), (3, Some(2)));
        assert_eq!(found.invalid_length, 0);
        assert_eq!(strict_error(&file), bad(2, 4));
    }
}

#[test]
fn a_repeated_end_of_options_is_reported() {
    // 3.5: opt_endofopt MUST NOT be repeated within a list of options.
    for e in BOTH {
        let options = [opt(e, 1, b"a"), END.to_vec(), END.to_vec()].concat();
        let file = [shb(e), idb(e, 1, 0, &options)].concat();
        let found = interface_anomalies(&file);
        assert!(found.repeated_end);
        assert_eq!(found.invalid_length + found.repeated, 0);
        assert_eq!(strict_error(&file), bad(0, 0));

        // One end marker, even with other bytes after it, is not a repeat.
        let options = [END.to_vec(), opt(e, 1, b"b")].concat();
        let file = [shb(e), idb(e, 1, 0, &options)].concat();
        assert!(interface_anomalies(&file).is_clean());
    }
}

#[test]
fn the_common_options_are_checked_in_every_block() {
    // Table 1: opt_custom has a minimum length of 4.
    let e = Endian::Little;
    let options = [opt(e, 2989, &[1, 2, 3]), END.to_vec()].concat();
    let file = [shb_versioned(e, 1, 0, -1, &options), idb(e, 1, 0, &[])].concat();
    let Block::SectionHeader(header) = lenient(&file)[0] else {
        panic!();
    };
    assert_eq!(header.option_anomalies().first_invalid_length, Some(2989));
    assert_eq!(strict_error(&file), bad(2989, 3));
}

#[test]
fn a_section_header_repeating_a_single_option_is_reported() {
    // Table 2: shb_userappl is not repeatable.
    let e = Endian::Big;
    let options = [opt(e, 4, b"a"), opt(e, 4, b"b")].concat();
    let file = shb_versioned(e, 1, 0, -1, &options);
    let Block::SectionHeader(header) = lenient(&file)[0] else {
        panic!();
    };
    assert_eq!(header.option_anomalies().repeated, 1);
    assert_eq!(strict_error(&file), bad(4, 1));
}

#[test]
fn packet_options_are_checked_against_table_4() {
    // Table 4: epb_flags 4 octets, once; epb_queue 4 octets; epb_hash and epb_verdict may repeat.
    for e in BOTH {
        let options = [
            opt(e, 2, &u32b(e, 0)),
            opt(e, 2, &u32b(e, 0)),
            opt(e, 6, &[0; 2]),
            opt(e, 3, &[2, 0, 0, 0, 0]),
            opt(e, 3, &[2, 0, 0, 0, 1]),
            END.to_vec(),
        ]
        .concat();
        let file = [
            shb(e),
            idb(e, 1, 0, &[]),
            pcapng_common::epb(e, 0, 1, b"ab", &options),
        ]
        .concat();
        let Block::EnhancedPacket(packet) = lenient(&file)[2] else {
            panic!();
        };
        let found = packet.option_anomalies();
        assert_eq!(
            (found.invalid_length, found.first_invalid_length),
            (1, Some(6))
        );
        assert_eq!((found.repeated, found.first_repeated), (1, Some(2)));
        // The second epb_flags comes before the bad epb_queue in file order.
        assert_eq!(strict_error(&file), bad(2, 4));
    }
}

#[test]
fn a_packet_cut_short_has_no_options_to_report() {
    let e = Endian::Little;
    let body = pcapng_common::epb_body(e, 0, 1, 99, 99, b"abcd");
    let file = [shb(e), idb(e, 1, 0, &[]), block(e, 6, &body)].concat();
    let Block::EnhancedPacket(packet) = lenient(&file)[2] else {
        panic!();
    };
    assert!(packet.cut_short && packet.option_anomalies().is_clean());
}

#[test]
fn an_obsolete_packet_uses_its_own_table() {
    // Appendix A, Table 10: pack_flags 4 octets, once. Code 6 is not defined there, so any length is fine.
    let e = Endian::Little;
    let options = [
        opt(e, 2, &[0; 3]),
        opt(e, 6, &[0; 2]),
        opt(e, 2, &u32b(e, 0)),
    ]
    .concat();
    let body = [
        &u16b(e, 0)[..],
        &u16b(e, 0),
        &u32b(e, 0),
        &u32b(e, 1),
        &u32b(e, 2),
        &u32b(e, 2),
        &pad(b"ab".to_vec()),
        &options,
    ]
    .concat();
    let file = [shb(e), idb(e, 1, 0, &[]), block(e, 2, &body)].concat();
    let Block::ObsoletePacket(packet) = lenient(&file)[2] else {
        panic!();
    };
    let found = packet.option_anomalies();
    assert_eq!((found.invalid_length, found.repeated), (1, 1));
    assert_eq!(found.first_invalid_length, Some(2));
}

#[test]
fn a_chunked_lenient_reader_never_fails_on_them() {
    let e = Endian::Little;
    let options = [
        opt(e, 13, &[0, 0]),
        opt(e, 2, b"a"),
        opt(e, 2, b"b"),
        END.to_vec(),
        END.to_vec(),
    ]
    .concat();
    let file = [shb(e), idb(e, 1, 0, &options)].concat();
    let mut feeder = Feeder::new().strictness(false);
    feeder.push(&file);
    let mut blocks = 0;
    while feeder.next_block().unwrap().is_some() {
        blocks += 1;
    }
    assert_eq!(blocks, 2);
    let mut strict = Feeder::new();
    strict.push(&file);
    let mut failed = false;
    while let Ok(Some(_)) = strict.next_block() {}
    failed |= strict.next_block().is_err();
    assert!(failed);
}
