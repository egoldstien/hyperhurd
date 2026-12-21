//! Input built to break a reader.

mod pcap_support;

use std::fs;
use std::path::Path;

use pcap_support::{MAGICS, file_header, honest, read_chunked, read_whole, record, sample};
use pcapkit::pcap::{Error, MAX_RECORD_LEN, Options, Reader, StreamReader};

const BOTH: [Options; 2] = [Options::strict(), Options::lenient()];

#[test]
fn every_prefix_of_a_valid_file_is_an_error_or_a_shorter_reading() {
    for (_, big, nanos) in MAGICS {
        let file = sample(big, nanos);
        for options in BOTH {
            let full = read_whole(&file, options);
            for len in 0..file.len() {
                let found = read_whole(&file[..len], options);
                assert!(found.len() <= full.len(), "prefix {len}");
                // All but the last item are untouched records of the full file.
                let same = found.len().saturating_sub(1);
                assert_eq!(found[..same], full[..same], "prefix {len}");
                assert_eq!(read_chunked(&file[..len], options, 1), found);
            }
        }
    }
}

#[test]
fn no_single_damaged_octet_panics() {
    let file = sample(false, false);
    for at in 0..file.len() {
        for value in [0x00, 0x01, 0x7F, 0x80, 0xFF] {
            let mut damaged = file.clone();
            damaged[at] = value;
            for options in BOTH {
                assert_eq!(
                    read_chunked(&damaged, options, 3),
                    read_whole(&damaged, options)
                );
            }
        }
    }
}

#[test]
fn a_claim_of_four_gibibytes_is_refused_from_the_record_header_alone() {
    let mut file = file_header(false, false, u32::MAX, 1);
    file.extend(record(false, 0, 0, u32::MAX, u32::MAX, &[0; 60]));
    assert_eq!(file.len(), 100);
    let error = Error::RecordTooLong {
        offset: 24,
        captured_len: u32::MAX,
        limit: MAX_RECORD_LEN,
    };
    for options in BOTH {
        assert_eq!(read_whole(&file, options), [Err(error)]);
        let mut reader = StreamReader::new(options);
        reader.push(&file[..40]);
        assert_eq!(reader.next_record(), Err(error));
        assert_eq!(reader.needed(), 0);
    }
}

#[test]
fn the_cap_accepts_its_own_value_and_refuses_one_more() {
    let options = Options {
        max_record_len: 4,
        ..Options::strict()
    };
    let mut file = file_header(false, false, 100, 1);
    file.extend(honest(false, 0, 0, b"abcd"));
    file.extend(honest(false, 0, 0, b"abcde"));
    let found: Vec<_> = Reader::with_options(&file, options).unwrap().collect();
    assert!(found[0].is_ok());
    assert!(matches!(
        found[1],
        Err(Error::RecordTooLong {
            captured_len: 5,
            limit: 4,
            ..
        })
    ));
}

#[test]
fn a_zero_snaplen_is_refused_or_flagged_and_limits_nothing() {
    let mut file = file_header(false, false, 0, 1);
    file.extend(honest(false, 0, 0, b"abc"));
    assert_eq!(Reader::new(&file).err(), Some(Error::ZeroSnapLen));
    let reader = Reader::lenient(&file).unwrap();
    assert!(reader.header().anomalies().zero_snaplen);
    let found: Vec<_> = reader.map(Result::unwrap).collect();
    assert_eq!(found.len(), 1);
    assert!(!found[0].flags.exceeds_snaplen);
}

#[test]
fn a_snaplen_larger_than_the_file_sizes_nothing() {
    let mut file = file_header(false, false, u32::MAX, 1);
    file.extend(honest(false, 0, 0, b"abc"));
    for options in BOTH {
        let found: Vec<_> = Reader::with_options(&file, options).unwrap().collect();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].unwrap().data, b"abc");
    }
}

#[test]
fn a_captured_length_above_the_original_is_named() {
    let mut file = file_header(true, false, 100, 1);
    file.extend(record(true, 0, 0, 3, 2, b"abc"));
    assert_eq!(
        read_whole(&file, Options::strict()),
        [Err(Error::CapturedExceedsOriginal {
            offset: 24,
            captured_len: 3,
            original_len: 2
        })]
    );
    let found = Reader::lenient(&file).unwrap().next().unwrap().unwrap();
    assert!(found.flags.exceeds_original);
    assert_eq!((found.data, found.original_len), (&b"abc"[..], 2));
}

#[test]
fn a_captured_length_past_the_end_is_named_or_returns_what_remains() {
    let mut file = file_header(false, false, 100, 1);
    file.extend(record(false, 0, 0, 10, 10, b"abc"));
    assert_eq!(
        read_whole(&file, Options::strict()),
        [Err(Error::CapturedExceedsInput {
            offset: 24,
            captured_len: 10,
            remaining: 3
        })]
    );
    let found: Vec<_> = Reader::lenient(&file)
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(found.len(), 1);
    assert!(found[0].flags.cut_short);
    assert_eq!((found[0].data, found[0].captured_len), (&b"abc"[..], 10));
}

/// `hostile.noio`, for this module only.
#[test]
fn the_pcap_sources_use_no_socket_file_clock_or_randomness_api() {
    let forbidden = [
        "std::fs",
        "std::net",
        "std::time",
        "std::process",
        "std::env",
        "std::thread",
        "File::",
        "TcpStream",
        "UdpSocket",
        "SystemTime",
        "Instant::",
        "rand::",
        "unsafe",
    ];
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/pcap");
    let mut seen = 0;
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let text = fs::read_to_string(&path).unwrap();
        for name in forbidden {
            assert!(!text.contains(name), "{} mentions {name}", path.display());
        }
        seen += 1;
    }
    assert!(seen >= 8, "only {seen} files looked at");
}
