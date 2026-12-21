//! `ng.stream`: chunked input reads the same as whole input.

#[path = "pcapng_common.rs"]
mod common;

use common::*;

type Seen = (Vec<String>, Result<(), Error>);

fn chunked(file: &[u8], chunks: impl IntoIterator<Item = usize>) -> Seen {
    let mut feeder = Feeder::new();
    let mut seen = Vec::new();
    let mut rest = file;
    for size in chunks {
        let (chunk, after) = rest.split_at(size.min(rest.len()));
        rest = after;
        feeder.push(chunk);
        loop {
            match feeder.next_block() {
                Ok(Some(block)) => seen.push(format!("{block:?}")),
                Ok(None) => break,
                Err(error) => return (seen, Err(error)),
            }
        }
    }
    assert!(rest.is_empty(), "the chunks must cover the file");
    (seen, feeder.finish())
}

fn whole(file: &[u8]) -> Seen {
    let mut seen = Vec::new();
    for result in Reader::new(file) {
        match result {
            Ok(block) => seen.push(format!("{block:?}")),
            Err(error) => return (seen, Err(error)),
        }
    }
    (seen, Ok(()))
}

/// Every split into two chunks, which includes each boundary inside a length field, and a few
/// fixed chunk sizes.
fn same_however_cut(file: &[u8]) {
    let expected = whole(file);
    for cut in 0..=file.len() {
        assert_eq!(
            chunked(file, [cut, file.len() - cut]),
            expected,
            "cut {cut}"
        );
    }
    for size in [1, 2, 3, 5, 7, 11, 64] {
        let chunks = std::iter::repeat_n(size, file.len().div_ceil(size));
        assert_eq!(chunked(file, chunks), expected, "size {size}");
    }
}

#[test]
fn a_valid_file_reads_the_same_in_chunks() {
    let file = sample();
    assert!(whole(&file).1.is_ok());
    same_however_cut(&file);
}

#[test]
fn a_bad_file_fails_the_same_in_chunks() {
    let e = Endian::Big;
    let good = sample();
    for tail in [
        framed(e, 9, 16, &[0; 4], 24),
        framed(e, 9, 14, &[0; 4], 14),
        epb(e, 40, 0, b"", &[]),
        shb_versioned(e, 1, 0, 400, &[]),
        vec![0, 0, 0],
        b"\x0A\x0D\x0D\x0A\x00\x00\x00\x1C\x00\x00\x00\x00".to_vec(),
    ] {
        let file = [good.clone(), tail].concat();
        assert!(whole(&file).1.is_err());
        same_however_cut(&file);
    }
    same_however_cut(&[]);
    same_however_cut(&idb(e, 1, 0, &[]));
}

#[test]
fn an_error_is_repeated_and_later_input_is_ignored() {
    let e = Endian::Little;
    let mut feeder = Feeder::new();
    feeder.push(&idb(e, 1, 0, &[]));
    let first = feeder.next_block().unwrap_err();
    feeder.push(&shb(e));
    assert_eq!(feeder.next_block(), Err(first));
    assert_eq!(feeder.finish(), Err(first));
}

#[test]
fn a_chunk_pushed_after_an_error_is_dropped_not_kept() {
    let mut feeder = Feeder::new();
    feeder.push(&[1, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0]);
    let error = feeder.next_block().unwrap_err();
    let before = format!("{feeder:?}").len();
    feeder.push(&vec![0xAA; 20_000]);
    assert_eq!(feeder.next_block().unwrap_err(), error);
    // The buffer is part of the debug output: it must not have grown by the chunk.
    assert!(format!("{feeder:?}").len() < before + 1_000);
}
