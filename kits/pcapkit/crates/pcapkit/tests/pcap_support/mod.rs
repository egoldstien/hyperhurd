//! Capture files built by hand, octet by octet, so that the tests do not trust the writer they test.

// Each test binary uses only some of these.
#![allow(dead_code)]

use pcapkit::pcap::{Error, Options, Reader, Record, StreamReader};

/// The four magic octet sequences of draft-ietf-opsawg-pcap-09, section 4.1: octets, big-endian, nanoseconds.
pub const MAGICS: [([u8; 4], bool, bool); 4] = [
    ([0xA1, 0xB2, 0xC3, 0xD4], true, false),
    ([0xA1, 0xB2, 0x3C, 0x4D], true, true),
    ([0xD4, 0xC3, 0xB2, 0xA1], false, false),
    ([0x4D, 0x3C, 0xB2, 0xA1], false, true),
];

fn word(big: bool, value: u32) -> [u8; 4] {
    if big {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    }
}

fn half(big: bool, value: u16) -> [u8; 2] {
    if big {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    }
}

/// A version 2.4 file header.
pub fn file_header(big: bool, nanos: bool, snaplen: u32, link_info: u32) -> Vec<u8> {
    versioned_header(big, nanos, (2, 4), snaplen, link_info)
}

/// A file header of any version.
pub fn versioned_header(
    big: bool,
    nanos: bool,
    (major, minor): (u16, u16),
    snaplen: u32,
    link_info: u32,
) -> Vec<u8> {
    let magic = MAGICS
        .iter()
        .find(|m| (m.1, m.2) == (big, nanos))
        .expect("all four combinations are listed")
        .0;
    let mut out = magic.to_vec();
    out.extend(half(big, major));
    out.extend(half(big, minor));
    out.extend([0; 8]);
    out.extend(word(big, snaplen));
    out.extend(word(big, link_info));
    out
}

/// A record whose captured length is whatever the caller claims.
pub fn record(
    big: bool,
    secs: u32,
    frac: u32,
    captured: u32,
    original: u32,
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    for value in [secs, frac, captured, original] {
        out.extend(word(big, value));
    }
    out.extend(data);
    out
}

/// A record that tells the truth about its data.
pub fn honest(big: bool, secs: u32, frac: u32, data: &[u8]) -> Vec<u8> {
    let len = u32::try_from(data.len()).unwrap();
    record(big, secs, frac, len, len, data)
}

/// A valid Ethernet file with records of 5, 0 and 3 octets (not padded).
pub fn sample(big: bool, nanos: bool) -> Vec<u8> {
    let mut file = file_header(big, nanos, 100, 1);
    file.extend(honest(big, 1, 2, b"abcde"));
    file.extend(honest(big, 3, 4, b""));
    file.extend(record(big, 5, 6, 3, 90, b"xyz"));
    file
}

/// Everything a reader says about a file, with the borrowed data copied out.
pub type Outcome = Vec<Result<(String, Vec<u8>), Error>>;

fn owned(record: Record<'_>) -> (String, Vec<u8>) {
    let data = record.data.to_vec();
    (format!("{record:?}"), data)
}

/// Reads the whole input at once.
pub fn read_whole(input: &[u8], options: Options) -> Outcome {
    match Reader::with_options(input, options) {
        Ok(reader) => reader.map(|r| r.map(owned)).collect(),
        Err(error) => vec![Err(error)],
    }
}

/// Reads the same input fed `chunk` octets at a time.
pub fn read_chunked(input: &[u8], options: Options, chunk: usize) -> Outcome {
    let mut reader = StreamReader::new(options);
    let mut out = Vec::new();
    let mut pieces = input.chunks(chunk);
    let mut ended = false;
    loop {
        match reader.next_record() {
            Ok(Some(record)) => out.push(Ok(owned(record))),
            Err(error) => {
                out.push(Err(error));
                return out;
            }
            Ok(None) if ended => return out,
            Ok(None) => {
                if let Some(piece) = pieces.next() {
                    reader.push(piece);
                } else {
                    reader.finish();
                    ended = true;
                }
            }
        }
    }
}
