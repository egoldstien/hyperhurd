//! Hand-built pcapng blocks, independent of the crate's writer. Each test crate that includes
//! this file uses a part of it, and on its own it holds no test.
#![allow(
    dead_code,
    unused_imports,
    missing_docs,
    clippy::must_use_candidate,
    clippy::missing_panics_doc,
    clippy::missing_errors_doc
)]

pub use pcapkit::pcapng::{Block, Endian, Error, ErrorKind, Feeder, Limits, Reader};

pub const BOTH: [Endian; 2] = [Endian::Little, Endian::Big];

pub fn u16b(e: Endian, v: u16) -> [u8; 2] {
    match e {
        Endian::Little => v.to_le_bytes(),
        Endian::Big => v.to_be_bytes(),
    }
}

pub fn u32b(e: Endian, v: u32) -> [u8; 4] {
    match e {
        Endian::Little => v.to_le_bytes(),
        Endian::Big => v.to_be_bytes(),
    }
}

pub fn u64b(e: Endian, v: u64) -> [u8; 8] {
    match e {
        Endian::Little => v.to_le_bytes(),
        Endian::Big => v.to_be_bytes(),
    }
}

pub fn pad(mut bytes: Vec<u8>) -> Vec<u8> {
    while bytes.len() % 4 != 0 {
        bytes.push(0);
    }
    bytes
}

/// A block with the two lengths given separately, so that they can lie.
pub fn framed(e: Endian, kind: u32, leading: u32, body: &[u8], trailing: u32) -> Vec<u8> {
    [
        &u32b(e, kind)[..],
        &u32b(e, leading),
        body,
        &u32b(e, trailing),
    ]
    .concat()
}

pub fn block(e: Endian, kind: u32, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len() + 12).unwrap();
    framed(e, kind, length, body, length)
}

pub fn opt(e: Endian, code: u16, value: &[u8]) -> Vec<u8> {
    let length = u16::try_from(value.len()).unwrap();
    pad([&u16b(e, code)[..], &u16b(e, length), value].concat())
}

pub const END: [u8; 4] = [0; 4];

pub fn shb_versioned(e: Endian, major: u16, minor: u16, length: i64, options: &[u8]) -> Vec<u8> {
    let body = [
        &u32b(e, 0x1A2B_3C4D)[..],
        &u16b(e, major),
        &u16b(e, minor),
        &u64b(e, u64::from_ne_bytes(length.to_ne_bytes())),
        options,
    ]
    .concat();
    block(e, 0x0A0D_0D0A, &body)
}

pub fn shb(e: Endian) -> Vec<u8> {
    shb_versioned(e, 1, 0, -1, &[])
}

pub fn idb(e: Endian, link: u16, snaplen: u32, options: &[u8]) -> Vec<u8> {
    let body = [&u16b(e, link)[..], &[0, 0], &u32b(e, snaplen), options].concat();
    block(e, 1, &body)
}

pub fn epb_body(e: Endian, id: u32, ticks: u64, cap: u32, original: u32, rest: &[u8]) -> Vec<u8> {
    let high = u32::try_from(ticks >> 32).unwrap();
    let low = u32::try_from(ticks & 0xFFFF_FFFF).unwrap();
    let mut body = Vec::new();
    for field in [id, high, low, cap, original] {
        body.extend_from_slice(&u32b(e, field));
    }
    body.extend_from_slice(rest);
    body
}

pub fn epb(e: Endian, id: u32, ticks: u64, data: &[u8], options: &[u8]) -> Vec<u8> {
    let len = u32::try_from(data.len()).unwrap();
    let rest = [&pad(data.to_vec())[..], options].concat();
    block(e, 6, &epb_body(e, id, ticks, len, len, &rest))
}

pub fn spb(e: Endian, original: u32, data: &[u8]) -> Vec<u8> {
    let body = [&u32b(e, original)[..], &pad(data.to_vec())].concat();
    block(e, 3, &body)
}

/// All blocks up to the end, or the first error.
pub fn read(file: &[u8]) -> Result<Vec<Block<'_>>, Error> {
    Reader::new(file).collect()
}

pub fn error(file: &[u8]) -> Error {
    read(file).expect_err("the file should be rejected")
}

/// A valid file with every block the reader interprets, two sections and both byte orders.
pub fn sample() -> Vec<u8> {
    let mut file = Vec::new();
    for e in BOTH {
        let options = [opt(e, 4, b"test"), END.to_vec()].concat();
        file.extend(shb_versioned(e, 1, 0, -1, &options));
        let options = [opt(e, 9, &[9]), opt(e, 14, &u64b(e, 10)), END.to_vec()].concat();
        file.extend(idb(e, 1, 6, &options));
        file.extend(idb(e, 101, 0, &[]));
        let options = [opt(e, 1, b"hello"), END.to_vec()].concat();
        file.extend(epb(e, 0, 1_500_000_000, b"abcde", &options));
        file.extend(spb(e, 9, b"abcdef"));
        file.extend(block(e, 0x0BAD, &[1, 2, 3, 4]));
        file.extend(epb(e, 1, 7, b"", &[]));
    }
    file
}
