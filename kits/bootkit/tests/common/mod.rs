//! A hand-built minimal PE32+ image for the tests: DOS pointer at 0x3C, `PE\0\0`, a COFF header, a 112-byte
//! optional header with no data directories, then the section headers and each section's raw data from 0x200.
//! Field offsets are those `pekit` records as P3, P9 and P15 in its `docs/sources.md`.

#![allow(dead_code)]

pub struct Sec<'a> {
    pub name: [u8; 8],
    pub data: &'a [u8],
}

pub fn name(s: &str) -> [u8; 8] {
    let mut n = [0u8; 8];
    n[..s.len()].copy_from_slice(s.as_bytes());
    n
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Header bytes only (0x200 long) with `sections` headers pointing at consecutive 0x200-aligned ranges.
pub fn build(machine: u16, subsystem: u16, sections: &[Sec<'_>]) -> Vec<u8> {
    build_cert(machine, subsystem, sections, None)
}

/// [`build`], with `cert` as the certificate table data directory entry `(file offset, size)` when given.
/// The optional header then holds five data directories (`SizeOfOptionalHeader` 112 + 5 * 8,
/// `NumberOfRvaAndSizes` at +108 of the optional header, entry 4 at +112 + 4 * 8), per `pekit::header`
/// (`FIXED_PE32_PLUS`, `CERTIFICATE_INDEX`, `DIRECTORY_ENTRY_LEN`); nothing is sized from the entry.
pub fn build_cert(
    machine: u16,
    subsystem: u16,
    sections: &[Sec<'_>],
    cert: Option<(u32, u32)>,
) -> Vec<u8> {
    let opt_len: usize = if cert.is_some() { 112 + 5 * 8 } else { 112 };
    let mut b = vec![0u8; 0x200];
    put32(&mut b, 0x3C, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    put16(&mut b, coff, machine);
    put16(&mut b, coff + 2, u16::try_from(sections.len()).unwrap());
    put16(&mut b, coff + 16, u16::try_from(opt_len).unwrap());
    let opt = coff + 20;
    put16(&mut b, opt, 0x20B);
    put32(&mut b, opt + 32, 0x1000); // SectionAlignment
    put32(&mut b, opt + 36, 0x200); // FileAlignment
    put32(
        &mut b,
        opt + 56,
        0x1000 * (u32::try_from(sections.len()).unwrap() + 1),
    );
    put32(&mut b, opt + 60, 0x200); // SizeOfHeaders
    put16(&mut b, opt + 68, subsystem);
    if let Some((offset, size)) = cert {
        put32(&mut b, opt + 108, 5); // NumberOfRvaAndSizes
        put32(&mut b, opt + 112 + 4 * 8, offset);
        put32(&mut b, opt + 112 + 4 * 8 + 4, size);
    }
    let table = opt + opt_len;
    let mut next = 0x200usize;
    for (i, s) in sections.iter().enumerate() {
        let h = table + 40 * i;
        b[h..h + 8].copy_from_slice(&s.name);
        let raw = s.data.len().div_ceil(0x200) * 0x200;
        put32(&mut b, h + 8, u32::try_from(s.data.len()).unwrap());
        put32(&mut b, h + 12, 0x1000 * (u32::try_from(i).unwrap() + 1));
        put32(&mut b, h + 16, u32::try_from(raw).unwrap());
        put32(&mut b, h + 20, u32::try_from(next).unwrap());
        next += raw;
    }
    for s in sections {
        let raw = s.data.len().div_ceil(0x200) * 0x200;
        let mut d = s.data.to_vec();
        d.resize(raw, 0);
        b.extend_from_slice(&d);
    }
    b
}

pub const AMD64: u16 = 0x8664;
