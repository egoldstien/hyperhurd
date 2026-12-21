//! Tests found by `cargo mutants --in-diff` against `v0.2.2`: each fails on a named surviving mutant of the code
//! added since that tag. Images are built here from the descriptions in `tests/common`; no real kernel is involved.
#![allow(
    dead_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::too_many_lines
)]

#[path = "common/ksymtab.rs"]
mod semit;

use vmlinuxkit::{CrcState, KsymImage, Ksymtab, Vmlinux};

fn crcs(bytes: &[u8]) -> (CrcState, Vec<Option<u32>>) {
    let image = KsymImage::from_vmlinux(bytes, &Vmlinux::parse(bytes).unwrap()).unwrap();
    let k = Ksymtab::search(&image).unwrap();
    (k.crc_state(), k.exports().map(|e| e.crc).collect())
}

fn plain(bits: u8, crcs: semit::Crcs) -> semit::Opts {
    semit::Opts {
        bits,
        crcs,
        split: semit::Split::One,
        ..semit::Opts::default()
    }
}

fn syms(bits: u8, n: usize) -> Vec<semit::Sym> {
    let base = if bits == 64 {
        semit::BASE64
    } else {
        semit::BASE32
    };
    semit::symbols(base)
        .into_iter()
        .take(n)
        .map(|mut s| {
            s.gpl = false;
            s
        })
        .collect()
}

/// A pointer-width CRC array (`unsigned long` slots, up to v4.9) may be followed by less than `SLACK` (16) bytes
/// of padding and not by more: the array is placed by the gap between the table and the strings.
/// Mutant: `gap - 8 * total < SLACK` as `<=`.
#[test]
fn ksymtab_wide_crc_array_slack_is_below_sixteen() {
    let want: Vec<Option<u32>> = syms(64, 40).iter().map(|s| Some(s.crc)).collect();
    for pad in [0, 8, 15] {
        let img = semit::build_padded(plain(64, semit::Crcs::Pointer), syms(64, 40), pad);
        assert_eq!(
            crcs(&img.bytes),
            (CrcState::Found, want.clone()),
            "pad {pad}"
        );
    }
    let img = semit::build_padded(plain(64, semit::Crcs::Pointer), syms(64, 40), 16);
    assert_eq!(crcs(&img.bytes).0, CrcState::Unrecognised);
}

/// Eight-byte CRC slots exist only where a pointer is eight bytes: a 32-bit table followed by room for two words
/// per export, laid out as words that look like CRCs at an eight-byte stride, has no CRC array.
/// Mutant: `self.image.wide && ...` as `self.image.wide || ...` in `wide_fits`.
#[test]
fn ksymtab_wide_crc_slots_need_a_wide_image() {
    let mut img = semit::build_padded(plain(32, semit::Crcs::Literal), syms(32, 40), 4 * 40);
    for i in 0..40usize {
        let at = img.kcrctab + 8 * i;
        img.bytes[at..at + 4].copy_from_slice(&(0x1234_5678 + i as u32).to_le_bytes());
        img.bytes[at + 4..at + 8].fill(0);
    }
    let (state, got) = crcs(&img.bytes);
    assert_eq!(state, CrcState::Unrecognised);
    assert!(got.iter().all(Option::is_none));
}

/// A 64-bit table whose CRC slots (eight bytes) hold `words` instead of the generated values.
fn wide_with(words: impl Fn(usize) -> u64) -> (CrcState, Vec<Option<u32>>) {
    let mut img = semit::build(plain(64, semit::Crcs::Pointer));
    let n = img.syms.len();
    for i in 0..n {
        let at = img.kcrctab + 8 * i;
        img.bytes[at..at + 8].copy_from_slice(&words(i).to_le_bytes());
    }
    crcs(&img.bytes)
}

/// What makes eight-byte slots CRCs rather than something else: every one zero-extends a 32-bit value, more than
/// half are nonzero (a missing CRC is written as zero), and they are not all one value. Each is checked alone.
/// Mutants: `&&` as `||` before `nonzero * 2 > total` and before the `varied` test, `>` as `>=`, `*` as `+`.
#[test]
fn ksymtab_wide_crc_slots_must_look_like_crcs() {
    let n = semit::build(plain(64, semit::Crcs::Pointer)).syms.len();
    assert!(
        n >= 8 && n % 2 == 0,
        "the half-nonzero case needs an even count"
    );
    let varied = |i: usize| 0x1000_0001 + i as u64;
    // Control: a good array is found, with the stored values.
    let (state, got) = wide_with(varied);
    assert_eq!(state, CrcState::Found);
    assert_eq!(got[3], Some(0x1000_0004));
    // A missing CRC is written as zero, so some zeros are fine while more than half are nonzero.
    let (state, got) = wide_with(|i| if i % 4 == 3 { 0 } else { varied(i) });
    assert_eq!(
        (state, got[3], got[4]),
        (CrcState::Found, Some(0), Some(0x1000_0005))
    );
    // Mostly zero: one nonzero word is not an array of CRCs.
    assert_eq!(
        wide_with(|i| if i == 1 { 7 } else { 0 }).0,
        CrcState::Unrecognised
    );
    // Exactly half zero is not "more than half nonzero".
    assert_eq!(
        wide_with(|i| if i % 2 == 0 { 0 } else { varied(i) }).0,
        CrcState::Unrecognised
    );
    // One word above 32 bits is not a zero-extended CRC, though the rest is varied and nonzero.
    assert_eq!(
        wide_with(|i| if i == 2 { 1 << 40 } else { varied(i) }).0,
        CrcState::Unrecognised
    );
    // All one value is not a table of CRCs.
    assert_eq!(wide_with(|_| 0x1234_5678).0, CrcState::Unrecognised);
}

/// File offset of the size field of section `name` in a little-endian ELF64 image.
fn section_size_at(b: &[u8], name: &str) -> usize {
    let u16at = |at: usize| usize::from(u16::from_le_bytes([b[at], b[at + 1]]));
    let u32at = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize;
    let u64at = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap()) as usize;
    let (shoff, shentsize, shnum, shstrndx) = (u64at(0x28), u16at(0x3a), u16at(0x3c), u16at(0x3e));
    let strtab = u64at(shoff + shstrndx * shentsize + 24);
    (0..shnum)
        .map(|i| shoff + i * shentsize)
        .find(|&h| {
            let at = strtab + u32at(h);
            b[at..].starts_with(name.as_bytes()) && b[at + name.len()] == 0
        })
        .map(|h| h + 32)
        .unwrap()
}

/// A table whose CRC arrays are of two widths (one of `4 * count` bytes and one of `8 * count`) has no width to
/// read them at, and is refused as malformed in either order, instead of reading one array at the other's stride.
/// Before the fix the check applied to a wide array after a narrow one only (`count > 0` was dead, its mutants `==` and `<` survived); a narrow one after a wide one was read at stride 4.
#[test]
fn ksymtab_sections_crc_widths_do_not_mix() {
    for (crcs, gpl_size) in [(semit::Crcs::Literal, 8usize), (semit::Crcs::Pointer, 4)] {
        let o = semit::Opts {
            crcs,
            split: semit::Split::Two,
            names: semit::Names::Sections,
            ..semit::Opts::default()
        };
        let mut s = syms(64, 40);
        for x in s.iter_mut().skip(25) {
            x.gpl = true;
        }
        let mut img = semit::build_with(o, s);
        let gpl = img.syms.len() - img.first;
        assert!(gpl > 1);
        // Control: as built, it reads.
        let k = Ksymtab::from_sections(&img.bytes).unwrap();
        assert_eq!(k.crc_state(), CrcState::Found);
        let want: Vec<_> = img.syms.iter().map(|s| Some(s.crc)).collect();
        assert_eq!(k.exports().map(|e| e.crc).collect::<Vec<_>>(), want);
        // The second array now says it is of the other width.
        let at = section_size_at(&img.bytes, "__kcrctab_gpl");
        img.bytes[at..at + 8].copy_from_slice(&((gpl_size * gpl) as u64).to_le_bytes());
        assert!(
            Ksymtab::from_sections(&img.bytes).is_err(),
            "second array of {gpl_size} bytes a slot after {crcs:?}"
        );
    }
}

fn lzma_hits(prop: u8, dict: u32) -> Vec<(usize, vmlinuxkit::Compression, Option<bool>)> {
    let mut img = vec![0x55u8; 64];
    img.push(prop);
    img.extend_from_slice(&dict.to_le_bytes());
    img.extend_from_slice(&[0xff; 8]);
    img.extend_from_slice(&[0; 8]);
    vmlinuxkit::PayloadScan::new(&img)
        .map(|c| (c.offset, c.format, c.header_ok))
        .collect()
}

/// The edges of the `.lzma` shape: Properties up to and including 224, a Dictionary Size from 2^16 up (the least
/// the format names for LZMA Utils). Mutants: `prop > 224` as `>=`, `dict < 1 << 16` as `<=`.
#[test]
fn payload_lzma_shape_edges_are_inclusive() {
    let hit = vec![(64, vmlinuxkit::Compression::Lzma, Some(true))];
    assert_eq!(lzma_hits(224, 0x80_0000), hit);
    assert_eq!(lzma_hits(0x6d, 1 << 16), hit);
    assert_eq!(lzma_hits(225, 0x80_0000), []);
    assert_eq!(lzma_hits(0x6d, (1 << 16) - 1), []);
}
