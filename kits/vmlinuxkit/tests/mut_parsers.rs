//! Boundary and branch tests found by `cargo mutants` over the image parsers: each test below fails on a
//! named surviving mutant. Images are built here; no real kernel is involved. Field offsets of the ELF section
//! headers follow `src/sections.rs` as checked against the gABI figures recorded in `docs/sources.md`.
#![allow(clippy::too_many_lines)]

mod common;
#[path = "common/dtb.rs"]
mod dtb;
#[path = "common/uki.rs"]
mod ukigen;

use common::put;
use dtb::{Opts, build, node, prop, set_word};
use ukigen::{build as build_pe, sec};
use vmlinuxkit::{
    ArmZImage, Compression, Error, Fdt, GzipMember, MAX_NAME, SHN_XINDEX, SHT_NULL, SHT_STRTAB,
    SHT_SYMTAB, SHT_SYMTAB_SHNDX, SectionKind, Sections, UImageHeader, Uki,
};

// ---- arm.rs: `appended_dtb` accepts a totalsize of exactly the 40-byte header ----

fn zimage_with(start: u32, end: u32) -> Vec<u8> {
    let mut b = vec![0u8; 0x40];
    put(&mut b, 0x24, &0x016f_2818u32.to_le_bytes());
    put(&mut b, 0x28, &start.to_le_bytes());
    put(&mut b, 0x2c, &end.to_le_bytes());
    put(&mut b, 0x30, &0x0403_0201u32.to_le_bytes());
    put(&mut b, 0x34, &0x4545_4545u32.to_le_bytes());
    b
}

fn dtb_stub(total: usize, claimed: u32) -> Vec<u8> {
    let mut b = vec![0u8; total];
    put(&mut b, 0, &0xd00d_feedu32.to_be_bytes());
    put(&mut b, 4, &claimed.to_be_bytes());
    b
}

#[test]
fn appended_dtb_minimum_totalsize() {
    let hdr = zimage_with(0, 0x100);
    let z = ArmZImage::parse(&hdr).unwrap();
    let mut img = hdr.clone();
    img.resize(0x100, 0xaa);
    img.extend_from_slice(&dtb_stub(40, 40));
    let d = z.appended_dtb(&img).unwrap().unwrap();
    assert_eq!((d.offset, d.length), (0x100, 40));

    let mut img = hdr.clone();
    img.resize(0x100, 0xaa);
    img.extend_from_slice(&dtb_stub(40, 39));
    assert_eq!(z.appended_dtb(&img), Err(Error::OutOfRange));
}

// ---- fdt.rs: tokens that end exactly at the end of the structure block ----

#[test]
fn fdt_token_ending_exactly_at_block_end() {
    // BEGIN_NODE with an empty name and nothing after it: 8 bytes.
    let mut b = build(&node("", vec![]), &Opts::default());
    set_word(&mut b, 9, 8);
    let f = Fdt::parse(&b).unwrap();
    assert!(f.root().is_ok());

    // BEGIN_NODE, PROP with an empty value: 20 bytes, the property's value ends where the block does.
    let mut b = build(&node("", vec![prop("a", &[])]), &Opts::default());
    set_word(&mut b, 9, 20);
    let f = Fdt::parse(&b).unwrap();
    let p = f.root().unwrap().properties().next().unwrap().unwrap();
    assert_eq!((p.name, p.value), (&b"a"[..], &b""[..]));
    // One byte less and the property no longer fits.
    set_word(&mut b, 9, 19);
    assert!(
        Fdt::parse(&b)
            .ok()
            .is_none_or(|f| f.root().unwrap().properties().next().unwrap().is_err())
    );
}

// ---- fdt.rs: `Children::end_of` allows a child subtree of exactly MAX_DEPTH levels ----

#[test]
fn fdt_children_depth_boundary() {
    let nest = |n: usize| {
        let mut t = node("leaf", vec![prop("x", &[0, 0, 0, 1])]);
        for _ in 0..n {
            t = node("n", vec![t]);
        }
        build(&t, &Opts::default())
    };
    // nest(64) has 65 levels; the first child's subtree has exactly 64.
    let b = nest(64);
    let f = Fdt::parse(&b).unwrap();
    assert!(f.root().unwrap().children().next().unwrap().is_ok());
    // One level deeper is over the cap.
    let b = nest(65);
    let f = Fdt::parse(&b).unwrap();
    assert_eq!(
        f.root().unwrap().children().next().unwrap().err(),
        Some(Error::Limit)
    );
}

// ---- sections.rs: an ELF64 little-endian emitter ----

struct Sh {
    name: u32,
    kind: u32,
    link: u32,
    entsize: u64,
    data: Vec<u8>,
}

fn sh(name: u32, kind: u32, link: u32, entsize: u64, data: &[u8]) -> Sh {
    Sh {
        name,
        kind,
        link,
        entsize,
        data: data.to_vec(),
    }
}

/// Section data first, then the header table. `shnum` and `shstrndx` are the header fields as stored.
fn elf64(secs: &[Sh], shnum: u16, shstrndx: u16) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    put(&mut b, 0, b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    put(&mut b, 16, &1u16.to_le_bytes());
    let mut offs = Vec::new();
    for s in secs {
        offs.push(b.len());
        b.extend_from_slice(&s.data);
    }
    while b.len() % 8 != 0 {
        b.push(0);
    }
    let table = b.len();
    for (s, off) in secs.iter().zip(&offs) {
        let mut h = [0u8; 64];
        h[0..4].copy_from_slice(&s.name.to_le_bytes());
        h[4..8].copy_from_slice(&s.kind.to_le_bytes());
        h[24..32].copy_from_slice(&(*off as u64).to_le_bytes());
        h[32..40].copy_from_slice(&(s.data.len() as u64).to_le_bytes());
        h[40..44].copy_from_slice(&s.link.to_le_bytes());
        h[56..64].copy_from_slice(&s.entsize.to_le_bytes());
        b.extend_from_slice(&h);
    }
    put(&mut b, 40, &(table as u64).to_le_bytes());
    put(&mut b, 58, &64u16.to_le_bytes());
    put(&mut b, 60, &shnum.to_le_bytes());
    put(&mut b, 62, &shstrndx.to_le_bytes());
    b
}

fn name_table(len: usize, terminated: bool) -> Vec<u8> {
    let mut t = vec![0u8];
    t.extend(std::iter::repeat_n(b'a', len));
    if terminated {
        t.push(0);
    }
    t
}

fn name_of(table: &[u8]) -> Result<Vec<u8>, Error> {
    let secs = [
        sh(0, SHT_NULL, 0, 0, &[]),
        sh(1, 1, 0, 0, &[]),
        sh(0, SHT_STRTAB, 0, 0, table),
    ];
    let b = elf64(&secs, 3, 2);
    let s = Sections::parse(&b).unwrap();
    let sec = s.get(1).unwrap();
    s.name(&sec).map(<[u8]>::to_vec)
}

#[test]
fn section_name_length_boundaries() {
    // A name of exactly MAX_NAME bytes with its NUL is the longest accepted.
    assert_eq!(
        name_of(&name_table(MAX_NAME, true)).unwrap().len(),
        MAX_NAME
    );
    // Unterminated and exactly MAX_NAME bytes to the end of the table: not terminated, not too long.
    assert_eq!(name_of(&name_table(MAX_NAME, false)), Err(Error::Malformed));
    // One more byte and it is over the cap.
    assert_eq!(name_of(&name_table(MAX_NAME + 1, false)), Err(Error::Limit));
    assert_eq!(name_of(&name_table(MAX_NAME + 1, true)), Err(Error::Limit));
}

#[test]
fn section_names_via_extended_index_with_a_count() {
    // e_shstrndx is SHN_XINDEX although e_shnum is not 0: the real index is in section 0's sh_link.
    let secs = [
        sh(0, SHT_NULL, 2, 0, &[]),
        sh(1, 1, 0, 0, &[]),
        sh(0, SHT_STRTAB, 0, 0, b"\0.text\0"),
    ];
    let b = elf64(&secs, 3, SHN_XINDEX);
    let s = Sections::parse(&b).unwrap();
    assert_eq!(s.count(), 3);
    assert_eq!(s.name(&s.get(1).unwrap()).unwrap(), b".text");
    assert_eq!(s.find(b".text").unwrap().0, 1);
}

fn symtab_image(shndx_link: u32) -> Vec<u8> {
    // Two 24-byte symbols: the null one and one whose st_shndx is SHN_XINDEX.
    let mut syms = vec![0u8; 48];
    put(&mut syms, 24 + 6, &SHN_XINDEX.to_le_bytes());
    let mut shndx = Vec::new();
    shndx.extend_from_slice(&0u32.to_le_bytes());
    shndx.extend_from_slice(&7u32.to_le_bytes());
    let secs = [
        sh(0, SHT_NULL, 0, 0, &[]),
        sh(0, SHT_STRTAB, 0, 0, b"\0s\0"),
        sh(0, SHT_SYMTAB, 1, 24, &syms),
        sh(0, SHT_SYMTAB_SHNDX, shndx_link, 4, &shndx),
    ];
    elf64(&secs, 4, 0)
}

#[test]
fn symtab_shndx_must_link_to_the_symbol_table() {
    // The extended index section that links to the symbol table (section 2) is used ...
    let b = symtab_image(2);
    let t = Sections::parse(&b).unwrap().symbols().unwrap().unwrap();
    assert_eq!(t.section_index(1), Some(7));
    // ... one linked elsewhere is not, even though its kind matches.
    let b = symtab_image(1);
    let t = Sections::parse(&b).unwrap().symbols().unwrap().unwrap();
    assert_eq!(t.section_index(1), None);
}

// ---- uimage.rs: every compression code maps to its own variant ----

#[test]
fn uimage_compression_codes() {
    let mut b = vec![0u8; 64];
    b[0..4].copy_from_slice(&0x2705_1956u32.to_be_bytes());
    for (code, want) in [
        (1u8, Compression::Gzip),
        (2, Compression::Bzip2),
        (3, Compression::Lzma),
        (4, Compression::Lzo),
        (5, Compression::Lz4),
        (6, Compression::Zstd),
    ] {
        b[31] = code;
        let h = UImageHeader::parse(&b).unwrap();
        assert_eq!(h.compression(), Some(want), "code {code}");
    }
    b[31] = 0;
    assert_eq!(UImageHeader::parse(&b).unwrap().compression(), None);
    b[31] = 7;
    assert_eq!(UImageHeader::parse(&b).unwrap().compression(), None);
}

// ---- uki.rs: a profile's base is what precedes the first `.profile`, not the profile selected ----

#[test]
fn uki_profile_base_ends_at_the_first_profile() {
    let b = build_pe(
        0x8664,
        &[
            sec(".linux", b"K"),
            sec(".profile", b"ID=a\n"),
            sec(".dtb", b"D0"),
            sec(".profile", b"ID=b\n"),
            sec(".cmdline", b"c1"),
        ],
    );
    let u = Uki::parse(&b.bytes).unwrap();
    let p1 = u.profile(1).unwrap();
    // Profile 0's `.dtb` belongs to profile 0 only.
    assert_eq!(p1.count(SectionKind::Dtb), 0);
    let names: Vec<Vec<u8>> = p1.sections().map(|s| s.name().to_vec()).collect();
    assert_eq!(names, [&b".linux"[..], b".profile", b".cmdline"]);
    let p0 = u.profile(0).unwrap();
    assert_eq!(p0.count(SectionKind::Dtb), 1);
    assert_eq!(p0.count(SectionKind::Cmdline), 0);
}

// ---- gzip.rs: a member whose DEFLATE data is empty ends exactly where the trailer starts ----

#[test]
fn gzip_member_with_no_deflate_bytes() {
    // 10-byte header (magic, CM 8, no flags, MTIME 0, XFL 0, OS 3), then the 8-byte trailer.
    let mut b = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    b.extend_from_slice(&[0; 8]);
    let m = GzipMember::parse(&b).unwrap();
    assert_eq!(m.header.data_offset, 10);
    // One byte short: the header and the trailer would overlap.
    assert!(GzipMember::parse(&b[..17]).is_err());
}
