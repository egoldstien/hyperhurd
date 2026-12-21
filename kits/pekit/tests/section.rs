//! Section table rows of `ROADMAP.md` (`sect.table`, `sect.raw-bounds`). Images are hand-built
//! from `docs/sources.md` P15 and P16; none is from a real file.

use pekit::section::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, SectionTable};
use pekit::{Error, Limits};

/// A section header laid out at the P15 offsets.
#[allow(clippy::too_many_arguments)]
fn header(
    name: [u8; 8],
    vsize: u32,
    vaddr: u32,
    rawsize: u32,
    rawptr: u32,
    reloc_ptr: u32,
    line_ptr: u32,
    nreloc: u16,
    nline: u16,
    chars: u32,
) -> Vec<u8> {
    let mut h = Vec::new();
    h.extend_from_slice(&name); // 0
    h.extend_from_slice(&vsize.to_le_bytes()); // 8
    h.extend_from_slice(&vaddr.to_le_bytes()); // 12
    h.extend_from_slice(&rawsize.to_le_bytes()); // 16
    h.extend_from_slice(&rawptr.to_le_bytes()); // 20
    h.extend_from_slice(&reloc_ptr.to_le_bytes()); // 24
    h.extend_from_slice(&line_ptr.to_le_bytes()); // 28
    h.extend_from_slice(&nreloc.to_le_bytes()); // 32
    h.extend_from_slice(&nline.to_le_bytes()); // 34
    h.extend_from_slice(&chars.to_le_bytes()); // 36
    assert_eq!(h.len(), 40);
    h
}

fn simple(name: &[u8], vsize: u32, rawsize: u32, rawptr: u32) -> Vec<u8> {
    let mut n = [0u8; 8];
    n[..name.len()].copy_from_slice(name);
    header(n, vsize, 0x1000, rawsize, rawptr, 0, 0, 0, 0, 0)
}

#[test]
fn fields_at_spec_offsets() {
    let mut img = vec![0xEE; 7]; // table need not start at 0
    img.extend(header(
        *b".text\0\0\0",
        0x11,
        0x22,
        0x33,
        0x44,
        0x55,
        0x66,
        0x77,
        0x88,
        IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | 0x20,
    ));
    let t = SectionTable::parse(&img, 7, 1, &Limits::default()).unwrap();
    assert_eq!(t.len(), 1);
    assert!(!t.is_empty());
    let s = t.get(0).unwrap();
    assert_eq!(&s.name, b".text\0\0\0");
    assert_eq!(s.virtual_size, 0x11);
    assert_eq!(s.virtual_address, 0x22);
    assert_eq!(s.size_of_raw_data, 0x33);
    assert_eq!(s.pointer_to_raw_data, 0x44);
    assert_eq!(s.pointer_to_relocations, 0x55);
    assert_eq!(s.pointer_to_linenumbers, 0x66);
    assert_eq!(s.number_of_relocations, 0x77);
    assert_eq!(s.number_of_linenumbers, 0x88);
    assert_eq!(s.characteristics, 0x6000_0020);
    assert!(s.is_executable());
    assert_eq!(s.name_bytes(), b".text");
    assert_eq!(t.get(1), None);
}

#[test]
fn table_past_the_buffer_is_refused() {
    let mut img = simple(b".a", 1, 0, 0);
    img.extend(simple(b".b", 1, 0, 0));
    let lim = Limits::default();
    assert!(SectionTable::parse(&img, 0, 2, &lim).is_ok());
    // one byte short of the second header
    assert_eq!(
        SectionTable::parse(&img[..79], 0, 2, &lim),
        Err(Error::Truncated)
    );
    // table offset past the end, and an offset that would overflow
    assert_eq!(
        SectionTable::parse(&img, 41, 2, &lim),
        Err(Error::Truncated)
    );
    assert_eq!(
        SectionTable::parse(&img, u64::MAX - 10, 1, &lim),
        Err(Error::Truncated)
    );
    // the cap is checked first, before the buffer: a tiny buffer and count above the cap
    assert!(matches!(
        SectionTable::parse(&[], 0, 97, &lim),
        Err(Error::Limit(_))
    ));
    let low = Limits {
        max_sections: 1,
        ..Limits::default()
    };
    assert!(matches!(
        SectionTable::parse(&img, 0, 2, &low),
        Err(Error::Limit(_))
    ));
    assert!(SectionTable::parse(&img, 0, 1, &low).is_ok());
    // zero sections is an empty table
    assert!(SectionTable::parse(&[], 0, 0, &lim).unwrap().is_empty());
}

#[test]
fn eight_byte_name_has_no_terminator() {
    let mut img = header(*b"ABCDEFGH", 1, 1, 0, 0, 0, 0, 0, 0, 0);
    img.extend(header(*b"\0\0\0\0\0\0\0\0", 1, 1, 0, 0, 0, 0, 0, 0, 0));
    // the byte after the name is the first byte of VirtualSize, which must not leak in
    let t = SectionTable::parse(&img, 0, 2, &Limits::default()).unwrap();
    assert_eq!(t.get(0).unwrap().name_bytes(), b"ABCDEFGH");
    assert_eq!(t.get(0).unwrap().virtual_size, 1);
    assert_eq!(t.get(1).unwrap().name_bytes(), b"");
}

#[test]
fn raw_range_past_the_buffer_is_refused() {
    let mut img = simple(b".a", 0x1000, 0x10, 0x100);
    img.resize(0x110, 0);
    let t = SectionTable::parse(&img, 0, 1, &Limits::default()).unwrap();
    let s = t.get(0).unwrap();
    assert_eq!(s.raw_range(), 0x100..0x110);
    assert_eq!(s.checked_raw_range(0x110), Ok(0x100..0x110));
    assert_eq!(s.checked_raw_range(0x10F), Err(Error::Truncated));
    // VirtualSize above SizeOfRawData is zero fill, not file bytes (P16)
    assert!(s.reads_file_bytes());
    assert_eq!(s.zero_fill_len(), 0x1000 - 0x10);
    // an empty section reads nothing, wherever it points
    let z = simple(b".bss", 0x1000, 0, 0xFFFF_FFFF);
    let zt = SectionTable::parse(&z, 0, 1, &Limits::default()).unwrap();
    let zs = zt.get(0).unwrap();
    assert!(!zs.reads_file_bytes());
    assert!(!zs.has_raw_data());
    assert_eq!(zs.checked_raw_range(0), Ok(0xFFFF_FFFF..0xFFFF_FFFF));
}

#[test]
fn overflowing_raw_range_is_refused() {
    // pointer + size exceeds u32::MAX; computed in u64 it is a real range past any buffer
    let img = simple(b".a", 1, 0x20, 0xFFFF_FFF0);
    let t = SectionTable::parse(&img, 0, 1, &Limits::default()).unwrap();
    let s = t.get(0).unwrap();
    assert_eq!(s.raw_range(), 0xFFFF_FFF0..0x1_0000_0010);
    assert_eq!(s.checked_raw_range(img.len()), Err(Error::Truncated));
    assert_eq!(
        s.checked_raw_range(usize::MAX),
        Ok(0xFFFF_FFF0..0x1_0000_0010)
    );
    let max = simple(b".b", 1, u32::MAX, u32::MAX);
    let mt = SectionTable::parse(&max, 0, 1, &Limits::default()).unwrap();
    assert_eq!(
        mt.get(0).unwrap().checked_raw_range(max.len()),
        Err(Error::Truncated)
    );
}

#[test]
fn by_file_offset_and_overlap() {
    let mut img = Vec::new();
    img.extend(simple(b".c", 1, 0x10, 0x300));
    img.extend(simple(b".z", 1, 0, 0x50)); // empty: skipped
    img.extend(simple(b".a", 1, 0x10, 0x100));
    img.extend(simple(b".b", 1, 0x10, 0x200));
    let t = SectionTable::parse(&img, 0, 4, &Limits::default()).unwrap();
    let order: Vec<&[u8]> = t.by_file_offset().iter().map(|s| s.name_bytes()).collect();
    assert_eq!(order, [&b".a"[..], b".b", b".c"]);
    assert!(!t.raw_overlap());

    let mut ov = Vec::new();
    ov.extend(simple(b".a", 1, 0x100, 0x100));
    ov.extend(simple(b".b", 1, 0x10, 0x180)); // inside .a
    ov.extend(simple(b".c", 1, 0x10, 0x1F0)); // inside .a, after .b
    let o = SectionTable::parse(&ov, 0, 3, &Limits::default()).unwrap();
    assert!(o.raw_overlap());
    // touching ranges do not overlap
    let mut adj = Vec::new();
    adj.extend(simple(b".a", 1, 0x10, 0x100));
    adj.extend(simple(b".b", 1, 0x10, 0x110));
    assert!(
        !SectionTable::parse(&adj, 0, 2, &Limits::default())
            .unwrap()
            .raw_overlap()
    );
}
