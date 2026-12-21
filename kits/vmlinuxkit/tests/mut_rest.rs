//! Tests found by `cargo mutants` over the files no earlier pass reached: each test below fails on a named
//! surviving mutant. Images are built here; no real kernel is involved.
#![allow(clippy::too_many_lines)]

#[allow(dead_code)]
#[path = "common/kallsyms.rs"]
mod emit;

use emit::{Encoding, Spec, Sym, build, symbols_for};
use vmlinuxkit::{
    Compression, DecompressError, Error, Output, Payload, PayloadError, PayloadFormat,
};
use vmlinuxkit::{Kallsyms, SeqsCheck};

// ---- decompress.rs ----

#[test]
fn decompress_error_display_is_not_empty() {
    // `fmt` replaced by `Ok(())` printed nothing.
    assert_eq!(
        DecompressError::Limit.to_string(),
        "decompressed output would pass the cap"
    );
    assert_eq!(
        DecompressError::Unsupported.to_string(),
        "the decompressor does not handle this format"
    );
    assert_eq!(
        DecompressError::Corrupt.to_string(),
        "the compressed stream is damaged"
    );
    let s = DecompressError::Input(Error::Truncated).to_string();
    assert!(
        s.starts_with("the payload could not be handed over: "),
        "{s}"
    );
    assert!(s.len() > "the payload could not be handed over: ".len());
}

#[test]
fn output_is_empty_tracks_length() {
    // `is_empty` replaced by `true` is wrong once a byte is written.
    let mut buf = [0u8; 4];
    let mut o = Output::new(&mut buf, 4);
    assert!(o.is_empty());
    o.write(b"a").unwrap();
    assert!(!o.is_empty());
    assert_eq!(o.len(), 1);
}

#[test]
fn output_advance_fills_exactly_to_capacity() {
    // `end > capacity` as `>=` refused an advance that lands exactly on the capacity.
    let mut buf = [0u8; 4];
    let mut o = Output::new(&mut buf, 4);
    o.spare_mut().copy_from_slice(b"abcd");
    o.advance(4).unwrap();
    assert_eq!(o.written(), b"abcd");
    assert_eq!(o.advance(1), Err(DecompressError::Limit));
    // and one byte over from empty
    let mut buf = [0u8; 4];
    let mut o = Output::new(&mut buf, 4);
    assert_eq!(o.advance(5), Err(DecompressError::Limit));
    assert!(o.is_empty());
}

#[test]
fn error_display_names_each_variant() {
    // `fmt` replaced by `Ok(())` printed nothing.
    let all = [
        (Error::Truncated, "input ends before a required field"),
        (Error::BadMagic, "magic number does not match"),
        (Error::OutOfRange, "a field points outside the input"),
        (
            Error::Unsupported,
            "a format version this reader does not handle",
        ),
        (Error::Malformed, "the bytes break a rule of the format"),
        (Error::Limit, "a depth or count cap was reached"),
        (Error::Missing, "a part the format requires is absent"),
    ];
    for (e, text) in all {
        assert_eq!(e.to_string(), text);
    }
}

#[test]
fn payload_error_display_forwards() {
    let d = PayloadError::Decompress(DecompressError::Corrupt);
    assert_eq!(d.to_string(), "the compressed stream is damaged");
    let v = vmlinuxkit::validate_payload(b"not a kernel").unwrap_err();
    let s = PayloadError::Validate(v).to_string();
    assert!(
        s.starts_with("decompressed payload is not a kernel image: saw "),
        "{s}"
    );
}

#[test]
fn size_trailer_is_none_for_gzip_and_non_streams() {
    // The guard `c != Gzip` as `true` read a trailer after a gzip stream too.
    let image = [0u8, 0, 0, 0, 0x78, 0x56, 0x34, 0x12];
    let mk = |format| Payload {
        offset: 0,
        length: 4,
        format,
    };
    assert_eq!(
        mk(PayloadFormat::Compressed(Compression::Gzip)).size_trailer(&image),
        None
    );
    assert_eq!(
        mk(PayloadFormat::Compressed(Compression::Xz)).size_trailer(&image),
        Some(0x1234_5678)
    );
    assert_eq!(mk(PayloadFormat::Elf).size_trailer(&image), None);
}

// ---- vmlinux.rs: every program header field, distinct per field, both classes ----

fn put_at(b: &mut [u8], at: usize, bytes: &[u8]) {
    b[at..at + bytes.len()].copy_from_slice(bytes);
}

#[test]
fn segment_reads_every_field_of_both_classes() {
    // ELF64 little-endian: Elf64_Phdr is type, flags, offset, vaddr, paddr, filesz, memsz, align.
    let mut b = vec![0u8; 0x100];
    put_at(&mut b, 0, b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    put_at(&mut b, 16, &2u16.to_le_bytes());
    put_at(&mut b, 32, &64u64.to_le_bytes()); // e_phoff
    put_at(&mut b, 54, &56u16.to_le_bytes()); // e_phentsize
    put_at(&mut b, 56, &1u16.to_le_bytes()); // e_phnum
    let vals: [u64; 6] = [0x11, 0x2222, 0x33_3333, 0x4444_4444, 0x55, 0x66_6666];
    put_at(&mut b, 64, &1u32.to_le_bytes());
    put_at(&mut b, 68, &7u32.to_le_bytes());
    for (i, v) in vals.iter().enumerate() {
        put_at(&mut b, 72 + 8 * i, &v.to_le_bytes());
    }
    let s = vmlinuxkit::Vmlinux::parse(&b).unwrap().segment(0).unwrap();
    assert_eq!(
        (
            s.kind, s.flags, s.offset, s.vaddr, s.paddr, s.filesz, s.memsz, s.align
        ),
        (1, 7, vals[0], vals[1], vals[2], vals[3], vals[4], vals[5])
    );

    // ELF32 little-endian: type, offset, vaddr, paddr, filesz, memsz, flags, align.
    let mut b = vec![0u8; 0x100];
    put_at(&mut b, 0, b"\x7fELF");
    b[4] = 1;
    b[5] = 1;
    b[6] = 1;
    put_at(&mut b, 16, &2u16.to_le_bytes());
    put_at(&mut b, 28, &52u32.to_le_bytes()); // e_phoff
    put_at(&mut b, 42, &32u16.to_le_bytes()); // e_phentsize
    put_at(&mut b, 44, &1u16.to_le_bytes()); // e_phnum
    put_at(&mut b, 52, &1u32.to_le_bytes());
    let v32: [u32; 7] = [0x11, 0x2222, 0x33_3333, 0x4444_4444, 0x55, 7, 0x66_6666];
    for (i, v) in v32.iter().enumerate() {
        put_at(&mut b, 56 + 4 * i, &v.to_le_bytes());
    }
    let s = vmlinuxkit::Vmlinux::parse(&b).unwrap().segment(0).unwrap();
    assert_eq!(
        (
            s.kind, s.offset, s.vaddr, s.paddr, s.filesz, s.memsz, s.flags, s.align
        ),
        (1, 0x11, 0x2222, 0x33_3333, 0x4444_4444, 0x55, 7, 0x66_6666)
    );
}

#[test]
fn note_segment_ending_where_an_earlier_one_starts_is_not_an_overlap() {
    // `claim`: `s < end` as `s <= end` rejected a segment that ends exactly where one already read begins.
    let mut b = vec![0u8; 0x200];
    put_at(&mut b, 0, b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    put_at(&mut b, 16, &2u16.to_le_bytes());
    put_at(&mut b, 32, &64u64.to_le_bytes());
    put_at(&mut b, 54, &56u16.to_le_bytes());
    put_at(&mut b, 56, &2u16.to_le_bytes());
    // Table order: the segment at 0x100 first, then the one at 0xf0 that ends at 0x100.
    for (i, off) in [0x100u64, 0xf0].into_iter().enumerate() {
        let at = 64 + 56 * i;
        put_at(&mut b, at, &4u32.to_le_bytes());
        put_at(&mut b, at + 8, &off.to_le_bytes());
        put_at(&mut b, at + 32, &16u64.to_le_bytes());
        put_at(&mut b, at + 40, &16u64.to_le_bytes());
        put_at(&mut b, at + 48, &4u64.to_le_bytes());
        let o = usize::try_from(off).unwrap();
        put_at(&mut b, o, &4u32.to_le_bytes()); // namesz
        put_at(
            &mut b,
            o + 8,
            &(u32::try_from(i).unwrap() + 1).to_le_bytes(),
        ); // type
        put_at(&mut b, o + 12, b"GNU\0");
    }
    let v = vmlinuxkit::Vmlinux::parse(&b).unwrap();
    let mut it = v.notes();
    let kinds: Vec<u32> = it.by_ref().map(|n| n.unwrap().kind).collect();
    assert_eq!(kinds, [1, 2]);
    assert!(!it.truncated());
}

// ---- kallsyms/mod.rs: `lookup` when the name index points past every name ----

#[test]
fn lookup_falls_back_when_the_search_runs_off_the_end_of_the_index() {
    // A link-time-optimised table: names are sorted without their `.suffix`, so searching for the whole
    // name of the last entries ends with `low == count`. The walk must then still run. With `low <= count`
    // as the guard the bytes after the index are read as an entry, and when that is not a symbol the `?`
    // ends `lookup` with `None` and no fallback. 728 entries of 3 bytes end on an 8-byte boundary, so what
    // follows the index is the next object's text, not padding.
    let base = Spec::v7();
    let spec = Spec {
        encoding: Encoding::BaseRelative,
        align: 8,
        ..base
    };
    let mut syms = symbols_for(&spec);
    let n0 = syms.len();
    for name in ["x.h", "x.g", "x.f", "x.e", "x.d", "x.c", "x.b", "x.a"] {
        syms.push(Sym {
            addr: syms.last().unwrap().addr + 0x10,
            kind: b't',
            name: name.to_string(),
        });
    }
    let b = build(&spec, &syms);
    let clean = |i: usize| syms[i].name.split('.').next().unwrap();
    let mut order: Vec<usize> = (0..syms.len()).collect();
    order.sort_by_key(|&i| (clean(i), syms[i].addr, i));
    let mut image = b.image.clone();
    let at = b.seqs.unwrap();
    for (k, &i) in order.iter().enumerate() {
        image[at + 3 * k..at + 3 * k + 3]
            .copy_from_slice(&u32::try_from(i).unwrap().to_be_bytes()[1..]);
    }
    assert_eq!(syms.len() % 8, 0);
    let k = Kallsyms::find(&image).unwrap();
    assert_eq!(k.evidence().seqs, SeqsCheck::Verified);
    for s in &syms[n0..] {
        let got = k.lookup(s.name.as_bytes()).expect(&s.name);
        assert_eq!(got.address, s.addr, "{}", s.name);
    }
}
