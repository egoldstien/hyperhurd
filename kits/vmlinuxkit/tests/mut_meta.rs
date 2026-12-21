//! Tests added after a mutation run (`cargo mutants`) over `meta`, `ikconfig`, `uts` and `rebuild`: each pins
//! something the earlier tests left free to change.
#![allow(clippy::too_many_lines, clippy::doc_markdown)]

#[cfg(feature = "alloc")]
#[path = "common/kallsyms.rs"]
#[allow(dead_code)]
mod emit;

use vmlinuxkit::{
    Banner, DecompressError, Error, IkConfigError, MAX_IKCONFIG, Preempt, XzRange, find_ikconfig,
    find_xz_streams,
};
#[cfg(feature = "alloc")]
use vmlinuxkit::{ElfModel, Kallsyms, RebuildError, RebuildOptions};

/// CRC-32 bit by bit (RFC 1952 section 8), not the crate's table.
fn crc(data: &[u8]) -> u32 {
    !data.iter().fold(u32::MAX, |mut c, &b| {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = (c >> 1) ^ (0xedb8_8320 & (c & 1).wrapping_neg());
        }
        c
    })
}

#[test]
fn ikconfig_error_display_names_the_cause() {
    assert_eq!(
        IkConfigError::Trailer.to_string(),
        "the inflated configuration does not match its gzip trailer"
    );
    assert_eq!(
        IkConfigError::Heading.to_string(),
        "the inflated text is not a kernel configuration"
    );
    // A decompression failure shows the decompressor's own words.
    assert_eq!(
        IkConfigError::Decompress(DecompressError::Corrupt).to_string(),
        DecompressError::Corrupt.to_string()
    );
}

/// `IKCFG_ST`, a bare gzip header, `fill` zero bytes and a zero trailer, then `IKCFG_ED`: `10 + fill + 8` bytes
/// between the markers.
fn ikcfg_of_len(member: usize) -> Vec<u8> {
    let mut b = b"IKCFG_ST".to_vec();
    b.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 3]);
    b.resize(8 + member, 0);
    b.extend_from_slice(b"IKCFG_ED");
    b
}

#[test]
fn ikconfig_member_of_exactly_the_cap() {
    // The member may be MAX_IKCONFIG bytes, end marker beyond them; one byte more is past the cap.
    let image = ikcfg_of_len(MAX_IKCONFIG);
    let at = find_ikconfig(&image).expect("a member of the cap");
    assert_eq!(at.data.len(), MAX_IKCONFIG);
    assert_eq!(at.offset, 8);
    assert_eq!(
        find_ikconfig(&ikcfg_of_len(MAX_IKCONFIG + 1)).err(),
        Some(Error::Limit)
    );
    let image = ikcfg_of_len(MAX_IKCONFIG - 1);
    let under = find_ikconfig(&image).expect("a member under the cap");
    assert_eq!(under.data.len(), MAX_IKCONFIG - 1);
}

/// A stream with the header, `index` as given (indicator first, CRC-32 appended here) and the footer.
fn xz_with_index(blocks: &[u8], mut index: Vec<u8>) -> Vec<u8> {
    let flags = [0, 1];
    let mut s = b"\xfd7zXZ\0".to_vec();
    s.extend_from_slice(&flags);
    s.extend_from_slice(&crc(&flags).to_le_bytes());
    s.extend_from_slice(blocks);
    index.resize(index.len().next_multiple_of(4), 0);
    let sum = crc(&index);
    index.extend_from_slice(&sum.to_le_bytes());
    s.extend_from_slice(&index);
    let mut tail = u32::try_from(index.len() / 4 - 1)
        .unwrap()
        .to_le_bytes()
        .to_vec();
    tail.extend_from_slice(&flags);
    s.extend_from_slice(&crc(&tail).to_le_bytes());
    s.extend_from_slice(&tail);
    s.extend_from_slice(b"YZ");
    s
}

#[test]
fn xz_index_multibyte_integers() {
    // A stream without blocks has an index of zero records: the count is the one-byte integer 0 (xz format 1.2).
    let empty = xz_with_index(&[], vec![0, 0]);
    assert_eq!(
        find_xz_streams(&empty).collect::<Vec<_>>(),
        [XzRange {
            offset: 0,
            length: empty.len()
        }]
    );
    // The same count written with a redundant trailing zero byte is not a valid integer.
    assert_eq!(
        find_xz_streams(&xz_with_index(&[], vec![0, 0x80, 0])).count(),
        0
    );
    // One record of 200 bytes, the 200 written as 0xc8 0x01 (valid) and as 0xc8 0x81 0x00 (padded, refused).
    let blocks = [0u8; 200];
    let ok = xz_with_index(&blocks, vec![0, 1, 0xc8, 0x01, 1]);
    assert_eq!(find_xz_streams(&ok).count(), 1);
    let padded = xz_with_index(&blocks, vec![0, 1, 0xc8, 0x81, 0, 1]);
    assert_eq!(find_xz_streams(&padded).count(), 0);
}

#[test]
fn xz_index_padding_under_four_bytes() {
    // The index (indicator, count, one record of 100 bytes) fills four bytes; a whole extra word of padding
    // is more than the format allows (xz 1.2.1, section 4.4), though the index still ends on a word.
    let blocks = [0u8; 100];
    let plain = xz_with_index(&blocks, vec![0, 1, 100, 1]);
    assert_eq!(find_xz_streams(&plain).count(), 1);
    let extra = xz_with_index(&blocks, vec![0, 1, 100, 1, 0, 0, 0, 0]);
    assert_eq!(find_xz_streams(&extra).count(), 0);
}

/// A banner with `uts` as its `UTS_VERSION`.
fn banner(uts: &str) -> Vec<u8> {
    format!("Linux version 6.1.0-t (u@h) (gcc 12, ld 2.40) {uts}\n").into_bytes()
}

#[test]
fn banner_flags_are_taken_once_and_in_order() {
    // `init/Makefile` writes SMP, then one preempt flag. A flag out of that order, or a second one, is not a flag:
    // it and everything after it are the timestamp's text.
    let ts = "Mon Jan  1 00:00:00 UTC 2024";
    for (uts, smp, preempt, rest) in [
        ("SMP SMP", true, Preempt::None, "SMP"),
        ("PREEMPT SMP", false, Preempt::Preempt, "SMP"),
        ("PREEMPT_DYNAMIC SMP", false, Preempt::Dynamic, "SMP"),
        ("PREEMPT_RT SMP", false, Preempt::Rt, "SMP"),
        ("SMP PREEMPT PREEMPT", true, Preempt::Preempt, "PREEMPT"),
        (
            "SMP PREEMPT PREEMPT_RT",
            true,
            Preempt::Preempt,
            "PREEMPT_RT",
        ),
        (
            "SMP PREEMPT_DYNAMIC PREEMPT",
            true,
            Preempt::Dynamic,
            "PREEMPT",
        ),
        (
            "SMP PREEMPT_DYNAMIC PREEMPT_RT",
            true,
            Preempt::Dynamic,
            "PREEMPT_RT",
        ),
        (
            "SMP PREEMPT_RT PREEMPT_DYNAMIC",
            true,
            Preempt::Rt,
            "PREEMPT_DYNAMIC",
        ),
        ("SMP PREEMPT_RT PREEMPT_RT", true, Preempt::Rt, "PREEMPT_RT"),
    ] {
        let d = banner(&format!("#1 {uts} {ts}"));
        let b = Banner::parse(&d).unwrap();
        assert_eq!((b.smp, b.preempt), (smp, preempt), "{uts}");
        assert_eq!(b.timestamp, format!("{rest} {ts}").as_bytes(), "{uts}");
    }
}

#[test]
fn a_banner_that_stops_at_the_release_is_neither_complete_nor_parsed() {
    for d in [
        &b"Linux version 6.1.0\n"[..],
        b"Linux version 6.1.0",
        b"Linux version 6.1.0 junk",
    ] {
        let b = Banner::parse(d).unwrap();
        assert!(b.uts_version.is_none());
        assert!(!b.is_complete(), "{d:?}");
        assert!(!b.is_fully_parsed(), "{d:?}");
    }
}

#[cfg(feature = "alloc")]
#[test]
fn rebuild_error_display_names_the_cause() {
    for (e, want) in [
        (
            RebuildError::Image(Error::Truncated),
            format!("the input ELF cannot be read: {}", Error::Truncated),
        ),
        (
            RebuildError::NoMachine,
            "a raw image needs the machine to be given".to_string(),
        ),
        (
            RebuildError::NoBase,
            "the address of the raw image is not known".to_string(),
        ),
        (
            RebuildError::Incomplete,
            "the symbol table ends before its symbol count".to_string(),
        ),
        (
            RebuildError::Class,
            "the ELF class or type cannot be written".to_string(),
        ),
        (
            RebuildError::AddressRange { address: 0x1234 },
            "the address 0x1234 does not fit".to_string(),
        ),
        (
            RebuildError::Segments,
            "the load segments cannot be written".to_string(),
        ),
        (
            RebuildError::Name,
            "a name is too long or holds a NUL".to_string(),
        ),
        (
            RebuildError::Section,
            "a section or a section reference is out of range".to_string(),
        ),
        (
            RebuildError::TooLarge { limit: 77 },
            "the output would be larger than 77 bytes".to_string(),
        ),
    ] {
        assert_eq!(e.to_string(), want);
    }
}

/// The cap on the names a model holds is exact: each symbol costs 24 bytes of bookkeeping and its name with a
/// terminator. A limit one below that is refused, the limit itself is not.
#[cfg(feature = "alloc")]
#[test]
fn rebuild_name_budget_is_exact() {
    let spec = emit::Spec::v7();
    let syms = emit::symbols_for(&spec);
    let image = emit::build(&spec, &syms).image;
    let k = Kallsyms::find(&image).expect("a table");
    let exact = syms.len() * 24 + syms.iter().map(|s| s.name.len() + 1).sum::<usize>();
    let at = |max_size: usize| {
        ElfModel::from_kallsyms(
            &k,
            &RebuildOptions {
                max_size,
                ..RebuildOptions::default()
            },
        )
        .map(|m| m.symbols.len())
    };
    assert_eq!(at(exact), Ok(syms.len()));
    assert_eq!(
        at(exact - 1),
        Err(RebuildError::TooLarge { limit: exact - 1 })
    );
}

/// `_stext` and `_etext` at one address say nothing about where the code ends: the executable segment is code
/// throughout, as it is when `_etext` is missing, and not data.
#[cfg(feature = "alloc")]
#[test]
fn rebuild_an_empty_text_range_is_no_range() {
    use vmlinuxkit::SectionUse;
    let spec = emit::Spec {
        elf: false,
        ..emit::Spec::v7()
    };
    let mut syms = emit::symbols_for(&spec);
    let at = syms[1].addr;
    syms.insert(
        2,
        emit::Sym {
            addr: at,
            kind: b'T',
            name: "_etext".into(),
        },
    );
    let image = emit::build(&spec, &syms).image;
    let k = Kallsyms::find_with_base(&image, spec.base).expect("a table");
    let model = ElfModel::from_kallsyms(
        &k,
        &RebuildOptions {
            machine: Some(62),
            ..RebuildOptions::default()
        },
    )
    .expect("a model");
    let first = &model.sections[0];
    assert_eq!(
        (first.name.as_str(), first.usage),
        (".text", SectionUse::Text)
    );
    assert_eq!(first.addr, spec.base);
    assert_eq!(first.size, image.len() as u64);
    assert!(model.sections.iter().all(|s| s.usage != SectionUse::Data));
}

/// A raw image (absolute 64-bit table, no section headers) whose symbols include `_end` at `end(len)` for an image of
/// `len` bytes; the model's one segment says how much memory the image is given.
#[cfg(feature = "alloc")]
fn raw_memsz(end: impl Fn(u64, u64) -> u64) -> (u64, u64) {
    let spec = emit::Spec {
        elf: false,
        encoding: emit::Encoding::Absolute,
        align: 8,
        ..emit::Spec::v7()
    };
    // The image length does not depend on where `_end` is: build once to learn it.
    let mut syms = emit::symbols_for(&spec);
    let sym = |addr| emit::Sym {
        addr,
        kind: b'B',
        name: "_end".into(),
    };
    syms.push(sym(0xffff_ffff_ffff_0000));
    let len = emit::build(&spec, &syms).image.len() as u64;
    syms.pop();
    let addr = end(spec.base, len);
    // The table is in address order.
    let at = syms
        .iter()
        .position(|s| s.addr > addr)
        .unwrap_or(syms.len());
    syms.insert(at, sym(addr));
    let image = emit::build(&spec, &syms).image;
    assert_eq!(image.len() as u64, len);
    let k = Kallsyms::find_with_base(&image, spec.base).expect("a table");
    let model = ElfModel::from_kallsyms(
        &k,
        &RebuildOptions {
            machine: Some(62),
            ..RebuildOptions::default()
        },
    )
    .expect("a model");
    assert_eq!(model.segments.len(), 1);
    (model.segments[0].memsz, len)
}

/// `_end` says how far the image's memory reaches past its file bytes, up to 1 GiB; an `_end` inside the image or
/// absurdly far beyond it leaves the segment as long as the file.
#[cfg(feature = "alloc")]
#[test]
fn rebuild_raw_memory_follows_end_within_limits() {
    // Inside the image: no extra memory (and no arithmetic on a negative size).
    let (memsz, len) = raw_memsz(|base, _| base);
    assert_eq!(memsz, len);
    // A little beyond: the difference is the `.bss`.
    let (memsz, len) = raw_memsz(|base, len| base + len + 0x4000);
    assert_eq!(memsz, len + 0x4000);
    // Exactly 1 GiB beyond is still believed; one byte more is not.
    let (memsz, len) = raw_memsz(|base, len| base + len + (1 << 30));
    assert_eq!(memsz, len + (1 << 30));
    let (memsz, len) = raw_memsz(|base, len| base + len + (1 << 30) + 1);
    assert_eq!(memsz, len);
}

/// A segment's flags decide whether it is code when no `_etext` says where the code ends: only an executable one is.
#[cfg(feature = "alloc")]
#[test]
fn rebuild_names_a_segment_by_its_flags_when_no_text_range_is_known() {
    use vmlinuxkit::SectionUse;
    let spec = emit::Spec::v7();
    let built = emit::build(&spec, &emit::symbols_for(&spec));
    // The ELF header's `e_phoff` (offset 32) finds the one program header; its `p_flags` is 4 bytes in.
    let phoff =
        usize::try_from(u64::from_le_bytes(built.image[32..40].try_into().unwrap())).unwrap();
    for (flags, name, usage) in [
        (1u32, ".text", SectionUse::Text),
        (4, ".rodata", SectionUse::Data),
        (5, ".text", SectionUse::Text),
        (6, ".data", SectionUse::Data),
        (7, ".text", SectionUse::Text),
        (2, ".data", SectionUse::Data),
    ] {
        let mut image = built.image.clone();
        image[phoff + 4..phoff + 8].copy_from_slice(&flags.to_le_bytes());
        let k = Kallsyms::find(&image).expect("a table");
        let model = ElfModel::from_kallsyms(&k, &RebuildOptions::default()).expect("a model");
        let first = &model.sections[0];
        assert_eq!(
            (first.name.as_str(), first.usage),
            (name, usage),
            "flags {flags}"
        );
    }
}

#[cfg(feature = "alloc")]
fn model_of(
    segments: Vec<vmlinuxkit::LoadSegment<'_>>,
    sections: Vec<vmlinuxkit::ModelSection>,
) -> ElfModel<'_> {
    ElfModel {
        bits: 64,
        endian: vmlinuxkit::Endian::Little,
        file_type: vmlinuxkit::ElfType::Executable,
        machine: 62,
        flags: 0,
        entry: 0,
        segments,
        sections,
        symbols: Vec::new(),
    }
}

#[cfg(feature = "alloc")]
fn segment(vaddr: u64, data: &[u8], memsz: u64) -> vmlinuxkit::LoadSegment<'_> {
    vmlinuxkit::LoadSegment {
        vaddr,
        paddr: vaddr,
        flags: 5,
        data,
        memsz,
    }
}

/// The limits of what a model may hold are inclusive: 64 segments, a segment whose file bytes fill its memory, and
/// the section count that leaves room for the null section, the three tables and the reserved indexes.
#[cfg(feature = "alloc")]
#[test]
fn rebuild_model_limits_are_inclusive() {
    let data = [1u8, 2, 3, 4];
    let cap = 1 << 26;
    // File bytes that fill their memory exactly.
    assert!(
        model_of(vec![segment(0x1000, &data, 4)], vec![])
            .write(cap)
            .is_ok()
    );
    assert_eq!(
        model_of(vec![segment(0x1000, &data, 3)], vec![]).write(cap),
        Err(RebuildError::Segments)
    );
    // 64 segments, and 65.
    for (count, ok) in [(64usize, true), (65, false)] {
        let segments: Vec<_> = (0..count)
            .map(|i| segment(0x1000 * (i as u64 + 1), &data, 4))
            .collect();
        let out = model_of(segments, vec![]).write(cap);
        assert_eq!(out.is_ok(), ok, "{count} segments");
        if !ok {
            assert_eq!(out, Err(RebuildError::Segments));
        }
    }
    // Sections: `SHN_LORESERVE` (0xff00) indexes less the null section and the three tables a writer adds.
    let empty = |i: usize| vmlinuxkit::ModelSection {
        name: String::new(),
        usage: vmlinuxkit::SectionUse::Data,
        addr: 0x1000 + i as u64 % 4,
        size: 0,
    };
    let last_ok = 0xff00 - 4 - 1;
    for (count, ok) in [(last_ok, true), (last_ok + 1, false)] {
        let sections: Vec<_> = (0..count).map(empty).collect();
        let out = model_of(vec![segment(0x1000, &data, 4)], sections).write(cap);
        assert_eq!(out.is_ok(), ok, "{count} sections");
        if !ok {
            assert_eq!(out, Err(RebuildError::Section));
        }
    }
}

/// The program headers end before the first segment's bytes begin, whatever address the segment is linked at, and
/// the file ends with the last section header: nothing before it overlaps and nothing after it is padding.
#[cfg(feature = "alloc")]
#[test]
fn rebuild_layout_has_no_overlap_and_no_slack() {
    use vmlinuxkit::Vmlinux;
    let data = [1u8; 16];
    // One and two segments linked at an address whose page offset falls inside the program header table
    // (64 + 56 * count bytes), which a table counted short would let the first segment's bytes overlap.
    for (count, low) in [(1usize, 0x78u64), (2, 0x80), (3, 0x90)] {
        let segments: Vec<_> = (0..count)
            .map(|i| segment(0x10_0000 + 0x2000 * i as u64 + low, &data, 16))
            .collect();
        let out = model_of(segments, vec![]).write(1 << 20).expect("a file");
        let elf = Vmlinux::parse(&out).expect("an ELF file");
        let headers_end = 64 + 56 * count as u64;
        for s in elf.load_segments() {
            assert!(
                s.offset >= headers_end,
                "{count} segments: offset {:#x}",
                s.offset
            );
            assert_eq!(s.offset % 0x1000, s.vaddr % 0x1000, "{count} segments");
        }
    }
    // The section header table is the last thing in the file: the null section, the model's, and three tables.
    for count in [0usize, 1, 3, 6, 9] {
        let sections: Vec<_> = (0..count)
            .map(|_| vmlinuxkit::ModelSection {
                name: ".x".to_string(),
                usage: vmlinuxkit::SectionUse::Data,
                addr: 0x1000,
                size: 0,
            })
            .collect();
        let out = model_of(vec![segment(0x1000, &data, 16)], sections)
            .write(1 << 20)
            .expect("a file");
        let shoff = u64::from_le_bytes(out[0x28..0x30].try_into().unwrap());
        let shnum = u64::from(u16::from_le_bytes(out[0x3c..0x3e].try_into().unwrap()));
        assert_eq!(shnum, count as u64 + 4);
        assert_eq!(out.len() as u64, shoff + shnum * 64, "{count} sections");
    }
}

/// "Complete" needs all three of: nothing left unparsed, a build version, and a timestamp. A banner with an empty
/// `UTS_VERSION` placeholder that still carries text after it has a timestamp but no build version.
#[test]
fn is_complete_needs_every_part() {
    let ts = "Mon Jan  1 00:00:00 UTC 2024";
    let full = banner(&format!("#1 SMP {ts}"));
    assert!(Banner::parse(&full).unwrap().is_complete());
    // No build version: the word after `#` is empty.
    let d = banner(&format!("# SMP {ts}"));
    let b = Banner::parse(&d).unwrap();
    assert_ne!(b.timestamp, b"");
    assert!(!b.is_complete());
    // No timestamp.
    let d = banner("#1 SMP");
    let b = Banner::parse(&d).unwrap();
    assert_eq!(b.timestamp, b"");
    assert!(!b.is_complete());
}

/// Only `.init.text` known (no `_etext`) is still "no telling where the code ends": the executable segment is
/// code throughout, not split around the init text.
#[cfg(feature = "alloc")]
#[test]
fn rebuild_init_text_alone_does_not_say_where_the_code_ends() {
    use vmlinuxkit::SectionUse;
    let spec = emit::Spec {
        elf: false,
        ..emit::Spec::v7()
    };
    let mut syms = emit::symbols_for(&spec);
    let (from, to) = (syms[1].addr, syms[3].addr);
    assert!(from < to);
    let mark = |addr, name: &str| emit::Sym {
        addr,
        kind: b'T',
        name: name.into(),
    };
    syms.insert(2, mark(from, "_sinittext"));
    syms.insert(5, mark(to, "_einittext"));
    let image = emit::build(&spec, &syms).image;
    let k = Kallsyms::find_with_base(&image, spec.base).expect("a table");
    let model = ElfModel::from_kallsyms(
        &k,
        &RebuildOptions {
            machine: Some(62),
            ..RebuildOptions::default()
        },
    )
    .expect("a model");
    let first = &model.sections[0];
    assert_eq!(
        (first.name.as_str(), first.usage),
        (".text", SectionUse::Text)
    );
    assert_eq!(first.size, image.len() as u64);
    assert!(model.sections.iter().all(|s| s.name != ".init.text"));
}

/// The symbol table section says it is word-aligned (`sh_addralign` of 8 for a 64-bit file), and so does nothing
/// else about it by accident: the other tables say 1.
#[cfg(feature = "alloc")]
#[test]
fn rebuild_symbol_table_section_is_aligned() {
    let data = [1u8; 16];
    let out = model_of(vec![segment(0x1000, &data, 16)], vec![])
        .write(1 << 20)
        .expect("a file");
    let shoff = usize::try_from(u64::from_le_bytes(out[0x28..0x30].try_into().unwrap())).unwrap();
    let shnum = usize::from(u16::from_le_bytes(out[0x3c..0x3e].try_into().unwrap()));
    let mut seen = Vec::new();
    for i in 1..shnum {
        let h = &out[shoff + i * 64..shoff + (i + 1) * 64];
        let kind = u32::from_le_bytes(h[4..8].try_into().unwrap());
        let align = u64::from_le_bytes(h[48..56].try_into().unwrap());
        seen.push((kind, align));
    }
    // SHT_SYMTAB = 2, SHT_STRTAB = 3.
    assert!(seen.contains(&(2, 8)), "{seen:?}");
    assert!(
        seen.iter().filter(|s| s.0 == 3).all(|s| s.1 == 1),
        "{seen:?}"
    );
}
