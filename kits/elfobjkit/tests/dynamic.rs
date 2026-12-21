//! Tests for the `dyn.*` and `hash.sysv` rows of `ROADMAP.md` (the dynamic section and the `SysV` hash table). Images are
//! hand-built from `docs/sources.md` E2 and E25 to E27 with the offsets written out below and in `tests/common/mod.rs`;
//! none is from a real file.

#[allow(dead_code)]
mod common;

use common::{DATA, Ph, Sh, Spec, all_specs};
use elfobjkit::dynamic::{
    AddrSize, DF_BIND_NOW, DF_ORIGIN, DF_STATIC_TLS, DF_SYMBOLIC, DF_TEXTREL, DT_ENCODING, DT_HIOS,
    DT_HIPROC, DT_LOOS, DT_LOPROC, DT_PREINIT_ARRAY, DynEntry, DynamicEnd, SysvHash, TagKind,
    elf_hash, tag_kind, tag_name,
};
use elfobjkit::phdr::{PT_DYNAMIC, PT_LOAD, PT_NOTE};
use elfobjkit::shdr::{SHT_DYNAMIC, SHT_HASH, SHT_PROGBITS};
use elfobjkit::{Elf, Error, Limits, Violation};

/// Size of one dynamic entry (E2, derived): 8 bytes in ELF32, 16 in ELF64.
fn esz(spec: &Spec) -> usize {
    if spec.is32() { 8 } else { 16 }
}

/// Writes one dynamic entry: `d_tag` at 0 and `d_un` at 4 (ELF32), or at 0 and 8 (ELF64); E2.
fn put_dyn(spec: &Spec, v: &mut [u8], at: usize, tag: i64, val: u64) {
    let tag = u64::from_ne_bytes(tag.to_ne_bytes());
    if spec.is32() {
        spec.put(v, at, tag, 4);
        spec.put(v, at + 4, val, 4);
    } else {
        spec.put(v, at, tag, 8);
        spec.put(v, at + 8, val, 8);
    }
}

fn put_dyns(spec: &Spec, v: &mut [u8], at: usize, entries: &[(i64, u64)]) {
    for (i, &(tag, val)) in entries.iter().enumerate() {
        put_dyn(spec, v, at + i * esz(spec), tag, val);
    }
}

/// An image with a null section header and a `SHT_DYNAMIC` section at [`DATA`] holding `entries`, with `size` bytes
/// (default: exactly the entries).
fn section_image(spec: &Spec, entries: &[(i64, u64)], size: Option<u64>) -> Vec<u8> {
    let size = size.unwrap_or((entries.len() * esz(spec)) as u64);
    let dynsec = Sh {
        sh_type: SHT_DYNAMIC,
        offset: DATA as u64,
        size,
        entsize: esz(spec) as u64,
        ..Sh::default()
    };
    let mut v = spec.build(&[], &[Sh::default(), dynsec], DATA + 0x800);
    put_dyns(spec, &mut v, DATA, entries);
    v
}

/// An image with a `PT_DYNAMIC` segment at [`DATA`] holding `entries` and no section headers.
fn segment_image(spec: &Spec, entries: &[(i64, u64)]) -> Vec<u8> {
    let ph = Ph {
        p_type: PT_DYNAMIC,
        offset: DATA as u64,
        filesz: (entries.len() * esz(spec)) as u64,
        memsz: (entries.len() * esz(spec)) as u64,
        ..Ph::default()
    };
    let mut v = spec.build(&[ph], &[], DATA + 0x800);
    put_dyns(spec, &mut v, DATA, entries);
    v
}

/// A distinct value for each tag of the table test.
fn tag_value(tag: i64) -> u64 {
    0x40 + u64::from(u8::try_from(tag).unwrap())
}

fn entry(tag: i64, value: u64) -> DynEntry {
    DynEntry { tag, value }
}

fn with_limit(max_dynamic_entries: u64) -> Limits {
    Limits {
        max_dynamic_entries,
        ..Limits::default()
    }
}

// ---------------------------------------------------------------- dyn.layout

#[test]
fn elf32_and_elf64_dyn_entries() {
    // E2: Dyn32 is 8 bytes (tag at 0, value at 4); Dyn64 is 16 bytes (tag at 0, value at 8).
    for spec in [Spec::elf32(), Spec::elf32().msb()] {
        let entries = [
            (1, 0xa1b2_c3d4),
            (0x6000_0010, 0x0102_0304),
            (-16, 7), // 0xfffffff0 as a 32-bit signed tag
            (0, 0),
        ];
        for img in [
            section_image(&spec, &entries, None),
            segment_image(&spec, &entries),
        ] {
            let elf = Elf::parse(&img).unwrap();
            let d = elf.dynamic().unwrap().unwrap();
            assert_eq!(d.len(), 3);
            assert_eq!(d.get(0), Some(entry(1, 0xa1b2_c3d4)));
            assert_eq!(d.get(1), Some(entry(0x6000_0010, 0x0102_0304)));
            assert_eq!(d.get(2), Some(entry(-16, 7)));
            assert_eq!(d.get(3), None);
            assert_eq!(d.iter().count(), 3);
        }
    }
    for spec in [Spec::elf64(), Spec::elf64().msb()] {
        let entries = [
            (1, 0x0102_0304_0506_0708),
            (0x6000_0010, 0xffff_ffff_ffff_fff0),
            (-16, 7),
            (0x8000_0000, 9), // positive in ELF64, would be negative in ELF32
            (0, 0),
        ];
        for img in [
            section_image(&spec, &entries, None),
            segment_image(&spec, &entries),
        ] {
            let elf = Elf::parse(&img).unwrap();
            let d = elf.dynamic().unwrap().unwrap();
            assert_eq!(d.len(), 4);
            assert_eq!(d.get(0), Some(entry(1, 0x0102_0304_0506_0708)));
            assert_eq!(d.get(1), Some(entry(0x6000_0010, 0xffff_ffff_ffff_fff0)));
            assert_eq!(d.get(2), Some(entry(-16, 7)));
            assert_eq!(d.get(3), Some(entry(0x8000_0000, 9)));
        }
    }
}

#[test]
fn walk_ends_at_dt_null() {
    for spec in all_specs() {
        // Entries after the DT_NULL are never returned, though they are in the section.
        let entries = [(1, 5), (1, 6), (0, 0), (1, 7), (0, 0)];
        let img = section_image(&spec, &entries, None);
        let elf = Elf::parse(&img).unwrap();
        let d = elf.dynamic().unwrap().unwrap();
        assert_eq!(d.len(), 2);
        assert_eq!(d.end(), DynamicEnd::Null);
        assert_eq!(d.trailing_bytes(), 0);
        let values: Vec<u64> = d.iter().map(|e| e.value).collect();
        assert_eq!(values, [5, 6]);
        assert_eq!(d.get(2), None, "the DT_NULL itself is not an entry");
        assert_eq!(elf.dynamic_violations(), Vec::new());

        // DT_NULL first: an empty array, still terminated.
        let img = section_image(&spec, &[(0, 0), (1, 9)], None);
        let d = Elf::parse(&img).unwrap().dynamic().unwrap().unwrap();
        assert!(d.is_empty());
        assert_eq!(d.end(), DynamicEnd::Null);

        // A DT_NULL with a non-zero value still ends the walk (the value is ignored, E25).
        let img = section_image(&spec, &[(1, 5), (0, 0xdead), (1, 6)], None);
        let d = Elf::parse(&img).unwrap().dynamic().unwrap().unwrap();
        assert_eq!(d.len(), 1);
    }
}

#[test]
fn missing_dt_null_is_reported_not_refused() {
    for spec in all_specs() {
        let es = esz(&spec) as u64;
        // Three entries, no DT_NULL: the walk ends with the section.
        let entries = [(1, 5), (1, 6), (1, 7), (0, 0)];
        let img = section_image(&spec, &entries, Some(3 * es));
        let elf = Elf::parse(&img).unwrap();
        let d = elf.dynamic().unwrap().unwrap();
        assert_eq!(d.len(), 3);
        assert_eq!(d.end(), DynamicEnd::EndOfBytes);
        assert_eq!(elf.dynamic_violations(), [Violation::DynamicNotTerminated]);

        // The same through a segment.
        let img = segment_image(&spec, &entries[..3]);
        let elf = Elf::parse(&img).unwrap();
        assert_eq!(elf.dynamic().unwrap().unwrap().len(), 3);
        assert_eq!(elf.dynamic_violations(), [Violation::DynamicNotTerminated]);

        // A partial entry at the end is dropped and reported, never read.
        let img = section_image(&spec, &entries, Some(3 * es + 3));
        let elf = Elf::parse(&img).unwrap();
        let d = elf.dynamic().unwrap().unwrap();
        assert_eq!(d.len(), 3);
        assert_eq!(d.trailing_bytes(), 3);
        assert_eq!(
            elf.dynamic_violations(),
            [
                Violation::DynamicNotTerminated,
                Violation::DynamicTrailingBytes { extra: 3 }
            ]
        );

        // An empty section has no DT_NULL either.
        let img = section_image(&spec, &entries, Some(0));
        let elf = Elf::parse(&img).unwrap();
        assert!(elf.dynamic().unwrap().unwrap().is_empty());
        assert_eq!(elf.dynamic_violations(), [Violation::DynamicNotTerminated]);
    }
}

#[test]
fn entry_count_is_capped_and_the_cap_is_lowerable() {
    for spec in all_specs() {
        let entries = [(1, 1), (1, 2), (1, 3), (0, 0)];
        let img = section_image(&spec, &entries, None);
        // Three entries and a DT_NULL: a cap of 3 allows them, a cap of 2 does not.
        let ok = Elf::parse_with(&img, &with_limit(3)).unwrap();
        assert_eq!(ok.dynamic().unwrap().unwrap().len(), 3);
        let low = Elf::parse_with(&img, &with_limit(2)).unwrap();
        assert_eq!(
            low.dynamic().unwrap_err(),
            Error::TooMany {
                what: "dynamic entries",
                count: 4,
                cap: 2
            }
        );
        // The cap bounds the walk even when there is no DT_NULL.
        let img = section_image(&spec, &entries[..3], None);
        let ok = Elf::parse_with(&img, &with_limit(3)).unwrap();
        assert_eq!(ok.dynamic().unwrap().unwrap().len(), 3);
        let low = Elf::parse_with(&img, &with_limit(2)).unwrap();
        assert!(matches!(
            low.dynamic(),
            Err(Error::TooMany {
                cap: 2,
                count: 3,
                ..
            })
        ));
        // Cap 0 allows only an array that is a DT_NULL.
        let zero = Elf::parse_with(&img, &with_limit(0)).unwrap();
        assert!(zero.dynamic().is_err());
    }
}

#[test]
fn section_is_preferred_and_the_segment_is_the_fallback() {
    for spec in all_specs() {
        let es = esz(&spec);
        // Both a section and a segment: the section wins.
        let sec = Sh {
            sh_type: SHT_DYNAMIC,
            offset: DATA as u64,
            size: 2 * es as u64,
            ..Sh::default()
        };
        let ph = Ph {
            p_type: PT_DYNAMIC,
            offset: (DATA + 0x100) as u64,
            filesz: 3 * es as u64,
            ..Ph::default()
        };
        let mut img = spec.build(&[ph], &[Sh::default(), sec], DATA + 0x800);
        put_dyns(&spec, &mut img, DATA, &[(1, 10), (0, 0)]);
        put_dyns(&spec, &mut img, DATA + 0x100, &[(1, 20), (1, 21), (0, 0)]);
        let elf = Elf::parse(&img).unwrap();
        assert_eq!(elf.dynamic().unwrap().unwrap().len(), 1);

        // The section lies outside the buffer: the segment is used.
        let bad = Sh {
            offset: 0xffff_f000,
            ..sec
        };
        let mut img = spec.build(&[ph], &[Sh::default(), bad], DATA + 0x800);
        put_dyns(&spec, &mut img, DATA + 0x100, &[(1, 20), (1, 21), (0, 0)]);
        let elf = Elf::parse(&img).unwrap();
        assert_eq!(elf.dynamic().unwrap().unwrap().len(), 2);

        // The section lies outside the buffer and there is no segment: that error.
        let img = spec.build(&[], &[Sh::default(), bad], DATA + 0x800);
        let elf = Elf::parse(&img).unwrap();
        assert!(matches!(elf.dynamic(), Err(Error::OutOfBounds { .. })));

        // Neither: no dynamic array, which is valid (a static file).
        let other = Sh {
            sh_type: SHT_PROGBITS,
            ..sec
        };
        let img = spec.build(&[], &[Sh::default(), other], DATA + 0x800);
        assert!(Elf::parse(&img).unwrap().dynamic().unwrap().is_none());
        let img = spec.build(&[], &[], DATA);
        assert!(Elf::parse(&img).unwrap().dynamic().unwrap().is_none());
    }
}

// ----------------------------------------------------------------- dyn.tags

/// The names of E25's table, written out here: tag number, name, and the kind its `d_un` column gives.
const TABLE: [(i64, &str, TagKind); 34] = [
    (0, "NULL", TagKind::Ignored),
    (1, "NEEDED", TagKind::Value),
    (2, "PLTRELSZ", TagKind::Value),
    (3, "PLTGOT", TagKind::Address),
    (4, "HASH", TagKind::Address),
    (5, "STRTAB", TagKind::Address),
    (6, "SYMTAB", TagKind::Address),
    (7, "RELA", TagKind::Address),
    (8, "RELASZ", TagKind::Value),
    (9, "RELAENT", TagKind::Value),
    (10, "STRSZ", TagKind::Value),
    (11, "SYMENT", TagKind::Value),
    (12, "INIT", TagKind::Address),
    (13, "FINI", TagKind::Address),
    (14, "SONAME", TagKind::Value),
    (15, "RPATH", TagKind::Value),
    (16, "SYMBOLIC", TagKind::Ignored),
    (17, "REL", TagKind::Address),
    (18, "RELSZ", TagKind::Value),
    (19, "RELENT", TagKind::Value),
    (20, "PLTREL", TagKind::Value),
    (21, "DEBUG", TagKind::Address),
    (22, "TEXTREL", TagKind::Ignored),
    (23, "JMPREL", TagKind::Address),
    (24, "BIND_NOW", TagKind::Ignored),
    (25, "INIT_ARRAY", TagKind::Address),
    (26, "FINI_ARRAY", TagKind::Address),
    (27, "INIT_ARRAYSZ", TagKind::Value),
    (28, "FINI_ARRAYSZ", TagKind::Value),
    (29, "RUNPATH", TagKind::Value),
    (30, "FLAGS", TagKind::Value),
    (32, "PREINIT_ARRAY", TagKind::Address),
    (33, "PREINIT_ARRAYSZ", TagKind::Value),
    (34, "SYMTAB_SHNDX", TagKind::Address),
];

#[test]
fn tags_named_from_the_table() {
    for (tag, name, kind) in TABLE {
        assert_eq!(tag_name(tag), Some(name), "name of {tag}");
        assert_eq!(tag_kind(tag), kind, "kind of {tag}");
    }
    // 31 is not in the table; nothing past 34 or outside the ranges has a name.
    for tag in [
        31,
        35,
        36,
        0x6000_000D,
        0x6fff_f000,
        0x7000_0000,
        -1,
        i64::MIN,
    ] {
        assert_eq!(tag_name(tag), None, "name of {tag}");
    }
    assert_eq!(tag_kind(31), TagKind::Unspecified);
    // Through a file, in all four layouts.
    for spec in all_specs() {
        let entries: Vec<(i64, u64)> = TABLE
            .iter()
            .filter(|t| t.0 != 0)
            .map(|t| (t.0, tag_value(t.0)))
            .chain([(0, 0)])
            .collect();
        let img = section_image(&spec, &entries, None);
        let d = Elf::parse(&img).unwrap().dynamic().unwrap().unwrap();
        assert_eq!(d.len(), 33);
        for (e, t) in d.iter().zip(TABLE.iter().filter(|t| t.0 != 0)) {
            assert_eq!(e.name(), Some(t.1));
            assert_eq!(e.kind(), t.2);
            assert_eq!(e.value, tag_value(t.0));
            match t.2 {
                TagKind::Value => assert_eq!((e.as_value(), e.as_address()), (Some(e.value), None)),
                TagKind::Address => {
                    assert_eq!((e.as_value(), e.as_address()), (None, Some(e.value)));
                }
                _ => assert_eq!((e.as_value(), e.as_address()), (None, None)),
            }
        }
    }
}

#[test]
fn even_odd_rule_picks_the_value_kind() {
    // E25: from DT_ENCODING (32) through DT_HIOS, and from DT_LOPROC through DT_HIPROC, even is d_ptr and odd is d_val.
    let addr = TagKind::Address;
    let val = TagKind::Value;
    let none = TagKind::Unspecified;
    let cases = [
        (35, val),
        (36, addr),
        (0x6000_000C, addr), // below DT_LOOS, still in the DT_ENCODING range
        (0x6000_000D, val),  // DT_LOOS itself, odd
        (0x6000_000E, addr),
        (0x6000_0010, addr),
        (0x6000_0011, val),
        (0x6fff_effe, addr),
        (0x6fff_efff, val),
        (0x6fff_f000, addr), // DT_HIOS, even, inclusive
        (0x6fff_f001, none), // between DT_HIOS and DT_LOPROC: no rule
        (0x6fff_ffff, none),
        (0x7000_0000 - 1, none),
        (0x7000_0000, addr), // DT_LOPROC, inclusive
        (0x7000_0001, val),
        (0x7fff_fffe, addr),
        (0x7fff_ffff, val), // DT_HIPROC, inclusive
        (0x8000_0000, none),
        (0x1_0000_0000, none),
        (-1, none),
        (-2, none),
        (i64::MIN, none),
        (i64::MAX, none),
    ];
    for (tag, kind) in cases {
        assert_eq!(tag_kind(tag), kind, "kind of {tag:#x}");
    }
    // The rule is by the tag's parity, not its position: every tag from 32 to 200 alternates.
    for tag in 32..200_i64 {
        let want = if tag % 2 == 0 { addr } else { val };
        assert_eq!(tag_kind(tag), want, "kind of {tag}");
    }
    // Sign handling in a file: the same four bytes are -2^31 in ELF32 (no rule) and 2^31 in ELF64 (no rule either), but
    // 0x7fff_ffff is a processor tag in both.
    for spec in all_specs() {
        let img = section_image(&spec, &[(0x7fff_ffff, 1), (0x6000_0011, 2), (0, 0)], None);
        let d = Elf::parse(&img).unwrap().dynamic().unwrap().unwrap();
        assert_eq!(d.get(0).unwrap().kind(), val);
        assert_eq!(d.get(1).unwrap().as_value(), Some(2));
    }
}

#[test]
fn tag_32_conflict_is_recorded() {
    // A2: the table prints 32 for DT_ENCODING and for DT_PREINIT_ARRAY. The crate keeps 32 and names it PREINIT_ARRAY,
    // and the even and odd range also starts there.
    assert_eq!(DT_ENCODING, 32);
    assert_eq!(DT_PREINIT_ARRAY, 32);
    assert_eq!(DT_ENCODING, DT_PREINIT_ARRAY);
    // The range bounds of E25.
    assert_eq!(
        (DT_LOOS, DT_HIOS, DT_LOPROC, DT_HIPROC),
        (0x6000_000D, 0x6fff_f000, 0x7000_0000, 0x7fff_ffff)
    );
    assert_eq!(tag_name(32), Some("PREINIT_ARRAY"));
    assert_eq!(tag_kind(32), TagKind::Address);
    assert_eq!(tag_kind(33), TagKind::Value);
    assert_eq!(tag_kind(31), TagKind::Unspecified);
    for spec in all_specs() {
        let img = section_image(&spec, &[(32, 0x2000), (33, 8), (31, 1), (0, 0)], None);
        let d = Elf::parse(&img).unwrap().dynamic().unwrap().unwrap();
        let e = d.get(0).unwrap();
        assert!(e.is_tag_32_ambiguity());
        assert_eq!(e.name(), Some("PREINIT_ARRAY"));
        assert_eq!(e.as_address(), Some(0x2000));
        assert!(!d.get(1).unwrap().is_tag_32_ambiguity());
        assert!(!d.get(2).unwrap().is_tag_32_ambiguity());
        assert_eq!(
            d.preinit_array(),
            Some(AddrSize {
                addr: 0x2000,
                size: Some(8),
                entsize: None
            })
        );
    }
}

// -------------------------------------------------------------- dyn.strings

/// Virtual address of the first byte of the load segment in [`strings_image`].
const VBASE: u64 = 0x0804_9000;
/// File offset of the string table in [`strings_image`].
const STR_OFF: usize = DATA + 0x200;
/// Its virtual address: the load segment maps file offset [`DATA`] at [`VBASE`].
const STR_ADDR: u64 = VBASE + 0x200;

/// A string table and the offset of each string added to it (E17: byte 0 is NUL).
struct Strings {
    bytes: Vec<u8>,
}

impl Strings {
    fn new() -> Self {
        Self { bytes: vec![0] }
    }

    fn add(&mut self, s: &str) -> u64 {
        let at = self.bytes.len() as u64;
        self.bytes.extend_from_slice(s.as_bytes());
        self.bytes.push(0);
        at
    }
}

/// An image with two `PT_LOAD` segments (a decoy first, then one mapping file offset [`DATA`] at [`VBASE`] for
/// `load_filesz` bytes), a `PT_DYNAMIC` segment holding `entries`, and the table `strs` at [`STR_OFF`].
fn strings_image(spec: &Spec, entries: &[(i64, u64)], strs: &[u8], load_filesz: u64) -> Vec<u8> {
    let decoy = Ph {
        p_type: PT_LOAD,
        offset: 0,
        vaddr: 0x1000,
        filesz: 0x100,
        memsz: 0x100,
        ..Ph::default()
    };
    let load = Ph {
        p_type: PT_LOAD,
        offset: DATA as u64,
        vaddr: VBASE,
        filesz: load_filesz,
        memsz: load_filesz,
        ..Ph::default()
    };
    let dynseg = Ph {
        p_type: PT_DYNAMIC,
        offset: DATA as u64,
        filesz: (entries.len() * esz(spec)) as u64,
        memsz: (entries.len() * esz(spec)) as u64,
        ..Ph::default()
    };
    let mut v = spec.build(&[decoy, load, dynseg], &[], DATA + 0x800);
    put_dyns(spec, &mut v, DATA, entries);
    v[STR_OFF..STR_OFF + strs.len()].copy_from_slice(strs);
    v
}

fn strsz(strs: &Strings) -> u64 {
    strs.bytes.len() as u64
}

#[test]
fn needed_names_resolve_through_strtab() {
    for spec in all_specs() {
        let mut s = Strings::new();
        let first = s.add("libc.so.6");
        let second = s.add("libm.so");
        let me = s.add("my.so");
        let rp = s.add("/old/rp");
        let run = s.add("$ORIGIN/lib");
        let entries = [
            (1, first),
            (5, STR_ADDR),
            (10, strsz(&s)),
            (1, second),
            (14, me),
            (15, rp),
            (29, run),
            (0, 0),
        ];
        let img = strings_image(&spec, &entries, &s.bytes, 0x600);
        let elf = Elf::parse(&img).unwrap();
        let d = elf.dynamic().unwrap().unwrap();
        // The address is virtual: it is not a file offset, and the string table was found through the load segment.
        assert_ne!(STR_ADDR, STR_OFF as u64);
        assert_eq!(elf.dynamic_strtab(&d).unwrap(), s.bytes.as_slice());
        let needed: Vec<_> = elf.needed(&d).collect();
        assert_eq!(
            needed,
            [Ok(b"libc.so.6".as_slice()), Ok(b"libm.so".as_slice())]
        );
        assert_eq!(elf.soname(&d), Some(Ok(b"my.so".as_slice())));
        assert_eq!(elf.rpath(&d), Some(Ok(b"/old/rp".as_slice())));
        assert_eq!(elf.runpath(&d), Some(Ok(b"$ORIGIN/lib".as_slice())));
        assert_eq!(elf.dynamic_string(&d, 0), Ok(b"".as_slice()));
        // An offset into the middle of a string is a suffix (E17).
        assert_eq!(elf.dynamic_string(&d, second + 3), Ok(b"m.so".as_slice()));

        // No DT_SONAME: absent, not an error.
        let img = strings_image(&spec, &entries[..2], &s.bytes, 0x600);
        let elf = Elf::parse(&img).unwrap();
        let d = elf.dynamic().unwrap().unwrap();
        assert_eq!(elf.soname(&d), None);
        assert_eq!(elf.needed(&d).count(), 1);
        assert_eq!(
            elf.dynamic_string(&d, 0),
            Err(Error::MissingTag { what: "DT_STRSZ" })
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn address_not_in_any_load_segment_is_refused() {
    for spec in all_specs() {
        let mut s = Strings::new();
        let first = s.add("libc.so.6");
        let n = strsz(&s);
        let build = |addr: u64, size: u64, filesz: u64| {
            let entries = [(1, first), (5, addr), (10, size), (1, 0), (0, 0)];
            strings_image(&spec, &entries, &s.bytes, filesz)
        };
        let check = |img: &[u8], want: &Error| {
            let elf = Elf::parse(img).unwrap();
            // The dynamic table itself is still readable; only the entries that need the string table fail.
            let d = elf.dynamic().unwrap().unwrap();
            assert_eq!(d.len(), 4);
            let all: Vec<_> = elf.needed(&d).collect();
            assert_eq!(all.len(), 2);
            assert_eq!(all[0].as_ref().unwrap_err(), want);
            assert_eq!(elf.dynamic_string(&d, 1).unwrap_err(), *want);
        };
        let nm = |addr, len| Error::NotMapped {
            what: "dynamic string table",
            addr,
            len,
        };

        // The table starts one byte below the segment, or in the gap before it.
        check(&build(VBASE - 1, n, 0x600), &nm(VBASE - 1, n));
        check(&build(0x5000, n, 0x600), &nm(0x5000, n));
        // The decoy segment holds the address but is not where the bytes are: the first match is used, which maps to
        // file offset 0 + (addr - 0x1000), and the table there is not ours. An address in only the decoy is mapped.
        let img = build(0x1000 + 0x10, 4, 0x600);
        let elf = Elf::parse(&img).unwrap();
        let d = elf.dynamic().unwrap().unwrap();
        assert_eq!(
            elf.dynamic_strtab(&d).unwrap(),
            &img[0x10..0x14],
            "the first load segment that holds the range is used"
        );

        // The end of the segment is the end of the file-backed range: the table may end exactly there, not one past.
        let end_ok = 0x600 - 0x200; // segment length minus the table's offset in it
        let img = build(STR_ADDR, end_ok, 0x600);
        assert!(
            Elf::parse(&img)
                .unwrap()
                .dynamic_strtab(&Elf::parse(&img).unwrap().dynamic().unwrap().unwrap())
                .is_ok()
        );
        check(
            &build(STR_ADDR, end_ok + 1, 0x600),
            &nm(STR_ADDR, end_ok + 1),
        );
        // filesz, not memsz: bytes only in memory are not in the file.
        let mut img = build(STR_ADDR, n, 0x200 + n - 1);
        // (build() sets memsz = filesz; widen memsz in the table to show it is not consulted)
        let ph_at = spec.header_len() + usize::from(spec.phentsize);
        spec.put(
            &mut img,
            ph_at + if spec.is32() { 20 } else { 40 },
            0x600,
            if spec.is32() { 4 } else { 8 },
        );
        check(&img, &nm(STR_ADDR, n));

        // A segment that is not PT_LOAD does not map anything, even if it covers the address.
        let entries = [(1, first), (5, STR_ADDR), (10, n), (1, 0), (0, 0)];
        let note = Ph {
            p_type: PT_NOTE,
            offset: DATA as u64,
            vaddr: VBASE,
            filesz: 0x600,
            memsz: 0x600,
            ..Ph::default()
        };
        let dynseg = Ph {
            p_type: PT_DYNAMIC,
            offset: DATA as u64,
            filesz: (entries.len() * esz(&spec)) as u64,
            ..Ph::default()
        };
        let mut img = spec.build(&[note, dynseg], &[], DATA + 0x800);
        put_dyns(&spec, &mut img, DATA, &entries);
        check(&img, &nm(STR_ADDR, n));
        // No program headers at all.
        check(
            &{
                let mut v = spec.build(
                    &[],
                    &[
                        Sh::default(),
                        Sh {
                            sh_type: SHT_DYNAMIC,
                            offset: DATA as u64,
                            size: (entries.len() * esz(&spec)) as u64,
                            ..Sh::default()
                        },
                    ],
                    DATA + 0x800,
                );
                put_dyns(&spec, &mut v, DATA, &entries);
                v
            },
            &nm(STR_ADDR, n),
        );

        // Overflow: addr + size wraps. No panic, no wrapped small range.
        let max = if spec.is32() { 0xffff_ffff } else { u64::MAX };
        check(&build(max, n, 0x600), &nm(max, n));
        check(&build(max - 2, 8, 0x600), &nm(max - 2, 8));
        let huge = if spec.is32() { 0xffff_ffff } else { u64::MAX };
        check(&build(STR_ADDR, huge, 0x600), &nm(STR_ADDR, huge));

        // The address is in a load segment but the file offset is outside the buffer (or wraps).
        let far = Ph {
            p_type: PT_LOAD,
            offset: if spec.is32() {
                0xffff_f000
            } else {
                0xffff_ffff_ffff_f000
            },
            vaddr: 0x7000_0000,
            filesz: 0x800,
            memsz: 0x800,
            ..Ph::default()
        };
        let dynseg = Ph {
            p_type: PT_DYNAMIC,
            offset: DATA as u64,
            filesz: (entries.len() * esz(&spec)) as u64,
            ..Ph::default()
        };
        let entries = [(1, first), (5, 0x7000_0100), (10, n), (1, 0), (0, 0)];
        let mut img = spec.build(&[far, dynseg], &[], DATA + 0x800);
        put_dyns(&spec, &mut img, DATA, &entries);
        let elf = Elf::parse(&img).unwrap();
        let d = elf.dynamic().unwrap().unwrap();
        assert!(matches!(
            elf.dynamic_strtab(&d),
            Err(Error::OutOfBounds { .. } | Error::NotMapped { .. })
        ));
        assert!(elf.needed(&d).all(|r| r.is_err()));
        assert_eq!(d.len(), 4);

        // No DT_STRTAB: a different error, the same scope.
        let img = strings_image(&spec, &[(1, 1), (10, n), (0, 0)], &s.bytes, 0x600);
        let elf = Elf::parse(&img).unwrap();
        let d = elf.dynamic().unwrap().unwrap();
        assert_eq!(
            elf.dynamic_strtab(&d),
            Err(Error::MissingTag { what: "DT_STRTAB" })
        );
    }
}

#[test]
fn offset_past_strsz_is_refused() {
    for spec in all_specs() {
        // Index: 0 NUL, 1 'a' 2 'b' 3 'c', 4 NUL, 5 'd' 6 'e' 7 'f', 8 NUL.
        let table = b"\0abc\0def\0";
        let build = |strsz: u64, needed: &[u64]| {
            let mut entries = vec![(5, STR_ADDR), (10, strsz)];
            entries.extend(needed.iter().map(|&o| (1, o)));
            entries.push((0, 0));
            strings_image(&spec, &entries, table, 0x600)
        };
        let get = |strsz: u64, offset: u64| {
            let img = build(strsz, &[]);
            let elf = Elf::parse(&img).unwrap();
            let d = elf.dynamic().unwrap().unwrap();
            elf.dynamic_string(&d, offset).map(<[u8]>::to_vec)
        };
        let bad = |index, size| Error::BadStringIndex { index, size };

        // DT_STRSZ 9 is the whole table: the last byte (a NUL) is index 8, index 9 is past it.
        assert_eq!(get(9, 5), Ok(b"def".to_vec()));
        assert_eq!(get(9, 8), Ok(Vec::new()));
        assert_eq!(get(9, 9), Err(bad(9, 9)));
        assert_eq!(get(9, 10), Err(bad(10, 9)));
        assert_eq!(get(9, u64::MAX), Err(bad(u64::MAX, 9)));
        // DT_STRSZ 7 cuts the table inside "def": the NUL that is in the file at index 8 is not in the table.
        assert_eq!(get(7, 1), Ok(b"abc".to_vec()));
        assert_eq!(get(7, 4), Ok(Vec::new()));
        assert_eq!(get(7, 5), Err(Error::Unterminated { what: "string" }));
        assert_eq!(get(7, 6), Err(Error::Unterminated { what: "string" }));
        assert_eq!(get(7, 7), Err(bad(7, 7)));
        // An empty table accepts only offset 0 (E17).
        assert_eq!(get(0, 0), Ok(Vec::new()));
        assert_eq!(get(0, 1), Err(bad(1, 0)));

        // The error is for the entry: the other DT_NEEDED entries still resolve.
        let img = build(7, &[1, 5, 4, 7]);
        let elf = Elf::parse(&img).unwrap();
        let d = elf.dynamic().unwrap().unwrap();
        let got: Vec<_> = elf.needed(&d).collect();
        assert_eq!(
            got,
            [
                Ok(b"abc".as_slice()),
                Err(Error::Unterminated { what: "string" }),
                Ok(b"".as_slice()),
                Err(bad(7, 7)),
            ]
        );
    }
}

// ---------------------------------------------------------------- dyn.flags

#[test]
fn flags_keep_unnamed_bits() {
    for spec in all_specs() {
        let value = |v: u64| {
            let img = section_image(&spec, &[(30, v), (0, 0)], None);
            Elf::parse(&img)
                .unwrap()
                .dynamic()
                .unwrap()
                .unwrap()
                .flags()
        };
        let names = |v: u64| -> Vec<&'static str> { value(v).unwrap().names().collect() };
        // E25 Figure 5-11: ORIGIN 0x1, SYMBOLIC 0x2, TEXTREL 0x4, BIND_NOW 0x8, STATIC_TLS 0x10.
        assert_eq!(
            (
                DF_ORIGIN,
                DF_SYMBOLIC,
                DF_TEXTREL,
                DF_BIND_NOW,
                DF_STATIC_TLS
            ),
            (1, 2, 4, 8, 0x10)
        );
        assert_eq!(names(0x1), ["ORIGIN"]);
        assert_eq!(names(0x2), ["SYMBOLIC"]);
        assert_eq!(names(0x4), ["TEXTREL"]);
        assert_eq!(names(0x8), ["BIND_NOW"]);
        assert_eq!(names(0x10), ["STATIC_TLS"]);
        assert_eq!(
            names(0x1f),
            ["ORIGIN", "SYMBOLIC", "TEXTREL", "BIND_NOW", "STATIC_TLS"]
        );
        assert_eq!(names(0), Vec::<&str>::new());
        assert_eq!(value(0x1f).unwrap().unnamed_bits(), 0);
        // Every bit is kept, named or not: 0x20 and 0x80 are not named by the gABI.
        let f = value(0xa5a5_a5a5).unwrap();
        assert_eq!(f.bits(), 0xa5a5_a5a5);
        assert_eq!(f.unnamed_bits(), 0xa5a5_a5a0);
        assert_eq!(f.names().collect::<Vec<_>>(), ["ORIGIN", "TEXTREL"]);
        assert!(f.has(DF_ORIGIN | DF_TEXTREL));
        assert!(!f.has(DF_ORIGIN | DF_SYMBOLIC));
        assert!(!f.has(DF_STATIC_TLS));
        let f = value(0xffff_ffe0).unwrap();
        assert_eq!(f.unnamed_bits(), 0xffff_ffe0);
        assert_eq!(f.names().count(), 0);
        // DT_FLAGS absent: None.
        let img = section_image(&spec, &[(1, 1), (0, 0)], None);
        assert!(
            Elf::parse(&img)
                .unwrap()
                .dynamic()
                .unwrap()
                .unwrap()
                .flags()
                .is_none()
        );
        // The first DT_FLAGS entry is the one used.
        let img = section_image(&spec, &[(30, 2), (30, 4), (0, 0)], None);
        let d = Elf::parse(&img).unwrap().dynamic().unwrap().unwrap();
        assert_eq!(d.flags().unwrap().bits(), 2);
    }
    // ELF64 keeps all 64 bits.
    for spec in [Spec::elf64(), Spec::elf64().msb()] {
        let img = section_image(&spec, &[(30, 0x8000_0000_0000_00a5), (0, 0)], None);
        let f = Elf::parse(&img)
            .unwrap()
            .dynamic()
            .unwrap()
            .unwrap()
            .flags()
            .unwrap();
        assert_eq!(f.bits(), 0x8000_0000_0000_00a5);
        assert_eq!(f.unnamed_bits(), 0x8000_0000_0000_00a0);
    }
}

#[test]
fn address_size_pairs_returned_unresolved() {
    for spec in all_specs() {
        // No program headers: nothing could be resolved, and the values come back exactly as the file has them.
        let entries = [
            (7, 0x1000),  // RELA
            (8, 0x30),    // RELASZ
            (9, 0x18),    // RELAENT
            (17, 0x2000), // REL
            (18, 0x40),   // RELSZ
            (19, 0x8),    // RELENT
            (23, 0x3000), // JMPREL
            (2, 0x60),    // PLTRELSZ
            (12, 0x4000), // INIT
            (13, 0x5000), // FINI
            (25, 0x6000), // INIT_ARRAY
            (27, 0x10),   // INIT_ARRAYSZ
            (26, 0x7000), // FINI_ARRAY
            (28, 0x20),   // FINI_ARRAYSZ
            (32, 0x8000), // PREINIT_ARRAY
            (33, 0x30),   // PREINIT_ARRAYSZ
            (0, 0),
        ];
        let img = section_image(&spec, &entries, None);
        let d = Elf::parse(&img).unwrap().dynamic().unwrap().unwrap();
        let pair = |addr, size, entsize| {
            Some(AddrSize {
                addr,
                size,
                entsize,
            })
        };
        assert_eq!(d.rela(), pair(0x1000, Some(0x30), Some(0x18)));
        assert_eq!(d.rel(), pair(0x2000, Some(0x40), Some(0x8)));
        assert_eq!(d.jmprel(), pair(0x3000, Some(0x60), None));
        assert_eq!(d.init(), Some(0x4000));
        assert_eq!(d.fini(), Some(0x5000));
        assert_eq!(d.init_array(), pair(0x6000, Some(0x10), None));
        assert_eq!(d.fini_array(), pair(0x7000, Some(0x20), None));
        assert_eq!(d.preinit_array(), pair(0x8000, Some(0x30), None));

        // Each pair needs its address tag; the size and entry size may be missing (and are then None, not guessed).
        let img = section_image(&spec, &[(8, 0x30), (9, 0x18), (27, 4), (0, 0)], None);
        let d = Elf::parse(&img).unwrap().dynamic().unwrap().unwrap();
        assert_eq!(
            (d.rela(), d.init_array(), d.init(), d.fini()),
            (None, None, None, None)
        );
        let img = section_image(&spec, &[(7, 0x1000), (25, 0x6000), (0, 0)], None);
        let d = Elf::parse(&img).unwrap().dynamic().unwrap().unwrap();
        assert_eq!(d.rela(), pair(0x1000, None, None));
        assert_eq!(d.init_array(), pair(0x6000, None, None));
        assert_eq!(d.jmprel(), None);
    }
}

// --------------------------------------------------------------- hash.sysv

/// Writes `words` as 4-byte words in the file's byte order at `at` (E26: the same for both classes).
fn put_words(spec: &Spec, v: &mut [u8], at: usize, words: &[u32]) {
    for (i, &w) in words.iter().enumerate() {
        spec.put(v, at + 4 * i, u64::from(w), 4);
    }
}

/// An image with a `SHT_HASH` section at [`DATA`] of `size` bytes (default: all the words) holding `words`.
fn hash_image(spec: &Spec, words: &[u32], size: Option<u64>) -> Vec<u8> {
    let hs = Sh {
        sh_type: SHT_HASH,
        offset: DATA as u64,
        size: size.unwrap_or(4 * words.len() as u64),
        entsize: 4,
        ..Sh::default()
    };
    let mut v = spec.build(&[], &[Sh::default(), hs], DATA + 0x800);
    put_words(spec, &mut v, DATA, words);
    v
}

fn hash_of<'a>(elf: &Elf<'a>) -> Result<SysvHash<'a>, Error> {
    let sh = elf.section_headers().unwrap().get(1).unwrap();
    elf.sysv_hash(&sh).map(|h| h.unwrap())
}

#[test]
fn sysv_hash_function_known_values() {
    // Hand evaluation of Figure 5-13 (E26): h = (h << 4) + c; g = h & 0xf0000000; if g { h ^= g >> 24 }; h &= !g.
    //
    // ""         : the loop does not run, h = 0.
    assert_eq!(elf_hash(b""), 0);
    // "a" (0x61) : h = (0 << 4) + 0x61 = 0x61; g = 0.
    assert_eq!(elf_hash(b"a"), 0x61);
    // "ab"       : h = (0x61 << 4) + 0x62 = 0x610 + 0x62 = 0x672; g = 0.
    assert_eq!(elf_hash(b"ab"), 0x672);
    // "abc"      : h = (0x672 << 4) + 0x63 = 0x6720 + 0x63 = 0x6783; g = 0.
    assert_eq!(elf_hash(b"abc"), 0x6783);
    // "abcdefg" (d 0x64, e 0x65, f 0x66, g 0x67), no fold until the seventh byte:
    //   d: 0x6783 << 4 = 0x67830, + 0x64 = 0x67894
    //   e: 0x67894 << 4 = 0x678940, + 0x65 = 0x6789a5
    //   f: 0x6789a5 << 4 = 0x6789a50, + 0x66 = 0x6789ab6
    //   g: 0x6789ab6 << 4 = 0x6789ab60, + 0x67 = 0x6789abc7; now g = h & 0xf0000000 = 0x60000000
    //      h ^= g >> 24: 0x60000000 >> 24 = 0x60; 0x6789abc7 ^ 0x60 = 0x6789aba7
    //      h &= !g: clears the top nibble: 0x0789aba7
    assert_eq!(elf_hash(b"abcdefg"), 0x0789_aba7);
    // "abcdefgh" (h 0x68): h = 0x0789aba7 << 4 = 0x789aba70, + 0x68 = 0x789abad8; g = 0x70000000
    //      h ^= 0x70: 0xd8 ^ 0x70 = 0xa8 -> 0x789abaa8; h &= !g -> 0x089abaa8
    assert_eq!(elf_hash(b"abcdefgh"), 0x089a_baa8);
    // The C loop stops at the first NUL.
    assert_eq!(elf_hash(b"ab\0c"), 0x672);
    assert_eq!(elf_hash(b"\0abc"), 0);
    // "z" (0x7a) is 0x7a; "zz": (0x7a << 4) + 0x7a = 0x7a0 + 0x7a = 0x81a.
    assert_eq!(elf_hash(b"z"), 0x7a);
    assert_eq!(elf_hash(b"zz"), 0x81a);
}

/// The table of the lookup tests: symbols 1 "a", 2 "ab", 3 "abc" (symbol 0 is `STN_UNDEF`), `nbucket` 3, `nchain` 4.
/// The hashes (above) mod 3: "a" 0x61 = 97 -> 1; "ab" 0x672 = 1650 -> 0; "abc" 0x6783 = 26499 -> 0. So bucket 0 holds
/// "abc" first and chains to "ab"; bucket 1 holds "a"; bucket 2 is empty.
const WORDS: [u32; 9] = [
    3, 4, // nbucket, nchain
    3, 1, 0, // bucket[0..3]
    0, 0, 0, 2, // chain[0..4]: chain[3] = 2, the rest end
];
const SYMS: [&str; 4] = ["", "a", "ab", "abc"];

#[test]
fn lookup_follows_the_chain() {
    for spec in all_specs() {
        let img = hash_image(&spec, &WORDS, None);
        let elf = Elf::parse(&img).unwrap();
        let h = hash_of(&elf).unwrap();
        assert_eq!((h.nbucket(), h.nchain()), (3, 4));
        assert_eq!(
            [h.bucket(0), h.bucket(1), h.bucket(2)],
            [Some(3), Some(1), Some(0)]
        );
        assert_eq!(h.bucket(3), None);
        assert_eq!(
            [h.chain(0), h.chain(1), h.chain(2), h.chain(3)],
            [Some(0), Some(0), Some(0), Some(2)]
        );
        assert_eq!(h.chain(4), None);

        let find = |name: &str| {
            let mut asked = Vec::new();
            let r = h.lookup(name.as_bytes(), |i| {
                asked.push(i);
                SYMS[i as usize] == name
            });
            (r, asked)
        };
        assert_eq!(find("abc"), (Some(3), vec![3]));
        assert_eq!(
            find("ab"),
            (Some(2), vec![3, 2]),
            "ab is found through the chain"
        );
        assert_eq!(find("a"), (Some(1), vec![1]));
        // Not present: the walk ends at STN_UNDEF after asking every symbol of the bucket's chain.
        assert_eq!(find("zz"), (None, vec![1]));
        assert_eq!(find(""), (None, vec![3, 2]));
        // An empty bucket (0x71 = 113, 113 % 3 = 2 -> bucket 2 = STN_UNDEF): nothing is asked.
        assert_eq!(find("q"), (None, vec![]));

        // A table of an ELF in the other layouts and sections: other types give None.
        let sec = elf.section_headers().unwrap().get(1).unwrap();
        let other = elfobjkit::SectionHeader {
            sh_type: SHT_PROGBITS,
            ..sec
        };
        assert!(elf.sysv_hash(&other).unwrap().is_none());
    }
}

#[test]
fn table_is_bounded_by_its_section() {
    for spec in all_specs() {
        // The header says 9 words; the section holds fewer. The bytes after the section are in the buffer but are not the table.
        let img = hash_image(&spec, &WORDS, Some(4 * 9 - 1));
        let elf = Elf::parse(&img).unwrap();
        assert_eq!(
            hash_of(&elf).unwrap_err(),
            Error::Truncated { need: 36, have: 35 }
        );
        let img = hash_image(&spec, &WORDS, Some(36));
        assert!(hash_of(&Elf::parse(&img).unwrap()).is_ok());
        // Under 8 bytes: no header.
        let img = hash_image(&spec, &WORDS, Some(7));
        assert!(matches!(
            hash_of(&Elf::parse(&img).unwrap()),
            Err(Error::Truncated { .. })
        ));
        let img = hash_image(&spec, &WORDS, Some(0));
        assert!(matches!(
            hash_of(&Elf::parse(&img).unwrap()),
            Err(Error::Truncated { .. })
        ));
        // Counts that are huge: an error, not an allocation or a wrapped size (nbucket + nchain would wrap in 32 bits).
        for (nb, nc) in [
            (u32::MAX, u32::MAX),
            (u32::MAX, 0),
            (0, u32::MAX),
            (0x4000_0000, 0x4000_0000),
        ] {
            let img = hash_image(&spec, &[nb, nc, 0, 0], None);
            let r = hash_of(&Elf::parse(&img).unwrap());
            let need = 8 + 4 * (u64::from(nb) + u64::from(nc));
            assert_eq!(r.unwrap_err(), Error::Truncated { need, have: 16 });
        }
        // A section past the buffer is the section's error.
        let sec = Sh {
            sh_type: SHT_HASH,
            offset: 0xffff_f000,
            size: 64,
            ..Sh::default()
        };
        let img = spec.build(&[], &[Sh::default(), sec], DATA);
        assert!(matches!(
            hash_of(&Elf::parse(&img).unwrap()),
            Err(Error::OutOfBounds { .. })
        ));
    }
}

#[test]
fn zero_nbucket_never_divides() {
    for spec in all_specs() {
        // nbucket 0, nchain 3: the chain words start right after the header.
        let img = hash_image(&spec, &[0, 3, 0, 1, 2], None);
        let elf = Elf::parse(&img).unwrap();
        let h = hash_of(&elf).unwrap();
        assert_eq!((h.nbucket(), h.nchain()), (0, 3));
        assert_eq!(h.bucket(0), None);
        assert_eq!(
            [h.chain(0), h.chain(1), h.chain(2), h.chain(3)],
            [Some(0), Some(1), Some(2), None]
        );
        for name in ["", "a", "abcdefgh", "zz"] {
            let mut asked = 0;
            let r = h.lookup(name.as_bytes(), |_| {
                asked += 1;
                true
            });
            assert_eq!((r, asked), (None, 0), "{name}");
        }
        // Both counts 0: an 8-byte table.
        let img = hash_image(&spec, &[0, 0], None);
        let h = hash_of(&Elf::parse(&img).unwrap()).unwrap();
        assert_eq!(h.lookup(b"x", |_| true), None);
        // nbucket 1 never needs a non-zero remainder; nbucket 0xffffffff is just a large divisor.
        let img = hash_image(&spec, &[1, 1, 0, 0], None);
        let h = hash_of(&Elf::parse(&img).unwrap()).unwrap();
        assert_eq!(h.lookup(b"abcdefgh", |_| true), None);
    }
}

#[test]
fn chain_loop_is_bounded_by_nchain() {
    for spec in all_specs() {
        // nbucket 1, nchain 4; bucket[0] = 2; chain: 2 -> 3 -> 2 -> 3 ... never reaches STN_UNDEF.
        let img = hash_image(&spec, &[1, 4, 2, 0, 0, 3, 2], None);
        let h = hash_of(&Elf::parse(&img).unwrap()).unwrap();
        let mut asked = Vec::new();
        assert_eq!(
            h.lookup(b"nothing", |i| {
                asked.push(i);
                false
            }),
            None
        );
        assert_eq!(asked, [2, 3, 2, 3], "at most nchain candidates, then stop");

        // A self-loop, nchain 2.
        let img = hash_image(&spec, &[1, 2, 1, 0, 1], None);
        let h = hash_of(&Elf::parse(&img).unwrap()).unwrap();
        let mut n = 0;
        assert_eq!(
            h.lookup(b"x", |_| {
                n += 1;
                false
            }),
            None
        );
        assert_eq!(n, 2);
        // A match on the last step is still found (nchain candidates are asked, not nchain - 1).
        let mut n = 0;
        assert_eq!(
            h.lookup(b"x", |_| {
                n += 1;
                n == 2
            }),
            Some(1)
        );

        // nchain 0: nothing may be asked even if the bucket points somewhere.
        let img = hash_image(&spec, &[1, 0, 1], None);
        let h = hash_of(&Elf::parse(&img).unwrap()).unwrap();
        assert_eq!(h.lookup(b"x", |_| true), None);

        // A bucket or chain value at or past nchain: that candidate is asked once, then the walk ends.
        let img = hash_image(&spec, &[1, 2, 9, 0, 0], None);
        let h = hash_of(&Elf::parse(&img).unwrap()).unwrap();
        let mut asked = Vec::new();
        assert_eq!(
            h.lookup(b"x", |i| {
                asked.push(i);
                false
            }),
            None
        );
        assert_eq!(asked, [9]);

        // Every chain entry 0xffffffff: still bounded.
        let img = hash_image(&spec, &[1, 3, u32::MAX, u32::MAX, u32::MAX, u32::MAX], None);
        let h = hash_of(&Elf::parse(&img).unwrap()).unwrap();
        let mut n = 0;
        assert_eq!(
            h.lookup(b"x", |_| {
                n += 1;
                false
            }),
            None
        );
        assert!(n <= 3);
    }
}

#[test]
fn hash_table_is_found_through_dt_hash() {
    for spec in all_specs() {
        // The table is in file bytes at DATA + 0x300 and mapped at VBASE + 0x300 by the load segment.
        let words = WORDS;
        let at = 0x300;
        let entries = [(4, VBASE + at as u64), (0, 0)];
        let mut img = strings_image(&spec, &entries, &[], 0x600);
        put_words(&spec, &mut img, DATA + at, &words);
        let elf = Elf::parse(&img).unwrap();
        let d = elf.dynamic().unwrap().unwrap();
        let h = elf.sysv_hash_from_dynamic(&d).unwrap().unwrap();
        assert_eq!((h.nbucket(), h.nchain()), (3, 4));
        assert_eq!(h.lookup(b"ab", |i| SYMS[i as usize] == "ab"), Some(2));

        // The segment ends inside the table: the table is not wholly mapped.
        let img2 = {
            let mut v = strings_image(&spec, &entries, &[], at as u64 + 35);
            put_words(&spec, &mut v, DATA + at, &words);
            v
        };
        let elf = Elf::parse(&img2).unwrap();
        let d = elf.dynamic().unwrap().unwrap();
        assert!(matches!(
            elf.sysv_hash_from_dynamic(&d),
            Err(Error::NotMapped { .. })
        ));
        // No DT_HASH: no table.
        let img3 = strings_image(&spec, &[(0, 0)], &[], 0x600);
        let elf = Elf::parse(&img3).unwrap();
        let d = elf.dynamic().unwrap().unwrap();
        assert_eq!(
            elf.sysv_hash_from_dynamic(&d).unwrap().map(|h| h.nbucket()),
            None
        );
        // An address in no segment.
        let mut img4 = strings_image(&spec, &[(4, 0x10), (0, 0)], &[], 0x600);
        put_words(&spec, &mut img4, DATA + at, &words);
        let elf = Elf::parse(&img4).unwrap();
        let d = elf.dynamic().unwrap().unwrap();
        assert!(elf.sysv_hash_from_dynamic(&d).is_err());
    }
}

#[test]
fn words_past_the_arrays_are_not_part_of_the_table() {
    for spec in all_specs() {
        // The section is longer than the table the header describes; the extra words must never be read as buckets or
        // chains (they are set to a value that would match).
        let mut words = WORDS.to_vec();
        words.extend([3, 3, 3]);
        let img = hash_image(&spec, &words, None);
        let elf = Elf::parse(&img).unwrap();
        let h = hash_of(&elf).unwrap();
        assert_eq!(h.bucket(3), None);
        assert_eq!(h.chain(4), None);
        assert_eq!(h.chain(5), None);
        assert_eq!(h.chain(3), Some(2));
        assert_eq!(h.lookup(b"zz", |i| SYMS[i as usize] == "zz"), None);
    }
}

#[test]
fn a_section_of_another_type_is_not_a_dynamic_array() {
    for spec in all_specs() {
        let img = section_image(&spec, &[(1, 1), (0, 0)], None);
        let elf = Elf::parse(&img).unwrap();
        let sh = elf.section_headers().unwrap().get(1).unwrap();
        assert!(elf.dynamic_from_section(&sh).unwrap().is_some());
        let other = elfobjkit::SectionHeader {
            sh_type: SHT_PROGBITS,
            ..sh
        };
        assert!(elf.dynamic_from_section(&other).unwrap().is_none());
        let img = segment_image(&spec, &[(1, 1), (0, 0)]);
        let elf = Elf::parse(&img).unwrap();
        let ph = elf.program_headers().unwrap().get(0).unwrap();
        assert!(elf.dynamic_from_segment(&ph).unwrap().is_some());
        let other = elfobjkit::ProgramHeader {
            p_type: PT_LOAD,
            ..ph
        };
        assert!(elf.dynamic_from_segment(&other).unwrap().is_none());
    }
}

#[test]
fn string_table_at_the_edges_of_a_segment_and_wide_offsets() {
    for spec in all_specs() {
        let mut s = Strings::new();
        let lib = s.add("libc.so.6");
        let n = strsz(&s);
        // One load segment that maps exactly the string table: its first byte is the segment's first address and the
        // table ends at the segment's last byte.
        let load = Ph {
            p_type: PT_LOAD,
            offset: STR_OFF as u64,
            vaddr: STR_ADDR,
            filesz: n,
            memsz: n,
            ..Ph::default()
        };
        let entries = [(1, lib), (5, STR_ADDR), (10, n), (0, 0)];
        let dynseg = Ph {
            p_type: PT_DYNAMIC,
            offset: DATA as u64,
            filesz: (entries.len() * esz(&spec)) as u64,
            ..Ph::default()
        };
        let mut img = spec.build(&[load, dynseg], &[], DATA + 0x800);
        put_dyns(&spec, &mut img, DATA, &entries);
        img[STR_OFF..STR_OFF + s.bytes.len()].copy_from_slice(&s.bytes);
        let elf = Elf::parse(&img).unwrap();
        let d = elf.dynamic().unwrap().unwrap();
        assert_eq!(elf.dynamic_strtab(&d).unwrap(), s.bytes.as_slice());
        assert_eq!(elf.needed(&d).next(), Some(Ok(b"libc.so.6".as_slice())));
        // The same table one byte earlier or one byte longer is not wholly inside the segment.
        for (addr, size) in [(STR_ADDR - 1, n), (STR_ADDR, n + 1), (STR_ADDR + 1, n)] {
            let entries = [(1, lib), (5, addr), (10, size), (0, 0)];
            put_dyns(&spec, &mut img, DATA, &entries);
            let elf = Elf::parse(&img).unwrap();
            let d = elf.dynamic().unwrap().unwrap();
            assert!(matches!(
                elf.dynamic_strtab(&d),
                Err(Error::NotMapped { .. })
            ));
        }
    }
    // An ELF64 offset above 32 bits is not folded onto a small one.
    for spec in [Spec::elf64(), Spec::elf64().msb()] {
        let mut s = Strings::new();
        let lib = s.add("libc.so.6");
        let entries = [(5, STR_ADDR), (10, strsz(&s)), (1, (1 << 32) | lib), (0, 0)];
        let img = strings_image(&spec, &entries, &s.bytes, 0x600);
        let elf = Elf::parse(&img).unwrap();
        let d = elf.dynamic().unwrap().unwrap();
        let wide = (1u64 << 32) | lib;
        assert_eq!(
            elf.needed(&d).next(),
            Some(Err(Error::BadStringIndex {
                index: wide,
                size: strsz(&s)
            }))
        );
    }
}

/// A broken section table with no `PT_DYNAMIC` is the table's error, not "no dynamic array"; with the segment it is
/// still the fallback.
#[test]
fn unreadable_section_table_without_a_segment_is_an_error() {
    for spec in all_specs() {
        let mut img = section_image(&spec, &[(0, 0)], None);
        // e_shoff far outside the buffer (E2: at 32 in ELF32, 40 in ELF64).
        let (at, n) = if spec.is32() { (32, 4) } else { (40, 8) };
        spec.put(&mut img, at, 0x7fff_0000, n);
        let elf = Elf::parse(&img).unwrap();
        let table_error = elf.section_headers().unwrap_err();
        assert_eq!(elf.dynamic().unwrap_err(), table_error);

        let mut img = segment_image(&spec, &[(1, 5), (0, 0)]);
        spec.put(&mut img, at, 0x7fff_0000, n);
        // e_shnum (E2: at 48 in ELF32, 60 in ELF64).
        spec.put(&mut img, if spec.is32() { 48 } else { 60 }, 2, 2);
        let elf = Elf::parse(&img).unwrap();
        assert!(elf.section_headers().is_err());
        assert_eq!(elf.dynamic().unwrap().unwrap().len(), 1);
    }
}

/// A `SHT_DYNAMIC` section above the entry cap is an error even when a shorter `PT_DYNAMIC` segment exists, and
/// `violations` says the array was not walked.
#[test]
fn section_above_the_cap_does_not_fall_back_to_the_segment() {
    for spec in all_specs() {
        let e = esz(&spec) as u64;
        let ph = Ph {
            p_type: PT_DYNAMIC,
            offset: DATA as u64,
            filesz: e,
            memsz: e,
            ..Ph::default()
        };
        let dynsec = Sh {
            sh_type: SHT_DYNAMIC,
            offset: DATA as u64,
            size: 3 * e,
            ..Sh::default()
        };
        let mut img = spec.build(&[ph], &[Sh::default(), dynsec], DATA + 0x100);
        put_dyns(&spec, &mut img, DATA, &[(1, 1), (1, 1), (1, 1)]);
        let elf = Elf::parse_with(&img, &with_limit(2)).unwrap();
        assert_eq!(
            elf.dynamic().unwrap_err(),
            Error::TooMany {
                what: "dynamic entries",
                count: 3,
                cap: 2
            }
        );
        assert_eq!(
            elf.dynamic_violations(),
            vec![Violation::DynamicAboveCap { cap: 2 }]
        );
        assert!(
            elf.violations()
                .contains(&Violation::DynamicAboveCap { cap: 2 })
        );
    }
}
