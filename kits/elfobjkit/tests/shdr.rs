//! Tests for the `shdr.*` rows of `ROADMAP.md` (section headers, section bytes, names, links, overlap, compression
//! headers and groups). Images are hand-built from `docs/sources.md` E2 and E9 to E15 with the offsets written out in
//! `tests/common/mod.rs`; none is from a real file.

#[allow(dead_code)]
mod common;

use common::{DATA, Sh, Spec, all_specs};
use elfobjkit::shdr::{
    SHF_ALLOC, SHF_COMPRESSED, SHF_GROUP, SHF_INFO_LINK, SHF_LINK_ORDER, SHF_MASKOS, SHF_MASKPROC,
    SHT_DYNAMIC, SHT_GROUP, SHT_NOBITS, SHT_NULL, SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_STRTAB,
    SHT_SYMTAB, SHT_SYMTAB_SHNDX,
};
use elfobjkit::{Elf, Error, SectionHeader, SectionTypeClass, Violation};

fn sh_of(h: &Sh) -> SectionHeader {
    SectionHeader {
        name: h.name,
        sh_type: h.sh_type,
        flags: h.flags,
        addr: h.addr,
        offset: h.offset,
        size: h.size,
        link: h.link,
        info: h.info,
        addralign: h.addralign,
        entsize: h.entsize,
    }
}

fn null() -> Sh {
    Sh::default()
}

fn plain(offset: usize, size: u64) -> Sh {
    Sh {
        sh_type: SHT_PROGBITS,
        offset: offset as u64,
        size,
        ..Sh::default()
    }
}

/// The M2 violations only: the fixtures here have symbol, relocation and string sections that are not shaped for the
/// M3 checks (zero `sh_entsize`), which have their own rows and tests.
fn m2_only(v: Vec<Violation>) -> Vec<Violation> {
    v.into_iter()
        .filter(|x| {
            let n = format!("{x:?}");
            !["Symbol", "Relocation", "StringTable", "Shndx", "Dynamic"]
                .iter()
                .any(|p| n.starts_with(p))
        })
        .collect()
}

fn violations(spec: &Spec, shs: &[Sh]) -> Vec<Violation> {
    let img = spec.build(&[], shs, DATA + 0x200);
    m2_only(Elf::parse(&img).unwrap().violations())
}

#[test]
fn elf32_shdr_fields() {
    for spec in [Spec::elf32(), Spec::elf32().msb()] {
        let a = Sh {
            name: 0x0102_0304,
            sh_type: 0x7000_0001,
            flags: 0xa1b2_c3d4,
            addr: 0x1111_1111,
            offset: 0x2222_2222,
            size: 0x3333_3333,
            link: 0x4444_4444,
            info: 0x5555_5555,
            addralign: 0x6666_6666,
            entsize: 0x7777_7777,
        };
        let img = spec.build(&[], &[null(), a], DATA);
        let elf = Elf::parse(&img).unwrap();
        let shs = elf.section_headers().unwrap();
        assert_eq!(shs.len(), 2);
        assert_eq!(shs.get(1), Some(sh_of(&a)));
        assert_eq!(shs.get(2), None);
        assert_eq!(shs.iter().count(), 2);
    }
}

#[test]
fn elf64_shdr_fields() {
    for spec in [Spec::elf64(), Spec::elf64().msb()] {
        let a = Sh {
            name: 0x0102_0304,
            sh_type: 0x7000_0001,
            flags: 0xa1b2_c3d4_e5f6_0718,
            addr: 0x1111_1111_1111_1112,
            offset: 0x2222_2222_2222_2223,
            size: 0x3333_3333_3333_3334,
            link: 0x4444_4444,
            info: 0x5555_5555,
            addralign: 0x6666_6666_6666_6667,
            entsize: 0x7777_7777_7777_7778,
        };
        let img = spec.build(&[], &[null(), a], DATA);
        let elf = Elf::parse(&img).unwrap();
        let shs = elf.section_headers().unwrap();
        assert_eq!(shs.get(1), Some(sh_of(&a)));
        assert_eq!(shs.get(0), Some(sh_of(&null())));
    }
}

#[test]
fn index0_is_the_null_section() {
    for spec in all_specs() {
        let img = spec.build(&[], &[null(), plain(DATA, 4)], DATA + 4);
        let elf = Elf::parse(&img).unwrap();
        let shs = elf.section_headers().unwrap();
        let z = shs.get(0).unwrap();
        assert_eq!(z, sh_of(&null()));
        assert_eq!(z.type_name(), Some("NULL"));
        assert!(z.has_no_file_bytes());
        assert_eq!(elf.section_bytes(&z).unwrap(), b"");
        assert_eq!(elf.violations(), Vec::new());
    }
}

#[test]
fn index0_with_nonzero_type_is_a_violation() {
    let spec = Spec::elf64();
    let bad_type = Sh {
        sh_type: SHT_PROGBITS,
        ..null()
    };
    assert_eq!(
        violations(&spec, &[bad_type]),
        vec![Violation::Index0NotNull]
    );
    let bad_info = Sh { info: 5, ..null() };
    assert_eq!(
        violations(&spec, &[bad_info]),
        vec![Violation::Index0NotNull]
    );
    // `sh_size` and `sh_link` are the escapes of E6 and are not a violation by themselves.
    let escapes = Sh {
        size: 3,
        link: 1,
        ..null()
    };
    assert_eq!(violations(&spec, &[escapes]), Vec::new());
    // Only entry 0 is checked.
    assert_eq!(
        violations(
            &spec,
            &[
                null(),
                Sh {
                    sh_type: SHT_NULL,
                    info: 9,
                    ..null()
                }
            ]
        ),
        Vec::new()
    );
}

#[test]
fn types_named_and_12_13_left_raw() {
    let names = [
        (0, "NULL"),
        (1, "PROGBITS"),
        (2, "SYMTAB"),
        (3, "STRTAB"),
        (4, "RELA"),
        (5, "HASH"),
        (6, "DYNAMIC"),
        (7, "NOTE"),
        (8, "NOBITS"),
        (9, "REL"),
        (10, "SHLIB"),
        (11, "DYNSYM"),
        (14, "INIT_ARRAY"),
        (15, "FINI_ARRAY"),
        (16, "PREINIT_ARRAY"),
        (17, "GROUP"),
        (18, "SYMTAB_SHNDX"),
    ];
    for (t, n) in names {
        let h = sh_of(&Sh {
            sh_type: t,
            ..null()
        });
        assert_eq!(h.type_name(), Some(n));
        assert_eq!(h.type_class(), SectionTypeClass::Standard);
    }
    for t in [12u32, 13, 19] {
        let h = sh_of(&Sh {
            sh_type: t,
            ..null()
        });
        assert_eq!(h.type_name(), None, "type {t}");
        assert_eq!(h.type_class(), SectionTypeClass::Reserved);
        assert_eq!(h.sh_type, t);
    }
}

#[test]
fn flags_keep_unnamed_bits() {
    for spec in [Spec::elf32(), Spec::elf64()] {
        let flags: u64 = if spec.is32() { 0xffff_ffff } else { u64::MAX };
        let img = spec.build(
            &[],
            &[
                null(),
                Sh {
                    flags,
                    ..plain(DATA, 0)
                },
            ],
            DATA,
        );
        let elf = Elf::parse(&img).unwrap();
        let h = elf.section_headers().unwrap().get(1).unwrap();
        assert_eq!(h.flags, flags);
        assert!(h.has_flags(SHF_ALLOC | SHF_COMPRESSED | SHF_GROUP));
        // 0xfff covers all named bits but 0x8 (unnamed) and 0x1000 up; so do the masks.
        assert_eq!(h.os_flag_bits(), SHF_MASKOS);
        assert_eq!(h.proc_flag_bits(), SHF_MASKPROC);
        assert_eq!(h.unnamed_flag_bits() & 0x8, 0x8);
        assert_eq!(h.unnamed_flag_bits() & 0x1, 0);
        assert_eq!(h.unnamed_flag_bits() & 0x1000, 0x1000);
    }
    // One unnamed bit, alone, is kept and reported as unnamed.
    let h = sh_of(&Sh {
        flags: 0x8,
        ..null()
    });
    assert_eq!(h.unnamed_flag_bits(), 0x8);
    assert_eq!(h.flags, 0x8);
    let h = sh_of(&Sh {
        flags: 0x3,
        ..null()
    });
    assert_eq!(h.unnamed_flag_bits(), 0);
}

#[test]
fn ranges_are_classified() {
    let cases = [
        (0x5fff_ffff, SectionTypeClass::Reserved),
        (0x6000_0000, SectionTypeClass::OsSpecific),
        (0x6fff_ffff, SectionTypeClass::OsSpecific),
        (0x7000_0000, SectionTypeClass::ProcessorSpecific),
        (0x7fff_ffff, SectionTypeClass::ProcessorSpecific),
        (0x8000_0000, SectionTypeClass::User),
        (0xffff_ffff, SectionTypeClass::User),
    ];
    for (t, c) in cases {
        let h = sh_of(&Sh {
            sh_type: t,
            ..null()
        });
        assert_eq!(h.type_class(), c, "type {t:#x}");
        assert_eq!(h.type_name(), None);
    }
}

#[test]
fn section_bytes_within_the_buffer() {
    for spec in all_specs() {
        let shs = [
            null(),
            plain(DATA, 5),
            plain(DATA + 5, 0),
            plain(DATA + 5, 3),
        ];
        let mut img = spec.build(&[], &shs, DATA + 8);
        img[DATA..DATA + 8].copy_from_slice(b"abcdefgh");
        let elf = Elf::parse(&img).unwrap();
        let t = elf.section_headers().unwrap();
        assert_eq!(elf.section_bytes(&t.get(1).unwrap()).unwrap(), b"abcde");
        assert_eq!(elf.section_bytes(&t.get(2).unwrap()).unwrap(), b"");
        assert_eq!(elf.section_bytes(&t.get(3).unwrap()).unwrap(), b"fgh");
    }
}

#[test]
fn nobits_has_no_bytes_and_unchecked_offset() {
    for spec in [Spec::elf32(), Spec::elf64()] {
        let huge = if spec.is32() {
            0xffff_fff0
        } else {
            0xffff_ffff_ffff_0000
        };
        let bss = Sh {
            sh_type: SHT_NOBITS,
            offset: huge,
            size: huge,
            ..null()
        };
        let inactive = Sh {
            sh_type: SHT_NULL,
            offset: huge,
            size: huge,
            ..null()
        };
        let img = spec.build(&[], &[null(), bss, inactive], DATA);
        let elf = Elf::parse(&img).unwrap();
        let t = elf.section_headers().unwrap();
        assert_eq!(elf.section_bytes(&t.get(1).unwrap()).unwrap(), b"");
        assert_eq!(elf.section_bytes(&t.get(2).unwrap()).unwrap(), b"");
        // NOBITS is not part of the overlap check either.
        assert_eq!(elf.violations(), Vec::new());
    }
}

#[test]
fn section_past_the_buffer_is_refused_on_access() {
    for spec in all_specs() {
        let total = DATA + 16;
        let shs = [
            null(),
            plain(DATA, 16),
            plain(DATA, 17),
            plain(total - 2, 4),
            plain(usize::MAX, 8),
        ];
        let img = spec.build(&[], &shs, total);
        let elf = Elf::parse(&img).unwrap();
        let t = elf.section_headers().unwrap();
        assert_eq!(elf.section_bytes(&t.get(1).unwrap()).unwrap().len(), 16);
        for i in 2..4 {
            assert!(matches!(
                elf.section_bytes(&t.get(i).unwrap()),
                Err(Error::OutOfBounds {
                    what: "section",
                    ..
                })
            ));
        }
        // Reading the failing sections did not take the good one with it.
        assert_eq!(elf.section_bytes(&t.get(1).unwrap()).unwrap().len(), 16);
        let h = Sh {
            offset: u64::MAX - 1,
            ..plain(0, 4)
        };
        let wrap = spec.build(&[], &[null(), h], total);
        let e = Elf::parse(&wrap).unwrap();
        let sh = e.section_headers().unwrap().get(1).unwrap();
        assert!(matches!(
            e.section_bytes(&sh),
            Err(Error::OutOfBounds { .. })
        ));
    }
}

/// Builds an image with a section-name table at [`DATA`] holding `table` and sections `[null, strtab, others...]`.
fn with_names(spec: &Spec, table: &[u8], others: &[Sh]) -> Vec<u8> {
    let mut spec = spec.clone();
    spec.shstrndx = 1;
    let strtab = Sh {
        sh_type: SHT_STRTAB,
        ..plain(DATA, table.len() as u64)
    };
    let mut shs = vec![null(), strtab];
    shs.extend_from_slice(others);
    let mut img = spec.build(&[], &shs, DATA + table.len());
    img[DATA..DATA + table.len()].copy_from_slice(table);
    img
}

#[test]
fn names_come_from_shstrtab() {
    for spec in all_specs() {
        let table = b"\0.shstrtab\0.text\0.data\0";
        let text = Sh {
            name: 11,
            ..plain(DATA, 0)
        };
        let data = Sh {
            name: 17,
            ..plain(DATA, 0)
        };
        let tail = Sh {
            name: 14,
            ..plain(DATA, 0)
        }; // index 14 is inside ".text"
        let img = with_names(&spec, table, &[text, data, tail]);
        let elf = Elf::parse(&img).unwrap();
        let t = elf.section_headers().unwrap();
        // The name table's own header has sh_name 0 here: the empty name.
        assert_eq!(
            elf.section_name(&t.get(1).unwrap()).unwrap(),
            Some(&b""[..])
        );
        assert_eq!(
            elf.section_name(&t.get(2).unwrap()).unwrap(),
            Some(&b".text"[..])
        );
        assert_eq!(
            elf.section_name(&t.get(3).unwrap()).unwrap(),
            Some(&b".data"[..])
        );
        // An index into the middle of a string reads the rest of it.
        assert_eq!(
            elf.section_name(&t.get(4).unwrap()).unwrap(),
            Some(&b"xt"[..])
        );
    }
}

#[test]
fn zero_name_is_empty() {
    for spec in all_specs() {
        let img = with_names(&spec, b"\0.x\0", &[plain(DATA, 0)]);
        let elf = Elf::parse(&img).unwrap();
        let t = elf.section_headers().unwrap();
        for i in 0..t.len() {
            assert_eq!(
                elf.section_name(&t.get(i).unwrap()).unwrap(),
                Some(&b""[..]),
                "section {i}"
            );
        }
        // An empty name table (size 0) is permitted; only index 0 is valid in it (E17).
        let img = with_names(
            &spec,
            b"",
            &[
                plain(DATA, 0),
                Sh {
                    name: 1,
                    ..plain(DATA, 0)
                },
            ],
        );
        let elf = Elf::parse(&img).unwrap();
        let t = elf.section_headers().unwrap();
        assert_eq!(
            elf.section_name(&t.get(2).unwrap()).unwrap(),
            Some(&b""[..])
        );
        assert_eq!(
            elf.section_name(&t.get(3).unwrap()),
            Err(Error::BadStringIndex { index: 1, size: 0 })
        );
        // No name table at all: no names, not an error.
        let mut s = spec.clone();
        s.shstrndx = 0;
        let img = s.build(&[], &[null(), plain(DATA, 0)], DATA);
        let elf = Elf::parse(&img).unwrap();
        assert_eq!(
            elf.section_name(&elf.section_headers().unwrap().get(1).unwrap()),
            Ok(None)
        );
    }
}

#[test]
fn duplicate_names_are_allowed() {
    for spec in all_specs() {
        let a = Sh {
            name: 1,
            ..plain(DATA, 0)
        };
        let b = Sh {
            name: 1,
            sh_type: SHT_NOBITS,
            ..plain(DATA, 0)
        };
        let img = with_names(&spec, b"\0.dup\0", &[a, b]);
        let elf = Elf::parse(&img).unwrap();
        let t = elf.section_headers().unwrap();
        assert_eq!(
            elf.section_name(&t.get(2).unwrap()).unwrap(),
            Some(&b".dup"[..])
        );
        assert_eq!(
            elf.section_name(&t.get(3).unwrap()).unwrap(),
            Some(&b".dup"[..])
        );
        assert_eq!(elf.violations(), Vec::new());
    }
}

#[test]
fn bad_name_indexes_are_errors_not_reads() {
    let spec = Spec::elf64();
    let table = b"\0.a\0";
    // sh_name at the table size, far past it, and a table with no terminating NUL.
    let past = Sh {
        name: 4,
        ..plain(DATA, 0)
    };
    let far = Sh {
        name: u32::MAX,
        ..plain(DATA, 0)
    };
    let img = with_names(&spec, table, &[past, far]);
    let elf = Elf::parse(&img).unwrap();
    let t = elf.section_headers().unwrap();
    assert_eq!(
        elf.section_name(&t.get(2).unwrap()),
        Err(Error::BadStringIndex { index: 4, size: 4 })
    );
    assert_eq!(
        elf.section_name(&t.get(3).unwrap()),
        Err(Error::BadStringIndex {
            index: u64::from(u32::MAX),
            size: 4
        })
    );
    let img = with_names(
        &spec,
        b"\0abc",
        &[Sh {
            name: 1,
            ..plain(DATA, 0)
        }],
    );
    let elf = Elf::parse(&img).unwrap();
    let t = elf.section_headers().unwrap();
    assert_eq!(
        elf.section_name(&t.get(2).unwrap()),
        Err(Error::Unterminated { what: "string" })
    );
}

#[test]
fn link_interpreted_per_type() {
    for spec in all_specs() {
        let shs = [
            null(),
            Sh {
                sh_type: SHT_SYMTAB,
                link: 2,
                info: 1,
                ..plain(DATA, 0)
            },
            Sh {
                sh_type: SHT_STRTAB,
                ..plain(DATA, 0)
            },
            Sh {
                sh_type: SHT_RELA,
                link: 1,
                info: 4,
                ..plain(DATA, 0)
            },
            Sh {
                sh_type: SHT_PROGBITS,
                link: 2,
                info: 2,
                ..plain(DATA, 0)
            },
            Sh {
                sh_type: SHT_PROGBITS,
                flags: SHF_INFO_LINK,
                info: 3,
                ..plain(DATA, 0)
            },
            Sh {
                sh_type: SHT_DYNAMIC,
                link: 2,
                ..plain(DATA, 0)
            },
            Sh {
                sh_type: SHT_SYMTAB_SHNDX,
                link: 1,
                ..plain(DATA, 0)
            },
            Sh {
                sh_type: SHT_REL,
                link: 0,
                info: 0,
                ..plain(DATA, 0)
            },
        ];
        let img = spec.build(&[], &shs, DATA);
        let elf = Elf::parse(&img).unwrap();
        let t = elf.section_headers().unwrap();
        let get = |i| t.get(i).unwrap();
        // SYMTAB: link is its string table, info is a symbol index and not a section.
        assert_eq!(elf.linked_section(&get(1)), Some(2));
        assert_eq!(elf.info_section(&get(1)), None);
        // RELA: link is the symbol table, info the section it applies to.
        assert_eq!(elf.linked_section(&get(3)), Some(1));
        assert_eq!(elf.info_section(&get(3)), Some(4));
        // PROGBITS: neither is a section index, unless SHF_INFO_LINK says info is.
        assert_eq!(elf.linked_section(&get(4)), None);
        assert_eq!(elf.info_section(&get(4)), None);
        assert_eq!(elf.info_section(&get(5)), Some(3));
        assert_eq!(elf.linked_section(&get(6)), Some(2));
        assert_eq!(elf.linked_section(&get(7)), Some(1));
        // SHN_UNDEF (0) means no linked section.
        assert_eq!(elf.linked_section(&get(8)), None);
        assert_eq!(elf.info_section(&get(8)), None);
        assert_eq!(m2_only(elf.violations()), Vec::new());
    }
}

#[test]
fn link_out_of_range_is_a_violation_and_absent() {
    for spec in all_specs() {
        let shs = [
            null(),
            Sh {
                sh_type: SHT_SYMTAB,
                link: 6,
                ..plain(DATA, 0)
            },
            Sh {
                sh_type: SHT_REL,
                link: 1,
                info: 77,
                ..plain(DATA, 0)
            },
            Sh {
                sh_type: SHT_PROGBITS,
                link: 0xffff_0000,
                info: 99,
                ..plain(DATA, 0)
            },
            Sh {
                sh_type: SHT_DYNAMIC,
                link: 0xff00,
                ..plain(DATA, 0)
            },
            Sh {
                sh_type: SHT_PROGBITS,
                flags: SHF_INFO_LINK,
                info: 6,
                ..plain(DATA, 0)
            },
        ];
        let img = spec.build(&[], &shs, DATA);
        let elf = Elf::parse(&img).unwrap();
        let t = elf.section_headers().unwrap();
        assert_eq!(elf.linked_section(&t.get(1).unwrap()), None);
        assert_eq!(elf.info_section(&t.get(2).unwrap()), None);
        assert_eq!(elf.linked_section(&t.get(2).unwrap()), Some(1));
        assert_eq!(
            m2_only(elf.violations()),
            vec![
                Violation::LinkOutOfRange {
                    section: 1,
                    link: 6
                },
                Violation::InfoOutOfRange {
                    section: 2,
                    info: 77
                },
                Violation::LinkOutOfRange {
                    section: 4,
                    link: 0xff00
                },
                Violation::InfoOutOfRange {
                    section: 5,
                    info: 6
                },
            ]
        );
    }
}

#[test]
fn overlap_is_reported_not_refused() {
    let spec = Spec::elf64();
    // Two sections whose bytes overlap; both stay readable.
    let shs = [null(), plain(DATA, 0x10), plain(DATA + 8, 0x10)];
    let img = spec.build(&[], &shs, DATA + 0x20);
    let elf = Elf::parse(&img).unwrap();
    assert_eq!(
        elf.violations(),
        vec![Violation::SectionOverlap { a: 1, b: 2 }]
    );
    let t = elf.section_headers().unwrap();
    assert_eq!(elf.section_bytes(&t.get(1).unwrap()).unwrap().len(), 16);
    assert_eq!(elf.section_bytes(&t.get(2).unwrap()).unwrap().len(), 16);
    // One long section holds two later ones: both overlaps name the long one.
    let shs = [
        null(),
        plain(DATA, 0x100),
        plain(DATA + 0x10, 0x10),
        plain(DATA + 0x30, 0x10),
    ];
    assert_eq!(
        violations(&spec, &shs),
        vec![
            Violation::SectionOverlap { a: 1, b: 2 },
            Violation::SectionOverlap { a: 1, b: 3 }
        ]
    );
    // Declared out of order, still found, and a section that reaches further takes over.
    let shs = [
        null(),
        plain(DATA + 0x10, 0x40),
        plain(DATA, 0x20),
        plain(DATA + 0x40, 0x10),
    ];
    assert_eq!(
        violations(&spec, &shs),
        vec![
            Violation::SectionOverlap { a: 2, b: 1 },
            Violation::SectionOverlap { a: 1, b: 3 }
        ]
    );
    // A section over the ELF header and one over the section header table itself.
    let shs = [
        null(),
        plain(0, 8),
        Sh {
            offset: 64,
            size: 8,
            ..plain(0, 0)
        },
    ];
    assert_eq!(
        violations(&spec, &shs),
        vec![
            Violation::SectionOverlapsHeader {
                section: 1,
                what: "ELF header"
            },
            Violation::SectionOverlapsHeader {
                section: 2,
                what: "section header table"
            },
        ]
    );
}

#[test]
fn gaps_are_allowed() {
    for spec in all_specs() {
        // Out of order, with gaps, adjacent (end == start) and empty sections at a shared offset: none overlap.
        let shs = [
            null(),
            plain(DATA + 0x40, 0x10),
            plain(DATA, 0x10),
            plain(DATA + 0x10, 0x10),
            plain(DATA + 0x10, 0),
            plain(DATA + 0x10, 0),
            Sh {
                sh_type: SHT_NOBITS,
                ..plain(DATA, 0x1000)
            },
        ];
        assert_eq!(violations(&spec, &shs), Vec::new());
    }
}

/// An ELF header class's compression header, then `payload`, as the bytes of a `SHF_COMPRESSED` section (E14).
fn compressed(spec: &Spec, ch_type: u32, size: u64, align: u64, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    let mut put = |n: usize, val: u64| {
        let mut b = vec![0u8; n];
        spec.put(&mut b, 0, val, n);
        v.extend_from_slice(&b);
    };
    if spec.is32() {
        put(4, u64::from(ch_type));
        put(4, size);
        put(4, align);
    } else {
        put(4, u64::from(ch_type));
        put(4, 0);
        put(8, size);
        put(8, align);
    }
    v.extend_from_slice(payload);
    v
}

#[test]
fn compressed_section_header_parsed_raw_bytes_kept() {
    for spec in all_specs() {
        let body = compressed(&spec, 1, 0x1234, 8, b"zdata");
        let hdr = if spec.is32() { 12 } else { 24 };
        assert_eq!(body.len(), hdr + 5);
        let c = Sh {
            flags: SHF_COMPRESSED,
            ..plain(DATA, body.len() as u64)
        };
        let plain_sec = plain(DATA, 2);
        let mut img = spec.build(&[], &[null(), c, plain_sec], DATA + body.len());
        img[DATA..DATA + body.len()].copy_from_slice(&body);
        let elf = Elf::parse(&img).unwrap();
        let t = elf.section_headers().unwrap();
        let got = elf.compression(&t.get(1).unwrap()).unwrap().unwrap();
        assert_eq!((got.ch_type, got.size, got.addralign), (1, 0x1234, 8));
        assert_eq!(got.type_name(), Some("ZLIB"));
        assert_eq!(got.data, b"zdata");
        // The raw section bytes are still the whole compressed section, header included.
        assert_eq!(elf.section_bytes(&t.get(1).unwrap()).unwrap(), &body[..]);
        // A section without the flag, and a NOBITS one with it, have no compression header.
        assert_eq!(elf.compression(&t.get(2).unwrap()), Ok(None));
        let nb = Sh {
            sh_type: SHT_NOBITS,
            flags: SHF_COMPRESSED,
            ..plain(DATA, 4)
        };
        let img = spec.build(&[], &[null(), nb], DATA);
        let e = Elf::parse(&img).unwrap();
        assert_eq!(
            e.compression(&e.section_headers().unwrap().get(1).unwrap()),
            Ok(None)
        );
        // An unknown algorithm is kept raw.
        let body = compressed(&spec, 0x6000_0001, 1, 1, b"");
        let c = Sh {
            flags: SHF_COMPRESSED,
            ..plain(DATA, body.len() as u64)
        };
        let mut img = spec.build(&[], &[null(), c], DATA + body.len());
        img[DATA..DATA + body.len()].copy_from_slice(&body);
        let e = Elf::parse(&img).unwrap();
        let got = e
            .compression(&e.section_headers().unwrap().get(1).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(
            (got.ch_type, got.type_name(), got.data),
            (0x6000_0001, None, &b""[..])
        );
    }
}

#[test]
fn short_compressed_section_is_refused() {
    for spec in all_specs() {
        let hdr: u64 = if spec.is32() { 12 } else { 24 };
        for size in [0, 1, hdr - 1] {
            let c = Sh {
                flags: SHF_COMPRESSED,
                ..plain(DATA, size)
            };
            let img = spec.build(&[], &[null(), c], DATA + 32);
            let e = Elf::parse(&img).unwrap();
            let r = e.compression(&e.section_headers().unwrap().get(1).unwrap());
            assert!(
                matches!(r, Err(Error::Truncated { .. })),
                "size {size}: {r:?}"
            );
        }
        // Exactly the header is an empty payload, not an error.
        let c = Sh {
            flags: SHF_COMPRESSED,
            ..plain(DATA, hdr)
        };
        let img = spec.build(&[], &[null(), c], DATA + 32);
        let e = Elf::parse(&img).unwrap();
        let got = e
            .compression(&e.section_headers().unwrap().get(1).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(got.data, b"");
        // A section past the buffer is an out-of-bounds error.
        let c = Sh {
            flags: SHF_COMPRESSED,
            ..plain(DATA + 8, 100)
        };
        let img = spec.build(&[], &[null(), c], DATA + 32);
        let e = Elf::parse(&img).unwrap();
        let r = e.compression(&e.section_headers().unwrap().get(1).unwrap());
        assert!(matches!(r, Err(Error::OutOfBounds { .. })));
    }
}

#[test]
fn ch_size_is_never_used_to_allocate() {
    // A claimed uncompressed size of 2^64 - 1 (or 4 GiB - 1 in ELF32) is a number to hand out, not a size to honour.
    for spec in [Spec::elf32(), Spec::elf64()] {
        let claim = if spec.is32() { 0xffff_ffff } else { u64::MAX };
        let body = compressed(&spec, 1, claim, 1 << 20, b"abc");
        let c = Sh {
            flags: SHF_COMPRESSED,
            ..plain(DATA, body.len() as u64)
        };
        let mut img = spec.build(&[], &[null(), c], DATA + body.len());
        img[DATA..DATA + body.len()].copy_from_slice(&body);
        let e = Elf::parse(&img).unwrap();
        let got = e
            .compression(&e.section_headers().unwrap().get(1).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(got.size, claim);
        assert_eq!(got.data, b"abc");
    }
}

fn group_bytes(spec: &Spec, words: &[u32]) -> Vec<u8> {
    let mut v = vec![0u8; words.len() * 4];
    for (i, w) in words.iter().enumerate() {
        spec.put(&mut v, i * 4, u64::from(*w), 4);
    }
    v
}

#[test]
fn group_flag_word_and_members() {
    for spec in all_specs() {
        let body = group_bytes(&spec, &[1, 2, 3, 0x0102_0304]);
        let g = Sh {
            sh_type: SHT_GROUP,
            link: 1,
            info: 0,
            ..plain(DATA, body.len() as u64)
        };
        let other = plain(DATA, 4);
        let mut img = spec.build(&[], &[null(), g, other], DATA + body.len());
        img[DATA..DATA + body.len()].copy_from_slice(&body);
        let elf = Elf::parse(&img).unwrap();
        let t = elf.section_headers().unwrap();
        let grp = elf.group(&t.get(1).unwrap()).unwrap().unwrap();
        assert_eq!(grp.flags, 1);
        assert!(grp.is_comdat());
        assert_eq!(grp.len(), 3);
        assert_eq!(grp.iter().collect::<Vec<_>>(), vec![2, 3, 0x0102_0304]);
        assert_eq!(grp.member(3), None);
        // Not a group section: no group.
        assert!(elf.group(&t.get(2).unwrap()).unwrap().is_none());
        // Mask bits are kept and are not COMDAT; a group with only the flag word has no members.
        let body = group_bytes(&spec, &[0xf0f0_0000]);
        let g = Sh {
            sh_type: SHT_GROUP,
            ..plain(DATA, 4)
        };
        let mut img = spec.build(&[], &[null(), g], DATA + 4);
        img[DATA..DATA + 4].copy_from_slice(&body);
        let e = Elf::parse(&img).unwrap();
        let grp = e
            .group(&e.section_headers().unwrap().get(1).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(grp.flags, 0xf0f0_0000);
        assert!(!grp.is_comdat());
        assert!(grp.is_empty());
        assert_eq!(grp.iter().count(), 0);
    }
}

#[test]
fn group_size_not_a_multiple_of_4_is_refused() {
    for spec in [Spec::elf32(), Spec::elf64()] {
        for size in [0u64, 1, 3, 5, 6, 10] {
            let g = Sh {
                sh_type: SHT_GROUP,
                ..plain(DATA, size)
            };
            let img = spec.build(&[], &[null(), g], DATA + 16);
            let e = Elf::parse(&img).unwrap();
            let r = e.group(&e.section_headers().unwrap().get(1).unwrap());
            assert!(
                matches!(
                    r,
                    Err(Error::BadSize {
                        what: "section group",
                        multiple: 4,
                        ..
                    })
                ),
                "size {size}: {r:?}"
            );
        }
        let g = Sh {
            sh_type: SHT_GROUP,
            ..plain(DATA, 8)
        };
        let img = spec.build(&[], &[null(), g], DATA + 16);
        let e = Elf::parse(&img).unwrap();
        assert!(
            e.group(&e.section_headers().unwrap().get(1).unwrap())
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn unreadable_tables_and_bytes_are_named_by_violations() {
    for spec in all_specs() {
        // The section header table ends past the buffer.
        let mut img = spec.build(&[], &[null(), plain(DATA, 4)], DATA + 4);
        let (at, n) = if spec.is32() { (32, 4) } else { (40, 8) };
        spec.put(&mut img, at, 0x7fff_0000, n);
        assert_eq!(
            Elf::parse(&img).unwrap().violations(),
            vec![Violation::SectionHeaderTableUnreadable]
        );

        // The program header table ends past the buffer (e_phoff at 28 or 32, e_phnum at 44 or 56; E2).
        let mut img = spec.build(&[], &[], DATA);
        let (at, num) = if spec.is32() { (28, 44) } else { (32, 56) };
        spec.put(&mut img, at, 0x7fff_0000, n);
        spec.put(&mut img, num, 1, 2);
        assert_eq!(
            Elf::parse(&img).unwrap().violations(),
            vec![Violation::ProgramHeaderTableUnreadable]
        );

        // A symbol table far outside the file; a zero-length one holds nothing and is not reported.
        let far = |size: u64| Sh {
            sh_type: SHT_SYMTAB,
            offset: 0x7fff_0000,
            size,
            entsize: if spec.is32() { 16 } else { 24 },
            ..Sh::default()
        };
        let img = spec.build(&[], &[null(), far(48), far(0)], DATA);
        let v = Elf::parse(&img).unwrap().violations();
        assert_eq!(v, vec![Violation::SectionUnreadable { section: 1 }]);

        // e_shstrndx past the section count (e_shstrndx at 50 or 62; E2).
        let mut img = spec.build(&[], &[null()], DATA);
        spec.put(&mut img, if spec.is32() { 50 } else { 62 }, 7, 2);
        assert_eq!(
            Elf::parse(&img).unwrap().violations(),
            vec![Violation::SectionNameTableUnreadable]
        );

        // A segment outside the file; `PT_NULL` and an empty segment are not reported.
        let seg = |p_type: u32, filesz: u64| common::Ph {
            p_type,
            offset: 0x7fff_0000,
            filesz,
            memsz: filesz,
            ..common::Ph::default()
        };
        let img = spec.build(&[seg(0, 8), seg(4, 0), seg(4, 8)], &[], DATA);
        assert_eq!(
            Elf::parse(&img).unwrap().violations(),
            vec![Violation::SegmentUnreadable { index: 2 }]
        );
    }
}

#[test]
fn name_table_of_another_type_is_read_and_reported() {
    for spec in all_specs() {
        let names = b"\0.x\0";
        let table = Sh {
            name: 1,
            ..plain(DATA, names.len() as u64)
        };
        let mut img = spec.build(&[], &[null(), table], DATA + names.len());
        img[DATA..].copy_from_slice(names);
        spec.put(&mut img, if spec.is32() { 50 } else { 62 }, 1, 2);
        let elf = Elf::parse(&img).unwrap();
        let sh = elf.section_headers().unwrap().get(1).unwrap();
        assert_eq!(elf.section_name(&sh).unwrap(), Some(&b".x"[..]));
        assert_eq!(
            elf.violations(),
            vec![Violation::SectionNameTableNotStringTable {
                section: 1,
                sh_type: SHT_PROGBITS
            }]
        );
    }
}

#[test]
fn link_order_makes_sh_link_a_section_index() {
    for spec in all_specs() {
        let ordered = |link: u32| Sh {
            sh_type: SHT_PROGBITS,
            flags: SHF_LINK_ORDER,
            link,
            ..Sh::default()
        };
        let shs = [null(), plain(DATA, 0), ordered(1), ordered(5), ordered(0)];
        let img = spec.build(&[], &shs, DATA);
        let elf = Elf::parse(&img).unwrap();
        let table = elf.section_headers().unwrap();
        assert_eq!(elf.linked_section(&table.get(2).unwrap()), Some(1));
        assert_eq!(elf.linked_section(&table.get(3).unwrap()), None);
        assert_eq!(elf.linked_section(&table.get(4).unwrap()), None);
        assert_eq!(
            violations(&spec, &shs),
            vec![Violation::LinkOutOfRange {
                section: 3,
                link: 5
            }]
        );
    }
}

/// A larger `e_shentsize` or `e_phentsize`: the last structure needs no padding after it, but must itself be whole.
#[test]
fn last_table_entry_needs_no_padding() {
    for spec in all_specs() {
        let (ph_len, sh_len): (u16, u16) = if spec.is32() { (32, 40) } else { (56, 64) };
        let mut wide = spec.clone();
        wide.shentsize = sh_len + 16;
        let shs = [null(), plain(0x123, 0)];
        let img = wide.build(&[], &shs, DATA);
        let end = wide.header_len() + usize::from(wide.shentsize) + usize::from(sh_len);
        let elf = Elf::parse(&img[..end]).unwrap();
        let table = elf.section_headers().unwrap();
        assert_eq!(table.get(1), Some(sh_of(&shs[1])));
        assert_eq!(table.iter().count(), 2);
        let elf = Elf::parse(&img[..end - 1]).unwrap();
        assert!(elf.section_headers().is_err());

        let mut wide = spec.clone();
        wide.phentsize = ph_len + 16;
        let load = common::Ph {
            p_type: 1,
            ..common::Ph::default()
        };
        let img = wide.build(&[load, load], &[], DATA);
        let end = wide.header_len() + usize::from(wide.phentsize) + usize::from(ph_len);
        let elf = Elf::parse(&img[..end]).unwrap();
        assert_eq!(elf.program_headers().unwrap().iter().count(), 2);
        let elf = Elf::parse(&img[..end - 1]).unwrap();
        assert!(elf.program_headers().is_err());
    }
}

#[test]
fn dynamic_link_must_be_a_string_table() {
    for spec in all_specs() {
        let strtab = Sh {
            sh_type: SHT_STRTAB,
            ..plain(DATA, 0)
        };
        // One all-zero entry is a `DT_NULL`, so the array itself is well formed.
        let ent = if spec.is32() { 8 } else { 16 };
        let dynamic = |link| Sh {
            sh_type: SHT_DYNAMIC,
            link,
            ..plain(DATA, ent)
        };
        let img = |shs: &[Sh]| spec.build(&[], shs, DATA + 0x200);
        // Linked to a string table: fine.
        let ok = img(&[null(), strtab, dynamic(1)]);
        assert_eq!(Elf::parse(&ok).unwrap().violations(), Vec::new());
        // sh_link 0 (found in 356 guile objects) and a link to a section of another type are reported.
        for (link, shs) in [
            (0, [null(), strtab, dynamic(0)]),
            (1, [null(), plain(DATA, 0), dynamic(1)]),
        ] {
            let v = Elf::parse(&img(&shs)).unwrap().violations();
            assert_eq!(
                v,
                vec![Violation::DynamicLinkNotStringTable { section: 2, link }]
            );
        }
        // The boundary: a link equal to the section count is out of range too, and not also "not a string table".
        let v = Elf::parse(&img(&[null(), dynamic(2)]))
            .unwrap()
            .violations();
        assert_eq!(
            v,
            vec![Violation::LinkOutOfRange {
                section: 1,
                link: 2
            }]
        );
        // Out of range is the existing range violation, not this one.
        let v = Elf::parse(&img(&[null(), dynamic(9)]))
            .unwrap()
            .violations();
        assert_eq!(
            v,
            vec![Violation::LinkOutOfRange {
                section: 1,
                link: 9
            }]
        );
    }
}
