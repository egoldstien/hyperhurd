//! Tests for the `rel.*` rows of `ROADMAP.md` (relocation entries). Images are hand-built from `docs/sources.md` E2
//! (derived entry sizes: Rel 8 and 16, Rela 12 and 24), E13 and E21, with the offsets written out below independently
//! of the crate; none is from a real file.

#[allow(dead_code)]
mod common;

use common::{DATA, Sh, Spec, all_specs};
use elfobjkit::reloc::Relocation;
use elfobjkit::shdr::{SHT_NOBITS, SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_SYMTAB};
use elfobjkit::{Elf, Error, Violation};
use std::fs;
use std::path::Path;

/// One entry as the test writes it: `r_offset`, `r_info` and (for Rela) `r_addend`, as raw bit patterns.
struct Raw {
    offset: u64,
    info: u64,
    addend: u64,
}

/// Writes entries at `at` using the E2 offsets written out here: Rel32 offset 0 info 4 (8 bytes), Rela32 addend 8
/// (12 bytes), Rel64 info 8 (16 bytes), Rela64 addend 16 (24 bytes). Returns the number of bytes written.
fn put_entries(spec: &Spec, v: &mut [u8], at: usize, rela: bool, entries: &[Raw]) -> usize {
    let (word, size) = match (spec.is32(), rela) {
        (true, false) => (4, 8),
        (true, true) => (4, 12),
        (false, false) => (8, 16),
        (false, true) => (8, 24),
    };
    for (i, e) in entries.iter().enumerate() {
        let base = at + i * size;
        spec.put(v, base, e.offset, word);
        spec.put(v, base + word, e.info, word);
        if rela {
            spec.put(v, base + 2 * word, e.addend, word);
        }
    }
    entries.len() * size
}

fn entsize(spec: &Spec, rela: bool) -> u64 {
    match (spec.is32(), rela) {
        (true, false) => 8,
        (true, true) => 12,
        (false, false) => 16,
        (false, true) => 24,
    }
}

/// Section 0 null, 1 `SHT_SYMTAB`, 2 `SHT_PROGBITS` (the section modified), 3 the relocation section at `DATA`.
fn with_reloc_section(spec: &Spec, rela: bool, entries: &[Raw], link: u32, info: u32) -> Vec<u8> {
    let size = entries.len() as u64 * entsize(spec, rela);
    let sh = |sh_type| Sh {
        sh_type,
        ..Sh::default()
    };
    let shs = [
        Sh::default(),
        sh(SHT_SYMTAB),
        sh(SHT_PROGBITS),
        Sh {
            sh_type: if rela { SHT_RELA } else { SHT_REL },
            offset: DATA as u64,
            size,
            link,
            info,
            entsize: entsize(spec, rela),
            ..Sh::default()
        },
    ];
    let mut img = spec.build(&[], &shs, DATA + 0x100);
    put_entries(spec, &mut img, DATA, rela, entries);
    img
}

fn reloc_section(img: &[u8]) -> (Elf<'_>, elfobjkit::SectionHeader) {
    let elf = Elf::parse(img).unwrap();
    let sh = elf.section_headers().unwrap().get(3).unwrap();
    (elf, sh)
}

#[test]
fn elf32_rel_and_rela() {
    for spec in [Spec::elf32(), Spec::elf32().msb()] {
        let entries = [
            Raw {
                offset: 0x1122_3344,
                info: 0x00AB_CD12,
                addend: 0xFFFF_FFFB, // -5 as a 32-bit signed word
            },
            Raw {
                offset: 0x0000_0010,
                info: 0x0102_0304,
                addend: 7,
            },
        ];
        // Rel: 8 bytes each, no addend.
        let img = with_reloc_section(&spec, false, &entries, 1, 2);
        let (elf, sh) = reloc_section(&img);
        let rel = elf.relocations(&sh).unwrap().unwrap();
        assert_eq!(rel.entry_size(), 8);
        assert!(!rel.has_addend());
        assert_eq!(rel.len(), 2);
        assert!(!rel.is_empty());
        let got: Vec<Relocation> = rel.iter().collect();
        assert_eq!(got[0].offset, 0x1122_3344);
        assert_eq!(got[0].info, 0x00AB_CD12);
        assert_eq!(got[0].addend, None);
        assert_eq!(got[1].offset, 0x10);
        assert_eq!(got[1].info, 0x0102_0304);
        assert_eq!(rel.get(1), Some(got[1]));
        assert_eq!(rel.get(2), None);
        assert!(
            elf.relocation_violations().is_empty(),
            "{:?}",
            elf.relocation_violations()
        );

        // Rela: 12 bytes each; the addend is signed.
        let img = with_reloc_section(&spec, true, &entries, 1, 2);
        let (elf, sh) = reloc_section(&img);
        let rela = elf.relocations(&sh).unwrap().unwrap();
        assert_eq!(rela.entry_size(), 12);
        assert!(rela.has_addend());
        assert_eq!(rela.len(), 2);
        let got: Vec<Relocation> = rela.iter().collect();
        assert_eq!(got[0].offset, 0x1122_3344);
        assert_eq!(got[0].info, 0x00AB_CD12);
        assert_eq!(got[0].addend, Some(-5));
        assert_eq!(got[1].offset, 0x10);
        assert_eq!(got[1].addend, Some(7));
        assert_eq!(rela.get(2), None);
        assert!(
            elf.relocation_violations().is_empty(),
            "{:?}",
            elf.relocation_violations()
        );
    }
}

#[test]
fn elf64_rel_and_rela() {
    for spec in [Spec::elf64(), Spec::elf64().msb()] {
        let entries = [
            Raw {
                offset: 0x1122_3344_5566_7788,
                info: 0x0000_00AB_0000_0012,
                addend: 0xFFFF_FFFF_FFFF_FFF0, // -16
            },
            Raw {
                offset: 0x20,
                info: 0x0102_0304_0506_0708,
                addend: 0x7FFF_FFFF_FFFF_FFFF,
            },
        ];
        let img = with_reloc_section(&spec, false, &entries, 1, 2);
        let (elf, sh) = reloc_section(&img);
        let rel = elf.relocations(&sh).unwrap().unwrap();
        assert_eq!(rel.entry_size(), 16);
        assert!(!rel.has_addend());
        assert_eq!(rel.len(), 2);
        let got: Vec<Relocation> = rel.iter().collect();
        assert_eq!(got[0].offset, 0x1122_3344_5566_7788);
        assert_eq!(got[0].info, 0x0000_00AB_0000_0012);
        assert_eq!(got[0].addend, None);
        assert_eq!(got[1].offset, 0x20);
        assert_eq!(got[1].info, 0x0102_0304_0506_0708);
        assert_eq!(rel.get(2), None);
        assert!(
            elf.relocation_violations().is_empty(),
            "{:?}",
            elf.relocation_violations()
        );

        let img = with_reloc_section(&spec, true, &entries, 1, 2);
        let (elf, sh) = reloc_section(&img);
        let rela = elf.relocations(&sh).unwrap().unwrap();
        assert_eq!(rela.entry_size(), 24);
        assert!(rela.has_addend());
        assert_eq!(rela.len(), 2);
        let got: Vec<Relocation> = rela.iter().collect();
        assert_eq!(got[0].offset, 0x1122_3344_5566_7788);
        assert_eq!(got[0].addend, Some(-16));
        assert_eq!(got[1].offset, 0x20);
        assert_eq!(got[1].addend, Some(i64::MAX));
        assert_eq!(rela.get(2), None);
        assert!(
            elf.relocation_violations().is_empty(),
            "{:?}",
            elf.relocation_violations()
        );
    }
}

#[test]
fn info_split_per_class() {
    for spec in all_specs() {
        let infos: &[(u64, u32, u32)] = if spec.is32() {
            // (r_info, symbol = i >> 8, type = i & 0xff)
            &[
                (0x1234_5678, 0x0012_3456, 0x78),
                (0x0000_0180, 1, 0x80),
                (0xFFFF_FFFF, 0x00FF_FFFF, 0xFF),
                (0x0000_00FF, 0, 0xFF),
                (0x0000_0100, 1, 0),
            ]
        } else {
            // (r_info, symbol = i >> 32, type = i & 0xffffffff)
            &[
                (0x1122_3344_5566_7788, 0x1122_3344, 0x5566_7788),
                (0x0000_0001_FFFF_FFFF, 1, 0xFFFF_FFFF),
                (0xFFFF_FFFF_0000_0000, 0xFFFF_FFFF, 0),
                (0x0000_0000_0000_0100, 0, 0x100),
            ]
        };
        let entries: Vec<Raw> = infos
            .iter()
            .map(|&(info, _, _)| Raw {
                offset: 0,
                info,
                addend: 0,
            })
            .collect();
        for rela in [false, true] {
            let img = with_reloc_section(&spec, rela, &entries, 1, 2);
            let (elf, sh) = reloc_section(&img);
            let rs = elf.relocations(&sh).unwrap().unwrap();
            assert_eq!(rs.len(), infos.len());
            for (r, &(info, symbol, r_type)) in rs.iter().zip(infos) {
                assert_eq!(r.info, info);
                assert_eq!(r.symbol, symbol, "info {info:#x}");
                assert_eq!(r.r_type, r_type, "info {info:#x}");
            }
        }
    }
}

#[test]
fn rel_links_resolve() {
    for spec in all_specs() {
        for rela in [false, true] {
            let e = [Raw {
                offset: 1,
                info: 2,
                addend: 3,
            }];
            // sh_link 1 is the symbol table and sh_info 2 the section modified (E13).
            let img = with_reloc_section(&spec, rela, &e, 1, 2);
            let (elf, sh) = reloc_section(&img);
            let rs = elf.relocations(&sh).unwrap().unwrap();
            assert_eq!(rs.symbol_table, Some(1));
            assert_eq!(rs.target, Some(2));
            let shs = elf.section_headers().unwrap();
            assert_eq!(shs.get(1).unwrap().sh_type, SHT_SYMTAB);
            assert_eq!(shs.get(2).unwrap().sh_type, SHT_PROGBITS);
            assert_eq!(elf.relocation_violations(), Vec::new(), "clean");

            // 0 means no section (a dynamic relocation section has no target).
            let img = with_reloc_section(&spec, rela, &e, 1, 0);
            let (elf, sh) = reloc_section(&img);
            let rs = elf.relocations(&sh).unwrap().unwrap();
            assert_eq!((rs.symbol_table, rs.target), (Some(1), None));
            assert_eq!(elf.relocation_violations(), Vec::new(), "clean");

            // Index 3 (the section itself) and 0.
            let img = with_reloc_section(&spec, rela, &e, 0, 3);
            let (elf, sh) = reloc_section(&img);
            let rs = elf.relocations(&sh).unwrap().unwrap();
            assert_eq!((rs.symbol_table, rs.target), (None, Some(3)));

            // At or above the section count (4): absent, and reported.
            let img = with_reloc_section(&spec, rela, &e, 4, 99);
            let (elf, sh) = reloc_section(&img);
            let rs = elf.relocations(&sh).unwrap().unwrap();
            assert_eq!((rs.symbol_table, rs.target), (None, None));
            let v = elf.violations();
            assert!(v.contains(&Violation::LinkOutOfRange {
                section: 3,
                link: 4
            }));
            assert!(v.contains(&Violation::InfoOutOfRange {
                section: 3,
                info: 99
            }));
        }
    }
}

#[test]
fn only_relocation_sections_have_entries() {
    let spec = Spec::elf64();
    let img = with_reloc_section(&spec, false, &[], 1, 2);
    let elf = Elf::parse(&img).unwrap();
    let shs = elf.section_headers().unwrap();
    for i in 0..3 {
        assert_eq!(
            elf.relocations(&shs.get(i).unwrap()),
            Ok(None),
            "section {i}"
        );
    }
    // An empty relocation section lists nothing.
    let rs = elf.relocations(&shs.get(3).unwrap()).unwrap().unwrap();
    assert!(rs.is_empty());
    assert_eq!(rs.iter().count(), 0);
}

#[test]
fn bytes_outside_the_buffer_are_an_error_and_nobits_is_empty() {
    for spec in all_specs() {
        let mut img = with_reloc_section(&spec, true, &[], 1, 2);
        let mut shs: Vec<Sh> = Vec::new();
        {
            let elf = Elf::parse(&img).unwrap();
            for h in elf.section_headers().unwrap().iter() {
                shs.push(Sh {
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
                });
            }
        }
        // Size far beyond the buffer.
        shs[3].size = 0x10_0000;
        img = spec.build(&[], &shs, DATA + 0x100);
        let elf = Elf::parse(&img).unwrap();
        let sh = elf.section_headers().unwrap().get(3).unwrap();
        assert!(matches!(
            elf.relocations(&sh),
            Err(Error::OutOfBounds { .. })
        ));
        // Offset plus size overflowing u64 (ELF64 only can hold it).
        if !spec.is32() {
            shs[3].offset = u64::MAX - 2;
            shs[3].size = 8;
            let img = spec.build(&[], &shs, DATA + 0x100);
            let elf = Elf::parse(&img).unwrap();
            let sh = elf.section_headers().unwrap().get(3).unwrap();
            assert!(matches!(
                elf.relocations(&sh),
                Err(Error::OutOfBounds { .. })
            ));
        }
    }
    // A relocation section of type REL cannot be NOBITS, but a NOBITS section is never read as relocations.
    let spec = Spec::elf64();
    let shs = [
        Sh::default(),
        Sh {
            sh_type: SHT_NOBITS,
            size: 0x1000,
            ..Sh::default()
        },
    ];
    let img = spec.build(&[], &shs, DATA);
    let elf = Elf::parse(&img).unwrap();
    let sh = elf.section_headers().unwrap().get(1).unwrap();
    assert_eq!(elf.relocations(&sh), Ok(None));
}

#[test]
fn entry_size_mismatch_is_reported_not_refused() {
    for spec in all_specs() {
        for rela in [false, true] {
            let e = [
                Raw {
                    offset: 1,
                    info: 2,
                    addend: 3,
                },
                Raw {
                    offset: 4,
                    info: 5,
                    addend: 6,
                },
            ];
            let img = with_reloc_section(&spec, rela, &e, 1, 2);
            let size = entsize(&spec, rela);
            // Correct entsize: clean. Break `sh_entsize` (at 36 in Shdr32, 56 in Shdr64, E2).
            let table = spec.header_len();
            let at = table + 3 * usize::from(spec.shentsize) + if spec.is32() { 36 } else { 56 };
            for bad in [0, size - 1, size + 1, 2 * size] {
                let mut img = img.clone();
                spec.put(&mut img, at, bad, if spec.is32() { 4 } else { 8 });
                let elf = Elf::parse(&img).unwrap();
                assert!(
                    elf.relocation_violations()
                        .contains(&Violation::RelocationEntrySize {
                            section: 3,
                            got: bad,
                            expected: size
                        }),
                    "entsize {bad}"
                );
                // Never a refusal: the entries are still listed at the structure's size.
                let sh = elf.section_headers().unwrap().get(3).unwrap();
                assert_eq!(elf.relocations(&sh).unwrap().unwrap().len(), 2);
            }
            assert!(
                Elf::parse(&img).unwrap().relocation_violations().is_empty(),
                "clean"
            );
        }
    }
}

#[test]
fn size_that_is_not_a_whole_number_of_entries_is_reported() {
    for spec in all_specs() {
        for rela in [false, true] {
            let e = [
                Raw {
                    offset: 1,
                    info: 2,
                    addend: 3,
                },
                Raw {
                    offset: 4,
                    info: 5,
                    addend: 6,
                },
            ];
            let mut img = with_reloc_section(&spec, rela, &e, 1, 2);
            let size = entsize(&spec, rela);
            // `sh_size` at 20 in Shdr32 and 32 in Shdr64 (E2): one byte over two entries.
            let at = spec.header_len() + 3 * usize::from(spec.shentsize);
            let (off, n) = if spec.is32() { (20, 4) } else { (32, 8) };
            spec.put(&mut img, at + off, 2 * size + 1, n);
            let elf = Elf::parse(&img).unwrap();
            assert!(
                elf.relocation_violations()
                    .contains(&Violation::RelocationSizeNotMultiple {
                        section: 3,
                        size: 2 * size + 1,
                        expected: size
                    })
            );
            let sh = elf.section_headers().unwrap().get(3).unwrap();
            let rs = elf.relocations(&sh).unwrap().unwrap();
            // The trailing byte is not an entry.
            assert_eq!(rs.len(), 2);
            assert_eq!(rs.get(2), None);
        }
    }
}

// ---- rel.links: types are never named ----

/// Whether `text` contains a name of the processor supplements' relocation constants: `R_` followed by an upper-case
/// letter or digit, not preceded by an identifier character.
fn names_a_relocation_type(text: &str) -> bool {
    let b = text.as_bytes();
    (0..b.len().saturating_sub(2)).any(|i| {
        b[i] == b'R'
            && b[i + 1] == b'_'
            && (b[i + 2].is_ascii_uppercase() || b[i + 2].is_ascii_digit())
            && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
    })
}

#[test]
fn relocation_types_are_never_named() {
    // The matcher itself: processor-specific names are caught, the gABI's `ELF32_R_TYPE` macro text is not a name.
    assert!(names_a_relocation_type("const X: u32 = R_X86_64_PC32;"));
    assert!(names_a_relocation_type("R_386_32"));
    assert!(names_a_relocation_type("match t { R_ARM_ABS32 => 1 }"));
    assert!(!names_a_relocation_type("ELF64_R_TYPE and ELF32_R_SYM"));
    assert!(!names_a_relocation_type("the r_type field, BAR_X"));

    // No source file of the crate names a relocation type.
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut n = 0;
    for e in fs::read_dir(&src).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "rs") {
            let text = fs::read_to_string(&p).unwrap();
            assert!(!names_a_relocation_type(&text), "{} names one", p.display());
            n += 1;
        }
    }
    assert!(n >= 8);
    // Nothing in the relocation module maps a type number to a text or names a type: no `*_name` function and no
    // static string result.
    let reloc = fs::read_to_string(src.join("reloc.rs")).unwrap();
    assert!(!reloc.contains("_name("), "reloc.rs has a naming function");
    assert!(!reloc.contains("&'static str"), "reloc.rs returns a name");

    // Behaviour: every type number, including ones no supplement used, comes back as the plain number and nothing
    // maps it to anything else.
    for spec in all_specs() {
        let types: &[u64] = &[0, 1, 2, 3, 0x7f, 0x80, 0xff];
        let entries: Vec<Raw> = types
            .iter()
            .map(|&t| Raw {
                offset: 0,
                info: (5 << if spec.is32() { 8 } else { 32 }) | t,
                addend: 0,
            })
            .collect();
        let img = with_reloc_section(&spec, false, &entries, 1, 2);
        let (elf, sh) = reloc_section(&img);
        let rs = elf.relocations(&sh).unwrap().unwrap();
        for (r, &t) in rs.iter().zip(types) {
            assert_eq!(u64::from(r.r_type), t);
            assert_eq!(r.symbol, 5);
        }
    }
}
