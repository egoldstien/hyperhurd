//! Tests for the `ehdr.*` rows of `ROADMAP.md` (the ELF header and the location of the two header tables). Images are
//! hand-built from `docs/sources.md` E2 to E6; none is from a real file.

#[allow(dead_code)]
mod common;

use common::Spec;
use elfobjkit::header::machine_name;
use elfobjkit::{Error, Header, Limits, TypeClass, Violation};

fn lim() -> Limits {
    Limits::default()
}

#[test]
fn elf32_fields_at_derived_offsets() {
    for s in [Spec::elf32(), Spec::elf32().msb()] {
        let mut s = s;
        s.phoff = 0x34;
        s.shoff = 0x1234_5678;
        s.phnum = 7;
        s.shnum = 9;
        s.shstrndx = 8;
        let h = Header::parse(&s.bytes()).unwrap();
        assert_eq!(h.e_type, 3);
        assert_eq!(h.machine, 3);
        assert_eq!(h.version, 1);
        assert_eq!(h.entry, 0x1122_3344);
        assert_eq!(h.phoff, 0x34);
        assert_eq!(h.shoff, 0x1234_5678);
        assert_eq!(h.flags, 0xA1B2_C3D4);
        assert_eq!(h.ehsize, 52);
        assert_eq!(h.phentsize, 32);
        assert_eq!(h.phnum, 7);
        assert_eq!(h.shentsize, 40);
        assert_eq!(h.shnum, 9);
        assert_eq!(h.shstrndx, 8);
        assert_eq!(h.header_size(), 52);
        assert_eq!(h.violations(), Vec::new());
    }
}

#[test]
fn elf64_fields_at_derived_offsets() {
    for s in [Spec::elf64(), Spec::elf64().msb()] {
        let mut s = s;
        s.phoff = 0x40;
        s.shoff = 0x0102_0304_0506_0708;
        s.phnum = 7;
        s.shnum = 9;
        s.shstrndx = 8;
        let h = Header::parse(&s.bytes()).unwrap();
        assert_eq!(h.e_type, 3);
        assert_eq!(h.machine, 62);
        assert_eq!(h.version, 1);
        assert_eq!(h.entry, 0x1122_3344_5566_7788);
        assert_eq!(h.phoff, 0x40);
        assert_eq!(h.shoff, 0x0102_0304_0506_0708);
        assert_eq!(h.flags, 0xA1B2_C3D4);
        assert_eq!(h.ehsize, 64);
        assert_eq!(h.phentsize, 56);
        assert_eq!(h.phnum, 7);
        assert_eq!(h.shentsize, 64);
        assert_eq!(h.shnum, 9);
        assert_eq!(h.shstrndx, 8);
        assert_eq!(h.header_size(), 64);
        assert_eq!(h.violations(), Vec::new());
    }
}

#[test]
fn type_named_for_0_to_4() {
    let names = ["NONE", "REL", "EXEC", "DYN", "CORE"];
    for (t, n) in (0u16..).zip(names) {
        let mut s = Spec::elf64();
        s.etype = t;
        let h = Header::parse(&s.bytes()).unwrap();
        assert_eq!(h.type_name(), Some(n));
        assert_eq!(h.type_class(), TypeClass::Standard);
    }
    let mut s = Spec::elf64();
    s.etype = 5;
    let h = Header::parse(&s.bytes()).unwrap();
    assert_eq!(h.type_name(), None);
    assert_eq!(h.e_type, 5);
    assert_eq!(h.type_class(), TypeClass::Reserved);
}

#[test]
fn os_and_proc_ranges_are_classified_not_refused() {
    let cases = [
        (0xfdff, TypeClass::Reserved),
        (0xfe00, TypeClass::OsSpecific),
        (0xfeff, TypeClass::OsSpecific),
        (0xff00, TypeClass::ProcessorSpecific),
        (0xffff, TypeClass::ProcessorSpecific),
    ];
    for (t, c) in cases {
        let mut s = Spec::elf32();
        s.etype = t;
        let h = Header::parse(&s.bytes()).unwrap();
        assert_eq!(h.type_class(), c, "type {t:#x}");
        assert_eq!(h.type_name(), None);
        assert_eq!(h.e_type, t);
    }
}

#[test]
fn machine_named_for_the_subset() {
    let named = [
        (0, "NONE"),
        (3, "386"),
        (8, "MIPS"),
        (20, "PPC"),
        (21, "PPC64"),
        (40, "ARM"),
        (62, "X86_64"),
        (183, "AARCH64"),
        (243, "RISCV"),
    ];
    for (m, n) in named {
        let mut s = Spec::elf64();
        s.machine = m;
        let h = Header::parse(&s.bytes()).unwrap();
        assert_eq!(h.machine, m);
        assert_eq!(h.machine_name(), Some(n));
        assert_eq!(machine_name(m), Some(n));
    }
}

#[test]
fn unknown_machine_is_kept_raw() {
    // 11 to 14 are reserved, 160 appears twice in the extracted table (A1), 0xffff is in no table.
    for m in [1u16, 11, 160, 224, 225, 244, 0x1234, 0xffff] {
        let mut s = Spec::elf64();
        s.machine = m;
        let h = Header::parse(&s.bytes()).unwrap();
        assert_eq!(h.machine, m);
        // 1, 160 and 224 are real machines of the gABI table that this crate simply does not name.
        assert_eq!(h.machine_name(), None, "machine {m}");
    }
}

#[test]
fn larger_entry_sizes_are_tolerated() {
    for (mut s, ph, sh) in [(Spec::elf32(), 32u16, 40u16), (Spec::elf64(), 56, 64)] {
        s.phentsize = ph + 8;
        s.shentsize = sh + 16;
        s.phoff = 128;
        s.phnum = 2;
        s.shoff = 512;
        s.shnum = 3;
        let img = s.image(512 + 3 * usize::from(sh + 16));
        let h = Header::parse(&img).unwrap();
        let p = h.program_table(&img, &lim()).unwrap().unwrap();
        assert_eq!((p.offset, p.entsize, p.count), (128, ph + 8, 2));
        let t = h.section_table(&img, &lim()).unwrap().unwrap();
        assert_eq!((t.offset, t.entsize, t.count), (512, sh + 16, 3));
    }
}

#[test]
fn smaller_entry_size_is_refused_only_when_the_table_is_read() {
    for (mut s, ph, sh) in [(Spec::elf32(), 32u16, 40u16), (Spec::elf64(), 56, 64)] {
        s.phentsize = ph - 1;
        s.shentsize = sh - 1;
        s.phoff = 128;
        s.phnum = 1;
        s.shoff = 256;
        s.shnum = 1;
        let img = s.image(1024);
        // Parsing the header never looks at the entry sizes.
        let h = Header::parse(&img).unwrap();
        assert_eq!(
            h.program_table(&img, &lim()),
            Err(Error::EntrySize {
                what: "program header",
                got: u64::from(ph - 1),
                need: u64::from(ph)
            })
        );
        assert_eq!(
            h.section_table(&img, &lim()),
            Err(Error::EntrySize {
                what: "section header",
                got: u64::from(sh - 1),
                need: u64::from(sh)
            })
        );
        // The same sizes with no table to read are fine.
        let mut none = s.clone();
        (none.phoff, none.shoff) = (0, 0);
        let img = none.image(1024);
        let h = Header::parse(&img).unwrap();
        assert_eq!(h.program_table(&img, &lim()), Ok(None));
        assert_eq!(h.section_table(&img, &lim()), Ok(None));
    }
}

#[test]
fn wrong_ehsize_is_a_violation() {
    let mut s = Spec::elf64();
    s.ehsize = 52;
    let h = Header::parse(&s.bytes()).unwrap();
    assert_eq!(
        h.violations(),
        vec![Violation::EhSize {
            got: 52,
            expected: 64
        }]
    );
    let mut s = Spec::elf32();
    s.ehsize = 0;
    let h = Header::parse(&s.bytes()).unwrap();
    assert_eq!(
        h.violations(),
        vec![Violation::EhSize {
            got: 0,
            expected: 52
        }]
    );
    // An ehsize larger than the structure is also reported, not refused.
    let mut s = Spec::elf32();
    s.ehsize = 64;
    assert_eq!(Header::parse(&s.bytes()).unwrap().violations().len(), 1);
}

#[test]
fn zero_shnum_reads_count_from_shdr0() {
    for base in [
        Spec::elf32(),
        Spec::elf64(),
        Spec::elf32().msb(),
        Spec::elf64().msb(),
    ] {
        let ent = usize::from(base.shentsize);
        // A small escaped count is read and reported (E6 says escapes start at 0xff00).
        let mut s = base.clone();
        s.shoff = 64;
        s.shnum = 0;
        let mut img = s.image(64 + 3 * ent);
        s.put_shdr0(&mut img, 3, 0);
        let h = Header::parse(&img).unwrap();
        let t = h.section_table(&img, &lim()).unwrap().unwrap();
        assert_eq!((t.count, t.escaped), (3, true));
        assert_eq!(t.violations, vec![Violation::SmallEscapedSectionCount(3)]);

        // The real escape: 0xff00 sections, no violation.
        let n = 0xff00u64;
        let mut img = s.image(64 + 0xff00 * ent);
        s.put_shdr0(&mut img, n, 0);
        let h = Header::parse(&img).unwrap();
        let t = h.section_table(&img, &lim()).unwrap().unwrap();
        assert_eq!((t.count, t.escaped), (n, true));
        assert_eq!(t.violations, Vec::new());

        // A non-zero e_shnum is the count and sh_size of header 0 is ignored.
        let mut s2 = s.clone();
        s2.shnum = 2;
        let mut img = s2.image(64 + 2 * ent);
        s2.put_shdr0(&mut img, 99, 0);
        let h = Header::parse(&img).unwrap();
        let t = h.section_table(&img, &lim()).unwrap().unwrap();
        assert_eq!((t.count, t.escaped), (2, false));
    }
}

#[test]
fn escape_count_beyond_the_buffer_is_refused() {
    for base in [Spec::elf32(), Spec::elf64()] {
        let mut s = base.clone();
        s.shoff = 64;
        s.shnum = 0;
        // Within the cap but not in the buffer.
        let mut img = s.image(64 + usize::from(s.shentsize));
        s.put_shdr0(&mut img, 1000, 0);
        let h = Header::parse(&img).unwrap();
        assert!(
            matches!(
                h.section_table(&img, &lim()),
                Err(Error::OutOfBounds {
                    what: "section header table",
                    ..
                })
            ),
            "{:?}",
            h.section_table(&img, &lim())
        );
        // Above the cap: refused before the buffer is consulted.
        let cap = lim().max_sections;
        let mut img = s.image(64 + usize::from(s.shentsize));
        s.put_shdr0(&mut img, cap + 1, 0);
        let h = Header::parse(&img).unwrap();
        assert_eq!(
            h.section_table(&img, &lim()),
            Err(Error::TooMany {
                what: "sections",
                count: cap + 1,
                cap
            })
        );
        // Header 0 itself must be in the buffer for the escape to be read.
        let short = s.image(64 + usize::from(s.shentsize) - 1);
        let h = Header::parse(&short).unwrap();
        assert!(matches!(
            h.section_table(&short, &lim()),
            Err(Error::OutOfBounds { .. })
        ));
    }
    // In ELF64 sh_size is 8 bytes: a count of 2^40 is read whole and refused by the cap.
    let mut s = Spec::elf64();
    s.shoff = 64;
    s.shnum = 0;
    let mut img = s.image(128);
    s.put_shdr0(&mut img, 1 << 40, 0);
    let h = Header::parse(&img).unwrap();
    assert!(
        matches!(h.section_table(&img, &lim()), Err(Error::TooMany { count, .. }) if count == 1 << 40)
    );
}

#[test]
fn no_section_headers_when_shoff_is_zero() {
    for mut s in [Spec::elf32(), Spec::elf64()] {
        s.shoff = 0;
        s.shnum = 5;
        let img = s.image(512);
        let h = Header::parse(&img).unwrap();
        assert_eq!(h.section_table(&img, &lim()), Ok(None));
        s.shnum = 0;
        let h = Header::parse(&s.image(512)).unwrap();
        assert_eq!(h.section_table(&s.image(512), &lim()), Ok(None));
    }
}

#[test]
fn shstrndx_escape_reads_sh_link_of_shdr0() {
    for base in [Spec::elf32(), Spec::elf64(), Spec::elf64().msb()] {
        let ent = usize::from(base.shentsize);
        let mut s = base.clone();
        s.shoff = 64;
        s.shnum = 4;
        s.shstrndx = 0xffff;
        let mut img = s.image(64 + 4 * ent);
        s.put_shdr0(&mut img, 0, 2);
        let h = Header::parse(&img).unwrap();
        assert_eq!(h.section_names_index(&img, &lim()), Ok(Some(2)));
        // A non-escape value is used as it is.
        let mut s2 = s.clone();
        s2.shstrndx = 3;
        let img2 = s2.image(64 + 4 * ent);
        let h = Header::parse(&img2).unwrap();
        assert_eq!(h.section_names_index(&img2, &lim()), Ok(Some(3)));
        // The escape with no section header table means no names.
        let mut s3 = s.clone();
        s3.shoff = 0;
        let img3 = s3.image(64);
        let h = Header::parse(&img3).unwrap();
        assert_eq!(h.section_names_index(&img3, &lim()), Ok(None));
    }
}

#[test]
fn shstrndx_out_of_range_refused_on_name_lookup() {
    for base in [Spec::elf32(), Spec::elf64()] {
        let ent = usize::from(base.shentsize);
        let mut s = base.clone();
        s.shoff = 64;
        s.shnum = 3;
        s.shstrndx = 3;
        let img = s.image(64 + 3 * ent);
        // The header parses; the lookup refuses.
        let h = Header::parse(&img).unwrap();
        assert_eq!(
            h.section_names_index(&img, &lim()),
            Err(Error::IndexOutOfRange {
                what: "section name table",
                index: 3,
                count: 3
            })
        );
        // The escape's sh_link beyond the count is refused the same way.
        s.shstrndx = 0xffff;
        let mut img = s.image(64 + 3 * ent);
        s.put_shdr0(&mut img, 0, 7);
        let h = Header::parse(&img).unwrap();
        assert_eq!(
            h.section_names_index(&img, &lim()),
            Err(Error::IndexOutOfRange {
                what: "section name table",
                index: 7,
                count: 3
            })
        );
        // A reserved-range index that is not the escape is a plain index too.
        s.shstrndx = 0xff01;
        let img = s.image(64 + 3 * ent);
        let h = Header::parse(&img).unwrap();
        assert!(matches!(
            h.section_names_index(&img, &lim()),
            Err(Error::IndexOutOfRange { index: 0xff01, .. })
        ));
    }
}

#[test]
fn shstrndx_zero_means_no_names() {
    for mut s in [Spec::elf32(), Spec::elf64()] {
        s.shstrndx = 0;
        // With and without a section header table.
        let img = s.image(512);
        let h = Header::parse(&img).unwrap();
        assert_eq!(h.section_names_index(&img, &lim()), Ok(None));
        s.shoff = 128;
        s.shnum = 2;
        let img = s.image(512);
        let h = Header::parse(&img).unwrap();
        assert_eq!(h.section_names_index(&img, &lim()), Ok(None));
        // An escape whose sh_link is 0 also means no names.
        s.shstrndx = 0xffff;
        let mut img = s.image(512);
        s.put_shdr0(&mut img, 0, 0);
        let h = Header::parse(&img).unwrap();
        assert_eq!(h.section_names_index(&img, &lim()), Ok(None));
    }
}

#[test]
fn no_program_headers_is_valid() {
    for mut s in [Spec::elf32(), Spec::elf64()] {
        // e_phoff 0 with a count, and a count of 0 with an offset: both mean no table (E5).
        (s.phoff, s.phnum) = (0, 3);
        let h = Header::parse(&s.bytes()).unwrap();
        assert_eq!(h.program_table(&s.bytes(), &lim()), Ok(None));
        (s.phoff, s.phnum) = (4096, 0);
        let h = Header::parse(&s.bytes()).unwrap();
        assert_eq!(h.program_table(&s.bytes(), &lim()), Ok(None));
    }
}

#[test]
fn no_section_headers_is_valid() {
    for mut s in [Spec::elf32(), Spec::elf64()] {
        s.shoff = 0;
        s.shnum = 0;
        let h = Header::parse(&s.bytes()).unwrap();
        assert_eq!(h.section_table(&s.bytes(), &lim()), Ok(None));
        assert_eq!(h.section_names_index(&s.bytes(), &lim()), Ok(None));
    }
}

#[test]
fn table_past_the_buffer_is_refused() {
    for (mut s, ph, sh) in [(Spec::elf32(), 32u16, 40u16), (Spec::elf64(), 56, 64)] {
        s.phoff = 100;
        s.phnum = 2;
        let end = 100 + 2 * usize::from(ph);
        let ok = s.image(end);
        let h = Header::parse(&ok).unwrap();
        assert!(h.program_table(&ok, &lim()).unwrap().is_some());
        let short = s.image(end - 1);
        let h = Header::parse(&short).unwrap();
        assert!(matches!(
            h.program_table(&short, &lim()),
            Err(Error::OutOfBounds {
                what: "program header table",
                offset: 100,
                ..
            })
        ));
        s.shoff = 200;
        s.shnum = 2;
        let end = 200 + 2 * usize::from(sh);
        let ok = s.image(end.max(100 + 2 * usize::from(ph)));
        let h = Header::parse(&ok).unwrap();
        assert!(h.section_table(&ok, &lim()).unwrap().is_some());
        let short = s.image(end - 1);
        let h = Header::parse(&short).unwrap();
        assert!(matches!(
            h.section_table(&short, &lim()),
            Err(Error::OutOfBounds { .. })
        ));
    }
}
