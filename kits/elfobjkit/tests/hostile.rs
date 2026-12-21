//! Tests for the `hostile.*` rows of `ROADMAP.md`. Rows not built yet are `#[ignore]`d stubs; fill them in, never delete
//! them. Images are hand-built from `docs/sources.md`; none is from a real file.

#[allow(dead_code)]
mod common;

use common::{DATA, Ph, Sh, Spec, all_specs};
use elfobjkit::limits::{MAX_DYNAMIC_ENTRIES, MAX_NOTES, MAX_PROGRAM_HEADERS, MAX_SECTIONS};
use elfobjkit::phdr::{PT_DYNAMIC, PT_INTERP, PT_LOAD, PT_NOTE};
use elfobjkit::shdr::{
    SHF_COMPRESSED, SHT_GROUP, SHT_NOBITS, SHT_PROGBITS, SHT_REL, SHT_STRTAB, SHT_SYMTAB,
};
use elfobjkit::shdr::{SHT_DYNAMIC, SHT_DYNSYM, SHT_HASH, SHT_NOTE, SHT_RELA};
use elfobjkit::{Elf, Error, Header, Limits};

#[test]
fn counts_beyond_the_buffer_are_refused() {
    for base in [Spec::elf32(), Spec::elf64()] {
        // e_phnum 65,535 is within the cap and far beyond a 64-byte buffer: refused before anything is sized by it.
        let mut s = base.clone();
        s.phoff = 64;
        s.phnum = 0xffff;
        let img = s.image(200);
        let h = Header::parse(&img).unwrap();
        assert!(matches!(
            h.program_table(&img, &Limits::default()),
            Err(Error::OutOfBounds {
                what: "program header table",
                ..
            })
        ));
        // e_shnum 65,535 likewise.
        let mut s = base.clone();
        s.shoff = 64;
        s.shnum = 0xffff;
        let img = s.image(200);
        let h = Header::parse(&img).unwrap();
        assert!(matches!(
            h.section_table(&img, &Limits::default()),
            Err(Error::OutOfBounds {
                what: "section header table",
                ..
            })
        ));
    }
}

#[test]
fn caps_are_named_and_lowerable() {
    let d = Limits::default();
    assert_eq!(d.max_sections, MAX_SECTIONS);
    assert_eq!(d.max_program_headers, MAX_PROGRAM_HEADERS);
    assert_eq!(d.max_dynamic_entries, MAX_DYNAMIC_ENTRIES);
    assert_eq!(d.max_notes, MAX_NOTES);
    assert_eq!(MAX_PROGRAM_HEADERS, 0xffff);

    let low = Limits {
        max_program_headers: 1,
        max_sections: 2,
        ..Limits::default()
    };
    let mut s = Spec::elf64();
    (s.phoff, s.phnum, s.shoff, s.shnum) = (64, 2, 64 + 2 * 56, 3);
    let img = s.image(64 + 2 * 56 + 3 * 64);
    let h = Header::parse(&img).unwrap();
    assert_eq!(
        h.program_table(&img, &low),
        Err(Error::TooMany {
            what: "program headers",
            count: 2,
            cap: 1
        })
    );
    assert_eq!(
        h.section_table(&img, &low),
        Err(Error::TooMany {
            what: "sections",
            count: 3,
            cap: 2
        })
    );
    // The default caps accept the same file.
    assert!(h.program_table(&img, &d).unwrap().is_some());
    assert!(h.section_table(&img, &d).unwrap().is_some());
    // A cap equal to the count is allowed (the cap is a maximum).
    let exact = Limits {
        max_program_headers: 2,
        max_sections: 3,
        ..d
    };
    assert!(h.program_table(&img, &exact).unwrap().is_some());
    assert!(h.section_table(&img, &exact).unwrap().is_some());
}

#[test]
fn offsets_that_wrap_are_refused() {
    for base in [Spec::elf32(), Spec::elf64()] {
        let big = if base.is32() {
            0xffff_fff0
        } else {
            u64::MAX - 10
        };
        let mut s = base.clone();
        s.phoff = big;
        s.phnum = 2;
        s.shoff = big;
        s.shnum = 2;
        let img = s.image(512);
        let h = Header::parse(&img).unwrap();
        let l = Limits::default();
        assert!(matches!(
            h.program_table(&img, &l),
            Err(Error::OutOfBounds { .. })
        ));
        assert!(matches!(
            h.section_table(&img, &l),
            Err(Error::OutOfBounds { .. })
        ));
    }
    // entsize * count overflows u64 only when the cap is lifted: the product is checked, not wrapped.
    let mut s = Spec::elf64();
    s.shoff = 64;
    s.shnum = 0;
    s.shentsize = 0x8000;
    let mut img = s.image(64 + 64);
    // 0x8000 * 2^49 is 2^64: a wrapping product would be 0 and the table would seem to fit.
    s.put_shdr0(&mut img, 1 << 49, 0);
    let h = Header::parse(&img).unwrap();
    let lifted = Limits {
        max_sections: u64::MAX,
        ..Limits::default()
    };
    assert!(matches!(
        h.section_table(&img, &lifted),
        Err(Error::OutOfBounds { .. })
    ));
}

#[test]
fn max_values_in_every_offset_field() {
    for base in [Spec::elf32(), Spec::elf64()] {
        let mut s = base.clone();
        s.entry = u64::MAX;
        s.phoff = u64::MAX;
        s.shoff = u64::MAX;
        s.flags = u32::MAX;
        s.ehsize = u16::MAX;
        s.phentsize = u16::MAX;
        s.phnum = u16::MAX;
        s.shentsize = u16::MAX;
        s.shnum = u16::MAX;
        s.shstrndx = u16::MAX;
        s.machine = u16::MAX;
        s.etype = u16::MAX;
        s.eversion = u32::MAX;
        for img in [s.bytes(), s.image(4096)] {
            let h = Header::parse(&img).unwrap();
            let l = Limits::default();
            assert!(h.program_table(&img, &l).is_err());
            assert!(h.section_table(&img, &l).is_err());
            assert!(h.section_names_index(&img, &l).is_err());
            assert_ne!(h.violations(), Vec::new());
        }
        // The same with every byte 0xff after the identification.
        let mut raw = vec![0xffu8; 128];
        raw[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        raw[4] = base.class;
        raw[5] = 2;
        let h = Header::parse(&raw).unwrap();
        let _ = h.program_table(&raw, &Limits::default());
        let _ = h.section_table(&raw, &Limits::default());
        let _ = h.section_names_index(&raw, &Limits::default());
    }
}

#[test]
fn zero_divisors_never_panic() {
    // `p_align` is the only field this milestone uses as a divisor; 0, 1, huge and odd values never divide or wrap.
    // (`sh_entsize` and `nbucket` join with the symbol and hash rows.)
    for spec in all_specs() {
        for align in [
            0u64,
            1,
            2,
            3,
            0x1000,
            1 << 31,
            u64::MAX,
            1 << 63,
            (1 << 63) + 1,
        ] {
            for (vaddr, offset) in [
                (0u64, 0u64),
                (u64::MAX >> 32, 1),
                (0xffff_ffff, 0xffff_fffe),
            ] {
                let p = Ph {
                    p_type: PT_LOAD,
                    align,
                    vaddr,
                    offset,
                    filesz: 1,
                    memsz: 1,
                    ..Ph::default()
                };
                let img = spec.build(&[p, p], &[], DATA);
                let elf = Elf::parse(&img).unwrap();
                let _ = elf.violations();
            }
        }
        // Section headers with every alignment and entry size at its extremes.
        for x in [0u64, 1, u64::MAX] {
            let h = Sh {
                addralign: x,
                entsize: x,
                size: x,
                offset: x,
                ..Sh::default()
            };
            let img = spec.build(&[], &[Sh::default(), h], DATA);
            let elf = Elf::parse(&img).unwrap();
            let _ = elf.violations();
        }
    }
}

/// Runs every public reader over `bytes` and discards the results: the only claim is that none panics.
fn exercise(bytes: &[u8]) {
    let Ok(elf) = Elf::parse(bytes) else { return };
    let _ = elf.violations();
    let _ = elf.interp();
    if let Ok(phs) = elf.program_headers() {
        for ph in phs.iter() {
            let _ = elf.segment_bytes(&ph);
            let _ = (
                ph.type_name(),
                ph.type_class(),
                ph.type_name_for_machine(elf.header.machine),
            );
        }
        let _ = phs.get(u64::MAX);
    }
    if let Ok(shs) = elf.section_headers() {
        for sh in shs.iter() {
            let _ = elf.section_bytes(&sh);
            let _ = elf.section_name(&sh);
            let _ = elf.compression(&sh);
            let _ = elf.group(&sh).map(|g| g.map(|g| g.iter().count()));
            let _ = (elf.linked_section(&sh), elf.info_section(&sh));
            let _ = (sh.type_name(), sh.type_class(), sh.unnamed_flag_bits());
        }
        let _ = shs.get(u64::MAX);
    }
    exercise_m3(&elf);
}

/// A valid image that uses every structure the readers know: three segments and a dozen sections.
fn rich(spec: &Spec) -> Vec<u8> {
    let mut spec = spec.clone();
    spec.shstrndx = 1;
    let phs = [
        Ph {
            p_type: PT_INTERP,
            offset: DATA as u64,
            filesz: 8,
            ..Ph::default()
        },
        Ph {
            p_type: PT_LOAD,
            offset: 0,
            vaddr: 0x1000,
            filesz: 0x500,
            memsz: 0x600,
            align: 0x1000,
            flags: 5,
            ..Ph::default()
        },
        Ph {
            p_type: PT_NOTE,
            offset: DATA as u64 + 8,
            filesz: 16,
            ..Ph::default()
        },
    ];
    let d = DATA as u64;
    let shs = [
        Sh::default(),
        Sh {
            sh_type: SHT_STRTAB,
            offset: d + 32,
            size: 16,
            ..Sh::default()
        },
        Sh {
            sh_type: SHT_PROGBITS,
            name: 1,
            offset: d,
            size: 8,
            ..Sh::default()
        },
        Sh {
            sh_type: SHT_NOBITS,
            name: 3,
            offset: d,
            size: 100,
            ..Sh::default()
        },
        Sh {
            sh_type: SHT_GROUP,
            name: 5,
            offset: d + 48,
            size: 12,
            link: 5,
            ..Sh::default()
        },
        Sh {
            sh_type: SHT_SYMTAB,
            link: 1,
            info: 1,
            offset: d + 64,
            size: 24,
            ..Sh::default()
        },
        Sh {
            sh_type: SHT_REL,
            link: 5,
            info: 2,
            name: 7,
            offset: d + 96,
            size: 16,
            ..Sh::default()
        },
        Sh {
            sh_type: SHT_PROGBITS,
            flags: SHF_COMPRESSED,
            offset: d + 128,
            size: 40,
            ..Sh::default()
        },
    ];
    let mut img = spec.build(&phs, &shs, DATA + 256);
    img[DATA..DATA + 8].copy_from_slice(b"/lib/ld\0");
    img[DATA + 32..DATA + 48].copy_from_slice(b"\0.a\0.b\0.c\0.d\0\0\0\0");
    for (i, b) in img[DATA + 48..DATA + 60].iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap();
    }
    img
}

#[test]
fn truncation_and_bitflip_sweep_never_panics() {
    for spec in all_specs() {
        let img = rich(&spec);
        // The untouched image reads: the sweep starts from something that works.
        let elf = Elf::parse(&img).unwrap();
        assert_eq!(elf.program_headers().unwrap().len(), 3);
        assert_eq!(elf.section_headers().unwrap().len(), 8);
        exercise(&img);
        // Truncated at every length, so at every structure boundary.
        let mut parsed = 0;
        for n in 0..=img.len() {
            exercise(&img[..n]);
            parsed += usize::from(Elf::parse(&img[..n]).is_ok());
        }
        assert!(parsed > 0 && parsed <= img.len());
        // Every byte of the identification, header, tables and the start of the data, replaced by four values.
        let mut work = img.clone();
        for i in 0..DATA + 64 {
            let keep = work[i];
            for v in [0x00u8, 0x01, 0x80, 0xff] {
                work[i] = v;
                exercise(&work);
            }
            work[i] = keep;
        }
    }
}

/// The allocation half of `hostile.alloc` is measured in `elfobjkit-allocprobe/`, which needs a counting allocator and so
/// `unsafe`. Here: the same crafted counts give an error.
#[test]
fn crafted_counts_and_lengths_error_without_allocating() {
    for base in [Spec::elf32(), Spec::elf64()] {
        let mut s = base.clone();
        (s.phoff, s.phnum, s.shoff, s.shnum) = (64, 0xffff, 64, 0);
        let mut img = s.image(64 + usize::from(s.shentsize));
        s.put_shdr0(&mut img, u64::from(u32::MAX), 0);
        let h = Header::parse(&img).unwrap();
        assert!(h.program_table(&img, &Limits::default()).is_err());
        assert!(matches!(
            h.section_table(&img, &Limits::default()),
            Err(Error::TooMany { .. })
        ));
    }
}

/// Runs the M3 readers over every section and segment of `elf`; none may panic, and every walk is bounded.
fn exercise_m3(elf: &Elf<'_>) {
    const BOUND: usize = 100_000;
    if let Ok(shs) = elf.section_headers() {
        for sh in shs.iter() {
            if let Ok(Some(n)) = elf.section_notes(&sh) {
                let _ = n.take(BOUND).count();
            }
            if let Ok(Some(r)) = elf.relocations(&sh) {
                let _ = r.iter().take(BOUND).count();
                let _ = r.get(usize::MAX);
            }
            if let Ok(Some(h)) = elf.sysv_hash(&sh) {
                let _ = h.lookup(b"main", |_| false);
                let _ = h.lookup(b"", |_| true);
            }
            let _ = elf.string_table(&sh).map(|t| t.get(u64::MAX));
            let _ = elf.symbol_table(0);
            let _ = elf.section_by_name(b".dynamic");
        }
    }
    if let Ok(phs) = elf.program_headers() {
        for ph in phs.iter() {
            if let Ok(Some(n)) = elf.segment_notes(&ph) {
                let _ = n.take(BOUND).count();
            }
            let _ = elf.dynamic_from_segment(&ph);
        }
    }
    for t in [elf.symtab(), elf.dynsym()] {
        if let Ok(Some(t)) = t {
            for (i, sym) in (0u64..).zip(t.iter().take(BOUND)) {
                let _ = t.name(&sym);
                let _ = t.section_of(i, &sym);
            }
            let _ = t.violations();
        }
    }
    if let Ok(Some(d)) = elf.dynamic() {
        for e in d.iter().take(BOUND) {
            let _ = e.tag;
        }
        let _ = (d.flags(), d.init(), d.fini(), d.rela(), d.rel(), d.jmprel());
        let _ = (d.init_array(), d.fini_array(), d.preinit_array());
        let _ = elf.dynamic_strtab(&d);
        let _ = elf.needed(&d).take(BOUND).count();
        let _ = (elf.soname(&d), elf.rpath(&d), elf.runpath(&d));
        let _ = elf.sysv_hash_from_dynamic(&d);
    }
    let _ = elf.dynamic_violations();
    let _ = elf.symbol_violations();
    let _ = elf.relocation_violations();
    let _ = elf.string_table_violations();
}

/// A valid image with a dynamic section and segment, hash table, dynamic symbols, relocations and a note, all inside
/// one `PT_LOAD` whose virtual addresses equal the file offsets.
#[allow(clippy::too_many_lines)]
fn rich_m3(spec: &Spec) -> Vec<u8> {
    let mut spec = spec.clone();
    spec.shstrndx = 1;
    let d = DATA as u64;
    let total = DATA + 0x180;
    let (sym, rel, ent): (u64, u64, usize) = if spec.is32() {
        (16, 12, 8)
    } else {
        (24, 24, 16)
    };
    let phs = [
        Ph {
            p_type: PT_LOAD,
            offset: 0,
            vaddr: 0,
            filesz: total as u64,
            memsz: total as u64,
            align: 1,
            flags: 5,
            ..Ph::default()
        },
        Ph {
            p_type: PT_DYNAMIC,
            offset: d + 0xa0,
            vaddr: d + 0xa0,
            filesz: 6 * ent as u64,
            memsz: 6 * ent as u64,
            align: 1,
            ..Ph::default()
        },
        Ph {
            p_type: PT_NOTE,
            offset: d + 0x100,
            filesz: 24,
            memsz: 24,
            ..Ph::default()
        },
    ];
    let shs = [
        Sh::default(),
        Sh {
            sh_type: SHT_STRTAB,
            offset: d,
            size: 16,
            ..Sh::default()
        },
        Sh {
            sh_type: SHT_DYNSYM,
            name: 1,
            offset: d + 0x40,
            size: 2 * sym,
            link: 3,
            info: 1,
            entsize: sym,
            ..Sh::default()
        },
        Sh {
            sh_type: SHT_STRTAB,
            name: 2,
            offset: d + 0x20,
            size: 16,
            ..Sh::default()
        },
        Sh {
            sh_type: SHT_DYNAMIC,
            name: 3,
            offset: d + 0xa0,
            size: 6 * ent as u64,
            link: 3,
            entsize: ent as u64,
            ..Sh::default()
        },
        Sh {
            sh_type: SHT_HASH,
            name: 4,
            offset: d + 0x80,
            size: 20,
            link: 2,
            ..Sh::default()
        },
        Sh {
            sh_type: SHT_NOTE,
            name: 5,
            offset: d + 0x100,
            size: 24,
            ..Sh::default()
        },
        Sh {
            sh_type: SHT_RELA,
            name: 6,
            offset: d + 0x120,
            size: 2 * rel,
            link: 2,
            info: 4,
            entsize: rel,
            ..Sh::default()
        },
    ];
    let mut img = spec.build(&phs, &shs, total);
    img[DATA..DATA + 16].copy_from_slice(b"\0.a\0.b\0.c\0.d\0.e\0");
    img[DATA + 0x20..DATA + 0x30].copy_from_slice(b"\0libx.so\0y.so\0\0\0");
    // Hash: nbucket 1, nchain 2, bucket[0] 1, chain[0] 0, chain[1] 1 (a self-loop).
    for (i, w) in [1u64, 2, 1, 0, 1].iter().enumerate() {
        spec.put(&mut img, DATA + 0x80 + 4 * i, *w, 4);
    }
    // Dynamic: NEEDED 1, SONAME 6, STRTAB, STRSZ, HASH, NULL.
    let tags: [(u64, u64); 6] = [
        (1, 1),
        (14, 6),
        (5, d + 0x20),
        (10, 16),
        (4, d + 0x80),
        (0, 0),
    ];
    for (i, (t, v)) in tags.iter().enumerate() {
        let at = DATA + 0xa0 + i * ent;
        spec.put(&mut img, at, *t, ent / 2);
        spec.put(&mut img, at + ent / 2, *v, ent / 2);
    }
    // One note: namesz 4, descsz 4, type 1, "GNU\0", 4 bytes.
    for (i, w) in [4u64, 4, 1].iter().enumerate() {
        spec.put(&mut img, DATA + 0x100 + 4 * i, *w, 4);
    }
    img[DATA + 0x10c..DATA + 0x110].copy_from_slice(b"GNU\0");
    img
}

#[test]
fn m3_readers_survive_truncation_and_bit_flips() {
    for spec in all_specs() {
        let img = rich_m3(&spec);
        let elf = Elf::parse(&img).unwrap();
        // The untouched image really reaches every M3 reader.
        assert!(elf.dynamic().unwrap().is_some());
        assert_eq!(elf.dynsym().unwrap().unwrap().len(), 2);
        assert_eq!(elf.needed(&elf.dynamic().unwrap().unwrap()).count(), 1);
        exercise(&img);
        for n in 0..=img.len() {
            exercise(&img[..n]);
        }
        let mut work = img.clone();
        for i in 0..img.len() {
            let keep = work[i];
            for v in [0x00u8, 0x01, 0x80, 0xff] {
                work[i] = v;
                exercise(&work);
            }
            work[i] = keep;
        }
    }
}

#[test]
fn degenerate_notes_dynamic_and_hash_terminate() {
    for spec in all_specs() {
        // Notes: a section of zero-size notes (12 bytes each) ends at the section end, one note per 12 bytes at most; a
        // section of maximal sizes errors once and stops.
        let n = 4096usize;
        let note = Sh {
            sh_type: SHT_NOTE,
            offset: DATA as u64,
            size: n as u64,
            ..Sh::default()
        };
        let mut img = spec.build(&[], &[Sh::default(), note], DATA + n);
        let elf = Elf::parse(&img).unwrap();
        let sh = elf.section_headers().unwrap().get(1).unwrap();
        let walked = elf
            .section_notes(&sh)
            .unwrap()
            .unwrap()
            .take(100_000)
            .count();
        // 341 whole notes, then the 4 bytes left over give one error item.
        assert!(walked <= n / 12 + 1, "{walked} notes in {n} bytes");
        // The cap, lowered, is an error and the walk ends.
        let low = Limits {
            max_notes: 3,
            ..Limits::default()
        };
        let elf3 = Elf::parse_with(&img, &low).unwrap();
        let sh3 = elf3.section_headers().unwrap().get(1).unwrap();
        let items: Vec<_> = elf3
            .section_notes(&sh3)
            .unwrap()
            .unwrap()
            .take(100)
            .collect();
        assert!(
            items.len() <= 4 && matches!(items.last(), Some(Err(Error::TooMany { .. }))),
            "{items:?}"
        );
        // Maximal name and descriptor sizes.
        for b in &mut img[DATA..DATA + 12] {
            *b = 0xff;
        }
        let elf = Elf::parse(&img).unwrap();
        let sh = elf.section_headers().unwrap().get(1).unwrap();
        let v: Vec<_> = elf.section_notes(&sh).unwrap().unwrap().take(100).collect();
        assert_eq!(v.len(), 1);
        assert!(v[0].is_err());

        // Dynamic: entries with a non-NULL tag to the end of the bytes end at the end; the lowered cap is an error.
        let ent = if spec.is32() { 8usize } else { 16 };
        let dynsec = Sh {
            sh_type: SHT_DYNAMIC,
            offset: DATA as u64,
            size: (100 * ent) as u64,
            ..Sh::default()
        };
        let mut img = spec.build(&[], &[Sh::default(), dynsec], DATA + 100 * ent);
        for i in 0..100 {
            spec.put(&mut img, DATA + i * ent, 1, ent / 2);
        }
        let elf = Elf::parse(&img).unwrap();
        let d = elf.dynamic().unwrap().unwrap();
        assert_eq!(d.iter().take(1000).count(), 100);
        let low = Limits {
            max_dynamic_entries: 10,
            ..Limits::default()
        };
        let elf = Elf::parse_with(&img, &low).unwrap();
        assert!(matches!(elf.dynamic(), Err(Error::TooMany { .. })));

        // Hash: a chain that points at itself is walked at most nchain times; nbucket 0 never divides; claimed counts
        // beyond the section are refused.
        let hash = Sh {
            sh_type: SHT_HASH,
            offset: DATA as u64,
            size: 20,
            ..Sh::default()
        };
        let mut img = spec.build(&[], &[Sh::default(), hash], DATA + 64);
        for (i, w) in [1u64, 2, 1, 0, 1].iter().enumerate() {
            spec.put(&mut img, DATA + 4 * i, *w, 4);
        }
        let elf = Elf::parse(&img).unwrap();
        let sh = elf.section_headers().unwrap().get(1).unwrap();
        let h = elf.sysv_hash(&sh).unwrap().unwrap();
        let mut calls = 0u32;
        assert_eq!(
            h.lookup(b"name", |_| {
                calls += 1;
                false
            }),
            None
        );
        assert!(calls <= 2, "{calls} probes for nchain 2");
        spec.put(&mut img, DATA, 0, 4); // nbucket 0
        let elf = Elf::parse(&img).unwrap();
        let sh = elf.section_headers().unwrap().get(1).unwrap();
        if let Ok(Some(h)) = elf.sysv_hash(&sh) {
            assert_eq!(h.lookup(b"name", |_| true), None);
        }
        spec.put(&mut img, DATA, 1, 4);
        spec.put(&mut img, DATA + 4, 0xffff_ffff, 4); // nchain far beyond the section
        let elf = Elf::parse(&img).unwrap();
        let sh = elf.section_headers().unwrap().get(1).unwrap();
        assert!(elf.sysv_hash(&sh).is_err());
    }
}
