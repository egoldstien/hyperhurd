//! Tests for the `phdr.*` rows of `ROADMAP.md` (program headers). Images are hand-built from `docs/sources.md` E2
//! and E22 with the offsets written out in `tests/common/mod.rs`; none is from a real file.

#[allow(dead_code)]
mod common;

use common::{DATA, Ph, Spec, all_specs};
use elfobjkit::phdr::{
    PT_DYNAMIC, PT_INTERP, PT_LOAD, PT_NOTE, PT_NULL, PT_PHDR, PT_SHLIB, PT_TLS,
};
use elfobjkit::{Elf, Error, ProgramHeader, SegmentTypeClass, Violation};

fn load(vaddr: u64, offset: u64) -> Ph {
    Ph {
        p_type: PT_LOAD,
        flags: 5,
        offset,
        vaddr,
        filesz: 0x10,
        memsz: 0x10,
        align: 1,
        ..Ph::default()
    }
}

fn ph_of(p: &Ph) -> ProgramHeader {
    ProgramHeader {
        p_type: p.p_type,
        flags: p.flags,
        offset: p.offset,
        vaddr: p.vaddr,
        paddr: p.paddr,
        filesz: p.filesz,
        memsz: p.memsz,
        align: p.align,
    }
}

fn violations(spec: &Spec, phs: &[Ph]) -> Vec<Violation> {
    // Big enough for every segment the rule tests describe, so none is also reported unreadable.
    let img = spec.build(phs, &[], 0x2000);
    Elf::parse(&img).unwrap().violations()
}

#[test]
fn elf32_phdr_fields() {
    for spec in [Spec::elf32(), Spec::elf32().msb()] {
        let a = Ph {
            p_type: 1,
            flags: 0x0a0b_0c0d,
            offset: 0x11,
            vaddr: 0x2233_4455,
            paddr: 0x66,
            filesz: 0x77,
            memsz: 0x88,
            align: 0x99,
        };
        let b = Ph {
            p_type: 0x6474_e550,
            offset: 0x1234_5678,
            ..a
        };
        let img = spec.build(&[a, b], &[], DATA);
        let elf = Elf::parse(&img).unwrap();
        let phs = elf.program_headers().unwrap();
        assert_eq!(phs.len(), 2);
        assert_eq!(phs.get(0), Some(ph_of(&a)));
        assert_eq!(phs.get(1), Some(ph_of(&b)));
        assert_eq!(phs.get(2), None);
        assert_eq!(phs.iter().count(), 2);
    }
}

#[test]
fn elf64_phdr_fields_flags_second() {
    for spec in [Spec::elf64(), Spec::elf64().msb()] {
        let a = Ph {
            p_type: 1,
            flags: 0x0a0b_0c0d,
            offset: 0x1122_3344_5566_7788,
            vaddr: 0x99aa_bbcc_ddee_ff00,
            paddr: 0x0102_0304_0506_0708,
            filesz: 0x1111_2222_3333_4444,
            memsz: 0x5555_6666_7777_8888,
            align: 0x9999_aaaa_bbbb_cccc,
        };
        let b = Ph {
            p_type: 2,
            flags: 7,
            ..a
        };
        let img = spec.build(&[a, b], &[], DATA);
        let elf = Elf::parse(&img).unwrap();
        let phs = elf.program_headers().unwrap();
        assert_eq!(phs.get(0), Some(ph_of(&a)));
        assert_eq!(phs.get(1), Some(ph_of(&b)));
        // p_flags sits second in ELF64 (E2): bytes 4 to 8 of the first entry, in the file's byte order.
        let at = 64;
        let raw = u32::from_le_bytes(img[at + 4..at + 8].try_into().unwrap());
        let raw = if spec.data == 2 {
            raw.swap_bytes()
        } else {
            raw
        };
        assert_eq!(raw, 0x0a0b_0c0d);
        assert_eq!(phs.get(0).unwrap().permissions(), (true, false, true));
        assert_eq!(phs.get(1).unwrap().permissions(), (true, true, true));
    }
}

#[test]
fn types_0_to_7_named() {
    let names = [
        (PT_NULL, "NULL"),
        (PT_LOAD, "LOAD"),
        (PT_DYNAMIC, "DYNAMIC"),
        (PT_INTERP, "INTERP"),
        (PT_NOTE, "NOTE"),
        (PT_SHLIB, "SHLIB"),
        (PT_PHDR, "PHDR"),
        (PT_TLS, "TLS"),
    ];
    for (i, (t, n)) in names.into_iter().enumerate() {
        assert_eq!(t as usize, i);
        let p = ph_of(&Ph {
            p_type: t,
            ..Ph::default()
        });
        assert_eq!(p.type_name(), Some(n));
        assert_eq!(p.type_class(), SegmentTypeClass::Standard);
    }
    let p = ph_of(&Ph {
        p_type: 8,
        ..Ph::default()
    });
    assert_eq!(p.type_name(), None);
    assert_eq!(p.type_class(), SegmentTypeClass::Reserved);
}

#[test]
fn ranges_are_classified() {
    let cases = [
        (0x5fff_ffff, SegmentTypeClass::Reserved),
        (0x6000_0000, SegmentTypeClass::OsSpecific),
        (0x6fff_ffff, SegmentTypeClass::OsSpecific),
        (0x7000_0000, SegmentTypeClass::ProcessorSpecific),
        (0x7fff_ffff, SegmentTypeClass::ProcessorSpecific),
        (0x8000_0000, SegmentTypeClass::Reserved),
    ];
    for (t, c) in cases {
        let p = ph_of(&Ph {
            p_type: t,
            ..Ph::default()
        });
        assert_eq!(p.type_class(), c, "type {t:#x}");
        assert_eq!(p.type_name(), None);
    }
}

#[test]
fn gnu_eh_frame_named_for_x86_64_only() {
    let eh = ph_of(&Ph {
        p_type: 0x6474_e550,
        ..Ph::default()
    });
    assert_eq!(eh.type_name(), None);
    assert_eq!(eh.type_name_for_machine(62), Some("GNU_EH_FRAME"));
    assert_eq!(eh.type_name_for_machine(3), None);
    assert_eq!(eh.type_name_for_machine(183), None);
    let un = ph_of(&Ph {
        p_type: 0x6464_e550,
        ..Ph::default()
    });
    assert_eq!(un.type_name_for_machine(62), Some("SUNW_UNWIND"));
    assert_eq!(un.type_name_for_machine(40), None);
    // AArch64 names (X4) only under machine 183.
    for (t, n) in [
        (0x7000_0000, "AARCH64_ARCHEXT"),
        (0x7000_0001, "AARCH64_UNWIND"),
        (0x7000_0002, "AARCH64_MEMTAG_MTE"),
    ] {
        let p = ph_of(&Ph {
            p_type: t,
            ..Ph::default()
        });
        assert_eq!(p.type_name_for_machine(183), Some(n));
        assert_eq!(p.type_name_for_machine(62), None);
    }
    // Standard names survive on every machine.
    let l = ph_of(&Ph {
        p_type: PT_LOAD,
        ..Ph::default()
    });
    assert_eq!(l.type_name_for_machine(62), Some("LOAD"));
    assert_eq!(l.type_name_for_machine(183), Some("LOAD"));
}

#[test]
fn segment_bytes_within_the_buffer() {
    for spec in all_specs() {
        let a = Ph {
            p_type: PT_LOAD,
            offset: DATA as u64,
            filesz: 5,
            memsz: 5,
            align: 1,
            ..Ph::default()
        };
        let b = Ph {
            p_type: PT_NOTE,
            offset: DATA as u64 + 5,
            filesz: 0,
            ..Ph::default()
        };
        let mut img = spec.build(&[a, b], &[], DATA + 16);
        img[DATA..DATA + 5].copy_from_slice(b"hello");
        let elf = Elf::parse(&img).unwrap();
        let phs = elf.program_headers().unwrap();
        assert_eq!(elf.segment_bytes(&phs.get(0).unwrap()).unwrap(), b"hello");
        assert_eq!(elf.segment_bytes(&phs.get(1).unwrap()).unwrap(), b"");
    }
}

#[test]
fn segment_past_the_buffer_is_refused_on_access() {
    for spec in all_specs() {
        let total = DATA + 16;
        let good = Ph {
            p_type: PT_LOAD,
            offset: DATA as u64,
            filesz: 16,
            memsz: 16,
            align: 1,
            ..Ph::default()
        };
        let bad = Ph {
            p_type: PT_NOTE,
            offset: DATA as u64,
            filesz: 17,
            ..Ph::default()
        };
        let img = spec.build(&[good, bad], &[], total);
        let elf = Elf::parse(&img).unwrap();
        let phs = elf.program_headers().unwrap();
        assert_eq!(elf.segment_bytes(&phs.get(0).unwrap()).unwrap().len(), 16);
        assert!(matches!(
            elf.segment_bytes(&phs.get(1).unwrap()),
            Err(Error::OutOfBounds {
                what: "segment",
                ..
            })
        ));
        // The other segment is still readable and the file still parses.
        assert_eq!(elf.segment_bytes(&phs.get(0).unwrap()).unwrap().len(), 16);
    }
}

#[test]
fn offset_plus_size_overflow_is_refused() {
    let spec = Spec::elf64();
    for (offset, filesz) in [
        (u64::MAX - 1, 4),
        (0, u64::MAX),
        (u64::MAX, u64::MAX),
        (u64::MAX, 0),
        (1 << 63, 1 << 63),
    ] {
        let p = Ph {
            p_type: PT_NOTE,
            offset,
            filesz,
            ..Ph::default()
        };
        let img = spec.build(&[p], &[], DATA);
        let elf = Elf::parse(&img).unwrap();
        let phs = elf.program_headers().unwrap();
        assert!(
            matches!(
                elf.segment_bytes(&phs.get(0).unwrap()),
                Err(Error::OutOfBounds { .. })
            ),
            "offset {offset:#x} size {filesz:#x}"
        );
    }
}

#[test]
fn filesz_above_memsz_is_reported() {
    for spec in all_specs() {
        let mut p = load(0x1000, 0);
        p.filesz = 11;
        p.memsz = 10;
        assert_eq!(
            violations(&spec, &[p]),
            vec![Violation::FileSizeAboveMemSize { index: 0 }]
        );
        p.filesz = 10;
        assert_eq!(violations(&spec, &[p]), Vec::new());
        // The rule is for PT_LOAD only.
        let n = Ph {
            p_type: PT_NOTE,
            filesz: 99,
            memsz: 1,
            ..Ph::default()
        };
        assert_eq!(violations(&spec, &[n]), Vec::new());
    }
}

#[test]
fn load_order_violation_is_reported() {
    for spec in all_specs() {
        let (a, b) = (load(0x2000, 0), load(0x1000, 0));
        assert_eq!(
            violations(&spec, &[a, b]),
            vec![Violation::LoadNotAscending { index: 1 }]
        );
        // Ascending, and equal addresses, are fine; other types between the loads do not matter.
        assert_eq!(violations(&spec, &[b, a]), Vec::new());
        assert_eq!(violations(&spec, &[a, a]), Vec::new());
        let n = Ph {
            p_type: PT_NOTE,
            vaddr: 0x10,
            ..Ph::default()
        };
        assert_eq!(
            violations(&spec, &[a, n, b]),
            vec![Violation::LoadNotAscending { index: 2 }]
        );
        assert_eq!(violations(&spec, &[a, n]), Vec::new());
    }
}

#[test]
fn interp_and_phdr_rules_are_reported() {
    let spec = Spec::elf64();
    let i = Ph {
        p_type: PT_INTERP,
        filesz: 1,
        ..Ph::default()
    };
    let h = Ph {
        p_type: PT_PHDR,
        ..Ph::default()
    };
    let l = load(0x1000, 0);
    assert_eq!(
        violations(&spec, &[i, i]),
        vec![Violation::InterpRepeated { index: 1 }]
    );
    assert_eq!(
        violations(&spec, &[l, i]),
        vec![Violation::InterpAfterLoad { index: 1 }]
    );
    assert_eq!(
        violations(&spec, &[h, h]),
        vec![Violation::PhdrRepeated { index: 1 }]
    );
    assert_eq!(
        violations(&spec, &[l, h]),
        vec![Violation::PhdrAfterLoad { index: 1 }]
    );
    assert_eq!(violations(&spec, &[h, i, l]), Vec::new());
    // Both at once: a second interpreter after a load.
    assert_eq!(
        violations(&spec, &[i, l, i]),
        vec![
            Violation::InterpRepeated { index: 2 },
            Violation::InterpAfterLoad { index: 2 }
        ]
    );
}

#[test]
fn align_rules_are_reported_and_zero_never_divides() {
    let spec = Spec::elf64();
    let with = |align: u64, vaddr: u64, offset: u64| Ph {
        offset,
        vaddr,
        align,
        ..load(0, 0)
    };
    // 0 and 1 mean no alignment; neither divides.
    assert_eq!(violations(&spec, &[with(0, 0x1234, 0x77)]), Vec::new());
    assert_eq!(violations(&spec, &[with(1, 0x1234, 0x77)]), Vec::new());
    // A power of two with congruent vaddr and offset is fine, otherwise reported.
    assert_eq!(
        violations(&spec, &[with(0x1000, 0x40_1010, 0x1010)]),
        Vec::new()
    );
    assert_eq!(
        violations(&spec, &[with(0x1000, 0x40_1010, 0x1020)]),
        vec![Violation::AlignNotCongruent { index: 0 }]
    );
    // Not a power of two.
    assert_eq!(
        violations(&spec, &[with(3, 0, 0)]),
        vec![Violation::BadAlign { index: 0 }]
    );
    assert_eq!(
        violations(&spec, &[with(u64::MAX, 0, 0)]),
        vec![Violation::BadAlign { index: 0 }]
    );
    // The largest power of two, with and without congruence.
    assert_eq!(violations(&spec, &[with(1 << 63, 0, 0)]), Vec::new());
    assert_eq!(
        violations(&spec, &[with(1 << 63, 4, 0)]),
        vec![Violation::AlignNotCongruent { index: 0 }]
    );
    // A bad alignment on a non-load segment is reported too.
    let n = Ph {
        p_type: PT_NOTE,
        align: 6,
        ..Ph::default()
    };
    assert_eq!(
        violations(&spec, &[n]),
        vec![Violation::BadAlign { index: 0 }]
    );
}

#[test]
fn interp_path_is_nul_bounded() {
    for spec in all_specs() {
        let i = Ph {
            p_type: PT_INTERP,
            offset: DATA as u64,
            filesz: 15,
            ..Ph::default()
        };
        let mut img = spec.build(&[i], &[], DATA + 32);
        img[DATA..DATA + 15].copy_from_slice(b"/lib/ld.so\0junk");
        let elf = Elf::parse(&img).unwrap();
        assert_eq!(elf.interp().unwrap(), Some(&b"/lib/ld.so"[..]));
        // A path that is only the terminator is the empty path.
        img[DATA] = 0;
        assert_eq!(Elf::parse(&img).unwrap().interp().unwrap(), Some(&b""[..]));
        // An empty segment (real Go test files have one) is an empty path, not a missing terminator.
        let empty = Ph { filesz: 0, ..i };
        let img = spec.build(&[empty], &[], DATA + 32);
        assert_eq!(Elf::parse(&img).unwrap().interp().unwrap(), Some(&b""[..]));
        // No PT_INTERP, no path; the first PT_INTERP is the one used.
        let l = load(0x1000, 0);
        let img = spec.build(&[l], &[], DATA);
        assert_eq!(Elf::parse(&img).unwrap().interp().unwrap(), None);
        let i2 = Ph {
            offset: DATA as u64 + 16,
            filesz: 4,
            ..i
        };
        let mut img = spec.build(&[i, i2], &[], DATA + 32);
        img[DATA..DATA + 4].copy_from_slice(b"/a\0\0");
        img[DATA + 16..DATA + 20].copy_from_slice(b"/b\0\0");
        assert_eq!(
            Elf::parse(&img).unwrap().interp().unwrap(),
            Some(&b"/a"[..])
        );
    }
}

#[test]
fn interp_without_nul_is_refused() {
    for spec in all_specs() {
        let i = Ph {
            p_type: PT_INTERP,
            offset: DATA as u64,
            filesz: 7,
            ..Ph::default()
        };
        let mut img = spec.build(&[i], &[], DATA + 32);
        // A NUL right after the segment must not be found: the search stays inside the segment.
        img[DATA..DATA + 7].copy_from_slice(b"/lib/ld");
        img[DATA + 7] = 0;
        let elf = Elf::parse(&img).unwrap();
        assert_eq!(
            elf.interp(),
            Err(Error::Unterminated {
                what: "interpreter path"
            })
        );
        // A segment past the buffer is an out-of-bounds error, not a read.
        let j = Ph {
            filesz: 1 << 20,
            ..i
        };
        let img = spec.build(&[j], &[], DATA + 32);
        assert!(matches!(
            Elf::parse(&img).unwrap().interp(),
            Err(Error::OutOfBounds { .. })
        ));
    }
}

#[test]
fn empty_interp_and_dynamic_segments_are_reported() {
    // A segment that names a path or an array but holds no bytes (found in two Go test files; readelf says it finds no
    // interpreter name). Read without error, reported as a violation, and only for these two types.
    for spec in all_specs() {
        let i = Ph {
            p_type: PT_INTERP,
            ..Ph::default()
        };
        let d = Ph {
            p_type: PT_DYNAMIC,
            ..Ph::default()
        };
        let note = Ph {
            p_type: PT_NOTE,
            ..Ph::default()
        };
        assert_eq!(
            violations(&spec, &[i, d, note]),
            vec![
                Violation::EmptyInterpSegment { index: 0 },
                Violation::EmptyDynamicSegment { index: 1 },
                // An empty array also has no DT_NULL.
                Violation::DynamicNotTerminated,
            ]
        );
        let img = spec.build(&[i], &[], DATA);
        assert_eq!(Elf::parse(&img).unwrap().interp().unwrap(), Some(&b""[..]));
        // With bytes (a path of one NUL, one all-zero `DT_NULL` entry) neither is reported.
        let full_i = Ph {
            filesz: 1,
            offset: DATA as u64,
            ..i
        };
        let full_d = Ph {
            filesz: 16,
            offset: DATA as u64,
            ..d
        };
        let img = spec.build(&[full_i, full_d], &[], DATA + 32);
        assert_eq!(Elf::parse(&img).unwrap().violations(), Vec::new());
    }
}
