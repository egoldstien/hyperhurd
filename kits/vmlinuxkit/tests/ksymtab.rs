//! Tests for the `ksymtab` rows of `ROADMAP.md`. The synthetic images come from `common/ksymtab.rs`, typed from
//! the descriptions and not from the reader. The real-kernel tests are ignored by default: they read
//! `VMLINUXKIT_REAL_VMLINUX` (an uncompressed `vmlinux` with section headers) and, for names and addresses,
//! `VMLINUXKIT_REAL_SYSTEM_MAP`.
#![allow(
    clippy::assert_is_empty,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::too_many_lines
)]

#[path = "common/ksymtab.rs"]
mod emit;

use std::collections::{BTreeMap, BTreeSet};

use emit::{Crcs, Image, Names, Opts, Shape, Split, Sym, build, build_with};
use vmlinuxkit::{
    CrcState, Endian, EntryLayout, Error, Export, KsymImage, Ksymtab, MAX_EXPORTS, MIN_RUN, Method,
    Vmlinux, find_ksym_strings,
};

fn image(bytes: &[u8]) -> KsymImage<'_> {
    KsymImage::from_vmlinux(bytes, &Vmlinux::parse(bytes).unwrap()).unwrap()
}

fn search(bytes: &[u8]) -> Result<Ksymtab<'_>, Error> {
    Ksymtab::search(&image(bytes))
}

fn layout_of(shape: Shape) -> EntryLayout {
    match shape {
        Shape::Prel12 => EntryLayout::Prel32Namespace,
        Shape::Prel8 => EntryLayout::Prel32,
        Shape::Abs3 => EntryLayout::AbsoluteNamespace,
        Shape::Abs2 => EntryLayout::Absolute,
    }
}

/// Every export of `k` is the emitter's, in order.
fn assert_exports(k: &Ksymtab<'_>, img: &Image, o: Opts, what: &str) {
    let got: Vec<Export<'_>> = k.exports().collect();
    assert_eq!(got.len(), img.syms.len(), "{what}: count");
    assert_eq!(k.len(), img.syms.len(), "{what}: len");
    assert_eq!(k.layout(), layout_of(o.shape), "{what}: layout");
    let base = if o.bits == 64 {
        emit::BASE64
    } else {
        emit::BASE32
    };
    for (i, (e, s)) in got.iter().zip(&img.syms).enumerate() {
        let entry = base + (img.ksymtab - emit::SEG + i * img.entry_size) as u64;
        assert_eq!(e.entry, entry, "{what}: entry {i}");
        assert_eq!(e.name, s.name.as_bytes(), "{what}: name {i}");
        assert_eq!(e.value, s.value, "{what}: value of {}", s.name);
        assert_eq!(
            e.namespace,
            s.ns.as_deref().map(str::as_bytes),
            "{what}: namespace of {}",
            s.name
        );
        let crc = matches!(o.crcs, Crcs::Literal | Crcs::Relative | Crcs::Pointer).then_some(s.crc);
        assert_eq!(e.crc, crc, "{what}: crc of {}", s.name);
        let gpl = (o.split != Split::One).then_some(s.gpl);
        assert_eq!(e.gpl_only, gpl, "{what}: gpl of {}", s.name);
    }
}

/// Every variant the descriptions give.
fn variants() -> Vec<Opts> {
    let mut all = Vec::new();
    for bits in [32u8, 64] {
        for be in [false, true] {
            for shape in [Shape::Prel12, Shape::Prel8, Shape::Abs3, Shape::Abs2] {
                for crcs in [Crcs::None, Crcs::Literal, Crcs::Relative, Crcs::Pointer] {
                    for split in [Split::One, Split::Two, Split::Flags] {
                        let prel = matches!(shape, Shape::Prel12 | Shape::Prel8);
                        let machine = match (prel, bits, be) {
                            // Only x86 and arm64 have place-relative entries.
                            (true, 32, false) => 3,
                            (true, 64, false) => 62,
                            (true, _, true) => 183,
                            (true, ..) => unreachable!(),
                            // powerpc, the only user of relative CRCs.
                            (false, 32, _) => 20,
                            (false, ..) => 21,
                        };
                        // Relative CRCs exist only on powerpc, which has absolute entries.
                        if crcs == Crcs::Relative && prel {
                            continue;
                        }
                        // `unsigned long` slots are older than place-relative entries; on 32 bits they are
                        // `Literal`.
                        if crcs == Crcs::Pointer && (prel || bits == 32 || split == Split::Flags) {
                            continue;
                        }
                        all.push(Opts {
                            bits,
                            be,
                            shape,
                            crcs,
                            split,
                            machine,
                            names: Names::Stripped,
                            empty_ns_string: matches!(shape, Shape::Prel12),
                        });
                    }
                }
            }
        }
    }
    all
}

#[test]
fn ksymtab_synthetic() {
    let all = variants();
    assert!(all.len() > 100);
    for o in all {
        let img = build(o);
        let what = format!("{o:?}");
        let k = search(&img.bytes).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(k.method(), Method::Search);
        let state = if o.crcs == Crcs::None {
            CrcState::Absent
        } else {
            CrcState::Found
        };
        assert_eq!(k.crc_state(), state, "{what}");
        assert_eq!(k.stray_entries(), 0, "{what}");
        assert_exports(&k, &img, o, &what);
        // The same image with section headers, read by name and by symbol.
        for names in [Names::Sections, Names::Symbols] {
            let o = Opts { names, ..o };
            let img = build(o);
            let k = Ksymtab::from_sections(&img.bytes)
                .unwrap_or_else(|e| panic!("{what} {names:?}: {e}"));
            assert_eq!(k.method(), Method::Sections);
            assert_eq!(k.crc_state(), state, "{what} {names:?}");
            assert_exports(&k, &img, o, &what);
        }
    }
}

#[test]
fn ksymtab_layout() {
    for (shape, machine) in [
        (Shape::Prel12, 62),
        (Shape::Prel8, 62),
        (Shape::Abs3, 62),
        (Shape::Abs2, 40),
    ] {
        let o = Opts {
            shape,
            machine,
            empty_ns_string: shape == Shape::Prel12,
            ..Opts::default()
        };
        let img = build(o);
        let k = search(&img.bytes).unwrap();
        assert_eq!(k.layout(), layout_of(shape));
        assert_eq!(k.entry_size(), img.entry_size, "{shape:?}");
    }
    assert_eq!(EntryLayout::Prel32Namespace.size(32), 12);
    assert_eq!(EntryLayout::Prel32.size(64), 8);
    assert_eq!(EntryLayout::AbsoluteNamespace.size(64), 24);
    assert_eq!(EntryLayout::Absolute.size(32), 8);
    // The machine is a hint: arm has no place-relative entries, so the same bytes hold no table.
    for shape in [Shape::Prel12, Shape::Prel8] {
        let img = build(Opts {
            shape,
            machine: 40,
            empty_ns_string: false,
            ..Opts::default()
        });
        assert_eq!(search(&img.bytes).err(), Some(Error::Missing), "{shape:?}");
    }
}

#[test]
fn ksymtab_resolve() {
    let o = Opts::default();
    let img = build(o);
    let k = search(&img.bytes).unwrap();
    let by_name: BTreeMap<&[u8], Export<'_>> = k.exports().map(|e| (e.name, e)).collect();
    // A value in `.bss`, past the file bytes; a name that is the tail of another; a namespace with punctuation.
    assert_eq!(by_name[&b"jiffies"[..]].value, emit::BASE64 + 0x5000);
    assert_eq!(by_name[&b"kfree"[..]].name, b"kfree");
    let ns: Vec<_> = by_name.values().filter_map(|e| e.namespace).collect();
    assert!(ns.contains(&&b"CRYPTO"[..]));
    assert!(ns.contains(&&b"module:kvm-intel,kvm-amd"[..]));
    // Both ways of saying "no namespace" (a null field, an empty string).
    for empty_ns_string in [false, true] {
        let img = build(Opts {
            empty_ns_string,
            ..o
        });
        let k = search(&img.bytes).unwrap();
        assert_exports(&k, &img, o, "empty namespace");
    }
    // A value outside the image ends the table there.
    let mut bytes = img.bytes.clone();
    let at = img.ksymtab + 20 * img.entry_size;
    bytes[at..at + 4].copy_from_slice(&0x4000_0000u32.to_le_bytes());
    let k = search(&bytes).unwrap();
    assert_eq!(k.len(), 20);
    // A name pointing at a byte that cannot start an identifier does too.
    let mut bytes = img.bytes.clone();
    let field = img.ksymtab + 30 * img.entry_size + 4;
    let text_byte = emit::SEG as i64 - field as i64;
    bytes[field..field + 4].copy_from_slice(&(text_byte as i32).to_le_bytes());
    let k = search(&bytes).unwrap();
    assert_eq!(k.len(), 30);
}

/// The raw image of an s390 kernel before v7.0 holds zero in the value of some `__ksymtab` entries (Alpine
/// 6.1.175 s390x: 341 of 7895, in text and data). An absolute entry between valued ones whose name resolves is
/// still an entry, with value 0; a place-relative word is never zero.
#[test]
fn ksymtab_unrelocated_value() {
    let o = Opts {
        be: true,
        shape: Shape::Abs3,
        crcs: Crcs::Literal,
        split: Split::Two,
        machine: 22,
        ..Opts::default()
    };
    let img = build(o);
    let mut bytes = img.bytes.clone();
    for i in [3, 40, 70] {
        let at = img.ksymtab + i * img.entry_size;
        bytes[at..at + 8].fill(0);
    }
    let k = search(&bytes).unwrap();
    assert_eq!(k.len(), img.syms.len());
    assert_eq!(k.layout(), EntryLayout::AbsoluteNamespace);
    for (i, (e, s)) in k.exports().zip(&img.syms).enumerate() {
        assert_eq!(e.name, s.name.as_bytes());
        let zero = [3, 40, 70].contains(&i);
        assert_eq!(e.value, if zero { 0 } else { s.value }, "{}", s.name);
    }
    // Zero entries at the edges of a table are not told from what lies beside it: the table ends before them.
    let last = img.ksymtab + (img.first - 1) * img.entry_size;
    bytes[last..last + 8].fill(0);
    let k = search(&bytes).unwrap();
    assert!(
        k.len() < img.syms.len(),
        "the table ends before the zero entry"
    );
    assert!(k.stray_entries() >= 1);
    // The same at the start: the table begins at the first entry with a value.
    let mut bytes = img.bytes.clone();
    bytes[img.ksymtab..img.ksymtab + 8].fill(0);
    let k = search(&bytes).unwrap();
    assert_eq!(k.tables()[0].offset, img.ksymtab + img.entry_size);
    // A zero word of a place-relative entry points at itself, which is no symbol: the table ends there.
    let img = build(Opts::default());
    let mut bytes = img.bytes.clone();
    let at = img.ksymtab + 20 * img.entry_size;
    bytes[at..at + 4].fill(0);
    assert_eq!(search(&bytes).unwrap().len(), 20);
}

/// A flat image resolves place-relative entries whatever base is assumed, and absolute ones only at the right one.
#[test]
fn ksymtab_flat() {
    let o = Opts::default();
    let img = build(o);
    let flat = &img.bytes[emit::SEG..];
    let mem = flat.len() as u64 + emit::BSS;
    let at = |base| KsymImage::flat(flat, base, mem, 64, Endian::Little, Some(62)).unwrap();
    let k = Ksymtab::search(&at(emit::BASE64)).unwrap();
    assert_exports(&k, &img, o, "flat");
    let k = Ksymtab::search(&at(0x8000_0000)).unwrap();
    assert!(
        k.exports()
            .zip(&img.syms)
            .all(|(e, s)| e.value - 0x8000_0000 == s.value - emit::BASE64)
    );

    let o = Opts {
        shape: Shape::Abs3,
        empty_ns_string: false,
        ..o
    };
    let img = build(o);
    let flat = &img.bytes[emit::SEG..];
    let mem = flat.len() as u64 + emit::BSS;
    let at = |base| KsymImage::flat(flat, base, mem, 64, Endian::Little, Some(62)).unwrap();
    assert!(Ksymtab::search(&at(emit::BASE64)).is_ok());
    assert_eq!(Ksymtab::search(&at(0x1000)).err(), Some(Error::Missing));
    assert_eq!(
        KsymImage::flat(flat, 0, 0, 16, Endian::Little, None).err(),
        Some(Error::Unsupported)
    );
}

#[test]
fn ksymtab_sort() {
    let o = Opts {
        split: Split::One,
        ..Opts::default()
    };
    let img = build(o);
    let size = img.entry_size;
    // Entries 35 and 36 exchanged: the run stops where the order breaks, with too few left for a second one.
    let k_bytes = bytes_swapped(&img, 35, 36);
    let k = search(&k_bytes).unwrap();
    assert_eq!(k.tables().len(), 1);
    assert_eq!(k.len(), 36);
    let names: Vec<&[u8]> = k.exports().map(|e| e.name).collect();
    assert!(names.windows(2).all(|w| w[0] <= w[1]));
    // With more left, the break reads as the start of a second table (the documented limit).
    let k_bytes = bytes_swapped(&img, 24, 25);
    let k = search(&k_bytes).unwrap();
    assert_eq!(
        k.tables().iter().map(|t| t.count).collect::<Vec<_>>(),
        [25, 15]
    );
    // Read by section name, the whole table must be sorted.
    let o = Opts {
        names: Names::Sections,
        ..o
    };
    let sorted = build(o);
    let mut bytes = sorted.bytes.clone();
    bytes[sorted.ksymtab..sorted.ksymtab + (26 * size)]
        .copy_from_slice(&bytes_swapped(&sorted, 24, 25)[sorted.ksymtab..][..26 * size]);
    assert_eq!(Ksymtab::from_sections(&bytes).err(), Some(Error::Malformed));
}

/// The image with entries `i` and `j` (place-relative) exchanged.
fn bytes_swapped(img: &Image, i: usize, j: usize) -> Vec<u8> {
    let mut bytes = img.bytes.clone();
    let size = img.entry_size;
    let (a, b) = (img.ksymtab + i * size, img.ksymtab + j * size);
    let d = (b - a) as i32;
    for f in 0..size / 4 {
        let read = |at: usize| i32::from_le_bytes(img.bytes[at..at + 4].try_into().unwrap());
        bytes[a + 4 * f..a + 4 * f + 4].copy_from_slice(&(read(b + 4 * f) + d).to_le_bytes());
        bytes[b + 4 * f..b + 4 * f + 4].copy_from_slice(&(read(a + 4 * f) - d).to_le_bytes());
    }
    bytes
}

#[test]
fn ksymtab_kcrctab() {
    for (crcs, split) in [
        (Crcs::Literal, Split::Two),
        (Crcs::Literal, Split::Flags),
        (Crcs::None, Split::Flags),
        (Crcs::None, Split::Two),
    ] {
        let o = Opts {
            crcs,
            split,
            ..Opts::default()
        };
        let img = build(o);
        let k = search(&img.bytes).unwrap();
        assert_exports(&k, &img, o, "kcrctab");
        let offsets: Vec<_> = k.tables().iter().filter_map(|t| t.crc).collect();
        if crcs == Crcs::None {
            assert!(offsets.is_empty());
        } else {
            assert_eq!(offsets[0], img.kcrctab);
            if split == Split::Two {
                assert_eq!(offsets[1], img.kcrctab + 4 * img.first);
            }
        }
    }
    // Room for CRCs that are all zero: not reported as CRCs.
    for split in [Split::Two, Split::Flags] {
        let img = build(Opts {
            crcs: Crcs::Zero,
            split,
            ..Opts::default()
        });
        let k = search(&img.bytes).unwrap();
        assert_eq!(k.crc_state(), CrcState::Unrecognised, "{split:?}");
        assert!(k.exports().all(|e| e.crc.is_none()));
    }
    // `CONFIG_MODULE_REL_CRCS`: s390 (22) as well as powerpc, and User-Mode Linux, which is x86.
    for (machine, be, names) in [
        (22, true, Names::Stripped),
        (22, true, Names::Sections),
        (62, false, Names::Stripped),
        (62, false, Names::Sections),
    ] {
        let o = Opts {
            shape: Shape::Abs3,
            crcs: Crcs::Relative,
            split: Split::Two,
            empty_ns_string: false,
            be,
            names,
            machine,
            ..Opts::default()
        };
        let img = build(o);
        let k = match names {
            Names::Sections => Ksymtab::from_sections(&img.bytes).unwrap(),
            _ => search(&img.bytes).unwrap(),
        };
        assert_eq!(k.crc_state(), CrcState::Found, "{machine} {names:?}");
        assert_exports(&k, &img, o, "relative");
    }
    // An architecture that never selects it: words that all point into the image are neither offsets to
    // follow nor values to report.
    for names in [Names::Stripped, Names::Sections] {
        let o = Opts {
            shape: Shape::Abs2,
            crcs: Crcs::Relative,
            machine: 8,
            names,
            ..Opts::default()
        };
        let img = build(o);
        let k = match names {
            Names::Sections => Ksymtab::from_sections(&img.bytes).unwrap(),
            _ => search(&img.bytes).unwrap(),
        };
        assert_eq!(k.crc_state(), CrcState::Unrecognised, "{names:?}");
        assert!(k.exports().all(|e| e.crc.is_none()));
    }
    // One value in every slot is no CRC table.
    let img = build(Opts::default());
    let mut bytes = img.bytes.clone();
    for i in 0..img.syms.len() {
        let at = img.kcrctab + 4 * i;
        bytes[at..at + 4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    }
    let k = search(&bytes).unwrap();
    assert_eq!(k.crc_state(), CrcState::Unrecognised);
    // A CRC section that does not hold one word per entry.
    let img = build(Opts {
        names: Names::Sections,
        ..Opts::default()
    });
    let shoff = u64::from_le_bytes(img.bytes[40..48].try_into().unwrap()) as usize;
    let size_at = shoff + 2 * 64 + 32; // section 2 is __kcrctab
    let mut bytes = img.bytes.clone();
    let size = u64::from_le_bytes(bytes[size_at..size_at + 8].try_into().unwrap());
    assert_eq!(size, 4 * img.syms.len() as u64);
    bytes[size_at..size_at + 8].copy_from_slice(&(size - 4).to_le_bytes());
    let k = Ksymtab::from_sections(&bytes).unwrap();
    assert_eq!(k.crc_state(), CrcState::Unrecognised);
    assert!(k.exports().all(|e| e.crc.is_none()));
}

#[test]
fn ksymtab_gpl_split() {
    for shape in [Shape::Prel12, Shape::Prel8, Shape::Abs2] {
        let o = Opts {
            split: Split::Two,
            shape,
            machine: 62,
            empty_ns_string: shape == Shape::Prel12,
            ..Opts::default()
        };
        let img = build(o);
        assert!(img.first >= MIN_RUN && img.syms.len() - img.first >= MIN_RUN);
        let k = search(&img.bytes).unwrap();
        let counts: Vec<_> = k.tables().iter().map(|t| (t.count, t.gpl)).collect();
        assert_eq!(
            counts,
            [
                (img.first, Some(false)),
                (img.syms.len() - img.first, Some(true))
            ],
            "{shape:?}"
        );
        assert_exports(&k, &img, o, "split");
    }
    // One table with no flag bytes says nothing about GPL.
    let img = build(Opts {
        split: Split::One,
        ..Opts::default()
    });
    let k = search(&img.bytes).unwrap();
    assert_eq!(k.tables().len(), 1);
    assert_eq!(k.tables()[0].gpl, None);
    assert!(k.exports().all(|e| e.gpl_only.is_none()));
}

#[test]
fn ksymtab_kflagstab() {
    let o = Opts::default();
    let img = build(o);
    let k = search(&img.bytes).unwrap();
    assert_eq!(k.tables()[0].flags, Some(img.kflagstab));
    assert_exports(&k, &img, o, "flags");
    // A byte above 1 is not a flag table.
    let mut bytes = img.bytes.clone();
    bytes[img.kflagstab + 3] = 7;
    let k = search(&bytes).unwrap();
    assert!(k.exports().all(|e| e.gpl_only.is_none()));
}

#[test]
fn ksymtab_sections() {
    let o = Opts {
        names: Names::Sections,
        split: Split::Two,
        ..Opts::default()
    };
    let img = build(o);
    let k = Ksymtab::from_sections(&img.bytes).unwrap();
    assert_exports(&k, &img, o, "sections");
    assert_eq!(k.tables()[0].offset, img.ksymtab);
    assert_eq!(k.tables()[0].crc, Some(img.kcrctab));
    // Without section headers there is nothing to read by name.
    let stripped = build(Opts {
        names: Names::Stripped,
        ..o
    });
    assert_eq!(
        Ksymtab::from_sections(&stripped.bytes).err(),
        Some(Error::Missing)
    );
    // A table cut by four bytes holds no whole entries of any layout.
    let shoff = u64::from_le_bytes(img.bytes[40..48].try_into().unwrap()) as usize;
    let mut bytes = img.bytes.clone();
    let size_at = shoff + 64 + 32; // section 1 is __ksymtab
    let size = u64::from_le_bytes(bytes[size_at..size_at + 8].try_into().unwrap());
    bytes[size_at..size_at + 8].copy_from_slice(&(size - 4).to_le_bytes());
    assert_eq!(Ksymtab::from_sections(&bytes).err(), Some(Error::Malformed));
    // Hostile header fields are errors, not panics.
    for (at, value) in [(40usize, u64::MAX), (40, img.bytes.len() as u64 - 8)] {
        let mut bytes = img.bytes.clone();
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        assert!(Ksymtab::from_sections(&bytes).is_err());
    }
    for (at, value) in [(58usize, 8u16), (60, u16::MAX), (62, u16::MAX)] {
        let mut bytes = img.bytes.clone();
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        assert!(Ksymtab::from_sections(&bytes).is_err());
    }
}

#[test]
fn ksymtab_strings() {
    let img = build(Opts::default());
    let found: Vec<_> = find_ksym_strings(&img.bytes).collect();
    assert_eq!(found.len(), 1);
    let want = img.strings..img.strings + img.strings_len;
    assert_eq!(found[0].offset..found[0].offset + found[0].len, want);
    assert_eq!(found[0].strings, 40 - 1 + 7);
    let k = search(&img.bytes).unwrap();
    let range = k.strings_range().unwrap();
    assert!(want.start <= range.start && range.end <= want.end);
    assert!(want.end - range.end < 2 && range.start == want.start);
    // A linker that merges only identical strings leaves the one empty string between two names.
    let mut table = Vec::new();
    for (i, s) in emit::symbols(emit::BASE64).iter().enumerate() {
        table.extend_from_slice(s.name.as_bytes());
        table.push(0);
        if i == 20 {
            table.push(0);
        }
    }
    let found: Vec<_> = find_ksym_strings(&table).collect();
    assert_eq!(found.len(), 1);
    assert_eq!(
        (found[0].offset, found[0].len, found[0].strings),
        (0, table.len(), 40)
    );
    // Every probe is required, and so are 32 strings.
    let base = emit::BASE64;
    for probe in ["init_uts_ns", "_printk"] {
        let syms: Vec<Sym> = emit::symbols(base)
            .into_iter()
            .filter(|s| s.name != probe && s.name != "printk_ratelimit")
            .collect();
        let img = build_with(Opts::default(), syms);
        assert_eq!(find_ksym_strings(&img.bytes).count(), 0, "{probe}");
    }
    let few: Vec<Sym> = emit::symbols(base)
        .into_iter()
        .filter(|s| ["_printk", "kfree", "init_uts_ns"].contains(&s.name.as_str()))
        .collect();
    let img = build_with(Opts::default(), few);
    assert_eq!(find_ksym_strings(&img.bytes).count(), 0);
}

/// Sorted value and name pairs exist in kernels that export nothing. Their names are not in a block of
/// exported names.
#[test]
fn ksymtab_no_modules() {
    let syms: Vec<Sym> = emit::symbols(emit::BASE64)
        .into_iter()
        .filter(|s| s.name != "init_uts_ns")
        .collect();
    for shape in [Shape::Prel12, Shape::Prel8, Shape::Abs2] {
        let img = build_with(
            Opts {
                shape,
                split: Split::One,
                empty_ns_string: shape == Shape::Prel12,
                ..Opts::default()
            },
            syms.clone(),
        );
        assert_eq!(search(&img.bytes).err(), Some(Error::Missing), "{shape:?}");
        // Nor when a block with the known names is elsewhere in the file.
        let mut bytes = img.bytes.clone();
        bytes.extend_from_slice(b"\x90\0\x90");
        for s in emit::symbols(emit::BASE64) {
            bytes.extend_from_slice(s.name.as_bytes());
            bytes.push(0);
        }
        assert_eq!(find_ksym_strings(&bytes).count(), 1);
        assert_eq!(search(&bytes).err(), Some(Error::Missing), "{shape:?}");
    }
}

/// Export names are unique, so a repeated one ends a run, and many entries naming one string are no table.
#[test]
fn ksymtab_names_rise_strictly() {
    let mut syms = emit::symbols(emit::BASE64);
    let again = syms.iter().find(|s| s.name == "memcpy").unwrap().clone();
    syms.push(again);
    let o = Opts {
        split: Split::One,
        ..Opts::default()
    };
    let img = build_with(o, syms);
    let k = search(&img.bytes).unwrap();
    assert_eq!(k.tables().len(), 2);
    let mut rest = k.exports();
    for t in k.tables() {
        let names: Vec<&[u8]> = rest.by_ref().take(t.count).map(|e| e.name).collect();
        assert!(names.windows(2).all(|w| w[0] < w[1]), "{names:?}");
    }
    let img = build(o);
    let mut bytes = img.bytes.clone();
    let target = img.strings
        + bytes[img.strings..]
            .windows(8)
            .position(|w| w == b"_printk\0")
            .unwrap();
    for i in 0..img.syms.len() {
        let field = img.ksymtab + i * img.entry_size + 4;
        let delta = i32::try_from(target as i64 - field as i64).unwrap();
        bytes[field..field + 4].copy_from_slice(&delta.to_le_bytes());
    }
    assert_eq!(search(&bytes).err(), Some(Error::Missing));
}

#[test]
fn ksymtab_partial_tables_are_reported() {
    let img = build(Opts {
        split: Split::One,
        ..Opts::default()
    });
    assert_eq!(search(&img.bytes).unwrap().stray_entries(), 0);
    // Something beside the table that points at the name of a reported export is no left-out entry.
    let mut bytes = img.bytes.clone();
    let field = img.ksymtab - img.entry_size + 4;
    let target = img.strings
        + bytes[img.strings..]
            .windows(8)
            .position(|w| w == b"\0memset\0")
            .unwrap()
        + 1;
    let delta = i32::try_from(target - field).unwrap();
    bytes[field..field + 4].copy_from_slice(&delta.to_le_bytes());
    assert_eq!(search(&bytes).unwrap().stray_entries(), 0);
    // Nor something that points at a namespace the table uses.
    let target = img.strings
        + bytes[img.strings..]
            .windows(8)
            .position(|w| w == b"\0CRYPTO\0")
            .unwrap()
        + 1;
    let delta = i32::try_from(target - field).unwrap();
    bytes[field..field + 4].copy_from_slice(&delta.to_le_bytes());
    assert_eq!(search(&bytes).unwrap().stray_entries(), 0);
    // One value that leaves the image, near the start, in the middle and near the end.
    for at in [9, 20, 31] {
        let mut bytes = img.bytes.clone();
        let field = img.ksymtab + at * img.entry_size;
        bytes[field..field + 4].copy_from_slice(&0x4000_0000u32.to_le_bytes());
        let k = search(&bytes).unwrap();
        assert!(k.len() < img.syms.len(), "{at}");
        assert!(k.stray_entries() > 0, "{at}");
    }
    // A `_gpl` table too short to be a run of its own.
    for gpl in [1, 7] {
        let mut syms = emit::symbols(emit::BASE64);
        for (i, s) in syms.iter_mut().enumerate() {
            s.gpl = i < gpl;
        }
        let img = build_with(
            Opts {
                split: Split::Two,
                ..Opts::default()
            },
            syms,
        );
        let k = search(&img.bytes).unwrap();
        assert_eq!(k.len(), 40 - gpl);
        assert_eq!(k.stray_entries(), gpl);
    }
}

/// What lies beside a table is compared with its namespaces once, not once per candidate: with many entries
/// and long namespaces that was minutes of string reading outside the search's budget.
#[test]
fn ksymtab_strays_are_bounded() {
    const COUNT: usize = 60_000;
    let mut data = b"_printk\0init_uts_ns\0kfree\0".to_vec();
    data.extend((0..32).flat_map(|i| format!("pad{i}\0").into_bytes()));
    let namespace = data.len() as u32;
    data.extend_from_slice(&[b'N'; 511]);
    data.push(0);
    let names: Vec<u32> = (0..COUNT)
        .map(|i| {
            let at = data.len() as u32;
            data.extend_from_slice(format!("s{i:07}\0").as_bytes());
            at
        })
        .collect();
    let orphan = data.len() as u32;
    data.extend_from_slice(b"zz_orphan\0");
    while data.len() % 4 != 0 {
        data.push(0xff);
    }
    let base = 0x1000_0000u32;
    let entry = |data: &mut Vec<u8>, value: u32, name: u32, ns: u32| {
        for word in [value, base + name, ns] {
            data.extend_from_slice(&word.to_le_bytes());
        }
    };
    // Sixty-four positions on each side whose name field alone resolves.
    for _ in 0..64 {
        entry(&mut data, 0, orphan, 0);
    }
    for name in names {
        entry(&mut data, base, name, base + namespace);
    }
    for _ in 0..64 {
        entry(&mut data, 0, orphan, 0);
    }
    // Room in the budget, which grows with the image.
    data.resize(data.len() + 100 * COUNT, 0);
    let image = KsymImage::flat(
        &data,
        u64::from(base),
        data.len() as u64,
        32,
        Endian::Little,
        Some(40),
    )
    .unwrap();
    let started = std::time::Instant::now();
    let k = Ksymtab::search(&image).unwrap();
    assert_eq!((k.len(), k.stray_entries()), (COUNT, 128));
    let took = started.elapsed();
    assert!(took.as_secs() < 20, "{took:?}");
}

/// A search over data made to cost as much as it can stops at its budget.
#[test]
fn ksymtab_budget() {
    let base = emit::BASE64;
    let mut data = Vec::new();
    for s in emit::symbols(base) {
        data.extend_from_slice(s.name.as_bytes());
        data.push(0);
    }
    let long = data.len() as u64;
    data.extend_from_slice(&[b'a'; 511]);
    data.push(0);
    while data.len() % 8 != 0 {
        data.push(0);
    }
    while data.len() < 1 << 16 {
        data.extend_from_slice(&(base + long).to_le_bytes());
    }
    // Sixteen segments over the same bytes.
    let mut image = vec![0u8; 0x1000];
    image[..4].copy_from_slice(b"\x7fELF");
    image[4..7].copy_from_slice(&[2, 1, 1]);
    let mut put =
        |at: usize, v: u64, n: usize| image[at..at + n].copy_from_slice(&v.to_le_bytes()[..n]);
    put(16, 2, 2);
    put(18, 62, 2);
    put(20, 1, 4);
    put(32, 64, 8);
    put(54, 56, 2);
    put(56, 16, 2);
    for i in 0..16 {
        let p = 64 + 56 * i;
        put(p, 1, 4);
        put(p + 4, 5, 4);
        put(p + 8, 0x1000, 8);
        put(p + 16, base, 8);
        put(p + 32, data.len() as u64, 8);
        put(p + 40, data.len() as u64, 8);
    }
    image.extend_from_slice(&data);
    assert_eq!(search(&image).err(), Some(Error::Limit));
}

/// One table holds at most `MAX_EXPORTS` entries; what follows is reported as left out.
#[test]
fn ksymtab_max_exports() {
    let count = MAX_EXPORTS + 16;
    let mut data = b"_printk\0init_uts_ns\0kfree\0".to_vec();
    data.extend((0..32).flat_map(|i| format!("pad{i}\0").into_bytes()));
    let mut names = Vec::with_capacity(count);
    for i in 0..count {
        names.push(data.len() as u32);
        data.extend_from_slice(format!("s{i:07}\0").as_bytes());
    }
    while data.len() % 4 != 0 {
        data.push(0xff);
    }
    let base = 0x1000_0000u32;
    let table = data.len();
    for name in names {
        data.extend_from_slice(&base.to_le_bytes());
        data.extend_from_slice(&(base + name).to_le_bytes());
    }
    let image = KsymImage::flat(
        &data,
        u64::from(base),
        data.len() as u64,
        32,
        Endian::Little,
        Some(40),
    )
    .unwrap();
    let k = Ksymtab::search(&image).unwrap();
    assert_eq!(k.tables()[0].offset, table);
    assert_eq!(k.tables()[0].count, MAX_EXPORTS);
    assert!(k.len() >= MAX_EXPORTS);
}

/// A namespace is printable text.
#[test]
fn ksymtab_namespace_printable() {
    let img = build(Opts {
        names: Names::Sections,
        split: Split::One,
        ..Opts::default()
    });
    assert!(Ksymtab::from_sections(&img.bytes).is_ok());
    let mut bytes = img.bytes.clone();
    let at = img.strings
        + bytes[img.strings..]
            .windows(6)
            .position(|w| w == b"CRYPTO")
            .unwrap();
    bytes[at + 2] = 1;
    assert_eq!(Ksymtab::from_sections(&bytes).err(), Some(Error::Malformed));
}

/// A string too long to be a name starts no run, at its head or anywhere inside it, so that it is read once.
#[test]
fn ksymtab_strings_overlong() {
    let mut data = vec![b'x'; 600];
    data.push(0);
    for s in emit::symbols(emit::BASE64) {
        data.extend_from_slice(s.name.as_bytes());
        data.push(0);
    }
    let found: Vec<_> = find_ksym_strings(&data).collect();
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].offset, found[0].strings), (601, 40));
}

/// A repeatable stream of bytes (xorshift).
fn noise(len: usize, mut seed: u64) -> Vec<u8> {
    (0..len)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 24) as u8
        })
        .collect()
}

#[test]
fn ksymtab_negative() {
    let flat = noise(1 << 18, 0x9e37_79b9_7f4a_7c15);
    for (bits, endian) in [
        (64, Endian::Little),
        (32, Endian::Little),
        (64, Endian::Big),
    ] {
        let img =
            KsymImage::flat(&flat, emit::BASE64, flat.len() as u64, bits, endian, None).unwrap();
        assert_eq!(Ksymtab::search(&img).err(), Some(Error::Missing));
    }
    assert_eq!(find_ksym_strings(&flat).count(), 0);
    // Zeros, one long string, and an identifier without a terminator.
    for fill in [0u8, b'a', 0xff] {
        let flat = vec![fill; 1 << 16];
        let img = KsymImage::flat(&flat, 0, 1 << 16, 64, Endian::Little, None).unwrap();
        assert_eq!(Ksymtab::search(&img).err(), Some(Error::Missing));
        assert_eq!(find_ksym_strings(&flat).count(), 0);
    }
    // Fewer entries than the minimum are not a table.
    let few: Vec<Sym> = emit::symbols(emit::BASE64)
        .into_iter()
        .take(MIN_RUN - 1)
        .collect();
    let img = build_with(Opts::default(), few);
    assert_eq!(search(&img.bytes).err(), Some(Error::Missing));

    // Every truncation and every flipped byte: an error or a result, never a panic.
    for names in [Names::Stripped, Names::Sections, Names::Symbols] {
        let img = build(Opts {
            names,
            split: Split::Two,
            ..Opts::default()
        });
        let read = |b: &[u8]| {
            if let Ok(vm) = Vmlinux::parse(b) {
                if let Ok(i) = KsymImage::from_vmlinux(b, &vm) {
                    if let Ok(k) = Ksymtab::search(&i) {
                        k.exports().count();
                        let _ = k.strings_range();
                    }
                }
            }
            if let Ok(k) = Ksymtab::from_sections(b) {
                k.exports().count();
            }
            find_ksym_strings(b).count();
        };
        for len in (0..img.bytes.len()).step_by(61) {
            read(&img.bytes[..len]);
        }
        let hot = (0..128).chain(img.ksymtab..img.strings).step_by(3);
        for at in hot.chain((img.strings..img.bytes.len()).step_by(17)) {
            let mut b = img.bytes.clone();
            b[at] ^= 0xff;
            read(&b);
        }
    }
    // Flat truncations keep what resolves.
    let img = build(Opts::default());
    let flat = &img.bytes[emit::SEG..];
    for len in (0..flat.len()).step_by(97) {
        let i = KsymImage::flat(
            &flat[..len],
            emit::BASE64,
            1 << 16,
            64,
            Endian::Little,
            None,
        )
        .unwrap();
        if let Ok(k) = Ksymtab::search(&i) {
            assert!(
                k.exports()
                    .zip(&img.syms)
                    .all(|(e, s)| e.name == s.name.as_bytes())
            );
        }
    }
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

/// `(name, file offset, size, address)` of every section, read here independently of the reader.
fn sections(d: &[u8]) -> Vec<(String, usize, usize, u64)> {
    let wide = d[4] == 2;
    assert_eq!(d[5], 1, "little-endian only");
    let word = |at: usize, n: usize| {
        d[at..at + n]
            .iter()
            .rev()
            .fold(0u64, |v, &b| v << 8 | u64::from(b))
    };
    let shoff = word(if wide { 40 } else { 32 }, if wide { 8 } else { 4 }) as usize;
    let at = if wide { 58 } else { 46 };
    let (size, count, names) = (word(at, 2), word(at + 2, 2), word(at + 4, 2));
    let header = |i: u64| {
        let h = shoff + (i * size) as usize;
        let (addr, off, len) = if wide {
            (word(h + 16, 8), word(h + 24, 8), word(h + 32, 8))
        } else {
            (word(h + 12, 4), word(h + 16, 4), word(h + 20, 4))
        };
        (word(h, 4) as usize, off as usize, len as usize, addr)
    };
    let strtab = header(names).1;
    (0..count)
        .map(|i| {
            let (name, off, len, addr) = header(i);
            let s = &d[strtab + name..];
            let end = s.iter().position(|&b| b == 0).unwrap();
            (
                String::from_utf8_lossy(&s[..end]).into_owned(),
                off,
                len,
                addr,
            )
        })
        .collect()
}

/// The search (program headers only) finds what the section headers name, in a real kernel.
#[test]
#[ignore = "ksymtab.gpl-split, ksymtab.strings, ksymtab.sort: set VMLINUXKIT_REAL_VMLINUX"]
fn ksymtab_real_sections() {
    let d = std::fs::read(env("VMLINUXKIT_REAL_VMLINUX")).unwrap();
    let truth = sections(&d);
    let find = |n: &str| truth.iter().find(|s| s.0 == n);
    let searched = search(&d).unwrap();
    let by_name = Ksymtab::from_sections(&d).unwrap();
    assert_eq!(searched.layout(), by_name.layout());
    assert_eq!(searched.stray_entries(), 0);
    let mut want = Vec::new();
    for (name, gpl) in [("__ksymtab", false), ("__ksymtab_gpl", true)] {
        if let Some(s) = find(name) {
            let gpl = find("__ksymtab_gpl").map(|_| gpl);
            want.push((s.1, s.2 / searched.entry_size(), gpl));
        }
    }
    let got: Vec<_> = searched
        .tables()
        .iter()
        .map(|t| (t.offset, t.count, t.gpl))
        .collect();
    assert_eq!(got, want);
    assert_eq!(searched.tables(), by_name.tables());
    assert_eq!(searched.crc_state(), by_name.crc_state());
    assert!(searched.exports().eq(by_name.exports()));
    // Byte order within each table.
    let mut rest = by_name.exports();
    for t in by_name.tables() {
        let names: Vec<&[u8]> = rest.by_ref().take(t.count).map(|e| e.name).collect();
        assert!(names.windows(2).all(|w| w[0] <= w[1]));
    }

    let s = find("__ksymtab_strings").unwrap();
    let candidates: Vec<_> = find_ksym_strings(&d).collect();
    // A run may begin a few bytes early: the last CRC word before the section can end in printable bytes (the
    // Android 6.12.38 kernel starts 5 bytes before `__ksymtab_strings`).
    let hit = candidates
        .iter()
        .find(|c| c.offset <= s.1 && s.1 - c.offset <= 8)
        .expect("the section is a candidate");
    // The section ends at its last terminator, the run at the last name's.
    assert!(s.1 + s.2 - (hit.offset + hit.len) <= 1);
    let range = searched.strings_range().unwrap();
    assert!(s.1 <= range.start && range.end <= s.1 + s.2);
    println!(
        "layout {:?}, tables {:?}, crc {:?}, {} strings candidates",
        searched.layout(),
        got,
        searched.crc_state(),
        candidates.len()
    );
    for name in ["_printk", "kfree", "init_uts_ns", "schedule"] {
        let e = searched.exports().find(|e| e.name == name.as_bytes());
        println!("{name}: {:?}", e.map(|e| (e.value, e.crc, e.gpl_only)));
    }
}

/// CRCs against the `__versions` of modules built against the same kernel: each module records the CRC the build
/// gave every symbol it imports, which is `Module.symvers` for those symbols. `VMLINUXKIT_REAL_MODULES_DIR` is a
/// directory of `.ko` files; names a module takes from a sibling module are not in the kernel and are skipped.
#[test]
#[ignore = "ksymtab.kcrctab real input: set VMLINUXKIT_REAL_VMLINUX and VMLINUXKIT_REAL_MODULES_DIR"]
fn ksymtab_real_module_crcs() {
    let d = std::fs::read(env("VMLINUXKIT_REAL_VMLINUX")).unwrap();
    let k = search(&d).unwrap();
    assert_eq!(k.crc_state(), CrcState::Found);
    let crcs: BTreeMap<&[u8], Option<u32>> = k.exports().map(|e| (e.name, e.crc)).collect();
    let (mut modules, mut checked, mut foreign) = (0, 0, 0);
    let mut wrong = Vec::new();
    for entry in std::fs::read_dir(env("VMLINUXKIT_REAL_MODULES_DIR")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|x| x != "ko") {
            continue;
        }
        let m = std::fs::read(&path).unwrap();
        let Some(v) = sections(&m).into_iter().find(|s| s.0 == "__versions") else {
            continue;
        };
        modules += 1;
        // `struct modversion_info`: an `unsigned long` CRC and a 56-byte name, on a 64-bit little-endian kernel.
        for rec in m[v.1..v.1 + v.2].chunks_exact(64) {
            let crc = u64::from_le_bytes(rec[..8].try_into().unwrap());
            let name = rec[8..].split(|&b| b == 0).next().unwrap();
            match crcs.get(name) {
                None => foreign += 1,
                Some(c) if *c == u32::try_from(crc).ok() => checked += 1,
                Some(c) => wrong.push((String::from_utf8_lossy(name).into_owned(), crc, *c)),
            }
        }
    }
    println!("{modules} modules: {checked} CRCs equal, {foreign} names not exported by the kernel");
    assert!(modules > 0 && checked > 0);
    assert!(wrong.is_empty(), "{} CRCs differ: {wrong:?}", wrong.len());
}

/// The export table and kallsyms are two structures the search finds on its own: every export's name must be a
/// kallsyms symbol at the address the export table gives. No `System.map` is needed, and neither is a ground truth.
#[test]
#[ignore = "kallsyms.layout-order and ksymtab.real cross-check: set VMLINUXKIT_REAL_VMLINUX"]
fn ksymtab_real_agrees_with_kallsyms() {
    let d = std::fs::read(env("VMLINUXKIT_REAL_VMLINUX")).unwrap();
    let k = search(&d).unwrap();
    let ks = vmlinuxkit::Kallsyms::find(&d).expect("a kallsyms table");
    let mut by_name: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
    for s in ks.symbols() {
        by_name
            .entry(s.name.to_string())
            .or_default()
            .insert(s.address);
    }
    let (mut equal, mut absent, mut differ) = (0, 0, Vec::new());
    for e in k.exports() {
        let name = String::from_utf8_lossy(e.name).into_owned();
        match by_name.get(&name) {
            None => absent += 1,
            Some(a) if a.contains(&e.value) => equal += 1,
            Some(_) => differ.push((name, e.value)),
        }
    }
    println!(
        "{equal} of {} exports are kallsyms symbols at the same address, {absent} absent",
        k.len()
    );
    assert!(differ.is_empty(), "{} differ: {differ:?}", differ.len());
    assert_eq!(equal + absent, k.len());
    assert!(
        equal * 10 > k.len() * 9,
        "most exports are text or data symbols"
    );
}

/// Exports against the build's own `Module.symvers`: for every `vmlinux` line the recovered name, CRC, GPL flag and
/// namespace must be equal, and the sets of names must be equal. `VMLINUXKIT_REAL_MODULE_SYMVERS` is the file of the
/// same build as `VMLINUXKIT_REAL_VMLINUX`. A line is `crc<TAB>name<TAB>module<TAB>type<TAB>namespace`; `type` is
/// `EXPORT_SYMBOL` or `EXPORT_SYMBOL_GPL`. Every mismatch is listed, not the first.
#[test]
#[ignore = "ksymtab.real, ksymtab.kcrctab, ksymtab.kflagstab: set VMLINUXKIT_REAL_VMLINUX and VMLINUXKIT_REAL_MODULE_SYMVERS"]
fn ksymtab_real_module_symvers() {
    let d = std::fs::read(env("VMLINUXKIT_REAL_VMLINUX")).unwrap();
    let text = std::fs::read_to_string(env("VMLINUXKIT_REAL_MODULE_SYMVERS")).unwrap();
    // name -> (crc, gpl, namespace)
    let mut want: BTreeMap<&str, (u32, bool, &str)> = BTreeMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 4 || f[2] != "vmlinux" {
            continue;
        }
        let crc = u32::from_str_radix(f[0].trim_start_matches("0x"), 16).unwrap();
        let gpl = match f[3] {
            "EXPORT_SYMBOL" => false,
            "EXPORT_SYMBOL_GPL" => true,
            other => panic!("unknown export type {other}"),
        };
        let ns = f.get(4).copied().unwrap_or("");
        assert!(want.insert(f[1], (crc, gpl, ns)).is_none(), "{line}");
    }
    let k = search(&d).unwrap();
    assert_eq!(k.crc_state(), CrcState::Found);
    let mut got: BTreeMap<&str, (Option<u32>, Option<bool>, &str)> = BTreeMap::new();
    for e in k.exports() {
        let name = std::str::from_utf8(e.name).unwrap();
        let ns = e.namespace.map_or("", |n| std::str::from_utf8(n).unwrap());
        assert!(
            got.insert(name, (e.crc, e.gpl_only, ns)).is_none(),
            "{name} twice"
        );
    }
    let mut problems: Vec<String> = Vec::new();
    for (n, w) in &want {
        match got.get(n) {
            None => problems.push(format!("missing {n}")),
            Some((crc, gpl, ns)) => {
                if *crc != Some(w.0) {
                    problems.push(format!("{n}: crc {crc:x?} want {:#x}", w.0));
                }
                if *gpl != Some(w.1) {
                    problems.push(format!("{n}: gpl {gpl:?} want {}", w.1));
                }
                if *ns != w.2 {
                    problems.push(format!("{n}: namespace {ns:?} want {:?}", w.2));
                }
            }
        }
    }
    for n in got.keys().filter(|n| !want.contains_key(*n)) {
        problems.push(format!("extra {n}"));
    }
    println!(
        "{} exports, {} Module.symvers vmlinux lines, {} problems",
        got.len(),
        want.len(),
        problems.len()
    );
    assert!(
        problems.is_empty(),
        "{} mismatches, first 20: {:#?}",
        problems.len(),
        &problems[..problems.len().min(20)]
    );
}

/// Names and addresses against the build's `System.map`. CRCs, GPL flags and namespaces have no record here.
#[test]
#[ignore = "ksymtab.real: set VMLINUXKIT_REAL_VMLINUX and VMLINUXKIT_REAL_SYSTEM_MAP"]
fn ksymtab_real() {
    let d = std::fs::read(env("VMLINUXKIT_REAL_VMLINUX")).unwrap();
    let map = std::fs::read_to_string(env("VMLINUXKIT_REAL_SYSTEM_MAP")).unwrap();
    let mut symbols: BTreeMap<&str, BTreeSet<u64>> = BTreeMap::new();
    for line in map.lines() {
        let mut f = line.split_whitespace();
        let (Some(addr), Some(_), Some(name)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        let addr = u64::from_str_radix(addr, 16).unwrap();
        symbols.entry(name).or_default().insert(addr);
    }
    let want: BTreeSet<(u64, &str)> = symbols
        .iter()
        .filter_map(|(n, a)| Some((n.strip_prefix("__ksymtab_")?, a)))
        .filter(|(n, _)| !n.is_empty())
        .flat_map(|(n, a)| a.iter().map(move |&a| (a, n)))
        .collect();
    let k = search(&d).unwrap();
    let got: BTreeSet<(u64, &str)> = k
        .exports()
        .map(|e| (e.entry, std::str::from_utf8(e.name).unwrap()))
        .collect();
    assert_eq!(got.len(), k.len());
    assert_eq!(got.len(), want.len());
    assert!(got == want, "entry address and name sets differ");
    let wrong: Vec<_> = k
        .exports()
        .filter(|e| {
            let n = std::str::from_utf8(e.name).unwrap();
            !symbols.get(n).is_some_and(|a| a.contains(&e.value))
        })
        .map(|e| (String::from_utf8_lossy(e.name).into_owned(), e.value))
        .collect();
    assert!(wrong.is_empty(), "{} values differ: {wrong:?}", wrong.len());
    let at = |n: &str| symbols.get(n).and_then(|a| a.iter().next().copied());
    let first = k.tables()[0];
    assert_eq!(Some(first.vaddr), at("__start___ksymtab"));
    let image = Vmlinux::parse(&d).unwrap();
    let vaddr = |off: usize| {
        image.load_segments().find_map(|s| {
            let at = (off as u64).checked_sub(s.offset)?;
            (at < s.filesz).then(|| s.vaddr + at)
        })
    };
    assert_eq!(first.crc.and_then(vaddr), at("__start___kcrctab"));
    assert_eq!(first.flags.and_then(vaddr), at("__start___kflagstab"));
    println!("{} exports match System.map", got.len());
}

/// The section headers are read by the same reader as `vmlinux.sections`, so extended numbering (`e_shnum` of 0 with
/// the count in section 0, `SHN_XINDEX` with the name table's index there) works here too.
#[test]
fn ksymtab_sections_extended_numbering() {
    for names in [Names::Sections, Names::Symbols] {
        let o = Opts {
            names,
            split: Split::Two,
            ..Opts::default()
        };
        let img = build(o);
        let shoff = u64::from_le_bytes(img.bytes[40..48].try_into().unwrap()) as usize;
        let count = u16::from_le_bytes(img.bytes[60..62].try_into().unwrap());
        let strndx = u16::from_le_bytes(img.bytes[62..64].try_into().unwrap());
        let mut bytes = img.bytes.clone();
        bytes[60..62].copy_from_slice(&0u16.to_le_bytes());
        bytes[62..64].copy_from_slice(&0xffffu16.to_le_bytes());
        bytes[shoff + 32..shoff + 40].copy_from_slice(&u64::from(count).to_le_bytes());
        bytes[shoff + 40..shoff + 44].copy_from_slice(&u32::from(strndx).to_le_bytes());
        let k = Ksymtab::from_sections(&bytes).unwrap();
        assert_eq!(k.tables()[0].offset, img.ksymtab);
        assert_eq!(k.tables().len(), 2);
    }
}
