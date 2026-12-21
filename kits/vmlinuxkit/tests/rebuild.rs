//! Tests for the `rebuild` rows of `ROADMAP.md`. The input images come from `tests/common/kallsyms.rs`, the
//! emitter written from the descriptions; the expected ELF symbols come from the table in this file, not from the
//! writer. The output is read back with this crate's own `Sections` and `Vmlinux`, which share no code with the
//! writer. The ignored test at the end reads a real `vmlinux` and the `System.map` of its build.

#![cfg(feature = "alloc")]

#[path = "common/kallsyms.rs"]
#[allow(dead_code)]
mod emit;

use emit::{Built, Encoding, Order, Spec, Sym, build};
use vmlinuxkit::{
    ElfModel, ElfType, Endian, Error, Kallsyms, LoadSegment, MAX_LOAD_SEGMENTS, ModelSection,
    ModelSymbol, RebuildError, RebuildOptions, SHN_ABS, SectionUse, Sections, Vmlinux, nm_symbol,
    rebuild_elf,
};

const LOCAL: u8 = 0;
const GLOBAL: u8 = 1;
const WEAK: u8 = 2;
const NOTYPE: u8 = 0;
const OBJECT: u8 = 1;
const FUNC: u8 = 2;

/// One symbol as the output must list it: name, value, binding, type, section name (`ABS` for none).
type Row = (String, u64, u8, u8, String);

/// The letters and what each becomes outside and inside code. Written out, so that a change to the mapping
/// shows here.
const LETTERS: &[(u8, u8, u8, u8)] = &[
    (b'T', GLOBAL, NOTYPE, FUNC),
    (b't', LOCAL, NOTYPE, FUNC),
    (b'W', WEAK, NOTYPE, FUNC),
    (b'w', WEAK, NOTYPE, FUNC),
    (b'V', WEAK, OBJECT, OBJECT),
    (b'v', WEAK, OBJECT, OBJECT),
    (b'D', GLOBAL, OBJECT, OBJECT),
    (b'd', LOCAL, OBJECT, OBJECT),
    (b'B', GLOBAL, OBJECT, OBJECT),
    (b'b', LOCAL, OBJECT, OBJECT),
    (b'R', GLOBAL, OBJECT, OBJECT),
    (b'r', LOCAL, OBJECT, OBJECT),
    (b'G', GLOBAL, OBJECT, OBJECT),
    (b'g', LOCAL, OBJECT, OBJECT),
    (b'S', GLOBAL, OBJECT, OBJECT),
    (b's', LOCAL, OBJECT, OBJECT),
    (b'A', GLOBAL, NOTYPE, NOTYPE),
    (b'a', LOCAL, NOTYPE, NOTYPE),
    (b'N', GLOBAL, NOTYPE, NOTYPE),
    (b'n', LOCAL, NOTYPE, NOTYPE),
    (b'?', LOCAL, NOTYPE, NOTYPE),
    (b'i', LOCAL, NOTYPE, NOTYPE),
    (b'U', GLOBAL, NOTYPE, NOTYPE),
    (b'u', LOCAL, NOTYPE, NOTYPE),
];

/// Where the layout below ends each part, from the base.
const ETEXT: u64 = 0x1000;
const SINIT: u64 = 0x1800;
const EINIT: u64 = 0x1a00;
const BSS: u64 = 0x1_0000;
const END: u64 = 0x1_8000;
/// The memory size the test gives the emitter's segment.
const MEMSZ: u64 = 0x2_0000;

fn sym(addr: u64, kind: u8, name: &str) -> Sym {
    Sym {
        addr,
        kind,
        name: name.to_string(),
    }
}

/// A kernel-shaped symbol list in address order: head, code, data, init code, bss and every letter.
fn layout(base: u64) -> Vec<Sym> {
    let mut out = vec![sym(base, b'T', "_text"), sym(base, b'T', "_stext")];
    for i in 0..600u64 {
        out.push(sym(
            base + 0x10 + i * 4,
            b"tTtW"[usize::try_from(i % 4).unwrap()],
            &format!("probe_device_{i}"),
        ));
    }
    out.push(sym(base + ETEXT, b'T', "_etext"));
    for (i, &(letter, ..)) in LETTERS.iter().enumerate() {
        let at = base + ETEXT + 0x10 + i as u64 * 8;
        out.push(sym(at, letter, &format!("letter_data_{i}")));
    }
    out.push(sym(base + SINIT, b'T', "_sinittext"));
    for (i, &(letter, ..)) in LETTERS.iter().enumerate() {
        let at = base + SINIT + 0x10 + i as u64 * 8;
        out.push(sym(at, letter, &format!("letter_init_{i}")));
    }
    out.push(sym(base + EINIT, b'T', "_einittext"));
    // A repeated name, which a symbol table may hold.
    out.push(sym(base + EINIT + 8, b't', "probe_device_1"));
    out.push(sym(base + BSS, b'B', "__bss_start"));
    out.push(sym(base + END, b'B', "_end"));
    out.push(sym(base + 0x3_0000, b'D', "past_every_segment"));
    out
}

/// What the output must list for `syms`, and the section of each.
fn expected(syms: &[Sym], base: u64) -> Vec<Row> {
    let mut rows: Vec<Row> = syms
        .iter()
        .map(|s| {
            let off = s.addr - base;
            let absolute = s.kind == b'A' || s.kind == b'a' || off >= MEMSZ;
            let section = if absolute {
                "ABS"
            } else if off < ETEXT {
                ".text"
            } else if off < SINIT {
                ".rodata"
            } else if off < EINIT {
                ".init.text"
            } else if off < BSS {
                ".rodata.1"
            } else {
                ".bss"
            };
            let code = section.ends_with("text");
            let &(_, binding, data_type, code_type) =
                LETTERS.iter().find(|l| l.0 == s.kind).expect("a letter");
            (
                s.name.clone(),
                s.addr,
                binding,
                if code { code_type } else { data_type },
                section.to_string(),
            )
        })
        .collect();
    rows.sort();
    rows
}

/// Reads the symbol table of an output file, checking what the gABI asks of it on the way.
fn rows(out: &[u8]) -> Vec<Row> {
    let sections = Sections::parse(out).expect("sections");
    let table = sections.symbols().expect("a table").expect("symbols");
    let names: Vec<String> = sections
        .iter()
        .map(|s| String::from_utf8(sections.name(&s).expect("a name").to_vec()).unwrap())
        .collect();
    assert_eq!(table.get(0).unwrap().info, 0);
    assert_eq!(table.get(0).unwrap().name_offset, 0);
    assert_eq!(table.get(0).unwrap().shndx, 0);
    let mut out_rows = Vec::new();
    for (i, s) in table.iter().enumerate().skip(1) {
        // Local symbols precede the others, and sh_info is the first of the others.
        let first = table.first_global() as usize;
        assert_eq!(
            s.binding() == LOCAL,
            i < first,
            "symbol {i}, sh_info {first}"
        );
        assert_eq!(s.size, 0);
        assert_eq!(s.other, 0);
        let section = if s.shndx == SHN_ABS {
            "ABS".to_string()
        } else {
            names[usize::from(s.shndx)].clone()
        };
        out_rows.push((
            String::from_utf8(table.name(&s).expect("a name").to_vec()).unwrap(),
            s.value,
            s.binding(),
            s.kind(),
            section,
        ));
    }
    out_rows.sort();
    out_rows
}

fn built(spec: &Spec) -> Built {
    let mut b = build(spec, &layout(spec.base));
    if spec.elf {
        // Give the one segment memory beyond its bytes, so that there is a `.bss` to define symbols in.
        let memsz_at = if spec.pointer == 8 {
            0x80 + 40
        } else {
            0x80 + 20
        };
        put(&mut b.image, memsz_at, MEMSZ, spec);
        assert!((b.image.len() as u64) < BSS && b.image.len() as u64 > 0x200 + EINIT);
    }
    b
}

fn put(image: &mut [u8], at: usize, v: u64, spec: &Spec) {
    let w = spec.pointer;
    let bytes = if spec.big_endian {
        v.to_be_bytes()[8 - w..].to_vec()
    } else {
        v.to_le_bytes()[..w].to_vec()
    };
    image[at..at + w].copy_from_slice(&bytes);
}

fn options() -> RebuildOptions {
    RebuildOptions {
        machine: Some(62),
        ..RebuildOptions::default()
    }
}

/// The variants of the emitter used here: both orders, every encoding, both byte orders and widths.
fn variants() -> Vec<(&'static str, Spec)> {
    let v7 = Spec::v7();
    let v32 = Spec {
        pointer: 4,
        base: 0xc100_0000,
        ..v7
    };
    let old = Spec {
        order: Order::AddressesFirst,
        align: 8,
        ..v7
    };
    vec![
        ("v7.0 64-bit", v7),
        ("v7.0 32-bit", v32),
        (
            "v7.0 32-bit fixed big-endian",
            Spec {
                encoding: Encoding::Absolute32,
                big_endian: true,
                ..v32
            },
        ),
        (
            "v6.4 base relative",
            Spec {
                encoding: Encoding::BaseRelative,
                align: 8,
                ..v7
            },
        ),
        (
            "v6.3 base relative",
            Spec {
                encoding: Encoding::BaseRelative,
                ..old
            },
        ),
        (
            "absolute 64-bit big-endian",
            Spec {
                encoding: Encoding::Absolute,
                big_endian: true,
                ..old
            },
        ),
    ]
}

/// The segment bytes of the output are those of the input.
fn same_segments(input: &[u8], out: &[u8]) {
    let a = Vmlinux::parse(input).expect("input");
    let b = Vmlinux::parse(out).expect("output");
    assert_eq!(a.header().bits, b.header().bits);
    assert_eq!(a.header().endian, b.header().endian);
    assert_eq!(a.header().machine, b.header().machine);
    assert_eq!(a.header().file_type, b.header().file_type);
    assert_eq!(a.entry(), b.entry());
    assert_eq!(a.link_base(), b.link_base());
    let mut want: Vec<_> = a.load_segments().filter(|s| s.memsz != 0).collect();
    want.sort_by_key(|s| s.vaddr);
    let got: Vec<_> = b.load_segments().collect();
    assert_eq!(got.len(), b.segment_count() as usize);
    assert_eq!(got.len(), want.len());
    for (w, g) in want.iter().zip(&got) {
        assert_eq!(
            (g.vaddr, g.paddr, g.flags, g.filesz, g.memsz),
            (w.vaddr, w.paddr, w.flags, w.filesz, w.memsz)
        );
        assert_eq!(g.data(out).unwrap(), w.data(input).unwrap());
        // gABI: p_offset and p_vaddr agree modulo p_align.
        assert_eq!(g.align, 0x1000);
        assert_eq!(g.offset % g.align, g.vaddr % g.align);
    }
}

/// Every section lies in the file at the place its address has in a segment.
fn sections_match_segments(out: &[u8]) {
    let elf = Vmlinux::parse(out).unwrap();
    let sections = Sections::parse(out).unwrap();
    for s in sections.iter().filter(|s| s.flags & 2 != 0) {
        let seg = elf
            .load_segments()
            .find(|p| s.addr >= p.vaddr && s.addr + s.size <= p.vaddr + p.memsz)
            .expect("in a segment");
        assert_eq!(s.offset, seg.offset + (s.addr - seg.vaddr));
        if s.kind == 8 {
            assert_eq!(s.addr, seg.vaddr + seg.filesz);
        } else {
            assert!(s.addr + s.size <= seg.vaddr + seg.filesz);
            s.data(out).unwrap();
        }
    }
}

#[test]
fn rebuild_model() {
    for &(letter, binding, data_type, code_type) in LETTERS {
        assert_eq!(nm_symbol(letter, false), (binding, data_type), "{letter}");
        assert_eq!(nm_symbol(letter, true), (binding, code_type), "{letter}");
    }
    let spec = Spec::v7();
    let b = built(&spec);
    let k = Kallsyms::find(&b.image).unwrap();
    let model = ElfModel::from_kallsyms(&k, &RebuildOptions::default()).unwrap();
    let base = spec.base;
    assert_eq!(
        (model.bits, model.endian, model.machine, model.file_type),
        (64, Endian::Little, 62, ElfType::Executable)
    );
    assert_eq!((model.entry, model.flags), (base, 0));
    assert_eq!(
        model.segments,
        [LoadSegment {
            vaddr: base,
            paddr: base & 0x7fff_ffff,
            flags: 5,
            data: &b.image[0x200..],
            memsz: MEMSZ,
        }]
    );
    let filled = b.image.len() as u64 - 0x200;
    let section = |name: &str, usage, from: u64, to: u64| ModelSection {
        name: name.to_string(),
        usage,
        addr: base + from,
        size: to - from,
    };
    assert_eq!(
        model.sections,
        [
            section(".text", SectionUse::Text, 0, ETEXT),
            section(".rodata", SectionUse::Data, ETEXT, SINIT),
            section(".init.text", SectionUse::Text, SINIT, EINIT),
            section(".rodata.1", SectionUse::Data, EINIT, filled),
            section(".bss", SectionUse::Bss, filled, MEMSZ),
        ]
    );
    assert_eq!(model.symbols.len(), b.syms.len());
    // What the caller says replaces what the image says.
    let changed = ElfModel::from_kallsyms(
        &k,
        &RebuildOptions {
            machine: Some(183),
            entry: Some(base + 0x40),
            base: Some(0x1000),
            bits: Some(32),
            ..RebuildOptions::default()
        },
    )
    .unwrap();
    assert_eq!((changed.machine, changed.entry), (183, base + 0x40));
    // An ELF input keeps its class and addresses whatever the caller says about a raw image.
    assert_eq!(
        (changed.bits, changed.segments),
        (64, model.segments.clone())
    );

    // A raw image: one segment at its base, the machine from the caller.
    let raw = built(&Spec { elf: false, ..spec });
    let k = Kallsyms::find_with_base(&raw.image, base).unwrap();
    assert_eq!(
        ElfModel::from_kallsyms(&k, &RebuildOptions::default()),
        Err(RebuildError::NoMachine)
    );
    let model = ElfModel::from_kallsyms(&k, &options()).unwrap();
    assert_eq!(model.entry, base);
    assert_eq!(
        model.segments,
        [LoadSegment {
            vaddr: base,
            paddr: base,
            flags: 7,
            data: &raw.image,
            // `_end` says how much memory follows the bytes.
            memsz: END,
        }]
    );
    let names: Vec<&str> = model.sections.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        [".text", ".data", ".init.text", ".data.1", ".bss"],
        "a raw image's segment is writable"
    );
    // `_end` is one past the last byte of `.bss`, and still belongs to it.
    let end = model.symbols.iter().find(|s| s.name == b"_end").unwrap();
    assert_eq!(end.section, Some(4));
    let moved = ElfModel::from_kallsyms(
        &k,
        &RebuildOptions {
            base: Some(base - 0x1000),
            ..options()
        },
    )
    .unwrap();
    assert_eq!(moved.segments[0].vaddr, base - 0x1000);
    assert_eq!(moved.entry, base);
}

#[test]
fn rebuild_write() {
    for (name, spec) in variants() {
        let b = built(&spec);
        let k = Kallsyms::find(&b.image).expect(name);
        let out = rebuild_elf(&k, &RebuildOptions::default()).expect(name);
        assert_eq!(rows(&out), expected(&b.syms, spec.base), "{name}");
        same_segments(&b.image, &out);
        sections_match_segments(&out);
        let sections = Sections::parse(&out).unwrap();
        let text = sections.find(b".text").unwrap().1;
        assert_eq!(
            (text.kind, text.flags, text.addr, text.size),
            (1, 6, spec.base, ETEXT)
        );
        // The segment is not writable, so neither is its data; `.bss` always is.
        assert_eq!(sections.find(b".rodata").unwrap().1.flags, 2);
        let bss = sections.find(b".bss").unwrap().1;
        assert_eq!((bss.kind, bss.flags), (8, 3));
        // The reserved section header is all zero.
        let zero = sections.get(0).unwrap();
        assert_eq!((zero.kind, zero.size, zero.link, zero.offset), (0, 0, 0, 0));
    }
}

/// A model made by hand, with segments out of address order, an empty name and a shared object type; then
/// what the writer must refuse.
#[test]
fn rebuild_write_by_hand() {
    let low = [7u8; 0x30];
    let high = [9u8; 0x20];
    let segment = |vaddr, data, flags| LoadSegment {
        vaddr,
        paddr: vaddr + 1,
        flags,
        data,
        memsz: 0x40,
    };
    let symbol = |name: &str, value, binding, kind, section| ModelSymbol {
        name: name.as_bytes().to_vec(),
        value,
        size: 4,
        binding,
        kind,
        section,
    };
    let model = ElfModel {
        bits: 32,
        endian: Endian::Big,
        file_type: ElfType::Dynamic,
        machine: 40,
        flags: 0x0500_0000,
        entry: 0x8004,
        segments: vec![segment(0x9000, &high, 6), segment(0x8000, &low, 5)],
        sections: vec![
            ModelSection {
                name: ".data".into(),
                usage: SectionUse::Data,
                addr: 0x9000,
                size: 0x20,
            },
            ModelSection {
                name: ".text".into(),
                usage: SectionUse::Text,
                addr: 0x8004,
                size: 8,
            },
        ],
        symbols: vec![
            symbol("g", 0x9000, GLOBAL, OBJECT, Some(0)),
            symbol("", 0x8004, LOCAL, NOTYPE, Some(1)),
            symbol("f", 0x8004, GLOBAL, FUNC, Some(1)),
        ],
    };
    let out = model.write(1 << 20).unwrap();
    let elf = Vmlinux::parse(&out).unwrap();
    let h = elf.header();
    assert_eq!(
        (h.bits, h.endian, h.file_type, h.machine, h.entry),
        (32, Endian::Big, ElfType::Dynamic, 40, 0x8004)
    );
    assert_eq!(&out[36..40], &0x0500_0000u32.to_be_bytes());
    let vaddrs: Vec<u64> = elf.load_segments().map(|s| s.vaddr).collect();
    assert_eq!(vaddrs, [0x8000, 0x9000]);
    for s in elf.load_segments() {
        let want: &[u8] = if s.vaddr == 0x8000 { &low } else { &high };
        assert_eq!(s.data(&out).unwrap(), want);
        assert_eq!(s.paddr, s.vaddr + 1);
    }
    let sections = Sections::parse(&out).unwrap();
    assert_eq!(sections.find(b".data").unwrap().1.flags, 3);
    let table = sections.symbols().unwrap().unwrap();
    assert_eq!((table.len(), table.first_global()), (4, 2));
    let listed: Vec<_> = table
        .iter()
        .map(|s| {
            (
                table.name(&s).unwrap().to_vec(),
                s.value,
                s.size,
                s.info,
                s.shndx,
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            (Vec::new(), 0, 0, 0, 0),
            (Vec::new(), 0x8004, 4, 0, 2),
            (b"g".to_vec(), 0x9000, 4, 0x11, 1),
            (b"f".to_vec(), 0x8004, 4, 0x12, 2),
        ]
    );
    refused(&model, &out);
}

/// What the writer must refuse, from a model it accepts.
fn refused(model: &ElfModel<'_>, out: &[u8]) {
    let size = out.len();
    assert_eq!(model.write(size).unwrap(), out);
    assert_eq!(
        model.write(size - 1),
        Err(RebuildError::TooLarge { limit: size - 1 })
    );
    let with = |f: &dyn Fn(&mut ElfModel<'_>)| {
        let mut m = model.clone();
        f(&mut m);
        m.write(1 << 20).map(|_| ())
    };
    assert_eq!(with(&|m| m.bits = 16), Err(RebuildError::Class));
    assert_eq!(
        with(&|m| m.file_type = ElfType::Relocatable),
        Err(RebuildError::Class)
    );
    let wide = 1u64 << 32;
    let range = |address| Err(RebuildError::AddressRange { address });
    assert_eq!(with(&|m| m.entry = wide), range(wide));
    assert_eq!(with(&|m| m.symbols[0].value = wide), range(wide));
    assert_eq!(with(&|m| m.segments[0].paddr = wide), range(wide));
    assert_eq!(
        with(&|m| m.segments[0].vaddr = wide - 0x10),
        range(wide - 0x10 + 0x3f)
    );
    assert_eq!(with(&|m| m.segments.clear()), Err(RebuildError::Segments));
    assert_eq!(
        with(&|m| m.segments[0].memsz = 1),
        Err(RebuildError::Segments)
    );
    assert_eq!(
        with(&|m| m.segments = vec![m.segments[0]; MAX_LOAD_SEGMENTS + 1]),
        Err(RebuildError::Segments)
    );
    assert_eq!(
        with(&|m| m.symbols[0].section = Some(2)),
        Err(RebuildError::Section)
    );
    assert_eq!(
        with(&|m| m.sections[0].size = 0x21),
        Err(RebuildError::Section)
    );
    assert_eq!(
        with(&|m| m.sections[0].addr = 0x7000),
        Err(RebuildError::Section)
    );
    assert_eq!(
        with(&|m| m.sections = vec![m.sections[0].clone(); 0xff00 - 4]),
        Err(RebuildError::Section)
    );
    assert_eq!(
        with(&|m| m.symbols[0].name = b"a\0b".to_vec()),
        Err(RebuildError::Name)
    );
    assert_eq!(
        with(&|m| m.symbols[0].name = vec![b'a'; (1 << 16) + 1]),
        Err(RebuildError::Name)
    );
    assert_eq!(
        with(&|m| m.sections[0].name = "a\0".into()),
        Err(RebuildError::Name)
    );
}

#[test]
fn rebuild_from_kallsyms() {
    // Raw images: the recovered set is the emitted one, at the base the image was built for.
    for (name, spec) in variants() {
        let spec = Spec { elf: false, ..spec };
        let b = built(&spec);
        let k = Kallsyms::find_with_base(&b.image, spec.base).expect(name);
        let opts = RebuildOptions {
            bits: Some(if spec.pointer == 8 { 64 } else { 32 }),
            ..options()
        };
        let out = rebuild_elf(&k, &opts).expect(name);
        let elf = Vmlinux::parse(&out).unwrap();
        assert_eq!(elf.entry(), spec.base, "{name}");
        assert_eq!(elf.link_base().unwrap().vaddr, spec.base, "{name}");
        let segment = elf.load_segments().next().unwrap();
        assert_eq!(segment.data(&out).unwrap(), b.image, "{name}");
        let mut got: Vec<_> = rows(&out).into_iter().map(|r| (r.0, r.1)).collect();
        got.sort();
        let mut want: Vec<_> = b.syms.iter().map(|s| (s.name.clone(), s.addr)).collect();
        want.sort();
        assert_eq!(got, want, "{name}");
        sections_match_segments(&out);
    }
    // Without a base, place-relative addresses are image offsets and the image is put at 0.
    let spec = Spec {
        elf: false,
        ..Spec::v7()
    };
    let b = built(&spec);
    let k = Kallsyms::find(&b.image).unwrap();
    let out = rebuild_elf(&k, &options()).unwrap();
    let elf = Vmlinux::parse(&out).unwrap();
    assert_eq!(elf.link_base().unwrap().vaddr, 0);
    assert_eq!(elf.entry(), 0);
    // Without `_text` and without a base there is nothing to place an absolute table by.
    let spec = Spec {
        elf: false,
        encoding: Encoding::Absolute,
        order: Order::AddressesFirst,
        align: 8,
        ..Spec::v7()
    };
    let mut syms = layout(spec.base);
    syms.retain(|s| s.name != "_text" && s.name != "_stext");
    let b = build(&spec, &syms);
    let k = Kallsyms::find(&b.image).unwrap();
    assert_eq!(rebuild_elf(&k, &options()), Err(RebuildError::NoBase));
}

/// An input with more than one load segment, out of address order, as an x86-64 SMP kernel with its per-CPU
/// segment at 0 has; `e_flags` set; and program headers that load nothing.
#[test]
fn rebuild_from_kallsyms_segments() {
    let spec = Spec::v7();
    let mut b = built(&spec);
    let word = |image: &mut [u8], at: usize, v: u32| {
        image[at..at + 4].copy_from_slice(&v.to_le_bytes());
    };
    word(&mut b.image, 48, 0x0500_0000);
    word(&mut b.image, 56, 4);
    // type, flags, then offset, vaddr, paddr, filesz, memsz, align.
    for (i, (kind, flags, fields)) in [
        (1u32, 6u32, [0, 0, 0x200_0000, 0x10, 0x100, 0x1000]),
        (1, 4, [0, 0x5000, 0x5000, 0, 0, 0x1000]),
        (4, 4, [0, 0, 0, 0x10, 0x10, 4]),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x80 + 56 * (i + 1);
        word(&mut b.image, at, kind);
        word(&mut b.image, at + 4, flags);
        for (j, v) in fields.into_iter().enumerate() {
            put(&mut b.image, at + 8 + 8 * j, v, &spec);
        }
    }
    let k = Kallsyms::find(&b.image).unwrap();
    let model = ElfModel::from_kallsyms(&k, &RebuildOptions::default()).unwrap();
    assert_eq!(model.flags, 0x0500_0000);
    let segments: Vec<_> = model
        .segments
        .iter()
        .map(|s| (s.vaddr, s.paddr, s.data.len(), s.memsz))
        .collect();
    assert_eq!(
        segments,
        [
            (0, 0x200_0000, 0x10, 0x100),
            (
                spec.base,
                spec.base & 0x7fff_ffff,
                b.image.len() - 0x200,
                MEMSZ
            ),
        ]
    );
    let names: Vec<&str> = model.sections.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        [
            ".data",
            ".bss",
            ".text",
            ".rodata",
            ".init.text",
            ".rodata.1",
            ".bss.1"
        ]
    );
    let out = model.write(1 << 20).unwrap();
    same_segments(&b.image, &out);
    sections_match_segments(&out);
    assert_eq!(&out[48..52], &0x0500_0000u32.to_le_bytes());
    assert_eq!(rows(&out).len(), b.syms.len());
}

/// A raw image whose `_text` is not its first byte: the caller's base places byte 0, not `_text`.
#[test]
fn rebuild_from_kallsyms_head() {
    let spec = Spec {
        elf: false,
        ..Spec::v7()
    };
    let b = build(&spec, &layout(spec.base + 0x100));
    for (k, base) in [
        (Kallsyms::find_with_base(&b.image, spec.base), spec.base),
        (Kallsyms::find(&b.image), 0),
    ] {
        let out = rebuild_elf(&k.unwrap(), &options()).unwrap();
        let elf = Vmlinux::parse(&out).unwrap();
        assert_eq!(elf.link_base().unwrap().vaddr, base);
        assert_eq!(elf.entry(), base + 0x100);
    }
}

/// A table that stores addresses does not need the caller's base to decode, but the bytes still start there: the
/// segment goes to the base given, not to `_text`.
#[test]
fn rebuild_from_kallsyms_head_stored() {
    let spec = Spec {
        elf: false,
        encoding: Encoding::BaseRelative,
        align: 8,
        ..Spec::v7()
    };
    let b = build(&spec, &layout(spec.base + 0x100));
    let k = Kallsyms::find_with_base(&b.image, spec.base).unwrap();
    assert_eq!(k.evidence().mapping, vmlinuxkit::Mapping::Stored);
    let out = rebuild_elf(&k, &options()).unwrap();
    let elf = Vmlinux::parse(&out).unwrap();
    assert_eq!(elf.link_base().unwrap().vaddr, spec.base);
    assert_eq!(elf.entry(), spec.base + 0x100);
}

#[test]
fn rebuild_from_kallsyms_hostile() {
    let spec = Spec::v7();
    let b = built(&spec);
    let rebuild = |image: &[u8], opts: &RebuildOptions| {
        Kallsyms::find(image).map(|k| rebuild_elf(&k, opts).map(|out| out.len()))
    };
    let size = rebuild(&b.image, &options()).unwrap().unwrap();
    // The cap holds for the names on the way and for the output.
    for limit in [0, 100, 20_000, size - 1] {
        let opts = RebuildOptions {
            max_size: limit,
            ..options()
        };
        assert_eq!(
            rebuild(&b.image, &opts).unwrap(),
            Err(RebuildError::TooLarge { limit })
        );
    }
    // The names alone are held to the cap, before anything is written.
    let k = Kallsyms::find(&b.image).unwrap();
    let opts = RebuildOptions {
        max_size: 20_000,
        ..options()
    };
    assert_eq!(
        ElfModel::from_kallsyms(&k, &opts),
        Err(RebuildError::TooLarge { limit: 20_000 })
    );
    // A segment that runs past the file, one with more bytes than memory, and one that wraps.
    let mut image = b.image.clone();
    put(&mut image, 0x80 + 32, u64::MAX / 2, &spec);
    put(&mut image, 0x80 + 40, u64::MAX / 2, &spec);
    assert_eq!(
        rebuild(&image, &options()).unwrap(),
        Err(RebuildError::Image(Error::OutOfRange))
    );
    let mut image = b.image.clone();
    put(&mut image, 0x80 + 40, 1, &spec);
    assert_eq!(
        rebuild(&image, &options()).unwrap(),
        Err(RebuildError::Segments)
    );
    // The model refuses it too, before any writer sees it.
    let k = Kallsyms::find(&image).unwrap();
    assert_eq!(
        ElfModel::from_kallsyms(&k, &options()),
        Err(RebuildError::Segments)
    );
    let mut image = b.image.clone();
    put(&mut image, 0x80 + 40, u64::MAX, &spec);
    assert_eq!(
        rebuild(&image, &options()).unwrap(),
        Err(RebuildError::AddressRange { address: spec.base })
    );
    // A program header table outside the image.
    let mut image = b.image.clone();
    put(&mut image, 32, u64::MAX / 2, &spec);
    assert!(matches!(
        rebuild(&image, &options()),
        Ok(Err(RebuildError::Image(_)))
    ));
    // Flipped bytes anywhere: an error or a file that reads back, never a panic.
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut files = 0;
    for _ in 0..600 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let mut image = b.image.clone();
        // Half the flips in the headers.
        let span = if seed & 1 == 0 {
            0xc0
        } else {
            image.len() as u64
        };
        let at = usize::try_from((seed >> 8) % span).unwrap();
        image[at] ^= seed.to_le_bytes()[7] | 1;
        let out = Kallsyms::find(&image)
            .ok()
            .and_then(|k| Some((k.len(), rebuild_elf(&k, &options()).ok()?)));
        if let Some((count, out)) = out {
            files += 1;
            let sections = Sections::parse(&out).expect("sections");
            let table = sections.symbols().expect("a table").expect("symbols");
            assert_eq!(table.len(), count as usize + 1);
            sections_match_segments(&out);
        }
    }
    assert!(files > 100, "{files}");
}

/// The rebuilt file of a real `vmlinux`: its symbols are those of `System.map` (less what the generator drops),
/// and its entry, link base and segments are the input's. `VMLINUXKIT_REBUILD_OUT` names a file to write the
/// output to, for a check with another tool.
#[test]
#[ignore = "needs VMLINUXKIT_REAL_VMLINUX and VMLINUXKIT_REAL_SYSTEM_MAP"]
fn rebuild_from_kallsyms_real() {
    let path = std::env::var_os("VMLINUXKIT_REAL_VMLINUX").expect("VMLINUXKIT_REAL_VMLINUX");
    let image = std::fs::read(path).expect("read VMLINUXKIT_REAL_VMLINUX");
    let map = std::env::var("VMLINUXKIT_REAL_SYSTEM_MAP").expect("VMLINUXKIT_REAL_SYSTEM_MAP");
    let map = std::fs::read_to_string(map).expect("read System.map");
    let kept = [
        "__kernel_syscall_via_break",
        "__kernel_syscall_via_epc",
        "__kernel_sigtramp",
        "__gp",
    ];
    let mut want = Vec::new();
    for line in map.lines() {
        let mut f = line.split_whitespace();
        let addr = u64::from_str_radix(f.next().unwrap(), 16).unwrap();
        let letter = f.next().unwrap().bytes().next().unwrap();
        let name = f.next().unwrap().to_string();
        if matches!(letter, b'u' | b'n')
            || (letter.eq_ignore_ascii_case(&b'A') && !kept.contains(&name.as_str()))
        {
            continue;
        }
        want.push((name, addr, letter));
    }
    let address = |name: &str| want.iter().find(|s| s.0 == name).map(|s| s.1).unwrap();
    let code = [
        (address("_text"), address("_etext")),
        (address("_sinittext"), address("_einittext")),
    ];
    let text_start = address("_text");
    let mut want: Vec<(String, u64, u8, u8)> = want
        .into_iter()
        .map(|(name, addr, letter)| {
            let in_code = code.iter().any(|&(from, to)| addr >= from && addr < to);
            let &(_, binding, data_type, code_type) =
                LETTERS.iter().find(|l| l.0 == letter).expect("a letter");
            (
                name,
                addr,
                binding,
                if in_code { code_type } else { data_type },
            )
        })
        .collect();
    want.sort();

    let k = Kallsyms::find(&image).expect("a table");
    let out = rebuild_elf(&k, &RebuildOptions::default()).expect("an ELF file");
    if let Some(path) = std::env::var_os("VMLINUXKIT_REBUILD_OUT") {
        std::fs::write(path, &out).expect("write VMLINUXKIT_REBUILD_OUT");
    }
    let listed = rows(&out);
    let got: Vec<_> = listed
        .iter()
        .map(|r| (r.0.clone(), r.1, r.2, r.3))
        .collect();
    let abs = listed.iter().filter(|r| r.4 == "ABS").count();
    println!(
        "{} symbols, {} in System.map, {abs} absolute, {} bytes",
        got.len(),
        want.len(),
        out.len()
    );
    let differ = got.iter().zip(&want).find(|(a, b)| a != b);
    assert_eq!(got.len(), want.len());
    assert!(differ.is_none(), "{differ:?}");
    same_segments(&image, &out);
    sections_match_segments(&out);
    assert_eq!(
        Vmlinux::parse(&out).unwrap().link_base().unwrap().vaddr,
        text_start
    );

    // The same kernel as a raw image of its first load segment, at that segment's address.
    let load = Vmlinux::parse(&image)
        .unwrap()
        .load_segments()
        .next()
        .expect("a segment");
    let raw = load.data(&image).unwrap();
    let k = Kallsyms::find_with_base(raw, load.vaddr).expect("a table in the raw image");
    let out = rebuild_elf(&k, &options()).expect("an ELF file");
    let mut got: Vec<_> = rows(&out).into_iter().map(|r| (r.0, r.1)).collect();
    got.sort();
    let want: Vec<_> = want.into_iter().map(|s| (s.0, s.1)).collect();
    assert_eq!(got, want);
    let elf = Vmlinux::parse(&out).unwrap();
    assert_eq!(elf.link_base().unwrap().vaddr, load.vaddr);
    assert_eq!(elf.entry(), load.vaddr);
}
