//! Tests for the `sym.*` rows of `ROADMAP.md` (symbol tables, E9, E13, E17 to E20). Images are hand-built from
//! `docs/sources.md`, with the symbol offsets written out below independently of the crate; none is from a real file.

#[allow(dead_code)]
mod common;

use common::{DATA, Sh, Spec, all_specs};
use elfobjkit::shdr::{
    SHT_DYNSYM, SHT_NOBITS, SHT_PROGBITS, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX,
};
use elfobjkit::symbol::{ShndxKind, Symbol, SymbolClass};
use elfobjkit::{Elf, Error, Violation};

/// A symbol with every field, widened to the largest class.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
struct S {
    name: u32,
    value: u64,
    size: u64,
    info: u8,
    other: u8,
    shndx: u16,
}

fn sym_len(spec: &Spec) -> usize {
    if spec.is32() { 16 } else { 24 }
}

/// Writes a symbol at `at` with the E2 offsets: ELF32 name 0, value 4, size 8, info 12, other 13, shndx 14;
/// ELF64 name 0, info 4, other 5, shndx 6, value 8, size 16.
fn put_sym(spec: &Spec, v: &mut [u8], at: usize, s: &S) {
    spec.put(v, at, u64::from(s.name), 4);
    if spec.is32() {
        spec.put(v, at + 4, s.value, 4);
        spec.put(v, at + 8, s.size, 4);
        v[at + 12] = s.info;
        v[at + 13] = s.other;
        spec.put(v, at + 14, u64::from(s.shndx), 2);
    } else {
        v[at + 4] = s.info;
        v[at + 5] = s.other;
        spec.put(v, at + 6, u64::from(s.shndx), 2);
        spec.put(v, at + 8, s.value, 8);
        spec.put(v, at + 16, s.size, 8);
    }
}

fn sym_of(s: &S) -> Symbol {
    Symbol {
        name: s.name,
        value: s.value,
        size: s.size,
        info: s.info,
        other: s.other,
        shndx: s.shndx,
    }
}

const SYM_AT: usize = DATA;
const STR_AT: usize = DATA + 0x300;
const DECOY_AT: usize = DATA + 0x340;
const SHNDX_AT: usize = DATA + 0x360;

/// A file with sections 0 null, 1 the symbol table, 2 a string table, 3 a decoy string table and, when asked, 4 the
/// extended section-index section.
struct Img {
    syms: Vec<S>,
    ty: u32,
    link: u32,
    info: u32,
    entsize: Option<u64>,
    extra: usize,
    strtab: Vec<u8>,
    shndx: Option<Vec<u32>>,
    shndx_link: u32,
}

impl Img {
    fn new(syms: &[S]) -> Self {
        Self {
            syms: syms.to_vec(),
            ty: SHT_SYMTAB,
            link: 2,
            info: 1,
            entsize: None,
            extra: 0,
            strtab: b"\0main\0foo\0".to_vec(),
            shndx: None,
            shndx_link: 1,
        }
    }

    fn build(&self, spec: &Spec) -> Vec<u8> {
        let n = sym_len(spec);
        let symtab = Sh {
            sh_type: self.ty,
            offset: SYM_AT as u64,
            size: (self.syms.len() * n + self.extra) as u64,
            link: self.link,
            info: self.info,
            entsize: self.entsize.unwrap_or(n as u64),
            ..Sh::default()
        };
        let strtab = |at: usize, len: usize| Sh {
            sh_type: SHT_STRTAB,
            offset: at as u64,
            size: len as u64,
            ..Sh::default()
        };
        let decoy = b"\0decoy\0";
        let mut shs = vec![
            Sh::default(),
            symtab,
            strtab(STR_AT, self.strtab.len()),
            strtab(DECOY_AT, decoy.len()),
        ];
        if let Some(w) = &self.shndx {
            shs.push(Sh {
                sh_type: SHT_SYMTAB_SHNDX,
                offset: SHNDX_AT as u64,
                size: (w.len() * 4) as u64,
                link: self.shndx_link,
                entsize: 4,
                ..Sh::default()
            });
        }
        let mut v = spec.build(&[], &shs, DATA + 0x400);
        for (i, s) in self.syms.iter().enumerate() {
            put_sym(spec, &mut v, SYM_AT + i * n, s);
        }
        v[STR_AT..STR_AT + self.strtab.len()].copy_from_slice(&self.strtab);
        v[DECOY_AT..DECOY_AT + decoy.len()].copy_from_slice(decoy);
        for (i, w) in self.shndx.iter().flatten().enumerate() {
            spec.put(&mut v, SHNDX_AT + i * 4, u64::from(*w), 4);
        }
        v
    }
}

fn local(name: u32) -> S {
    S {
        name,
        info: 0x04, // LOCAL FILE
        shndx: 0xfff1,
        ..S::default()
    }
}

fn global(name: u32) -> S {
    S {
        name,
        info: 0x12, // GLOBAL FUNC
        shndx: 1,
        value: 0x1000,
        size: 8,
        ..S::default()
    }
}

fn violations(spec: &Spec, img: &Img) -> Vec<Violation> {
    let bytes = img.build(spec);
    Elf::parse(&bytes).unwrap().symbol_violations()
}

#[test]
fn elf32_sym_fields() {
    for spec in [Spec::elf32(), Spec::elf32().msb()] {
        let a = S {
            name: 0x0a0b_0c0d,
            value: 0x1122_3344,
            size: 0x5566_7788,
            info: 0x9a,
            other: 0xbc,
            shndx: 0xde12,
        };
        let b = S {
            name: 0x0102_0304,
            value: 0x0506_0708,
            size: 0x090a_0b0c,
            info: 0x0d,
            other: 0x0e,
            shndx: 0x0f10,
        };
        let bytes = Img::new(&[S::default(), a, b]).build(&spec);
        let elf = Elf::parse(&bytes).unwrap();
        let t = elf.symbol_table(1).unwrap();
        assert_eq!(t.entry_size(), 16);
        assert_eq!(t.len(), 3);
        assert_eq!(t.get(0), Some(sym_of(&S::default())));
        assert_eq!(t.get(1), Some(sym_of(&a)));
        assert_eq!(t.get(2), Some(sym_of(&b)));
        assert_eq!(t.get(3), None);
        assert_eq!(t.iter().count(), 3);
    }
}

#[test]
fn elf64_sym_fields_info_before_value() {
    for spec in [Spec::elf64(), Spec::elf64().msb()] {
        let a = S {
            name: 0x0a0b_0c0d,
            value: 0x1122_3344_5566_7788,
            size: 0x99aa_bbcc_ddee_ff01,
            info: 0x9a,
            other: 0xbc,
            shndx: 0xde12,
        };
        let b = S {
            name: 0x0102_0304,
            value: 0x0506_0708_090a_0b0c,
            size: 0x0d0e_0f10_1112_1314,
            info: 0x15,
            other: 0x16,
            shndx: 0x1718,
        };
        let bytes = Img::new(&[S::default(), a, b]).build(&spec);
        let elf = Elf::parse(&bytes).unwrap();
        let t = elf.symbol_table(1).unwrap();
        assert_eq!(t.entry_size(), 24);
        assert_eq!(t.len(), 3);
        assert_eq!(t.get(1), Some(sym_of(&a)));
        assert_eq!(t.get(2), Some(sym_of(&b)));
        assert_eq!(t.get(3), None);
        // The raw bytes of entry 1: name at 0, then info, other, shndx, then value (E2).
        let at = SYM_AT + 24;
        assert_eq!(bytes[at + 4], 0x9a);
        assert_eq!(bytes[at + 5], 0xbc);
    }
}

#[test]
fn count_is_size_over_entry_size() {
    for spec in all_specs() {
        for n in 0..=5usize {
            let syms = vec![global(1); n];
            let bytes = Img::new(&syms).build(&spec);
            let elf = Elf::parse(&bytes).unwrap();
            let t = elf.symbol_table(1).unwrap();
            assert_eq!(t.len(), n as u64, "{n} entries");
            assert_eq!(t.is_empty(), n == 0);
            assert_eq!(t.tail_len(), 0);
            assert_eq!(t.get(n as u64), None);
            assert_eq!(t.iter().count(), n);
        }
    }
}

#[test]
fn symbol_table_errors_are_not_reads() {
    let spec = Spec::elf64();
    // A hostile size that leaves the buffer is an error on access, and nothing is allocated for it.
    let mut bytes = Img::new(&[S::default()]).build(&spec);
    let shoff = usize::try_from(Elf::parse(&bytes).unwrap().header.shoff).unwrap();
    spec.put(&mut bytes, shoff + 64 + 32, u64::MAX, 8);
    let elf = Elf::parse(&bytes).unwrap();
    assert!(matches!(
        elf.symbol_table(1),
        Err(Error::OutOfBounds {
            what: "section",
            ..
        })
    ));
    // Wrong type, bad index.
    let bytes = Img::new(&[S::default()]).build(&spec);
    let elf = Elf::parse(&bytes).unwrap();
    assert_eq!(
        elf.symbol_table(2).map(|_| ()),
        Err(Error::NotSymbolTable {
            sh_type: SHT_STRTAB
        })
    );
    assert_eq!(
        elf.symbol_table(0).map(|_| ()),
        Err(Error::NotSymbolTable { sh_type: 0 })
    );
    assert_eq!(
        elf.symbol_table(9).map(|_| ()),
        Err(Error::IndexOutOfRange {
            what: "symbol table",
            index: 9,
            count: 4
        })
    );
    // A section of another type (here NOBITS) is not a symbol table, whatever it holds.
    let mut img = Img::new(&[S::default(); 3]);
    img.ty = SHT_NOBITS;
    assert_eq!(
        Elf::parse(&img.build(&spec))
            .unwrap()
            .symbol_table(1)
            .map(|t| t.len()),
        Err(Error::NotSymbolTable {
            sh_type: SHT_NOBITS
        })
    );
}

#[test]
fn entsize_zero_or_wrong_is_a_violation() {
    for spec in all_specs() {
        let n = sym_len(&spec) as u64;
        let syms = [S::default(), global(1), global(6)];
        for bad in [
            0,
            n - 4,
            n + 8,
            16 + 24 - n,
            if spec.is32() { 0xffff_ffff } else { 1 << 40 },
        ] {
            let mut img = Img::new(&syms);
            img.entsize = Some(bad);
            let bytes = img.build(&spec);
            let elf = Elf::parse(&bytes).unwrap();
            // The structure size is used whatever the file says.
            let t = elf.symbol_table(1).unwrap();
            assert_eq!(t.len(), 3, "entsize {bad}");
            assert_eq!(t.get(2), Some(sym_of(&syms[2])));
            assert_eq!(
                t.violations(),
                vec![Violation::SymbolEntsize {
                    section: 1,
                    got: bad,
                    expected: n
                }]
            );
        }
        assert_eq!(violations(&spec, &Img::new(&syms)), Vec::new());
    }
}

#[test]
fn partial_tail_entry_is_reported() {
    for spec in all_specs() {
        let n = sym_len(&spec);
        for extra in [1, 5, n - 1] {
            let mut img = Img::new(&[S::default(), global(1), global(6)]);
            img.extra = extra;
            let bytes = img.build(&spec);
            let elf = Elf::parse(&bytes).unwrap();
            let t = elf.symbol_table(1).unwrap();
            assert_eq!(t.len(), 3, "extra {extra}");
            assert_eq!(t.tail_len(), extra as u64);
            assert_eq!(t.get(3), None);
            assert_eq!(
                t.violations(),
                vec![Violation::SymbolPartialTail {
                    section: 1,
                    tail: extra as u64
                }]
            );
        }
        // Less than one whole entry: no symbols, the tail reported.
        let mut img = Img::new(&[]);
        img.extra = 5;
        let bytes = img.build(&spec);
        let t = Elf::parse(&bytes).unwrap().symbol_table(1).unwrap();
        assert_eq!((t.len(), t.tail_len()), (0, 5));
        assert!(t.get(0).is_none());
    }
}

fn info_sym(info: u8, other: u8) -> Symbol {
    Symbol {
        info,
        other,
        ..sym_of(&S::default())
    }
}

#[test]
fn info_splits_bind_and_type() {
    let s = info_sym(0x12, 0);
    assert_eq!((s.bind(), s.sym_type()), (1, 2));
    assert_eq!(
        (s.bind_name(), s.type_name()),
        (Some("GLOBAL"), Some("FUNC"))
    );
    let s = info_sym(0x21, 0);
    assert_eq!((s.bind(), s.sym_type()), (2, 1));
    assert_eq!(
        (s.bind_name(), s.type_name()),
        (Some("WEAK"), Some("OBJECT"))
    );
    let s = info_sym(0x00, 0);
    assert_eq!(
        (s.bind_name(), s.type_name()),
        (Some("LOCAL"), Some("NOTYPE"))
    );
    let s = info_sym(0xd6, 0);
    assert_eq!((s.bind(), s.sym_type()), (13, 6));
    assert_eq!(s.type_name(), Some("TLS"));
    assert_eq!(s.bind_name(), None);
    for (t, name) in [
        (0, "NOTYPE"),
        (1, "OBJECT"),
        (2, "FUNC"),
        (3, "SECTION"),
        (4, "FILE"),
        (5, "COMMON"),
        (6, "TLS"),
    ] {
        assert_eq!(info_sym(t, 0).type_name(), Some(name));
        assert_eq!(info_sym(0xf0 | t, 0).type_name(), Some(name));
    }
    // And through a file, in every class and byte order.
    for spec in all_specs() {
        let a = S {
            info: 0x2c,
            ..global(1)
        };
        let bytes = Img::new(&[S::default(), a]).build(&spec);
        let t = Elf::parse(&bytes).unwrap().symbol_table(1).unwrap();
        let s = t.get(1).unwrap();
        assert_eq!((s.bind(), s.sym_type()), (2, 12));
    }
}

#[test]
fn other_uses_low_two_bits() {
    for (other, vis, name) in [
        (0x00, 0, "DEFAULT"),
        (0x01, 1, "INTERNAL"),
        (0x02, 2, "HIDDEN"),
        (0x03, 3, "PROTECTED"),
        (0x04, 0, "DEFAULT"),
        (0xfd, 1, "INTERNAL"),
        (0xfe, 2, "HIDDEN"),
        (0xff, 3, "PROTECTED"),
        (0x7c, 0, "DEFAULT"),
    ] {
        let s = info_sym(0, other);
        assert_eq!(s.visibility(), vis, "other {other:#x}");
        assert_eq!(s.visibility_name(), name);
        // The raw byte is kept, with the bits the gABI says are zero.
        assert_eq!(s.other, other);
    }
}

#[test]
fn ranges_are_classified() {
    use SymbolClass::{
        OsSpecific as Os, ProcessorSpecific as Proc, Reserved as Res, Standard as Std,
    };
    let binds = [
        Std, Std, Std, Res, Res, Res, Res, Res, Res, Res, Os, Os, Os, Proc, Proc, Proc,
    ];
    let types = [
        Std, Std, Std, Std, Std, Std, Std, Res, Res, Res, Os, Os, Os, Proc, Proc, Proc,
    ];
    for v in 0..16u8 {
        assert_eq!(
            info_sym(v << 4, 0).bind_class(),
            binds[v as usize],
            "bind {v}"
        );
        assert_eq!(info_sym(v, 0).type_class(), types[v as usize], "type {v}");
        // A binding never leaks into the type class and the reverse.
        assert_eq!(info_sym(v << 4, 0).type_class(), Std);
        assert_eq!(info_sym(v, 0).bind_class(), Std);
    }
}

#[test]
fn gnu_ifunc_value_stays_raw() {
    // `STT_GNU_IFUNC` is not in the corpus (X5): no type above 6 is named, whatever number it has, and the raw
    // value survives in `sym_type`. The OS range of the gABI covers 10 to 12 and is only classified.
    for t in 7..16u8 {
        let s = info_sym(0x10 | t, 0);
        assert_eq!(s.sym_type(), t);
        assert_eq!(s.type_name(), None, "type {t}");
    }
    assert_eq!(info_sym(10, 0).type_class(), SymbolClass::OsSpecific);
    for spec in all_specs() {
        let a = S {
            info: 0x1a,
            ..global(1)
        };
        let bytes = Img::new(&[S::default(), a]).build(&spec);
        let s = Elf::parse(&bytes)
            .unwrap()
            .symbol_table(1)
            .unwrap()
            .get(1)
            .unwrap();
        assert_eq!((s.info, s.sym_type(), s.type_name()), (0x1a, 10, None));
    }
}

#[test]
fn special_indexes_are_named() {
    use ShndxKind::{Abs, Common, Index, OsSpecific, ProcessorSpecific, Reserved, Undef, XIndex};
    for (raw, kind) in [
        (0, Undef),
        (1, Index(1)),
        (0xfeff, Index(0xfeff)),
        (0xff00, ProcessorSpecific(0xff00)),
        (0xff1f, ProcessorSpecific(0xff1f)),
        (0xff20, OsSpecific(0xff20)),
        (0xff3f, OsSpecific(0xff3f)),
        (0xff40, Reserved(0xff40)),
        (0xfff0, Reserved(0xfff0)),
        (0xfff1, Abs),
        (0xfff2, Common),
        (0xfff3, Reserved(0xfff3)),
        (0xfffe, Reserved(0xfffe)),
        (0xffff, XIndex),
    ] {
        assert_eq!(ShndxKind::of(raw), kind, "{raw:#x}");
    }
    for spec in all_specs() {
        let syms = [
            S::default(),
            S {
                shndx: 0xfff1,
                ..global(1)
            },
            S {
                shndx: 0xfff2,
                ..global(1)
            },
            S {
                shndx: 7,
                ..global(1)
            },
        ];
        let bytes = Img::new(&syms).build(&spec);
        let t = Elf::parse(&bytes).unwrap().symbol_table(1).unwrap();
        let kinds: Vec<_> = t
            .iter()
            .enumerate()
            .map(|(i, s)| t.section_of(i as u64, &s).unwrap())
            .collect();
        assert_eq!(kinds, [Undef, Abs, Common, Index(7)]);
        assert_eq!(t.get(1).unwrap().shndx_kind(), Abs);
    }
}

fn xindex(name: u32) -> S {
    S {
        shndx: 0xffff,
        ..global(name)
    }
}

#[test]
fn xindex_reads_the_shndx_section() {
    for spec in all_specs() {
        let mut img = Img::new(&[
            S::default(),
            xindex(1),
            S {
                shndx: 5,
                ..global(1)
            },
            xindex(1),
        ]);
        img.shndx = Some(vec![0, 0x0001_2345, 0, 0x0001_ff00]);
        let bytes = img.build(&spec);
        let elf = Elf::parse(&bytes).unwrap();
        let t = elf.symbol_table(1).unwrap();
        let at = |i: u64| t.section_of(i, &t.get(i).unwrap());
        assert_eq!(at(1), Ok(ShndxKind::Index(0x0001_2345)));
        assert_eq!(at(2), Ok(ShndxKind::Index(5)));
        assert_eq!(at(3), Ok(ShndxKind::Index(0x0001_ff00)));
        assert_eq!(at(0), Ok(ShndxKind::Undef));
        assert_eq!(t.get(1).unwrap().shndx_kind(), ShndxKind::XIndex);
        assert_eq!(elf.symbol_violations(), Vec::new());

        // A non-zero word for a symbol that is not an escape is reported, once.
        let mut bad = Img::new(&[
            S::default(),
            xindex(1),
            S {
                shndx: 5,
                ..global(1)
            },
            S {
                shndx: 6,
                ..global(1)
            },
        ]);
        bad.shndx = Some(vec![0, 9, 8, 7]);
        let bytes = bad.build(&spec);
        assert_eq!(
            Elf::parse(&bytes).unwrap().symbol_violations(),
            vec![Violation::ShndxWordNotZero {
                section: 4,
                index: 2
            }]
        );

        // A section with fewer words than symbols: the missing word is an error for that entry only.
        let mut short = Img::new(&[S::default(), xindex(1), global(1), xindex(1)]);
        short.shndx = Some(vec![0, 3, 0]);

        let bytes = short.build(&spec);
        let elf = Elf::parse(&bytes).unwrap();
        let t = elf.symbol_table(1).unwrap();
        assert_eq!(t.section_of(1, &t.get(1).unwrap()), Ok(ShndxKind::Index(3)));
        assert!(matches!(
            t.section_of(3, &t.get(3).unwrap()),
            Err(Error::Truncated { .. })
        ));
        assert_eq!(
            elf.symbol_violations(),
            vec![Violation::ShndxSizeMismatch {
                section: 4,
                got: 12,
                expected: 16
            }]
        );

        // More words than symbols is a size mismatch too.
        let mut long = Img::new(&[S::default(), xindex(1), global(1)]);
        long.shndx = Some(vec![0, 3, 0, 0, 0]);
        let bytes = long.build(&spec);
        assert_eq!(
            Elf::parse(&bytes).unwrap().symbol_violations(),
            vec![Violation::ShndxSizeMismatch {
                section: 4,
                got: 20,
                expected: 12
            }]
        );
    }
}

#[test]
fn missing_shndx_section_for_escape_is_refused_on_access() {
    for spec in all_specs() {
        let bytes = Img::new(&[S::default(), xindex(1), global(1)]).build(&spec);
        let elf = Elf::parse(&bytes).unwrap();
        let t = elf.symbol_table(1).unwrap();
        // The table and its other entries read; only the escape fails.
        assert_eq!(t.len(), 3);
        let missing = Err(Error::MissingSection {
            what: "SHT_SYMTAB_SHNDX",
        });
        assert_eq!(t.section_of(1, &t.get(1).unwrap()), missing);
        assert_eq!(t.section_of(2, &t.get(2).unwrap()), Ok(ShndxKind::Index(1)));

        // An extended section linked to some other table does not serve this one.
        let mut img = Img::new(&[S::default(), xindex(1)]);
        img.shndx = Some(vec![0, 4]);
        img.shndx_link = 2;
        let bytes = img.build(&spec);
        let elf = Elf::parse(&bytes).unwrap();
        let t = elf.symbol_table(1).unwrap();
        assert_eq!(t.section_of(1, &t.get(1).unwrap()), missing);
    }
}

#[test]
fn names_through_sh_link() {
    for spec in all_specs() {
        // strtab (section 2): "\0main\0foo\0"; decoy (section 3): "\0decoy\0".
        let syms = [S::default(), global(1), global(6), local(0)];
        let img = Img::new(&syms);
        let bytes = img.build(&spec);
        let elf = Elf::parse(&bytes).unwrap();
        let t = elf.symbol_table(1).unwrap();
        let name = |i: u64| t.name(&t.get(i).unwrap());
        assert_eq!(name(0), Ok(None));
        assert_eq!(name(1), Ok(Some(&b"main"[..])));
        assert_eq!(name(2), Ok(Some(&b"foo"[..])));
        assert_eq!(name(3), Ok(None));

        // The link, not the position, picks the table.
        let mut other = Img::new(&syms);
        other.link = 3;
        let bytes = other.build(&spec);
        let t = Elf::parse(&bytes).unwrap().symbol_table(1).unwrap();
        assert_eq!(t.name(&t.get(1).unwrap()), Ok(Some(&b"decoy"[..])));

        // A name past the table, and an unterminated one, are errors for that symbol.
        let mut bad = Img::new(&[S::default(), global(99), global(6)]);
        bad.strtab = b"\0main\0foo".to_vec();
        let bytes = bad.build(&spec);
        let t = Elf::parse(&bytes).unwrap().symbol_table(1).unwrap();
        assert_eq!(
            t.name(&t.get(1).unwrap()),
            Err(Error::BadStringIndex { index: 99, size: 9 })
        );
        assert_eq!(
            t.name(&t.get(2).unwrap()),
            Err(Error::Unterminated { what: "string" })
        );

        // No link: names are errors, the unnamed symbol is not, and the table still reads.
        for link in [0, 9] {
            let mut none = Img::new(&syms);
            none.link = link;
            let bytes = none.build(&spec);
            let t = Elf::parse(&bytes).unwrap().symbol_table(1).unwrap();
            assert_eq!(
                t.name(&t.get(1).unwrap()),
                Err(Error::MissingSection {
                    what: "symbol string table"
                })
            );
            assert_eq!(t.name(&t.get(0).unwrap()), Ok(None));
            assert_eq!(t.len(), 4);
        }

        // A link to a section that is not a string table is refused when a name is asked for.
        let mut wrong = Img::new(&syms);
        wrong.link = 1;
        let bytes = wrong.build(&spec);
        let t = Elf::parse(&bytes).unwrap().symbol_table(1).unwrap();
        assert_eq!(
            t.name(&t.get(1).unwrap()),
            Err(Error::NotStringTable {
                sh_type: SHT_SYMTAB
            })
        );
    }
}

#[test]
fn first_entry_must_be_null_is_reported() {
    for spec in all_specs() {
        assert_eq!(
            violations(&spec, &Img::new(&[S::default(), global(1)])),
            Vec::new()
        );
        let nonnull = [
            S {
                name: 1,
                ..S::default()
            },
            S {
                value: 1,
                ..S::default()
            },
            S {
                size: 1,
                ..S::default()
            },
            S {
                info: 1,
                ..S::default()
            },
            S {
                other: 1,
                ..S::default()
            },
            S {
                shndx: 1,
                ..S::default()
            },
        ];
        for first in nonnull {
            let mut img = Img::new(&[first, global(1)]);
            img.info = 1;
            assert_eq!(
                violations(&spec, &img),
                vec![Violation::SymbolFirstNotNull { section: 1 }],
                "{first:?}"
            );
        }
    }
}

#[test]
fn local_after_first_global_is_reported() {
    for spec in all_specs() {
        // null, L, L, G, L with the first non-local at 3: the local at 4 is out of order.
        let syms = [S::default(), local(1), local(1), global(1), local(1)];
        let mut img = Img::new(&syms);
        img.info = 3;
        assert_eq!(
            violations(&spec, &img),
            vec![Violation::LocalAfterFirstNonLocal {
                section: 1,
                index: 4
            }]
        );
        // Several offenders: the first only.
        let mut img = Img::new(&[S::default(), local(1), global(1), local(1), local(1)]);
        img.info = 2;
        assert_eq!(
            violations(&spec, &img),
            vec![Violation::LocalAfterFirstNonLocal {
                section: 1,
                index: 3
            }]
        );
        // Several non-local symbols below `sh_info`: the first only.
        let mut img = Img::new(&[S::default(), global(1), global(1), local(1)]);
        img.info = 3;
        assert_eq!(
            violations(&spec, &img),
            vec![
                Violation::NonLocalBeforeInfo {
                    section: 1,
                    index: 1
                },
                Violation::LocalAfterFirstNonLocal {
                    section: 1,
                    index: 3
                }
            ]
        );
        // Symbol 0 is the null symbol and is never judged by order, even with `sh_info` 0 (which is itself wrong).
        let mut img = Img::new(&[S::default(), global(1)]);
        img.info = 0;
        assert_eq!(
            violations(&spec, &img),
            vec![Violation::SymbolInfoZero { section: 1 }]
        );
        // A local exactly at `sh_info` is late; a non-local just below it is early.
        let mut img = Img::new(&[S::default(), local(1), local(1)]);
        img.info = 2;
        assert_eq!(
            violations(&spec, &img),
            vec![Violation::LocalAfterFirstNonLocal {
                section: 1,
                index: 2
            }]
        );
        let mut img = Img::new(&[S::default(), local(1), global(1)]);
        img.info = 3;
        assert_eq!(
            violations(&spec, &img),
            vec![Violation::NonLocalBeforeInfo {
                section: 1,
                index: 2
            }]
        );
        // A weak symbol is non-local.
        let weak = S {
            info: 0x20,
            ..global(1)
        };
        let mut img = Img::new(&[S::default(), local(1), weak]);
        img.info = 2;
        assert_eq!(violations(&spec, &img), Vec::new());
        // `sh_info` equal to the count (every symbol local) is fine; above it is reported.
        let mut img = Img::new(&[S::default(), local(1), local(1)]);
        img.info = 3;
        assert_eq!(violations(&spec, &img), Vec::new());
        img.info = 4;
        assert_eq!(
            violations(&spec, &img),
            vec![Violation::SymbolInfoBeyondTable {
                section: 1,
                info: 4
            }]
        );
        // A well-formed table.
        let mut img = Img::new(&[S::default(), local(1), global(1), weak]);
        img.info = 2;
        assert_eq!(violations(&spec, &img), Vec::new());
    }
}

/// Sections: 0 null, 1 PROGBITS named ".symtab", 2 DYNSYM named ".foo", 3 SYMTAB named ".dynsym", 4 SYMTAB, 5 STRTAB
/// ".shstrtab" (the section-name table and the symbols' string table).
fn tables_image(spec: &Spec, types: &[u32]) -> Vec<u8> {
    let names = b"\0.symtab\0.foo\0.dynsym\0.shstrtab\0";
    let n = sym_len(spec);
    let strsec = types.len() + 1;
    let mut shs = vec![Sh::default()];
    for (i, &t) in types.iter().enumerate() {
        shs.push(Sh {
            name: [1, 9, 14, 1][i % 4],
            sh_type: t,
            offset: (SYM_AT + i * 0x40) as u64,
            size: (2 * n) as u64,
            link: u32::try_from(strsec).unwrap(),
            info: 1,
            entsize: n as u64,
            ..Sh::default()
        });
    }
    shs.push(Sh {
        name: 22,
        sh_type: SHT_STRTAB,
        offset: STR_AT as u64,
        size: names.len() as u64,
        ..Sh::default()
    });
    let mut spec = spec.clone();
    spec.shstrndx = u16::try_from(strsec).unwrap();
    let mut v = spec.build(&[], &shs, DATA + 0x400);
    for i in 0..types.len() {
        put_sym(&spec, &mut v, SYM_AT + i * 0x40 + n, &global(1));
    }
    v[STR_AT..STR_AT + names.len()].copy_from_slice(names);
    v
}

#[test]
fn symtab_and_dynsym_found_by_type() {
    for spec in all_specs() {
        let bytes = tables_image(&spec, &[SHT_PROGBITS, SHT_DYNSYM, SHT_SYMTAB]);
        let elf = Elf::parse(&bytes).unwrap();
        // Names mislead: section 1 is called ".symtab" and is PROGBITS, section 3 is called ".dynsym" and is SYMTAB.
        let sh1 = elf.section_headers().unwrap().get(1).unwrap();
        assert_eq!(elf.section_name(&sh1).unwrap(), Some(&b".symtab"[..]));
        let found: Vec<u64> = elf
            .sections_of_type(SHT_SYMTAB)
            .unwrap()
            .map(|(i, _)| i)
            .collect();
        assert_eq!(found, [3]);
        let dyns: Vec<u64> = elf
            .sections_of_type(SHT_DYNSYM)
            .unwrap()
            .map(|(i, _)| i)
            .collect();
        assert_eq!(dyns, [2]);
        assert_eq!(elf.symtab().unwrap().unwrap().section(), 3);
        assert_eq!(elf.dynsym().unwrap().unwrap().section(), 2);
        assert_eq!(elf.symtab().unwrap().unwrap().len(), 2);
        assert_eq!(
            elf.symtab()
                .unwrap()
                .unwrap()
                .name(&elf.symtab().unwrap().unwrap().get(1).unwrap()),
            Ok(Some(&b".symtab"[..]))
        );

        let none = tables_image(&spec, &[SHT_PROGBITS]);
        let elf = Elf::parse(&none).unwrap();
        assert!(elf.symtab().unwrap().is_none());
        assert!(elf.dynsym().unwrap().is_none());
    }
}

#[test]
fn second_symtab_is_kept_not_refused() {
    for spec in all_specs() {
        let bytes = tables_image(&spec, &[SHT_SYMTAB, SHT_SYMTAB, SHT_DYNSYM, SHT_DYNSYM]);
        let elf = Elf::parse(&bytes).unwrap();
        let tabs: Vec<u64> = elf
            .sections_of_type(SHT_SYMTAB)
            .unwrap()
            .map(|(i, _)| i)
            .collect();
        assert_eq!(tabs, [1, 2]);
        let dyns: Vec<u64> = elf
            .sections_of_type(SHT_DYNSYM)
            .unwrap()
            .map(|(i, _)| i)
            .collect();
        assert_eq!(dyns, [3, 4]);
        assert_eq!(elf.symtab().unwrap().unwrap().section(), 1);
        assert_eq!(elf.dynsym().unwrap().unwrap().section(), 3);
        // The second of each reads like the first, and nothing is reported about having two.
        assert_eq!(elf.symbol_table(2).unwrap().len(), 2);
        assert_eq!(elf.symbol_table(4).unwrap().len(), 2);
        assert_eq!(elf.symbol_violations(), Vec::new());
    }
}

#[test]
fn dynsym_violations_are_reported_like_symtab_ones() {
    for spec in all_specs() {
        let mut img = Img::new(&[
            S {
                name: 1,
                ..S::default()
            },
            global(1),
        ]);
        img.ty = SHT_DYNSYM;
        assert_eq!(
            violations(&spec, &img),
            vec![Violation::SymbolFirstNotNull { section: 1 }]
        );
    }
}
