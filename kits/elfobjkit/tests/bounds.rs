//! Work bounds on crafted files: many headers over the same bytes, many lookups into one bad string table. The
//! wall-time limit is generous for a debug build; unbounded scanning misses it by a large factor.

#[allow(dead_code)]
mod common;

use std::time::{Duration, Instant};

use common::{Ph, Sh, Spec};
use elfobjkit::shdr::{SHT_PROGBITS, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX};
use elfobjkit::strtab::{StringTable, string_at};
use elfobjkit::symbol::ShndxKind;
use elfobjkit::{Elf, Error, Limits, Violation};

const BOUND: Duration = Duration::from_secs(20);
/// Where `image` puts its contents.
const AT: usize = 64;

/// ELF64: header, `data` at [`AT`], the program headers, then the section headers (the count escaped when large).
fn image(data: &[u8], phs: &[Ph], shs: &[Sh], shstrndx: u16) -> Vec<u8> {
    let mut spec = Spec::elf64();
    let ph_at = AT + data.len();
    let sh_at = ph_at + phs.len() * 56;
    spec.phoff = if phs.is_empty() { 0 } else { ph_at as u64 };
    spec.phnum = u16::try_from(phs.len()).unwrap();
    spec.shoff = if shs.is_empty() { 0 } else { sh_at as u64 };
    spec.shnum = u16::try_from(shs.len())
        .ok()
        .filter(|&n| n < 0xff00)
        .unwrap_or(0);
    spec.shstrndx = shstrndx;
    let mut v = spec.image(sh_at + shs.len() * 64);
    v[AT..ph_at].copy_from_slice(data);
    for (i, p) in phs.iter().enumerate() {
        spec.put_ph(&mut v, ph_at + i * 56, p);
    }
    for (i, h) in shs.iter().enumerate() {
        spec.put_sh(&mut v, sh_at + i * 64, h);
    }
    if spec.shnum == 0 && !shs.is_empty() {
        spec.put_shdr0(&mut v, shs.len() as u64, 0);
    }
    v
}

fn section(sh_type: u32, size: usize) -> Sh {
    Sh {
        sh_type,
        offset: AT as u64,
        size: size as u64,
        ..Sh::default()
    }
}

/// No name cap, so only the search for the last NUL can bound an unterminated lookup.
fn uncapped() -> Limits {
    Limits {
        max_name_len: u64::MAX,
        ..Limits::default()
    }
}

/// `\0` then `len - 1` bytes with no NUL.
fn unterminated(len: usize) -> Vec<u8> {
    let mut t = vec![b'a'; len];
    t[0] = 0;
    t
}

fn timed<T>(what: &str, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let out = f();
    let took = start.elapsed();
    assert!(took < BOUND, "{what} took {took:?}");
    out
}

#[test]
fn many_symbol_tables_do_not_rescan_the_sections() {
    let table = Sh {
        sh_type: SHT_SYMTAB,
        entsize: 24,
        ..Sh::default()
    };
    let mut shs = vec![table; 80_000];
    shs[0] = Sh::default();
    let img = image(&[], &[], &shs, 0);
    let elf = Elf::parse(&img).unwrap();
    timed("violations() of 80k symbol tables", || elf.violations());
}

#[test]
fn symbol_table_for_every_section_does_not_rescan_the_sections() {
    let table = Sh {
        sh_type: SHT_SYMTAB,
        entsize: 24,
        ..Sh::default()
    };
    let mut shs = vec![table; 80_000];
    shs[0] = Sh::default();
    // One symbol with the escape, and the extended index 7 after it.
    let mut data = vec![0u8; 28];
    data[6] = 0xff;
    data[7] = 0xff;
    data[24] = 7;
    // The extended index section of the last table is the last header: a per-call scan finds it only at the end.
    let last = shs.len() - 1;
    shs[last] = Sh {
        sh_type: SHT_SYMTAB_SHNDX,
        link: u32::try_from(last - 1).unwrap(),
        offset: (AT + 24) as u64,
        size: 4,
        ..Sh::default()
    };
    shs[last - 1] = Sh {
        offset: AT as u64,
        size: 24,
        ..shs[last - 1]
    };
    let img = image(&data, &[], &shs, 0);
    let elf = Elf::parse(&img).unwrap();
    // Checked inside the loop so that a quadratic scan fails after BOUND, not after it has run to the end.
    let start = Instant::now();
    let n = (1..last as u64)
        .filter(|&i| {
            assert!(
                start.elapsed() < BOUND,
                "symbol_table() rescans the headers"
            );
            elf.symbol_table(i).is_ok()
        })
        .count();
    assert_eq!(n, last - 1);
    let t = elf.symbol_table(last as u64 - 1).unwrap();
    let sym = t.get(0).unwrap();
    assert_eq!(t.section_of(0, &sym).unwrap(), ShndxKind::Index(7));
}

/// Symbols with `sh_info` 1: symbol 0 null, then `rest` global symbols, the last one local (out of order).
fn late_local(rest: usize) -> Vec<u8> {
    let mut syms = vec![0u8; 24 * (rest + 1)];
    for i in 1..rest {
        syms[24 * i + 4] = 0x10;
    }
    syms[24 * rest + 5] = 2;
    syms
}

#[test]
fn symbol_entries_scanned_are_capped_over_all_tables() {
    let syms = late_local(9);
    let table = Sh {
        info: 1,
        entsize: 24,
        ..section(SHT_SYMTAB, syms.len())
    };
    let img = image(&syms, &[], &[Sh::default(), table, table, table], 0);
    let with = |max_scanned_symbols| {
        let limits = Limits {
            max_scanned_symbols,
            ..Limits::default()
        };
        Elf::parse_with(&img, &limits).unwrap().symbol_violations()
    };
    let late = |section| Violation::LocalAfterFirstNonLocal { section, index: 9 };
    // Exactly enough for the three tables of 10.
    assert_eq!(with(30), [late(1), late(2), late(3)]);
    // The second table is cut short, the third is not scanned, and that is said once.
    let limit = |section, cap| Violation::SymbolScanLimit { section, cap };
    assert_eq!(with(19), [late(1), limit(2, 19)]);
    assert_eq!(with(10), [late(1), limit(2, 10)]);
    assert_eq!(with(0), [limit(1, 0)]);
}

#[test]
fn tables_over_the_same_bytes_are_bounded_by_the_default_cap() {
    let syms = late_local(39_999);
    let table = Sh {
        info: 1,
        entsize: 24,
        ..section(SHT_SYMTAB, syms.len())
    };
    let mut shs = vec![table; 4000];
    shs[0] = Sh::default();
    let img = image(&syms, &[], &shs, 0);
    let elf = Elf::parse(&img).unwrap();
    // No wall-time bound here: the violation below only appears when the cap stopped the scan.
    let v = elf.symbol_violations();
    let cap = Limits::default().max_scanned_symbols;
    assert!(v.contains(&Violation::SymbolScanLimit {
        section: cap / 40_000 + 1,
        cap
    }));
}

#[test]
fn section_names_in_an_unterminated_table_fail_in_constant_time() {
    let names = unterminated(32_000_000);
    let shdr = Sh {
        name: 1,
        ..section(SHT_PROGBITS, 0)
    };
    let mut shs = vec![shdr; 20_000];
    shs[0] = Sh::default();
    shs[1] = Sh {
        name: 1,
        ..section(SHT_STRTAB, names.len())
    };
    let img = image(&names, &[], &shs, 1);
    let elf = Elf::parse_with(&img, &uncapped()).unwrap();
    let found = timed("section_by_name", || elf.section_by_name(b".debug_info"));
    assert_eq!(found, Err(Error::Unterminated { what: "string" }));
}

#[test]
fn needed_names_in_an_unterminated_table_fail_in_constant_time() {
    let strings = unterminated(16_000_000);
    let mut data = strings.clone();
    let dyn_at = data.len();
    let count = 65_000;
    let tags = (0..count).map(|_| (1u64, 1u64)).chain([
        (5, 0x1000 + AT as u64),
        (10, strings.len() as u64),
        (0, 0),
    ]);
    for (tag, value) in tags {
        data.extend_from_slice(&tag.to_le_bytes());
        data.extend_from_slice(&value.to_le_bytes());
    }
    let load = Ph {
        p_type: 1,
        vaddr: 0x1000,
        filesz: (AT + data.len()) as u64,
        ..Ph::default()
    };
    let dynamic = Ph {
        p_type: 2,
        offset: (AT + dyn_at) as u64,
        filesz: (data.len() - dyn_at) as u64,
        ..Ph::default()
    };
    let img = image(&data, &[load, dynamic], &[], 0);
    let elf = Elf::parse_with(&img, &uncapped()).unwrap();
    let d = elf.dynamic().unwrap().unwrap();
    let bad = timed("needed()", || {
        elf.needed(&d)
            .filter(|r| *r == Err(Error::Unterminated { what: "string" }))
            .count()
    });
    assert_eq!(bad, count);
}

#[test]
fn symbol_names_in_an_unterminated_table_fail_in_constant_time() {
    let count = 20_000;
    let mut data = vec![0u8; 24 * count];
    for i in 1..count {
        data[24 * i] = 1;
    }
    let strings = unterminated(32_000_000);
    data.extend_from_slice(&strings);
    let syms = Sh {
        link: 2,
        info: 1,
        entsize: 24,
        ..section(SHT_SYMTAB, 24 * count)
    };
    let strtab = Sh {
        offset: (AT + 24 * count) as u64,
        ..section(SHT_STRTAB, strings.len())
    };
    let img = image(&data, &[], &[Sh::default(), syms, strtab], 0);
    let elf = Elf::parse_with(&img, &uncapped()).unwrap();
    let t = elf.symbol_table(1).unwrap();
    let bad = timed("symbol names", || {
        t.iter().filter(|s| t.name(s).is_err()).count()
    });
    assert_eq!(bad, count - 1);
    let table = elf.string_table_at(2).unwrap();
    let bad = timed("StringTable::get", || {
        (1..20_000).filter(|&i| table.get(i).is_err()).count()
    });
    assert_eq!(bad, 19_999);
}

#[test]
fn many_string_table_headers_do_not_each_scan_the_bytes() {
    let strings = unterminated(2_000_000);
    let mut shs = vec![section(SHT_STRTAB, strings.len()); 20_000];
    shs[0] = Sh::default();
    let img = image(&strings, &[], &shs, 0);
    let elf = Elf::parse(&img).unwrap();
    let v = timed("string_table_violations()", || {
        elf.string_table_violations()
    });
    assert_eq!(v.len(), 19_999);
}

#[test]
fn a_name_above_the_cap_is_an_error() {
    let table = b"\0abc\0abcd\0";
    let limits = Limits {
        max_name_len: 3,
        ..Limits::default()
    };
    let strtab = section(SHT_STRTAB, table.len());
    let named = |name| Sh {
        name,
        ..section(SHT_PROGBITS, 0)
    };
    let img = image(table, &[], &[Sh::default(), strtab, named(1), named(5)], 1);
    let elf = Elf::parse_with(&img, &limits).unwrap();
    let long = Err(Error::NameTooLong { index: 5, cap: 3 });
    let t = elf.string_table_at(1).unwrap();
    assert_eq!(t.get(1), Ok(&b"abc"[..]));
    assert_eq!(t.get(5), long);
    let sh = |i| elf.section_headers().unwrap().get(i).unwrap();
    assert_eq!(elf.section_name(&sh(2)), Ok(Some(&b"abc"[..])));
    assert_eq!(elf.section_name(&sh(3)), long.map(Some));

    // The default cap, to the byte, for the lookups that take no reader.
    let cap = Limits::default().max_name_len;
    let len = usize::try_from(cap).unwrap();
    let mut t = vec![0u8];
    t.extend(std::iter::repeat_n(b'a', len + 1));
    t.push(0);
    assert_eq!(string_at(&t, 2).map(<[u8]>::len), Ok(len));
    let long = Err(Error::NameTooLong { index: 1, cap });
    assert_eq!(string_at(&t, 1), long);
    assert_eq!(StringTable::new(&t).get(1), long);
}
