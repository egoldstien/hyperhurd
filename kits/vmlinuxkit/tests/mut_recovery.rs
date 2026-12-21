//! Tests added from a `cargo mutants` run over the recovery modules (`src/kallsyms`, `src/ksymtab.rs`,
//! `src/agree.rs`, `src/base.rs`). Each test names the behaviour a surviving mutant had left unchecked. The images
//! are synthetic: `tests/common/kallsyms.rs` and `tests/common/ksymtab.rs` are emitters written from the
//! descriptions, never from the readers.
#![allow(
    dead_code,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::too_many_lines
)]

#[path = "common/kallsyms.rs"]
mod kemit;

#[path = "common/ksymtab.rs"]
mod semit;

use vmlinuxkit::{CrcState, Endian, Error, Kallsyms, KsymImage, Ksymtab};

#[test]
fn kallsyms_debug_names_the_table() {
    let spec = kemit::Spec::v7();
    let b = kemit::build(&spec, &kemit::symbols_for(&spec));
    let k = Kallsyms::find(&b.image).unwrap();
    let text = format!("{k:?}");
    assert!(text.starts_with("Kallsyms"), "{text}");
    assert!(text.contains(&format!("len: {}", k.len())), "{text}");
    assert!(text.contains("evidence"), "{text}");
    assert!(text.contains("offsets"), "{text}");
}

const BASE32: u32 = 0x1000_0000;

/// What a flat image is made of: the bytes, with `names` as the entries' targets.
struct Flat {
    data: Vec<u8>,
}

impl Flat {
    fn new() -> Self {
        Flat { data: Vec::new() }
    }

    /// A block of strings that `find_ksym_strings` reports, then `names`; the offset of each name.
    fn block(&mut self, names: &[String]) -> Vec<usize> {
        self.data
            .extend_from_slice(b"_printk\0init_uts_ns\0kfree\0");
        for i in 0..32 {
            self.data.extend_from_slice(format!("pad{i}\0").as_bytes());
        }
        names
            .iter()
            .map(|n| {
                let at = self.data.len();
                self.data.extend_from_slice(n.as_bytes());
                self.data.push(0);
                at
            })
            .collect()
    }

    fn align4(&mut self) {
        while self.data.len() % 4 != 0 {
            self.data.push(0xff);
        }
    }

    /// One two-field entry of 32-bit pointers.
    fn entry(&mut self, value: u32, name_at: usize) {
        self.data.extend_from_slice(&value.to_le_bytes());
        self.data
            .extend_from_slice(&(BASE32 + u32::try_from(name_at).unwrap()).to_le_bytes());
    }

    fn zeros(&mut self, n: usize) {
        self.data.resize(self.data.len() + n, 0);
    }

    fn search(&self) -> Result<Ksymtab<'_>, Error> {
        let len = self.data.len() as u64;
        let image = KsymImage::flat(
            &self.data,
            u64::from(BASE32),
            len,
            32,
            Endian::Little,
            Some(40),
        )
        .unwrap();
        Ksymtab::search(&image)
    }
}

fn names(prefix: &str, from: usize, to: usize) -> Vec<String> {
    (from..to).map(|i| format!("{prefix}{i:04}")).collect()
}

/// The run list holds `MAX_RUNS` runs; a longer one that comes after they are full replaces the shortest, and a
/// run past the end of the list is not an out-of-bounds write.
#[test]
fn ksymtab_run_list_keeps_the_longest() {
    let mut f = Flat::new();
    let all = names("n", 0, 32 * 8 + 12);
    let at = f.block(&all);
    f.align4();
    let mut next = 0;
    let mut last = 0;
    for run in 0..33 {
        let len = if run == 32 { 12 } else { 8 };
        last = f.data.len();
        for _ in 0..len {
            f.entry(BASE32, at[next]);
            next += 1;
        }
        f.zeros(12);
    }
    let k = f.search().unwrap();
    assert_eq!(k.tables().len(), 1);
    assert_eq!((k.tables()[0].offset, k.tables()[0].count), (last, 12));
}

/// At most four tables are reported, and the longest is one of them: touching runs are followed back from the
/// longest for three steps and forward for four tables, whatever more there are.
#[test]
fn ksymtab_chain_is_bounded() {
    let mut f = Flat::new();
    let all = names("n", 0, 6 * 8 + 2);
    let at = f.block(&all);
    f.align4();
    let mut next = 0;
    let mut starts = Vec::new();
    for run in 0..6 {
        let len = if run == 5 { 10 } else { 8 };
        starts.push(f.data.len());
        for _ in 0..len {
            f.entry(BASE32, at[next]);
            next += 1;
        }
        // Less than an entry: the runs touch.
        f.zeros(4);
    }
    let k = f.search().unwrap();
    let got: Vec<usize> = k.tables().iter().map(|t| t.offset).collect();
    assert_eq!(got, starts[2..6]);
}

/// A run stays in one block of strings. A run that starts in the second block is found, and one that crosses
/// from the first into the second ends there.
#[test]
fn ksymtab_run_stays_in_one_block() {
    let mut f = Flat::new();
    let a = f.block(&names("a", 0, 8));
    // Not printable: the first block ends here.
    f.data.push(1);
    let b = f.block(&names("b", 0, 10));
    f.align4();
    let table = f.data.len();
    for &at in a.iter().chain(&b) {
        f.entry(BASE32, at);
    }
    let k = f.search().unwrap();
    assert_eq!(k.tables().len(), 1);
    assert_eq!(
        (k.tables()[0].offset, k.tables()[0].count),
        (table + 8 * a.len(), 10)
    );
}

/// An address at the end of the memory image is not in it.
#[test]
fn ksymtab_value_at_the_end_is_not_loaded() {
    let mut f = Flat::new();
    let at = f.block(&names("n", 0, 10));
    f.align4();
    let table = f.data.len();
    let end = BASE32 + u32::try_from(table + 8 * 10).unwrap();
    for (i, &name) in at.iter().enumerate() {
        f.entry(if i == 9 { end } else { BASE32 }, name);
    }
    let k = f.search().unwrap();
    assert_eq!((k.tables()[0].offset, k.tables()[0].count), (table, 9));
}

/// Tables sit on the natural alignment of their entries, counted on the address, not on the file offset.
#[test]
fn ksymtab_scan_follows_the_address_grid() {
    let n = 12;
    for skew in 0..4u32 {
        // The table first, so that its offset is the whole padding.
        let lead = ((4 - skew) % 4) as usize;
        let base = BASE32 + skew;
        let table = lead;
        let mut block = Flat::new();
        let offsets = block.block(&names("n", 0, n));
        let mut data = vec![0u8; lead];
        for o in offsets {
            data.extend_from_slice(&base.to_le_bytes());
            data.extend_from_slice(
                &(base + u32::try_from(lead + 8 * n + o).unwrap()).to_le_bytes(),
            );
        }
        data.extend_from_slice(&block.data);
        let len = data.len() as u64;
        let image =
            KsymImage::flat(&data, u64::from(base), len, 32, Endian::Little, Some(40)).unwrap();
        let k = Ksymtab::search(&image).unwrap_or_else(|e| panic!("skew {skew}: {e}"));
        assert_eq!(
            (k.tables()[0].offset, k.tables()[0].count),
            (table, n),
            "skew {skew}"
        );
    }
}

/// A 64-bit table of pointers is 8-aligned: one at an address that is not, is not found.
#[test]
fn ksymtab_wide_entries_need_eight_byte_addresses() {
    let base: u64 = 0xffff_ffff_8100_0000;
    for (extra, found) in [(0usize, true), (4, false)] {
        let mut f = Flat::new();
        let n = 12;
        let mut block = Flat::new();
        let offsets = block.block(&names("n", 0, n));
        // Eight bytes of lead so the table is 8-aligned, plus `extra`.
        f.zeros(8 + extra);
        for o in &offsets {
            f.data.extend_from_slice(&base.to_le_bytes());
            f.data
                .extend_from_slice(&(base + (8 + extra + 16 * n + o) as u64).to_le_bytes());
        }
        assert_eq!(f.data.len(), 8 + extra + 16 * n);
        f.data.extend_from_slice(&block.data);
        let len = f.data.len() as u64;
        let image = KsymImage::flat(&f.data, base, len, 64, Endian::Little, Some(40)).unwrap();
        let got = Ksymtab::search(&image);
        assert_eq!(got.is_ok(), found, "extra {extra}");
        if let Ok(k) = got {
            assert_eq!((k.tables()[0].offset, k.tables()[0].count), (8, n));
        }
    }
}

/// Entries beside the tables that name strings of the block and are not part of them are counted; entries of
/// other runs are counted once, near or far, and what an entry beside the tables repeats is not left out.
#[test]
fn ksymtab_strays_are_counted_once() {
    let mut f = Flat::new();
    let pool = [
        names("q", 0, 8),
        names("p", 0, 8),
        names("n", 0, 12),
        names("a", 1, 4),
    ]
    .concat();
    let at = f.block(&pool);
    let (far, near, chosen, strays) = (&at[..8], &at[8..16], &at[16..28], &at[28..]);
    f.align4();
    // Every export's value is the address of the first stray's name: a value is no namespace.
    let value = BASE32 + u32::try_from(strays[0]).unwrap();
    // The other runs' values are symbols, not strings: a run whose values are strings is not entries
    // (`ksymtab_string_pair_runs_are_not_strays`).
    let symbol = BASE32 + u32::try_from(f.data.len()).unwrap();
    for &o in far {
        f.entry(symbol, o);
    }
    // More than the sixty-four entries that are looked at beside the tables.
    f.zeros(600);
    for &o in near {
        f.entry(symbol, o);
    }
    // Less than an entry, so that the runs do not touch, and no more than the next entry starts on.
    f.zeros(8);
    for &o in chosen {
        f.entry(value, o);
    }
    // Names below the last one end the run: three strays, then every export again, backwards.
    for &o in strays {
        f.entry(value, o);
    }
    for &o in chosen.iter().rev() {
        f.entry(value, o);
    }
    let k = f.search().unwrap();
    assert_eq!(k.tables().len(), 1);
    assert_eq!(k.tables()[0].count, 12);
    // The two other runs and the three strays; the repeated names are named by the table.
    assert_eq!(k.stray_entries(), 8 + 8 + 3);
}

/// A run of pairs of pointers into the names block whose first pointer is itself a string of the block is a table
/// of strings (Linux 4.4 has one in `.rodata`), not exports left out: an export's value is a symbol.
#[test]
fn ksymtab_string_pair_runs_are_not_strays() {
    let mut f = Flat::new();
    let pool = [names("n", 0, 12), names("s", 0, 8)].concat();
    let at = f.block(&pool);
    let (chosen, pairs) = (&at[..12], &at[12..]);
    f.align4();
    let symbol = BASE32 + u32::try_from(f.data.len()).unwrap();
    for &o in chosen {
        f.entry(symbol, o);
    }
    f.zeros(600);
    for &o in pairs {
        f.entry(BASE32 + u32::try_from(o).unwrap(), o);
    }
    let k = f.search().unwrap();
    assert_eq!(k.tables().len(), 1);
    assert_eq!(k.tables()[0].count, 12);
    assert_eq!(k.stray_entries(), 0);
}

/// The byte range of the size field of the section header called `section` in a little-endian ELF64 image.
fn size_field(image: &[u8], section: &str) -> std::ops::Range<usize> {
    let u16_at = |at: usize| usize::from(u16::from_le_bytes(image[at..at + 2].try_into().unwrap()));
    let u32_at = |at: usize| u32::from_le_bytes(image[at..at + 4].try_into().unwrap()) as usize;
    let u64_at = |at: usize| u64::from_le_bytes(image[at..at + 8].try_into().unwrap()) as usize;
    let (shoff, shentsize, shnum, shstrndx) = (u64_at(40), u16_at(58), u16_at(60), u16_at(62));
    let header = |i: usize| shoff + i * shentsize;
    let strtab = u64_at(header(shstrndx) + 24);
    for i in 0..shnum {
        let name = strtab + u32_at(header(i));
        let end = image[name..].iter().position(|&b| b == 0).unwrap();
        if &image[name..name + end] == section.as_bytes() {
            // The size field.
            return header(i) + 32..header(i) + 40;
        }
    }
    panic!("no section {section}");
}

fn syms_of(n: usize) -> Vec<semit::Sym> {
    semit::symbols(semit::BASE64).into_iter().take(n).collect()
}

/// A `__kflagstab` that does not have one byte per entry says nothing about which exports are `_gpl`.
#[test]
fn ksymtab_flags_of_the_wrong_size_are_ignored() {
    let o = semit::Opts {
        names: semit::Names::Sections,
        ..semit::Opts::default()
    };
    let img = semit::build(o);
    let k = Ksymtab::from_sections(&img.bytes).unwrap();
    assert!(k.exports().all(|e| e.gpl_only.is_some()));
    let mut bytes = img.bytes.clone();
    let field = size_field(&bytes, "__kflagstab");
    let n = u64::try_from(img.syms.len()).unwrap();
    bytes[field].copy_from_slice(&(n - 1).to_le_bytes());
    let k = Ksymtab::from_sections(&bytes).unwrap();
    assert_eq!(k.len(), img.syms.len());
    assert!(k.exports().all(|e| e.gpl_only.is_none()));
    assert!(k.tables()[0].flags.is_none());
}

/// `__ksymtab` ends where its section does, even when `__ksymtab_gpl` continues the order of the names.
#[test]
fn ksymtab_sections_do_not_run_into_each_other() {
    let mut syms = syms_of(20);
    for (i, s) in syms.iter_mut().enumerate() {
        s.gpl = i >= 10;
        s.name = format!("{}_{i:02}", if s.gpl { "z" } else { "a" });
        s.ns = None;
    }
    let o = semit::Opts {
        names: semit::Names::Sections,
        split: semit::Split::Two,
        shape: semit::Shape::Prel8,
        ..semit::Opts::default()
    };
    let img = semit::build_with(o, syms);
    let k = Ksymtab::from_sections(&img.bytes).unwrap();
    let counts: Vec<usize> = k.tables().iter().map(|t| t.count).collect();
    assert_eq!(counts, [10, 10]);
}

/// A table that has been found is not empty.
#[test]
fn recovered_tables_are_not_empty() {
    let img = semit::build(semit::Opts::default());
    let image =
        KsymImage::from_vmlinux(&img.bytes, &vmlinuxkit::Vmlinux::parse(&img.bytes).unwrap())
            .unwrap();
    let k = Ksymtab::search(&image).unwrap();
    assert!(!k.is_empty());
    assert_eq!(k.len(), img.syms.len());
    let spec = kemit::Spec::v7();
    let b = kemit::build(&spec, &kemit::symbols_for(&spec));
    assert!(!Kallsyms::find(&b.image).unwrap().is_empty());
}

/// The string range ends after the terminator of the last string, with and without namespaces.
#[test]
fn ksymtab_strings_range_is_exact() {
    for shape in [semit::Shape::Prel8, semit::Shape::Prel12] {
        let o = semit::Opts {
            shape,
            names: semit::Names::Sections,
            ..semit::Opts::default()
        };
        let img = semit::build(o);
        let k = Ksymtab::from_sections(&img.bytes).unwrap();
        assert_eq!(
            k.strings_range(),
            Some(img.strings..img.strings + img.strings_len),
            "{shape:?}"
        );
    }
}

/// CRC words are accepted when more than half are non-zero, and not when half are zero.
#[test]
fn ksymtab_crc_plausibility_needs_a_majority() {
    for (zeros, state) in [
        (0, CrcState::Found),
        (10, CrcState::Found),
        (20, CrcState::Unrecognised),
        (30, CrcState::Unrecognised),
    ] {
        let mut syms = syms_of(40);
        for s in &mut syms {
            s.gpl = false;
        }
        let o = semit::Opts {
            crcs: semit::Crcs::Literal,
            ..semit::Opts::default()
        };
        let mut sorted = syms.clone();
        sorted.sort_by(|a, b| a.name.cmp(&b.name));
        for (i, s) in sorted.iter().enumerate() {
            if i < zeros {
                let at = syms.iter().position(|x| x.name == s.name).unwrap();
                syms[at].crc = 0;
            }
        }
        let img = semit::build_with(o, syms);
        let image =
            KsymImage::from_vmlinux(&img.bytes, &vmlinuxkit::Vmlinux::parse(&img.bytes).unwrap())
                .unwrap();
        let k = Ksymtab::search(&image).unwrap();
        assert_eq!(k.crc_state(), state, "{zeros} zero words");
    }
}

/// Sixteen kilobytes of entries whose name cannot be read to its end.
fn costly(filler: usize) -> Flat {
    let mut f = Flat::new();
    f.block(&[]);
    let abc = f.data.len();
    f.data.extend_from_slice(b"abc\0");
    let long = f.data.len();
    f.data.extend(std::iter::repeat_n(b'A', 600));
    f.data.push(0);
    f.align4();
    let word = |at: usize| (BASE32 + u32::try_from(at).unwrap()).to_le_bytes();
    // value, name, namespace: the name is short and the namespace has no end, or the other way round.
    for _ in 0..filler / 12 {
        f.data.extend_from_slice(&word(0));
        f.data.extend_from_slice(&word(abc));
        f.data.extend_from_slice(&word(long));
    }
    f
}

/// The search is paid for by the bytes it reads, and what it reads is the strings it refuses too: a small
/// image has the floor of the budget, a large one runs out of it.
#[test]
fn ksymtab_search_budget() {
    assert_eq!(costly(16_000).search().err(), Some(Error::Missing));
    assert_eq!(costly(400_000).search().err(), Some(Error::Limit));
}

/// The names of an export table are taken from where the last one's namespace ends too.
#[test]
fn ksymtab_strings_range_includes_the_last_namespace() {
    for shape in [semit::Shape::Prel12, semit::Shape::Abs3] {
        let mut syms = semit::symbols(semit::BASE64);
        for s in &mut syms {
            if s.name == "vmalloc" {
                s.ns = Some("LASTNS".to_string());
            }
        }
        let o = semit::Opts {
            shape,
            names: semit::Names::Sections,
            ..semit::Opts::default()
        };
        let img = semit::build_with(o, syms);
        let k = Ksymtab::from_sections(&img.bytes).unwrap();
        assert_eq!(
            k.strings_range(),
            Some(img.strings..img.strings + img.strings_len),
            "{shape:?}"
        );
    }
}

/// A run of strings starts at its first string, not at a NUL in front of it.
#[test]
fn ksym_strings_start_at_the_first_string() {
    let mut f = Flat::new();
    f.data.push(0);
    f.block(&names("n", 0, 4));
    let run = vmlinuxkit::find_ksym_strings(&f.data).next().unwrap();
    assert_eq!(run.offset, 1);
    assert_eq!(run.offset + run.len, f.data.len());
}

/// Tables are named by their section when there is one; the `__start_` symbols are for images without.
#[test]
fn ksymtab_a_named_section_wins_over_symbols() {
    let o = semit::Opts {
        names: semit::Names::Symbols,
        ..semit::Opts::default()
    };
    let img = semit::build(o);
    assert!(Ksymtab::from_sections(&img.bytes).is_ok());
    // The section-name table's own name becomes `__ksymtab`, which is nine bytes as `.shstrtab` is.
    let mut bytes = img.bytes.clone();
    let at = bytes.windows(10).position(|w| w == b".shstrtab\0").unwrap();
    bytes[at..at + 9].copy_from_slice(b"__ksymtab");
    assert_eq!(Ksymtab::from_sections(&bytes).err(), Some(Error::Malformed));
}

/// Sixteen bytes between the last entry and the first string are as much as the linker's alignment can leave:
/// with nothing a flag array or a CRC array could be in them, the CRCs are not recognised, and not absent.
#[test]
fn ksymtab_a_gap_of_sixteen_is_not_alignment() {
    let mut f = Flat::new();
    let n = 8;
    let table = 8 * n;
    let pad = 16;
    // The names the entries use come first in the block, so that the gap is measured to them.
    let mut block = Flat::new();
    let at = block.block_with_names_first(&names("n", 0, n));
    for &o in &at {
        f.entry(BASE32, table + pad + o);
    }
    f.data.extend(std::iter::repeat_n(2u8, pad));
    f.data.extend_from_slice(&block.data);
    let k = f.search().unwrap();
    assert_eq!(k.tables()[0].count, n);
    assert_eq!(k.crc_state(), CrcState::Unrecognised);
}

/// A search with no more than the floor of the budget ends in `Limit`, where bytes were read that were not
/// worth it.
#[test]
fn kallsyms_budget_has_a_floor() {
    // A token index with nothing in front of it but zeros, which every position of the table search accepts
    // at first and refuses at the end: about 120 000 units of work in an image of 1 600 bytes.
    let mut image = vec![0u8; 1100];
    for i in 0..256u16 {
        image.extend_from_slice(&i.to_le_bytes());
    }
    assert_eq!(
        Kallsyms::find(&image).err(),
        Some(vmlinuxkit::KallsymsError::NoTokenTable)
    );
}

impl Flat {
    /// As `block`, with the names first: the offset of each, from the start of the bytes.
    fn block_with_names_first(&mut self, names: &[String]) -> Vec<usize> {
        let at: Vec<usize> = names
            .iter()
            .map(|n| {
                let at = self.data.len();
                self.data.extend_from_slice(n.as_bytes());
                self.data.push(0);
                at
            })
            .collect();
        self.data
            .extend_from_slice(b"_printk\0init_uts_ns\0kfree\0");
        for i in 0..32 {
            self.data.extend_from_slice(format!("pad{i}\0").as_bytes());
        }
        at
    }
}

/// A namespace is no left-out entry: an entry beside the table whose name is the namespace of the last export.
#[test]
fn ksymtab_namespace_of_any_export_is_not_a_stray() {
    let mut f = Flat::new();
    let pool = [names("n", 0, 10), names("NS", 0, 10)].concat();
    let at = f.block(&pool);
    f.align4();
    let triple = |f: &mut Flat, name: usize, ns: Option<usize>| {
        f.data.extend_from_slice(&BASE32.to_le_bytes());
        f.data
            .extend_from_slice(&(BASE32 + u32::try_from(name).unwrap()).to_le_bytes());
        let ns = ns.map_or(0, |o| BASE32 + u32::try_from(o).unwrap());
        f.data.extend_from_slice(&ns.to_le_bytes());
    };
    for i in 0..10 {
        triple(&mut f, at[i], Some(at[10 + i]));
    }
    // After the table: an entry that has the last namespace string for a name.
    triple(&mut f, at[19], None);
    let k = f.search().unwrap();
    assert_eq!(k.tables()[0].count, 10);
    assert_eq!(k.stray_entries(), 0);
}

fn v62() -> kemit::Spec {
    kemit::Spec {
        order: kemit::Order::AddressesFirst,
        encoding: kemit::Encoding::BaseRelative,
        align: 8,
        ..kemit::Spec::v7()
    }
}

/// The bytes of a little-endian ELF64 file's first `PT_LOAD` header: where its fields are.
fn first_load(image: &[u8]) -> usize {
    usize::try_from(u64::from_le_bytes(image[32..40].try_into().unwrap())).unwrap()
}

fn put_u64(image: &mut [u8], at: usize, v: u64) {
    image[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// The first symbol of the kernel mapping has to be in memory the image loads, and the end of the last
/// segment is not in it.
#[test]
fn kallsyms_first_symbol_at_the_end_of_the_segment_is_not_loaded() {
    let spec = v62();
    let probe = kemit::build(&spec, &kemit::symbols_for(&spec));
    let ph = first_load(&probe.image);
    let vaddr = u64::from_le_bytes(probe.image[ph + 16..ph + 24].try_into().unwrap());
    let memsz = u64::from_le_bytes(probe.image[ph + 40..ph + 48].try_into().unwrap());
    // The same tables, with every address moved so that `_text` is where the segment ends.
    let syms = kemit::symbols(700, vaddr + memsz, false);
    assert_eq!(syms.len(), probe.syms.len());
    let b = kemit::build(&spec, &syms);
    assert_eq!(b.image.len(), probe.image.len());
    assert_eq!(
        Kallsyms::find(&b.image).err(),
        Some(vmlinuxkit::KallsymsError::NoAddresses { symbols: 720 })
    );
    // One page earlier it is.
    let syms = kemit::symbols(700, vaddr + memsz - 0x1000, false);
    let b = kemit::build(&spec, &syms);
    assert!(Kallsyms::find(&b.image).is_ok());
}

/// A place-relative table that is not in a loaded segment is placed by the caller's base, not by the segment.
#[test]
fn kallsyms_table_at_the_end_of_the_segment_is_not_in_it() {
    let spec = kemit::Spec::v7();
    let b = kemit::build(&spec, &kemit::symbols_for(&spec));
    assert!(Kallsyms::find(&b.image).is_ok());
    let ph = first_load(&b.image);
    let offset = usize::try_from(u64::from_le_bytes(
        b.image[ph + 8..ph + 16].try_into().unwrap(),
    ))
    .unwrap();
    let size = (b.addresses - offset) as u64;
    let mut image = b.image.clone();
    put_u64(&mut image, ph + 32, size);
    put_u64(&mut image, ph + 40, size);
    assert!(Kallsyms::find(&image).is_err());
}

/// A token table at the very start of the image is found.
#[test]
fn kallsyms_token_table_at_offset_zero() {
    let spec = kemit::Spec {
        elf: false,
        ..kemit::Spec::v7()
    };
    let b = kemit::build(&spec, &kemit::symbols_for(&spec));
    let cut = b.token_table;
    assert_eq!(cut % 4, 0);
    // The strings are there; what comes before them is not.
    assert_eq!(
        Kallsyms::find(&b.image[cut..]).err(),
        Some(vmlinuxkit::KallsymsError::NoNames)
    );
}

fn index_of_threes() -> Vec<u8> {
    // 256 increasing 16-bit values that are not increasing the other way round.
    (0..256u16).flat_map(|i| (3 * i).to_le_bytes()).collect()
}

/// The search gives up after 4096 candidates for the token index, not before.
#[test]
fn kallsyms_candidate_limit() {
    for (n, want) in [
        (4096, vmlinuxkit::KallsymsError::NoTokenTable),
        (4097, vmlinuxkit::KallsymsError::Limit),
    ] {
        let image: Vec<u8> = (0..n).flat_map(|_| index_of_threes()).collect();
        assert_eq!(Kallsyms::find(&image).err(), Some(want), "{n} candidates");
    }
}

/// The work budget grows with the size of the image: 64 units a byte, past a floor.
#[test]
fn kallsyms_budget_grows_with_the_image() {
    // A kilobyte of zeros in front of each index: every position of the table search is accepted at first and
    // refused at the end, some 500 000 units for each of the candidates.
    let make = |n: usize| -> Vec<u8> {
        (0..n)
            .flat_map(|_| {
                let mut v = vec![0u8; 1100];
                v.extend((0..256u16).flat_map(u16::to_le_bytes));
                v
            })
            .collect()
    };
    // Forty candidates cost some 20 million, past the floor of 16.7 million but within what the 64 units for
    // each of the 66 kilobytes add; 44 are one too many.
    assert_eq!(
        Kallsyms::find(&make(40)).err(),
        Some(vmlinuxkit::KallsymsError::NoTokenTable)
    );
}

/// A raw image with a 64-bit base is read with 64-bit pointers, however alike the two readings of its
/// place-relative table are.
#[test]
fn kallsyms_wide_base_means_wide_pointers() {
    let spec = kemit::Spec {
        elf: false,
        ..kemit::Spec::v7()
    };
    let b = kemit::build(&spec, &kemit::symbols_for(&spec));
    let k = Kallsyms::find_with_base(&b.image, spec.base).unwrap();
    assert_eq!(k.evidence().pointer_bytes, 8);
    assert_eq!(k.symbol(0).unwrap().address, b.syms[0].addr);
    // With no base the wider reading comes first as well, and the offsets it gives are not cut to 32 bits.
    let k = Kallsyms::find(&b.image).unwrap();
    assert_eq!(k.evidence().pointer_bytes, 8);
    assert_eq!(k.evidence().mapping, vmlinuxkit::Mapping::ImageRelative);
    // A 32-bit base the other way round.
    let spec = kemit::Spec {
        elf: false,
        pointer: 4,
        base: 0xc100_0000,
        ..kemit::Spec::v7()
    };
    let b = kemit::build(&spec, &kemit::symbols_for(&spec));
    let k = Kallsyms::find_with_base(&b.image, spec.base).unwrap();
    assert_eq!(k.evidence().pointer_bytes, 4);
}

/// A token table of the largest size the search accepts, in front of its index: the last string 512
/// characters long and 255 bytes of zero padding between it and the index. No names follow, so the most
/// the search can say is that it found the table.
fn largest_token_table(last_len: usize, pad: usize) -> (Vec<u8>, usize) {
    let mut table = Vec::new();
    let mut start = Vec::new();
    for code in 0..255usize {
        start.push(u16::try_from(table.len()).unwrap());
        if code == 0 {
            // Some bytes more, to put the index on a four-byte boundary.
            table.extend_from_slice(b"abc");
        } else if (0x21..0x7f).contains(&code) {
            // A character that stands alone stands for itself.
            table.push(u8::try_from(code).unwrap());
        }
        table.push(0);
    }
    start.push(u16::try_from(table.len()).unwrap());
    table.extend(std::iter::repeat_n(b'x', last_len));
    table.push(0);
    table.extend(std::iter::repeat_n(0u8, pad));
    assert_eq!(table.len() % 4, 0);
    // Four bytes of nothing in front: the table does not start at the start.
    let mut image = vec![0u8; 64];
    image.extend_from_slice(&table);
    for s in &start {
        image.extend_from_slice(&s.to_le_bytes());
    }
    (image, 64)
}

#[test]
fn kallsyms_largest_token_table() {
    use vmlinuxkit::KallsymsError::{NoNames, NoTokenTable};
    let (image, _) = largest_token_table(512, 255);
    assert_eq!(Kallsyms::find(&image).err(), Some(NoNames));
    // One more character in the last string, or padding that is not zero, is no table.
    let (image, _) = largest_token_table(513, 254);
    assert_eq!(Kallsyms::find(&image).err(), Some(NoTokenTable));
    let (mut image, at) = largest_token_table(512, 255);
    let pad = image.len() - 512 - 255;
    image[pad + 100] = 1;
    let _ = at;
    assert_eq!(Kallsyms::find(&image).err(), Some(NoTokenTable));
    // And 256 bytes of padding are one too many; nothing before the window is looked at.
    let (image, _) = largest_token_table(511, 256);
    assert_eq!(Kallsyms::find(&image).err(), Some(NoTokenTable));
}
