//! `hostile.alloc`: every public reader of elfobjkit over crafted images, under a counting global allocator.
//!
//! Two bounds, each on one call (or, for the first, one pass over all the readers), for both the peak live bytes and
//! the largest single request:
//!
//! * Every reader that does not return violations: [`LAZY_BOUND`], a constant. They borrow the input; the only
//!   allocations are the violation list cloned with a table and the text of a formatted `Error`.
//! * Every function that returns `Vec<Violation>`: [`VIOLATION_BASE`] + [`VIOLATION_PER_BYTE`] x input length. A
//!   section header takes at least 40 bytes of input and yields at most 14 violations (32 bytes each) and one 24-byte
//!   span; a program header takes at least 32 bytes and yields at most 3. The two tables may overlap, so the payload is
//!   at most 14 x 32 / 40 + 24 / 40 + 3 x 32 / 32 = 14.8 bytes per input byte. A growing `Vec` has at most twice the
//!   capacity it uses, and while it grows the old block (half the new) is still live: 14.8 x 2 x 1.5 = 44.4.
//!
//! Not a libtest harness: one thread, so the process-wide counters belong to one call at a time. An allocation that
//! fails aborts without naming its case; set `ELFOBJKIT_PROBE_VERBOSE` to print each case before it runs.

#[allow(dead_code)]
#[path = "../../tests/common/mod.rs"]
mod common;

use std::hint::black_box;

use common::{DATA, Ph, Sh, Spec, all_specs};
use elfobjkit::dynamic::{SysvHash, elf_hash, tag_kind, tag_name};
use elfobjkit::header::machine_name;
use elfobjkit::ident::{osabi_is_arch_specific, osabi_name};
use elfobjkit::note::{NotePadding, Notes};
use elfobjkit::phdr::{PT_DYNAMIC, PT_INTERP, PT_LOAD, PT_NOTE, PT_PHDR};
use elfobjkit::shdr::{
    SHF_COMPRESSED, SHF_INFO_LINK, SHT_DYNAMIC, SHT_DYNSYM, SHT_GROUP, SHT_HASH, SHT_NOBITS,
    SHT_NOTE, SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX,
};
use elfobjkit::strtab::{StringTable, string_at};
use elfobjkit::symbol::ShndxKind;
use elfobjkit::{Class, Data, Elf, Error, Header, Ident, Limits, Violation};
use elfobjkit_allocprobe::counting_alloc::{Counting, Stats};

#[global_allocator]
static ALLOC: Counting = Counting::new();

const LAZY_BOUND: u64 = 1024;
const VIOLATION_BASE: u64 = 4096;
const VIOLATION_PER_BYTE: u64 = 48;

/// Items taken from any one iterator.
const WALK: usize = 4096;
/// Sections and segments given the readers that themselves may scan a whole table.
const DEEP: usize = 64;

fn measure(f: impl FnOnce()) -> Stats {
    ALLOC.reset();
    f();
    ALLOC.stats()
}

/// The worst figures seen over all cases.
#[derive(Default)]
struct Worst {
    lazy_peak: u64,
    ratio: f64,
    ratio_case: String,
    large_ratio: f64,
    large_case: String,
    images: u32,
}

impl Worst {
    /// Runs both groups of readers over `img` and checks both bounds.
    fn run(&mut self, name: &str, img: &[u8], limits: &Limits) {
        let lazy = measure(|| lazy_readers(img, limits));
        assert!(
            lazy.peak_live <= LAZY_BOUND && lazy.max_single <= LAZY_BOUND,
            "{name} ({} bytes): a lazy reader allocated {lazy:?}, bound {LAZY_BOUND}",
            img.len()
        );
        self.lazy_peak = self.lazy_peak.max(lazy.peak_live);
        self.violation_readers(name, img, limits);
    }

    fn check(&mut self, name: &str, what: &str, len: usize, s: Stats) {
        let len = len as u64;
        let bound = VIOLATION_BASE + VIOLATION_PER_BYTE * len;
        assert!(
            s.peak_live <= bound && s.max_single <= bound,
            "{name} ({len} bytes): {what} allocated {s:?}, bound {bound}"
        );
        // Below 4 KiB of input the constant part decides the figure, not the input.
        if len < 4096 {
            return;
        }
        #[allow(clippy::cast_precision_loss)]
        let ratio = s.peak_live as f64 / len as f64;
        if ratio > self.ratio {
            self.ratio = ratio;
            self.ratio_case = format!("{name}, {what}, {len} bytes, {s:?}");
        }
        if len >= 1 << 20 && ratio > self.large_ratio {
            self.large_ratio = ratio;
            self.large_case = format!("{name}, {what}, {len} bytes, {s:?}");
        }
    }

    fn violation_readers(&mut self, name: &str, img: &[u8], limits: &Limits) {
        self.images += 1;
        let len = img.len();
        let s = measure(|| {
            if let Ok(i) = Ident::parse(img) {
                black_box(i.violations());
            }
        });
        self.check(name, "Ident::violations", len, s);
        let s = measure(|| {
            if let Ok(h) = Header::parse(img) {
                black_box(h.violations());
            }
        });
        self.check(name, "Header::violations", len, s);
        let s = measure(|| drop(black_box(StringTable::new(img).violations(u64::MAX))));
        self.check(name, "StringTable::violations", len, s);
        let Ok(elf) = Elf::parse_with(img, limits) else {
            return;
        };
        let s = measure(|| drop(black_box(elf.violations())));
        self.check(name, "Elf::violations", len, s);
        let s = measure(|| drop(black_box(elf.string_table_violations())));
        self.check(name, "string_table_violations", len, s);
        let s = measure(|| drop(black_box(elf.symbol_violations())));
        self.check(name, "symbol_violations", len, s);
        let s = measure(|| drop(black_box(elf.relocation_violations())));
        self.check(name, "relocation_violations", len, s);
        let s = measure(|| drop(black_box(elf.dynamic_violations())));
        self.check(name, "dynamic_violations", len, s);
        for i in 0..DEEP as u64 {
            let s = measure(|| {
                if let Ok(t) = elf.symbol_table(i) {
                    black_box(t.violations());
                }
            });
            self.check(name, "SymbolTable::violations", len, s);
        }
    }
}

fn err(e: &Error) {
    black_box(e.to_string());
}

/// Every public reader that does not return violations.
fn lazy_readers(img: &[u8], limits: &Limits) {
    black_box(elfobjkit::name());
    black_box(Limits::default());
    free_readers(img);
    match Header::parse(img) {
        Ok(h) => {
            black_box((
                h.header_size(),
                h.type_name(),
                h.type_class(),
                h.machine_name(),
            ));
            black_box((machine_name(h.machine), osabi_name(h.ident.osabi)));
            black_box(osabi_is_arch_specific(h.ident.osabi));
            let _ = black_box(h.program_table(img, limits));
            let _ = black_box(h.section_table(img, limits));
            let _ = black_box(h.section_names_index(img, limits));
        }
        Err(e) => err(&e),
    }
    let _ = black_box(Elf::parse(img));
    let Ok(elf) = Elf::parse_with(img, limits) else {
        return;
    };
    black_box(elf.limits());
    match elf.interp() {
        Ok(p) => drop(black_box(p)),
        Err(e) => err(&e),
    }
    segment_readers(&elf);
    section_readers(&elf);
    symbol_readers(&elf);
    dynamic_readers(&elf);
    black_box(elf.notes(img, NotePadding::Gabi).take(WALK).count());
    for (addr, len) in [(0, 0), (0, u64::MAX), (u64::MAX, 2), (0x1000, 1 << 40)] {
        let _ = black_box(elf.map_vaddr("probe", addr, len));
    }
}

/// The readers that take bytes directly, given the whole image and its tail.
fn free_readers(img: &[u8]) {
    let _ = black_box(Ident::parse(img));
    black_box(elf_hash(img));
    for tag in [i64::MIN, -1, 0, 32, 0x6000_000d, i64::MAX] {
        black_box((tag_kind(tag), tag_name(tag)));
    }
    for raw in [0, 1, 0xff00, 0xff20, 0xff40, 0xfff1, 0xfff2, 0xffff] {
        black_box(ShndxKind::of(raw));
    }
    for bytes in [img, img.get(DATA..).unwrap_or_default()] {
        for index in [0, 1, bytes.len() as u64, u64::MAX] {
            let _ = black_box(string_at(bytes, index));
            let _ = black_box(StringTable::new(bytes).get(index));
        }
        black_box(StringTable::new(bytes).bytes());
        for data in [Data::Lsb, Data::Msb] {
            match SysvHash::parse(bytes, data) {
                Ok(h) => hash_readers(&h),
                Err(e) => err(&e),
            }
            for unit in [0, 1, 4, 8, u64::MAX] {
                for note in Notes::new(bytes, data, unit, u64::MAX).take(WALK) {
                    let _ = black_box(note);
                }
            }
        }
    }
    for class in [Class::Elf32, Class::Elf64] {
        for p in [
            NotePadding::Declared,
            NotePadding::Gabi,
            NotePadding::Bytes4,
            NotePadding::Bytes8,
        ] {
            black_box(p.unit(class, 8));
        }
    }
}

fn hash_readers(h: &SysvHash<'_>) {
    black_box((h.nbucket(), h.nchain()));
    black_box((
        h.bucket(0),
        h.bucket(u32::MAX),
        h.chain(0),
        h.chain(u32::MAX),
    ));
    // A chain walk is bounded by nchain, which `parse` checked against the bytes.
    black_box(h.lookup(b"main", |_| false));
    black_box(h.lookup(b"", |_| true));
}

fn segment_readers(elf: &Elf<'_>) {
    let phs = match elf.program_headers() {
        Ok(p) => p,
        Err(e) => return err(&e),
    };
    black_box((phs.len(), phs.is_empty(), phs.get(u64::MAX)));
    for (i, ph) in phs.iter().enumerate() {
        black_box((ph.type_name(), ph.type_class(), ph.permissions()));
        black_box(ph.type_name_for_machine(elf.header.machine));
        let bytes = elf.segment_bytes(&ph);
        if i >= DEEP {
            continue;
        }
        if let Err(e) = bytes {
            err(&e);
        }
        for p in [NotePadding::Bytes4, NotePadding::Bytes8] {
            if let Ok(Some(n)) = elf.segment_notes_with(&ph, p) {
                for note in n.take(WALK) {
                    let _ = black_box(note);
                }
            }
        }
        let _ = black_box(elf.segment_notes(&ph));
        let _ = black_box(elf.dynamic_from_segment(&ph));
    }
}

fn section_readers(elf: &Elf<'_>) {
    let shs = match elf.section_headers() {
        Ok(s) => s,
        Err(e) => return err(&e),
    };
    black_box((shs.len(), shs.is_empty(), shs.get(u64::MAX)));
    for (i, sh) in shs.iter().enumerate() {
        black_box((
            sh.type_name(),
            sh.type_class(),
            sh.has_flags(SHF_COMPRESSED),
        ));
        black_box((
            sh.unnamed_flag_bits(),
            sh.os_flag_bits(),
            sh.proc_flag_bits(),
        ));
        black_box((
            sh.link_is_section(),
            sh.info_is_section(),
            sh.has_no_file_bytes(),
        ));
        black_box((elf.linked_section(&sh), elf.info_section(&sh)));
        let _ = black_box(elf.section_bytes(&sh));
        let _ = black_box(elf.section_name(&sh));
        if let Ok(Some(c)) = elf.compression(&sh) {
            black_box((c.type_name(), c.size, c.data.len()));
        }
        if let Ok(Some(g)) = elf.group(&sh) {
            black_box((g.is_comdat(), g.len(), g.is_empty(), g.member(usize::MAX)));
            black_box(g.iter().take(WALK).count());
        }
        if let Ok(Some(r)) = elf.relocations(&sh) {
            black_box((r.entry_size(), r.has_addend(), r.len(), r.is_empty()));
            black_box((r.get(usize::MAX), r.iter().take(WALK).count()));
        }
        if i >= DEEP {
            continue;
        }
        let _ = black_box(elf.string_table_any_type(&sh));
        let _ = black_box(elf.string_table_at(i as u64));
        if let Ok(t) = elf.string_table(&sh) {
            let _ = black_box((t.get(1), t.get(u64::MAX)));
        }
        if let Ok(Some(n)) = elf.section_notes(&sh) {
            for note in n.take(WALK) {
                let _ = black_box(note);
            }
        }
        let _ = black_box(elf.section_notes_with(&sh, NotePadding::Bytes8));
        match elf.sysv_hash(&sh) {
            Ok(Some(h)) => hash_readers(&h),
            Ok(None) => {}
            Err(e) => err(&e),
        }
        let _ = black_box(elf.dynamic_from_section(&sh));
    }
    if let Ok(entries) = elf.section_entries() {
        for e in entries.take(WALK) {
            black_box((e.index, e.header, e.name.is_ok()));
        }
    }
    let _ = black_box(elf.section_by_name(b".dynamic"));
    let _ = black_box(elf.section_by_name(b""));
}

fn symbol_readers(elf: &Elf<'_>) {
    if let Ok(found) = elf.sections_of_type(SHT_PROGBITS) {
        black_box(found.take(WALK).count());
    }
    let by_index = (0..DEEP as u64)
        .chain([u64::MAX])
        .map(|i| elf.symbol_table(i).map(Some));
    for t in by_index.chain([elf.symtab(), elf.dynsym()]) {
        let t = match t {
            Ok(Some(t)) => t,
            Ok(None) => continue,
            Err(e) => {
                err(&e);
                continue;
            }
        };
        black_box((t.section(), t.header(), t.entry_size(), t.len()));
        black_box((t.is_empty(), t.tail_len(), t.get(u64::MAX)));
        for (i, s) in (0u64..).zip(t.iter().take(DEEP)) {
            black_box((s.bind(), s.sym_type(), s.visibility(), s.bind_name()));
            black_box((s.bind_class(), s.type_name(), s.type_class()));
            black_box((s.visibility_name(), s.shndx_kind(), s.is_null()));
            let _ = black_box(t.name(&s));
            let _ = black_box(t.section_of(i, &s));
            let _ = black_box(t.section_of(u64::MAX, &s));
        }
    }
}

fn dynamic_readers(elf: &Elf<'_>) {
    let d = match elf.dynamic() {
        Ok(Some(d)) => d,
        Ok(None) => return,
        Err(e) => return err(&e),
    };
    black_box((
        d.len(),
        d.is_empty(),
        d.end(),
        d.trailing_bytes(),
        d.get(u64::MAX),
    ));
    for e in d.iter().take(WALK) {
        black_box((e.kind(), e.name(), e.as_value(), e.as_address()));
        black_box(e.is_tag_32_ambiguity());
    }
    black_box((d.find(i64::MIN), d.value_of(i64::MAX), d.init(), d.fini()));
    if let Some(f) = d.flags() {
        black_box((
            f.bits(),
            f.has(u64::MAX),
            f.unnamed_bits(),
            f.names().count(),
        ));
    }
    black_box((d.rela(), d.rel(), d.jmprel()));
    black_box((d.init_array(), d.fini_array(), d.preinit_array()));
    match elf.dynamic_strtab(&d) {
        Ok(b) => drop(black_box(b)),
        Err(e) => err(&e),
    }
    let _ = black_box(elf.dynamic_string(&d, u64::MAX));
    for n in elf.needed(&d).take(DEEP) {
        let _ = black_box(n);
    }
    let _ = black_box((elf.soname(&d), elf.rpath(&d), elf.runpath(&d)));
    match elf.sysv_hash_from_dynamic(&d) {
        Ok(Some(h)) => hash_readers(&h),
        Ok(None) => {}
        Err(e) => err(&e),
    }
}

/// Every cap lifted: what is left is the check against the buffer.
fn lifted() -> Limits {
    Limits {
        max_sections: u64::MAX,
        max_program_headers: u64::MAX,
        max_dynamic_entries: u64::MAX,
        max_notes: u64::MAX,
        max_scanned_symbols: u64::MAX,
        max_name_len: u64::MAX,
    }
}

/// Values for any count or size field; a 4-byte field keeps the low half.
const HUGE: [u64; 8] = [
    0x10_0000,
    0x10_0001,
    0x7fff_ffff,
    0xffff_ffff,
    1 << 49,
    1 << 63,
    u64::MAX - 10,
    u64::MAX,
];

/// Header fields: counts, entry sizes, offsets and the escaped section count.
fn header_cases(spec: &Spec) -> Vec<(String, Vec<u8>)> {
    let hl = spec.header_len() as u64;
    let mut out = Vec::new();
    let whole = spec.image(200);
    for n in [0, 3, 4, 15, 16, spec.header_len() - 1] {
        out.push((format!("truncated at {n}"), whole[..n].to_vec()));
    }
    for (phnum, shnum) in [(0xffff, 0), (0, 0xffff), (0xffff, 0xffff), (0xffff, 0xfeff)] {
        for (off, len) in [
            (hl, 200),
            (u64::MAX - 10, 512),
            (0x20_0000, 4096),
            (hl, 4096),
        ] {
            let mut s = spec.clone();
            (s.phoff, s.phnum, s.shoff, s.shnum) = (off, phnum, off, shnum);
            s.shstrndx = 0xffff;
            out.push((
                format!("phnum {phnum} shnum {shnum} at {off:#x} in {len}"),
                s.image(len),
            ));
        }
    }
    let mut s = spec.clone();
    (s.phoff, s.phnum, s.shoff, s.shnum) = (hl, 0xffff, hl, 0xffff);
    (s.phentsize, s.shentsize, s.ehsize) = (0xffff, 0xffff, 0xffff);
    out.push(("entry sizes 0xffff".into(), s.image(4096)));
    for entsize in [0, 0x8000] {
        for count in HUGE {
            for link in [1, u32::MAX] {
                let mut s = spec.clone();
                (s.shoff, s.shnum, s.shstrndx) = (hl, 0, 0xffff);
                if entsize != 0 {
                    s.shentsize = entsize;
                }
                let mut img = s.image(spec.header_len() + 64);
                s.put_shdr0(&mut img, count, link);
                out.push((
                    format!("escaped count {count:#x} entsize {entsize} link {link}"),
                    img,
                ));
            }
        }
    }
    out
}

/// One section or segment of every type with hostile offsets and sizes.
fn range_cases(spec: &Spec) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let types = [
        SHT_PROGBITS,
        SHT_STRTAB,
        SHT_SYMTAB,
        SHT_DYNSYM,
        SHT_REL,
        SHT_RELA,
        SHT_HASH,
        SHT_DYNAMIC,
        SHT_NOTE,
        SHT_GROUP,
        SHT_NOBITS,
        SHT_SYMTAB_SHNDX,
    ];
    let ranges = [
        (DATA as u64, u64::MAX),
        (DATA as u64, 0xffff_ffff),
        (u64::MAX, u64::MAX),
        (u64::MAX - 1, 4),
        (DATA as u64, 0x101),
        (0, DATA as u64 + 0x100),
    ];
    for sh_type in types {
        for (offset, size) in ranges {
            let h = Sh {
                sh_type,
                name: u32::MAX,
                flags: SHF_INFO_LINK,
                offset,
                size,
                link: 1,
                info: u32::MAX,
                entsize: u64::MAX,
                addralign: u64::MAX,
                ..Sh::default()
            };
            let zero = Sh {
                entsize: 0,
                link: u32::MAX,
                ..h
            };
            let mut s = spec.clone();
            s.shstrndx = 1;
            let img = s.build(&[], &[Sh::default(), h, zero], DATA + 0x100);
            out.push((
                format!("section type {sh_type} at {offset:#x} size {size:#x}"),
                img,
            ));
        }
    }
    for p_type in [PT_LOAD, PT_INTERP, PT_NOTE, PT_DYNAMIC, PT_PHDR] {
        for (offset, size) in ranges {
            let p = Ph {
                p_type,
                offset,
                vaddr: offset,
                filesz: size,
                memsz: size,
                align: u64::MAX,
                ..Ph::default()
            };
            let img = spec.build(&[p, p], &[], DATA + 0x100);
            out.push((
                format!("segment type {p_type} at {offset:#x} size {size:#x}"),
                img,
            ));
        }
    }
    out
}

/// A file with one section of the given type at [`DATA`] and a string table at `DATA + 0x80`.
fn one_section(spec: &Spec, sh_type: u32, flags: u64, size: u64) -> Vec<u8> {
    let section = Sh {
        sh_type,
        flags,
        offset: DATA as u64,
        size,
        link: 2,
        ..Sh::default()
    };
    let strtab = Sh {
        sh_type: SHT_STRTAB,
        offset: DATA as u64 + 0x80,
        size: 8,
        ..Sh::default()
    };
    spec.build(&[], &[Sh::default(), section, strtab], DATA + 0x100)
}

/// `ch_size`, `namesz` and `descsz`.
fn size_field_cases(spec: &Spec) -> Vec<(String, Vec<u8>)> {
    let w = if spec.is32() { 4 } else { 8 };
    let mut out = Vec::new();
    for ch_size in HUGE {
        let mut img = one_section(spec, SHT_PROGBITS, SHF_COMPRESSED, 0x40);
        spec.put(&mut img, DATA, 1, 4);
        spec.put(&mut img, DATA + w, ch_size, w);
        let elf = Elf::parse(&img).unwrap();
        let sh = elf.section_headers().unwrap().get(1).unwrap();
        assert!(elf.compression(&sh).unwrap().is_some());
        out.push((format!("ch_size {ch_size:#x}"), img));
    }
    let max = 0xffff_ffff;
    for (namesz, descsz) in [(max, 0), (0, max), (max, max), (max - 2, 4)] {
        let mut img = one_section(spec, SHT_NOTE, 0, 0x40);
        spec.put(&mut img, DATA, namesz, 4);
        spec.put(&mut img, DATA + 4, descsz, 4);
        let elf = Elf::parse(&img).unwrap();
        let sh = elf.section_headers().unwrap().get(1).unwrap();
        assert!(
            elf.section_notes(&sh)
                .unwrap()
                .unwrap()
                .next()
                .unwrap()
                .is_err()
        );
        let p = Ph {
            p_type: PT_NOTE,
            offset: DATA as u64,
            filesz: 0x40,
            ..Ph::default()
        };
        let mut segment = spec.build(&[p], &[], DATA + 0x100);
        segment[DATA..].copy_from_slice(&img[DATA..]);
        out.push((
            format!("section note namesz {namesz:#x} descsz {descsz:#x}"),
            img,
        ));
        out.push((
            format!("segment note namesz {namesz:#x} descsz {descsz:#x}"),
            segment,
        ));
    }
    out
}

/// Symbols, group members, relocations and names that point nowhere.
fn content_cases(spec: &Spec) -> Vec<(String, Vec<u8>)> {
    let d = DATA as u64;
    let sym: u64 = if spec.is32() { 16 } else { 24 };
    let mut out = Vec::new();

    let symtab = Sh {
        sh_type: SHT_SYMTAB,
        offset: d,
        size: 4 * sym + 1,
        link: 2,
        info: u32::MAX,
        ..Sh::default()
    };
    let strtab = Sh {
        sh_type: SHT_STRTAB,
        offset: d + 0x80,
        size: 8,
        ..Sh::default()
    };
    let shndx = Sh {
        sh_type: SHT_SYMTAB_SHNDX,
        offset: d + 0x90,
        size: 4,
        link: 1,
        ..Sh::default()
    };
    let mut img = spec.build(&[], &[Sh::default(), symtab, strtab, shndx], DATA + 0x100);
    img[DATA..DATA + 0x80].fill(0xff);
    let elf = Elf::parse(&img).unwrap();
    assert_eq!(elf.symtab().unwrap().unwrap().len(), 4);
    out.push(("symbols all 0xff, short SHNDX".into(), img));

    for size in [4, 5, 0x40] {
        let mut img = one_section(spec, SHT_GROUP, 0, size);
        img[DATA..DATA + 0x40].fill(0xff);
        out.push((format!("group of {size} bytes"), img));
    }
    for size in [1, 0x17, 0x41] {
        for ty in [SHT_REL, SHT_RELA] {
            let mut img = one_section(spec, ty, 0, size);
            img[DATA..DATA + 0x40].fill(0xff);
            out.push((format!("relocations type {ty} of {size} bytes"), img));
        }
    }

    let mut s = spec.clone();
    s.shstrndx = 1;
    let names = Sh {
        sh_type: SHT_STRTAB,
        offset: d,
        size: 0x100,
        name: u32::MAX,
        ..Sh::default()
    };
    let mut img = s.build(&[], &[Sh::default(), names], DATA + 0x100);
    img[DATA..].fill(b'a');
    out.push(("unterminated names".into(), img));
    out
}

/// A file with a dynamic segment and a hash table, with the fields under test.
fn dynamic_image(spec: &Spec, strsz: u64, hash_at: u64, nbucket: u64, nchain: u64) -> Vec<u8> {
    let d = DATA as u64;
    let ent: usize = if spec.is32() { 8 } else { 16 };
    let total = DATA + 0x200;
    let load = Ph {
        p_type: PT_LOAD,
        filesz: total as u64,
        memsz: total as u64,
        ..Ph::default()
    };
    let dynamic = Ph {
        p_type: PT_DYNAMIC,
        offset: d,
        vaddr: d,
        filesz: 8 * ent as u64,
        ..Ph::default()
    };
    let hash = Sh {
        sh_type: SHT_HASH,
        offset: d + 0x100,
        size: 0x40,
        ..Sh::default()
    };
    let mut img = spec.build(&[load, dynamic], &[Sh::default(), hash], total);
    // NEEDED, SONAME, RPATH, RUNPATH, STRTAB, STRSZ, HASH, NULL.
    let tags = [
        (1, u64::MAX),
        (14, 1),
        (15, strsz),
        (29, 0),
        (5, d + 0x80),
        (10, strsz),
        (4, hash_at),
        (0, 0),
    ];
    for (i, (tag, value)) in tags.iter().enumerate() {
        spec.put(&mut img, DATA + i * ent, *tag, ent / 2);
        spec.put(&mut img, DATA + i * ent + ent / 2, *value, ent / 2);
    }
    for (i, word) in [nbucket, nchain, 1, 0, 1].iter().enumerate() {
        spec.put(&mut img, DATA + 0x100 + 4 * i, *word, 4);
    }
    let elf = Elf::parse(&img).unwrap();
    assert_eq!(elf.dynamic().unwrap().unwrap().len(), 7);
    img
}

/// `DT_STRSZ`, `DT_HASH`, `nbucket` and `nchain`.
fn dynamic_cases(spec: &Spec) -> Vec<(String, Vec<u8>)> {
    let table = DATA as u64 + 0x100;
    let mut out = Vec::new();
    for strsz in HUGE {
        out.push((
            format!("DT_STRSZ {strsz:#x}"),
            dynamic_image(spec, strsz, table, 1, 2),
        ));
    }
    for hash_at in [u64::MAX, u64::MAX - 7, 0x100_0000] {
        out.push((
            format!("DT_HASH at {hash_at:#x}"),
            dynamic_image(spec, 16, hash_at, 1, 2),
        ));
    }
    let max = 0xffff_ffff;
    for (nbucket, nchain) in [(max, 2), (1, max), (max, max), (0, max), (0, 0), (1, 8)] {
        out.push((
            format!("hash nbucket {nbucket:#x} nchain {nchain:#x}"),
            dynamic_image(spec, 16, table, nbucket, nchain),
        ));
    }
    out
}

/// A file that is a header and a section table of `count` entries, escaped when the count needs it.
fn section_table_image(spec: &Spec, count: usize, header: impl Fn(usize, usize) -> Sh) -> Vec<u8> {
    let mut s = spec.clone();
    let hl = s.header_len();
    let se = usize::from(s.shentsize);
    let len = hl + count * se;
    let escaped = count >= 0xff00;
    s.shoff = hl as u64;
    s.shnum = if escaped {
        0
    } else {
        u16::try_from(count).unwrap()
    };
    let mut img = s.image(len);
    for i in 1..count {
        s.put_sh(&mut img, hl + i * se, &header(i, len));
    }
    if escaped {
        s.put_shdr0(&mut img, count as u64, 0);
    }
    img
}

/// A large, well-formed section table: distinct one-byte ranges in descending order, so the overlap sort has all the
/// work to do and reports nothing.
fn legitimate(worst: &mut Worst, spec: &Spec) {
    for count in [1000usize, 65_537, 100_000] {
        let table_end = spec.header_len() + count * usize::from(spec.shentsize);
        let mut img = section_table_image(spec, count, |i, _| Sh {
            sh_type: SHT_PROGBITS,
            offset: (table_end + count - i) as u64,
            size: 1,
            ..Sh::default()
        });
        img.resize(table_end + count, 0);
        let elf = Elf::parse(&img).unwrap();
        assert_eq!(elf.section_headers().unwrap().len(), count as u64);
        let mut found = Vec::new();
        let s = measure(|| found = elf.violations());
        assert_eq!(found, Vec::<Violation>::new());
        assert!(
            s.max_single >= 24 * (count as u64 - 1),
            "the sort's list was not seen: {s:?}"
        );
        #[allow(clippy::cast_precision_loss)]
        let ratio = s.peak_live as f64 / img.len() as f64;
        println!(
            "  legitimate table of {count} sections, {} bytes: violations() {s:?}, {ratio:.2} per byte",
            img.len()
        );
        worst.run(
            &format!("legitimate table of {count}"),
            &img,
            &Limits::default(),
        );
    }
}

/// Symbol tables that start at byte 0 and reach into the section table: 11 violations each, the most per header
/// without a second section. The counts leave the `Vec` just past a doubling.
fn hostile_symbol_tables(worst: &mut Worst, spec: &Spec) {
    let symtab = |_, _| Sh {
        sh_type: SHT_SYMTAB,
        flags: SHF_INFO_LINK,
        offset: 0,
        size: 201,
        link: u32::MAX,
        info: u32::MAX,
        ..Sh::default()
    };
    // `violations()` is quadratic in the number of symbol tables, so the counts stay modest.
    for count in [95usize, 188, 374, 746, 1491, 2981, 5960] {
        let img = section_table_image(spec, count, symtab);
        let n = Elf::parse(&img).unwrap().violations().len();
        assert!(
            n >= 9 * (count - 1),
            "only {n} violations from {count} symbol tables"
        );
        let name = format!(
            "{count} hostile symbol tables, class {} data {}",
            spec.class, spec.data
        );
        worst.violation_readers(&name, &img, &Limits::default());
    }
}

/// Every section covers the whole file, as string tables and as relocation sections.
fn overlapping_sections(worst: &mut Worst, spec: &Spec) {
    for ty in [SHT_STRTAB, SHT_RELA] {
        for count in [1000usize, 8193, 16_385, 65_537] {
            let img = section_table_image(spec, count, |_, len| Sh {
                sh_type: ty,
                flags: SHF_INFO_LINK,
                offset: 0,
                size: len as u64,
                link: u32::MAX,
                info: u32::MAX,
                ..Sh::default()
            });
            let n = Elf::parse(&img).unwrap().violations().len();
            assert!(
                n >= 4 * (count - 1),
                "only {n} violations from {count} sections"
            );
            let name = format!(
                "{count} overlapping sections of type {ty}, class {} data {}",
                spec.class, spec.data
            );
            worst.violation_readers(&name, &img, &Limits::default());
        }
    }
}

/// Program headers that each break three rules.
fn bad_program_headers(worst: &mut Worst, spec: &Spec) {
    for count in [1366u16, 21_846, 0xffff] {
        let mut s = spec.clone();
        let hl = s.header_len();
        s.phoff = hl as u64;
        s.phnum = count;
        let pe = usize::from(s.phentsize);
        let mut img = s.image(hl + usize::from(count) * pe);
        let load = Ph {
            p_type: PT_LOAD,
            ..Ph::default()
        };
        let interp = Ph {
            p_type: PT_INTERP,
            align: 3,
            ..Ph::default()
        };
        s.put_ph(&mut img, hl, &load);
        for i in 1..usize::from(count) {
            s.put_ph(&mut img, hl + i * pe, &interp);
        }
        let n = Elf::parse(&img).unwrap().violations().len();
        assert!(n >= 3 * usize::from(count) - 6);
        let name = format!(
            "{count} bad program headers, class {} data {}",
            spec.class, spec.data
        );
        worst.run(&name, &img, &Limits::default());
    }
}

/// The counter sees an allocation of the kind the probe looks for; otherwise every bound would hold trivially.
fn counter_works() {
    let s = measure(|| drop(black_box(Vec::<u8>::with_capacity(1 << 20))));
    assert_eq!((s.max_single, s.peak_live, s.calls), (1 << 20, 1 << 20, 1));
    let s = measure(|| {
        let mut v = black_box(Vec::<u8>::with_capacity(1000));
        v.reserve_exact(3000);
        drop(black_box(v));
    });
    assert_eq!((s.max_single, s.peak_live), (3000, 4000));
}

fn main() {
    counter_works();
    assert_eq!(
        size_of::<Violation>(),
        32,
        "the bound's derivation assumes 32 bytes"
    );
    let verbose = std::env::var_os("ELFOBJKIT_PROBE_VERBOSE").is_some();
    let mut worst = Worst::default();
    for spec in all_specs() {
        println!("class {} data {}", spec.class, spec.data);
        let cases = [
            header_cases(&spec),
            range_cases(&spec),
            size_field_cases(&spec),
            content_cases(&spec),
            dynamic_cases(&spec),
        ];
        for (name, img) in cases.into_iter().flatten() {
            let name = format!("class {} data {}: {name}", spec.class, spec.data);
            if verbose {
                println!("{name}");
            }
            worst.run(&name, &img, &Limits::default());
            worst.run(&name, &img, &lifted());
        }
        legitimate(&mut worst, &spec);
        hostile_symbol_tables(&mut worst, &spec);
        overlapping_sections(&mut worst, &spec);
        bad_program_headers(&mut worst, &spec);
    }
    println!("measured runs: {}", worst.images);
    println!(
        "lazy readers: worst peak {} bytes (bound {LAZY_BOUND})",
        worst.lazy_peak
    );
    println!("violation readers: bound {VIOLATION_BASE} + {VIOLATION_PER_BYTE} per input byte");
    println!("  worst {:.2} per byte: {}", worst.ratio, worst.ratio_case);
    println!(
        "  worst at 1 MiB or more {:.2} per byte: {}",
        worst.large_ratio, worst.large_case
    );
}
