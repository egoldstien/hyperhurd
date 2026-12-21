//! Field values against an independent reader: GNU `readelf -W`, run in a WSL distribution over a sample of real files.
//! Gated on `ELFOBJKIT_REAL_DIR`, which must be a WSL share such as `\\wsl$\archlinux\usr`; skipped loudly when unset.
//! Read-only on the distribution: files are read through the share and by `readelf`, nothing is written or copied.
//! `ELFOBJKIT_READELF_SAMPLE` (optional) is the number of linked files and of relocatable files sampled (default 500
//! each, on top of every file that is not x86-64 ELF64).
//!
//! Presentation differences normalised (each is counted in the summary printed by the test):
//!
//! - N1: a `.dynsym` name carries `@VER`, `@@VER` or `@VER (n)` after the stored string when the file has a version
//!   section; only that suffix is removed, and only for names taken from a `DYNSYM`.
//! - N2: an unnamed `STT_SECTION` symbol is shown under its section's name.
//! - N3: a note owner is printed as a C string (up to its first NUL); an empty owner is `(NONE)`.
//! - N4: `DT_NULL` is listed by `readelf`; the crate ends the array before it.
//! - N5: control bytes in names are printed in caret form.
//! - N6: `Number of section headers` / `program headers` print an escaped count in parentheses after the raw field.
//! - N7: an `STT_GNU_IFUNC` symbol's value column in a relocation listing is `name()` instead of the value.
//! - N8: a dynamic value is printed by tag: decimal, `n (bytes)`, hex, `[string]`, `REL`/`RELA` or flag names.
//! - N9: type, machine and note-type names that are not the gABI's are not decoded from memory: the same printed name
//!   must stand for the same raw number in every file (`LOOS+n`, `LOPROC+n`, `LOUSER+n` are decoded).
//! - N10: segment flags are printed as `R`, `W`, `E` only; the other bits of `p_flags` are not shown.
//! - N11: `st_other` above the visibility bits is printed as a decoded `[...]`; only its presence is compared.
//! - N12: an empty `SHT_NOTE` section gets no listing.
//! - N13: `DT_BIND_NOW` prints no value (the gABI says it is ignored).
//! - N14: a GNU build-attribute owner (`GA...`) is printed decoded; only the `GA` prefix and kind byte are compared.
//!
//! One disagreement is expected and asserted exactly:
//!
//! - D1: little-endian ELF64 MIPS lays `r_info` out differently from the generic `ELF64_R_SYM` of the gABI; `readelf`
//!   rearranges it, the crate returns the generic reading.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use elfobjkit::dynamic::{
    DF_BIND_NOW, DF_ORIGIN, DF_STATIC_TLS, DF_SYMBOLIC, DF_TEXTREL, DT_NEEDED, DT_NULL, DT_PLTREL,
    DT_REL, DT_RELA, DT_RPATH, DT_RUNPATH, DT_SONAME, DynamicEnd,
};
use elfobjkit::shdr::{SHT_DYNSYM, SHT_NOTE, SHT_REL, SHT_RELA, SHT_SYMTAB, SectionHeader};
use elfobjkit::symbol::{ShndxKind, SymbolTable};
use elfobjkit::{Class, Data, Elf};

/// `EM_MIPS`, from the gABI machine table.
const EM_MIPS: u16 = 8;

// ---------------------------------------------------------------- readelf output

#[derive(Default)]
struct Block {
    name: String,
    offset: u64,
    declared: u64,
    lines: Vec<String>,
}

struct Sec {
    name: String,
    fields: String,
    flags: String,
    /// The extra line of a `SHF_COMPRESSED` section: type, size, alignment.
    compressed: Option<String>,
}

#[derive(Default)]
struct Listing {
    header: Vec<(String, String)>,
    sections: Vec<Sec>,
    phdrs: Vec<String>,
    interp: Option<String>,
    dynamic: Option<Block>,
    relocs: Vec<Block>,
    relr: u64,
    symbols: Vec<Block>,
    notes: Vec<Block>,
}

#[derive(Clone, Copy)]
enum State {
    Idle,
    Header,
    Sections,
    Phdrs,
    Dynamic,
    Relocs,
    Symbols,
    Notes,
}

fn hex(s: &str) -> Option<u64> {
    u64::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16).ok()
}

/// A number as `readelf` prints sizes and counts: decimal, or hex with `0x`.
fn num(s: &str) -> Option<u64> {
    s.strip_prefix("0x")
        .map_or_else(|| s.parse().ok(), |h| u64::from_str_radix(h, 16).ok())
}

/// `'name' at offset 0x.. contains N entr..` after the leading quote.
fn table_block(rest: &str) -> Block {
    let (name, tail) = rest.rsplit_once('\'').unwrap_or((rest, ""));
    let words: Vec<&str> = tail.split_whitespace().collect();
    let after = |w: &str| {
        words
            .iter()
            .position(|x| *x == w)
            .and_then(|i| words.get(i + 1))
            .copied()
    };
    Block {
        name: name.to_owned(),
        offset: after("offset").and_then(hex).unwrap_or(0),
        declared: after("contains").and_then(num).unwrap_or(u64::MAX),
        lines: Vec::new(),
    }
}

fn parse_listing(text: &str) -> Listing {
    let mut l = Listing::default();
    let mut state = State::Idle;
    let mut lines = text.split('\n').peekable();
    while let Some(line) = lines.next() {
        if line.is_empty() {
            state = State::Idle;
        } else if line == "ELF Header:" {
            state = State::Header;
        } else if line == "Section Headers:" {
            state = State::Sections;
            // Three lines of column titles.
            lines.nth(2);
        } else if line == "Program Headers:" {
            state = State::Phdrs;
            lines.next();
        } else if let Some(rest) = line.strip_prefix("Dynamic section at offset ") {
            let mut b = table_block(&format!("' at offset {rest}"));
            b.name.clear();
            l.dynamic = Some(b);
            state = State::Dynamic;
            lines.next();
        } else if let Some(rest) = line.strip_prefix("Relocation section '") {
            if rest.contains(" which relocate ") {
                l.relr += 1;
                state = State::Idle;
            } else {
                l.relocs.push(table_block(rest));
                state = State::Relocs;
                lines.next();
            }
        } else if let Some(rest) = line.strip_prefix("Symbol table '") {
            l.symbols.push(table_block(rest));
            state = State::Symbols;
            lines.next();
        } else if let Some(rest) = line.strip_prefix("Displaying notes found in: ") {
            l.notes.push(Block {
                name: rest.to_owned(),
                ..Block::default()
            });
            state = State::Notes;
            lines.next();
        } else {
            match state {
                State::Idle => {}
                State::Header => {
                    if let Some((k, v)) = line.split_once(':') {
                        l.header.push((k.trim().to_owned(), v.trim().to_owned()));
                    }
                }
                State::Sections => {
                    let name = line.split_once("] ").map_or("", |(_, n)| n).to_owned();
                    let fields = lines.next().unwrap_or("").to_owned();
                    let flags = lines.next().unwrap_or("").to_owned();
                    // A section line starts `  [`, the extra line is indented like the fields.
                    let compressed = lines
                        .next_if(|x| x.starts_with("       ") && !x.trim_start().starts_with('['))
                        .map(|x| x.trim().to_owned());
                    l.sections.push(Sec {
                        name,
                        fields,
                        flags,
                        compressed,
                    });
                }
                State::Phdrs => {
                    if let Some(p) = line
                        .trim()
                        .strip_prefix("[Requesting program interpreter: ")
                    {
                        l.interp = p.strip_suffix(']').map(str::to_owned);
                    } else {
                        l.phdrs.push(line.to_owned());
                    }
                }
                State::Dynamic => {
                    if let Some(b) = &mut l.dynamic {
                        b.lines.push(line.to_owned());
                    }
                }
                State::Relocs => {
                    // MIPS64 prints two extra type lines per entry.
                    let t = line.trim_start();
                    if !(t.starts_with("Type2:") || t.starts_with("Type3:")) {
                        if let Some(b) = l.relocs.last_mut() {
                            b.lines.push(line.to_owned());
                        }
                    }
                }
                State::Symbols => {
                    if let Some(b) = l.symbols.last_mut() {
                        b.lines.push(line.to_owned());
                    }
                }
                State::Notes => {
                    if let Some(b) = l.notes.last_mut() {
                        b.lines.push(line.to_owned());
                    }
                }
            }
        }
    }
    l
}

// ---------------------------------------------------------------- comparison

#[derive(Default)]
struct Tally {
    values: BTreeMap<&'static str, u64>,
    normalised: BTreeMap<&'static str, u64>,
    skipped: BTreeMap<&'static str, u64>,
    mismatches: Vec<String>,
    expected: Vec<String>,
    /// (category, machine, printed name) -> raw number -> one file showing it (N9).
    names: BTreeMap<(&'static str, u64, String), BTreeMap<u64, String>>,
    classes: BTreeMap<String, u64>,
}

impl Tally {
    fn merge(&mut self, o: Self) {
        for (k, v) in o.values {
            *self.values.entry(k).or_default() += v;
        }
        for (k, v) in o.normalised {
            *self.normalised.entry(k).or_default() += v;
        }
        for (k, v) in o.skipped {
            *self.skipped.entry(k).or_default() += v;
        }
        for (k, v) in o.classes {
            *self.classes.entry(k).or_default() += v;
        }
        for (k, v) in o.names {
            self.names.entry(k).or_default().extend(v);
        }
        self.mismatches.extend(o.mismatches);
        self.expected.extend(o.expected);
    }
}

struct File<'a> {
    path: &'a str,
    machine: u16,
    t: Tally,
}

impl File<'_> {
    fn bad(&mut self, what: &str) {
        if self.t.mismatches.len() < 40 {
            self.t.mismatches.push(format!("{}: {what}", self.path));
        }
    }

    #[allow(clippy::needless_pass_by_value)] // by value keeps the call sites short
    fn eq<T: PartialEq + std::fmt::Debug>(
        &mut self,
        cat: &'static str,
        field: &str,
        ours: T,
        theirs: T,
    ) {
        *self.t.values.entry(cat).or_default() += 1;
        if ours != theirs {
            self.bad(&format!(
                "{cat} {field}: crate {ours:?}, readelf {theirs:?}"
            ));
        }
    }

    fn norm(&mut self, which: &'static str) {
        *self.t.normalised.entry(which).or_default() += 1;
    }

    fn skip(&mut self, which: &'static str, n: u64) {
        *self.t.skipped.entry(which).or_default() += n;
    }

    /// N9: `name` stands for `raw`.
    fn named(&mut self, cat: &'static str, name: &str, raw: u64) {
        *self.t.values.entry(cat).or_default() += 1;
        for (prefix, base) in [
            ("LOOS+", 0x6000_0000u64),
            ("LOPROC+", 0x7000_0000),
            ("LOUSER+", 0x8000_0000),
        ] {
            if let Some(off) = name.strip_prefix(prefix).and_then(hex) {
                self.eq(cat, name, raw, base + off);
                return;
            }
        }
        self.t
            .names
            .entry((cat, u64::from(self.machine), name.to_owned()))
            .or_default()
            .entry(raw)
            .or_insert_with(|| self.path.to_owned());
    }
}

/// A name as `readelf` prints it (N5).
fn shown(bytes: &[u8]) -> (String, bool) {
    let mut caret = false;
    let mut out = String::new();
    for c in String::from_utf8_lossy(bytes).chars() {
        if c < ' ' {
            caret = true;
            out.push('^');
            out.push(char::from(c as u8 + 0x40));
        } else {
            out.push(c);
        }
    }
    (out, caret)
}

/// Whether `suffix` is a symbol version as `readelf` appends it: `@V`, `@@V`, `@V (n)`.
fn is_version_suffix(suffix: &str) -> bool {
    let Some(s) = suffix.strip_prefix('@') else {
        return false;
    };
    let s = s.strip_prefix('@').unwrap_or(s);
    let (ver, index) = s.split_once(' ').unwrap_or((s, ""));
    !ver.is_empty()
        && !ver.contains('@')
        && (index.is_empty()
            || index
                .strip_prefix('(')
                .and_then(|i| i.strip_suffix(')'))
                .is_some_and(|i| i.parse::<u32>().is_ok()))
}

fn compare_name(f: &mut File<'_>, cat: &'static str, at: &str, ours: &str, theirs: &str, v: bool) {
    if ours != theirs && v && theirs.strip_prefix(ours).is_some_and(is_version_suffix) {
        f.norm("N1 version suffix");
        *f.t.values.entry(cat).or_default() += 1;
        return;
    }
    f.eq(cat, at, ours, theirs);
}

fn header(f: &mut File<'_>, elf: &Elf<'_>, l: &Listing) {
    const C: &str = "header";
    let h = &elf.header;
    let get = |k: &str, nth: usize| {
        l.header
            .iter()
            .filter(|(key, _)| key == k)
            .nth(nth)
            .map_or("", |(_, v)| v.as_str())
    };
    let first = |v: &str| v.split([' ', ',']).next().unwrap_or("").to_owned();
    let magic: Vec<u8> = get("Magic", 0)
        .split_whitespace()
        .filter_map(|b| u8::from_str_radix(b, 16).ok())
        .collect();
    let mut ident = vec![0x7f, b'E', b'L', b'F'];
    ident.push(match h.ident.class {
        Class::Elf32 => 1,
        Class::Elf64 => 2,
    });
    ident.push(match h.ident.data {
        Data::Lsb => 1,
        Data::Msb => 2,
    });
    ident.extend([h.ident.version, h.ident.osabi, h.ident.abi_version]);
    ident.extend(h.ident.pad);
    f.eq(C, "e_ident", ident, magic);
    let ty = match first(get("Type", 0)).as_str() {
        "NONE" => Some(0),
        "REL" => Some(1),
        "EXEC" => Some(2),
        "DYN" => Some(3),
        "CORE" => Some(4),
        _ => None,
    };
    f.eq(C, "e_type", Some(h.e_type), ty);
    f.named("e_machine", get("Machine", 0), u64::from(h.machine));
    f.eq(
        C,
        "e_version",
        Some(u64::from(h.version)),
        hex(get("Version", 1)),
    );
    f.eq(
        C,
        "e_entry",
        Some(h.entry),
        hex(get("Entry point address", 0)),
    );
    f.eq(
        C,
        "e_flags",
        Some(u64::from(h.flags)),
        hex(&first(get("Flags", 0))),
    );
    for (field, key, ours) in [
        ("e_phoff", "Start of program headers", h.phoff),
        ("e_shoff", "Start of section headers", h.shoff),
        ("e_ehsize", "Size of this header", u64::from(h.ehsize)),
        (
            "e_phentsize",
            "Size of program headers",
            u64::from(h.phentsize),
        ),
        ("e_phnum", "Number of program headers", u64::from(h.phnum)),
        (
            "e_shentsize",
            "Size of section headers",
            u64::from(h.shentsize),
        ),
        ("e_shnum", "Number of section headers", u64::from(h.shnum)),
        (
            "e_shstrndx",
            "Section header string table index",
            u64::from(h.shstrndx),
        ),
    ] {
        let v = get(key, 0);
        if v.contains('(') && !v.contains("bytes") {
            f.norm("N6 escaped count");
        }
        f.eq(C, field, Some(ours), num(&first(v)));
    }
}

fn segments(f: &mut File<'_>, elf: &Elf<'_>, l: &Listing) {
    const C: &str = "program header";
    let Ok(phs) = elf.program_headers() else {
        f.bad("program_headers failed");
        return;
    };
    f.eq(C, "count", phs.len(), l.phdrs.len() as u64);
    for (i, (ph, line)) in phs.iter().zip(&l.phdrs).enumerate() {
        let w: Vec<&str> = line.split_whitespace().collect();
        let Some(at) = w.iter().position(|x| x.starts_with("0x")) else {
            f.bad(&format!("unparsed program header line {line:?}"));
            continue;
        };
        if at == 0 || w.len() < at + 6 {
            f.bad(&format!("unparsed program header line {line:?}"));
            continue;
        }
        let name = w[..at].join(" ");
        let standard = [
            "NULL", "LOAD", "DYNAMIC", "INTERP", "NOTE", "SHLIB", "PHDR", "TLS",
        ];
        match standard.iter().position(|s| *s == name) {
            Some(n) => f.eq(C, "p_type", u64::from(ph.p_type), n as u64),
            None => f.named("p_type", &name, u64::from(ph.p_type)),
        }
        for (j, (field, ours)) in [
            ("p_offset", ph.offset),
            ("p_vaddr", ph.vaddr),
            ("p_paddr", ph.paddr),
            ("p_filesz", ph.filesz),
            ("p_memsz", ph.memsz),
        ]
        .into_iter()
        .enumerate()
        {
            f.eq(C, &format!("[{i}] {field}"), Some(ours), hex(w[at + j]));
        }
        let flags: String = w[at + 5..w.len() - 1].concat();
        let want: String = [(4, 'R'), (2, 'W'), (1, 'E')]
            .iter()
            .filter(|(bit, _)| ph.flags & bit != 0)
            .map(|&(_, c)| c)
            .collect();
        if ph.flags & !7 != 0 {
            f.norm("N10 unshown p_flags bits");
        }
        f.eq(C, &format!("[{i}] p_flags"), want, flags);
        f.eq(
            C,
            &format!("[{i}] p_align"),
            Some(ph.align),
            hex(w[w.len() - 1]),
        );
    }
    let interp = elf.interp().ok().flatten().map(|p| shown(p).0);
    if interp.is_some() || l.interp.is_some() {
        f.eq(C, "interpreter", interp, l.interp.clone());
    }
}

const STANDARD_SECTION_TYPES: [(u32, &str); 17] = [
    (0, "NULL"),
    (1, "PROGBITS"),
    (2, "SYMTAB"),
    (3, "STRTAB"),
    (4, "RELA"),
    (5, "HASH"),
    (6, "DYNAMIC"),
    (7, "NOTE"),
    (8, "NOBITS"),
    (9, "REL"),
    (10, "SHLIB"),
    (11, "DYNSYM"),
    (14, "INIT_ARRAY"),
    (15, "FINI_ARRAY"),
    (16, "PREINIT_ARRAY"),
    (17, "GROUP"),
    (18, "SYMTAB SECTION INDICES"),
];

fn section_name(elf: &Elf<'_>, f: &mut File<'_>, index: u64) -> String {
    let sh = elf.section_headers().ok().and_then(|s| s.get(index));
    let Some(sh) = sh else {
        return String::new();
    };
    match elf.section_name(&sh) {
        Ok(n) => shown(n.unwrap_or(b"")).0,
        Err(e) => {
            f.bad(&format!("section_name #{index}: {e}"));
            String::new()
        }
    }
}

fn sections(f: &mut File<'_>, elf: &Elf<'_>, l: &Listing) {
    const C: &str = "section header";
    let Ok(shs) = elf.section_headers() else {
        f.bad("section_headers failed");
        return;
    };
    f.eq(C, "count", shs.len(), l.sections.len() as u64);
    for (i, (sh, r)) in (0u64..).zip(shs.iter().zip(&l.sections)) {
        let name = section_name(elf, f, i);
        f.eq(C, &format!("[{i}] name"), name.as_str(), r.name.as_str());
        let w: Vec<&str> = r.fields.split_whitespace().collect();
        if w.len() < 8 {
            f.bad(&format!("unparsed section line {:?}", r.fields));
            continue;
        }
        let at = w.len() - 7;
        let ty = w[..at].join(" ");
        match STANDARD_SECTION_TYPES.iter().find(|(_, s)| *s == ty) {
            Some(&(n, _)) => f.eq(C, &format!("[{i}] sh_type"), sh.sh_type, n),
            None => f.named("sh_type", &ty, u64::from(sh.sh_type)),
        }
        for (field, ours, theirs) in [
            ("sh_addr", sh.addr, hex(w[at])),
            ("sh_offset", sh.offset, hex(w[at + 1])),
            ("sh_size", sh.size, hex(w[at + 2])),
            ("sh_entsize", sh.entsize, hex(w[at + 3])),
            ("sh_link", u64::from(sh.link), w[at + 4].parse().ok()),
            ("sh_info", u64::from(sh.info), w[at + 5].parse().ok()),
            ("sh_addralign", sh.addralign, w[at + 6].parse().ok()),
        ] {
            f.eq(C, &format!("[{i}] {field}"), Some(ours), theirs);
        }
        let flags = r
            .flags
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.split_once(']'))
            .and_then(|(h, _)| hex(h));
        f.eq(C, &format!("[{i}] sh_flags"), Some(sh.flags), flags);
        compression(f, elf, &sh, i, r.compressed.as_deref());
    }
}

/// The compression header of a section against the extra line `readelf -t` prints.
fn compression(f: &mut File<'_>, elf: &Elf<'_>, sh: &SectionHeader, i: u64, theirs: Option<&str>) {
    const C: &str = "compression header";
    let ours = match elf.compression(sh) {
        Ok(c) => c,
        Err(e) => {
            f.bad(&format!("compression [{i}]: {e}"));
            return;
        }
    };
    let (Some(c), Some(line)) = (ours, theirs) else {
        if ours.is_some() || theirs.is_some() {
            f.bad(&format!(
                "compression [{i}]: crate {}, readelf {theirs:?}",
                ours.is_some()
            ));
        }
        return;
    };
    let mut w = line.rsplitn(3, ", ");
    let align = w.next().and_then(|v| v.parse().ok());
    let size = w.next().and_then(hex);
    let ty = w.next().unwrap_or("");
    match c.type_name() {
        Some(name) => f.eq(C, &format!("[{i}] ch_type"), name, ty),
        None => f.named("ch_type", ty, u64::from(c.ch_type)),
    }
    f.eq(C, &format!("[{i}] ch_size"), Some(c.size), size);
    f.eq(C, &format!("[{i}] ch_addralign"), Some(c.addralign), align);
}

struct Sym<'a> {
    value: &'a str,
    size: &'a str,
    ty: String,
    bind: String,
    vis: &'a str,
    other: bool,
    ndx: String,
    name: &'a str,
}

fn token<'a>(s: &mut &'a str) -> &'a str {
    let t = s.trim_start();
    let end = t.find(' ').unwrap_or(t.len());
    *s = &t[end..];
    &t[..end]
}

/// A type or binding column, which may be `<OS specific>: 10`.
fn kind(s: &mut &str) -> String {
    if s.trim_start().starts_with('<') {
        let t = s.trim_start();
        if let Some(colon) = t.find(">: ") {
            let mut rest = &t[colon + 3..];
            let n = token(&mut rest);
            *s = rest;
            return format!("{}>: {n}", &t[..colon]);
        }
    }
    token(s).to_owned()
}

fn symbol_line(line: &str) -> Option<(u64, Sym<'_>)> {
    let (n, mut s) = line.split_once(": ")?;
    let index = n.trim().parse().ok()?;
    let value = token(&mut s);
    let size = token(&mut s);
    let ty = kind(&mut s);
    let bind = kind(&mut s);
    let vis = token(&mut s);
    let mut other = false;
    if s.trim_start().starts_with('[') {
        other = true;
        s = &s[s.find(']')? + 1..];
    }
    let mut ndx = token(&mut s).to_owned();
    // `OS [0xff20]` is two words.
    if ndx == "OS" {
        ndx.push_str(token(&mut s));
    }
    let name = s.strip_prefix(' ').unwrap_or(s);
    Some((
        index,
        Sym {
            value,
            size,
            ty,
            bind,
            vis,
            other,
            ndx,
            name,
        },
    ))
}

/// The name `readelf` shows for symbol `index`: the string, or the section's name for an unnamed section symbol (N2).
fn symbol_name(f: &mut File<'_>, elf: &Elf<'_>, t: &SymbolTable<'_>, index: u64) -> String {
    let Some(sym) = t.get(index) else {
        f.bad(&format!("symbol {index} missing"));
        return String::new();
    };
    match t.name(&sym) {
        Ok(n) => {
            let n = n.unwrap_or(b"");
            if n.is_empty() && sym.sym_type() == 3 {
                if let Ok(ShndxKind::Index(s)) = t.section_of(index, &sym) {
                    f.norm("N2 section symbol name");
                    return section_name(elf, f, u64::from(s));
                }
            }
            let (s, caret) = shown(n);
            if caret {
                f.norm("N5 caret form");
            }
            s
        }
        Err(e) => {
            f.bad(&format!("name of symbol {index}: {e}"));
            String::new()
        }
    }
}

#[allow(clippy::many_single_char_names)]
fn symbols(f: &mut File<'_>, elf: &Elf<'_>, l: &Listing, versioned: bool) {
    const C: &str = "symbol";
    let Ok(shs) = elf.section_headers() else {
        return;
    };
    let tables: Vec<u64> = (0u64..)
        .zip(shs.iter())
        .filter(|(_, s)| s.sh_type == SHT_SYMTAB || s.sh_type == SHT_DYNSYM)
        .map(|(i, _)| i)
        .collect();
    f.eq(C, "table count", tables.len(), l.symbols.len());
    for (&section, block) in tables.iter().zip(&l.symbols) {
        let t = match elf.symbol_table(section) {
            Ok(t) => t,
            Err(e) => {
                f.bad(&format!("symbol_table #{section}: {e}"));
                continue;
            }
        };
        let tname = section_name(elf, f, section);
        f.eq(C, "table name", tname.as_str(), block.name.as_str());
        f.eq(C, "entry count", t.len(), block.declared);
        f.eq(C, "listed entries", t.len(), block.lines.len() as u64);
        let dynamic = versioned && t.header().sh_type == SHT_DYNSYM;
        for (n, line) in (0u64..).zip(&block.lines) {
            let (Some((i, r)), Some(s)) = (symbol_line(line), t.get(n)) else {
                f.bad(&format!("unparsed or missing symbol {line:?}"));
                continue;
            };
            let at = format!("{tname}[{n}]");
            f.eq(C, &format!("{at} index"), n, i);
            f.eq(C, &format!("{at} value"), Some(s.value), hex(r.value));
            f.eq(C, &format!("{at} size"), Some(s.size), num(r.size));
            let ty = [
                "NOTYPE", "OBJECT", "FUNC", "SECTION", "FILE", "COMMON", "TLS",
            ]
            .iter()
            .position(|x| *x == r.ty);
            match ty {
                Some(k) => f.eq(C, &format!("{at} type"), usize::from(s.sym_type()), k),
                None => match r.ty.split_once(">: ") {
                    Some((_, k)) => f.eq(
                        C,
                        &format!("{at} type"),
                        Some(u64::from(s.sym_type())),
                        k.parse().ok(),
                    ),
                    None => f.named("st_type", &r.ty, u64::from(s.sym_type())),
                },
            }
            match ["LOCAL", "GLOBAL", "WEAK"]
                .iter()
                .position(|x| *x == r.bind)
            {
                Some(k) => f.eq(C, &format!("{at} bind"), usize::from(s.bind()), k),
                None => match r.bind.split_once(">: ") {
                    Some((_, k)) => f.eq(
                        C,
                        &format!("{at} bind"),
                        Some(u64::from(s.bind())),
                        k.parse().ok(),
                    ),
                    None => f.named("st_bind", &r.bind, u64::from(s.bind())),
                },
            }
            f.eq(C, &format!("{at} visibility"), s.visibility_name(), r.vis);
            if r.other {
                f.norm("N11 st_other bits");
            }
            f.eq(C, &format!("{at} other bits"), s.other & !3 != 0, r.other);
            match t.section_of(n, &s) {
                Ok(kind) => {
                    let ours = match kind {
                        ShndxKind::Undef => Some("UND".to_owned()),
                        ShndxKind::Abs => Some("ABS".to_owned()),
                        ShndxKind::Common => Some("COM".to_owned()),
                        ShndxKind::Index(x) => Some(x.to_string()),
                        _ => None,
                    };
                    match ours {
                        Some(o) => f.eq(C, &format!("{at} shndx"), o, r.ndx.clone()),
                        None => f.named("st_shndx", &r.ndx, u64::from(s.shndx)),
                    }
                }
                Err(e) => f.bad(&format!("{at} section_of: {e}")),
            }
            let name = symbol_name(f, elf, &t, n);
            compare_name(f, C, &format!("{at} name"), &name, r.name, dynamic);
        }
    }
}

/// `r_info` as `readelf` shows it for little-endian ELF64 MIPS (D1): the symbol word moves to the high half and the
/// four type bytes are reversed into the low half.
fn mips64el_info(raw: u64) -> u64 {
    let low = raw & 0xffff_ffff;
    let high = u32::try_from(raw >> 32).unwrap_or(0);
    (low << 32) | u64::from(high.swap_bytes())
}

#[allow(clippy::too_many_lines, clippy::many_single_char_names)]
fn relocations(f: &mut File<'_>, elf: &Elf<'_>, l: &Listing, versioned: bool) {
    const C: &str = "relocation";
    let Ok(shs) = elf.section_headers() else {
        return;
    };
    let mips64el = f.machine == EM_MIPS
        && elf.header.ident.class == Class::Elf64
        && elf.header.ident.data == Data::Lsb;
    let ours: Vec<_> = (0u64..)
        .zip(shs.iter())
        .filter(|(_, s)| (s.sh_type == SHT_REL || s.sh_type == SHT_RELA) && s.size != 0)
        .collect();
    let theirs: Vec<&Block> = l.relocs.iter().filter(|b| b.declared != 0).collect();
    f.eq(C, "section count", ours.len(), theirs.len());
    for (&(section, sh), block) in ours.iter().zip(theirs) {
        let sname = section_name(elf, f, section);
        f.eq(C, "section name", sname.as_str(), block.name.as_str());
        f.eq(C, "section offset", sh.offset, block.offset);
        let rs = match elf.relocations(&sh) {
            Ok(Some(rs)) => rs,
            other => {
                f.bad(&format!("relocations {sname}: {other:?}"));
                continue;
            }
        };
        f.eq(C, "entry count", rs.len() as u64, block.declared);
        f.eq(C, "listed entries", rs.len(), block.lines.len());
        let table = rs
            .symbol_table
            .and_then(|i| elf.symbol_table(u64::from(i)).ok());
        let dynamic = versioned
            && table
                .as_ref()
                .is_some_and(|t| t.header().sh_type == SHT_DYNSYM);
        for (n, (rel, line)) in rs.iter().zip(&block.lines).enumerate() {
            let at = format!("{sname}[{n}]");
            let mut s = line.as_str();
            let offset = token(&mut s);
            let info = token(&mut s);
            if token(&mut s) == "unrecognized:" {
                token(&mut s);
            }
            let rest = s.trim();
            f.eq(C, &format!("{at} offset"), Some(rel.offset), hex(offset));
            let shown_info = hex(info);
            let symbol = if mips64el {
                let re = mips64el_info(rel.info);
                f.eq(C, &format!("{at} info (D1)"), Some(re), shown_info);
                if f.t.expected.is_empty() {
                    f.t.expected.push(format!(
                        "D1 {} {at}: r_info raw {:#x}, crate symbol {:#x} type {:#x}; readelf info {info}",
                        f.path, rel.info, rel.symbol, rel.r_type
                    ));
                }
                let theirs = u32::try_from(re >> 32).unwrap_or(0);
                if theirs != rel.symbol {
                    f.skip(
                        "D1 entries where the crate's symbol index is not readelf's",
                        1,
                    );
                }
                theirs
            } else {
                f.eq(C, &format!("{at} info"), Some(rel.info), shown_info);
                let wide = elf.header.ident.class == Class::Elf64;
                let from = shown_info.map(|v| if wide { v >> 32 } else { v >> 8 });
                f.eq(
                    C,
                    &format!("{at} symbol"),
                    Some(u64::from(rel.symbol)),
                    from,
                );
                let ty = shown_info.map(|v| v & if wide { 0xffff_ffff } else { 0xff });
                f.eq(C, &format!("{at} type"), Some(u64::from(rel.r_type)), ty);
                rel.symbol
            };
            let signed = |s: &str| -> Option<i64> {
                let (neg, digits) = s.strip_prefix('-').map_or((false, s), |d| (true, d));
                let v = u64::from_str_radix(digits, 16).ok()?;
                let v = i64::from_ne_bytes(v.to_ne_bytes());
                Some(if neg { v.wrapping_neg() } else { v })
            };
            if symbol == 0 {
                match rel.addend {
                    Some(a) => f.eq(C, &format!("{at} addend"), Some(a), signed(rest)),
                    None => f.eq(C, &format!("{at} no symbol"), "", rest),
                }
                continue;
            }
            let Some(t) = &table else {
                f.bad(&format!("{at}: no symbol table for symbol {symbol}"));
                continue;
            };
            let Some(sym) = t.get(u64::from(symbol)) else {
                f.bad(&format!("{at}: symbol {symbol} out of range: {line:?}"));
                continue;
            };
            let (value, mut tail) = rest.split_once(' ').unwrap_or((rest, ""));
            tail = tail.trim_start();
            if let Some(a) = rel.addend {
                let split = tail
                    .rsplit_once(" + ")
                    .map(|(n, a)| (n, signed(a)))
                    .or_else(|| {
                        tail.rsplit_once(" - ")
                            .map(|(n, a)| (n, signed(a).map(i64::wrapping_neg)))
                    });
                if let Some((name, theirs)) = split {
                    f.eq(C, &format!("{at} addend"), Some(a), theirs);
                    tail = name;
                } else {
                    f.bad(&format!("{at}: no addend in {line:?}"));
                }
            }
            let name = symbol_name(f, elf, t, u64::from(symbol));
            if value.ends_with("()") {
                // N7: the value column holds the function's name.
                f.norm("N7 ifunc value column");
                f.eq(C, &format!("{at} ifunc type"), sym.sym_type(), 10);
            } else {
                f.eq(
                    C,
                    &format!("{at} symbol value"),
                    Some(sym.value),
                    hex(value),
                );
            }
            compare_name(f, C, &format!("{at} symbol name"), &name, tail, dynamic);
        }
    }
    f.skip("RELR sections (the crate does not read them)", l.relr);
}

fn flag_names(f: &mut File<'_>, cat: &'static str, names: &[&str], value: u64) {
    let bits: Vec<u64> = (0..64)
        .map(|b| 1u64 << b)
        .filter(|b| value & b != 0)
        .collect();
    if value == 0 && names == ["None"] {
        *f.t.values.entry(cat).or_default() += 1;
    } else if names.len() == bits.len() {
        for (name, bit) in names.iter().zip(bits) {
            f.named(cat, name, bit);
        }
    } else {
        f.bad(&format!("{cat}: value {value:#x}, readelf names {names:?}"));
    }
}

#[allow(clippy::too_many_lines)]
#[allow(clippy::many_single_char_names)]
fn dynamic(f: &mut File<'_>, elf: &Elf<'_>, l: &Listing) {
    const C: &str = "dynamic entry";
    let d = match elf.dynamic() {
        Ok(d) => d,
        Err(e) => {
            f.bad(&format!("dynamic: {e}"));
            return;
        }
    };
    let (Some(d), Some(block)) = (d, &l.dynamic) else {
        f.eq(C, "presence", d.is_some(), l.dynamic.is_some());
        return;
    };
    let mut entries: Vec<(i64, u64)> = d.iter().map(|e| (e.tag, e.value)).collect();
    if d.end() == DynamicEnd::Null {
        f.norm("N4 DT_NULL");
        entries.push((DT_NULL, u64::MAX));
    }
    f.eq(C, "count", entries.len() as u64, block.declared);
    f.eq(C, "listed entries", entries.len(), block.lines.len());
    let mask = match elf.header.ident.class {
        Class::Elf32 => u64::from(u32::MAX),
        Class::Elf64 => u64::MAX,
    };
    let (mut needed, mut soname) = (Vec::new(), None);
    for (n, (&(tag, value), line)) in entries.iter().zip(&block.lines).enumerate() {
        let mut s = line.as_str();
        let their_tag = token(&mut s);
        let rest = s.trim_start();
        let Some((tname, text)) = rest.split_once(')') else {
            f.bad(&format!("unparsed dynamic line {line:?}"));
            continue;
        };
        let (tname, text) = (tname.trim_start_matches('('), text.trim());
        let bits = u64::from_ne_bytes(tag.to_ne_bytes()) & mask;
        f.eq(C, &format!("[{n}] tag"), Some(bits), hex(their_tag));
        if tag == DT_NULL {
            continue;
        }
        let at = format!("[{n}] {tname} value");
        if [DT_NEEDED, DT_SONAME, DT_RPATH, DT_RUNPATH].contains(&tag) {
            let theirs = text
                .split_once('[')
                .and_then(|(_, r)| r.strip_suffix(']'))
                .unwrap_or("");
            match elf.dynamic_string(&d, value) {
                Ok(s) => f.eq(C, &at, shown(s).0.as_str(), theirs),
                Err(e) => f.bad(&format!("{at}: {e}")),
            }
            f.norm("N8 dynamic value by tag");
            if tag == DT_NEEDED {
                needed.push(theirs.to_owned());
            } else if tag == DT_SONAME {
                soname = Some(theirs.to_owned());
            }
            continue;
        }
        f.norm("N8 dynamic value by tag");
        if tag == DT_PLTREL && (text == "REL" || text == "RELA") {
            let want = if text == "REL" { DT_REL } else { DT_RELA };
            f.eq(C, &at, Some(value), u64::try_from(want).ok());
        } else if let Some(h) = text.strip_prefix("0x") {
            f.eq(C, &at, Some(value), hex(h));
        } else if let Some(b) = text.strip_suffix(" (bytes)") {
            f.eq(C, &at, Some(value), num(b));
        } else if let Some(v) = num(text) {
            f.eq(C, &at, value, v);
        } else if tname == "BIND_NOW" && text.is_empty() {
            f.norm("N13 DT_BIND_NOW without value");
        } else if tname == "FLAGS" {
            let theirs = text.split_whitespace().try_fold(0, |acc, name| {
                [
                    ("ORIGIN", DF_ORIGIN),
                    ("SYMBOLIC", DF_SYMBOLIC),
                    ("TEXTREL", DF_TEXTREL),
                    ("BIND_NOW", DF_BIND_NOW),
                    ("STATIC_TLS", DF_STATIC_TLS),
                ]
                .iter()
                .find(|(s, _)| *s == name)
                .map(|(_, bit)| acc | bit)
            });
            f.eq(C, &at, Some(value), theirs);
        } else if let Some(names) = text.strip_prefix("Flags:") {
            let names: Vec<&str> = names.split_whitespace().collect();
            flag_names(f, "dynamic flag name", &names, value);
        } else {
            f.bad(&format!(
                "{at}: unhandled presentation {text:?} of {value:#x}"
            ));
        }
    }
    let ours: Vec<String> = elf
        .needed(&d)
        .map(|r| r.map_or_else(|e| e.to_string(), |s| shown(s).0))
        .collect();
    f.eq("NEEDED/SONAME", "needed", ours, needed);
    let ours = elf
        .soname(&d)
        .map(|r| r.map_or_else(|e| e.to_string(), |s| shown(s).0));
    if ours.is_some() || soname.is_some() {
        f.eq("NEEDED/SONAME", "soname", ours, soname);
    }
}

#[allow(clippy::too_many_lines)]
fn notes(f: &mut File<'_>, elf: &Elf<'_>, l: &Listing) {
    const C: &str = "note";
    let Ok(shs) = elf.section_headers() else {
        return;
    };
    let ours: Vec<_> = (0u64..)
        .zip(shs.iter())
        .filter(|(_, s)| s.sh_type == SHT_NOTE)
        .collect();
    let empty = ours.iter().filter(|(_, s)| s.size == 0).count();
    for _ in 0..empty {
        f.norm("N12 empty note section");
    }
    let ours: Vec<_> = ours.into_iter().filter(|(_, s)| s.size != 0).collect();
    f.eq(C, "section count", ours.len(), l.notes.len());
    for (&(section, sh), block) in ours.iter().zip(&l.notes) {
        let sname = section_name(elf, f, section);
        f.eq(C, "section name", sname.as_str(), block.name.as_str());
        let Ok(Some(walk)) = elf.section_notes(&sh) else {
            f.bad(&format!("section_notes {sname} failed"));
            continue;
        };
        // A note line: two spaces, owner, data size, a tab, the type and perhaps details.
        let lines: Vec<&String> = block
            .lines
            .iter()
            .filter(|l| l.starts_with("  ") && !l.starts_with("   ") && l.contains('\t'))
            .collect();
        let mine: Vec<_> = walk.collect();
        f.eq(C, "count", mine.len(), lines.len());
        for (note, line) in mine.into_iter().zip(lines) {
            let note = match note {
                Ok(n) => n,
                Err(e) => {
                    f.bad(&format!("note in {sname}: {e}"));
                    continue;
                }
            };
            let mut parts = line[2..].splitn(3, '\t');
            let head = parts.next().unwrap_or("").trim_end();
            let ty = parts.next().unwrap_or("").trim();
            let detail = parts.next().unwrap_or("").trim();
            let Some((owner, size)) = head.rsplit_once(' ') else {
                f.bad(&format!("unparsed note line {line:?}"));
                continue;
            };
            let cstr = note.name.split(|&b| b == 0).next().unwrap_or(b"");
            if cstr.len() != note.name.len() {
                f.norm("N3 owner up to NUL");
            }
            let mine = if cstr.is_empty() {
                f.norm("N3 empty owner");
                "(NONE)".to_owned()
            } else {
                shown(cstr).0
            };
            let owner = owner.trim_end();
            if mine.starts_with("GA") && mine != owner {
                f.norm("N14 build attribute owner");
                f.eq(C, "owner prefix", mine.get(..3), owner.get(..3));
            } else {
                f.eq(C, "owner", mine.as_str(), owner);
            }
            f.eq(C, "descsz", Some(note.desc.len() as u64), hex(size));
            match ty.strip_prefix("Unknown note type: (") {
                Some(n) => f.eq(
                    C,
                    "type",
                    Some(u64::from(note.note_type)),
                    n.strip_suffix(')').and_then(hex),
                ),
                None => f.named(
                    "note type",
                    &format!("{mine}/{ty}"),
                    u64::from(note.note_type),
                ),
            }
            if let Some(id) = detail.strip_prefix("Build ID: ") {
                let mine = note.desc.iter().fold(String::new(), |mut s, b| {
                    let _ = write!(s, "{b:02x}");
                    s
                });
                f.eq("note descriptor bytes", "build id", mine.as_str(), id);
            } else if let Some(data) = detail.strip_prefix("description data:") {
                let theirs: Vec<u8> = data
                    .split_whitespace()
                    .filter_map(|b| u8::from_str_radix(b, 16).ok())
                    .collect();
                f.eq("note descriptor bytes", "data", note.desc.to_vec(), theirs);
            } else if !detail.is_empty() {
                f.skip("note descriptors decoded by readelf (length only)", 1);
            }
        }
    }
}

fn compare(path: &str, bytes: &[u8], listing: &str) -> Tally {
    let mut f = File {
        path,
        machine: 0,
        t: Tally::default(),
    };
    let elf = match Elf::parse(bytes) {
        Ok(e) => e,
        Err(e) => {
            f.bad(&format!("Elf::parse: {e}"));
            return f.t;
        }
    };
    f.machine = elf.header.machine;
    let l = parse_listing(listing);
    let versioned = l
        .sections
        .iter()
        .any(|s| s.fields.trim_start().starts_with("VERSYM"));
    let class = match elf.header.ident.class {
        Class::Elf32 => "ELF32",
        Class::Elf64 => "ELF64",
    };
    let order = match elf.header.ident.data {
        Data::Lsb => "LSB",
        Data::Msb => "MSB",
    };
    let group = if elf.header.e_type == 1 {
        "relocatable"
    } else {
        "linked"
    };
    f.t.classes
        .insert(format!("{group} {class} {order} machine {}", f.machine), 1);
    header(&mut f, &elf, &l);
    segments(&mut f, &elf, &l);
    sections(&mut f, &elf, &l);
    symbols(&mut f, &elf, &l, versioned);
    relocations(&mut f, &elf, &l, versioned);
    dynamic(&mut f, &elf, &l);
    notes(&mut f, &elf, &l);
    f.t
}

// ---------------------------------------------------------------- running readelf

/// `\\wsl$\distro\a\b` as (`distro`, `/a/b`).
fn split_share(dir: &str) -> Option<(String, String)> {
    let d = dir.replace('\\', "/");
    let rest = d
        .strip_prefix("//wsl$/")
        .or_else(|| d.strip_prefix("//wsl.localhost/"))?;
    let (distro, path) = rest.split_once('/').unwrap_or((rest, ""));
    Some((
        distro.to_owned(),
        format!("/{}", path.trim_end_matches('/')),
    ))
}

fn wsl(distro: &str, args: &[&str]) -> String {
    let out = Command::new("wsl")
        .args(["-d", distro, "--exec", "env", "LC_ALL=C.UTF-8"])
        .args(args)
        .output()
        .expect("run wsl");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// `count` items spread evenly over `all`.
fn spread(all: &[String], count: usize) -> impl Iterator<Item = &String> {
    let n = count.min(all.len());
    (0..n).map(move |i| &all[i * all.len() / n])
}

/// The files to compare: every one on disk that is not an x86-64 (or machine-less) ELF64 little-endian file, and
/// `count` each of the linked and relocatable rest. `readelf -h` is used to classify only.
fn sample(distro: &str, root: &str, count: usize) -> Vec<String> {
    // `wsl/drivers` is the Windows driver store, not part of the distribution.
    let script = "find \"$1\" -path '*/wsl/drivers' -prune -o -type f -readable -print0 2>/dev/null | xargs -0 -n500 readelf -h 2>/dev/null";
    let text = wsl(distro, &["sh", "-c", script, "sh", root]);
    let (mut path, mut class, mut data, mut ty) = ("", "", "", "");
    let (mut linked, mut rel, mut other) = (Vec::new(), Vec::new(), BTreeSet::new());
    for line in text.lines() {
        if let Some(p) = line.strip_prefix("File: ") {
            path = p;
            continue;
        }
        let Some((k, v)) = line.trim().split_once(':') else {
            continue;
        };
        let v = v.trim();
        match k {
            "Class" => class = v,
            "Data" => data = v,
            "Type" => ty = v.split(' ').next().unwrap_or(""),
            // An archive member, `lib.a(x.o)`, is not a file.
            "Machine"
                if !(path.ends_with(')') && (path.contains(".a(") || path.contains(".rlib("))) =>
            {
                let common = class == "ELF64"
                    && data.ends_with("little endian")
                    && (v.contains("X86-64") || v == "None");
                if !common {
                    other.insert(path.to_owned());
                }
                match ty {
                    "REL" => rel.push(path.to_owned()),
                    "DYN" | "EXEC" => linked.push(path.to_owned()),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    linked.sort();
    rel.sort();
    let mut out = other;
    // Always: the C library has indirect functions, unique and thread-local symbols and relative relocations.
    out.extend(linked.iter().filter(|p| p.ends_with("/libc.so.6")).cloned());
    out.extend(spread(&linked, count).cloned());
    out.extend(spread(&rel, count).cloned());
    out.into_iter().collect()
}

fn read_chunked(path: &str) -> std::io::Result<Vec<u8>> {
    let mut f = fs::File::open(path)?;
    let mut out = Vec::new();
    let mut buf = vec![0u8; 8 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&buf[..n]);
    }
}

#[test]
fn field_values_agree_with_readelf() {
    let Some(dir) = std::env::var_os("ELFOBJKIT_REAL_DIR").map(PathBuf::from) else {
        eprintln!(
            "SKIPPED: ELFOBJKIT_REAL_DIR is not set; the field comparison with readelf did not run"
        );
        return;
    };
    let dir = dir.display().to_string();
    let Some((distro, root)) = split_share(&dir) else {
        eprintln!("SKIPPED: ELFOBJKIT_REAL_DIR ({dir}) is not a WSL share; readelf was not run");
        return;
    };
    let count = std::env::var("ELFOBJKIT_READELF_SAMPLE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let files = sample(&distro, &root, count);
    assert!(!files.is_empty(), "no ELF file under {dir}");
    let next = AtomicUsize::new(0);
    let total = Mutex::new((Tally::default(), 0usize, Vec::new()));
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                while let Some(path) = files.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let unc = format!("\\\\wsl$\\{distro}{}", path.replace('/', "\\"));
                    let bytes = match read_chunked(&unc) {
                        Ok(b) => b,
                        Err(e) => {
                            total.lock().unwrap().2.push(format!("{path}: {e}"));
                            continue;
                        }
                    };
                    let listing = wsl(
                        &distro,
                        &[
                            "readelf", "-W", "-h", "-l", "-t", "-s", "-r", "-d", "-n", "--", path,
                        ],
                    );
                    let t = compare(path, &bytes, &listing);
                    let mut g = total.lock().unwrap();
                    g.0.merge(t);
                    g.1 += 1;
                }
            });
        }
    });
    let (mut t, compared, unreadable) = total.into_inner().unwrap();
    for ((cat, machine, name), raws) in &t.names {
        if raws.len() > 1 {
            t.mismatches.push(format!(
                "{cat} {name:?} (machine {machine}) stands for several raw values: {raws:x?}"
            ));
        }
    }
    eprintln!("files compared: {compared}; unreadable: {unreadable:?}");
    for (k, n) in &t.classes {
        eprintln!("  {n:>5}  {k}");
    }
    eprintln!("values compared: {}", t.values.values().sum::<u64>());
    for (k, n) in &t.values {
        eprintln!("  {n:>9}  {k}");
    }
    eprintln!("normalised: {:#?}", t.normalised);
    eprintln!("not compared: {:#?}", t.skipped);
    for ((cat, machine, name), raws) in &t.names {
        let raws: Vec<String> = raws.keys().map(|r| format!("{r:#x}")).collect();
        eprintln!("N9 {cat} [{machine}] {name:?} = {}", raws.join(","));
    }
    t.expected.sort();
    for e in &t.expected {
        eprintln!("{e}");
    }
    t.mismatches.sort();
    assert!(
        t.mismatches.is_empty(),
        "{} disagreements:\n{}",
        t.mismatches.len(),
        t.mismatches
            .iter()
            .take(80)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    let n = |group: &str| {
        t.classes
            .iter()
            .filter(|(k, _)| k.starts_with(group))
            .map(|(_, n)| *n)
            .sum::<u64>()
    };
    if count >= 200 {
        assert!(n("linked") >= 200, "only {} linked files", n("linked"));
        assert!(n("relocatable") >= 200, "only {} objects", n("relocatable"));
    }
}

/// The comparison's own parts can fail: a changed value and a suffix that is not a version are reported (no real file).
#[test]
fn comparison_reports_differences() {
    assert!(is_version_suffix("@GLIBC_2.34 (5)"));
    assert!(is_version_suffix("@@V1"));
    assert!(!is_version_suffix(""));
    assert!(!is_version_suffix("x@V1"));
    assert!(!is_version_suffix("@V1 junk"));
    let mut f = File {
        path: "x",
        machine: 0,
        t: Tally::default(),
    };
    compare_name(&mut f, "symbol", "n", "puts", "puts@GLIBC_2.2.5", false);
    compare_name(&mut f, "symbol", "n", "put", "puts@GLIBC_2.2.5", true);
    assert_eq!(f.t.mismatches.len(), 2);
    compare_name(&mut f, "symbol", "n", "puts", "puts@GLIBC_2.2.5", true);
    assert_eq!(f.t.mismatches.len(), 2);
    let (i, s) = symbol_line(
        "     7: 0000000000001130    12 <OS specific>: 11 GLOBAL DEFAULT [<other>: 8]   13 a b",
    )
    .unwrap();
    assert_eq!(
        (
            i,
            s.ty.as_str(),
            s.bind.as_str(),
            s.other,
            s.ndx.as_str(),
            s.name
        ),
        (7, "<OS specific>: 11", "GLOBAL", true, "13", "a b")
    );
}
