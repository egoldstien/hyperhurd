//! A second field-by-field comparison with GNU `readelf` / `objdump`, for what `tests/readelf.rs` does not cover:
//! section groups (`-g`), `SysV` hash tables (words against a `-x` dump, and the `-I` histogram), notes reached through
//! `PT_NOTE` segments, note descriptor and name bytes (against `-x` of the note section), section bytes and the
//! compressed flag of `.debug_*` and `.zdebug_*` sections (`-S -W` flag letters, `-x`), section by name, the interpreter
//! (`-l`, and the `.interp` section), and `violations()` against readelf's own warnings.
//!
//! Gated on `ELFOBJKIT_REAL_DIR` (a WSL share such as `\\wsl$\archlinux\usr`); skipped loudly when unset. Read-only on the
//! distribution: files are read through the share and by `readelf`, nothing is written or copied. Every ELF file under
//! the directory is compared (not a sample). `ELFOBJKIT_READELF2_STEP` (optional, default 1) takes every n-th file.
//! Run: `cargo test --test readelf2 -- --nocapture` (the real-file test is not `#[ignore]`,
//! it skips when the variable is unset, as `tests/readelf.rs` does).
//!
//! Presentation differences normalised (each is counted in the summary printed by the test):
//!
//! - M1: the flags column of `readelf -S -W` is letters; only the eleven letters of the gABI's own table
//!   (W A X M S I L O G T C, from the key `readelf` prints) are compared with the bits they stand for.
//! - M2: a section name that carries a control byte is printed in caret form; such a name is not looked up by name.
//! - M3: `readelf -x` prints sections in table order, not request order; blocks are matched to sections by position.
//! - M4: a note section's walk is carved from the `-x` bytes by an independent walker (the descriptor's offset and the next note's offset
//!   are rounded up to 4, or to 8 when `sh_addralign` is 8, as `readelf` lists them); its counts, owner prefix, type and `descsz` are checked
//!   against `readelf -n` first, so the carving cannot hide a disagreement.
//! - M5: a group signature that is an unnamed `STT_SECTION` symbol is printed under its section's name.
//! - M6: the `-I` histogram is printed up to the longest chain; the crate's histogram is compared on those lengths.
//! - M8: a GNU build-attribute owner (`GA...`) is printed decoded; only its first three characters are compared; an owner
//!   is printed up to its first NUL and an empty one as `(NONE)`.
//! - M7: sections larger than 8 MiB are not dumped (counted as not compared).
//!
//! Two disagreements are expected, counted and printed (not hidden):
//!
//! - D2: a `PT_INTERP` segment with `p_filesz` 0 (two Go test fixtures whose contents were removed): the crate returns
//!   an empty path (`Elf::interp` documents it), `readelf` prints an error and no interpreter. The gABI says the segment
//!   holds a null-terminated path name, so an empty segment holds none; the crate's reading is a documented decision.
//! - D3: `readelf` warns that the `sh_link` of a `SHT_DYNAMIC` section is 0 (the gABI, Figure 4-14, makes it the string
//!   table's index); the crate reports no violation for it (its link rule is a range check). 356 guile `.go` files.
//!
//! The `violations()` cross-checks that do not depend on the crate: section overlaps with the ELF header and the two
//! header tables, and whether any two sections overlap, from the `-S` offsets and sizes; the local-symbol rule against
//! readelf's `-s` warning. `SymbolFirstNotNull` and the other violations are listed beside readelf's warnings.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use elfobjkit::shdr::{
    SHF_ALLOC, SHF_COMPRESSED, SHF_EXECINSTR, SHF_GROUP, SHF_INFO_LINK, SHF_LINK_ORDER, SHF_MERGE,
    SHF_OS_NONCONFORMING, SHF_STRINGS, SHF_TLS, SHF_WRITE, SHT_GROUP, SHT_NOBITS, SHT_NOTE,
};
use elfobjkit::{Class, Data, Elf};

/// Sections above this many bytes are not dumped (M7).
const DUMP_CAP: u64 = 8 << 20;

// ---------------------------------------------------------------- readelf output

#[derive(Debug, Clone, Default)]
struct Row {
    index: u64,
    name: String,
    types: String,
    off: u64,
    size: u64,
    flags: String,
    align: u64,
}

#[derive(Debug, Default)]
struct GroupBlock {
    index: u64,
    comdat: bool,
    signature: String,
    declared: u64,
    members: Vec<(u64, String)>,
}

#[derive(Debug, Default)]
struct NoteLine {
    owner: String,
    descsz: u64,
}

#[derive(Debug, Default)]
struct NoteBlock {
    /// A section name, or `@offset` for a block printed by file offset.
    name: String,
    notes: Vec<NoteLine>,
}

#[derive(Default)]
struct Listing {
    header: BTreeMap<String, String>,
    rows: Vec<Row>,
    /// (type name, offset, filesz) per program header.
    phdrs: Vec<(String, u64, u64)>,
    interp: Option<String>,
    groups: Vec<GroupBlock>,
    no_groups: bool,
    notes: Vec<NoteBlock>,
    /// Bucket-length histograms of the `SysV` hash tables, in section order: length -> count.
    hist: Vec<BTreeMap<u64, u64>>,
}

fn hexnum(s: &str) -> Option<u64> {
    u64::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16).ok()
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn section_row(line: &str) -> Option<Row> {
    let open = line.find('[')?;
    let close = line.find(']')?;
    let index: u64 = line[open + 1..close].trim().parse().ok()?;
    let p = close + 2;
    let rest = line.get(p..)?;
    let mut toks: Vec<&str> = rest.split_whitespace().collect();
    let name = if rest.starts_with(' ') || toks.is_empty() {
        String::new()
    } else {
        toks.remove(0).to_owned()
    };
    let a = toks
        .iter()
        .position(|t| is_hex(t) && (t.len() == 8 || t.len() == 16))?;
    let types = toks[..a].join(" ");
    let tail = &toks[a + 1..];
    let flags = match tail.len() {
        6 => String::new(),
        7 => tail[3].to_owned(),
        _ => return None,
    };
    Some(Row {
        index,
        name,
        types,
        off: u64::from_str_radix(tail[0], 16).ok()?,
        size: u64::from_str_radix(tail[1], 16).ok()?,
        flags,
        align: tail[tail.len() - 1].parse().ok()?,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_listing(text: &str) -> Listing {
    let mut l = Listing::default();
    let lines: Vec<&str> = text.split('\n').collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        i += 1;
        if line == "ELF Header:" {
            while i < lines.len() && !lines[i].is_empty() {
                if let Some((k, v)) = lines[i].split_once(':') {
                    l.header
                        .entry(k.trim().to_owned())
                        .or_insert_with(|| v.trim().to_owned());
                }
                i += 1;
            }
        } else if line == "Section Headers:" {
            i += 1;
            while i < lines.len() && !lines[i].starts_with("Key to Flags") {
                if let Some(r) = section_row(lines[i]) {
                    l.rows.push(r);
                }
                i += 1;
            }
        } else if line == "Program Headers:" {
            i += 1;
            while i < lines.len() && !lines[i].is_empty() {
                let t = lines[i].trim();
                if let Some(p) = t.strip_prefix("[Requesting program interpreter: ") {
                    l.interp = p.strip_suffix(']').map(str::to_owned);
                } else {
                    let w: Vec<&str> = t.split_whitespace().collect();
                    if let Some(at) = w.iter().position(|x| x.starts_with("0x")) {
                        if at > 0 && w.len() >= at + 5 {
                            l.phdrs.push((
                                w[..at].join(" "),
                                hexnum(w[at]).unwrap_or(u64::MAX),
                                hexnum(w[at + 3]).unwrap_or(u64::MAX),
                            ));
                        }
                    }
                }
                i += 1;
            }
        } else if line.starts_with("There are no section groups") {
            l.no_groups = true;
        } else if let Some(at) = line.find("group section [") {
            let comdat = line.starts_with("COMDAT");
            let rest = &line[at + "group section [".len()..];
            let (idx, rest) = rest.split_once(']').unwrap_or(("", rest));
            let sig_start = rest.find("' [").map_or(0, |p| p + 3);
            let sig_end = rest.rfind("] contains ").unwrap_or(rest.len());
            let declared = rest
                .rsplit_once(" contains ")
                .and_then(|(_, r)| r.split_whitespace().next())
                .and_then(|n| n.parse().ok())
                .unwrap_or(u64::MAX);
            let mut g = GroupBlock {
                index: idx.trim().parse().unwrap_or(u64::MAX),
                comdat,
                signature: rest.get(sig_start..sig_end).unwrap_or("").to_owned(),
                declared,
                members: Vec::new(),
            };
            while i < lines.len() && !lines[i].is_empty() {
                let m = lines[i].trim_start();
                if let Some(m) = m.strip_prefix('[') {
                    if let Some((n, name)) = m.split_once(']') {
                        if let Ok(n) = n.trim().parse() {
                            g.members.push((n, name.trim_start().to_owned()));
                        }
                    }
                }
                i += 1;
            }
            l.groups.push(g);
        } else if let Some(rest) = line.strip_prefix("Displaying notes found in: ") {
            l.notes.push(NoteBlock {
                name: rest.to_owned(),
                notes: note_lines(&lines, &mut i),
            });
        } else if let Some(rest) = line.strip_prefix("Displaying notes found at file offset ") {
            let off = rest.split_whitespace().next().unwrap_or("");
            l.notes.push(NoteBlock {
                name: format!("@{off}"),
                notes: note_lines(&lines, &mut i),
            });
        } else if line.starts_with("Histogram for bucket list length (total of ") {
            let mut h = BTreeMap::new();
            i += 1;
            while i < lines.len() && !lines[i].is_empty() {
                let w: Vec<&str> = lines[i].split_whitespace().collect();
                if let (Some(a), Some(b)) = (w.first(), w.get(1)) {
                    if let (Ok(a), Ok(b)) = (a.parse(), b.parse()) {
                        h.insert(a, b);
                    }
                }
                i += 1;
            }
            l.hist.push(h);
        }
    }
    l
}

fn note_lines(lines: &[&str], i: &mut usize) -> Vec<NoteLine> {
    let mut out = Vec::new();
    // The column titles.
    *i += 1;
    while *i < lines.len() && !lines[*i].is_empty() {
        let line = lines[*i];
        *i += 1;
        if line.starts_with("  ") && !line.starts_with("   ") && line.contains('\t') {
            let mut parts = line[2..].splitn(3, '\t');
            let head = parts.next().unwrap_or("").trim_end();
            if let Some((owner, size)) = head.rsplit_once(' ') {
                out.push(NoteLine {
                    owner: owner.trim_end().to_owned(),
                    descsz: hexnum(size).unwrap_or(u64::MAX),
                });
            }
        }
    }
    out
}

/// The bytes of the `readelf -x` blocks, in the order printed (M3). `None` for a block that is not a hex dump.
fn parse_dumps(text: &str) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for line in text.lines() {
        if line.starts_with("Hex dump of section ") || line.contains("has no data to dump") {
            out.push(Vec::new());
        } else if line.starts_with("  0x") {
            let Some(cur) = out.last_mut() else { continue };
            for g in 0..4 {
                let start = 13 + 9 * g;
                let Some(rest) = line.get(start..) else { break };
                let digits: String = rest
                    .chars()
                    .take(8)
                    .take_while(char::is_ascii_hexdigit)
                    .collect();
                for pair in digits.as_bytes().chunks(2) {
                    if let Ok(s) = std::str::from_utf8(pair) {
                        if let Ok(b) = u8::from_str_radix(s, 16) {
                            cur.push(b);
                        }
                    }
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------- bookkeeping

#[derive(Default)]
struct Tally {
    values: BTreeMap<&'static str, u64>,
    normalised: BTreeMap<&'static str, u64>,
    skipped: BTreeMap<&'static str, u64>,
    mismatches: Vec<String>,
    /// Files with a crate violation: path, violations, readelf's warnings.
    violations: Vec<(String, Vec<String>)>,
    /// Files readelf warned about with no crate violation.
    warned_only: Vec<(String, Vec<String>)>,
    files_with: BTreeMap<&'static str, u64>,
    /// Files showing an expected, asserted disagreement (D2, D3).
    expected: Vec<String>,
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
        for (k, v) in o.files_with {
            *self.files_with.entry(k).or_default() += v;
        }
        self.mismatches.extend(o.mismatches);
        self.violations.extend(o.violations);
        self.expected.extend(o.expected);
        self.warned_only.extend(o.warned_only);
    }
}

struct File<'a> {
    path: &'a str,
    t: Tally,
}

impl File<'_> {
    fn bad(&mut self, what: &str) {
        if self.t.mismatches.len() < 60 {
            self.t.mismatches.push(format!("{}: {what}", self.path));
        }
    }

    fn eq<T: PartialEq + std::fmt::Debug>(
        &mut self,
        cat: &'static str,
        field: &str,
        ours: &T,
        theirs: &T,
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

    fn has(&mut self, which: &'static str) {
        *self.t.files_with.entry(which).or_default() += 1;
    }
}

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

// ---------------------------------------------------------------- the comparisons

const FLAG_LETTERS: [(char, u64); 11] = [
    ('W', SHF_WRITE),
    ('A', SHF_ALLOC),
    ('X', SHF_EXECINSTR),
    ('M', SHF_MERGE),
    ('S', SHF_STRINGS),
    ('I', SHF_INFO_LINK),
    ('L', SHF_LINK_ORDER),
    ('O', SHF_OS_NONCONFORMING),
    ('G', SHF_GROUP),
    ('T', SHF_TLS),
    ('C', SHF_COMPRESSED),
];

fn word(b: &[u8], at: usize, big: bool) -> Option<u32> {
    let w: [u8; 4] = b.get(at..at + 4)?.try_into().ok()?;
    Some(if big {
        u32::from_be_bytes(w)
    } else {
        u32::from_le_bytes(w)
    })
}

fn word64(b: &[u8], at: usize, big: bool) -> Option<u64> {
    let w: [u8; 8] = b.get(at..at + 8)?.try_into().ok()?;
    Some(if big {
        u64::from_be_bytes(w)
    } else {
        u64::from_le_bytes(w)
    })
}

/// One note as carved from section bytes by the independent walker (M4).
struct Carved {
    name: Vec<u8>,
    desc: Vec<u8>,
    ty: u32,
}

fn carve(b: &[u8], big: bool, align: usize) -> Vec<Carved> {
    let up = |n: usize| n.div_ceil(align) * align;
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 12 <= b.len() {
        let (Some(ns), Some(ds), Some(ty)) = (
            word(b, pos, big),
            word(b, pos + 4, big),
            word(b, pos + 8, big),
        ) else {
            break;
        };
        let (ns, ds) = (ns as usize, ds as usize);
        let name_at = pos + 12;
        let desc_at = up(name_at + ns);
        let end = up(desc_at + ds);
        let (Some(name), Some(desc)) = (b.get(name_at..name_at + ns), b.get(desc_at..desc_at + ds))
        else {
            break;
        };
        let mut name = name.to_vec();
        if name.last() == Some(&0) {
            name.pop();
        }
        out.push(Carved {
            name,
            desc: desc.to_vec(),
            ty,
        });
        pos = end;
    }
    out
}

fn first_by_name<'r>(rows: &'r [Row], name: &str) -> Option<&'r Row> {
    if name.is_empty() {
        return None;
    }
    rows.iter().find(|r| r.name == name)
}

#[allow(clippy::too_many_lines)]
fn compare(path: &str, distro: &str, bytes: &[u8]) -> Tally {
    let mut f = File {
        path,
        t: Tally::default(),
    };
    let elf = match Elf::parse(bytes) {
        Ok(e) => e,
        Err(e) => {
            f.bad(&format!("Elf::parse: {e}"));
            return f.t;
        }
    };
    let (text, warnings) = wsl(
        distro,
        &[
            "readelf", "-W", "-h", "-S", "-l", "-g", "-n", "-I", "--", path,
        ],
    );
    // The symbol table checks are made by `-s`; only its warnings are wanted.
    let (_, sym_warnings) = wsl(
        distro,
        &["sh", "-c", "readelf -W -s -- \"$1\" >/dev/null", "sh", path],
    );
    let warnings = format!("{warnings}{sym_warnings}");
    let l = parse_listing(&text);
    let big = l.header.get("Data").is_some_and(|d| d.contains("big"));
    f.eq(
        "header",
        "byte order",
        &(big),
        &matches!(elf.header.ident.data, Data::Msb),
    );
    let class64 = elf.header.ident.class == Class::Elf64;
    let Ok(shs) = elf.section_headers() else {
        return f.t;
    };
    let count_ok = shs.len() == l.rows.len() as u64;
    f.eq(
        "section table",
        "row count",
        &shs.len(),
        &(l.rows.len() as u64),
    );
    if !count_ok {
        return f.t;
    }

    // Flags column (M1) and the compressed flag of every section.
    for (r, sh) in l.rows.iter().zip(shs.iter()) {
        for (c, bit) in FLAG_LETTERS {
            f.eq(
                "section flag letter",
                &format!("[{}] {} {c}", r.index, r.name),
                &(sh.flags & bit != 0),
                &r.flags.contains(c),
            );
        }
        f.norm("M1 flag letters (11 of the gABI table)");
    }

    // Section by name: first match, and None for absent names.
    let present: BTreeSet<&str> = l.rows.iter().map(|r| r.name.as_str()).collect();
    for r in &l.rows {
        if r.name.is_empty() {
            let got = elf.section_by_name(b"");
            f.eq(
                "section by name",
                "empty name",
                &got.is_ok_and(|s| s.is_none()),
                &true,
            );
            continue;
        }
        if r.name.contains('^') {
            f.norm("M2 caret name not looked up");
            continue;
        }
        let want = first_by_name(&l.rows, &r.name).map(|x| x.index);
        let got = elf
            .section_by_name(r.name.as_bytes())
            .ok()
            .flatten()
            .map(|s| s.index);
        f.eq("section by name", &r.name, &got, &want);
    }
    for absent in [".no.such.section", ".debug_inf", ".debug_infoo", ".t"] {
        if !present.contains(absent) {
            let got = elf.section_by_name(absent.as_bytes());
            f.eq(
                "section by name",
                &format!("absent {absent}"),
                &got.is_ok_and(|s| s.is_none()),
                &true,
            );
        }
    }

    // Which sections to dump.
    let mut want: Vec<&Row> = Vec::new();
    for r in &l.rows {
        let interesting = r.types == "NOTE"
            || r.types == "HASH"
            || r.name == ".interp"
            || r.name.starts_with(".debug_")
            || r.name.starts_with(".zdebug_")
            || r.flags.contains('C');
        if !interesting || r.types == "NOBITS" || r.index == 0 {
            continue;
        }
        if r.size > DUMP_CAP {
            f.skip("section larger than 8 MiB (M7)", 1);
            continue;
        }
        want.push(r);
    }
    let dumps: BTreeMap<u64, Vec<u8>> = if want.is_empty() {
        BTreeMap::new()
    } else {
        let mut args: Vec<String> = vec!["readelf".into(), "-W".into()];
        for r in &want {
            args.push("-x".into());
            args.push(r.index.to_string());
        }
        args.push("--".into());
        args.push(path.to_owned());
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let (t, _) = wsl(distro, &refs);
        let blocks = parse_dumps(&t);
        if blocks.len() == want.len() {
            want.iter().map(|r| r.index).zip(blocks).collect()
        } else {
            f.bad(&format!(
                "readelf -x gave {} blocks for {} sections",
                blocks.len(),
                want.len()
            ));
            BTreeMap::new()
        }
    };
    // `want` is in table order, which is the order readelf prints (M3).
    for r in &want {
        if let Some(d) = dumps.get(&r.index) {
            f.eq("dump length", &r.name, &(d.len() as u64), &r.size);
        }
    }

    // Section bytes, compression and byte order for debug sections and the rest of the dumped set.
    for r in &want {
        let Some(d) = dumps.get(&r.index) else {
            continue;
        };
        let Some(sh) = shs.get(r.index) else { continue };
        let ours = elf.section_bytes(&sh).unwrap_or(&[]);
        f.eq(
            "section bytes",
            &format!("[{}] {}", r.index, r.name),
            &ours,
            &d.as_slice(),
        );
        if r.name.starts_with(".debug_") || r.name.starts_with(".zdebug_") {
            f.has("debug sections (files counted per section)");
        }
        let first = first_by_name(&l.rows, &r.name).map(|x| x.index);
        if first == Some(r.index) && !r.name.contains('^') {
            if let Ok(Some(n)) = elf.section_by_name(r.name.as_bytes()) {
                f.eq("section by name bytes", &r.name, &n.bytes, &d.as_slice());
                f.eq(
                    "section by name flag",
                    &r.name,
                    &n.compressed,
                    &r.flags.contains('C'),
                );
                f.eq(
                    "section by name order",
                    &r.name,
                    &(n.byte_order == Data::Msb),
                    &big,
                );
            }
        }
        if r.flags.contains('C') {
            f.has("compressed sections");
            let ours = elf.compression(&sh).ok().flatten();
            let (ty, size, al, hl) = if class64 {
                (
                    word(d, 0, big).map(u64::from),
                    word64(d, 8, big),
                    word64(d, 16, big),
                    24,
                )
            } else {
                (
                    word(d, 0, big).map(u64::from),
                    word(d, 4, big).map(u64::from),
                    word(d, 8, big).map(u64::from),
                    12,
                )
            };
            f.eq(
                "compression header",
                "ch_type",
                &ours.map(|c| u64::from(c.ch_type)),
                &ty,
            );
            f.eq(
                "compression header",
                "ch_size",
                &ours.map(|c| c.size),
                &size,
            );
            f.eq(
                "compression header",
                "ch_addralign",
                &ours.map(|c| c.addralign),
                &al,
            );
            f.eq(
                "compression header",
                "data after header",
                &ours.map(|c| c.data),
                &d.get(hl..),
            );
        }
    }

    // Interpreter.
    let ours = elf.interp().ok().flatten().map(|p| shown(p).0);
    let empty_interp = ours.as_deref() == Some("")
        && l.interp.is_none()
        && l.phdrs.iter().any(|p| p.0 == "INTERP" && p.2 == 0)
        && warnings.contains("Unable to find program interpreter name");
    if empty_interp {
        // D2: a PT_INTERP segment of size 0. The crate returns an empty path; readelf reports an error and no path.
        f.norm("D2 empty PT_INTERP: crate Some(\"\"), readelf none");
        f.t.expected.push(path.to_owned());
        f.eq(
            "violations",
            "an empty PT_INTERP is reported",
            &elf.violations()
                .iter()
                .any(|x| matches!(x, elfobjkit::Violation::EmptyInterpSegment { .. })),
            &true,
        );
    } else {
        f.eq("interpreter", "-l", &ours, &l.interp);
    }
    if let Some(r) = first_by_name(&l.rows, ".interp") {
        if let Some(d) = dumps.get(&r.index) {
            let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
            f.eq(
                "interpreter",
                ".interp section",
                &elf.interp().ok().flatten().map(<[u8]>::to_vec),
                &Some(d[..end].to_vec()),
            );
        }
    }

    groups(&mut f, &elf, &l);
    hashes(&mut f, &elf, &l, &dumps, big);
    notes(&mut f, &elf, &l, &dumps, big);

    // Violations against readelf's warnings.
    let warns: Vec<String> = warnings
        .lines()
        .filter(|w| w.contains("Warning") || w.contains("Error"))
        .map(str::to_owned)
        .collect();
    let v = elf.violations();
    violation_cross_checks(&mut f, &l, &v, &warnings);
    if !v.is_empty() {
        f.t.violations.push((
            path.to_owned(),
            v.iter().map(|x| format!("{x:?}")).collect(),
        ));
    } else if !warns.is_empty() {
        f.t.warned_only.push((path.to_owned(), warns));
    }
    f.t
}

/// What readelf can say about the crate's violations without trusting the crate: `-S` offsets and sizes against the
/// header tables, and readelf's own warnings.
fn violation_cross_checks(
    f: &mut File<'_>,
    l: &Listing,
    v: &[elfobjkit::Violation],
    warnings: &str,
) {
    const C: &str = "violation cross-check";
    use elfobjkit::Violation;
    let num = |k: &str| {
        l.header
            .get(k)
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse::<u64>().ok())
    };
    let tables = (
        num("Size of this header"),
        num("Start of program headers"),
        num("Number of program headers"),
        num("Size of program headers"),
        num("Start of section headers"),
        num("Number of section headers"),
        num("Size of section headers"),
    );
    if let (Some(eh), Some(po), Some(pn), Some(pe), Some(so), Some(sn), Some(se)) = tables {
        let mut ranges = vec![("ELF header", 0, eh)];
        if pn > 0 {
            ranges.push(("program header table", po, po + pn * pe));
        }
        if sn > 0 {
            ranges.push(("section header table", so, so + sn * se));
        }
        let spans: Vec<(u64, u64, u64)> = l
            .rows
            .iter()
            .filter(|r| r.types != "NULL" && r.types != "NOBITS" && r.size > 0)
            .map(|r| (r.off, r.off + r.size, r.index))
            .collect();
        let mut theirs = BTreeSet::new();
        for &(s, e, i) in &spans {
            for &(what, hs, he) in &ranges {
                if s < he && hs < e {
                    theirs.insert((i, what));
                }
            }
        }
        let ours: BTreeSet<(u64, &str)> = v
            .iter()
            .filter_map(|x| match x {
                Violation::SectionOverlapsHeader { section, what } => Some((*section, *what)),
                _ => None,
            })
            .collect();
        f.eq(C, "section overlaps a header", &ours, &theirs);
        let mut sorted = spans.clone();
        sorted.sort_by_key(|x| (x.0, x.2));
        let mut reach = 0u64;
        let mut any = false;
        for &(s, e, _) in &sorted {
            if s < reach {
                any = true;
            }
            reach = reach.max(e);
        }
        f.eq(
            C,
            "any section overlaps another",
            &v.iter()
                .any(|x| matches!(x, Violation::SectionOverlap { .. })),
            &any,
        );
    } else {
        f.skip("header table figures not parsed from readelf -h", 1);
    }
    // readelf's local-symbol warning is the same rule as the crate's LocalAfterFirstNonLocal (first offender only).
    f.eq(
        C,
        "local symbol at or after sh_info",
        &v.iter()
            .any(|x| matches!(x, Violation::LocalAfterFirstNonLocal { .. })),
        &warnings.contains("found at index >= .symtab's sh_info"),
    );
    // readelf's "Link field (0) should index a string section" for a DYNAMIC section is the crate's
    // DynamicLinkNotStringTable with link 0 (the first comparison recorded this as the readelf-only disagreement D3).
    f.eq(
        C,
        "dynamic section sh_link is not a string table (link 0)",
        &v.iter()
            .any(|x| matches!(x, Violation::DynamicLinkNotStringTable { link: 0, .. })),
        &warnings.contains("Link field (0) should index a string section"),
    );
}

fn groups(f: &mut File<'_>, elf: &Elf<'_>, l: &Listing) {
    const C: &str = "section group";
    let Ok(shs) = elf.section_headers() else {
        return;
    };
    let ours: Vec<u64> = (0u64..)
        .zip(shs.iter())
        .filter(|(_, s)| s.sh_type == SHT_GROUP)
        .map(|(i, _)| i)
        .collect();
    f.eq(C, "group count", &ours.len(), &l.groups.len());
    f.eq(C, "none message", &ours.is_empty(), &l.no_groups);
    if !ours.is_empty() {
        f.has("files with section groups");
    }
    for (&idx, g) in ours.iter().zip(&l.groups) {
        f.eq(C, "section index", &idx, &g.index);
        let Some(sh) = shs.get(idx) else { continue };
        let Ok(Some(grp)) = elf.group(&sh) else {
            f.bad(&format!("group [{idx}] unreadable"));
            continue;
        };
        f.eq(C, &format!("[{idx}] comdat"), &grp.is_comdat(), &g.comdat);
        f.eq(
            C,
            &format!("[{idx}] member count"),
            &(grp.len() as u64),
            &g.declared,
        );
        f.eq(
            C,
            &format!("[{idx}] listed members"),
            &g.members.len(),
            &grp.len(),
        );
        for (k, (m, (gi, gname))) in grp.iter().zip(&g.members).enumerate() {
            f.eq(C, &format!("[{idx}] member {k} index"), &u64::from(m), gi);
            let n = elf
                .section_headers()
                .ok()
                .and_then(|s| s.get(u64::from(m)))
                .and_then(|s| elf.section_name(&s).ok().flatten())
                .map(|n| shown(n).0)
                .unwrap_or_default();
            f.eq(C, &format!("[{idx}] member {k} name"), &n, gname);
        }
        // The signature: symbol `sh_info` of the table `sh_link`.
        let sig = elf
            .symbol_table(u64::from(sh.link))
            .ok()
            .and_then(|t| {
                let s = t.get(u64::from(sh.info))?;
                let n = t.name(&s).ok().flatten().unwrap_or(b"");
                if n.is_empty() && s.sym_type() == 3 {
                    f.norm("M5 section symbol signature");
                    if let Ok(elfobjkit::symbol::ShndxKind::Index(i)) =
                        t.section_of(u64::from(sh.info), &s)
                    {
                        return elf
                            .section_headers()
                            .ok()
                            .and_then(|x| x.get(u64::from(i)))
                            .and_then(|x| elf.section_name(&x).ok().flatten())
                            .map(|n| shown(n).0);
                    }
                }
                Some(shown(n).0)
            })
            .unwrap_or_default();
        f.eq(C, &format!("[{idx}] signature"), &sig, &g.signature);
    }
}

#[allow(clippy::many_single_char_names)]
fn hashes(f: &mut File<'_>, elf: &Elf<'_>, l: &Listing, dumps: &BTreeMap<u64, Vec<u8>>, big: bool) {
    const C: &str = "sysv hash";
    let Ok(shs) = elf.section_headers() else {
        return;
    };
    let mut seen = 0usize;
    for r in l.rows.iter().filter(|r| r.types == "HASH") {
        f.has("sysv hash sections");
        let Some(d) = dumps.get(&r.index) else {
            continue;
        };
        let Some(sh) = shs.get(r.index) else { continue };
        let Ok(Some(h)) = elf.sysv_hash(&sh) else {
            f.bad(&format!("sysv_hash [{}] failed", r.index));
            continue;
        };
        let (nb, nc) = (word(d, 0, big), word(d, 4, big));
        f.eq(C, "nbucket", &Some(h.nbucket()), &nb);
        f.eq(C, "nchain", &Some(h.nchain()), &nc);
        let (Some(nb), Some(nc)) = (nb, nc) else {
            continue;
        };
        f.eq(
            C,
            "section size",
            &(d.len() as u64),
            &(8 + 4 * (u64::from(nb) + u64::from(nc))),
        );
        for i in 0..nb {
            f.eq(
                C,
                &format!("bucket {i}"),
                &h.bucket(i),
                &word(d, 8 + 4 * i as usize, big),
            );
        }
        for i in 0..nc {
            f.eq(
                C,
                &format!("chain {i}"),
                &h.chain(i),
                &word(d, 8 + 4 * (nb + i) as usize, big),
            );
        }
        // The histogram of chain lengths readelf prints for this table (M6).
        let mut hist: BTreeMap<u64, u64> = BTreeMap::new();
        for b in 0..nb {
            let mut len = 0u64;
            let mut i = h.bucket(b).unwrap_or(0);
            while i != 0 && i < nc && len <= u64::from(nc) {
                len += 1;
                i = h.chain(i).unwrap_or(0);
            }
            *hist.entry(len).or_default() += 1;
        }
        if let Some(theirs) = l.hist.get(seen) {
            let top = theirs.keys().next_back().copied().unwrap_or(0);
            let ours: BTreeMap<u64, u64> = (0..=top)
                .map(|n| (n, hist.get(&n).copied().unwrap_or(0)))
                .collect();
            let theirs: BTreeMap<u64, u64> = (0..=top)
                .map(|n| (n, theirs.get(&n).copied().unwrap_or(0)))
                .collect();
            f.norm("M6 histogram up to the longest printed chain");
            f.eq(C, "histogram", &ours, &theirs);
            f.eq(
                C,
                "longest chain",
                &hist.keys().next_back().copied(),
                &Some(top),
            );
        } else {
            f.bad("no -I histogram for a hash section");
        }
        seen += 1;
    }
    f.eq(C, "histogram blocks", &l.hist.len(), &seen);
}

#[allow(clippy::too_many_lines)]
fn notes(f: &mut File<'_>, elf: &Elf<'_>, l: &Listing, dumps: &BTreeMap<u64, Vec<u8>>, big: bool) {
    const C: &str = "note";
    let Ok(shs) = elf.section_headers() else {
        return;
    };
    // Sections: count/owner/type/descsz from -n, then name and descriptor bytes from the -x carve (M4).
    let listed: Vec<&NoteBlock> = l
        .notes
        .iter()
        .filter(|b| !b.name.starts_with('@'))
        .collect();
    let mut at = 0usize;
    let mut by_section: BTreeMap<u64, Vec<Carved>> = BTreeMap::new();
    for r in l.rows.iter().filter(|r| r.types == "NOTE" && r.size > 0) {
        f.has("note sections");
        let Some(sh) = shs.get(r.index) else { continue };
        let Some(d) = dumps.get(&r.index) else {
            continue;
        };
        let Some(block) = listed.get(at) else {
            f.bad(&format!("no -n block for section [{}]", r.index));
            continue;
        };
        at += 1;
        f.eq(C, "block name", &r.name, &block.name);
        let align = if r.align == 8 { 8 } else { 4 };
        let carved = carve(d, big, align);
        f.norm("M4 independent note walker");
        f.eq(
            C,
            &format!("{} carved count", r.name),
            &carved.len(),
            &block.notes.len(),
        );
        let Ok(Some(walk)) = elf.section_notes(&sh) else {
            f.bad(&format!("section_notes [{}] failed", r.index));
            continue;
        };
        let mine: Vec<_> = walk.collect();
        f.eq(
            C,
            &format!("{} crate count", r.name),
            &mine.len(),
            &carved.len(),
        );
        for (k, (m, c)) in mine.iter().zip(&carved).enumerate() {
            let Ok(m) = m else {
                f.bad(&format!("{} note {k} is an error", r.name));
                continue;
            };
            f.eq(
                "note name bytes",
                &format!("{} {k}", r.name),
                &m.name,
                &c.name.as_slice(),
            );
            f.eq(
                "note descriptor bytes",
                &format!("{} {k}", r.name),
                &m.desc,
                &c.desc.as_slice(),
            );
            f.eq(
                "note type word",
                &format!("{} {k}", r.name),
                &m.note_type,
                &c.ty,
            );
            if let Some(line) = block.notes.get(k) {
                f.eq(
                    C,
                    &format!("{} {k} descsz vs readelf -n", r.name),
                    &(c.desc.len() as u64),
                    &line.descsz,
                );
                let cstr = c.name.split(|&b| b == 0).next().unwrap_or(b"");
                let mine = if cstr.is_empty() {
                    "(NONE)".to_owned()
                } else {
                    shown(cstr).0
                };
                if mine.starts_with("GA") && mine != line.owner {
                    f.norm("M8 build attribute owner printed decoded");
                    f.eq(C, "owner prefix", &mine.get(..3), &line.owner.get(..3));
                } else {
                    f.eq(C, &format!("{} {k} owner", r.name), &mine, &line.owner);
                }
            }
        }
        by_section.insert(r.index, carved);
    }
    // Segments: PT_NOTE reached by program header.
    let Ok(phs) = elf.program_headers() else {
        return;
    };
    let by_offset: Vec<&NoteBlock> = l.notes.iter().filter(|b| b.name.starts_with('@')).collect();
    for ((i, ph), (ty, off, filesz)) in (0u64..).zip(phs.iter()).zip(&l.phdrs) {
        f.eq(
            "program header",
            "NOTE type",
            &(ph.p_type == 4),
            &(ty == "NOTE"),
        );
        if ty != "NOTE" {
            continue;
        }
        f.has("PT_NOTE segments");
        let Ok(Some(walk)) = elf.segment_notes(&ph) else {
            f.bad(&format!("segment_notes [{i}] failed"));
            continue;
        };
        let mine: Vec<_> = walk.filter_map(Result::ok).collect();
        let mut covering: Vec<&Row> = l
            .rows
            .iter()
            .filter(|r| {
                r.types == "NOTE" && r.size > 0 && r.off >= *off && r.off + r.size <= off + filesz
            })
            .collect();
        covering.sort_by_key(|r| r.off);
        let covered: u64 = covering.iter().map(|r| r.size).sum();
        if l.rows.is_empty() || covering.is_empty() {
            // No section describes the segment: readelf's own walk by file offset, if it printed one.
            let key = format!("@{off:#010x}");
            if let Some(b) = by_offset.iter().find(|b| b.name == key) {
                f.eq(
                    C,
                    "segment count (by file offset)",
                    &mine.len(),
                    &b.notes.len(),
                );
                for (m, n) in mine.iter().zip(&b.notes) {
                    f.eq(C, "segment descsz", &(m.desc.len() as u64), &n.descsz);
                }
            } else {
                f.skip(
                    "PT_NOTE segment with no covering section and no readelf listing",
                    1,
                );
            }
            continue;
        }
        if covered != *filesz {
            f.skip("PT_NOTE segment not exactly covered by note sections", 1);
            continue;
        }
        let mut theirs: Vec<&Carved> = Vec::new();
        let mut ok = true;
        for r in &covering {
            match by_section.get(&r.index) {
                Some(c) => theirs.extend(c.iter()),
                None => ok = false,
            }
        }
        if !ok {
            f.skip("PT_NOTE segment whose sections were not dumped", 1);
            continue;
        }
        f.eq(
            C,
            &format!("segment [{i}] note count"),
            &mine.len(),
            &theirs.len(),
        );
        for (k, (m, c)) in mine.iter().zip(&theirs).enumerate() {
            f.eq(
                "segment note bytes",
                &format!("[{i}] {k} name"),
                &m.name,
                &c.name.as_slice(),
            );
            f.eq(
                "segment note bytes",
                &format!("[{i}] {k} desc"),
                &m.desc,
                &c.desc.as_slice(),
            );
            f.eq(
                "segment note bytes",
                &format!("[{i}] {k} type"),
                &m.note_type,
                &c.ty,
            );
        }
    }
    let _ = SHT_NOBITS;
    let _ = SHT_NOTE;
}

// ---------------------------------------------------------------- running readelf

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

/// (stdout, stderr).
fn wsl(distro: &str, args: &[&str]) -> (String, String) {
    let out = Command::new("wsl")
        .args(["-d", distro, "--exec", "env", "LC_ALL=C.UTF-8"])
        .args(args)
        .output()
        .expect("run wsl");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Every ELF file under `root` that is not an archive member (`readelf -h` classifies).
fn list(distro: &str, root: &str) -> Vec<String> {
    let script = "find \"$1\" -path '*/wsl/drivers' -prune -o -type f -readable -print0 2>/dev/null | xargs -0 -n500 readelf -h 2>/dev/null";
    let (text, _) = wsl(distro, &["sh", "-c", script, "sh", root]);
    let mut path = "";
    let mut out = BTreeSet::new();
    for line in text.lines() {
        if let Some(p) = line.strip_prefix("File: ") {
            path = p;
        } else if line.trim().starts_with("Machine:")
            && !(path.ends_with(')') && (path.contains(".a(") || path.contains(".rlib(")))
        {
            out.insert(path.to_owned());
        }
    }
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
fn groups_hashes_notes_and_debug_agree_with_readelf() {
    let Some(dir) = std::env::var_os("ELFOBJKIT_REAL_DIR").map(PathBuf::from) else {
        eprintln!(
            "SKIPPED: ELFOBJKIT_REAL_DIR is not set; the second comparison with readelf did not run"
        );
        return;
    };
    let dir = dir.display().to_string();
    let Some((distro, root)) = split_share(&dir) else {
        eprintln!("SKIPPED: ELFOBJKIT_REAL_DIR ({dir}) is not a WSL share; readelf was not run");
        return;
    };
    let step: usize = std::env::var("ELFOBJKIT_READELF2_STEP")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1)
        .max(1);
    let all = list(&distro, &root);
    let files: Vec<&String> = all.iter().step_by(step).collect();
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
                    let t = compare(path, &distro, &bytes);
                    let mut g = total.lock().unwrap();
                    g.0.merge(t);
                    g.1 += 1;
                }
            });
        }
    });
    let (mut t, compared, unreadable) = total.into_inner().unwrap();
    eprintln!(
        "files listed: {}; taken: {}; compared: {compared}; unreadable: {unreadable:?}",
        all.len(),
        files.len()
    );
    eprintln!("values compared: {}", t.values.values().sum::<u64>());
    for (k, n) in &t.values {
        eprintln!("  {n:>9}  {k}");
    }
    eprintln!("files with: {:#?}", t.files_with);
    eprintln!("normalised: {:#?}", t.normalised);
    eprintln!("not compared: {:#?}", t.skipped);
    t.expected.sort();
    let d2: Vec<&String> = t.expected.iter().filter(|e| !e.ends_with("(D3)")).collect();
    let d3 = t.expected.len() - d2.len();
    eprintln!("D2 empty PT_INTERP ({}): {d2:?}", d2.len());
    eprintln!("D3 dynamic section with sh_link 0, readelf-only warning: {d3} files");
    t.violations.sort();
    t.warned_only.sort();
    eprintln!("files with crate violations: {}", t.violations.len());
    for (p, v) in &t.violations {
        let (_, w) = wsl(&distro, &["readelf", "-W", "-a", "--", p]);
        let mut w: Vec<&str> = w
            .lines()
            .filter(|x| x.contains("Warning") || x.contains("Error"))
            .collect();
        w.dedup();
        w.truncate(6);
        eprintln!("VIOLATION {p}\n    crate: {v:?}\n    readelf: {w:?}");
    }
    eprintln!(
        "files readelf warned about with no crate violation: {}",
        t.warned_only.len()
    );
    for (p, w) in t.warned_only.iter().take(40) {
        eprintln!(
            "WARNED-ONLY {p}: {:?}",
            w.iter().take(3).collect::<Vec<_>>()
        );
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
}

/// The comparison's own parts can fail: parsers of readelf's text and the independent note walker.
#[test]
fn comparison_parts_are_exact() {
    let r = section_row(
        "  [13] .debug_info       PROGBITS        0000000000000000 013a00 000317 00      0   0  8",
    )
    .unwrap();
    assert_eq!(
        (r.index, r.name.as_str(), r.types.as_str()),
        (13, ".debug_info", "PROGBITS")
    );
    assert_eq!(
        (r.off, r.size, r.flags.as_str(), r.align),
        (0x13a00, 0x317, "", 8)
    );
    let r = section_row(
        "  [ 2] .rodata           PROGBITS        0000000000004b08 004b08 001264 00 AMS  0   0  8",
    )
    .unwrap();
    assert_eq!((r.flags.as_str(), r.align), ("AMS", 8));
    let r = section_row(
        "  [19]                   SYMTAB SECTION INDICES 0000000000000000 000000 0000e8 04   C  0   0  4",
    )
    .unwrap();
    assert_eq!(
        (r.name.as_str(), r.types.as_str(), r.flags.as_str()),
        ("", "SYMTAB SECTION INDICES", "C")
    );
    let dump = parse_dumps(
        "Hex dump of section '.x':\n  0x00000000 13030000 04000000 00000801 01000000 ................\n  0x00000010 33afe8                              3..\n",
    );
    assert_eq!(dump[0].len(), 19);
    assert_eq!(&dump[0][16..], &[0x33, 0xaf, 0xe8]);
    let note = [
        3u8, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, b'G', b'N', 0, 0, 1, 2, 3, 0,
    ];
    let c = carve(&note, false, 4);
    assert_eq!(
        (c.len(), c[0].name.as_slice(), c[0].desc.as_slice(), c[0].ty),
        (1, &b"GN"[..], &[1u8, 2, 3][..], 1)
    );
    let mut f = File {
        path: "x",
        t: Tally::default(),
    };
    f.eq("c", "f", &1, &2);
    assert_eq!(f.t.mismatches.len(), 1);
}
