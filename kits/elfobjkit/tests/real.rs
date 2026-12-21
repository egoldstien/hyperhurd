//! The `measure.*` rows (real files, gated on `ELFOBJKIT_REAL_DIR`) of `ROADMAP.md`. Images elsewhere are hand-built from
//! `docs/sources.md`; the tests here read real files, read-only, and copy nothing into the repository.
//!
//! `ELFOBJKIT_REAL_DIR` names a directory that is walked recursively (symbolic links are not followed); every regular
//! file whose first four bytes are the ELF magic is parsed and exercised. `ELFOBJKIT_REAL_REPORT` (optional) is a file
//! outside the repository that receives a human-readable report. `ELFOBJKIT_REAL_MAX_FILES` (optional) caps the
//! number of ELF files measured, for a quick run over a slow share.
//!
//! The gated tests are `#[ignore]`d: run them with `cargo test --test real -- --include-ignored`. Run that way without
//! `ELFOBJKIT_REAL_DIR` they fail rather than pass having measured nothing.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use elfobjkit::shdr::{SHF_COMPRESSED, SHT_DYNAMIC, SHT_DYNSYM, SHT_REL, SHT_RELA, SHT_SYMTAB};
use elfobjkit::{Class, Data, Elf};

/// The structure sizes derived in `docs/sources.md` E2 (not printed by the gABI).
#[derive(Debug, Clone, Copy)]
struct Derived {
    ehdr: u16,
    phdr: u16,
    shdr: u16,
    sym: u64,
}

const DERIVED32: Derived = Derived {
    ehdr: 52,
    phdr: 32,
    shdr: 40,
    sym: 16,
};
const DERIVED64: Derived = Derived {
    ehdr: 64,
    phdr: 56,
    shdr: 64,
    sym: 24,
};

const fn derived(class: Class) -> Derived {
    match class {
        Class::Elf32 => DERIVED32,
        Class::Elf64 => DERIVED64,
    }
}

/// Checks the three header sizes against `d`. `e_phentsize` is only meaningful with program headers and
/// `e_shentsize` with a section header table; both are checked only then.
fn check_header_sizes(
    ehsize: u16,
    phentsize: u16,
    phnum: u16,
    shentsize: u16,
    shoff: u64,
    d: Derived,
) -> Vec<String> {
    let mut bad = Vec::new();
    if ehsize != d.ehdr {
        bad.push(format!("e_ehsize {ehsize} != derived {}", d.ehdr));
    }
    if phnum != 0 && phentsize != d.phdr {
        bad.push(format!("e_phentsize {phentsize} != derived {}", d.phdr));
    }
    if shoff != 0 && shentsize != d.shdr {
        bad.push(format!("e_shentsize {shentsize} != derived {}", d.shdr));
    }
    bad
}

/// `sh_entsize` of a symbol table section must be the derived symbol size when non-zero.
fn check_sym_entsize(entsize: u64, d: Derived) -> Option<String> {
    (entsize != 0 && entsize != d.sym).then(|| format!("sh_entsize {entsize} != derived {}", d.sym))
}

/// What one file contributed.
#[derive(Default)]
struct FileResult {
    path: String,
    /// Counted once per file.
    file_keys: Vec<String>,
    /// Counted per occurrence (sections, segments, entries).
    item_keys: Vec<(String, u64)>,
    /// `Elf::parse` refused the file.
    refusal: Option<String>,
    /// Table or access errors after a successful parse.
    failures: Vec<String>,
    /// Things that must hold and did not.
    problems: Vec<String>,
    /// Note sources the declared-alignment rule does not read exactly.
    problems_notes: Vec<String>,
    /// One line for cross-checking against `readelf`: counts as this crate read them.
    summary: String,
}

fn variant_name(dbg: &str) -> String {
    dbg.chars().take_while(|c| c.is_alphanumeric()).collect()
}

fn type_label(t: u16) -> String {
    let name = match t {
        0 => "NONE",
        1 => "REL",
        2 => "EXEC",
        3 => "DYN",
        4 => "CORE",
        _ => "other",
    };
    format!("{t} ({name})")
}

fn machine_label(m: u16) -> String {
    match elfobjkit::header::machine_name(m) {
        Some(n) => format!("{m} ({n})"),
        None => format!("{m} (unnamed)"),
    }
}

fn osabi_label(o: u8) -> String {
    match elfobjkit::ident::osabi_name(o) {
        Some(n) => format!("{o} ({n})"),
        None => format!("{o} (unnamed)"),
    }
}

/// Where one note's name and descriptor lie in the walked bytes.
struct HandNote {
    name: std::ops::Range<usize>,
    desc: std::ops::Range<usize>,
}

/// A note walk done by hand over raw bytes, independent of the crate, with offsets from the start of the bytes: the
/// descriptor is at the next multiple of `unit` after the name, the next note at the next multiple after the
/// descriptor. `Some` only when the walk ends exactly at the end of the bytes.
fn raw_note_walk(bytes: &[u8], msb: bool, unit: u64) -> Option<Vec<HandNote>> {
    let rd = |o: usize| -> Option<u64> {
        let a: [u8; 4] = bytes.get(o..o.checked_add(4)?)?.try_into().ok()?;
        Some(u64::from(if msb {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        }))
    };
    let up = |n: u64| n.div_ceil(unit) * unit;
    let at = |n: u64| usize::try_from(n).ok();
    let len = bytes.len() as u64;
    let mut pos = 0u64;
    let mut notes = Vec::new();
    while pos < len {
        let p = at(pos)?;
        let (ns, ds) = (rd(p)?, rd(p.checked_add(4)?)?);
        rd(p.checked_add(8)?)?;
        let desc_at = up(pos + 12 + ns);
        let end = desc_at + ds;
        if end > len {
            return None;
        }
        notes.push(HandNote {
            name: at(pos + 12)?..at(pos + 12 + ns)?,
            desc: at(desc_at)?..at(end)?,
        });
        pos = up(end);
    }
    (pos == len).then_some(notes)
}

/// The unit a section or segment declares: 8 for an alignment of 8, else 4.
const fn declared_unit(align: u64) -> u64 {
    if align == 8 { 8 } else { 4 }
}

/// Whether the crate's default walk yields exactly the hand walk's notes, with the same name and descriptor bytes.
fn same_notes(walk: elfobjkit::note::Notes<'_>, bytes: &[u8], hand: &[HandNote]) -> bool {
    let got: Vec<_> = walk.take(hand.len() + 1).collect();
    got.len() == hand.len()
        && got.iter().zip(hand).all(|(g, h)| {
            g.as_ref().is_ok_and(|n| {
                let name = &bytes[h.name.clone()];
                let name = name.strip_suffix(&[0]).unwrap_or(name);
                n.name == name && n.desc == &bytes[h.desc.clone()]
            })
        })
}

/// The M3 readers over one file: notes (the default walk settled against a raw walk, the other units counted), symbols, relocations, the
/// dynamic section and strings, and the hash table. Anything that errors is a failure, recorded with the file name.
#[allow(clippy::too_many_lines)]
fn analyze_m3(elf: &Elf<'_>, r: &mut FileResult) {
    use elfobjkit::note::NotePadding;
    let msb = elf.header.ident.data == Data::Msb;
    let class = match elf.header.ident.class {
        Class::Elf32 => "ELF32",
        Class::Elf64 => "ELF64",
    };
    // What it is, the declared alignment, its bytes and the crate's default walk.
    let mut note_sources = Vec::new();
    if let Ok(shs) = elf.section_headers() {
        for (i, sh) in (0u32..).zip(shs.iter()) {
            if sh.sh_type == elfobjkit::shdr::SHT_NOTE {
                if let (Ok(b), Ok(Some(n))) = (elf.section_bytes(&sh), elf.section_notes(&sh)) {
                    note_sources.push((format!("section #{i}"), sh.addralign, b, n));
                }
            }
            match elf.relocations(&sh) {
                Ok(Some(rs)) => {
                    r.item_keys.push(("relocation sections".into(), 1));
                    r.item_keys
                        .push(("relocation entries".into(), rs.len() as u64));
                    for rel in rs.iter() {
                        let _ = (rel.r_type, rel.symbol);
                    }
                }
                Ok(None) => {}
                Err(e) => r.failures.push(format!("relocations #{i}: {e}")),
            }
            if sh.sh_type == elfobjkit::shdr::SHT_HASH {
                match elf.sysv_hash(&sh) {
                    Ok(Some(h)) => {
                        r.item_keys.push(("SysV hash tables".into(), 1));
                        let _ = h.lookup(b"main", |_| false);
                    }
                    Ok(None) => {}
                    Err(e) => r.failures.push(format!("sysv_hash #{i}: {e}")),
                }
            }
        }
    }
    if let Ok(phs) = elf.program_headers() {
        for (i, ph) in (0u32..).zip(phs.iter()) {
            if ph.p_type == elfobjkit::phdr::PT_NOTE {
                if let (Ok(b), Ok(Some(n))) = (elf.segment_bytes(&ph), elf.segment_notes(&ph)) {
                    note_sources.push((format!("segment #{i}"), ph.align, b, n));
                }
            }
        }
    }
    let by_class = if class == "ELF64" { 8 } else { 4 };
    for (what, align, bytes, walk) in note_sources {
        let mut count = |key: &str| r.item_keys.push((format!("note sources{key}"), 1));
        count("");
        count(&format!(" ({class}, declared alignment {align})"));
        for (rule, unit) in [("by class", by_class), ("unit 4", 4), ("unit 8", 8)] {
            if raw_note_walk(bytes, msb, unit).is_some() {
                count(&format!(" consumed exactly: {rule}"));
            }
        }
        let Some(hand) = raw_note_walk(bytes, msb, declared_unit(align)) else {
            count(" NOT consumed exactly: declared alignment");
            r.problems_notes.push(format!(
                "{what} (alignment {align}): not consumed exactly by the hand walk"
            ));
            continue;
        };
        count(" consumed exactly: declared alignment");
        r.item_keys
            .push(("notes in note sources".into(), hand.len() as u64));
        if !same_notes(walk, bytes, &hand) {
            r.item_keys
                .push(("note sources where the crate differs".into(), 1));
            r.problems_notes.push(format!(
                "{what} (alignment {align}): the crate's default walk differs from the hand walk"
            ));
        }
    }
    // The crate's own section walks with each padding setting, counting errors per setting.
    let mut notes_seen = 0u64;
    let mut walk = |label: &str, padding: NotePadding, r: &mut FileResult| {
        let mut errors = 0u64;
        if let Ok(shs) = elf.section_headers() {
            for sh in shs.iter() {
                if let Ok(Some(n)) = elf.section_notes_with(&sh, padding) {
                    for item in n.take(100_000) {
                        match item {
                            Ok(_) => notes_seen += 1,
                            Err(_) => errors += 1,
                        }
                    }
                }
            }
        }
        if errors > 0 {
            r.item_keys.push((
                format!("note walk errors with padding {label} ({class})"),
                errors,
            ));
        }
    };
    walk("declared", NotePadding::Declared, r);
    walk("gabi", NotePadding::Gabi, r);
    walk("4", NotePadding::Bytes4, r);
    walk("8", NotePadding::Bytes8, r);
    r.item_keys
        .push(("notes read (all settings)".into(), notes_seen));

    for (label, t) in [("symtab", elf.symtab()), ("dynsym", elf.dynsym())] {
        match t {
            Ok(Some(t)) => {
                r.file_keys.push(format!("has {label}"));
                r.item_keys.push((format!("{label} entries"), t.len()));
                let mut bad = 0u64;
                for sym in t.iter() {
                    if t.name(&sym).is_err() {
                        bad += 1;
                    }
                }
                if bad > 0 {
                    r.failures
                        .push(format!("{label}: {bad} symbol names unreadable"));
                }
            }
            Ok(None) => {}
            Err(e) => r.failures.push(format!("{label}: {e}")),
        }
    }
    match elf.dynamic() {
        Ok(Some(d)) => {
            r.file_keys.push("has dynamic section".into());
            r.item_keys.push(("dynamic entries".into(), d.len()));
            for n in elf.needed(&d) {
                match n {
                    Ok(_) => r.item_keys.push(("DT_NEEDED entries".into(), 1)),
                    Err(e) => r.failures.push(format!("DT_NEEDED: {e}")),
                }
            }
            if let Some(Err(e)) = elf.soname(&d) {
                r.failures.push(format!("DT_SONAME: {e}"));
            }
            if let Some(Err(e)) = elf.runpath(&d) {
                r.failures.push(format!("DT_RUNPATH: {e}"));
            }
        }
        Ok(None) => {}
        Err(e) => r.failures.push(format!("dynamic: {e}")),
    }
}

#[allow(clippy::too_many_lines)]
fn analyze(path: &Path, bytes: &[u8]) -> FileResult {
    let mut r = FileResult {
        path: path.display().to_string(),
        ..FileResult::default()
    };
    let elf = match Elf::parse(bytes) {
        Ok(e) => e,
        Err(e) => {
            r.refusal = Some(e.to_string());
            return r;
        }
    };
    let h = &elf.header;
    let class = h.ident.class;
    let d = derived(class);
    r.file_keys.push(format!(
        "class: {}",
        match class {
            Class::Elf32 => "ELF32",
            Class::Elf64 => "ELF64",
        }
    ));
    r.file_keys.push(format!(
        "byte order: {}",
        match h.ident.data {
            Data::Lsb => "LSB",
            Data::Msb => "MSB",
        }
    ));
    r.file_keys
        .push(format!("e_type: {}", type_label(h.e_type)));
    r.file_keys
        .push(format!("e_machine: {}", machine_label(h.machine)));
    r.file_keys
        .push(format!("OS ABI: {}", osabi_label(h.ident.osabi)));
    r.file_keys
        .push(format!("EI_ABIVERSION: {}", h.ident.abi_version));

    for b in check_header_sizes(h.ehsize, h.phentsize, h.phnum, h.shentsize, h.shoff, d) {
        r.problems.push(b);
    }
    if h.phnum == 0 {
        r.file_keys.push("no program headers".into());
    }
    if h.shoff == 0 {
        r.file_keys.push("no section header table".into());
    }
    if h.shnum == 0 && h.shoff != 0 {
        r.file_keys
            .push("escape: e_shnum = 0 with e_shoff != 0".into());
    }
    if h.shstrndx == 0xffff {
        r.file_keys.push("escape: e_shstrndx = 0xffff".into());
    }
    if h.phnum == 0xffff {
        r.file_keys.push("escape: e_phnum = 0xffff".into());
    }

    // Program headers.
    let mut counts = [0u64; 4]; // program headers, LOAD segments, sections, NOTE sections
    match elf.program_headers() {
        Ok(phs) => {
            counts[0] = phs.len();
            for ph in phs.iter() {
                let name = ph
                    .type_name_for_machine(h.machine)
                    .map_or_else(|| format!("0x{:x}", ph.p_type), str::to_owned);
                counts[1] += u64::from(ph.p_type == elfobjkit::phdr::PT_LOAD);
                r.item_keys.push((format!("segment type: {name}"), 1));
                if let Err(e) = elf.segment_bytes(&ph) {
                    r.failures.push(format!("segment_bytes ({name}): {e}"));
                }
            }
        }
        Err(e) => r.failures.push(format!("program_headers: {e}")),
    }
    match elf.interp() {
        Ok(Some(i)) => {
            r.file_keys.push("has PT_INTERP".into());
            if i.is_empty() {
                r.item_keys.push(("PT_INTERP with an empty path".into(), 1));
            }
        }
        Ok(None) => {}
        Err(e) => r.failures.push(format!("interp: {e}")),
    }

    // Sections.
    match elf.section_headers() {
        Ok(shs) => {
            if !shs.is_empty() {
                r.file_keys.push("has section headers".into());
            }
            let mut compressed = false;
            counts[2] = shs.len();
            for (i, sh) in (0u32..).zip(shs.iter()) {
                let tname = sh
                    .type_name()
                    .map_or_else(|| format!("0x{:x}", sh.sh_type), str::to_owned);
                counts[3] += u64::from(sh.sh_type == elfobjkit::shdr::SHT_NOTE);
                r.item_keys.push((format!("section type: {tname}"), 1));
                if let Err(e) = elf.section_bytes(&sh) {
                    r.failures
                        .push(format!("section_bytes #{i} ({tname}): {e}"));
                }
                if i != 0 {
                    match elf.section_name(&sh) {
                        Ok(Some(_)) => {}
                        Ok(None) => r.item_keys.push(("section without a name table".into(), 1)),
                        Err(e) => r.failures.push(format!("section_name #{i} ({tname}): {e}")),
                    }
                }
                match elf.compression(&sh) {
                    Ok(Some(c)) => {
                        compressed = true;
                        r.item_keys.push((
                            format!(
                                "compressed section ch_type: {}",
                                c.type_name()
                                    .map_or_else(|| c.ch_type.to_string(), str::to_owned)
                            ),
                            1,
                        ));
                    }
                    Ok(None) => {
                        if sh.flags & SHF_COMPRESSED != 0 {
                            r.item_keys
                                .push(("SHF_COMPRESSED on a NOBITS section".into(), 1));
                        }
                    }
                    Err(e) => r.failures.push(format!("compression #{i} ({tname}): {e}")),
                }
                if let Err(e) = elf.group(&sh) {
                    r.failures.push(format!("group #{i}: {e}"));
                }
                let _ = elf.linked_section(&sh);
                let _ = elf.info_section(&sh);
                match sh.sh_type {
                    SHT_SYMTAB | SHT_DYNSYM => {
                        if let Some(m) = check_sym_entsize(sh.entsize, d) {
                            r.problems.push(format!("section #{i} ({tname}): {m}"));
                        }
                    }
                    SHT_REL | SHT_RELA | SHT_DYNAMIC => {
                        // Recorded, not asserted: the derived entry sizes of E2 for these are statistics here.
                        let (e32, e64) = match sh.sh_type {
                            SHT_RELA => (12, 24),
                            _ => (8, 16),
                        };
                        let want = if class == Class::Elf32 { e32 } else { e64 };
                        if sh.entsize != 0 && sh.entsize != want {
                            r.item_keys
                                .push((format!("{tname} sh_entsize != {want}"), 1));
                        }
                    }
                    _ => {}
                }
            }
            if compressed {
                r.file_keys.push("has SHF_COMPRESSED sections".into());
            }
        }
        Err(e) => r.failures.push(format!("section_headers: {e}")),
    }

    analyze_m3(&elf, &mut r);

    r.summary = format!(
        "phnum={} loads={} shnum={} notes={}",
        counts[0], counts[1], counts[2], counts[3]
    );
    for v in elf.violations() {
        let k = format!("violation: {}", variant_name(&format!("{v:?}")));
        r.file_keys.push(k.clone());
        r.item_keys.push((k, 1));
        r.failures.push(format!("violation (detail): {v:?}"));
    }
    r
}

/// Reads a whole file in 8 MiB pieces: a single large `ReadFile` over a network redirector (the `\\wsl$` share) can fail
/// with "out of memory".
fn read_chunked(path: &Path) -> std::io::Result<Vec<u8>> {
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

fn walk(dir: &Path, out: &mut Vec<PathBuf>, skipped_links: &mut u64, unreadable: &mut Vec<String>) {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => {
            unreadable.push(format!("{}: {e}", dir.display()));
            return;
        }
    };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
    entries.sort_by_key(fs::DirEntry::file_name);
    for e in entries {
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            *skipped_links += 1;
        } else if ft.is_dir() {
            walk(&e.path(), out, skipped_links, unreadable);
        } else if ft.is_file() {
            out.push(e.path());
        }
    }
}

struct Run {
    dir: String,
    regular_files: usize,
    skipped_links: u64,
    not_elf: usize,
    unreadable: Vec<String>,
    results: Vec<FileResult>,
}

fn run(dir: &Path) -> Run {
    let mut files = Vec::new();
    let mut skipped_links = 0;
    let mut unreadable = Vec::new();
    walk(dir, &mut files, &mut skipped_links, &mut unreadable);
    let max: usize = std::env::var("ELFOBJKIT_REAL_MAX_FILES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(usize::MAX);
    let regular_files = files.len();
    let next = AtomicUsize::new(0);
    let measured = AtomicUsize::new(0);
    let not_elf = AtomicUsize::new(0);
    let results = Mutex::new(Vec::new());
    let unread = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(path) = files.get(i) else { break };
                    if measured.load(Ordering::Relaxed) >= max {
                        break;
                    }
                    let mut magic = [0u8; 4];
                    let head = fs::File::open(path).and_then(|mut f| f.read_exact(&mut magic));
                    match head {
                        Ok(()) if magic == [0x7f, b'E', b'L', b'F'] => {}
                        Ok(()) => {
                            not_elf.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        // Shorter than four bytes: not ELF.
                        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                            not_elf.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        Err(e) => {
                            unread
                                .lock()
                                .unwrap()
                                .push(format!("{}: {e}", path.display()));
                            continue;
                        }
                    }
                    measured.fetch_add(1, Ordering::Relaxed);
                    match read_chunked(path) {
                        Ok(bytes) => {
                            let res = analyze(path, &bytes);
                            results.lock().unwrap().push(res);
                        }
                        Err(e) => unread
                            .lock()
                            .unwrap()
                            .push(format!("{}: {e}", path.display())),
                    }
                }
            });
        }
    });
    let mut results = results.into_inner().unwrap();
    results.sort_by(|a, b| a.path.cmp(&b.path));
    unreadable.extend(unread.into_inner().unwrap());
    Run {
        dir: dir.display().to_string(),
        regular_files,
        skipped_links,
        not_elf: not_elf.load(Ordering::Relaxed),
        unreadable,
        results,
    }
}

fn report(run: &Run) -> String {
    let mut file_counts: BTreeMap<&str, (u64, Vec<&str>)> = BTreeMap::new();
    let mut item_counts: BTreeMap<&str, u64> = BTreeMap::new();
    for r in &run.results {
        if r.refusal.is_some() {
            continue;
        }
        let mut keys: Vec<&String> = r.file_keys.iter().collect();
        keys.sort();
        keys.dedup();
        for k in keys {
            let e = file_counts.entry(k).or_default();
            e.0 += 1;
            if e.1.len() < 3 {
                e.1.push(&r.path);
            }
        }
        for (k, n) in &r.item_keys {
            *item_counts.entry(k).or_default() += n;
        }
    }
    let refused: Vec<_> = run.results.iter().filter(|r| r.refusal.is_some()).collect();
    let mut s = String::new();
    let _ = writeln!(s, "elfobjkit real-file measurement");
    let _ = writeln!(s, "directory: {}", run.dir);
    let _ = writeln!(s, "regular files seen: {}", run.regular_files);
    let _ = writeln!(s, "symbolic links not followed: {}", run.skipped_links);
    let _ = writeln!(
        s,
        "regular files that are not ELF (magic differs or under 4 bytes): {}",
        run.not_elf
    );
    let _ = writeln!(s, "ELF files (magic matches): {}", run.results.len());
    let _ = writeln!(s, "  refused by Elf::parse: {}", refused.len());
    let _ = writeln!(s, "unreadable: {}", run.unreadable.len());
    let _ = writeln!(
        s,
        "\n== per file (counted once per file; up to 3 examples) =="
    );
    for (k, (n, ex)) in &file_counts {
        let _ = writeln!(s, "{n:>7}  {k}   e.g. {}", ex.join("  |  "));
    }
    let _ = writeln!(s, "\n== per item (sections, segments, occurrences) ==");
    for (k, n) in &item_counts {
        let _ = writeln!(s, "{n:>7}  {k}");
    }
    let _ = writeln!(s, "\n== refusals (Elf::parse returned an error) ==");
    for r in &refused {
        let _ = writeln!(s, "{}: {}", r.path, r.refusal.as_deref().unwrap_or(""));
    }
    let _ = writeln!(s, "\n== unreadable ==");
    for u in &run.unreadable {
        let _ = writeln!(s, "{u}");
    }
    let _ = writeln!(
        s,
        "\n== failures after a successful parse (access errors; violation details) =="
    );
    let mut fcount: BTreeMap<String, (u64, Vec<&str>)> = BTreeMap::new();
    for r in &run.results {
        for f in &r.failures {
            let e = fcount.entry(f.clone()).or_default();
            e.0 += 1;
            if e.1.len() < 3 {
                e.1.push(&r.path);
            }
        }
    }
    let mut shown = 0;
    for (k, (n, ex)) in &fcount {
        shown += 1;
        if shown > 400 {
            let _ = writeln!(s, "... {} more distinct lines", fcount.len() - 400);
            break;
        }
        let _ = writeln!(s, "{n:>7}  {k}   e.g. {}", ex.join("  |  "));
    }
    let _ = writeln!(
        s,
        "
== per file summary (this crate's counts) =="
    );
    for r in run.results.iter().filter(|r| r.refusal.is_none()) {
        let _ = writeln!(s, "{}: {}", r.path, r.summary);
    }
    let _ = writeln!(
        s,
        "\n== assertion problems (entry sizes and symbol entsize) =="
    );
    for r in &run.results {
        for p in &r.problems {
            let _ = writeln!(s, "{}: {p}", r.path);
        }
    }
    s
}

fn gated_dir() -> PathBuf {
    std::env::var_os("ELFOBJKIT_REAL_DIR")
        .map(PathBuf::from)
        .expect("ELFOBJKIT_REAL_DIR is not set: the real-file measurement (measure.wsl) cannot run")
}

fn measured(dir: &Path) -> &'static Run {
    static RUN: OnceLock<Run> = OnceLock::new();
    RUN.get_or_init(|| {
        let run = run(dir);
        if let Some(p) = std::env::var_os("ELFOBJKIT_REAL_REPORT") {
            fs::write(&p, report(&run)).expect("write the report");
        }
        eprintln!(
            "measured {} ELF files under {} ({} refused)",
            run.results.len(),
            run.dir,
            run.results.iter().filter(|r| r.refusal.is_some()).count()
        );
        run
    })
}

#[test]
#[ignore = "needs ELFOBJKIT_REAL_DIR"]
fn every_elf_file_in_the_directory_reads() {
    let dir = gated_dir();
    let run = measured(&dir);
    assert!(
        !run.results.is_empty(),
        "no ELF file under {}: the measurement measured nothing",
        run.dir
    );
    assert_all_read(run);
}

#[test]
#[ignore = "needs ELFOBJKIT_REAL_DIR"]
fn entry_sizes_match_the_derived_structure_sizes() {
    let dir = gated_dir();
    let run = measured(&dir);
    let mut bad = Vec::new();
    for r in &run.results {
        for p in &r.problems {
            bad.push(format!("{}: {p}", r.path));
        }
    }
    assert!(
        bad.is_empty(),
        "{} derived-size mismatches (E2):\n{}",
        bad.len(),
        bad.iter().take(50).cloned().collect::<Vec<_>>().join("\n")
    );
}

/// The size checks can fail: a wrong derived size is reported (always runs, needs no real file).
#[test]
fn entry_size_checks_fail_on_a_wrong_derived_size() {
    let ok = check_header_sizes(64, 56, 9, 64, 0x1000, DERIVED64);
    assert!(ok.is_empty(), "{ok:?}");
    let wrong = Derived {
        phdr: 54,
        ..DERIVED64
    };
    let bad = check_header_sizes(64, 56, 9, 64, 0x1000, wrong);
    assert_eq!(bad, ["e_phentsize 56 != derived 54"]);
    let wrong = Derived {
        ehdr: 60,
        shdr: 60,
        ..DERIVED64
    };
    assert_eq!(check_header_sizes(64, 56, 9, 64, 0x1000, wrong).len(), 2);
    // Absent tables are not checked.
    assert_eq!(check_header_sizes(64, 0, 0, 0, 0, DERIVED64).len(), 0);
    assert!(check_sym_entsize(24, DERIVED64).is_none());
    assert!(check_sym_entsize(0, DERIVED64).is_none());
    assert!(check_sym_entsize(16, DERIVED64).is_some());
    assert!(check_sym_entsize(24, DERIVED32).is_some());
}

/// Sum of an item key over every measured file.
fn item_total(run: &Run, key: &str) -> u64 {
    run.results
        .iter()
        .flat_map(|r| r.item_keys.iter())
        .filter(|(k, _)| k == key)
        .map(|(_, n)| *n)
        .sum()
}

#[test]
#[ignore = "needs ELFOBJKIT_REAL_DIR"]
fn note_padding_reading_consumes_real_sections_exactly() {
    let dir = gated_dir();
    let run = measured(&dir);
    // Every note section and segment: the hand walk (independent of the crate) with the declared alignment ends exactly
    // at its end, and the crate's default walk yields the same notes (A3).
    let total = item_total(run, "note sources");
    for key in [
        "note sources",
        "note sources consumed exactly: declared alignment",
        "note sources consumed exactly: by class",
        "note sources consumed exactly: unit 4",
        "note sources consumed exactly: unit 8",
        "notes in note sources",
    ] {
        eprintln!("{key}: {}", item_total(run, key));
    }
    for class in ["ELF32", "ELF64"] {
        for align in [0, 1, 4, 8, 16] {
            let n = item_total(
                run,
                &format!("note sources ({class}, declared alignment {align})"),
            );
            eprintln!("{class} declared alignment {align}: {n}");
        }
        for setting in ["declared", "gabi", "4", "8"] {
            let key = format!("note walk errors with padding {setting} ({class})");
            eprintln!("{key}: {}", item_total(run, &key));
        }
    }
    assert!(
        total > 0,
        "no note section or segment: nothing was measured"
    );
    let bad: Vec<String> = run
        .results
        .iter()
        .flat_map(|r| {
            r.problems_notes
                .iter()
                .map(move |p| format!("{}: {p}", r.path))
        })
        .collect();
    assert!(
        bad.is_empty(),
        "{} of {total} note sources not read by the declared-alignment rule:\n{}",
        bad.len(),
        bad.iter().take(50).cloned().collect::<Vec<_>>().join("\n")
    );
}

#[test]
#[ignore = "needs ELFOBJKIT_REAL_DIR"]
fn refusals_in_the_real_run_are_justified() {
    let dir = gated_dir();
    let run = measured(&dir);
    assert_all_read(run);
}

/// Nothing is refused and nothing fails to read. Violations are reported separately and are listed in the report with
/// their file names (docs/sources.md, "Real files").
fn assert_all_read(run: &Run) {
    let refused: Vec<_> = run
        .results
        .iter()
        .filter(|r| r.refusal.is_some())
        .map(|r| r.path.clone())
        .collect();
    assert!(
        refused.is_empty(),
        "files refused by Elf::parse: {refused:?}"
    );
    let errors: Vec<String> = run
        .results
        .iter()
        .flat_map(|r| r.failures.iter().map(move |f| format!("{}: {f}", r.path)))
        .filter(|f| !f.contains("violation (detail)"))
        .collect();
    assert!(
        errors.is_empty(),
        "{} unjustified access errors:
{}",
        errors.len(),
        errors.iter().take(20).cloned().collect::<Vec<_>>().join(
            "
"
        )
    );
}

#[test]
fn mutation_record_exists_for_every_closed_row() {
    // Always on (no real files needed): every `[ok]` row of ROADMAP.md has a line in a mutation record table.
    let roadmap =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("ROADMAP.md")).unwrap();
    let record_start = roadmap
        .find("## Mutation record")
        .expect("a Mutation record section");
    let (rows, record) = roadmap.split_at(record_start);
    let mut missing = Vec::new();
    for line in rows.lines().filter(|l| l.starts_with("| [ok] | `")) {
        let id = line["| [ok] | `".len()..].split('`').next().unwrap();
        if !record.contains(&format!("| `{id}` |")) {
            missing.push(id.to_owned());
        }
    }
    assert!(
        missing.is_empty(),
        "closed rows without a mutation record line: {missing:?}"
    );
}
