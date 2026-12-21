//! `--recover`: the `kallsyms` and `__ksymtab`/`__kcrctab` reports, plus `init_uts_ns`, the embedded
//! configuration and the version agreement. Read-only. Every recovered table says how it was found (`method`:
//! `header` for documented ELF fields, `heuristic` for a search) and which checks passed. A full list is written
//! only when asked for, one record at a time.

use crate::json::{banner_block, string};
use crate::text::escape_bytes;
use std::fmt::Write as _;
use std::io::{self, Write};
use vmlinuxkit::{
    AddressEncoding, Agreement, Arch, Banner, CrcState, Endian, EntryLayout, Error, IkConfig,
    Kallsyms, KallsymsError, Kind, KsymImage, Ksymtab, Layout, Mapping, Method, Report, SeqsCheck,
    Uki, UtsName, VersionAgreement, Vmlinux, find_banner, find_ikconfig, find_uts_name,
    find_uts_names, version_agreement,
};

/// The most bytes of one recovered name that are written (`KSYM_NAME_LEN`). The search refuses longer names;
/// this bound holds whatever the library hands over, and a name it cuts is marked.
const MAX_NAME_OUT: usize = 512;

/// What to print beyond the summary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Lists {
    /// Every `kallsyms` symbol.
    pub symbols: bool,
    /// Every export.
    pub exports: bool,
}

/// Why there is no export table.
enum NoExports {
    /// A raw image that does not say its word size or byte order.
    Unknown,
    Failed(Error),
}

struct Exports<'a> {
    table: Ksymtab<'a>,
    /// Why the section headers could not be used, when that was not simply their absence.
    sections_issue: Option<Error>,
}

/// Everything `--recover` looks for in one image.
pub struct Recovery<'a> {
    kallsyms: Result<Kallsyms<'a>, KallsymsError>,
    exports: Result<Exports<'a>, NoExports>,
    uts: Option<UtsName<'a>>,
    uts_copies: usize,
    ikconfig: Result<IkConfig<'a>, Error>,
    /// The banner of a file that is not an ELF `vmlinux`; the report itself already carries that one.
    banner: Option<Banner<'a>>,
    agreement: VersionAgreement,
    /// The kernel inside the file is compressed, so a search over the file cannot see its tables.
    compressed: bool,
}

/// The ELF `e_machine` of an architecture, for the layouts a search has to try.
fn machine(arch: Option<Arch>, bits: u8) -> Option<u16> {
    Some(match arch? {
        Arch::X86 if bits == 32 => 3,
        Arch::X86 => 62,
        Arch::Arm => 40,
        Arch::Arm64 => 183,
        Arch::RiscV => 243,
        Arch::LoongArch => 258,
        Arch::Other(m) => m,
        _ => return None,
    })
}

fn exports<'a>(
    r: &Report<'a>,
    data: &'a [u8],
    kallsyms: Option<&Kallsyms<'a>>,
) -> Result<Exports<'a>, NoExports> {
    if r.kind == Kind::Elf {
        let sections_issue = match Ksymtab::from_sections(data) {
            Ok(table) => {
                return Ok(Exports {
                    table,
                    sections_issue: None,
                });
            }
            Err(Error::Missing) => None,
            Err(e) => Some(e),
        };
        let vm = Vmlinux::parse(data).map_err(NoExports::Failed)?;
        let image = KsymImage::from_vmlinux(data, &vm).map_err(NoExports::Failed)?;
        let table = Ksymtab::search(&image).map_err(NoExports::Failed)?;
        return Ok(Exports {
            table,
            sections_issue,
        });
    }
    // A raw image: the header says the word size and byte order, else a found symbol table does.
    let evidence = kallsyms.map(Kallsyms::evidence);
    let bits = r
        .bits
        .or_else(|| evidence.map(|e| e.pointer_bytes * 8))
        .ok_or(NoExports::Unknown)?;
    let endian = r
        .endian
        .or_else(|| evidence.map(|e| e.endian))
        .ok_or(NoExports::Unknown)?;
    let memory = r.arm64.as_ref().map_or(0, |a| a.image_size);
    // A table that stores absolute addresses (a 32-bit ARM kernel) says where the image is linked; absolute
    // export entries need that base. Place-relative tables do not depend on it.
    let base = kallsyms
        .filter(|k| k.evidence().mapping == Mapping::Stored)
        .and_then(Kallsyms::text_address)
        .unwrap_or(0);
    // Exported variables can live in `.bss`, past the file's bytes; `_end` says how far memory goes.
    let memory = if base != 0 {
        kallsyms
            .and_then(|k| k.lookup(b"_end"))
            .and_then(|s| s.address.checked_sub(base))
            .map_or(memory, |m| m.max(memory))
    } else {
        memory
    };
    let image = KsymImage::flat(data, base, memory, bits, endian, machine(r.arch, bits))
        .map_err(NoExports::Failed)?;
    let table = Ksymtab::search(&image).map_err(NoExports::Failed)?;
    Ok(Exports {
        table,
        sections_issue: None,
    })
}

impl<'a> Recovery<'a> {
    pub fn gather(r: &Report<'a>, data: &'a [u8]) -> Self {
        let kallsyms = Kallsyms::find(data);
        let exports = exports(r, data, kallsyms.as_ref().ok());
        let banner = find_banner(data);
        let uts = find_uts_name(data);
        let uname = Uki::parse(data)
            .ok()
            .and_then(|u| u.profile(0).ok())
            .and_then(|p| p.uname())
            .map(vmlinuxkit::Text::raw);
        let header = r.x86.as_ref().and_then(|x| x.version_string);
        let agreement = version_agreement(header, banner.as_ref(), uts.as_ref(), uname);
        Self {
            kallsyms,
            exports,
            uts,
            uts_copies: find_uts_names(data).count(),
            ikconfig: find_ikconfig(data),
            banner: banner.filter(|_| r.kind != Kind::Elf),
            agreement,
            compressed: matches!(
                r.kind,
                Kind::X86Boot | Kind::Zboot | Kind::Compressed(_) | Kind::Uki | Kind::ArmZImage
            ),
        }
    }

    /// The pairs of the version agreement that compared something.
    fn pairs(&self) -> impl Iterator<Item = (&'static str, &'static str)> {
        let a = &self.agreement;
        [
            ("header_banner", a.header_banner),
            ("header_uts", a.header_uts),
            ("header_uname", a.header_uname),
            ("banner_uts", a.banner_uts),
            ("banner_uname", a.banner_uname),
            ("uts_uname", a.uts_uname),
        ]
        .into_iter()
        .filter_map(|(name, x)| match x {
            Agreement::Agree => Some((name, "agree")),
            Agreement::Disagree => Some((name, "disagree")),
            Agreement::Absent => None,
        })
    }
}

fn layout_name(l: Layout) -> &'static str {
    match l {
        Layout::AddressesFirst => "addresses-first",
        Layout::CountFirst => "count-first",
        _ => "other",
    }
}

fn encoding_name(e: AddressEncoding) -> &'static str {
    match e {
        AddressEncoding::Absolute => "absolute",
        AddressEncoding::BaseRelative => "base-relative",
        AddressEncoding::BaseRelativePercpu => "base-relative-percpu",
        AddressEncoding::PlaceRelative => "place-relative",
        AddressEncoding::Absolute32 => "absolute-32",
        _ => "other",
    }
}

fn seqs_name(s: SeqsCheck) -> &'static str {
    match s {
        SeqsCheck::Verified => "verified",
        SeqsCheck::Mismatch => "mismatch",
        SeqsCheck::Absent => "absent",
        _ => "other",
    }
}

fn mapping_name(m: Mapping) -> &'static str {
    match m {
        Mapping::ElfSegments => "elf-segments",
        Mapping::CallerBase => "caller-base",
        Mapping::Stored => "stored",
        Mapping::ImageRelative => "image-relative",
        _ => "other",
    }
}

fn endian_name(e: Endian) -> &'static str {
    match e {
        Endian::Big => "big",
        Endian::Little => "little",
        _ => "other",
    }
}

fn entry_name(l: EntryLayout) -> &'static str {
    match l {
        EntryLayout::Prel32Namespace => "prel32-namespace",
        EntryLayout::Prel32 => "prel32",
        EntryLayout::AbsoluteNamespace => "absolute-namespace",
        EntryLayout::Absolute => "absolute",
        _ => "other",
    }
}

fn method_name(m: Method) -> &'static str {
    match m {
        Method::Sections => "header",
        _ => "heuristic",
    }
}

fn crc_name(c: CrcState) -> &'static str {
    match c {
        CrcState::Found => "found",
        CrcState::Absent => "absent",
        CrcState::Unrecognised => "unrecognised",
        _ => "other",
    }
}

/// The checks a `kallsyms` table passed: all of them hold for every table the search returns, except the name
/// index, which is listed only when it was verified.
fn kallsyms_checks(k: &Kallsyms<'_>) -> Vec<&'static str> {
    let mut v = vec![
        "token-index-strictly-rising",
        "token-table-matches-index",
        "markers-and-count-agree",
        "addresses-never-decrease",
    ];
    if k.evidence().seqs == SeqsCheck::Verified {
        v.push("name-index-in-name-order");
    }
    v
}

fn export_checks(m: Method) -> &'static [&'static str] {
    match m {
        Method::Sections => &["whole-entries", "entries-resolve", "names-sorted"],
        _ => &[
            "entries-resolve",
            "names-sorted",
            "run-of-at-least-8",
            "names-in-exported-string-block",
        ],
    }
}

fn crc_checks(t: &Ksymtab<'_>) -> &'static [&'static str] {
    match (t.method(), t.crc_state()) {
        (Method::Sections, CrcState::Found) => &["crc-section-holds-one-word-per-entry"],
        (Method::Sections, CrcState::Absent) => &["no-crc-section-or-symbols"],
        (Method::Sections, _) => &[],
        (_, CrcState::Found) => &[
            "array-fits-between-entries-and-strings",
            "words-nonzero-and-varied-or-relative",
        ],
        (_, CrcState::Absent) => &["no-room-for-an-array-before-the-strings"],
        _ => &[],
    }
}

/// The first `MAX_NAME_OUT` bytes of a name and whether there were more.
fn capped(bytes: impl Iterator<Item = u8>) -> (Vec<u8>, bool) {
    let mut v: Vec<u8> = bytes.take(MAX_NAME_OUT + 1).collect();
    let cut = v.len() > MAX_NAME_OUT;
    v.truncate(MAX_NAME_OUT);
    (v, cut)
}

fn js(o: &mut String, b: &[u8]) {
    string(o, &String::from_utf8_lossy(b));
}

fn js_array(o: &mut String, items: &[&str]) {
    o.push('[');
    for (i, s) in items.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        string(o, s);
    }
    o.push(']');
}

fn opt_num<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map_or_else(|| "null".to_string(), |v| v.to_string())
}

#[allow(clippy::many_single_char_names)] // w, r, k, e, t, o: the usual names of these
fn kallsyms_json(w: &mut impl Write, r: &Recovery<'_>, lists: Lists) -> io::Result<()> {
    let k = match &r.kallsyms {
        Ok(k) => k,
        Err(e) => {
            let mut o = String::from("{\"found\":false,\"method\":\"heuristic\",\"reason\":");
            string(&mut o, &e.to_string());
            if r.compressed {
                o.push_str(",\"note\":\"the kernel in this file is compressed\"");
            }
            o.push('}');
            return w.write_all(o.as_bytes());
        }
    };
    let e = k.evidence();
    let t = k.table_offsets();
    let mut o = format!(
        "{{\"found\":true,\"method\":\"heuristic\",\"symbols\":{},\"text_address\":",
        k.len()
    );
    match k.text_address() {
        Some(a) => {
            let _ = write!(o, "\"{a:#x}\"");
        }
        None => o.push_str("null"),
    }
    let _ = write!(
        o,
        ",\"evidence\":{{\"layout\":\"{}\",\"encoding\":\"{}\",\"endian\":\"{}\",\"pointer_bytes\":{},\"count_bytes\":{},\"name_index\":\"{}\",\"relative_base\":{},\"address_mapping\":\"{}\",\"address_hypotheses\":{},\"checks\":",
        layout_name(e.layout),
        encoding_name(e.encoding),
        endian_name(e.endian),
        e.pointer_bytes,
        e.count_bytes,
        seqs_name(e.seqs),
        e.relative_base
            .map_or_else(|| "null".to_string(), |b| format!("\"{b:#x}\"")),
        mapping_name(e.mapping),
        e.hypotheses
    );
    js_array(&mut o, &kallsyms_checks(k));
    let _ = write!(
        o,
        "}},\"offsets\":{{\"num_syms\":{},\"names\":{},\"markers\":{},\"token_table\":{},\"token_index\":{},\"addresses\":{},\"relative_base\":{},\"seqs_of_names\":{}}}",
        t.num_syms,
        t.names,
        t.markers,
        t.token_table,
        t.token_index,
        t.addresses,
        opt_num(t.relative_base),
        opt_num(t.seqs_of_names)
    );
    w.write_all(o.as_bytes())?;
    if lists.symbols {
        w.write_all(b",\"list\":[")?;
        for s in k.symbols() {
            let (name, cut) = capped(s.name.bytes());
            let mut o = String::from(if s.index == 0 { "{" } else { ",{" });
            let _ = write!(o, "\"address\":\"{:#x}\",\"type\":", s.address);
            string(&mut o, s.kind.encode_utf8(&mut [0; 4]));
            o.push_str(",\"name\":");
            js(&mut o, &name);
            if cut {
                o.push_str(",\"name_truncated\":true");
            }
            o.push('}');
            w.write_all(o.as_bytes())?;
        }
        w.write_all(b"]")?;
    }
    w.write_all(b"}")
}

#[allow(clippy::many_single_char_names)]
fn ksymtab_json(w: &mut impl Write, r: &Recovery<'_>, lists: Lists) -> io::Result<()> {
    let found = match &r.exports {
        Ok(x) => x,
        Err(why) => {
            let mut o = String::from("{\"found\":false,\"reason\":");
            match why {
                NoExports::Unknown => string(
                    &mut o,
                    "not searched: the image does not say its word size and byte order",
                ),
                NoExports::Failed(e) => string(&mut o, &e.to_string()),
            }
            if r.compressed {
                o.push_str(",\"note\":\"the kernel in this file is compressed\"");
            }
            o.push('}');
            return w.write_all(o.as_bytes());
        }
    };
    let t = &found.table;
    let mut o = format!(
        "{{\"found\":true,\"method\":\"{}\",\"exports\":{},\"layout\":\"{}\",\"entry_size\":{},\"tables\":[",
        method_name(t.method()),
        t.len(),
        entry_name(t.layout()),
        t.entry_size()
    );
    for (i, x) in t.tables().iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        let _ = write!(
            o,
            "{{\"offset\":{},\"vaddr\":\"{:#x}\",\"count\":{},\"gpl_only\":{},\"crc_offset\":{},\"flags_offset\":{}}}",
            x.offset,
            x.vaddr,
            x.count,
            opt_num(x.gpl),
            opt_num(x.crc),
            opt_num(x.flags)
        );
    }
    o.push_str("],\"strings\":");
    match t.strings_range() {
        Some(s) => {
            let _ = write!(o, "{{\"offset\":{},\"length\":{}}}", s.start, s.len());
        }
        None => o.push_str("null"),
    }
    o.push_str(",\"evidence\":{\"found_by\":");
    string(
        &mut o,
        if t.method() == Method::Sections {
            "sections"
        } else {
            "search"
        },
    );
    o.push_str(",\"checks\":");
    js_array(&mut o, export_checks(t.method()));
    if t.method() == Method::Search {
        let _ = write!(o, ",\"stray_entries\":{}", t.stray_entries());
    }
    if let Some(e) = found.sections_issue {
        o.push_str(",\"sections_issue\":");
        string(&mut o, &e.to_string());
    }
    let _ = write!(
        o,
        "}},\"kcrctab\":{{\"state\":\"{}\",\"method\":\"{}\",\"evidence\":{{\"checks\":",
        crc_name(t.crc_state()),
        method_name(t.method())
    );
    js_array(&mut o, crc_checks(t));
    o.push_str("}}");
    w.write_all(o.as_bytes())?;
    if lists.exports {
        w.write_all(b",\"list\":[")?;
        for (i, x) in t.exports().enumerate() {
            let mut o = String::from(if i == 0 { "{" } else { ",{" });
            o.push_str("\"name\":");
            js(&mut o, x.name);
            let _ = write!(o, ",\"value\":\"{:#x}\",\"namespace\":", x.value);
            match x.namespace {
                Some(n) => js(&mut o, n),
                None => o.push_str("null"),
            }
            let crc = x
                .crc
                .map_or_else(|| "null".to_string(), |c| format!("\"{c:#010x}\""));
            let _ = write!(o, ",\"crc\":{crc},\"gpl_only\":{}}}", opt_num(x.gpl_only));
            w.write_all(o.as_bytes())?;
        }
        w.write_all(b"]")?;
    }
    w.write_all(b"}")
}

fn metadata_json(o: &mut String, r: &Recovery<'_>) {
    if let Some(b) = &r.banner {
        banner_block(o, b);
    }
    o.push_str(",\"uts\":");
    match &r.uts {
        Some(u) => {
            let _ = write!(o, "{{\"method\":\"heuristic\",\"offset\":{}", u.offset);
            for (key, v) in [
                ("sysname", u.sysname),
                ("nodename", u.nodename),
                ("release", u.release),
                ("version", u.version),
                ("machine", u.machine),
                ("domainname", u.domainname),
            ] {
                let _ = write!(o, ",\"{key}\":");
                js(o, v);
            }
            let _ = write!(
                o,
                ",\"evidence\":{{\"copies\":{},\"build_number\":{},\"checks\":",
                r.uts_copies,
                u.is_complete()
            );
            js_array(
                o,
                &["six-nul-padded-fields", "sysname-linux", "domainname-none"],
            );
            o.push_str("}}");
        }
        None => o.push_str("null"),
    }
    o.push_str(",\"ikconfig\":");
    match &r.ikconfig {
        Ok(c) => {
            let _ = write!(
                o,
                "{{\"found\":true,\"method\":\"heuristic\",\"offset\":{},\"length\":{},\"text_size\":{},\"evidence\":{{\"inflated\":false,\"checks\":",
                c.offset,
                c.data.len(),
                c.trailer.isize
            );
            js_array(o, &["ikcfg-start", "gzip-header", "ikcfg-end"]);
            o.push_str("}}");
        }
        Err(e) => {
            o.push_str("{\"found\":false,\"method\":\"heuristic\",\"reason\":");
            string(o, &e.to_string());
            o.push('}');
        }
    }
    o.push_str(",\"version_agreement\":");
    if r.pairs().next().is_none() {
        o.push_str("null");
        return;
    }
    for (i, (name, v)) in r.pairs().enumerate() {
        let _ = write!(o, "{}\"{name}\":\"{v}\"", if i == 0 { '{' } else { ',' });
    }
    o.push('}');
}

/// Writes `,"recovery":{...}`, the last member of a file's object.
pub fn json(w: &mut impl Write, r: &Recovery<'_>, lists: Lists) -> io::Result<()> {
    w.write_all(b",\"recovery\":{\"kallsyms\":")?;
    kallsyms_json(w, r, lists)?;
    w.write_all(b",\"ksymtab\":")?;
    ksymtab_json(w, r, lists)?;
    let mut o = String::new();
    metadata_json(&mut o, r);
    o.push('}');
    w.write_all(o.as_bytes())
}

#[allow(clippy::many_single_char_names)]
fn kallsyms_text(w: &mut impl Write, r: &Recovery<'_>, lists: Lists) -> io::Result<()> {
    let k = match &r.kallsyms {
        Ok(k) => k,
        Err(e) => {
            writeln!(w, "  kallsyms: not found (searched): {e}")?;
            if r.compressed {
                writeln!(w, "    the kernel in this file is compressed")?;
            }
            return Ok(());
        }
    };
    let e = k.evidence();
    let t = k.table_offsets();
    writeln!(w, "  kallsyms (heuristic): {} symbols", k.len())?;
    if let Some(a) = k.text_address() {
        writeln!(w, "    text address: {a:#x}")?;
    }
    writeln!(
        w,
        "    layout: {}, {} addresses, {}-endian, {}-byte pointers, {}-byte counts",
        layout_name(e.layout),
        encoding_name(e.encoding),
        endian_name(e.endian),
        e.pointer_bytes,
        e.count_bytes
    )?;
    write!(w, "    addresses: {}", mapping_name(e.mapping))?;
    if let Some(b) = e.relative_base {
        write!(w, ", relative base {b:#x}")?;
    }
    writeln!(
        w,
        ", {} hypothesis(es) passed, name index {}",
        e.hypotheses,
        seqs_name(e.seqs)
    )?;
    writeln!(w, "    checks: {}", kallsyms_checks(k).join(", "))?;
    writeln!(
        w,
        "    tables: count {:#x}, names {:#x}, markers {:#x}, token table {:#x}, token index {:#x}, addresses {:#x}",
        t.num_syms, t.names, t.markers, t.token_table, t.token_index, t.addresses
    )?;
    if lists.symbols {
        for s in k.symbols() {
            let (name, cut) = capped(s.name.bytes());
            writeln!(
                w,
                "    {:0width$x} {} {}{}",
                s.address,
                escape_bytes(s.kind.encode_utf8(&mut [0; 4]).as_bytes()),
                escape_bytes(&name),
                if cut { " (name truncated)" } else { "" },
                width = usize::from(e.pointer_bytes) * 2
            )?;
        }
    }
    Ok(())
}

fn ksymtab_text(w: &mut impl Write, r: &Recovery<'_>, lists: Lists) -> io::Result<()> {
    let found = match &r.exports {
        Ok(x) => x,
        Err(why) => {
            match why {
                NoExports::Unknown => writeln!(
                    w,
                    "  ksymtab: not searched: the image does not say its word size and byte order"
                )?,
                NoExports::Failed(e) => writeln!(w, "  ksymtab: not found: {e}")?,
            }
            if r.compressed {
                writeln!(w, "    the kernel in this file is compressed")?;
            }
            return Ok(());
        }
    };
    let t = &found.table;
    writeln!(
        w,
        "  ksymtab ({}): {} exports, {} entries of {} bytes",
        method_name(t.method()),
        t.len(),
        entry_name(t.layout()),
        t.entry_size()
    )?;
    for x in t.tables() {
        let gpl = match x.gpl {
            Some(true) => ", GPL only",
            Some(false) => ", not GPL only",
            None => "",
        };
        writeln!(
            w,
            "    table at {:#x} (file {:#x}): {} entries{gpl}",
            x.vaddr, x.offset, x.count
        )?;
    }
    writeln!(w, "    checks: {}", export_checks(t.method()).join(", "))?;
    if t.stray_entries() > 0 {
        writeln!(
            w,
            "    warning: {} more entries look like exports but are in no table above; the list is probably incomplete",
            t.stray_entries()
        )?;
    }
    if let Some(e) = found.sections_issue {
        writeln!(w, "    warning: section headers not used: {e}")?;
    }
    let checks = crc_checks(t).join(", ");
    writeln!(
        w,
        "  kcrctab ({}): {}{}{checks}",
        method_name(t.method()),
        crc_name(t.crc_state()),
        if checks.is_empty() { "" } else { "; checks: " }
    )?;
    if lists.exports {
        for x in t.exports() {
            write!(w, "    {:#x} {}", x.value, escape_bytes(x.name))?;
            if let Some(n) = x.namespace {
                write!(w, " [{}]", escape_bytes(n))?;
            }
            if let Some(c) = x.crc {
                write!(w, " crc {c:#010x}")?;
            }
            if x.gpl_only == Some(true) {
                write!(w, " gpl")?;
            }
            writeln!(w)?;
        }
    }
    Ok(())
}

/// Writes the recovery lines of a file's text block.
pub fn text(w: &mut impl Write, r: &Recovery<'_>, lists: Lists) -> io::Result<()> {
    kallsyms_text(w, r, lists)?;
    ksymtab_text(w, r, lists)?;
    if let Some(b) = &r.banner {
        writeln!(w, "  banner (found by search): {}", escape_bytes(b.text))?;
    }
    match &r.uts {
        Some(u) => writeln!(
            w,
            "  uts (heuristic): {} {} {} {} ({} copies)",
            escape_bytes(u.sysname),
            escape_bytes(u.release),
            escape_bytes(u.version),
            escape_bytes(u.machine),
            r.uts_copies
        )?,
        None => writeln!(w, "  uts: not found (searched)")?,
    }
    match &r.ikconfig {
        Ok(c) => writeln!(
            w,
            "  ikconfig (heuristic): gzip at {:#x}, {} bytes, {} inflated (not inflated or checked here)",
            c.offset,
            c.data.len(),
            c.trailer.isize
        )?,
        Err(e) => writeln!(w, "  ikconfig: not found (searched): {e}")?,
    }
    let pairs: Vec<String> = r.pairs().map(|(n, v)| format!("{n} {v}")).collect();
    if !pairs.is_empty() {
        writeln!(w, "  version agreement: {}", pairs.join(", "))?;
    }
    Ok(())
}
