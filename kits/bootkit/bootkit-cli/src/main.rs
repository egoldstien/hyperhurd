//! `bootkit-cli <command> [--text] [--max-bytes N] <path>`
//!
//! Examines one boot artifact and prints the result: one line of JSON on stdout by default, or a
//! human view with `--text`. It **only reads**: it opens the one file given, read-only, never
//! boots, emulates, runs or installs anything, opens no other file and uses no network.
//!
//! Commands: `eltorito` (an ISO image: the El Torito boot record at sector 17 and its boot catalog; reads two
//! bounded ranges. Sector 17 is counted from the start of the image, with 2048-byte sectors. El Torito puts
//! the record at sector 17 of the **last session**, which is not looked for: on a multi-session image the
//! answer is about the first session), `sector` (the first sector of a disk or volume: MBR boot-code region facts;
//! when it is also a FAT volume boot record, the boot-code extent after the BPB is added as `fat_boot_code`, and with
//! the cargo feature `mbr-records` a block 0 that carries a 0xEE record beside other used records adds `hybrid_mbr`;
//! a sector that is neither gets exactly the fields it always had), `entry`
//! (a Boot Loader Specification Type #1 entry; boot counting is read from the file name), `sbat`
//! (`.sbat` or `SbatLevel` text, or a PE image, told by a leading `MZ` not followed by a comma: its `.sbat`
//! section is read; no such section is the error kind `missing_section` and two are `duplicate_section`, both
//! exit 2), `identify` (a PE image's Machine and Subsystem fields, as `win::identify` describes them: what the
//! header says, never whether the image is what its name claims or is trusted), `loader` (systemd-boot `loader.conf`), `grub` (a text scan of
//! `grub.cfg`), `grubenv` (the GRUB environment block: its variables, the free space at the end and where a
//! damaged record stopped the reading; the external block `env_block` may name is reported, never opened), `bcd` (not implemented: no hive reader exists yet, see `ROADMAP.md`).
//!
//! Input is bounded: at most `--max-bytes` (default 1 MiB, at most 16 MiB) are read, and a larger
//! file is a `limit` error (`grubenv` too: the usual block is 1024 bytes, and a larger file is not one a limit of
//! that size would let through; `sbat` on an image and `identify` read the whole file the same way, so an image over
//! the cap, often 1 MiB for a firmware boot manager, needs a larger `--max-bytes`); `sector` reads at most 4096 bytes, and `eltorito` its two
//! fixed ranges whatever `--max-bytes` says. Output is linear in the input: a
//! JSON string expands at most sixfold (control characters as `\u00XX`), and each parsed line adds
//! a fixed amount of structure.
//!
//! Exit codes: 0 success; 2 `invalid` input (kinds `invalid`, `missing_section`, `duplicate_section`; and a caught
//! panic, with a fixed message); 3 `limit`;
//! 4 `io` or `usage`; 5 `unsupported`. Failures print `{"ok":false,"error":{"kind":...,"message":...}}`.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::process::ExitCode;

use bootkit::{bls, eltorito, grub, loader, sbat, sector, vbr, win};

const DEFAULT_MAX: u64 = 1 << 20;
const HARD_MAX: u64 = 16 << 20;
const SECTOR_READ: u64 = 4096;
/// ISO 9660 logical sector size, assumed (ECMA-119 allows others; the usual value is 2048).
const ISO_SECTOR: u64 = 2048;
/// The boot record is at sector 17 of the last session (El Torito 1.0, section 2); it is read at sector 17 of
/// the image, so sessions after the first are not seen.
const BOOT_RECORD_SECTOR: u64 = 17;
/// The catalog is read from its first sector, at most this many bytes (128 records).
const CATALOG_READ: u64 = 4096;
/// The deepest `grub` indent of the human view; the depth is chosen by the input, and an indent per
/// level would make the output grow with the square of the input.
const MAX_INDENT: usize = 16;

struct Failure {
    kind: &'static str,
    message: String,
    code: u8,
}

fn fail(kind: &'static str, message: impl Into<String>, code: u8) -> Failure {
    Failure {
        kind,
        message: message.into(),
        code,
    }
}

/// A JSON string with the escapes RFC 8259 requires.
fn js(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn js_opt(s: Option<&str>) -> String {
    s.map_or_else(|| "null".to_string(), js)
}

fn js_list<'a>(items: impl Iterator<Item = &'a str>) -> String {
    let v: Vec<String> = items.map(js).collect();
    format!("[{}]", v.join(","))
}

fn ascii_view(b: &[u8]) -> String {
    b.iter()
        .map(|&c| {
            if (0x20..0x7F).contains(&c) {
                c as char
            } else {
                '.'
            }
        })
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// Bytes as text without loss: printable ASCII as written, a backslash as `\\\\` and every other byte as `\\xNN`.
fn escape_bytes(b: &[u8]) -> String {
    let mut o = String::with_capacity(b.len());
    for &c in b {
        match c {
            b'\\' => o.push_str("\\\\"),
            0x20..=0x7E => o.push(c as char),
            _ => {
                let _ = write!(o, "\\x{c:02x}");
            }
        }
    }
    o
}

fn read_bounded(path: &str, limit: u64, error_when_larger: bool) -> Result<Vec<u8>, Failure> {
    let meta = std::fs::metadata(path).map_err(|e| fail("io", e.to_string(), 4))?;
    if !meta.is_file() {
        return Err(fail("io", "not a regular file", 4));
    }
    let file = File::open(path).map_err(|e| fail("io", e.to_string(), 4))?;
    let mut buf = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| fail("io", e.to_string(), 4))?;
    if buf.len() as u64 > limit {
        if error_when_larger {
            return Err(fail("limit", format!("input larger than {limit} bytes"), 3));
        }
        buf.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    }
    Ok(buf)
}

/// The result of a command: the JSON object body and the human view.
struct Report {
    json: String,
    text: String,
}

fn cmd_sector(data: &[u8]) -> Result<Report, Failure> {
    let f = sector::facts(data).ok_or_else(|| fail("invalid", "fewer than 512 bytes", 2))?;
    let jump = format!("{:?}", f.jump);
    let extent = f
        .code_extent
        .map_or_else(|| "null".to_string(), |(a, b)| format!("[{a},{b}]"));
    let mut json = format!(
        "{{\"kind\":\"sector\",\"signature_ok\":{},\"jump\":{},\"oem_name_ascii\":{},\"oem_name_hex\":{},\"ntfs_oem\":{},\"disk_signature_field_hex\":{},\"code_extent\":{}",
        f.signature_ok,
        js(&jump),
        js(&ascii_view(&f.oem_name)),
        js(&hex(&f.oem_name)),
        f.ntfs_oem,
        js(&hex(&f.disk_signature_field)),
        extent
    );
    let mut text = format!(
        "signature 0xAA55: {}\njump: {jump}\noem name (offset 3): {} ({})\nNTFS oem id: {}\nfield at 440: {}\nnon-zero code in first 440 bytes: {}\n",
        if f.signature_ok { "yes" } else { "no" },
        ascii_view(&f.oem_name),
        hex(&f.oem_name),
        if f.ntfs_oem { "yes" } else { "no" },
        hex(&f.disk_signature_field),
        f.code_extent.map_or_else(
            || "none (all zero)".to_string(),
            |(a, b)| format!("offsets {a}..={b}")
        ),
    );
    // Added only when the sector is such a record, so every other sector prints what it always did.
    if let Ok(c) = vbr::fat_code(data) {
        let kind = format!("{:?}", c.kind);
        let extent = c
            .extent
            .map_or_else(|| "null".to_string(), |(a, b)| format!("[{a},{b}]"));
        let _ = write!(
            json,
            ",\"fat_boot_code\":{{\"kind\":{},\"code_start\":{},\"code_end\":{},\"extent\":{extent}}}",
            js(&kind),
            c.code_start,
            c.code_end
        );
        let _ = writeln!(
            text,
            "FAT volume boot record ({kind}): boot code {}..{}, non-zero code: {}",
            c.code_start,
            c.code_end,
            c.extent.map_or_else(
                || "none (all zero)".to_string(),
                |(a, b)| format!("offsets {a}..={b}")
            )
        );
    }
    #[cfg(feature = "mbr-records")]
    if let Some(h) = bootkit::mbr::hybrid(data) {
        add_hybrid(&mut json, &mut text, &h);
    }
    json.push('}');
    Ok(Report { json, text })
}

/// The hybrid-MBR report: where the 0xEE record is, the other used records and the first overlapping pair. Records
/// are described, never judged; the byte order of the two LBA fields is `diskkit`'s assumption (`docs/sources.md`).
#[cfg(feature = "mbr-records")]
fn add_hybrid(json: &mut String, text: &mut String, h: &bootkit::mbr::Hybrid) {
    let others: Vec<String> = h
        .others()
        .map(|(slot, r)| {
            format!(
                "{{\"slot\":{slot},\"os_type\":{},\"boot_indicator\":{},\"starting_lba\":{},\"size_in_lba\":{}}}",
                r.os_type, r.boot_indicator, r.starting_lba, r.size_in_lba
            )
        })
        .collect();
    let overlap = h
        .overlap
        .map_or_else(|| "null".to_string(), |(a, b)| format!("[{a},{b}]"));
    let _ = write!(
        json,
        ",\"hybrid_mbr\":{{\"protective_slot\":{},\"others\":[{}],\"overlap\":{overlap}}}",
        h.protective,
        others.join(",")
    );
    let _ = writeln!(
        text,
        "hybrid MBR: protective record in slot {}, {} other used record(s), overlap: {}",
        h.protective,
        h.others().count(),
        h.overlap.map_or_else(
            || "none found".to_string(),
            |(a, b)| format!("slots {a} and {b}")
        )
    );
    for (slot, r) in h.others() {
        let _ = writeln!(
            text,
            "  slot {slot}: type 0x{:02x}, start {}, size {}",
            r.os_type, r.starting_lba, r.size_in_lba
        );
    }
}

fn cmd_entry(data: &[u8], path: &str) -> Result<Report, Failure> {
    let e = bls::Entry::parse(data).map_err(|_| fail("invalid", "not valid UTF-8", 2))?;
    let name = std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let count = bls::parse_boot_count(name);
    let pairs: Vec<String> = e
        .pairs()
        .iter()
        .map(|(k, v)| format!("{{\"key\":{},\"value\":{}}}", js(k), js(v)))
        .collect();
    let images: Vec<String> = e
        .images()
        .iter()
        .map(|i| {
            format!(
                "{{\"kind\":{},\"value\":{}}}",
                js(&format!("{:?}", i.kind)),
                js(i.value)
            )
        })
        .collect();
    let unknown = js_list(e.unknown().map(|(k, _)| k));
    let counting = count.map_or_else(
        || "null".to_string(),
        |c| {
            format!(
                "{{\"tries_left\":{},\"tries_done\":{},\"bad\":{}}}",
                c.tries_left,
                c.tries_done,
                c.is_bad()
            )
        },
    );
    let json = format!(
        "{{\"kind\":\"entry\",\"title\":{},\"version\":{},\"images\":[{}],\"boot_counting\":{counting},\"unknown_keys\":{unknown},\"pairs\":[{}]}}",
        js_opt(e.get("title")),
        js_opt(e.get("version")),
        images.join(","),
        pairs.join(",")
    );
    let mut text = String::new();
    let _ = writeln!(text, "title: {}", e.get("title").unwrap_or("(none)"));
    let _ = writeln!(text, "version: {}", e.get("version").unwrap_or("(none)"));
    for i in e.images() {
        let _ = writeln!(
            text,
            "names {:?}: {} (not read; see vmlinuxkit)",
            i.kind, i.value
        );
    }
    if let Some(c) = count {
        let _ = writeln!(
            text,
            "boot counting: {} left, {} done{}",
            c.tries_left,
            c.tries_done,
            if c.is_bad() { " (bad)" } else { "" }
        );
    }
    for (k, v) in e.pairs() {
        let _ = writeln!(text, "  {k} = {v}");
    }
    Ok(Report { json, text })
}

fn read_at(path: &str, offset: u64, len: u64) -> Result<Vec<u8>, Failure> {
    let mut file = File::open(path).map_err(|e| fail("io", e.to_string(), 4))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| fail("io", e.to_string(), 4))?;
    let mut buf = Vec::new();
    file.take(len)
        .read_to_end(&mut buf)
        .map_err(|e| fail("io", e.to_string(), 4))?;
    Ok(buf)
}

fn cmd_eltorito(path: &str) -> Result<Report, Failure> {
    let meta = std::fs::metadata(path).map_err(|e| fail("io", e.to_string(), 4))?;
    if !meta.is_file() {
        return Err(fail("io", "not a regular file", 4));
    }
    let rec_bytes = read_at(path, BOOT_RECORD_SECTOR * ISO_SECTOR, ISO_SECTOR)?;
    let rec = eltorito::parse_boot_record(&rec_bytes).map_err(|e| {
        fail(
            "invalid",
            format!("no El Torito boot record at sector 17: {e:?}"),
            2,
        )
    })?;
    let cat_bytes = read_at(
        path,
        u64::from(rec.catalog_sector) * ISO_SECTOR,
        CATALOG_READ,
    )?;
    let cat = eltorito::parse_catalog(&cat_bytes)
        .map_err(|e| fail("invalid", format!("boot catalog: {e:?}"), 2))?;
    let entries: Vec<String> = cat
        .entries
        .iter()
        .map(|e| match e {
            eltorito::Entry::Boot(b) => format!(
                "{{\"type\":\"boot\",\"bootable\":{},\"media_type\":{},\"load_segment\":{},\"system_type\":{},\"sector_count\":{},\"load_rba\":{},\"section_entry\":{},\"continuation\":{},\"atapi_driver\":{},\"scsi_driver\":{},\"selection_criteria_type\":{},\"selection_criteria_hex\":{}}}",
                b.indicator == 0x88, b.media_type, b.load_segment, b.system_type, b.sector_count, b.load_rba, b.is_section_entry,
                b.continuation, b.atapi_driver, b.scsi_driver,
                b.selection_criteria_type.map_or_else(|| "null".to_string(), |t| t.to_string()),
                js_opt(b.selection_criteria.map(|c| hex(&c)).as_deref())
            ),
            eltorito::Entry::Header(h) => format!(
                "{{\"type\":\"section_header\",\"final\":{},\"platform_id\":{},\"entry_count\":{},\"id\":{}}}",
                h.indicator == 0x91, h.platform_id, h.entry_count, js(ascii_view(h.id_string).trim_end_matches('.'))
            ),
            eltorito::Entry::Extension { more } => format!("{{\"type\":\"extension\",\"more\":{more}}}"),
        })
        .collect();
    let json = format!(
        "{{\"kind\":\"eltorito\",\"catalog_sector\":{},\"platform_id\":{},\"validation_id\":{},\"end\":{},\"entries\":[{}]}}",
        rec.catalog_sector,
        cat.validation.platform_id,
        js(ascii_view(cat.validation.id_string).trim_end_matches('.')),
        js(&format!("{:?}", cat.end)),
        entries.join(",")
    );
    let mut text = format!(
        "boot catalog at sector {} (platform {}, id {:?})
",
        rec.catalog_sector,
        cat.validation.platform_id,
        ascii_view(cat.validation.id_string).trim_end_matches('.')
    );
    for e in &cat.entries {
        match e {
            eltorito::Entry::Boot(b) => {
                let _ = writeln!(
                    text,
                    "  {} entry: {} media {} at RBA {} ({} sectors)",
                    if b.is_section_entry {
                        "section"
                    } else {
                        "default"
                    },
                    if b.indicator == 0x88 {
                        "bootable"
                    } else {
                        "not bootable"
                    },
                    b.media_type,
                    b.load_rba,
                    b.sector_count
                );
                if let (Some(kind), Some(criteria)) =
                    (b.selection_criteria_type, b.selection_criteria)
                {
                    let _ = writeln!(
                        text,
                        "    ATAPI driver: {}, SCSI drivers: {}, selection criteria type {kind}: {}",
                        if b.atapi_driver { "yes" } else { "no" },
                        if b.scsi_driver { "yes" } else { "no" },
                        hex(&criteria)
                    );
                }
            }
            eltorito::Entry::Header(h) => {
                let _ = writeln!(text, "  section header: {} entries", h.entry_count);
            }
            eltorito::Entry::Extension { .. } => {}
        }
    }
    Ok(Report { json, text })
}

/// A PE image starts with `MZ`. SBAT text could too (a component named `MZ...`), but one line of it reads `MZ,`
/// there, so an `MZ` followed by a comma stays text and every input that was text before is read as before.
fn is_pe(data: &[u8]) -> bool {
    data.starts_with(b"MZ") && data.get(2) != Some(&b',')
}

fn cmd_sbat(data: &[u8]) -> Result<Report, Failure> {
    let pe = is_pe(data);
    let v = if pe {
        sbat::parse_image(data).map_err(|e| match e {
            sbat::ImageError::Section(sbat::SectionError::Missing) => {
                fail("missing_section", "the image has no .sbat section", 2)
            }
            sbat::ImageError::Section(sbat::SectionError::Duplicate) => fail(
                "duplicate_section",
                "the image has more than one .sbat section; none is chosen",
                2,
            ),
            sbat::ImageError::Section(sbat::SectionError::Pe(e)) => {
                fail("invalid", format!("PE image: {e}"), 2)
            }
            sbat::ImageError::Text(e) => fail("invalid", format!(".sbat section: {e:?}"), 2),
        })?
    } else {
        sbat::parse(data).map_err(|e| fail("invalid", format!("{e:?}"), 2))?
    };
    let items: Vec<String> = v
        .iter()
        .map(|e| {
            format!(
                "{{\"component\":{},\"generation\":{},\"vendor_name\":{},\"package_name\":{},\"version\":{},\"url\":{}}}",
                js(e.component),
                e.generation,
                js_opt(e.vendor_name),
                js_opt(e.package_name),
                js_opt(e.version),
                js_opt(e.url)
            )
        })
        .collect();
    let mut text = String::new();
    for e in &v {
        let _ = writeln!(text, "{} generation {}", e.component, e.generation);
    }
    Ok(Report {
        json: format!(
            "{{\"kind\":\"sbat\",{}\"entries\":[{}]}}",
            if pe { "\"source\":\"pe_section\"," } else { "" },
            items.join(",")
        ),
        text,
    })
}

fn cmd_identify(data: &[u8]) -> Result<Report, Failure> {
    let d = win::identify(data).map_err(|e| fail("invalid", format!("PE image: {e}"), 2))?;
    let class = format!("{:?}", d.class);
    let json = format!(
        "{{\"kind\":\"identify\",\"machine\":{},\"machine_name\":{},\"subsystem\":{},\"subsystem_name\":{},\"class\":{}}}",
        d.machine,
        js_opt(d.machine_name),
        d.subsystem,
        js_opt(d.subsystem_name),
        js(&class)
    );
    let text = format!(
        "machine: 0x{:04x} ({})\nsubsystem: {} ({})\nclass: {class}\n",
        d.machine,
        d.machine_name.unwrap_or("unnamed"),
        d.subsystem,
        d.subsystem_name.unwrap_or("unnamed"),
    );
    Ok(Report { json, text })
}

fn cmd_loader(data: &[u8]) -> Result<Report, Failure> {
    let v = loader::parse(data).map_err(|_| fail("invalid", "not valid UTF-8", 2))?;
    let items: Vec<String> = v
        .iter()
        .map(|o| {
            format!(
                "{{\"name\":{},\"value\":{},\"known\":{}}}",
                js(o.name),
                js(o.value),
                o.known
            )
        })
        .collect();
    let mut text = String::new();
    for o in &v {
        let _ = writeln!(
            text,
            "{} = {}{}",
            o.name,
            o.value,
            if o.known { "" } else { "  (unknown option)" }
        );
    }
    Ok(Report {
        json: format!("{{\"kind\":\"loader\",\"options\":[{}]}}", items.join(",")),
        text,
    })
}

fn cmd_grub(data: &[u8]) -> Result<Report, Failure> {
    let c = grub::scan(data).map_err(|_| fail("invalid", "not valid UTF-8", 2))?;
    let entries: Vec<String> = c
        .entries
        .iter()
        .map(|e| {
            let cmds: Vec<String> = e
                .commands
                .iter()
                .map(|x| format!("{{\"name\":{},\"args\":{}}}", js(&x.name), js_list(x.args.iter().map(String::as_str))))
                .collect();
            format!(
                "{{\"kind\":{},\"title\":{},\"id\":{},\"classes\":{},\"submenu_depth\":{},\"commands\":[{}]}}",
                js(&format!("{:?}", e.kind)),
                js(&e.title),
                js_opt(e.id.as_deref()),
                js_list(e.classes.iter().map(String::as_str)),
                e.submenu_depth,
                cmds.join(",")
            )
        })
        .collect();
    let sets: Vec<String> = c
        .settings
        .iter()
        .map(|s| format!("{{\"name\":{},\"value\":{}}}", js(&s.name), js(&s.value)))
        .collect();
    let mut text = String::new();
    for s in &c.settings {
        let _ = writeln!(text, "set {}={}", s.name, s.value);
    }
    for e in &c.entries {
        let indent = "  ".repeat(e.submenu_depth.min(MAX_INDENT));
        let _ = writeln!(text, "{indent}{:?} {:?}", e.kind, e.title);
        for x in &e.commands {
            let _ = writeln!(text, "{indent}    {} {}", x.name, x.args.join(" "));
        }
    }
    Ok(Report {
        json: format!(
            "{{\"kind\":\"grub\",\"text_scan_only\":true,\"settings\":[{}],\"entries\":[{}]}}",
            sets.join(","),
            entries.join(",")
        ),
        text,
    })
}

fn cmd_grubenv(data: &[u8]) -> Result<Report, Failure> {
    let env =
        grub::parse_env(data).map_err(|_| fail("invalid", "not a GRUB environment block", 2))?;
    let vars: Vec<String> = env
        .variables
        .iter()
        .map(|v| {
            format!(
                "{{\"name\":{},\"name_hex\":{},\"value\":{},\"value_hex\":{}}}",
                js(&escape_bytes(v.name)),
                js(&hex(v.name)),
                js(&escape_bytes(&v.value)),
                js(&hex(&v.value))
            )
        })
        .collect();
    let opt = |n: Option<usize>| n.map_or_else(|| "null".to_string(), |n| n.to_string());
    let external = env.get(b"env_block").is_some();
    let json = format!(
        "{{\"kind\":\"grubenv\",\"escaping\":\"printable ASCII as written, backslash as \\\\, other bytes as \\xNN; *_hex is exact\",\"variables\":[{}],\"free_bytes\":{},\"stopped_at\":{},\"external_env_block\":{external}}}",
        vars.join(","),
        opt(env.padding),
        opt(env.stopped_at)
    );
    let mut text = String::new();
    for v in &env.variables {
        let _ = writeln!(
            text,
            "{} = {}",
            escape_bytes(v.name),
            escape_bytes(&v.value)
        );
    }
    match env.padding {
        Some(n) => {
            let _ = writeln!(text, "free space: {n} bytes");
        }
        None => text.push_str(
            "free space: none (the block does not end in '#' padding after a line feed)\n",
        ),
    }
    if let Some(at) = env.stopped_at {
        let _ = writeln!(text, "damaged record at offset {at}: reading stopped there");
    }
    if external {
        text.push_str("env_block names a second block outside this file; it is not followed\n");
    }
    Ok(Report { json, text })
}

fn run(args: &[String]) -> Result<(Report, bool), Failure> {
    let mut text_mode = false;
    let mut max = DEFAULT_MAX;
    let mut positional = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--text" => text_mode = true,
            "--max-bytes" => {
                let v = it
                    .next()
                    .ok_or_else(|| fail("usage", "--max-bytes needs a value", 4))?;
                max = v
                    .parse::<u64>()
                    .ok()
                    .filter(|n| (1..=HARD_MAX).contains(n))
                    .ok_or_else(|| {
                        fail("usage", format!("--max-bytes must be 1..={HARD_MAX}"), 4)
                    })?;
            }
            s if s.starts_with("--") => {
                return Err(fail("usage", format!("unknown option {s}"), 4));
            }
            _ => positional.push(a.as_str()),
        }
    }
    let [command, path] = positional[..] else {
        return Err(fail(
            "usage",
            "usage: bootkit-cli <sector|entry|sbat|identify|loader|grub|grubenv|eltorito|bcd> [--text] [--max-bytes N] <path>",
            4,
        ));
    };
    let report = match command {
        "sector" => cmd_sector(&read_bounded(path, max.min(SECTOR_READ), false)?)?,
        "entry" => cmd_entry(&read_bounded(path, max, true)?, path)?,
        "sbat" => cmd_sbat(&read_bounded(path, max, true)?)?,
        "identify" => cmd_identify(&read_bounded(path, max, true)?)?,
        "loader" => cmd_loader(&read_bounded(path, max, true)?)?,
        "grub" => cmd_grub(&read_bounded(path, max, true)?)?,
        "grubenv" => cmd_grubenv(&read_bounded(path, max, true)?)?,
        "eltorito" => cmd_eltorito(path)?,
        "bcd" => {
            return Err(fail(
                "unsupported",
                "BCD stores are not implemented: there is no registry-hive reader yet (ROADMAP.md, D2)",
                5,
            ));
        }
        other => return Err(fail("usage", format!("unknown command {other}"), 4)),
    };
    Ok((report, text_mode))
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = std::panic::catch_unwind(|| run(&args)).unwrap_or_else(|_| {
        Err(fail(
            "invalid",
            "internal error while examining the input",
            2,
        ))
    });
    match result {
        Ok((report, text_mode)) => {
            if text_mode {
                print!("{}", report.text);
            } else {
                // `json` is an object body that starts with `{"kind"`; add the ok flag.
                println!("{{\"ok\":true,{}", &report.json[1..]);
            }
            ExitCode::SUCCESS
        }
        Err(f) => {
            println!(
                "{{\"ok\":false,\"error\":{{\"kind\":{},\"message\":{}}}}}",
                js(f.kind),
                js(&f.message)
            );
            ExitCode::from(f.code)
        }
    }
}
