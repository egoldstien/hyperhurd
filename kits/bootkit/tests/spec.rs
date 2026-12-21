//! Tests for ROADMAP.md rows about the repository's own documents.
//!
//! `src_recheck` reads only `ROADMAP.md` and `docs/sources.md`, both part of the package: no network and no fetched
//! copies. It checks that the record exists, not that a hash matches the bytes or that a key name is right.

const ROADMAP: &str = include_str!("../ROADMAP.md");
const SOURCES: &str = include_str!("../docs/sources.md");

/// Web sources: the words an anchor cites one by, and the words naming its hashed row in `docs/sources.md`.
const WEB: &[(&str, &str)] = &[
    ("El Torito 1.0", "El Torito 1.0 PDF"),
    ("Boot Loader Specification", "boot_loader_specification"),
    ("UAPI.10", "version_format_specification.md"),
    ("SBAT.md", "rhboot/shim/main/SBAT.md"),
    ("loader.conf(5)", "man/loader.conf.xml"),
    ("BOOT_LOADER_INTERFACE.md", "docs/BOOT_LOADER_INTERFACE.md"),
    ("systemd-boot(7)", "man/systemd-boot.xml"),
    ("systemd-stub(7)", "man/systemd-stub.xml"),
    ("src/boot/", "src/boot/boot.c"),
    ("line_get_key_value", "src/boot/efi-string.c"),
    ("strverscmp_improved", "src/fundamental/string-util.c"),
    ("boot_entry_compare", "src/boot/boot.c"),
    ("GRUB manual", "GRUB manual, URL"),
    ("GRUB 2.14", "grub-2.14.tar.xz"),
    (
        "BCD System Store Settings for UEFI",
        "bcd-system-store-settings-for-uefi",
    ),
    ("missing boot manager", "os-bootmgr-missing"),
    ("fatgen103", "fatgen103.doc"),
    ("libfsntfs", "New Technologies File System (NTFS).asciidoc"),
    ("SYSLINUX 6.03", "doc/isolinux.txt"),
];

/// Anchor parts that cite no web source: files on disk, neighbour crates, this repository, and decisions.
const LOCAL: &[&str] = &[
    "UEFI 2.11",
    "ECMA-119",
    "`diskkit`",
    "`iso9660`",
    "`ntfskit`",
    "`fatkit`",
    "`efikit`",
    "`pekit`",
    "`sbkit`",
    "`PLAN.md`",
    "`AGENTS.md`",
    "`README.md`",
    "`eltorito.*`",
    "hostile-input stance",
    "owner decision",
    "scope change",
    "libraries rows",
    "no primary source",
    "**text only**",
];

/// The cells of a markdown table line; `\|` does not end a cell.
fn cells(line: &str) -> Vec<String> {
    let line = line.replace("\\|", "\u{1}");
    line.trim()
        .trim_matches('|')
        .split('|')
        .map(|c| c.trim().replace('\u{1}', "|"))
        .collect()
}

/// Splits an anchor at each `;` that is outside parentheses.
fn parts(anchor: &str) -> Vec<&str> {
    let (mut out, mut depth, mut start) = (Vec::new(), 0usize, 0);
    for (i, c) in anchor.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ';' if depth == 0 => {
                out.push(anchor[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(anchor[start..].trim());
    out
}

fn has_date(s: &str) -> bool {
    s.as_bytes().windows(10).any(|w| {
        w.iter().enumerate().all(|(i, b)| match i {
            4 | 7 => *b == b'-',
            _ => b.is_ascii_digit(),
        })
    })
}

fn has_sha256(s: &str) -> bool {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| w.len() == 64 && w.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The rows of every table with a sha256 column; each must hold a hash and stand under a dated heading.
fn hashed_rows() -> Vec<&'static str> {
    let (mut rows, mut dated, mut in_table) = (Vec::new(), false, false);
    for line in SOURCES.lines() {
        if line.starts_with('#') {
            dated = has_date(line);
        }
        if !line.starts_with('|') {
            in_table = false;
        } else if line.contains("| sha256 of the fetched bytes |") || line.contains("| sha256 |") {
            in_table = true;
        } else if in_table && !line.starts_with("|---") {
            assert!(has_sha256(line), "no 64-hex sha256: {line}");
            assert!(dated, "no date in the heading above: {line}");
            rows.push(line);
        }
    }
    rows
}

#[test]
fn src_recheck() {
    let hashed = hashed_rows();
    let (mut built, mut cited) = (0, 0);
    for line in ROADMAP.lines().filter(|l| l.starts_with("| [")) {
        let row = cells(line);
        assert_eq!(row.len(), 4, "not a four-cell row: {line}");
        assert!(
            !row[2].to_ascii_lowercase().contains("web-read"),
            "an anchor still says web-read: {line}"
        );
        // `src.recheck` itself cites the record this test reads.
        if row[0] != "[ok]" || row[1].starts_with("`src.recheck`") {
            continue;
        }
        built += 1;
        for part in parts(&row[2]) {
            let mut web = false;
            for (name, record) in WEB.iter().filter(|(name, _)| part.contains(name)) {
                web = true;
                cited += 1;
                assert!(
                    hashed.iter().any(|r| r.contains(record)),
                    "`{name}` is cited by a built row and no hashed row names `{record}`: {line}"
                );
            }
            assert!(
                web || LOCAL.iter().any(|l| part.contains(l)),
                "unknown source `{part}`: add it to WEB, with its hash in docs/sources.md, or to LOCAL: {line}"
            );
        }
    }
    // The checks above must not pass because nothing was parsed.
    assert!(built >= 28, "only {built} built rows parsed");
    assert!(cited >= 20, "only {cited} web citations found");
}
