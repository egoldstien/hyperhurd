//! The inspection behind `diskkit-cli`: [`inspect`] over any [`ByteSource`], and the JSON and table renderings of its
//! [`Report`]. `docs/cli.md` is the contract.
//!
//! The file is opened by [`FileSource`], `diskkit`'s read-only adapter (its `std` feature), re-exported here.
//! [`inspect`] itself takes any [`ByteSource`], so the VHDX front end (`diskkit-vhdx-cli`) reuses it over a virtual disk.

use std::fmt::Write as _;

pub use diskkit::file::FileSource;
use diskkit::gpt;
use diskkit::probe::{self, Kind};
use diskkit::readers::{
    Caps, GptCaps, ReadError, read_apm, read_gpt_probing, read_mbr_with_block_size,
};
use diskkit::source::ByteSource;

/// The most partitions reported; more are dropped and a `truncated` note is added.
pub const MAX_PARTITIONS: usize = 1024;

/// The longest name or type string, in characters, that the table prints.
pub const MAX_CELL_CHARS: usize = 64;

#[cfg(not(any(windows, unix)))]
compile_error!("diskkit-cli reads by position and supports only Windows and Unix targets");

/// The caps and the MBR block size [`inspect`] passes to the readers.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// MBR and APM caps (`--max-links`).
    pub caps: Caps,
    /// GPT caps (`--max-array-bytes`).
    pub gpt_caps: GptCaps,
    /// The logical block size an MBR is read with (`--block-size`): 512 (the default) or 4096. An MBR does not record
    /// it (`docs/cli.md`), so it is the caller's to say; any other value makes an MBR a refusal (exit 3). GPT's size
    /// is probed and APM's comes from the map, so this does not affect them.
    pub mbr_block_size: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            caps: Caps::default(),
            gpt_caps: GptCaps::default(),
            mbr_block_size: 512,
        }
    }
}

/// One partition as reported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    /// First byte on the disk.
    pub offset: u64,
    /// Length in bytes.
    pub len: u64,
    /// GPT type GUID text, MBR OS type in hex, or the APM type string.
    pub kind: Option<String>,
    /// GPT name (UTF-16, lossy) or APM name; `None` for MBR.
    pub name: Option<String>,
}

/// How the run ended, which is the process exit code of the CLI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A table was read (exit 0).
    Ok,
    /// No recognised partition table (exit 2).
    NotRecognised,
    /// A table was detected but refused, a cap was hit or a read failed (exit 3).
    Refused,
}

impl Outcome {
    /// The exit code: 0, 2 or 3.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::NotRecognised => 2,
            Self::Refused => 3,
        }
    }
}

/// What [`inspect`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// How the run ended.
    pub outcome: Outcome,
    /// `gpt`, `mbr`, `apm` or `none`.
    pub kind: &'static str,
    /// Logical block size in bytes (GPT as probed, MBR as given in [`Options::mbr_block_size`], APM the map's), `None`
    /// for `none`.
    pub block_size: Option<usize>,
    /// Length of the source.
    pub disk_bytes: u64,
    /// The partitions, at most [`MAX_PARTITIONS`].
    pub partitions: Vec<Part>,
    /// GPT only: the copy used (`primary`, `backup_only`, `primary_only`) and whether both copies agree.
    pub gpt: Option<(&'static str, Option<bool>)>,
    /// Remarks and the reason for a refusal.
    pub notes: Vec<String>,
}

/// Escape a string as a JSON string literal: `"`, `\`, the short escapes, and `\u00xx`-style escapes for control
/// characters, 0x7f and the characters of [`is_spoofing`] (valid unescaped in JSON, but they reorder or split text in a
/// viewer).
fn json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f || is_spoofing(c) => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn json_opt_str(out: &mut String, s: Option<&str>) {
    match s {
        Some(s) => json_str(out, s),
        None => out.push_str("null"),
    }
}

/// Unicode characters that reorder or re-flow the text around them: the bidirectional marks and embeddings
/// (U+200E, U+200F, U+061C, U+202A to U+202E, U+2066 to U+2069) and the line and paragraph separators (U+2028, U+2029).
/// None of them is a control character for [`char::is_control`], so a partition name could use them to spoof a row.
const fn is_spoofing(c: char) -> bool {
    matches!(
        c,
        '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{2028}' | '\u{2029}'
    )
}

/// A table cell: control characters and the bidirectional and line-separator characters of [`is_spoofing`] replaced
/// by `?`, cut to [`MAX_CELL_CHARS`] characters.
fn cell(s: &str) -> String {
    let mut out: String = s
        .chars()
        .take(MAX_CELL_CHARS)
        .map(|c| {
            if c.is_control() || is_spoofing(c) {
                '?'
            } else {
                c
            }
        })
        .collect();
    if s.chars().count() > MAX_CELL_CHARS {
        out.pop();
        out.push('~');
    }
    out
}

impl Report {
    /// The one-line JSON of `docs/cli.md`, without a trailing newline.
    #[must_use]
    pub fn render_json(&self) -> String {
        let mut o = String::new();
        let _ = write!(o, "{{\"kind\":\"{}\",\"block_size\":", self.kind);
        match self.block_size {
            Some(b) => {
                let _ = write!(o, "{b}");
            }
            None => o.push_str("null"),
        }
        let _ = write!(o, ",\"disk_bytes\":{},\"partitions\":[", self.disk_bytes);
        for (i, p) in self.partitions.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            let _ = write!(
                o,
                "{{\"index\":{i},\"offset\":{},\"len\":{},\"type\":",
                p.offset, p.len
            );
            json_opt_str(&mut o, p.kind.as_deref());
            o.push_str(",\"name\":");
            json_opt_str(&mut o, p.name.as_deref());
            o.push('}');
        }
        o.push_str("],\"gpt\":");
        match self.gpt {
            Some((used, agree)) => {
                let _ = write!(o, "{{\"used\":\"{used}\",\"agree\":");
                match agree {
                    Some(a) => {
                        let _ = write!(o, "{a}");
                    }
                    None => o.push_str("null"),
                }
                o.push('}');
            }
            None => o.push_str("null"),
        }
        o.push_str(",\"notes\":[");
        for (i, n) in self.notes.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            json_str(&mut o, n);
        }
        o.push_str("]}");
        o
    }

    /// The aligned human table, one header block then one row per partition, with a trailing newline.
    #[must_use]
    pub fn render_table(&self) -> String {
        let mut o = String::new();
        let block = self
            .block_size
            .map_or_else(|| "-".to_owned(), |b| b.to_string());
        let _ = writeln!(
            o,
            "kind: {}  block size: {block}  disk bytes: {}",
            self.kind, self.disk_bytes
        );
        if let Some((used, agree)) = self.gpt {
            let agree = match agree {
                Some(true) => "yes",
                Some(false) => "no",
                None => "n/a",
            };
            let _ = writeln!(o, "gpt: copy used: {used}  copies agree: {agree}");
        }
        for n in &self.notes {
            let _ = writeln!(o, "note: {}", cell(n));
        }
        if self.partitions.is_empty() {
            return o;
        }
        let rows: Vec<[String; 5]> = self
            .partitions
            .iter()
            .enumerate()
            .map(|(i, p)| {
                [
                    i.to_string(),
                    p.offset.to_string(),
                    p.len.to_string(),
                    p.kind.as_deref().map_or_else(|| "-".to_owned(), cell),
                    p.name.as_deref().map_or_else(|| "-".to_owned(), cell),
                ]
            })
            .collect();
        let head = ["#", "offset", "length", "type", "name"];
        let mut width = head.map(|h| h.chars().count());
        for r in &rows {
            for (w, c) in width.iter_mut().zip(r) {
                *w = (*w).max(c.chars().count());
            }
        }
        let mut line = |cells: [&str; 5]| {
            // Numbers right-aligned, text left-aligned; the last column is not padded.
            let _ = writeln!(
                o,
                "{:>w0$}  {:>w1$}  {:>w2$}  {:<w3$}  {}",
                cells[0],
                cells[1],
                cells[2],
                cells[3],
                cells[4],
                w0 = width[0],
                w1 = width[1],
                w2 = width[2],
                w3 = width[3],
            );
        };
        line(head);
        for r in &rows {
            line([&r[0], &r[1], &r[2], &r[3], &r[4]]);
        }
        o
    }
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Detect the kind of partition table of `source` and read it, bounded by `options`. Never panics on any content and
/// never writes. The `source` is read by [`probe`] over its first 8192 bytes, then by the matching reader.
#[must_use]
pub fn inspect<S: ByteSource + ?Sized>(source: &S, options: &Options) -> Report {
    let disk_bytes = source.len();
    let mut report = Report {
        outcome: Outcome::NotRecognised,
        kind: "none",
        block_size: None,
        disk_bytes,
        partitions: Vec::new(),
        gpt: None,
        notes: Vec::new(),
    };
    // The first 8192 bytes (or fewer) cover LBA 0, LBA 1 at 512 and at 4096, and APM block 1.
    let mut prefix = [0u8; 8192];
    let n = usize::try_from(disk_bytes.min(8192)).unwrap_or(8192);
    if let Err(e) = source.read_at(0, &mut prefix[..n]) {
        report.outcome = Outcome::Refused;
        report.notes.push(format!("error: source: {e}"));
        return report;
    }
    let prefix = &prefix[..n];
    let lba0 = prefix.get(..512).unwrap_or(&[]);
    let apm_block1 = probe::apm_first_entry(prefix);
    let lba1 = match probe::probe_block_size(prefix) {
        Some(bs) => prefix.get(bs.bytes()..2 * bs.bytes()).unwrap_or(&[]),
        None => prefix.get(512..1024).unwrap_or(&[]),
    };
    let result = match probe::probe_kind(lba0, lba1, apm_block1) {
        Kind::Gpt => fill_gpt(source, options.gpt_caps, &mut report),
        Kind::Mbr => fill_mbr(source, options.caps, options.mbr_block_size, &mut report),
        Kind::Apm => fill_apm(source, options.caps, &mut report),
        Kind::Hybrid => {
            report.notes.push(
                "hybrid MBR (0xEE record next to other used records) is not interpreted".into(),
            );
            return report;
        }
        Kind::ProtectiveWithoutGpt => {
            report
                .notes
                .push("protective MBR but no GPT header at LBA 1".into());
            return report;
        }
        Kind::None => {
            report
                .notes
                .push("no MBR, GPT or Apple partition map found".into());
            return report;
        }
    };
    match result {
        Ok(()) => {
            report.outcome = Outcome::Ok;
            if report.partitions.len() > MAX_PARTITIONS {
                report.partitions.truncate(MAX_PARTITIONS);
                report.notes.push("truncated".into());
            }
        }
        Err(e) => {
            report.outcome = Outcome::Refused;
            report.partitions.clear();
            report.notes.push(format!("error: {e}"));
        }
    }
    report
}

fn fill_gpt<S: ByteSource + ?Sized>(
    source: &S,
    caps: GptCaps,
    report: &mut Report,
) -> Result<(), ReadError> {
    let (bs, table) = read_gpt_probing(source, caps)?;
    report.kind = "gpt";
    report.block_size = Some(bs.bytes());
    report.gpt = Some((
        match table.used {
            gpt::Used::Primary => "primary",
            gpt::Used::BackupOnly => "backup_only",
            gpt::Used::PrimaryOnly => "primary_only",
        },
        table.agree,
    ));
    if let Some(e) = table.primary_fault {
        report.notes.push(format!("primary GPT refused: {e}"));
    }
    if let Some(e) = table.backup_fault {
        report.notes.push(format!("backup GPT refused: {e}"));
    }
    for (entry, range) in table.partitions.iter().take(MAX_PARTITIONS + 1) {
        report.partitions.push(Part {
            offset: range.offset,
            len: range.len,
            kind: Some(entry.type_guid.to_string().to_ascii_lowercase()),
            name: Some(String::from_utf16_lossy(entry.name_units())),
        });
    }
    Ok(())
}

fn fill_mbr<S: ByteSource + ?Sized>(
    source: &S,
    caps: Caps,
    block_size: usize,
    report: &mut Report,
) -> Result<(), ReadError> {
    let table = read_mbr_with_block_size(source, block_size, caps)?;
    report.kind = "mbr";
    report.block_size = Some(block_size);
    for p in &table.primaries {
        report.partitions.push(Part {
            offset: p.range.offset,
            len: p.range.len,
            kind: Some(format!("{:02x}", p.entry.record.os_type)),
            name: None,
        });
    }
    for (r, os_type) in table
        .logicals
        .iter()
        .zip(&table.logical_types)
        .take(MAX_PARTITIONS + 1)
    {
        report.partitions.push(Part {
            offset: r.offset,
            len: r.len,
            kind: Some(format!("{os_type:02x}")),
            name: None,
        });
    }
    Ok(())
}

fn fill_apm<S: ByteSource + ?Sized>(
    source: &S,
    caps: Caps,
    report: &mut Report,
) -> Result<(), ReadError> {
    let table = read_apm(source, caps)?;
    report.kind = "apm";
    report.block_size = usize::try_from(table.block_size).ok();
    if let Err(e) = table.ddm {
        report
            .notes
            .push(format!("block 0 is not a Driver Descriptor Record: {e}"));
    }
    for (range, label) in table
        .partitions
        .iter()
        .zip(&table.labels)
        .take(MAX_PARTITIONS + 1)
    {
        report.partitions.push(Part {
            offset: range.offset,
            len: range.len,
            kind: Some(lossy(label.type_name())),
            name: Some(lossy(label.name())),
        });
    }
    Ok(())
}
