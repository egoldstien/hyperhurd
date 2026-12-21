//! The partition table of a disk, read through `diskkit` (GPT or MBR), and the numbers `--partition` takes.
//!
//! Numbers start at 1. In an MBR they are Linux's: the primary records are 1 to 4 by their slot and the logical
//! partitions of the extended partitions follow from 5. In a GPT they count the used entries in array order, which is
//! the slot number unless the array has unused slots between used ones. Every range comes from `diskkit`, which checks
//! it against the length of the disk. No layout is decoded here.

use std::fmt::Write as _;

use diskkit::gpt::Used;
use diskkit::mbr::is_extended_type;
use diskkit::part::ByteRange;
use diskkit::probe::{self, Protection};
use diskkit::readers::{Caps, GptCaps, read_gpt, read_mbr};
use diskkit::source::{ByteSource, Slice};
use fatkit::volume::Volume;

use crate::disk::Disk;
use crate::render::{json_string, printable};
use crate::window::Window;

/// One partition of the table.
pub struct Part {
    pub number: usize,
    pub range: ByteRange,
    /// The GPT type GUID or the MBR `OSType`; an MBR logical partition has none to show.
    pub kind: Option<String>,
    /// The GPT partition name.
    pub name: Option<String>,
    /// An MBR extended partition: it holds the logical partitions and is not a volume.
    pub extended: bool,
}

/// The partition table of a disk.
pub struct Table {
    pub scheme: &'static str,
    pub block_size: usize,
    pub parts: Vec<Part>,
    /// Things the user should know that do not stop the read.
    pub notes: Vec<String>,
}

const NO_TABLE: &str = "no MBR or GPT partition table";

/// Read the partition table of `disk`.
pub fn read(disk: &Disk) -> Result<Table, String> {
    let mut block0 = [0u8; 512];
    disk.read_at(0, &mut block0)
        .map_err(|_| format!("{NO_TABLE}: the first 512 bytes cannot be read"))?;
    match probe::check_protective(&block0) {
        Protection::Missing => Err(format!("{NO_TABLE}: no boot signature in block 0")),
        Protection::Hybrid => Err(
            "hybrid MBR (a GPT protective record beside other records) is not supported"
                .to_string(),
        ),
        Protection::Protective | Protection::Malformed(_) => gpt(disk),
        Protection::NotProtective => mbr(disk),
    }
}

/// The block sizes to try for a GPT: the one the image records, else the one the header probe finds, else both (so
/// that a damaged primary header does not hide the backup).
fn gpt_block_sizes(disk: &Disk) -> Vec<usize> {
    if let Some(n) = disk.sector_size() {
        return vec![n as usize];
    }
    let mut prefix = [0u8; 8192];
    let n = usize::try_from(disk.len().min(8192)).unwrap_or(8192);
    let found = disk
        .read_at(0, &mut prefix[..n])
        .ok()
        .and_then(|()| probe::probe_block_size(&prefix[..n]));
    found.map_or_else(|| vec![512, 4096], |size| vec![size.bytes()])
}

fn gpt(disk: &Disk) -> Result<Table, String> {
    let mut first_error = None;
    for block_size in gpt_block_sizes(disk) {
        let table = match read_gpt(disk, block_size, GptCaps::default()) {
            Ok(t) => t,
            Err(e) => {
                first_error.get_or_insert(e);
                continue;
            }
        };
        let mut notes = Vec::new();
        if table.used == Used::BackupOnly {
            notes.push(format!(
                "the primary GPT was refused ({}); the backup copy is used",
                table
                    .primary_fault
                    .map_or_else(|| "unreadable".to_string(), |e| e.to_string())
            ));
        }
        if table.agree == Some(false) {
            notes.push("the two GPT copies differ; the primary is used".to_string());
        }
        let parts = table
            .partitions
            .iter()
            .enumerate()
            .map(|(i, (entry, range))| Part {
                number: i + 1,
                range: *range,
                kind: Some(entry.type_guid.to_string()),
                name: Some(String::from_utf16_lossy(entry.name_units())),
                extended: false,
            })
            .collect();
        return Ok(Table {
            scheme: "gpt",
            block_size,
            parts,
            notes,
        });
    }
    Err(first_error.map_or_else(|| NO_TABLE.to_string(), |e| e.to_string()))
}

fn mbr(disk: &Disk) -> Result<Table, String> {
    // A FAT boot sector carries the same signature as an MBR; its boot code must not be listed as partitions.
    let whole = Slice::new(disk, 0, disk.len()).map_err(|e| e.to_string())?;
    if Volume::open(Window(whole)).is_ok() {
        return Err(format!(
            "{NO_TABLE}: the disk is itself a FAT volume (use it without partitions or --partition)"
        ));
    }
    if disk.sector_size().is_some_and(|n| n != 512) {
        return Err(
            "an MBR on a disk with sectors other than 512 bytes is not supported".to_string(),
        );
    }
    let table = read_mbr(disk, Caps::default()).map_err(|e| e.to_string())?;
    let primaries = table.primaries.iter().map(|p| {
        let os_type = p.entry.record.os_type;
        Part {
            number: p.entry.index + 1,
            range: p.range,
            kind: Some(format!("0x{os_type:02X}")),
            name: None,
            extended: is_extended_type(os_type),
        }
    });
    let logicals = table.logicals.iter().enumerate().map(|(i, range)| Part {
        number: i + 5,
        range: *range,
        kind: None,
        name: None,
        extended: false,
    });
    Ok(Table {
        scheme: "mbr",
        block_size: 512,
        parts: primaries.chain(logicals).collect(),
        notes: Vec::new(),
    })
}

/// The range of partition `number`.
pub fn select(table: &Table, number: usize) -> Result<ByteRange, String> {
    let part = table
        .parts
        .iter()
        .find(|p| p.number == number)
        .ok_or_else(|| {
            format!(
                "partition {number}: no such partition (`partitions` lists the {} there are)",
                table.parts.len()
            )
        })?;
    if part.extended {
        return Err(format!(
            "partition {number}: an extended partition is a container; open a logical partition (5 and up)"
        ));
    }
    Ok(part.range)
}

/// The listing of `partitions`, without a final newline.
pub fn render(table: &Table, json: bool) -> String {
    if json {
        let parts: Vec<String> = table
            .parts
            .iter()
            .map(|p| {
                let opt = |s: Option<&String>| {
                    s.map_or_else(|| "null".to_string(), |v| json_string(v))
                };
                format!(
                    "{{\"number\": {}, \"offset\": {}, \"length\": {}, \"type\": {}, \"name\": {}, \"extended\": {}}}",
                    p.number,
                    p.range.offset,
                    p.range.len,
                    opt(p.kind.as_ref()),
                    opt(p.name.as_ref()),
                    p.extended,
                )
            })
            .collect();
        return format!(
            "{{\"table\": {}, \"block_size\": {}, \"partitions\": [{}]}}",
            json_string(table.scheme),
            table.block_size,
            parts.join(",\n ")
        );
    }
    let mut out = format!(
        "table {}, {}-byte blocks\n{:>3} {:>14} {:>14}  {:<36}  name",
        table.scheme, table.block_size, "#", "offset", "length", "type"
    );
    for p in &table.parts {
        let kind = match (&p.kind, p.extended) {
            (Some(k), true) => format!("{k} (extended)"),
            (Some(k), false) => k.clone(),
            (None, _) => "logical".to_string(),
        };
        let name = p.name.as_deref().map(printable).unwrap_or_default();
        let _ = write!(
            out,
            "\n{:>3} {:>14} {:>14}  {kind:<36}  {name}",
            p.number, p.range.offset, p.range.len
        );
    }
    out
}
