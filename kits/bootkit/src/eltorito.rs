//! El Torito boot records and boot catalogs (BIOS booting from optical media).
//!
//! Source: *El Torito Bootable CD-ROM Format Specification* v1.0 (25 January 1995), text read from the
//! web copy listed in `docs/sources.md`; the figures it prints are the layout.
//!
//! Section 1.2: numbers are hexadecimal unless stated, and Word and Dword values are little-endian. So the
//! "20 byte entries" of section 2.0 are 32 bytes, 64 to the sector. Section 1.5: a sector is 800h (2048)
//! bytes. One reading is this crate's own: the byte labels of Figure 6 (Section Entry Extension) are
//! shifted in the text, and it is read as byte 0 = `0x44`, byte 1 bit 5 = another extension follows.
//! Nothing here reads a boot image, and nothing is executed.
//!
//! **Policy, not the specification:** section 4.3 treats every boot indicator other than `0x88` as not
//! bootable. [`parse_catalog`] accepts only `0x88` and `0x00` (Figures 3 and 5) in an entry and stops at
//! any other value ([`End::Unexpected`]), so that unrelated data after a catalog is not reported as entries.
//!
//! The boot record lives in an ISO 9660 volume descriptor (ECMA-119 9.2); locating it (section 2.0: sector
//! 17 of the last session) belongs to the caller or to `iso9660`.

use alloc::vec::Vec;

/// The size of a catalog entry.
pub const ENTRY_LEN: usize = 32;

/// The size of the vendor unique selection criteria of a Section Entry (bytes 0x0D to 0x1F).
pub const SELECTION_CRITERIA_LEN: usize = 19;

/// Why input was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElToritoError {
    /// Fewer bytes than the structure needs.
    TooShort,
    /// The boot record is not type 0, `CD001`, version 1, `EL TORITO SPECIFICATION`.
    NotBootRecord,
    /// The first catalog entry is not a valid validation entry (header id, key bytes or checksum).
    BadValidation,
}

/// The boot record volume descriptor (Figure 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootRecord {
    /// The absolute sector of the first boot catalog sector (little-endian dword at offset 0x47).
    pub catalog_sector: u32,
}

const BOOT_SYSTEM_ID: &[u8] = b"EL TORITO SPECIFICATION";

/// Parse a boot record volume descriptor (at least 0x4B bytes of it).
///
/// # Errors
///
/// [`ElToritoError::TooShort`] or [`ElToritoError::NotBootRecord`].
pub fn parse_boot_record(d: &[u8]) -> Result<BootRecord, ElToritoError> {
    if d.len() < 0x4B {
        return Err(ElToritoError::TooShort);
    }
    let id_ok = d[7..7 + BOOT_SYSTEM_ID.len()] == *BOOT_SYSTEM_ID
        && d[7 + BOOT_SYSTEM_ID.len()..0x27].iter().all(|&b| b == 0);
    if d[0] != 0 || &d[1..6] != b"CD001" || d[6] != 1 || !id_ok {
        return Err(ElToritoError::NotBootRecord);
    }
    Ok(BootRecord {
        catalog_sector: u32::from_le_bytes([d[0x47], d[0x48], d[0x49], d[0x4A]]),
    })
}

/// The validation entry (Figure 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validation<'a> {
    /// Platform id: 0 = 80x86, 1 = Power PC, 2 = Mac (other values are kept).
    pub platform_id: u8,
    /// The 24-byte ID string (offsets 4 to 0x1B), as written.
    pub id_string: &'a [u8],
}

/// A boot entry: the Initial/Default entry (Figure 3) or a Section Entry (Figure 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // the flags are separate bits of byte 1, as Figure 5 names them
pub struct BootEntry {
    /// `0x88` bootable, `0x00` not. Any other value ends the catalog (see [`End`]).
    pub indicator: u8,
    /// Media type, the low four bits of byte 1: 0 no emulation, 1 1.2 MB, 2 1.44 MB, 3 2.88 MB, 4 hard disk.
    pub media_type: u8,
    /// Bit 5 of byte 1 of a Section Entry: an Extension follows (Figure 5). False for the Initial/Default
    /// entry, where the bit is reserved (Figure 3).
    pub continuation: bool,
    /// Bit 6 of byte 1 of a Section Entry: the image contains an ATAPI driver (Figure 5). False for the
    /// Initial/Default entry, where the bit is reserved.
    pub atapi_driver: bool,
    /// Bit 7 of byte 1 of a Section Entry: the image contains SCSI drivers (Figure 5). False for the
    /// Initial/Default entry, where the bit is reserved.
    pub scsi_driver: bool,
    /// Load segment; 0 means the traditional 0x7C0.
    pub load_segment: u16,
    /// System type, a copy of the partition table's type byte.
    pub system_type: u8,
    /// Sector count of virtual sectors loaded.
    pub sector_count: u16,
    /// The load RBA: the sector where the image starts.
    pub load_rba: u32,
    /// True when this entry follows a section header (a Section Entry), false for the Initial/Default entry.
    pub is_section_entry: bool,
    /// Selection criteria type (byte 0xC) of a Section Entry: 0 none, 1 language and version (IBM), others
    /// reserved and kept; `None` for the Initial/Default entry.
    pub selection_criteria_type: Option<u8>,
    /// The vendor unique selection criteria (bytes 0x0D to 0x1F) of a Section Entry, as written and not
    /// decoded; `None` for the Initial/Default entry. Those of an Extension are not reported.
    pub selection_criteria: Option<[u8; SELECTION_CRITERIA_LEN]>,
}

/// A section header (Figure 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionHeader<'a> {
    /// `0x90` more headers follow, `0x91` final header.
    pub indicator: u8,
    /// Platform id.
    pub platform_id: u8,
    /// Number of section entries that follow.
    pub entry_count: u16,
    /// The ID string, offsets 4 to 0x1F.
    pub id_string: &'a [u8],
}

/// One 32-byte catalog record after the validation entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry<'a> {
    /// An Initial/Default or Section Entry.
    Boot(BootEntry),
    /// A section header.
    Header(SectionHeader<'a>),
    /// A Section Entry Extension (byte 0 = `0x44`); `more` is bit 5 of byte 1.
    Extension {
        /// Another extension follows.
        more: bool,
    },
}

/// Why parsing stopped. The specification text read says nothing about how a catalog ends, and real
/// images put unrelated data right after the last entry, so the structure itself decides: the Initial/Default
/// entry, then section headers each followed by exactly its counted entries (and their extensions),
/// ending at the final header (`0x91`). Ending at a boot indicator other than `0x88` or `0x00` is policy:
/// section 4.3 would call such an entry not bootable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The final section header (`0x91`) and its entries were read.
    FinalHeader,
    /// An all-zero record, taken as padding.
    ZeroRecord,
    /// A record that is not what the structure expects next (its first byte is kept); the data after the
    /// last real entry, or a damaged catalog.
    Unexpected(u8),
    /// The data ended first.
    EndOfData,
}

/// A parsed boot catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalog<'a> {
    /// The validation entry.
    pub validation: Validation<'a>,
    /// The records that belong to the catalog, in order.
    pub entries: Vec<Entry<'a>>,
    /// Why parsing stopped.
    pub end: End,
}

fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

fn parse_validation(r: &[u8]) -> Result<Validation<'_>, ElToritoError> {
    let sum = r
        .chunks_exact(2)
        .fold(0u16, |acc, w| acc.wrapping_add(le16(w)));
    if r[0] != 1 || r[0x1E] != 0x55 || r[0x1F] != 0xAA || sum != 0 {
        return Err(ElToritoError::BadValidation);
    }
    Ok(Validation {
        platform_id: r[1],
        id_string: &r[4..0x1C],
    })
}

fn boot_entry(r: &[u8], is_section_entry: bool) -> BootEntry {
    BootEntry {
        indicator: r[0],
        media_type: r[1] & 0x0F,
        continuation: is_section_entry && r[1] & 0x20 != 0,
        atapi_driver: is_section_entry && r[1] & 0x40 != 0,
        scsi_driver: is_section_entry && r[1] & 0x80 != 0,
        load_segment: le16(&r[2..4]),
        system_type: r[4],
        sector_count: le16(&r[6..8]),
        load_rba: u32::from_le_bytes([r[8], r[9], r[10], r[11]]),
        is_section_entry,
        selection_criteria_type: is_section_entry.then_some(r[12]),
        selection_criteria: is_section_entry.then(|| core::array::from_fn(|i| r[13 + i])),
    }
}

/// What the structure expects next.
enum Expect {
    Default,
    Header,
    SectionEntry(u16),
    Extension(u16),
}

/// Parse a boot catalog: a validation entry, the Initial/Default entry, then section headers with their
/// entries, stopping where the structure ends (see [`End`]). A trailing partial record is ignored. The caller
/// bounds `d`, typically to one or a few sectors.
///
/// # Errors
///
/// [`ElToritoError::TooShort`] when `d` has no whole record, [`ElToritoError::BadValidation`] when the
/// first record is not a valid validation entry.
pub fn parse_catalog(d: &[u8]) -> Result<Catalog<'_>, ElToritoError> {
    let mut records = d.chunks_exact(ENTRY_LEN);
    let validation = parse_validation(records.next().ok_or(ElToritoError::TooShort)?)?;
    let mut entries = Vec::new();
    let mut expect = Expect::Default;
    let mut final_header = false;
    let end = loop {
        let Some(r) = records.next() else {
            break End::EndOfData;
        };
        if r.iter().all(|&b| b == 0) {
            break End::ZeroRecord;
        }
        match (&expect, r[0]) {
            (Expect::Default, 0x88 | 0x00) => {
                entries.push(Entry::Boot(boot_entry(r, false)));
                expect = Expect::Header;
            }
            (Expect::Header, 0x90 | 0x91) => {
                let h = SectionHeader {
                    indicator: r[0],
                    platform_id: r[1],
                    entry_count: le16(&r[2..4]),
                    id_string: &r[4..0x20],
                };
                final_header = h.indicator == 0x91;
                expect = if h.entry_count > 0 {
                    Expect::SectionEntry(h.entry_count)
                } else if final_header {
                    entries.push(Entry::Header(h));
                    break End::FinalHeader;
                } else {
                    Expect::Header
                };
                entries.push(Entry::Header(h));
            }
            (Expect::SectionEntry(left), 0x88 | 0x00) => {
                let left = *left;
                let e = boot_entry(r, true);
                entries.push(Entry::Boot(e));
                expect = if e.continuation {
                    Expect::Extension(left - 1)
                } else if left > 1 {
                    Expect::SectionEntry(left - 1)
                } else if final_header {
                    break End::FinalHeader;
                } else {
                    Expect::Header
                };
            }
            (Expect::Extension(left), 0x44) => {
                let left = *left;
                let more = r[1] & 0x20 != 0;
                entries.push(Entry::Extension { more });
                expect = if more {
                    Expect::Extension(left)
                } else if left > 0 {
                    Expect::SectionEntry(left)
                } else if final_header {
                    break End::FinalHeader;
                } else {
                    Expect::Header
                };
            }
            (_, other) => break End::Unexpected(other),
        }
    };
    Ok(Catalog {
        validation,
        entries,
        end,
    })
}
