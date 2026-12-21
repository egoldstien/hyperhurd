//! Legacy master boot record in logical block 0 (UEFI 2.10, 5.2.1 to 5.2.3, Tables 5.1 and 5.2; `docs/sources.md`).
//!
//! Everything takes `&[u8]`; nothing here opens a file or reads a sector. CHS fields are kept raw and never decoded.
//! The `BootCode` size is not modelled: it is 440 bytes (`docs/sources.md`, Second pass; the 424 in the page's Table 5.1
//! is a typo), and only the offsets from 440 on are used. Extended partitions are walked by [`ExtendedWalker`], built
//! from secondary sources.

use core::fmt;

/// Size in bytes of the part of logical block 0 this module reads (offsets 0 to 511).
pub const SECTOR_LEN: usize = 512;
/// Offset of the four-byte `UniqueMBRDiskSignature` (Table 5.1).
const DISK_SIGNATURE_OFFSET: usize = 440;
/// Offset of `PartitionRecord[4]` (Table 5.1).
const RECORDS_OFFSET: usize = 446;
/// Size of one partition record (Table 5.2).
const RECORD_LEN: usize = 16;
/// Number of partition records (Table 5.1).
const RECORD_COUNT: usize = 4;
/// Offset of the two-byte `Signature` (Table 5.1).
const SIGNATURE_OFFSET: usize = 510;
/// `OSType` value that marks a GPT protective record (Table 5.2).
pub const OS_TYPE_PROTECTIVE: u8 = 0xEE;

/// Why a sector was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Fewer than 512 bytes were supplied.
    TooShort {
        /// Number of bytes supplied.
        len: usize,
    },
    /// Byte 510 is not 0x55 or byte 511 is not 0xAA (the 16-bit constant 0xAA55).
    BadSignature,
    /// A used record ends after the last block of the disk, or its end does not fit in 64 bits.
    PastEnd {
        /// Index (0 to 3) of the record.
        index: usize,
    },
    /// Two used records share at least one block.
    Overlap {
        /// Index of the earlier record.
        first: usize,
        /// Index of the later record.
        second: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len } => {
                write!(f, "MBR sector needs {SECTOR_LEN} bytes, got {len}")
            }
            Self::BadSignature => f.write_str("MBR signature 0xAA55 not found at offset 510"),
            Self::PastEnd { index } => {
                write!(
                    f,
                    "MBR partition record {index} extends past the end of the disk"
                )
            }
            Self::Overlap { first, second } => {
                write!(f, "MBR partition records {first} and {second} overlap")
            }
        }
    }
}

impl core::error::Error for Error {}

/// Read a 32-bit LBA field from a partition record.
///
/// **Byte order:** no specification states it (`docs/sources.md`: UEFI declares `UINT8[4]`). Little-endian is what
/// util-linux's code reads and what `sfdisk` wrote in the checked image (`docs/sources.md`, Second pass and sfdisk check).
/// This is the only place that decides it.
fn lba_field(bytes: [u8; 4]) -> u32 {
    u32::from_le_bytes(bytes)
}

/// One 16-byte partition record (Table 5.2). CHS fields are raw bytes, never interpreted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Record {
    /// `BootIndicator`, offset 0 (0x80 means bootable; firmware ignores it).
    pub boot_indicator: u8,
    /// `StartingCHS`, offsets 1 to 3, raw.
    pub starting_chs: [u8; 3],
    /// `OSType`, offset 4.
    pub os_type: u8,
    /// `EndingCHS`, offsets 5 to 7, raw.
    pub ending_chs: [u8; 3],
    /// `StartingLBA`, offset 8 (little-endian, see `lba_field`).
    pub starting_lba: u32,
    /// `SizeInLBA`, offset 12 (little-endian, see `lba_field`).
    pub size_in_lba: u32,
}

impl Record {
    fn from_bytes(b: &[u8; RECORD_LEN]) -> Self {
        Self {
            boot_indicator: b[0],
            starting_chs: [b[1], b[2], b[3]],
            os_type: b[4],
            ending_chs: [b[5], b[6], b[7]],
            starting_lba: lba_field([b[8], b[9], b[10], b[11]]),
            size_in_lba: lba_field([b[12], b[13], b[14], b[15]]),
        }
    }

    /// False when `OSType` is 0 or `SizeInLBA` is 0, which 5.2.1 allows a reader to ignore.
    #[must_use]
    pub const fn is_used(&self) -> bool {
        self.os_type != 0 && self.size_in_lba != 0
    }
}

/// The MBR in logical block 0: disk signature and the four partition records.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sector {
    /// `UniqueMBRDiskSignature`, offset 440, as the raw four bytes.
    pub disk_signature: [u8; 4],
    /// `PartitionRecord[4]`, offset 446, in on-disk order.
    pub records: [Record; RECORD_COUNT],
}

/// What a used record means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An ordinary partition.
    Partition,
    /// `OSType` 0xEE: the disk uses GPT and this record only protects it. It is not a partition.
    Protective,
}

/// A used record that passed validation, with its range widened to 64 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Index (0 to 3) of the record in the sector.
    pub index: usize,
    /// Ordinary partition or GPT protective record.
    pub kind: Kind,
    /// First block of the range.
    pub start: u64,
    /// Number of blocks.
    pub size: u64,
    /// The raw record.
    pub record: Record,
}

/// The result of [`Sector::validate`]: the used records, by slot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Validated {
    entries: [Option<Entry>; RECORD_COUNT],
}

impl Validated {
    /// Every used record, protective or not, in on-disk order.
    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().flatten()
    }

    /// Only the ordinary partitions. A protective record is never yielded here.
    pub fn partitions(&self) -> impl Iterator<Item = &Entry> {
        self.entries().filter(|e| e.kind == Kind::Partition)
    }

    /// The GPT protective record, if one is present.
    #[must_use]
    pub fn protective(&self) -> Option<&Entry> {
        self.entries().find(|e| e.kind == Kind::Protective)
    }
}

impl Sector {
    /// Parse logical block 0. `block` must hold at least 512 bytes; bytes past 511 are ignored.
    ///
    /// # Errors
    /// [`Error::TooShort`] or [`Error::BadSignature`].
    pub fn parse(block: &[u8]) -> Result<Self, Error> {
        let Some(sector) = block.get(..SECTOR_LEN) else {
            return Err(Error::TooShort { len: block.len() });
        };
        if sector[SIGNATURE_OFFSET] != 0x55 || sector[SIGNATURE_OFFSET + 1] != 0xAA {
            return Err(Error::BadSignature);
        }
        let mut disk_signature = [0; 4];
        disk_signature.copy_from_slice(&sector[DISK_SIGNATURE_OFFSET..DISK_SIGNATURE_OFFSET + 4]);
        let mut records = [Record::default(); RECORD_COUNT];
        for (slot, chunk) in records
            .iter_mut()
            .zip(sector[RECORDS_OFFSET..SIGNATURE_OFFSET].chunks_exact(RECORD_LEN))
        {
            let mut raw = [0; RECORD_LEN];
            raw.copy_from_slice(chunk);
            *slot = Record::from_bytes(&raw);
        }
        Ok(Self {
            disk_signature,
            records,
        })
    }

    /// Check each used record against a disk of `disk_blocks` logical blocks, and used records against each other.
    ///
    /// Unused records are skipped. A used record with `OSType` 0xEE is reported as [`Kind::Protective`].
    ///
    /// # Errors
    /// [`Error::PastEnd`] when a used record does not lie within the disk, [`Error::Overlap`] when two share a block.
    pub fn validate(&self, disk_blocks: u64) -> Result<Validated, Error> {
        let mut out = Validated::default();
        for (index, record) in self.records.iter().enumerate() {
            if !record.is_used() {
                continue;
            }
            let start = u64::from(record.starting_lba);
            let size = u64::from(record.size_in_lba);
            match start.checked_add(size) {
                Some(end) if end <= disk_blocks => {}
                _ => return Err(Error::PastEnd { index }),
            }
            for first in out.entries() {
                // Both ranges end within `disk_blocks` (checked above), so these sums cannot overflow.
                if start < first.start + first.size && first.start < start + size {
                    return Err(Error::Overlap {
                        first: first.index,
                        second: index,
                    });
                }
            }
            let kind = if record.os_type == OS_TYPE_PROTECTIVE {
                Kind::Protective
            } else {
                Kind::Partition
            };
            out.entries[index] = Some(Entry {
                index,
                kind,
                start,
                size,
                record: *record,
            });
        }
        Ok(out)
    }
}

/// `OSType` values that mark an extended partition: 0x05 (CHS), 0x0F (LBA) and 0x85.
///
/// **Secondary source:** util-linux `pt-mbr.h` lists all three; Wikipedia says 0x05 and 0x0F; Microsoft's list has only
/// 0x05 (`docs/sources.md`, second pass). No specification states this.
pub const EXTENDED_OS_TYPES: [u8; 3] = [0x05, 0x0F, 0x85];

/// True when `os_type` is one of [`EXTENDED_OS_TYPES`].
#[must_use]
pub const fn is_extended_type(os_type: u8) -> bool {
    matches!(os_type, 0x05 | 0x0F | 0x85)
}

/// Why an extended boot record (EBR) chain was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtendedError {
    /// The EBR sector itself was refused ([`Error::TooShort`] or [`Error::BadSignature`]).
    Sector(Error),
    /// The extended partition's end does not fit in 64 bits.
    BadExtendedRange,
    /// Record 3 or 4 of an EBR is not all zero.
    JunkRecord {
        /// Index (2 or 3) of the record.
        index: usize,
    },
    /// The logical partition in record 1 does not lie inside the extended partition.
    LogicalOutOfRange,
    /// A non-zero link record whose `OSType` is not an extended type, or whose size is zero.
    BadLink,
    /// The link points outside the extended partition, or its arithmetic overflows.
    LinkOutOfRange,
    /// The link does not move forward, so following it would loop.
    LinkNotForward,
    /// More EBRs were presented than the caller's cap allows.
    TooManyLinks,
    /// [`ExtendedWalker::next`] was called after the chain ended or failed.
    Finished,
    /// Two logical partitions share a block. Raised by `readers::read_mbr`, not by the walker.
    LogicalOverlap,
    /// A logical partition covers an EBR sector. Raised by `readers::read_mbr`, not by the walker.
    LogicalCoversEbr,
}

impl fmt::Display for ExtendedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sector(e) => write!(f, "EBR sector refused: {e}"),
            Self::BadExtendedRange => f.write_str("extended partition range overflows 64 bits"),
            Self::JunkRecord { index } => write!(f, "EBR record {index} is not zero"),
            Self::LogicalOutOfRange => {
                f.write_str("EBR logical partition lies outside the extended partition")
            }
            Self::BadLink => f.write_str("EBR link record is not a sized extended-type record"),
            Self::LinkOutOfRange => f.write_str("EBR link lies outside the extended partition"),
            Self::LinkNotForward => f.write_str("EBR link does not move forward (loop)"),
            Self::TooManyLinks => f.write_str("EBR chain is longer than the allowed cap"),
            Self::Finished => f.write_str("EBR chain already ended"),
            Self::LogicalOverlap => f.write_str("two logical partitions overlap"),
            Self::LogicalCoversEbr => f.write_str("a logical partition covers an EBR sector"),
        }
    }
}

impl core::error::Error for ExtendedError {}

/// A logical partition found in an EBR, as an absolute range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Logical {
    /// Absolute first block (record 1's `StartingLBA` plus this EBR's own LBA).
    pub start: u64,
    /// Number of blocks.
    pub size: u64,
    /// `OSType` of record 1.
    pub os_type: u8,
    /// Absolute LBA of the next EBR, or `None` when this was the last.
    pub next_ebr: Option<u64>,
}

/// One step of the walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// A logical partition; `next_ebr` says whether to fetch another sector.
    Logical(Logical),
    /// This EBR holds no logical partition but links onward: fetch the sector at this absolute LBA.
    NextEbrLba(u64),
    /// This EBR holds nothing and does not link: the chain is over.
    End,
}

/// Sans-I/O walker over an extended-partition chain.
///
/// **Built from secondary sources** (util-linux code and Wikipedia; `docs/sources.md`, second pass), not a specification.
/// The caller reads the sector at [`next_lba`](Self::next_lba) (first the extended partition's start), hands it to
/// [`next`](Self::next), and repeats until the walker asks for no more sectors. Record 1's `StartingLBA` is relative to the
/// EBR's own sector; record 2, the link, is relative to the start of the extended partition.
#[derive(Clone, Copy, Debug)]
pub struct ExtendedWalker {
    ext_start: u64,
    ext_end: u64,
    max_links: usize,
    seen: usize,
    next: Option<u64>,
}

impl ExtendedWalker {
    /// Start a walk over the extended partition `[ext_start, ext_start + ext_size)`, accepting at most `max_links` EBRs.
    ///
    /// # Errors
    /// [`ExtendedError::BadExtendedRange`] when the end does not fit in 64 bits.
    pub fn new(ext_start: u64, ext_size: u64, max_links: usize) -> Result<Self, ExtendedError> {
        let ext_end = ext_start
            .checked_add(ext_size)
            .ok_or(ExtendedError::BadExtendedRange)?;
        Ok(Self {
            ext_start,
            ext_end,
            max_links,
            seen: 0,
            next: (ext_size > 0).then_some(ext_start),
        })
    }

    /// Absolute LBA of the EBR the caller must supply next, or `None` when the walk is over.
    #[must_use]
    pub const fn next_lba(&self) -> Option<u64> {
        self.next
    }

    /// Parse the EBR sector found at [`next_lba`](Self::next_lba).
    ///
    /// # Errors
    /// An [`ExtendedError`]; after any error, and after the chain ends, the walker is finished.
    pub fn next(&mut self, ebr_sector: &[u8]) -> Result<Step, ExtendedError> {
        let Some(here) = self.next.take() else {
            return Err(ExtendedError::Finished);
        };
        if self.seen >= self.max_links {
            return Err(ExtendedError::TooManyLinks);
        }
        self.seen += 1;
        let sector = Sector::parse(ebr_sector).map_err(ExtendedError::Sector)?;
        for (index, junk) in sector.records.iter().enumerate().skip(2) {
            if *junk != Record::default() {
                return Err(ExtendedError::JunkRecord { index });
            }
        }
        let rec = &sector.records[0];
        let logical = if rec.is_used() {
            let start = here
                .checked_add(u64::from(rec.starting_lba))
                .ok_or(ExtendedError::LogicalOutOfRange)?;
            let size = u64::from(rec.size_in_lba);
            match start.checked_add(size) {
                Some(end) if end <= self.ext_end => {}
                _ => return Err(ExtendedError::LogicalOutOfRange),
            }
            Some((start, size, rec.os_type))
        } else {
            None
        };
        let link = &sector.records[1];
        let next = if *link == Record::default() {
            None
        } else {
            if !is_extended_type(link.os_type) || link.size_in_lba == 0 {
                return Err(ExtendedError::BadLink);
            }
            let lba = self
                .ext_start
                .checked_add(u64::from(link.starting_lba))
                .ok_or(ExtendedError::LinkOutOfRange)?;
            match lba.checked_add(u64::from(link.size_in_lba)) {
                Some(end) if end <= self.ext_end => {}
                _ => return Err(ExtendedError::LinkOutOfRange),
            }
            if lba <= here {
                return Err(ExtendedError::LinkNotForward);
            }
            Some(lba)
        };
        self.next = next;
        Ok(match (logical, next) {
            (Some((start, size, os_type)), next_ebr) => Step::Logical(Logical {
                start,
                size,
                os_type,
                next_ebr,
            }),
            (None, Some(lba)) => Step::NextEbrLba(lba),
            (None, None) => Step::End,
        })
    }
}
