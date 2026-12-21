//! GUID Partition Table types (UEFI 2.10, chapter 5; `docs/sources.md`).

use crate::Guid;
use core::fmt;
use core::ops::Range;

/// Why a header or an entry array was refused. No input makes the parsers panic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The slice is shorter than the structure being read.
    Truncated,
    /// The first eight bytes are not `EFI PART`.
    BadSignature,
    /// Revision is not 0x00010000.
    BadRevision(u32),
    /// `HeaderSize` is under 92 or over the block length the caller supplied.
    BadHeaderSize(u32),
    /// A reserved field (offset 20, or the bytes from `HeaderSize` to the end of the block) is not zero.
    ReservedNotZero,
    /// `FirstUsableLBA` is greater than `LastUsableLBA`.
    BadUsableRange,
    /// `MyLBA` names a different block than the one the caller says it read.
    MyLbaMismatch {
        /// The LBA the caller read the header from.
        expected: u64,
        /// The value of the `MyLBA` field.
        found: u64,
    },
    /// `SizeOfPartitionEntry` is not 128 x 2^n.
    BadEntrySize(u32),
    /// The entry array is larger than the caller's cap, or its size overflows.
    ArrayTooLarge,
    /// The slice holding the entry array is shorter than count times size.
    ArrayTruncated,
    /// A used entry has `EndingLBA` before `StartingLBA`, or lies outside `FirstUsable`..=`LastUsable`.
    EntryOutOfRange,
    /// `HeaderCRC32` does not match the header bytes.
    HeaderCrcMismatch,
    /// `PartitionEntryArrayCRC32` does not match the entry array bytes.
    ArrayCrcMismatch,
    /// Two used entries share at least one block (UEFI 2.10 5.3.1: partitions may not overlap).
    Overlap {
        /// Array index of the earlier entry (counting unused slots; the first slot is 0).
        first: usize,
        /// Array index of the later entry.
        second: usize,
    },
    /// `AlternateLBA` does not name the other header's location.
    AlternateLbaMismatch {
        /// Where the other header must be (LBA 1 for the backup, the last LBA for the primary).
        expected: u64,
        /// The value of the `AlternateLBA` field.
        found: u64,
    },
    /// The entry array is not between the primary header and `FirstUsableLBA`, or between `LastUsableLBA` and the
    /// backup header (or its block arithmetic overflows).
    ArrayMisplaced,
    /// `LastUsableLBA` leaves no block between itself and the backup header (the last LBA) for the backup entry array
    /// that UEFI 5.3.1 puts there: the usable range runs into the backup header, or past the disk.
    LastUsableOutOfRange,
    /// The caller supplied no bytes for this copy, or the disk or block size is too small to hold one.
    CopyAbsent,
    /// Neither header is valid: there is no GPT (UEFI 2.10 5.3.2). [`examine`] reports why each copy failed.
    NoValidGpt,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("slice too short for the structure"),
            Self::BadSignature => f.write_str("GPT header signature is not \"EFI PART\""),
            Self::BadRevision(r) => write!(f, "GPT header revision {r:#010x} is not 0x00010000"),
            Self::BadHeaderSize(s) => write!(f, "GPT HeaderSize {s} is under 92 or over the block"),
            Self::ReservedNotZero => f.write_str("a reserved GPT header field is not zero"),
            Self::BadUsableRange => f.write_str("FirstUsableLBA is greater than LastUsableLBA"),
            Self::MyLbaMismatch { expected, found } => {
                write!(
                    f,
                    "MyLBA is {found} but the header was read from LBA {expected}"
                )
            }
            Self::BadEntrySize(s) => write!(f, "SizeOfPartitionEntry {s} is not 128 x 2^n"),
            Self::ArrayTooLarge => f.write_str("partition entry array exceeds the cap"),
            Self::ArrayTruncated => f.write_str("partition entry array is longer than the slice"),
            Self::EntryOutOfRange => {
                f.write_str("partition entry LBAs are inconsistent or outside the usable range")
            }
            Self::Overlap { first, second } => {
                write!(f, "partition entries {first} and {second} overlap")
            }
            Self::HeaderCrcMismatch => f.write_str("GPT header CRC does not match"),
            Self::ArrayCrcMismatch => f.write_str("GPT entry array CRC does not match"),
            Self::AlternateLbaMismatch { expected, found } => {
                write!(
                    f,
                    "AlternateLBA is {found} but the other header is at LBA {expected}"
                )
            }
            Self::ArrayMisplaced => {
                f.write_str("partition entry array is not between the header and the usable range")
            }
            Self::LastUsableOutOfRange => f.write_str(
                "LastUsableLBA leaves no block for the backup entry array before the backup header",
            ),
            Self::CopyAbsent => f.write_str("no bytes were supplied for this GPT copy"),
            Self::NoValidGpt => f.write_str("neither GPT header is valid"),
        }
    }
}

impl core::error::Error for Error {}

/// Reads `N` bytes at `off`, or [`Error::Truncated`].
fn take<const N: usize>(buf: &[u8], off: usize) -> Result<[u8; N], Error> {
    let end = off.checked_add(N).ok_or(Error::Truncated)?;
    buf.get(off..end)
        .and_then(|s| s.try_into().ok())
        .ok_or(Error::Truncated)
}

// BYTE ORDER: no specification page read states it; little-endian is what a real Windows-written disk and an
// sfdisk-written one hold (docs/sources.md, "Real-image check" and the 2026-12-13 section). It is decided in exactly
// these three functions; every integer in this module goes through them.
fn le_u16(buf: &[u8], off: usize) -> Result<u16, Error> {
    take(buf, off).map(u16::from_le_bytes)
}

fn le_u32(buf: &[u8], off: usize) -> Result<u32, Error> {
    take(buf, off).map(u32::from_le_bytes)
}

fn le_u64(buf: &[u8], off: usize) -> Result<u64, Error> {
    take(buf, off).map(u64::from_le_bytes)
}

/// The eight signature bytes, `EFI PART` (the 64-bit constant of Table 5.5 read little-endian; derived, see
/// docs/sources.md).
const SIGNATURE: [u8; 8] = *b"EFI PART";
const REVISION: u32 = 0x0001_0000;
const MIN_HEADER_SIZE: u32 = 92;
const MIN_ENTRY_SIZE: u32 = 128;

/// A parsed GPT header (Table 5.5). Integers are read little-endian (see `le_u32`). [`Header::parse`] keeps the CRC
/// fields as read; [`Header::verify_header_crc`] and [`Header::verify_array_crc`] check them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// `HeaderSize`, 92 up to the block length.
    pub header_size: u32,
    /// `HeaderCRC32` as stored.
    pub header_crc32: u32,
    /// `MyLBA`, equal to the LBA the header was read from.
    pub my_lba: u64,
    /// `AlternateLBA`.
    pub alternate_lba: u64,
    /// `FirstUsableLBA`.
    pub first_usable_lba: u64,
    /// `LastUsableLBA`, inclusive.
    pub last_usable_lba: u64,
    /// `DiskGUID`.
    pub disk_guid: Guid,
    /// `PartitionEntryLBA`.
    pub partition_entry_lba: u64,
    /// `NumberOfPartitionEntries`.
    pub number_of_entries: u32,
    /// `SizeOfPartitionEntry` as stored; [`Header::entry_array_range`] requires 128 x 2^n.
    pub size_of_entry: u32,
    /// `PartitionEntryArrayCRC32` as stored.
    pub entry_array_crc32: u32,
}

impl Header {
    /// Parses the header held in `block`, a whole logical block read from LBA `read_lba`.
    ///
    /// # Errors
    /// Any [`Error`] other than the entry-array ones.
    pub fn parse(block: &[u8], read_lba: u64) -> Result<Self, Error> {
        if take::<8>(block, 0)? != SIGNATURE {
            return Err(Error::BadSignature);
        }
        let revision = le_u32(block, 8)?;
        if revision != REVISION {
            return Err(Error::BadRevision(revision));
        }
        let header_size = le_u32(block, 12)?;
        let size = usize::try_from(header_size).map_err(|_| Error::BadHeaderSize(header_size))?;
        if header_size < MIN_HEADER_SIZE || size > block.len() {
            return Err(Error::BadHeaderSize(header_size));
        }
        if le_u32(block, 20)? != 0 || block.get(size..).is_none_or(|t| t.iter().any(|&b| b != 0)) {
            return Err(Error::ReservedNotZero);
        }
        let my_lba = le_u64(block, 24)?;
        if my_lba != read_lba {
            return Err(Error::MyLbaMismatch {
                expected: read_lba,
                found: my_lba,
            });
        }
        let first_usable_lba = le_u64(block, 40)?;
        let last_usable_lba = le_u64(block, 48)?;
        if first_usable_lba > last_usable_lba {
            return Err(Error::BadUsableRange);
        }
        Ok(Self {
            header_size,
            header_crc32: le_u32(block, 16)?,
            my_lba,
            alternate_lba: le_u64(block, 32)?,
            first_usable_lba,
            last_usable_lba,
            disk_guid: Guid::from_bytes(take(block, 56)?),
            partition_entry_lba: le_u64(block, 72)?,
            number_of_entries: le_u32(block, 80)?,
            size_of_entry: le_u32(block, 84)?,
            entry_array_crc32: le_u32(block, 88)?,
        })
    }

    /// The bytes the entry array occupies, counted from `PartitionEntryLBA`: `0..count x size`. This is also the range
    /// `PartitionEntryArrayCRC32` covers (slack in the last block excluded). Nothing is allocated.
    ///
    /// # Errors
    /// [`Error::BadEntrySize`] unless the size is 128 x 2^n; [`Error::ArrayTooLarge`] when the product overflows or
    /// exceeds `max_bytes`.
    pub fn entry_array_range(&self, max_bytes: usize) -> Result<Range<usize>, Error> {
        let size = self.size_of_entry;
        if size < MIN_ENTRY_SIZE || !size.is_power_of_two() {
            return Err(Error::BadEntrySize(size));
        }
        let total = u64::from(self.number_of_entries)
            .checked_mul(u64::from(size))
            .and_then(|t| usize::try_from(t).ok())
            .filter(|&t| t <= max_bytes)
            .ok_or(Error::ArrayTooLarge)?;
        Ok(0..total)
    }

    /// Checks `HeaderCRC32` against `block`, the same block this header was parsed from: CRC-32 over `HeaderSize` bytes
    /// with the checksum field read as zero (UEFI 2.10, Table 5.5). Nothing is copied.
    ///
    /// # Errors
    /// [`Error::Truncated`] when `block` is shorter than `HeaderSize`; [`Error::HeaderCrcMismatch`].
    pub fn verify_header_crc(&self, block: &[u8]) -> Result<(), Error> {
        let size = usize::try_from(self.header_size).map_err(|_| Error::Truncated)?;
        let bytes = block.get(..size).ok_or(Error::Truncated)?;
        let crc = crate::crc::Crc32::new()
            .update(&bytes[..16])
            .update(&[0; 4])
            .update(&bytes[20..])
            .finish();
        if crc == self.header_crc32 {
            Ok(())
        } else {
            Err(Error::HeaderCrcMismatch)
        }
    }

    /// Checks `PartitionEntryArrayCRC32` against `array`, the bytes from `PartitionEntryLBA`: CRC-32 over count times
    /// size bytes, slack in the last block excluded. The range is checked against `max_bytes` and `array.len()`
    /// first.
    ///
    /// # Errors
    /// The errors of [`Header::entries`], and [`Error::ArrayCrcMismatch`].
    pub fn verify_array_crc(&self, array: &[u8], max_bytes: usize) -> Result<(), Error> {
        let range = self.entry_array_range(max_bytes)?;
        let bytes = array.get(range).ok_or(Error::ArrayTruncated)?;
        if crate::crc::crc32(bytes) == self.entry_array_crc32 {
            Ok(())
        } else {
            Err(Error::ArrayCrcMismatch)
        }
    }

    /// Iterates the used entries of `array`, the bytes starting at `PartitionEntryLBA`. The range is checked against
    /// `max_bytes` and `array.len()` before the first entry is read; nothing is allocated.
    ///
    /// # Errors
    /// The errors of [`Header::entry_array_range`], and [`Error::ArrayTruncated`].
    pub fn entries<'a>(&self, array: &'a [u8], max_bytes: usize) -> Result<Entries<'a>, Error> {
        let range = self.entry_array_range(max_bytes)?;
        let bytes = array.get(range).ok_or(Error::ArrayTruncated)?;
        Ok(Entries {
            bytes,
            // A power of two of at least 128 that already fit under `max_bytes`, so it fits a usize.
            size: usize::try_from(self.size_of_entry).map_err(|_| Error::ArrayTooLarge)?,
            first: self.first_usable_lba,
            last: self.last_usable_lba,
        })
    }
}

impl Header {
    /// Checks that no two used entries of `array` overlap. Ranges are `StartingLBA..=EndingLBA` inclusive, so ranges
    /// with `end + 1 == start` are adjacent, not overlapping; identical ranges, containment and a shared single block
    /// all overlap. Unused entries (all-zero type GUID) are skipped.
    ///
    /// Cost: O(n log n) for `n` slots: each slot is parsed once, the used ranges are sorted by `StartingLBA` and
    /// compared against the running maximum of `EndingLBA`. One `Vec` of at most `n` triples is allocated; `n` is
    /// bounded by `max_bytes / SizeOfPartitionEntry` because the array range is checked as in [`Header::entries`]
    /// before anything is allocated.
    ///
    /// Error order: every slot is parsed first, so an entry error (in slot order) wins over any overlap. Earlier
    /// versions scanned pairs and could report an overlap in low slots before an entry error in a later slot. With
    /// several overlapping pairs, the pair named is the one the sorted scan meets first (smaller index in `first`),
    /// not necessarily the lowest slot pair.
    ///
    /// # Errors
    /// The errors of [`Header::entries`]; any error the entry parser reports ([`Error::EntryOutOfRange`]); and
    /// [`Error::Overlap`] naming the array indices of an overlapping pair.
    pub fn check_no_overlap(&self, array: &[u8], max_bytes: usize) -> Result<(), Error> {
        let entries = self.entries(array, max_bytes)?;
        let (bytes, size) = (entries.bytes, entries.size);
        let count = bytes.len() / size;
        // (starting LBA, ending LBA, slot index), used entries only.
        let mut used: Vec<(u64, u64, usize)> = Vec::new();
        for i in 0..count {
            let start = i.checked_mul(size).ok_or(Error::ArrayTruncated)?;
            let end = start.checked_add(size).ok_or(Error::ArrayTruncated)?;
            let raw = bytes.get(start..end).ok_or(Error::ArrayTruncated)?;
            if let Some(e) = Entry::parse(raw, entries.first, entries.last)? {
                used.push((e.starting_lba, e.ending_lba, i));
            }
        }
        used.sort_unstable();
        // The entry with the largest ending LBA among those already passed.
        let mut reach: Option<(u64, usize)> = None;
        for &(start, end, i) in &used {
            if let Some((max_end, j)) = reach {
                if start <= max_end {
                    return Err(Error::Overlap {
                        first: i.min(j),
                        second: i.max(j),
                    });
                }
            }
            if reach.is_none_or(|(max_end, _)| end > max_end) {
                reach = Some((end, i));
            }
        }
        Ok(())
    }
}

/// One used partition entry (Table 5.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// `PartitionTypeGUID`, never all zero here.
    pub type_guid: Guid,
    /// `UniquePartitionGUID`.
    pub unique_guid: Guid,
    /// `StartingLBA`.
    pub starting_lba: u64,
    /// `EndingLBA`, inclusive.
    pub ending_lba: u64,
    /// The attribute field.
    pub attributes: Attributes,
    /// `PartitionName` as the 36 raw 16-bit units on disk. The type is `CHAR16` and UEFI 2.10 Table 2.3 makes strings
    /// UCS-2 unless stated otherwise (docs/sources.md, Second pass), so the units are not claimed to be valid UTF-16.
    pub name: [u16; 36],
}

impl Entry {
    /// The name units before the first zero unit (the name is null-terminated).
    #[must_use]
    pub fn name_units(&self) -> &[u16] {
        let n = self
            .name
            .iter()
            .position(|&u| u == 0)
            .unwrap_or(self.name.len());
        &self.name[..n]
    }

    fn parse(bytes: &[u8], first: u64, last: u64) -> Result<Option<Self>, Error> {
        let type_guid = Guid::from_bytes(take(bytes, 0)?);
        if type_guid.is_zero() {
            return Ok(None);
        }
        let starting_lba = le_u64(bytes, 32)?;
        let ending_lba = le_u64(bytes, 40)?;
        if ending_lba < starting_lba || starting_lba < first || ending_lba > last {
            return Err(Error::EntryOutOfRange);
        }
        let mut name = [0u16; 36];
        for (i, unit) in name.iter_mut().enumerate() {
            *unit = le_u16(bytes, 56 + 2 * i)?;
        }
        Ok(Some(Self {
            type_guid,
            unique_guid: Guid::from_bytes(take(bytes, 16)?),
            starting_lba,
            ending_lba,
            attributes: Attributes(le_u64(bytes, 48)?),
            name,
        }))
    }
}

/// Iterator over the used entries of a borrowed array; unused (all-zero type GUID) entries are skipped.
#[derive(Clone, Debug)]
pub struct Entries<'a> {
    bytes: &'a [u8],
    size: usize,
    first: u64,
    last: u64,
}

impl Iterator for Entries<'_> {
    type Item = Result<Entry, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.size > 0 && self.bytes.len() >= self.size {
            let (this, rest) = self.bytes.split_at(self.size);
            self.bytes = rest;
            match Entry::parse(this, self.first, self.last) {
                Ok(None) => {}
                Ok(Some(e)) => return Some(Ok(e)),
                Err(e) => return Some(Err(e)),
            }
        }
        None
    }
}

/// The 64-bit attribute field of a GPT partition entry (Table 5.8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attributes(pub u64);

impl Attributes {
    /// Bit 0: the platform requires this partition.
    #[must_use]
    pub const fn required(self) -> bool {
        self.0 & 1 != 0
    }

    /// Bit 1: firmware must not produce a Block IO protocol for the partition.
    #[must_use]
    pub const fn no_block_io(self) -> bool {
        self.0 & (1 << 1) != 0
    }

    /// Bit 2: reserved for legacy BIOS software.
    #[must_use]
    pub const fn legacy_bios_bootable(self) -> bool {
        self.0 & (1 << 2) != 0
    }

    /// Bits 3 to 47, which the specification leaves undefined and requires to be zero, shifted down to bit 0.
    /// Reported, never refused.
    #[must_use]
    pub const fn undefined_bits(self) -> u64 {
        (self.0 >> 3) & ((1 << 45) - 1)
    }

    /// Bits 48 to 63, owned by the partition type GUID's definer.
    #[must_use]
    pub const fn type_specific(self) -> u16 {
        (self.0 >> 48) as u16
    }
}

/// One GPT copy as the caller read it: the header block and the entry array starting at `PartitionEntryLBA`.
#[derive(Clone, Copy, Debug)]
pub struct Copy<'a> {
    /// The whole logical block holding the header (LBA 1 for the primary, the last LBA for the backup).
    pub block: &'a [u8],
    /// The bytes from `PartitionEntryLBA` onward (at least count times size).
    pub array: &'a [u8],
}

/// Which copy [`select`] chose (UEFI 2.10 5.3.2 as recorded in `docs/sources.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Used {
    /// Both copies are valid; the primary is used.
    Primary,
    /// The primary is invalid and the backup valid. Restoring the primary is the caller's decision, never done here.
    BackupOnly,
    /// The backup is invalid and the primary valid.
    PrimaryOnly,
}

/// The outcome of [`select`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    /// Which copy to use.
    pub used: Used,
    /// The header of the copy used.
    pub header: Header,
    /// With both copies valid, whether they agree: same `DiskGUID`, usable range, entry count and size, and identical
    /// bytes over the covered array range. `None` when only one copy is valid.
    pub agree: Option<bool>,
    /// Why the primary was refused, if it was.
    pub primary_fault: Option<Error>,
    /// Why the backup was refused, if it was.
    pub backup_fault: Option<Error>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Primary,
    Backup,
}

fn check_copy(
    copy: Option<Copy<'_>>,
    role: Role,
    disk_blocks: u64,
    block_size: usize,
    max_bytes: usize,
) -> Result<Header, Error> {
    let copy = copy.ok_or(Error::CopyAbsent)?;
    if block_size == 0 || disk_blocks < 2 {
        return Err(Error::CopyAbsent);
    }
    let last = disk_blocks - 1;
    let (here, other) = match role {
        Role::Primary => (1, last),
        Role::Backup => (last, 1),
    };
    let block = copy.block.get(..block_size).ok_or(Error::Truncated)?;
    let h = Header::parse(block, here)?;
    h.verify_header_crc(block)?;
    h.verify_array_crc(copy.array, max_bytes)?;
    if h.alternate_lba != other {
        return Err(Error::AlternateLbaMismatch {
            expected: other,
            found: h.alternate_lba,
        });
    }
    let bytes = h.entry_array_range(max_bytes)?.end;
    let blocks = u64::try_from(bytes.div_ceil(block_size)).map_err(|_| Error::ArrayMisplaced)?;
    let end = h
        .partition_entry_lba
        .checked_add(blocks)
        .ok_or(Error::ArrayMisplaced)?;
    let placed = match role {
        Role::Primary => h.partition_entry_lba > h.my_lba && end <= h.first_usable_lba,
        Role::Backup => h.partition_entry_lba > h.last_usable_lba && end <= h.my_lba,
    };
    if !placed {
        return Err(Error::ArrayMisplaced);
    }
    // UEFI 5.3.1: the backup array lies after `LastUsableLBA` and ends before the backup header (the last LBA), so at
    // least one block lies between them. Applied to both copies: the primary names no backup array, but its
    // `LastUsableLBA` must still leave that block (and so lie inside the disk). The 16,384-byte reservation of the
    // same section is not enforced (docs/sources.md, 2026-12-16): it is a reservation, not a size the array must have.
    let room = h
        .last_usable_lba
        .checked_add(2)
        .is_some_and(|end| end <= last);
    if room {
        Ok(h)
    } else {
        Err(Error::LastUsableOutOfRange)
    }
}

/// Each copy's validity, with the reason when it failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Examined {
    /// The primary header (LBA 1), or the first reason it was refused.
    pub primary: Result<Header, Error>,
    /// The backup header (last LBA), or the first reason it was refused.
    pub backup: Result<Header, Error>,
}

/// Validates both copies independently. A copy is valid when its header parses at the expected LBA (`MyLBA`), the
/// header and entry-array CRCs pass, `AlternateLBA` names the other header, and the entry array lies where 5.3.2 puts
/// it (primary: after the header and before `FirstUsableLBA`; backup: after `LastUsableLBA` and before the backup
/// header). `block_size` is the logical block size in bytes; `max_bytes` caps an entry array. Read-only; nothing is
/// allocated.
#[must_use]
pub fn examine(
    primary: Option<Copy<'_>>,
    backup: Option<Copy<'_>>,
    disk_blocks: u64,
    block_size: usize,
    max_bytes: usize,
) -> Examined {
    Examined {
        primary: check_copy(primary, Role::Primary, disk_blocks, block_size, max_bytes),
        backup: check_copy(backup, Role::Backup, disk_blocks, block_size, max_bytes),
    }
}

fn agrees(p: &Header, pa: &[u8], b: &Header, ba: &[u8], max_bytes: usize) -> bool {
    let (Ok(pr), Ok(br)) = (
        p.entry_array_range(max_bytes),
        b.entry_array_range(max_bytes),
    ) else {
        return false;
    };
    p.disk_guid == b.disk_guid
        && p.first_usable_lba == b.first_usable_lba
        && p.last_usable_lba == b.last_usable_lba
        && p.number_of_entries == b.number_of_entries
        && p.size_of_entry == b.size_of_entry
        && matches!((pa.get(pr), ba.get(br)), (Some(x), Some(y)) if x == y)
}

/// Decides which copy to use, read-only and without repairing anything (see [`examine`] for validity).
///
/// # Errors
/// [`Error::NoValidGpt`] when neither copy is valid; call [`examine`] for the reasons.
pub fn select(
    primary: Option<Copy<'_>>,
    backup: Option<Copy<'_>>,
    disk_blocks: u64,
    block_size: usize,
    max_bytes: usize,
) -> Result<Selection, Error> {
    let e = examine(primary, backup, disk_blocks, block_size, max_bytes);
    let fault = |r: &Result<Header, Error>| r.as_ref().err().copied();
    let (primary_fault, backup_fault) = (fault(&e.primary), fault(&e.backup));
    let (used, header, agree) = match (e.primary, e.backup) {
        (Ok(p), Ok(b)) => {
            let pa = primary.map_or(&[][..], |c| c.array);
            let ba = backup.map_or(&[][..], |c| c.array);
            (Used::Primary, p, Some(agrees(&p, pa, &b, ba, max_bytes)))
        }
        (Ok(p), Err(_)) => (Used::PrimaryOnly, p, None),
        (Err(_), Ok(b)) => (Used::BackupOnly, b, None),
        (Err(_), Err(_)) => return Err(Error::NoValidGpt),
    };
    Ok(Selection {
        used,
        header,
        agree,
        primary_fault,
        backup_fault,
    })
}
