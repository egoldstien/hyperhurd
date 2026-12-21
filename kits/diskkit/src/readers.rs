//! Readers that pull their own bytes from a [`ByteSource`] with hostile-input discipline (`core.hostile`, `part.slice`).
//!
//! [`read_mbr`] (and [`read_mbr_with_block_size`] for 4096-byte sectors) and [`read_apm`] take the caller's source and
//! read exactly the sectors they need, 512 bytes at a time into a stack array. Nothing the image says sizes an
//! allocation or a loop before it has been checked: the number of logical partitions is bounded by [`Caps::max_links`],
//! the number of map blocks by [`Caps::max_apm_blocks`] and by
//! the source length, and every offset is computed with checked arithmetic (a failed or out-of-range read is an error,
//! never a retry). A source whose `len` lies gets an error from the first read it cannot serve.
//!
//! Layout facts come from `docs/sources.md` through the parsers in [`mbr`] and [`apm`]; this module adds none. The MBR
//! byte order carries the caveat recorded there (util-linux code, not a specification).

use crate::part::{self, ByteRange};
use crate::probe::{self, BlockSize};
use crate::source::{self, ByteSource};
use crate::{apm, gpt, mbr};
use core::fmt;

/// The MBR block size, and the device block size [`read_apm`] assumes when block 0 has no `$4552`: 512 bytes.
pub const BLOCK_SIZE: u64 = 512;

/// Default for [`Caps::max_links`]: at most 128 EBRs are read in total. **An owner-tunable default**, not a figure from
/// any specification.
pub const DEFAULT_MAX_LINKS: usize = 128;
/// Default for [`Caps::max_apm_blocks`]: at most 4096 map blocks (2 MiB of map). **An owner-tunable default**, not a
/// figure from any specification.
pub const DEFAULT_MAX_APM_BLOCKS: u32 = 4096;

/// Limits on how much a reader will do on the strength of what an image claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    /// The most extended boot records [`read_mbr`] reads, summed over all extended partitions.
    pub max_links: usize,
    /// The largest `pmMapBlkCnt` [`read_apm`] accepts.
    pub max_apm_blocks: u32,
}

impl Default for Caps {
    fn default() -> Self {
        Self {
            max_links: DEFAULT_MAX_LINKS,
            max_apm_blocks: DEFAULT_MAX_APM_BLOCKS,
        }
    }
}

/// Why a read-and-parse failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The byte source refused a read.
    Source(source::Error),
    /// Logical block 0 or a primary record was refused.
    Mbr(mbr::Error),
    /// An extended boot record chain was refused.
    Extended(mbr::ExtendedError),
    /// A map entry or the map size was refused.
    Apm(apm::Error),
    /// A partition could not be turned into a byte range of the disk.
    Range(part::Error),
    /// A GPT header, entry array or selection was refused ([`read_gpt`]).
    Gpt(gpt::Error),
    /// [`read_gpt`] or [`read_mbr_with_block_size`] was given a logical block size other than 512 or 4096.
    BlockSize(usize),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(e) => write!(f, "source: {e}"),
            Self::Mbr(e) => write!(f, "MBR: {e}"),
            Self::Extended(e) => write!(f, "extended partition: {e}"),
            Self::Apm(e) => write!(f, "partition map: {e}"),
            Self::Range(e) => write!(f, "partition range: {e}"),
            Self::Gpt(e) => write!(f, "GPT: {e}"),
            Self::BlockSize(n) => write!(f, "logical block size {n} is not 512 or 4096"),
        }
    }
}

impl core::error::Error for ReadError {}

impl From<source::Error> for ReadError {
    fn from(e: source::Error) -> Self {
        Self::Source(e)
    }
}
impl From<mbr::Error> for ReadError {
    fn from(e: mbr::Error) -> Self {
        Self::Mbr(e)
    }
}
impl From<mbr::ExtendedError> for ReadError {
    fn from(e: mbr::ExtendedError) -> Self {
        Self::Extended(e)
    }
}
impl From<apm::Error> for ReadError {
    fn from(e: apm::Error) -> Self {
        Self::Apm(e)
    }
}
impl From<gpt::Error> for ReadError {
    fn from(e: gpt::Error) -> Self {
        Self::Gpt(e)
    }
}
impl From<part::Error> for ReadError {
    fn from(e: part::Error) -> Self {
        Self::Range(e)
    }
}

/// Read the first 512 bytes of logical block `lba` of `block_size` bytes into `buf`, with the byte offset computed by
/// checked arithmetic. Everything this module parses from a block (an MBR, an EBR, an APM entry) sits in its first 512
/// bytes, so a larger block is never read whole.
fn read_block<S: ByteSource + ?Sized>(
    source: &S,
    lba: u64,
    block_size: u64,
    buf: &mut [u8; 512],
) -> Result<(), ReadError> {
    let offset = lba
        .checked_mul(block_size)
        .ok_or(source::Error::OutOfRange {
            offset: u64::MAX,
            len: block_size,
        })?;
    source.read_at(offset, buf)?;
    Ok(())
}

/// One primary record of an MBR with the byte range it covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrimaryPartition {
    /// The validated record (index, kind, block range, raw record).
    pub entry: mbr::Entry,
    /// The same range in bytes of the disk.
    pub range: ByteRange,
}

/// An MBR read through a source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MbrTable {
    /// The four-byte disk signature.
    pub disk_signature: [u8; 4],
    /// Every used primary record in on-disk order (at most four), protective and extended ones included.
    pub primaries: Vec<PrimaryPartition>,
    /// The logical partitions of every extended partition, in chain order; never more than [`Caps::max_links`].
    pub logicals: Vec<ByteRange>,
    /// The `OSType` of each logical partition (record 1 of its EBR): same length and order as
    /// [`logicals`](Self::logicals).
    pub logical_types: Vec<u8>,
}

/// Read and validate the MBR of `source` with 512-byte blocks, and walk its extended partitions: [`read_mbr_with_block_size`]
/// with a block size of 512.
///
/// # Limitation: 512-byte blocks
/// A disk with 4096-byte logical sectors counts 4096-byte blocks in its MBR, and nothing in an MBR says which size it
/// counts in (`docs/sources.md`, "MBR on a 4096-byte-sector disk"). This function always assumes 512, so on such a disk
/// its ranges are 8 times too small and the EBRs are read at the wrong offsets. Use [`read_mbr_with_block_size`] when the
/// caller knows the size.
///
/// # Errors
/// As [`read_mbr_with_block_size`] (never [`ReadError::BlockSize`]).
pub fn read_mbr<S: ByteSource + ?Sized>(source: &S, caps: Caps) -> Result<MbrTable, ReadError> {
    read_mbr_n(source, BLOCK_SIZE, caps)
}

/// Read and validate the MBR of `source` whose logical block size is `block_size` (512 or 4096; anything else is
/// [`ReadError::BlockSize`]), and walk its extended partitions.
///
/// Block 0 is read (its first 512 bytes, into a stack array) and checked against `source.len() / block_size` blocks.
/// Every LBA the MBR and the EBRs hold counts blocks of `block_size`: a primary or logical partition starts at
/// `start * block_size`, an EBR is read at `lba * block_size`, and the returned [`ByteRange`]s multiply block counts by
/// `block_size`. Only the first 512 bytes of each block are read, which is where the partition records and the `0xAA55`
/// signature are on a 4096-byte-sector disk too (`docs/sources.md`). Each primary record whose `OSType` is an extended
/// type starts an [`mbr::ExtendedWalker`]; its EBRs are read one block at a time. The walker is given the EBR budget
/// still left in [`Caps::max_links`], so the sum over all extended partitions is bounded and the `logicals` and
/// `logical_types` vectors can never hold more than that many entries: their growth is paid for by blocks actually read.
///
/// The size is the caller's: an MBR does not record it, so a wrong size gives wrong ranges (or an error) and is not
/// detected.
///
/// # Errors
/// [`ReadError::BlockSize`]; [`ReadError::Source`] when a read fails (including a source that lies about its length),
/// [`ReadError::Mbr`], [`ReadError::Extended`] (including `TooManyLinks` at the cap, and `LogicalOverlap` /
/// `LogicalCoversEbr`, see below) and [`ReadError::Range`].
///
/// # Overlapping logical partitions
/// The walk refuses two logical partitions that share a block, and a logical partition that covers any EBR block read
/// (its own, or another's). `docs/sources.md` records no rule on this for extended partitions (only offsets and the
/// chain), and [`mbr::Sector::validate`] checks overlap among primaries only. **This is this project's own rule**, not
/// something a specification or util-linux states: an image that breaks it cannot be mapped to disjoint byte ranges, and
/// a reader that hands overlapping ranges to a file-system reader invites it to treat one block as two things. The check
/// holds at most [`Caps::max_links`] ranges and EBR LBAs (one of each per block actually read) and sorts them.
pub fn read_mbr_with_block_size<S: ByteSource + ?Sized>(
    source: &S,
    block_size: usize,
    caps: Caps,
) -> Result<MbrTable, ReadError> {
    match block_size {
        512 | 4096 => read_mbr_n(source, block_size as u64, caps),
        other => Err(ReadError::BlockSize(other)),
    }
}

fn read_mbr_n<S: ByteSource + ?Sized>(
    source: &S,
    block_size: u64,
    caps: Caps,
) -> Result<MbrTable, ReadError> {
    let disk_len = source.len();
    let mut buf = [0u8; 512];
    read_block(source, 0, block_size, &mut buf)?;
    let sector = mbr::Sector::parse(&buf)?;
    let validated = sector.validate(disk_len / block_size)?;

    let mut primaries = Vec::with_capacity(4);
    for entry in validated.entries() {
        let range = ByteRange::from_mbr(entry, block_size, disk_len)?;
        primaries.push(PrimaryPartition {
            entry: *entry,
            range,
        });
    }

    let mut logicals = Vec::new();
    let mut logical_types = Vec::new();
    let mut links_left = caps.max_links;
    // Absolute LBAs of every EBR sector read, and every logical partition as `[start, end)` in blocks; both bounded by
    // `max_links` because each entry is paid for by one sector read.
    let mut ebr_lbas: Vec<u64> = Vec::new();
    let mut logical_blocks: Vec<(u64, u64)> = Vec::new();
    for ext in validated
        .partitions()
        .filter(|e| mbr::is_extended_type(e.record.os_type))
    {
        let mut walker = mbr::ExtendedWalker::new(ext.start, ext.size, links_left)?;
        while let Some(lba) = walker.next_lba() {
            // Checked before the read, so a capped walk never touches the sector past the cap.
            links_left = links_left
                .checked_sub(1)
                .ok_or(mbr::ExtendedError::TooManyLinks)?;
            read_block(source, lba, block_size, &mut buf)?;
            ebr_lbas.push(lba);
            if let mbr::Step::Logical(l) = walker.next(&buf)? {
                // The walker checked `start + size <= ext_end`, which fits in 64 bits.
                logical_blocks.push((l.start, l.start.saturating_add(l.size)));
                logicals.push(ByteRange::from_blocks(
                    l.start, l.size, block_size, disk_len,
                )?);
                logical_types.push(l.os_type);
            }
        }
    }
    check_logicals_disjoint(&logical_blocks, &ebr_lbas)?;
    Ok(MbrTable {
        disk_signature: sector.disk_signature,
        primaries,
        logicals,
        logical_types,
    })
}

/// The project's own rule for logical partitions (see [`read_mbr`]): no two share a block and none covers an EBR sector.
/// `logicals` are `[start, end)` block ranges, `ebrs` the LBAs of the EBR sectors read.
fn check_logicals_disjoint(
    logicals: &[(u64, u64)],
    ebrs: &[u64],
) -> Result<(), mbr::ExtendedError> {
    let mut sorted = logicals.to_vec();
    sorted.sort_unstable();
    let mut reach = 0u64;
    for &(start, end) in &sorted {
        if start < reach {
            return Err(mbr::ExtendedError::LogicalOverlap);
        }
        // Disjoint so far, so ends rise with starts.
        reach = end;
    }
    for &lba in ebrs {
        // The last range starting at or before `lba`; the ranges are disjoint, so only it can cover `lba`.
        let after = sorted.partition_point(|&(start, _)| start <= lba);
        if after > 0 && lba < sorted[after - 1].1 {
            return Err(mbr::ExtendedError::LogicalCoversEbr);
        }
    }
    Ok(())
}

/// What block 0 said, reported and never required.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DdmReport {
    /// `sbBlkSize`.
    pub blk_size: u16,
    /// `sbBlkCount`.
    pub blk_count: u32,
    /// `sbDrvrCount`.
    pub drvr_count: u16,
}

/// The name and type strings of one partition map entry, as the raw 32-byte fields (`pmPartName`, `pmParType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApmLabel {
    /// `pmPartName`, all 32 bytes.
    pub part_name: [u8; 32],
    /// `pmParType`, all 32 bytes.
    pub par_type: [u8; 32],
}

impl ApmLabel {
    /// The name up to the first NUL. The bytes are not checked to be any character set.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        up_to_nul(&self.part_name)
    }

    /// The type string (for example `Apple_HFS`) up to the first NUL.
    #[must_use]
    pub fn type_name(&self) -> &[u8] {
        up_to_nul(&self.par_type)
    }
}

fn up_to_nul(field: &[u8]) -> &[u8] {
    field.split(|&b| b == 0).next().unwrap_or_default()
}

/// A partition map read through a source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApmTable {
    /// Block 0 as a Driver Descriptor Record, or why it was not one. A map without a good block 0 is still read.
    pub ddm: Result<DdmReport, apm::Error>,
    /// The map size in blocks, as the first entry announced it (checked against the cap and the source).
    pub map_blocks: u32,
    /// The map block size in bytes ([`apm::Layout::block_size`]).
    pub block_size: u32,
    /// Every non-`Apple_Free` entry as a byte range, in map order.
    pub partitions: Vec<ByteRange>,
    /// The name and type of each partition: same length and order as [`partitions`](Self::partitions).
    pub labels: Vec<ApmLabel>,
}

/// Read the Apple Partition Map of `source`: block 0 (reported), then block 1 onward.
///
/// The map block size comes from [`apm::Layout::detect`] on block 0 and the bytes at offset 512, with a device block of
/// 512 bytes when block 0 has no `$4552`. The first entry (block 1) is parsed, and its `pmMapBlkCnt` is checked against `caps.max_apm_blocks` and against
/// `source.len()` (blocks 1 through `pmMapBlkCnt` must lie inside the source) before any other entry is read. The other
/// entries are read one block at a time, each required to repeat the first entry's `pmMapBlkCnt` (the check
/// [`apm::Map::partitions`] makes on a whole buffer; a whole buffer is never built here). The two output `Vec`s are
/// created with capacity `pmMapBlkCnt`, only after that count has passed both checks, so each is at most
/// `caps.max_apm_blocks` entries (16 bytes of range, 64 bytes of name and type).
/// Each partition's unit is [`apm::Layout::partition_block_size`].
///
/// # Errors
/// [`ReadError::Apm`] (`ZeroMapSize`, `MapTooLarge`, `Truncated` when the map does not fit the source,
/// `MapSizeMismatch`, signature errors), [`ReadError::Source`], [`ReadError::Range`].
pub fn read_apm<S: ByteSource + ?Sized>(source: &S, caps: Caps) -> Result<ApmTable, ReadError> {
    let disk_len = source.len();
    let mut buf = [0u8; 512];
    read_block(source, 0, BLOCK_SIZE, &mut buf)?;
    let ddm = apm::Ddm::parse(&buf).map(|d| DdmReport {
        blk_size: d.blk_size,
        blk_count: d.blk_count,
        drvr_count: d.drvr_count,
    });

    let mut at_512 = [0u8; 512];
    read_block(source, 1, BLOCK_SIZE, &mut at_512)?;
    let layout = apm::Layout::detect(&buf, &at_512, 512)?;
    let stride = u64::from(layout.block_size());

    // The usual stride is 512, where the first entry is already in hand.
    if stride == BLOCK_SIZE {
        buf = at_512;
    } else {
        source.read_at(stride, &mut buf)?;
    }
    let first = apm::Entry::parse(&buf)?;
    let count = first.map_blk_cnt;
    if count == 0 {
        return Err(apm::Error::ZeroMapSize.into());
    }
    if count > caps.max_apm_blocks {
        return Err(apm::Error::MapTooLarge.into());
    }
    // Blocks 1..=count must lie inside the source.
    let map_end = u64::from(count)
        .checked_add(1)
        .and_then(|b| b.checked_mul(stride))
        .ok_or(apm::Error::Truncated)?;
    if map_end > disk_len {
        return Err(apm::Error::Truncated.into());
    }

    let capacity = usize::try_from(count).map_err(|_| apm::Error::Truncated)?;
    let mut partitions = Vec::with_capacity(capacity);
    let mut labels = Vec::with_capacity(capacity);
    for i in 0..u64::from(count) {
        if i > 0 {
            // `(1 + i) * stride` is below `map_end`, which was checked above.
            source.read_at((1 + i) * stride, &mut buf)?;
        }
        let entry = apm::Entry::parse(&buf)?;
        if entry.map_blk_cnt != count {
            return Err(apm::Error::MapSizeMismatch.into());
        }
        if !entry.is_free() {
            // `i < count`, a `u32`, so the 1-based number fits.
            let number = u32::try_from(i + 1).map_err(|_| apm::Error::Truncated)?;
            let unit = u64::from(layout.partition_block_size(number, &entry));
            partitions.push(ByteRange::from_apm(&entry, unit, disk_len)?);
            labels.push(ApmLabel {
                part_name: *entry.part_name,
                par_type: *entry.par_type,
            });
        }
    }
    Ok(ApmTable {
        ddm,
        map_blocks: count,
        block_size: layout.block_size(),
        partitions,
        labels,
    })
}

/// Default for [`GptCaps::max_array_bytes`]: 1 MiB of entry array (8192 entries of 128 bytes). **An owner-tunable
/// default**: the specification fixes only a 16,384-byte minimum array (`docs/sources.md`), not a maximum.
pub const DEFAULT_MAX_ARRAY_BYTES: usize = 1 << 20;

/// Limits on how much [`read_gpt`] will read on the strength of what a header claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GptCaps {
    /// The largest entry array (`NumberOfPartitionEntries` x `SizeOfPartitionEntry`, in bytes) that is read.
    pub max_array_bytes: usize,
}

impl Default for GptCaps {
    fn default() -> Self {
        Self {
            max_array_bytes: DEFAULT_MAX_ARRAY_BYTES,
        }
    }
}

/// A GPT read through a source: the copy [`gpt::select`] chose and its used entries as byte ranges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GptTable {
    /// Which copy was used.
    pub used: gpt::Used,
    /// With both copies valid, whether they agree (see [`gpt::Selection::agree`]).
    pub agree: Option<bool>,
    /// The header of the copy used.
    pub header: gpt::Header,
    /// Why the primary was refused, if it was.
    pub primary_fault: Option<gpt::Error>,
    /// Why the backup was refused, if it was.
    pub backup_fault: Option<gpt::Error>,
    /// Every used entry of the chosen copy in array order, with the byte range it covers on the disk.
    pub partitions: Vec<(gpt::Entry, ByteRange)>,
}

/// One copy as read: the header block (when it could be read), its entry array (empty when it was refused or could not
/// be read, so [`gpt::examine`] reports why) and the first source failure met.
struct Raw<const N: usize> {
    block: Option<[u8; N]>,
    array: Vec<u8>,
    fault: Option<source::Error>,
}

/// Read the header block at `lba`, then, when it parses and its array is under the cap and inside the source, the array.
fn read_copy<S: ByteSource + ?Sized, const N: usize>(
    source: &S,
    lba: u64,
    max_array_bytes: usize,
) -> Raw<N> {
    let mut raw = Raw {
        block: None,
        array: Vec::new(),
        fault: None,
    };
    let mut block = [0u8; N];
    let offset = lba.checked_mul(N as u64).ok_or(source::Error::OutOfRange {
        offset: u64::MAX,
        len: N as u64,
    });
    if let Err(e) = offset.and_then(|o| source.read_at(o, &mut block)) {
        raw.fault = Some(e);
        return raw;
    }
    raw.block = Some(block);
    let Ok(header) = gpt::Header::parse(&block, lba) else {
        return raw;
    };
    // The cap and the entry size are checked inside `entry_array_range`; the source length here, before any allocation.
    let Ok(range) = header.entry_array_range(max_array_bytes) else {
        return raw;
    };
    let len = range.end;
    let Some(start) = header.partition_entry_lba.checked_mul(N as u64) else {
        return raw;
    };
    let fits = u64::try_from(len)
        .ok()
        .and_then(|l| start.checked_add(l))
        .is_some_and(|end| end <= source.len());
    if !fits {
        return raw;
    }
    let mut array = vec![0u8; len];
    match source.read_at(start, &mut array) {
        Ok(()) => raw.array = array,
        Err(e) => raw.fault = Some(e),
    }
    raw
}

fn as_copy<const N: usize>(r: &Raw<N>) -> Option<gpt::Copy<'_>> {
    r.block.as_ref().map(|b| gpt::Copy {
        block: &b[..],
        array: &r.array,
    })
}

fn read_gpt_n<S: ByteSource + ?Sized, const N: usize>(
    source: &S,
    caps: GptCaps,
) -> Result<GptTable, ReadError> {
    let disk_len = source.len();
    let disk_blocks = disk_len / N as u64;
    let max = caps.max_array_bytes;
    let primary = read_copy::<S, N>(source, 1, max);
    let backup = if disk_blocks >= 2 {
        read_copy::<S, N>(source, disk_blocks - 1, max)
    } else {
        Raw {
            block: None,
            array: Vec::new(),
            fault: None,
        }
    };

    let first_fault = primary.fault.or(backup.fault);
    let sel = match gpt::select(as_copy(&primary), as_copy(&backup), disk_blocks, N, max) {
        Ok(sel) => sel,
        // A source that failed is a better answer than "no GPT".
        Err(_) if first_fault.is_some() => {
            return Err(first_fault.unwrap_or(source::Error::Source).into());
        }
        Err(e) => return Err(e.into()),
    };
    let array = match sel.used {
        gpt::Used::Primary | gpt::Used::PrimaryOnly => &primary.array,
        gpt::Used::BackupOnly => &backup.array,
    };
    sel.header.check_no_overlap(array, max)?;
    let mut partitions = Vec::new();
    for entry in sel.header.entries(array, max)? {
        let entry = entry?;
        let range = ByteRange::from_gpt(&entry, N as u64, disk_len)?;
        partitions.push((entry, range));
    }
    Ok(GptTable {
        used: sel.used,
        agree: sel.agree,
        header: sel.header,
        primary_fault: sel.primary_fault,
        backup_fault: sel.backup_fault,
        partitions,
    })
}

/// Read the GPT of `source` whose logical block size is `block_size` (512 or 4096; anything else is
/// [`ReadError::BlockSize`]).
///
/// Reads at most four ranges: the primary header block (LBA 1) and the backup header block (the last block) into stack
/// arrays of exactly one block, and each copy's entry array. A header's array is read only after its
/// `NumberOfPartitionEntries` x `SizeOfPartitionEntry` (checked arithmetic, entry size 128 x 2^n) is under
/// `caps.max_array_bytes` and `PartitionEntryLBA` x block size plus that length lies inside `source.len()`; the only
/// allocation is one `Vec` of exactly that checked length per copy. A copy whose header fails those checks (or whose
/// read fails) still takes part in [`gpt::select`], which reports why it is refused, so a damaged primary does not hide a
/// good backup. The chosen copy's array is then checked for overlap and every used entry is turned into a byte range
/// of the disk. This function never repairs or writes anything.
///
/// # Errors
/// [`ReadError::BlockSize`]; [`ReadError::Source`] when neither copy could be selected and a read failed (a source
/// that lies about its length ends here after at most four reads); [`ReadError::Gpt`] (`NoValidGpt` when neither copy
/// is valid, an overlap or an entry error in the chosen copy); [`ReadError::Range`].
pub fn read_gpt<S: ByteSource + ?Sized>(
    source: &S,
    block_size: usize,
    caps: GptCaps,
) -> Result<GptTable, ReadError> {
    match block_size {
        512 => read_gpt_n::<S, 512>(source, caps),
        4096 => read_gpt_n::<S, 4096>(source, caps),
        other => Err(ReadError::BlockSize(other)),
    }
}

/// Learn the block size with [`probe::probe_block_size`] (512 then 4096, from the first 8192 bytes, or fewer if the
/// source is shorter), then [`read_gpt`]. A source whose first blocks hold no parsable GPT header is
/// `ReadError::Gpt(NoValidGpt)`. The probe prefers a header whose CRC passes and falls back to one that only parses
/// ([`probe::probe_block`]).
///
/// # Errors
/// As [`read_gpt`], and [`ReadError::Source`] when the prefix cannot be read.
pub fn read_gpt_probing<S: ByteSource + ?Sized>(
    source: &S,
    caps: GptCaps,
) -> Result<(BlockSize, GptTable), ReadError> {
    let mut prefix = [0u8; 8192];
    let n = usize::try_from(source.len().min(8192)).unwrap_or(8192);
    source.read_at(0, &mut prefix[..n])?;
    let size = probe::probe_block_size(&prefix[..n]).ok_or(gpt::Error::NoValidGpt)?;
    Ok((size, read_gpt(source, size.bytes(), caps)?))
}
