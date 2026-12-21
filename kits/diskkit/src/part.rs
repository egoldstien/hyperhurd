//! Partition records as byte ranges of the disk (`part.slice`; UEFI 2.10 5.2.1 and 5.3.3, Devices-121;
//! `docs/sources.md`).
//!
//! The arithmetic needs no `ByteSource`: a parsed record, the logical block size and the disk length in bytes give the
//! range of the disk the partition covers, or an error. [`gpt_slice`], [`mbr_slice`] and [`apm_slice`] take the disk
//! itself and return the partition as a [`Slice`] of it, with the length taken from the source and not from the caller.
//! All arithmetic is checked, so no input makes a constructor panic or wrap.

use crate::source::{ByteSource, Slice};
use crate::{apm, gpt, mbr};
use core::fmt;

/// Why a record could not be turned into a range of the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The logical block size is zero.
    ZeroBlockSize,
    /// A GPT entry whose `EndingLBA` is below its `StartingLBA`.
    EndBeforeStart,
    /// A block number times the block size, or a block count, does not fit in 64 bits.
    Overflow,
    /// The range ends after the end of the disk.
    PastEnd,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ZeroBlockSize => "logical block size is zero",
            Self::EndBeforeStart => "ending LBA is below the starting LBA",
            Self::Overflow => "partition range overflows 64 bits",
            Self::PastEnd => "partition range extends past the end of the disk",
        })
    }
}

impl core::error::Error for Error {}

/// A byte range of the disk: `offset` to `offset + len`, end exclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteRange {
    /// First byte of the range.
    pub offset: u64,
    /// Number of bytes.
    pub len: u64,
}

impl ByteRange {
    /// This range as a [`Slice`] of `disk`, checked against `disk.len()` whatever length the range was computed with.
    ///
    /// # Errors
    /// [`Error::PastEnd`] when the range does not lie inside `disk`.
    pub fn slice<S: ByteSource>(self, disk: S) -> Result<Slice<S>, Error> {
        // `Slice::new` refuses exactly one thing: a range that ends past the source or past 64 bits.
        Slice::from_range(disk, self).map_err(|_| Error::PastEnd)
    }

    /// The range of `block_count` blocks of `block_size` bytes starting at block `start`, checked against a disk of
    /// `disk_len` bytes. A range that ends exactly at `disk_len` fits; a count of zero gives an empty range, which must
    /// still start at or before `disk_len`.
    ///
    /// # Errors
    /// [`Error::ZeroBlockSize`], [`Error::Overflow`] when a product or sum exceeds `u64`, [`Error::PastEnd`] when the
    /// range ends after `disk_len`.
    pub fn from_blocks(
        start: u64,
        block_count: u64,
        block_size: u64,
        disk_len: u64,
    ) -> Result<Self, Error> {
        if block_size == 0 {
            return Err(Error::ZeroBlockSize);
        }
        let offset = start.checked_mul(block_size).ok_or(Error::Overflow)?;
        let len = block_count.checked_mul(block_size).ok_or(Error::Overflow)?;
        let end = offset.checked_add(len).ok_or(Error::Overflow)?;
        if end > disk_len {
            return Err(Error::PastEnd);
        }
        Ok(Self { offset, len })
    }

    /// A GPT entry: `StartingLBA` to `EndingLBA` inclusive, so `EndingLBA - StartingLBA + 1` blocks.
    ///
    /// # Errors
    /// [`Error::EndBeforeStart`], plus those of [`ByteRange::from_blocks`].
    pub fn from_gpt(entry: &gpt::Entry, block_size: u64, disk_len: u64) -> Result<Self, Error> {
        let count = entry
            .ending_lba
            .checked_sub(entry.starting_lba)
            .ok_or(Error::EndBeforeStart)?
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        Self::from_blocks(entry.starting_lba, count, block_size, disk_len)
    }

    /// An MBR entry: `StartingLBA` for `SizeInLBA` blocks (a size, not an end).
    ///
    /// # Errors
    /// Those of [`ByteRange::from_blocks`].
    pub fn from_mbr(entry: &mbr::Entry, block_size: u64, disk_len: u64) -> Result<Self, Error> {
        Self::from_blocks(entry.start, entry.size, block_size, disk_len)
    }

    /// An APM entry: `pmPyPartStart` for `pmPartBlkCnt` blocks. The block size is the caller's, because it depends on the
    /// map and on the entry's position in it ([`apm::Layout::partition_block_size`]).
    ///
    /// # Errors
    /// Those of [`ByteRange::from_blocks`].
    pub fn from_apm(entry: &apm::Entry<'_>, block_size: u64, disk_len: u64) -> Result<Self, Error> {
        Self::from_blocks(
            u64::from(entry.py_part_start),
            u64::from(entry.part_blk_cnt),
            block_size,
            disk_len,
        )
    }
}

/// The partition a GPT entry describes, as a [`Slice`] of `disk` with `block_size`-byte logical blocks.
///
/// # Errors
/// Those of [`ByteRange::from_gpt`], with `disk.len()` as the disk length.
pub fn gpt_slice<S: ByteSource>(
    disk: S,
    entry: &gpt::Entry,
    block_size: u64,
) -> Result<Slice<S>, Error> {
    ByteRange::from_gpt(entry, block_size, disk.len())?.slice(disk)
}

/// The partition an MBR entry describes, as a [`Slice`] of `disk`.
///
/// # Errors
/// Those of [`ByteRange::from_mbr`], with `disk.len()` as the disk length.
pub fn mbr_slice<S: ByteSource>(
    disk: S,
    entry: &mbr::Entry,
    block_size: u64,
) -> Result<Slice<S>, Error> {
    ByteRange::from_mbr(entry, block_size, disk.len())?.slice(disk)
}

/// The partition an APM entry describes, as a [`Slice`] of `disk`. The block size is the caller's, as in
/// [`ByteRange::from_apm`].
///
/// # Errors
/// Those of [`ByteRange::from_apm`], with `disk.len()` as the disk length.
pub fn apm_slice<S: ByteSource>(
    disk: S,
    entry: &apm::Entry<'_>,
    block_size: u64,
) -> Result<Slice<S>, Error> {
    ByteRange::from_apm(entry, block_size, disk.len())?.slice(disk)
}
