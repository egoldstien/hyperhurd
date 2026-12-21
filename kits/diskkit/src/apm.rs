//! Apple Partition Map entries and map walking (`apm.entry`, `apm.map`, `apm.blocksize`).
//!
//! Sources, both recorded in `docs/sources.md`: Apple's `IOApplePartitionScheme.h` and `.cpp` (`IOStorageFamily`) for
//! the big-endian byte order, the structure layouts and the block unit; Inside Macintosh: Devices for the field rules.
//! Block 0 (the Driver Descriptor Record) is parsed by [`Ddm`] (`apm.ddm`), and [`Layout`] reads it to find the map's
//! block size; [`Map`] never reads it. Every function takes `&[u8]`; nothing here reads a file.

use core::fmt;

/// The size of one map entry and of the Driver Descriptor Record, in bytes. It is also the smallest map block size;
/// a map block size is a non-zero multiple of it (see [`Layout`]).
pub const BLOCK_SIZE: usize = 512;

/// The `sbBlkSize` at which an old-style map, with 512-byte entries, is looked for (`IOApplePartitionScheme::scan`).
const OLD_STYLE_DEVICE_BLOCK: u32 = 2048;

/// The types whose entry, in an old-style map at a number divisible by 4, counts in 2048-byte blocks
/// (`IOApplePartitionScheme::scan`).
const OLD_STYLE_DRIVER_TYPES: [&[u8]; 6] = [
    b"Apple_Driver",
    b"Apple_Driver43",
    b"Apple_Driver43_CD",
    b"Apple_Driver_ATA",
    b"Apple_Driver_ATAPI",
    b"Apple_Patches",
];

/// `pMapSIG`, ASCII `PM` (Devices-126).
pub const SIG_PM: u16 = 0x504D;

/// The older signature value Devices-126 says is still supported.
pub const SIG_OLD: u16 = 0x5453;

/// The type string of free space, which is not a partition (Devices-126).
pub const TYPE_FREE: &[u8] = b"Apple_Free";

/// `sbSIGWord`, `$4552`, ASCII `ER` (Devices-125; `BLOCK0_SIGNATURE` in `IOApplePartitionScheme.h`).
pub const SIG_DDM: u16 = 0x4552;

/// Offset of the first driver descriptor in block 0 (derived, `docs/sources.md`).
const DDM_DRIVERS_AT: usize = 18;

/// Size of one driver descriptor: `ddBlock` 4, `ddSize` 2, `ddType` 2 (derived).
const DDM_DRIVER_LEN: usize = 8;

/// The most driver descriptors the 512-byte record has room for: `(512 - 18) / 8`. Arithmetic, not a stated figure:
/// Devices-125 puts additional descriptors in `ddPad`, while `IOApplePartitionScheme.h` declares a table of 8 followed
/// by reserved bytes.
pub const MAX_DRIVERS: usize = (BLOCK_SIZE - DDM_DRIVERS_AT) / DDM_DRIVER_LEN;

/// Why a map or an entry was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The slice is shorter than one entry, or shorter than the map the first entry announces.
    Truncated,
    /// `pmSig` is neither 0x504D nor 0x5453.
    BadSignature,
    /// `pmSigPad` is not zero.
    NonZeroPad,
    /// `pmMapBlkCnt` of the first entry is zero.
    ZeroMapSize,
    /// `pmMapBlkCnt` exceeds the caller's cap.
    MapTooLarge,
    /// An entry's `pmMapBlkCnt` differs from the first entry's.
    MapSizeMismatch,
    /// The block size is zero or not a multiple of 512.
    Unsupported,
    /// `sbSig` of block 0 is not `$4552` (`apm.ddm`).
    BadDdmSignature,
    /// `sbDrvrCount` announces more driver descriptors than the 512-byte record has room for ([`MAX_DRIVERS`]).
    DriverCountTooLarge,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "partition map is truncated",
            Self::BadSignature => "partition map entry has an unknown signature",
            Self::NonZeroPad => "partition map entry signature pad is not zero",
            Self::ZeroMapSize => "partition map announces a size of zero blocks",
            Self::MapTooLarge => "partition map is larger than the caller's cap",
            Self::MapSizeMismatch => "partition map entries disagree on the map size",
            Self::Unsupported => "block size is not a non-zero multiple of 512",
            Self::BadDdmSignature => "driver descriptor record has a bad signature",
            Self::DriverCountTooLarge => "driver descriptor count does not fit the 512-byte record",
        })
    }
}

impl core::error::Error for Error {}

/// Reads a 16-bit big-endian field at a constant offset (`OSSwapBigToHostInt16` in `IOApplePartitionScheme.cpp`).
fn be16(b: &[u8; BLOCK_SIZE], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// Reads a 32-bit big-endian field at a constant offset.
fn be32(b: &[u8; BLOCK_SIZE], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// One partition map entry, borrowing its two strings from the source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    /// `pmSig`, offset 0: 0x504D or 0x5453.
    pub sig: u16,
    /// `pmMapBlkCnt`, offset 4: size of the whole map in blocks, repeated in every entry.
    pub map_blk_cnt: u32,
    /// `pmPyPartStart`, offset 8: first physical block of the partition.
    pub py_part_start: u32,
    /// `pmPartBlkCnt`, offset 12: size of the partition in blocks.
    pub part_blk_cnt: u32,
    /// `pmPartName`, offset 16: 32 bytes, NUL padded, not decoded.
    pub part_name: &'a [u8; 32],
    /// `pmParType`, offset 48: 32 bytes, NUL padded, not decoded.
    pub par_type: &'a [u8; 32],
    /// `pmPartStatus`, offset 88: raw flags (TN1189 names bits 0 to 5), not interpreted.
    pub part_status: u32,
}

/// The bytes of a NUL-padded string before the first NUL.
fn trim_nul(s: &[u8]) -> &[u8] {
    s.split(|&b| b == 0).next().unwrap_or(s)
}

impl<'a> Entry<'a> {
    /// Parses the first 512 bytes of `block` as one partition map entry.
    ///
    /// # Errors
    /// [`Error::Truncated`] under 512 bytes, [`Error::BadSignature`] unless `pmSig` is 0x504D or 0x5453,
    /// [`Error::NonZeroPad`] unless `pmSigPad` is zero.
    pub fn parse(block: &'a [u8]) -> Result<Self, Error> {
        let b: &'a [u8; BLOCK_SIZE] = block.first_chunk::<BLOCK_SIZE>().ok_or(Error::Truncated)?;
        let sig = be16(b, 0);
        if sig != SIG_PM && sig != SIG_OLD {
            return Err(Error::BadSignature);
        }
        if be16(b, 2) != 0 {
            return Err(Error::NonZeroPad);
        }
        Ok(Self {
            sig,
            map_blk_cnt: be32(b, 4),
            py_part_start: be32(b, 8),
            part_blk_cnt: be32(b, 12),
            part_name: b[16..].first_chunk::<32>().ok_or(Error::Truncated)?,
            par_type: b[48..].first_chunk::<32>().ok_or(Error::Truncated)?,
            part_status: be32(b, 88),
        })
    }

    /// `pmPartName` up to its first NUL.
    #[must_use]
    pub fn name(&self) -> &'a [u8] {
        trim_nul(self.part_name)
    }

    /// `pmParType` up to its first NUL, for example `Apple_HFS`.
    #[must_use]
    pub fn type_name(&self) -> &'a [u8] {
        trim_nul(self.par_type)
    }

    /// Whether the type is `Apple_Free`, which marks unused space rather than a partition.
    #[must_use]
    pub fn is_free(&self) -> bool {
        self.type_name() == TYPE_FREE
    }
}

/// Where a map's entries are and what unit its partition fields count in (`apm.blocksize`), as
/// `IOApplePartitionScheme::scan` decides it.
///
/// The map block size is `sbBlkSize` when block 0 carries `$4552`, otherwise the block size of the device. Entry `n`
/// (1-based) is at byte `n` times that size, and `pmPyPartStart` and `pmPartBlkCnt` count in it. The exception is an
/// old-style map: the size would be 2048, but a `PM` signature sits at byte 512. Its entries are 512 bytes apart and
/// count in 512-byte blocks, except driver and patch entries at a number divisible by 4, which count in 2048.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    block_size: u32,
    old_style: bool,
}

impl Layout {
    /// Decides the layout from block 0, the 512 bytes at byte offset 512 and the block size of the device holding the
    /// image, which is used only when block 0 has no `$4552`.
    ///
    /// # Errors
    /// [`Error::Truncated`] when `block0` is under 512 bytes or `at_512` under 2; [`Error::Unsupported`] when the
    /// resulting size is zero or not a multiple of 512.
    pub fn detect(block0: &[u8], at_512: &[u8], device_block_size: u32) -> Result<Self, Error> {
        let b = block0.first_chunk::<BLOCK_SIZE>().ok_or(Error::Truncated)?;
        let second = at_512.first_chunk::<2>().ok_or(Error::Truncated)?;
        let mut block_size = if be16(b, 0) == SIG_DDM {
            u32::from(be16(b, 2))
        } else {
            device_block_size
        };
        let old_style =
            block_size == OLD_STYLE_DEVICE_BLOCK && u16::from_be_bytes(*second) == SIG_PM;
        if old_style {
            block_size = 512;
        }
        if block_size == 0 || block_size % 512 != 0 {
            return Err(Error::Unsupported);
        }
        Ok(Self {
            block_size,
            old_style,
        })
    }

    /// The map block size in bytes: the stride of the entries, the byte offset of the first one, and the
    /// `block_size` to give [`Map::parse`].
    #[must_use]
    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    /// Whether this is an old-style map on a 2048-byte-block device.
    #[must_use]
    pub fn is_old_style(&self) -> bool {
        self.old_style
    }

    /// The unit, in bytes, of `pmPyPartStart` and `pmPartBlkCnt` of the entry at 1-based position `number`.
    #[must_use]
    pub fn partition_block_size(&self, number: u32, entry: &Entry<'_>) -> u32 {
        if self.old_style && number % 4 == 0 && OLD_STYLE_DRIVER_TYPES.contains(&entry.type_name())
        {
            OLD_STYLE_DEVICE_BLOCK
        } else {
            self.block_size
        }
    }
}

/// A checked partition map: the blocks from block 1 on, cut to the size the first entry announces.
#[derive(Clone, Copy, Debug)]
pub struct Map<'a> {
    blocks: &'a [u8],
    count: usize,
    block_size: usize,
}

impl<'a> Map<'a> {
    /// Checks the map size announced by the first entry and returns a map over exactly that many blocks.
    ///
    /// `blocks` holds the source from block 1 on, that is from byte offset `block_size` (block 0, the Driver Descriptor
    /// Record, is not passed). `block_size` is the map block size, a non-zero multiple of 512 ([`Layout::block_size`]);
    /// each entry is the first 512 bytes of its block. `cap` is the largest `pmMapBlkCnt` the caller will accept; the
    /// size is checked against `cap` and against `blocks.len()` with checked arithmetic before any other entry is read.
    ///
    /// # Errors
    /// [`Error::Unsupported`] for a block size that is zero or not a multiple of 512; the first entry's own errors;
    /// [`Error::ZeroMapSize`]; [`Error::MapTooLarge`]; [`Error::Truncated`] when the map does not fit in `blocks`.
    pub fn parse(blocks: &'a [u8], block_size: usize, cap: u32) -> Result<Self, Error> {
        if block_size == 0 || block_size % BLOCK_SIZE != 0 {
            return Err(Error::Unsupported);
        }
        let first = Entry::parse(blocks)?;
        if first.map_blk_cnt == 0 {
            return Err(Error::ZeroMapSize);
        }
        if first.map_blk_cnt > cap {
            return Err(Error::MapTooLarge);
        }
        let count = usize::try_from(first.map_blk_cnt).map_err(|_| Error::Truncated)?;
        let bytes = count.checked_mul(block_size).ok_or(Error::Truncated)?;
        let blocks = blocks.get(..bytes).ok_or(Error::Truncated)?;
        Ok(Self {
            blocks,
            count,
            block_size,
        })
    }

    /// The entry at 1-based position `number`, free or not, checked like the walk; `None` outside the map.
    #[must_use]
    pub fn entry(&self, number: u32) -> Option<Result<Entry<'a>, Error>> {
        let index = usize::try_from(number).ok()?.checked_sub(1)?;
        (index < self.count).then(|| entry_at(self.blocks, index, self.block_size, self.count))
    }

    /// The map size in blocks, as announced by the first entry.
    #[must_use]
    pub fn len(&self) -> usize {
        self.count
    }

    /// Always false: a map has at least its first entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Walks every entry in order, skipping `Apple_Free` ones. The `Apple_partition_map` entry is reported like any
    /// other. Every entry, skipped or not, is checked to repeat the first entry's `pmMapBlkCnt`; the first error ends
    /// the walk.
    #[must_use]
    pub fn partitions(&self) -> Partitions<'a> {
        Partitions {
            blocks: self.blocks,
            count: self.count,
            block_size: self.block_size,
            next: 0,
        }
    }
}

/// Iterator over the non-free entries of a [`Map`].
#[derive(Clone, Debug)]
pub struct Partitions<'a> {
    blocks: &'a [u8],
    count: usize,
    block_size: usize,
    next: usize,
}

/// Parses the entry at 0-based `index` of a map of `count` entries and checks that it repeats that size.
fn entry_at(
    blocks: &[u8],
    index: usize,
    block_size: usize,
    count: usize,
) -> Result<Entry<'_>, Error> {
    let at = index.checked_mul(block_size).ok_or(Error::Truncated)?;
    let e = Entry::parse(blocks.get(at..).ok_or(Error::Truncated)?)?;
    if usize::try_from(e.map_blk_cnt).ok() == Some(count) {
        Ok(e)
    } else {
        Err(Error::MapSizeMismatch)
    }
}

impl<'a> Iterator for Partitions<'a> {
    type Item = Result<Entry<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.next < self.count {
            let entry = entry_at(self.blocks, self.next, self.block_size, self.count);
            self.next += 1;
            match entry {
                Ok(e) if e.is_free() => {}
                Ok(e) => return Some(Ok(e)),
                Err(e) => {
                    self.next = self.count;
                    return Some(Err(e));
                }
            }
        }
        None
    }
}

/// One driver descriptor of the Driver Descriptor Record (`ddBlock`, `ddSize`, `ddType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriverDescriptor {
    /// `ddBlock`, 4 bytes: first block of the driver, in blocks of `sbBlkSize`.
    pub block: u32,
    /// `ddSize`, 2 bytes: driver size in 512-byte blocks (`docs/sources.md`).
    pub size: u16,
    /// `ddType`, 2 bytes: raw driver type (TN1189 names 0x0001 and 0x0701), not interpreted.
    pub kind: u16,
}

/// The Driver Descriptor Record in block 0 (`apm.ddm`), with the driver descriptors it announces.
///
/// Fields are big-endian and `sbSig` is `$4552` (`Block0` in `IOApplePartitionScheme.h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ddm<'a> {
    /// `sbBlkSize`, offset 2: device block size in bytes, reported as read (zero and non-multiples of 512 included).
    pub blk_size: u16,
    /// `sbBlkCount`, offset 4: device size in blocks of `sbBlkSize`.
    pub blk_count: u32,
    /// `sbDrvrCount`, offset 16: number of driver descriptors, at most [`MAX_DRIVERS`].
    pub drvr_count: u16,
    drivers: &'a [u8],
}

impl<'a> Ddm<'a> {
    /// Parses the first 512 bytes of `block` as the Driver Descriptor Record.
    ///
    /// `sbDrvrCount` is checked against the room in the record ([`MAX_DRIVERS`], 61) before any descriptor is read; a
    /// larger count is an error, not clamped. Reserved fields (`sbDevType`, `sbDevId`, `sbData`, `ddPad`) are not
    /// interpreted.
    ///
    /// # Errors
    /// [`Error::Truncated`] under 512 bytes, [`Error::BadDdmSignature`] unless `sbSig` is `$4552`,
    /// [`Error::DriverCountTooLarge`] when `sbDrvrCount` exceeds [`MAX_DRIVERS`].
    pub fn parse(block: &'a [u8]) -> Result<Self, Error> {
        let b: &'a [u8; BLOCK_SIZE] = block.first_chunk::<BLOCK_SIZE>().ok_or(Error::Truncated)?;
        if be16(b, 0) != SIG_DDM {
            return Err(Error::BadDdmSignature);
        }
        let drvr_count = be16(b, 16);
        let n = usize::from(drvr_count);
        if n > MAX_DRIVERS {
            return Err(Error::DriverCountTooLarge);
        }
        let drivers = &b[DDM_DRIVERS_AT..DDM_DRIVERS_AT + n * DDM_DRIVER_LEN];
        Ok(Self {
            blk_size: be16(b, 2),
            blk_count: be32(b, 4),
            drvr_count,
            drivers,
        })
    }

    /// `sbBlkSize` in bytes, as read.
    #[must_use]
    pub fn block_size(&self) -> u16 {
        self.blk_size
    }

    /// The driver descriptors, `sbDrvrCount` of them, in order.
    pub fn drivers(&self) -> impl Iterator<Item = DriverDescriptor> + 'a {
        self.drivers
            .chunks_exact(DDM_DRIVER_LEN)
            .map(|d| DriverDescriptor {
                block: u32::from_be_bytes([d[0], d[1], d[2], d[3]]),
                size: u16::from_be_bytes([d[4], d[5]]),
                kind: u16::from_be_bytes([d[6], d[7]]),
            })
    }
}
