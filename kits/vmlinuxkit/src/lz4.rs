//! The LZ4 frame header and the legacy frame's block chain (LZ4 Frame Format Description 1.6.4,
//! sections 1.5 and 1.8), read without decompressing a block.
//!
//! The current frame is the magic `0x184D2204`, a descriptor of 3 to 15 bytes, the data blocks, an
//! end mark and an optional checksum. The legacy frame, the one a Linux kernel payload uses, is the
//! magic `0x184C2102` followed by blocks that each carry their compressed size; it has no
//! descriptor, no end mark and no checksum, and it ends with the input or at the next frame magic.
//!
//! The descriptor's header checksum byte is returned but not verified: it is taken from xxHash-32,
//! whose definition is not among this project's sources.

use core::iter::FusedIterator;

use crate::Error;
use crate::bytes::{slice, u8_at, u32_le, u64_le};

const FRAME_MAGIC: u32 = 0x184D_2204;
const LEGACY_MAGIC: u32 = 0x184C_2102;
/// Skippable frames use the sixteen magics from this one (section 1.7).
const SKIPPABLE_MAGIC: u32 = 0x184D_2A50;

/// The descriptor of one LZ4 frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Lz4FrameHeader {
    /// Blocks can be decompressed independently of each other.
    pub block_independent: bool,
    /// A 4-byte checksum follows each block.
    pub block_checksum: bool,
    /// A 4-byte checksum of the content follows the end mark.
    pub content_checksum: bool,
    /// The decompressed size, when the descriptor states it. It is informational.
    pub content_size: Option<u64>,
    /// The dictionary id, when the descriptor carries one.
    pub dictionary_id: Option<u32>,
    /// The largest decompressed size of one block: 64 KiB, 256 KiB, 1 MiB or 4 MiB.
    pub block_max_size: u32,
    /// The stored header checksum byte. It is not verified.
    pub header_checksum: u8,
    /// Offset of the first block size field from the start of the frame.
    pub data_offset: usize,
}

impl Lz4FrameHeader {
    /// The magic bytes, in file order.
    pub const MAGIC: [u8; 4] = FRAME_MAGIC.to_le_bytes();

    /// Parses the frame header at the start of `d`.
    ///
    /// # Errors
    ///
    /// [`Error::BadMagic`] when `d` does not start with the magic (a legacy or skippable frame
    /// included), [`Error::Unsupported`] when the version is not `01`, [`Error::Malformed`] when a
    /// reserved bit is set or the block maximum size code is below 4, [`Error::Truncated`] when `d`
    /// ends inside the header.
    pub fn parse(d: &[u8]) -> Result<Self, Error> {
        if slice(d, 0, 4)? != Self::MAGIC {
            return Err(Error::BadMagic);
        }
        let flg = u8_at(d, 4)?;
        if flg >> 6 != 1 {
            return Err(Error::Unsupported);
        }
        if flg & 0x02 != 0 {
            return Err(Error::Malformed);
        }
        let bd = u8_at(d, 5)?;
        let code = (bd >> 4) & 7;
        if bd & 0x8f != 0 || code < 4 {
            return Err(Error::Malformed);
        }
        let mut pos = 6usize;
        let content_size = if flg & 0x08 == 0 {
            None
        } else {
            let n = u64_le(d, pos)?;
            pos += 8;
            Some(n)
        };
        let dictionary_id = if flg & 0x01 == 0 {
            None
        } else {
            let n = u32_le(d, pos)?;
            pos += 4;
            Some(n)
        };
        let header_checksum = u8_at(d, pos)?;
        Ok(Self {
            block_independent: flg & 0x20 != 0,
            block_checksum: flg & 0x10 != 0,
            content_checksum: flg & 0x04 != 0,
            content_size,
            dictionary_id,
            // Codes 4 to 7 are 64 KiB times 1, 4, 16 and 64.
            block_max_size: 1 << (8 + 2 * u32::from(code)),
            header_checksum,
            data_offset: pos + 1,
        })
    }
}

/// Where one block of a legacy frame lies, from the start of the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lz4LegacyBlock {
    /// Offset of the first compressed byte (after the size field).
    pub offset: usize,
    /// Compressed length in bytes. It is at least 1 and lies inside the input. Each block
    /// decompresses to 8 MB, except the last, which may be shorter.
    pub length: usize,
}

/// The blocks of a legacy frame, in order.
///
/// The iterator ends where the input ends or where a frame magic stands in place of a block size.
/// It yields one error, then nothing, for a size that is zero or does not fit the input. A kernel
/// image that stores anything after the frame therefore reads as its blocks followed by an error:
/// pass the frame alone to avoid it.
#[derive(Debug, Clone)]
pub struct Lz4LegacyBlocks<'a> {
    d: &'a [u8],
    pos: usize,
    next_frame: Option<usize>,
    done: bool,
}

impl<'a> Lz4LegacyBlocks<'a> {
    /// The magic bytes, in file order.
    pub const MAGIC: [u8; 4] = LEGACY_MAGIC.to_le_bytes();

    /// Starts reading the legacy frame at the start of `d`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when `d` is shorter than the magic, [`Error::BadMagic`] when it differs.
    pub fn parse(d: &'a [u8]) -> Result<Self, Error> {
        if slice(d, 0, 4)? != Self::MAGIC {
            return Err(Error::BadMagic);
        }
        Ok(Self {
            d,
            pos: 4,
            next_frame: None,
            done: false,
        })
    }

    /// Offset of the frame that follows this one, once the iterator has reached its magic.
    #[must_use]
    pub const fn next_frame(&self) -> Option<usize> {
        self.next_frame
    }
}

/// Whether a word in place of a block size is the magic of another frame.
const fn is_frame_magic(n: u32) -> bool {
    n == LEGACY_MAGIC || n == FRAME_MAGIC || n & 0xffff_fff0 == SKIPPABLE_MAGIC
}

impl Iterator for Lz4LegacyBlocks<'_> {
    type Item = Result<Lz4LegacyBlock, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.pos >= self.d.len() {
            self.done = true;
            return None;
        }
        let size = match u32_le(self.d, self.pos) {
            Ok(n) => n,
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };
        if is_frame_magic(size) {
            self.next_frame = Some(self.pos);
            self.done = true;
            return None;
        }
        // The four bytes of the size were read, so `offset` is inside the input.
        let offset = self.pos + 4;
        let length = match usize::try_from(size) {
            // A block holds at least the one token byte of an empty input.
            Ok(0) => Err(Error::Malformed),
            Ok(n) if n <= self.d.len() - offset => Ok(n),
            _ => Err(Error::Truncated),
        };
        match length {
            Ok(length) => {
                self.pos = offset + length;
                Some(Ok(Lz4LegacyBlock { offset, length }))
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

impl FusedIterator for Lz4LegacyBlocks<'_> {}
