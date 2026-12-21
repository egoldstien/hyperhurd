//! The Stream Header and Stream Footer of the `.xz` file format, read without decoding a block
//! (xz file format 1.2.1, sections 2.1.1 and 2.1.2).
//!
//! A Stream is a 12-byte header, the Blocks, the Index and a 12-byte footer. The header is six magic
//! bytes, the two Stream Flags bytes and their CRC-32; the footer is a CRC-32, the Backward Size, a
//! copy of the Stream Flags and two magic bytes. Both CRC-32s are the one of section 6, which is also
//! gzip's. Block headers, the Index records and the Checks are not read.
//!
//! The footer is found from the end, so the caller passes exactly one Stream: Stream Padding (section
//! 2.2) or anything else after it has to be cut off first.

use crate::Error;
use crate::bytes::{slice, u8_at, u32_le};
use crate::crc32::crc32;

/// Length of the Stream Header and of the Stream Footer.
const EDGE: usize = 12;

const FOOTER_MAGIC: [u8; 2] = *b"YZ";

/// The integrity check the Stream Flags name (section 2.1.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum XzCheck {
    /// No Check field.
    None,
    /// CRC-32.
    Crc32,
    /// CRC-64.
    Crc64,
    /// SHA-256.
    Sha256,
    /// An id the format reserves; its size is still defined.
    Reserved(u8),
}

impl XzCheck {
    const fn from_id(id: u8) -> Self {
        match id {
            0x00 => Self::None,
            0x01 => Self::Crc32,
            0x04 => Self::Crc64,
            0x0a => Self::Sha256,
            other => Self::Reserved(other),
        }
    }

    /// The four-bit Check ID.
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::None => 0x00,
            Self::Crc32 => 0x01,
            Self::Crc64 => 0x04,
            Self::Sha256 => 0x0a,
            Self::Reserved(id) => id,
        }
    }

    /// Size in bytes of the Check field that ends each Block.
    #[must_use]
    pub const fn size(self) -> usize {
        match self.id() {
            0x00 => 0,
            0x01..=0x03 => 4,
            0x04..=0x06 => 8,
            0x07..=0x09 => 16,
            0x0a..=0x0c => 32,
            _ => 64,
        }
    }
}

/// Checks the two Stream Flags bytes, after their CRC-32 matched.
fn check_of(flags: [u8; 2]) -> Result<XzCheck, Error> {
    if flags[0] != 0 || flags[1] & 0xf0 != 0 {
        return Err(Error::Unsupported);
    }
    Ok(XzCheck::from_id(flags[1]))
}

/// The 12-byte Stream Header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XzStreamHeader {
    /// The Check the Stream Flags name.
    pub check: XzCheck,
}

impl XzStreamHeader {
    /// The Header Magic Bytes.
    pub const MAGIC: [u8; 6] = [0xfd, b'7', b'z', b'X', b'Z', 0x00];

    /// Parses the Stream Header at the start of `d`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when `d` is shorter than the header, [`Error::BadMagic`] when the magic
    /// differs, [`Error::Malformed`] when the CRC-32 of the flags does not match, and
    /// [`Error::Unsupported`] when it matches but a reserved flag bit is set.
    pub fn parse(d: &[u8]) -> Result<Self, Error> {
        if slice(d, 0, 6)? != Self::MAGIC {
            return Err(Error::BadMagic);
        }
        let flags = [u8_at(d, 6)?, u8_at(d, 7)?];
        if u32_le(d, 8)? != crc32(&flags) {
            return Err(Error::Malformed);
        }
        Ok(Self {
            check: check_of(flags)?,
        })
    }
}

/// The 12-byte Stream Footer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct XzStreamFooter {
    /// The Check the Stream Flags name.
    pub check: XzCheck,
    /// Size of the Index field in bytes: `(stored Backward Size + 1) * 4`.
    pub index_size: u64,
}

impl XzStreamFooter {
    /// Parses the Stream Footer in the last 12 bytes of `d`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when `d` is shorter than a footer, [`Error::BadMagic`] when it does not
    /// end in `YZ`, [`Error::Malformed`] when the CRC-32 does not match, and [`Error::Unsupported`]
    /// when it matches but a reserved flag bit is set.
    pub fn parse_end(d: &[u8]) -> Result<Self, Error> {
        let at = d.len().checked_sub(EDGE).ok_or(Error::Truncated)?;
        let f = slice(d, at, EDGE)?;
        if f[10..] != FOOTER_MAGIC {
            return Err(Error::BadMagic);
        }
        if u32_le(f, 0)? != crc32(&f[4..10]) {
            return Err(Error::Malformed);
        }
        Ok(Self {
            check: check_of([f[8], f[9]])?,
            index_size: (u64::from(u32_le(f, 4)?) + 1) * 4,
        })
    }
}

/// One whole Stream: its two ends, and where the Index starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct XzStream {
    /// The Stream Header.
    pub header: XzStreamHeader,
    /// The Stream Footer.
    pub footer: XzStreamFooter,
    /// Offset of the Index field from the start of the Stream. The Blocks are the bytes from 12 up
    /// to here.
    pub index_offset: usize,
}

impl XzStream {
    /// Parses a slice that holds exactly one Stream.
    ///
    /// # Errors
    ///
    /// The errors of [`XzStreamHeader::parse`] and [`XzStreamFooter::parse_end`];
    /// [`Error::Malformed`] when the length is not a multiple of four, the two copies of the Stream
    /// Flags differ, or the byte where the Index should start is not the Index Indicator 0;
    /// [`Error::OutOfRange`] when the Backward Size leaves no room for the header.
    pub fn parse(d: &[u8]) -> Result<Self, Error> {
        let header = XzStreamHeader::parse(d)?;
        if d.len() % 4 != 0 {
            return Err(Error::Malformed);
        }
        let footer = XzStreamFooter::parse_end(d)?;
        if header.check != footer.check {
            return Err(Error::Malformed);
        }
        let index_offset = usize::try_from(footer.index_size)
            .ok()
            .and_then(|n| d.len().checked_sub(EDGE)?.checked_sub(n))
            .filter(|&at| at >= EDGE)
            .ok_or(Error::OutOfRange)?;
        if u8_at(d, index_offset)? != 0 {
            return Err(Error::Malformed);
        }
        Ok(Self {
            header,
            footer,
            index_offset,
        })
    }
}
