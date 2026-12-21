//! The gzip member header and trailer of RFC 1952 section 2.3, read without inflating anything.
//!
//! A member is the 10-byte fixed header, the optional parts the flag byte announces (extra field,
//! file name, comment, header CRC-16), the DEFLATE blocks, and an 8-byte trailer holding the CRC-32
//! and the size modulo 2^32 of the uncompressed data. All multi-byte numbers are little-endian
//! (RFC 1952 section 2.1). Finding the end of the DEFLATE blocks would need an inflater, so the
//! trailer is read from the end of the slice the caller hands over: pass the member's own range
//! (for example the payload range of a `bzImage`), not a file with several members.

use crate::Error;
use crate::bytes::{slice, u8_at, u16_le, u32_le};
use crate::crc32::crc32;

const FTEXT: u8 = 1;
const FHCRC: u8 = 1 << 1;
const FEXTRA: u8 = 1 << 2;
const FNAME: u8 = 1 << 3;
const FCOMMENT: u8 = 1 << 4;
const RESERVED: u8 = 0xe0;

/// The header of one gzip member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct GzipHeader<'a> {
    /// The raw FLG byte.
    pub flags: u8,
    /// Modification time, seconds since the Unix epoch; 0 means no time stamp.
    pub mtime: u32,
    /// The XFL byte (2: slowest algorithm, 4: fastest, for DEFLATE).
    pub xfl: u8,
    /// The OS byte (3 is Unix, 255 unknown).
    pub os: u8,
    /// The extra field, `XLEN` bytes of subfields, when FEXTRA is set.
    pub extra: Option<&'a [u8]>,
    /// The original file name (ISO 8859-1, without the terminating zero), when FNAME is set.
    pub name: Option<&'a [u8]>,
    /// The comment (ISO 8859-1, without the terminating zero), when FCOMMENT is set.
    pub comment: Option<&'a [u8]>,
    /// The stored header CRC-16, when FHCRC is set.
    pub header_crc16: Option<u16>,
    /// Whether the stored CRC-16 equals the low 16 bits of the CRC-32 of the header bytes before it.
    pub header_crc_ok: Option<bool>,
    /// Offset of the first DEFLATE byte, from the start of the slice that was parsed.
    pub data_offset: usize,
}

impl GzipHeader<'_> {
    /// Whether the compressor marked the data as probably text (FTEXT).
    #[must_use]
    pub const fn is_text(&self) -> bool {
        self.flags & FTEXT != 0
    }
}

/// Reads one zero-terminated string starting at `*pos` and advances past the terminator. The search
/// stops at the end of the slice.
fn cstr<'a>(d: &'a [u8], pos: &mut usize) -> Result<&'a [u8], Error> {
    let rest = d.get(*pos..).ok_or(Error::Truncated)?;
    let n = rest.iter().position(|&b| b == 0).ok_or(Error::Truncated)?;
    *pos += n + 1;
    Ok(&rest[..n])
}

impl<'a> GzipHeader<'a> {
    /// Parses the member header at the start of `d`.
    ///
    /// # Errors
    ///
    /// [`Error::BadMagic`] when ID1/ID2 are not `1F 8B`, CM is not 8 (DEFLATE) or a reserved FLG bit is
    /// set (RFC 1952 section 2.3.1.2 requires a decompressor to refuse each); [`Error::Truncated`]
    /// when the slice ends inside the header or an unterminated string.
    pub fn parse(d: &'a [u8]) -> Result<Self, Error> {
        if slice(d, 0, 2)? != [0x1f, 0x8b] || u8_at(d, 2)? != 8 {
            return Err(Error::BadMagic);
        }
        let flags = u8_at(d, 3)?;
        if flags & RESERVED != 0 {
            return Err(Error::BadMagic);
        }
        let mtime = u32_le(d, 4)?;
        let xfl = u8_at(d, 8)?;
        let os = u8_at(d, 9)?;
        let mut pos = 10usize;
        let mut extra = None;
        if flags & FEXTRA != 0 {
            let xlen = usize::from(u16_le(d, pos)?);
            extra = Some(slice(d, pos + 2, xlen)?);
            pos += 2 + xlen;
        }
        let name = if flags & FNAME != 0 {
            Some(cstr(d, &mut pos)?)
        } else {
            None
        };
        let comment = if flags & FCOMMENT != 0 {
            Some(cstr(d, &mut pos)?)
        } else {
            None
        };
        let (header_crc16, header_crc_ok) = if flags & FHCRC != 0 {
            let stored = u16_le(d, pos)?;
            let computed = crc32(&d[..pos]) & 0xffff;
            pos += 2;
            (Some(stored), Some(u32::from(stored) == computed))
        } else {
            (None, None)
        };
        Ok(Self {
            flags,
            mtime,
            xfl,
            os,
            extra,
            name,
            comment,
            header_crc16,
            header_crc_ok,
            data_offset: pos,
        })
    }
}

/// The 8-byte trailer of a gzip member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GzipTrailer {
    /// CRC-32 of the uncompressed data.
    pub crc32: u32,
    /// Size of the uncompressed data modulo 2^32.
    pub isize: u32,
}

impl GzipTrailer {
    /// Reads the trailer from the last 8 bytes of `d`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when `d` is shorter than 8 bytes.
    pub fn parse_end(d: &[u8]) -> Result<Self, Error> {
        let at = d.len().checked_sub(8).ok_or(Error::Truncated)?;
        Ok(Self {
            crc32: u32_le(d, at)?,
            isize: u32_le(d, at + 4)?,
        })
    }

    /// Whether `inflated` (the caller's decompression of the member) agrees with this trailer.
    #[must_use]
    pub fn verify(&self, inflated: &[u8]) -> bool {
        // ISIZE is the length modulo 2^32, so the truncation is the point.
        #[allow(clippy::cast_possible_truncation)]
        let len = inflated.len() as u32;
        self.isize == len && self.crc32 == crc32(inflated)
    }
}

/// A single gzip member: its header and its trailer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct GzipMember<'a> {
    /// The header.
    pub header: GzipHeader<'a>,
    /// The trailer, read from the last 8 bytes of the slice.
    pub trailer: GzipTrailer,
}

impl<'a> GzipMember<'a> {
    /// Parses a slice that holds exactly one member.
    ///
    /// # Errors
    ///
    /// The errors of [`GzipHeader::parse`], and [`Error::Truncated`] when the header and the trailer
    /// would overlap (no room for the 8 trailer bytes after the header).
    pub fn parse(d: &'a [u8]) -> Result<Self, Error> {
        let header = GzipHeader::parse(d)?;
        let trailer = GzipTrailer::parse_end(d)?;
        if header.data_offset > d.len() - 8 {
            return Err(Error::Truncated);
        }
        Ok(Self { header, trailer })
    }

    /// The DEFLATE blocks: the bytes between the header and the trailer, given the same slice that
    /// was parsed.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when `d` is not long enough for the offsets found (it was not the slice
    /// that was parsed).
    pub fn deflate_data(&self, d: &'a [u8]) -> Result<&'a [u8], Error> {
        let end = d.len().checked_sub(8).ok_or(Error::OutOfRange)?;
        d.get(self.header.data_offset..end).ok_or(Error::OutOfRange)
    }
}
