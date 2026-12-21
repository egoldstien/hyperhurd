//! The 13-byte header of the `.lzma` format (`lzma-file-format.txt`, section 1.1), read without
//! decoding.
//!
//! One Properties byte, a 32-bit dictionary size and a 64-bit uncompressed size, both little-endian.
//! The format has no magic number, so a header that parses is not evidence that the bytes are an
//! `.lzma` file: only a Properties byte above 224 is impossible.

use crate::Error;
use crate::bytes::{u8_at, u32_le, u64_le};

/// The largest Properties byte: `(4 * 5 + 4) * 9 + 8` (section 1.1.1).
const MAX_PROPERTIES: u8 = 224;

/// The header of an `.lzma` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LzmaHeader {
    /// Number of literal context bits, 0 to 8.
    pub lc: u8,
    /// Number of literal position bits, 0 to 4.
    pub lp: u8,
    /// Number of position bits, 0 to 4.
    pub pb: u8,
    /// Dictionary size in bytes, as stored. A decoder allocates this much: check it against a cap
    /// before doing so.
    pub dictionary_size: u32,
    /// Size of the data after decompression; `None` when the field is all ones (unknown, and an End
    /// of Payload Marker ends the data).
    pub uncompressed_size: Option<u64>,
}

impl LzmaHeader {
    /// Length of the header; the compressed data starts here.
    pub const LEN: usize = 13;

    /// Parses the header at the start of `d`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] when the Properties byte is above 224, [`Error::Truncated`] when `d` is
    /// shorter than the header.
    pub fn parse(d: &[u8]) -> Result<Self, Error> {
        let prop = u8_at(d, 0)?;
        if prop > MAX_PROPERTIES {
            return Err(Error::Malformed);
        }
        let dictionary_size = u32_le(d, 1)?;
        let size = u64_le(d, 5)?;
        Ok(Self {
            lc: prop % 9,
            lp: prop / 9 % 5,
            pb: prop / 45,
            dictionary_size,
            uncompressed_size: (size != u64::MAX).then_some(size),
        })
    }
}
