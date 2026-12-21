//! The Zstandard frame header of RFC 8878 section 3.1.1, read without decoding a block.
//!
//! A frame is the 4-byte magic (`0xFD2FB528`, little-endian, so the bytes `28 B5 2F FD`), a frame
//! header of 2 to 14 bytes, the blocks, and an optional 4-byte checksum. The header's first byte, the
//! `Frame_Header_Descriptor`, says which of the optional fields follow (section 3.1.1.1.1); this
//! module reads the descriptor, the window, the dictionary id and the content size, and stops before
//! the first block header. The three verified errata of RFC 8878 touch the FSE tables of Appendix A,
//! the repeat-offset example of section 3.1.1.5 and the literals size ranges of section 3.1.1.3.1.1;
//! none touches a field read here.

use crate::Error;
use crate::bytes::{slice, u8_at, u16_le, u32_le, u64_le};

/// The frame magic as a little-endian number.
pub const ZSTD_MAGIC: u32 = 0xFD2F_B528;

/// The header of one Zstandard frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ZstdFrameHeader {
    /// `Single_Segment_Flag`: the data is regenerated in one continuous segment, and the window
    /// descriptor byte is absent.
    pub single_segment: bool,
    /// `Content_Checksum_Flag`: a 4-byte checksum ends the frame.
    pub content_checksum: bool,
    /// The raw `Window_Descriptor` byte, when present (it is absent for a single-segment frame).
    pub window_descriptor: Option<u8>,
    /// The minimum buffer a decoder needs: from the window descriptor, or the content size for a
    /// single-segment frame (section 3.1.1.1.2).
    pub window_size: u64,
    /// The dictionary id, when the frame carries one. A frame without the field says nothing about
    /// which dictionary to use (section 3.1.1.1.3).
    pub dictionary_id: Option<u32>,
    /// The decompressed size, when the header states it.
    pub content_size: Option<u64>,
    /// Length of the frame header in bytes, not counting the 4 magic bytes. The first block header
    /// starts at `4 + header_len` from the start of the frame.
    pub header_len: usize,
}

impl ZstdFrameHeader {
    /// The magic bytes, in file order.
    pub const MAGIC: [u8; 4] = ZSTD_MAGIC.to_le_bytes();

    /// Parses the frame header at the start of `d`.
    ///
    /// # Errors
    ///
    /// [`Error::BadMagic`] when `d` does not start with the magic, [`Error::Malformed`] when the
    /// reserved bit of the descriptor is set (section 3.1.1.1.1.4 requires a decoder to check it),
    /// [`Error::Truncated`] when `d` ends inside the header.
    pub fn parse(d: &[u8]) -> Result<Self, Error> {
        if slice(d, 0, 4)? != Self::MAGIC {
            return Err(Error::BadMagic);
        }
        let desc = u8_at(d, 4)?;
        if desc & 0x08 != 0 {
            return Err(Error::Malformed);
        }
        let fcs_flag = desc >> 6;
        let single_segment = desc & 0x20 != 0;
        let content_checksum = desc & 0x04 != 0;
        let did_size: usize = match desc & 3 {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        };
        // Table 4: flag 0 gives one byte for a single-segment frame and none otherwise.
        let fcs_size: usize = match fcs_flag {
            0 => usize::from(single_segment),
            1 => 2,
            2 => 4,
            _ => 8,
        };
        let mut pos = 5usize;
        let window_descriptor = if single_segment {
            None
        } else {
            let b = u8_at(d, pos)?;
            pos += 1;
            Some(b)
        };
        let dictionary_id = match did_size {
            0 => None,
            1 => Some(u32::from(u8_at(d, pos)?)),
            2 => Some(u32::from(u16_le(d, pos)?)),
            _ => Some(u32_le(d, pos)?),
        };
        pos += did_size;
        let content_size = match fcs_size {
            0 => None,
            1 => Some(u64::from(u8_at(d, pos)?)),
            // Table 7: the two-byte form is stored with 256 subtracted.
            2 => Some(u64::from(u16_le(d, pos)?) + 256),
            4 => Some(u64::from(u32_le(d, pos)?)),
            _ => Some(u64_le(d, pos)?),
        };
        pos += fcs_size;
        let window_size = match (window_descriptor, content_size) {
            (Some(b), _) => {
                // windowLog = 10 + Exponent (at most 41), windowAdd = (windowBase / 8) * Mantissa.
                let base = 1u64 << (10 + u32::from(b >> 3));
                base + (base / 8) * u64::from(b & 7)
            }
            // Single segment: the content size is present, and it is the window (section 3.1.1.1.2).
            (None, Some(n)) => n,
            (None, None) => return Err(Error::Malformed),
        };
        Ok(Self {
            single_segment,
            content_checksum,
            window_descriptor,
            window_size,
            dictionary_id,
            content_size,
            header_len: pos - 4,
        })
    }
}
