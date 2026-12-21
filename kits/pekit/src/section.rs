//! The section table of a PE image: 40-byte headers (P15), raw-data bounds (P16) and the
//! file-offset ordering the Authenticode digest needs (A7).
//!
//! Nothing here validates `FileAlignment` multiples; the header code owns alignment.

use alloc::vec::Vec;
use core::ops::Range;

use crate::bytes;
use crate::error::{Error, Result};
use crate::limits::Limits;

/// Size in bytes of one section header (P15).
pub const SECTION_HEADER_SIZE: u64 = 40;

/// The section contains executable code (P17).
pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
/// The section contains initialised data (P17).
pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
/// The section contains uninitialised data (P17).
pub const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
/// The section can be discarded as needed (P17).
pub const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
/// The section can be shared in memory (P17).
pub const IMAGE_SCN_MEM_SHARED: u32 = 0x1000_0000;
/// The section can be executed as code (P17).
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
/// The section can be read (P17).
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
/// The section can be written to (P17).
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
// P17 prints MEM_PURGEABLE and MEM_16BIT with the same value, so neither is exposed.

/// One section header (P15). Fields are the raw values from the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// The 8-byte name, null-padded, with no terminator when it fills all 8 bytes (P15).
    pub name: [u8; 8],
    /// Size of the section in memory (offset 8).
    pub virtual_size: u32,
    /// Address of the section relative to the image base (offset 12).
    pub virtual_address: u32,
    /// Size of the initialised data on disk (offset 16).
    pub size_of_raw_data: u32,
    /// File offset of the first page of the section (offset 20).
    pub pointer_to_raw_data: u32,
    /// File offset of relocation entries; zero in an image (offset 24).
    pub pointer_to_relocations: u32,
    /// File offset of line numbers; zero in an image (offset 28).
    pub pointer_to_linenumbers: u32,
    /// Number of relocation entries; zero in an image (offset 32).
    pub number_of_relocations: u16,
    /// Number of line-number entries; zero in an image (offset 34).
    pub number_of_linenumbers: u16,
    /// Section flags (offset 36), every bit kept.
    pub characteristics: u32,
}

impl Section {
    /// Parse the header at `offset`.
    fn parse(buf: &[u8], offset: u64) -> Result<Self> {
        let raw = bytes::slice(buf, offset, SECTION_HEADER_SIZE)?;
        let mut name = [0u8; 8];
        name.copy_from_slice(&raw[..8]);
        Ok(Self {
            name,
            virtual_size: bytes::u32_at(buf, offset + 8)?,
            virtual_address: bytes::u32_at(buf, offset + 12)?,
            size_of_raw_data: bytes::u32_at(buf, offset + 16)?,
            pointer_to_raw_data: bytes::u32_at(buf, offset + 20)?,
            pointer_to_relocations: bytes::u32_at(buf, offset + 24)?,
            pointer_to_linenumbers: bytes::u32_at(buf, offset + 28)?,
            number_of_relocations: bytes::u16_at(buf, offset + 32)?,
            number_of_linenumbers: bytes::u16_at(buf, offset + 34)?,
            characteristics: bytes::u32_at(buf, offset + 36)?,
        })
    }

    /// The name up to the first NUL byte, or all 8 bytes when there is none (P15).
    #[must_use]
    pub fn name_bytes(&self) -> &[u8] {
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(8);
        &self.name[..end]
    }

    /// True when `SizeOfRawData` is not zero.
    #[must_use]
    pub fn has_raw_data(&self) -> bool {
        self.size_of_raw_data != 0
    }

    /// Whether the section reads any bytes of the file.
    ///
    /// Only `SizeOfRawData` decides. A `VirtualSize` larger than `SizeOfRawData` is zero fill in
    /// memory (P16) and reads no file bytes beyond the raw range; a section with
    /// `SizeOfRawData` zero reads none at all.
    #[must_use]
    pub fn reads_file_bytes(&self) -> bool {
        self.has_raw_data()
    }

    /// Bytes of zero fill the loader adds after the raw data: `VirtualSize` minus
    /// `SizeOfRawData`, or zero (P16). These bytes are not in the file.
    #[must_use]
    pub fn zero_fill_len(&self) -> u32 {
        self.virtual_size.saturating_sub(self.size_of_raw_data)
    }

    /// The file range `PointerToRawData .. PointerToRawData + SizeOfRawData`, computed in `u64`
    /// (two `u32` values cannot overflow it). Not checked against any buffer.
    #[must_use]
    pub fn raw_range(&self) -> Range<u64> {
        let start = u64::from(self.pointer_to_raw_data);
        start..start + u64::from(self.size_of_raw_data)
    }

    /// The bytes of the file that back this section's addresses: `SizeOfRawData`, cut to
    /// `VirtualSize` when that is non-zero and smaller (the loader maps no more than that, P16).
    #[must_use]
    pub fn mapped_file_len(&self) -> u32 {
        if self.virtual_size != 0 {
            self.size_of_raw_data.min(self.virtual_size)
        } else {
            self.size_of_raw_data
        }
    }

    /// The raw range, checked against a buffer of `buf_len` bytes.
    ///
    /// A section with `SizeOfRawData` zero reads no file bytes, so its (empty) range is always
    /// accepted, wherever `PointerToRawData` points.
    ///
    /// # Errors
    /// [`Error::Truncated`] when the range leaves the buffer.
    pub fn checked_raw_range(&self, buf_len: usize) -> Result<Range<u64>> {
        let range = self.raw_range();
        if !self.reads_file_bytes() {
            return Ok(range);
        }
        if range.end > buf_len as u64 {
            return Err(Error::Truncated);
        }
        Ok(range)
    }

    /// True when `MEM_EXECUTE` is set.
    #[must_use]
    pub fn is_executable(&self) -> bool {
        self.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
    }
}

/// The section headers of an image, in table order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionTable {
    sections: Vec<Section>,
}

impl SectionTable {
    /// Parse `count` headers starting at file offset `table_offset`.
    ///
    /// `count` above `limits.max_sections` is refused first; then the whole table must lie
    /// inside `buf` before anything is allocated.
    ///
    /// # Errors
    /// [`Error::Limit`] for too many sections, [`Error::Truncated`] when the table leaves `buf`.
    pub fn parse(buf: &[u8], table_offset: u64, count: u16, limits: &Limits) -> Result<Self> {
        if count > limits.max_sections {
            return Err(Error::Limit("NumberOfSections above the cap"));
        }
        let total = u64::from(count) * SECTION_HEADER_SIZE;
        bytes::slice(buf, table_offset, total)?;
        let mut sections = Vec::with_capacity(usize::from(count));
        for i in 0..u64::from(count) {
            sections.push(Section::parse(buf, table_offset + i * SECTION_HEADER_SIZE)?);
        }
        Ok(Self { sections })
    }

    /// The headers in table order.
    #[must_use]
    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// Number of sections.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sections.len()
    }

    /// True when there are no sections.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sections.is_empty()
    }

    /// The section at table index `i`.
    #[must_use]
    pub fn get(&self, i: usize) -> Option<&Section> {
        self.sections.get(i)
    }

    /// The file offset of the `len` bytes at relative virtual address `rva`, or `None`.
    ///
    /// `None` when `rva` lies in no section's file-backed range (zero fill and the gaps between
    /// sections are not file bytes), when the `len` bytes cross the end of that section's
    /// file-backed range, or when the resulting file range leaves a buffer of `file_len` bytes.
    /// All arithmetic is checked; nothing is allocated. A zero `len` still needs `rva` inside a
    /// section. Where sections overlap, the first one in table order that contains the range wins.
    #[must_use]
    pub fn rva_to_file_offset(&self, rva: u32, len: u32, file_len: usize) -> Option<u64> {
        let end = u64::from(rva) + u64::from(len);
        self.sections.iter().find_map(|s| {
            let start = u64::from(s.virtual_address);
            let backed = start + u64::from(s.mapped_file_len());
            if s.has_raw_data()
                && u64::from(rva) >= start
                && u64::from(rva) < backed
                && end <= backed
            {
                let off = u64::from(s.pointer_to_raw_data) + (u64::from(rva) - start);
                (off + u64::from(len) <= file_len as u64).then_some(off)
            } else {
                None
            }
        })
    }

    /// Sections with `SizeOfRawData` not zero, sorted ascending by `PointerToRawData`. The sort
    /// is stable, so equal pointers keep table order. This is the digest rule A7 (steps 9, 10).
    #[must_use]
    pub fn by_file_offset(&self) -> Vec<&Section> {
        let mut v: Vec<&Section> = self.sections.iter().filter(|s| s.has_raw_data()).collect();
        v.sort_by_key(|s| s.pointer_to_raw_data);
        v
    }

    /// True when any two non-empty raw ranges overlap (the `digest.overlap` row).
    #[must_use]
    pub fn raw_overlap(&self) -> bool {
        let mut max_end = 0u64;
        for s in self.by_file_offset() {
            let r = s.raw_range();
            if r.start < max_end {
                return true;
            }
            max_end = max_end.max(r.end);
        }
        false
    }
}
