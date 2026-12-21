use crate::Error;
use crate::bytes::{slice, u32_le, u64_le};
use crate::pe_image::PeImage;

/// Kernel page size recorded in the arm64 header flags (bits 1 and 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PageSize {
    /// The field is 0: the image does not say.
    Unspecified,
    /// 4 KiB.
    K4,
    /// 16 KiB.
    K16,
    /// 64 KiB.
    K64,
}

/// The 64-byte arm64 `Image` header (`Documentation/arch/arm64/booting`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Arm64Header {
    /// The first code word (offset 0); `MZ` in its low half when the image is also an EFI stub.
    pub code0: u32,
    /// The second code word (offset 4).
    pub code1: u32,
    /// `text_offset` as stored.
    pub text_offset: u64,
    /// `image_size` as stored; 0 marks an image older than v3.17.
    pub image_size: u64,
    /// `flags` as stored.
    pub flags: u64,
    /// Bit 0 of the flags: the kernel is big-endian.
    pub big_endian: bool,
    /// Bits 1 and 2 of the flags.
    pub page_size: PageSize,
    /// Bit 3 of the flags: 0 near the base of DRAM, 1 anywhere in the 48-bit range.
    pub placement_anywhere: bool,
    /// The reserved word at offset 0x3C, which holds the PE header offset when the image is also an EFI image.
    pub pe_offset: u32,
}

impl Arm64Header {
    /// The magic at offset 0x38, `ARM\x64` as a little-endian word.
    pub const MAGIC: u32 = 0x644d_5241;

    /// Reads and checks the header.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when fewer than 64 bytes are given, [`Error::BadMagic`] when the magic differs.
    pub fn parse(d: &[u8]) -> Result<Self, Error> {
        slice(d, 0, 64)?;
        if u32_le(d, 0x38)? != Self::MAGIC {
            return Err(Error::BadMagic);
        }
        let flags = u64_le(d, 0x18)?;
        let page_size = match (flags >> 1) & 3 {
            1 => PageSize::K4,
            2 => PageSize::K16,
            3 => PageSize::K64,
            _ => PageSize::Unspecified,
        };
        Ok(Self {
            code0: u32_le(d, 0)?,
            code1: u32_le(d, 4)?,
            text_offset: u64_le(d, 8)?,
            image_size: u64_le(d, 0x10)?,
            flags,
            big_endian: flags & 1 == 1,
            page_size,
            placement_anywhere: flags & 8 != 0,
            pe_offset: u32_le(d, 0x3c)?,
        })
    }

    /// The PE/COFF headers and section table of an `Image` that is also an EFI application (`head.S` and
    /// `efi-header.S`, v6.12): the first word starts with `MZ` and the reserved word at 0x3C is the PE header
    /// offset. `d` is the image this header was read from. `Ok(None)` for an image without the EFI stub.
    ///
    /// # Errors
    ///
    /// Those of [`PeImage::parse`], and [`Error::Malformed`] when the PE header is for a machine other than ARM64
    /// (0xaa64).
    pub fn efi_image<'a>(&self, d: &'a [u8]) -> Result<Option<PeImage<'a>>, Error> {
        if self.code0 & 0xffff != u32::from(u16::from_le_bytes(*b"MZ")) {
            return Ok(None);
        }
        let pe = PeImage::parse(d)?;
        if pe.machine != 0xaa64 {
            return Err(Error::Malformed);
        }
        Ok(Some(pe))
    }

    /// The load offset a boot loader should use: `text_offset`, or 0x80000 when `image_size` is 0
    /// (an image from before v3.17, where the documentation says to assume it).
    #[must_use]
    pub const fn effective_text_offset(&self) -> u64 {
        if self.image_size == 0 {
            0x8_0000
        } else {
            self.text_offset
        }
    }
}
