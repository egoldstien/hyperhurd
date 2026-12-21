use crate::Error;
use crate::bytes::{slice, u32_le, u64_le};

/// The 64-byte RISC-V `Image` header (`Documentation/arch/riscv/boot-image-header`, version 0.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RiscvHeader {
    /// The first code word; `MZ` in its low half when the image is also an EFI stub.
    pub code0: u32,
    /// The second code word.
    pub code1: u32,
    /// `text_offset` as stored.
    pub text_offset: u64,
    /// `image_size` as stored; the boot fails without it.
    pub image_size: u64,
    /// `flags` as stored.
    pub flags: u64,
    /// Bit 0 of the flags: the kernel is big-endian.
    pub big_endian: bool,
    /// The `version` word: minor in bits 0 to 15, major in bits 16 to 31.
    pub version: u32,
    /// The deprecated `magic` at 0x30 is the 64-bit value of "RISCV".
    pub has_legacy_magic: bool,
    /// `magic2` at 0x38 is `RSC\x05`.
    pub has_magic2: bool,
    /// The word at 0x3C, the PE header offset when the image is an EFI stub.
    pub pe_offset: u32,
}

impl RiscvHeader {
    /// `magic2` at offset 0x38, `RSC\x05` as a little-endian word.
    pub const MAGIC2: u32 = 0x0543_5352;
    /// The deprecated `magic` at offset 0x30, "RISCV" as a little-endian 64-bit value.
    pub const MAGIC: u64 = 0x56_4353_4952;

    /// Reads and checks the header: `magic2` or, for an image that predates it, the deprecated `magic`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when fewer than 64 bytes are given, [`Error::BadMagic`] when neither magic is
    /// present.
    pub fn parse(d: &[u8]) -> Result<Self, Error> {
        slice(d, 0, 64)?;
        let has_magic2 = u32_le(d, 0x38)? == Self::MAGIC2;
        let has_legacy_magic = u64_le(d, 0x30)? == Self::MAGIC;
        if !has_magic2 && !has_legacy_magic {
            return Err(Error::BadMagic);
        }
        let flags = u64_le(d, 0x18)?;
        Ok(Self {
            code0: u32_le(d, 0)?,
            code1: u32_le(d, 4)?,
            text_offset: u64_le(d, 8)?,
            image_size: u64_le(d, 0x10)?,
            flags,
            big_endian: flags & 1 == 1,
            version: u32_le(d, 0x20)?,
            has_legacy_magic,
            has_magic2,
            pe_offset: u32_le(d, 0x3c)?,
        })
    }

    /// The major number of the header version.
    #[must_use]
    pub fn version_major(&self) -> u16 {
        u16::try_from(self.version >> 16).unwrap_or(u16::MAX)
    }

    /// The minor number of the header version.
    #[must_use]
    pub fn version_minor(&self) -> u16 {
        u16::try_from(self.version & 0xffff).unwrap_or(u16::MAX)
    }
}
