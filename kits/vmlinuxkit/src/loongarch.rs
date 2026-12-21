//! The 64-byte header of a `LoongArch` `Image` with the EFI stub (`loongarch.header`), from
//! `arch/loongarch/kernel/head.S` and `Documentation/arch/loongarch/booting.rst`, with `LINUX_PE_MAGIC` from
//! `include/linux/pe.h` (tag v6.12).

use crate::Error;
use crate::bytes::{slice, u32_le, u64_le};
use crate::zboot::LINUX_PE_MAGIC;

/// The header of a `LoongArch` kernel image. All fields are little-endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoongArchHeader {
    /// The kernel entry point (a physical address), offset 8.
    pub kernel_entry: u64,
    /// The effective size of the image in memory (`_end - _text`), offset 0x10.
    pub image_size: u64,
    /// The load offset from the start of RAM, offset 0x18.
    pub load_offset: u64,
    /// The offset of the PE header, offset 0x3C.
    pub pe_offset: u32,
}

impl LoongArchHeader {
    /// Reads and checks the header: `MZ` and a zero word at 0, `LINUX_PE_MAGIC` at 0x38. A zboot image has
    /// that magic too, but `zimg` where this header has zero.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when fewer than 64 bytes are given, [`Error::BadMagic`] when the signatures differ.
    pub fn parse(d: &[u8]) -> Result<Self, Error> {
        slice(d, 0, 64)?;
        if !d.starts_with(b"MZ\0\0\0\0\0\0") || u32_le(d, 0x38)? != LINUX_PE_MAGIC {
            return Err(Error::BadMagic);
        }
        Ok(Self {
            kernel_entry: u64_le(d, 8)?,
            image_size: u64_le(d, 0x10)?,
            load_offset: u64_le(d, 0x18)?,
            pe_offset: u32_le(d, 0x3c)?,
        })
    }
}
