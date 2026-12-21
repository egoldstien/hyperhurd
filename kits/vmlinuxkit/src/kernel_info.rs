//! The `kernel_info` structure of an x86 kernel (boot protocol 2.15 and later), read under
//! `Documentation/arch/x86/boot.rst` (v6.12 and v6.18, "The `kernel_info`").

use crate::Error;
use crate::bytes::{slice, u32_le};
use crate::x86::X86Setup;

/// The fixed part of `kernel_info` is `header`, `size`, `size_total` (12 bytes), then `setup_type_max`
/// (16 bytes in all) once a kernel that has it wrote the structure.
const KERNEL_INFO_MIN: u32 = 12;
const KERNEL_INFO_WITH_SETUP_TYPE: u32 = 16;

/// The `kernel_info` blob an x86 kernel embeds in its protected-mode image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct KernelInfo<'a> {
    /// File offset of the structure: the protected-mode start plus `kernel_info_offset`.
    pub offset: usize,
    /// `size`: the fixed part, header included, variable-length data not counted.
    pub size: u32,
    /// `size_total`: the whole structure, header and variable-length data included.
    pub size_total: u32,
    /// `setup_type_max`, the largest allowed `setup_data` / `setup_indirect` type. `None` when `size` is too small to
    /// hold the field (a kernel that predates it).
    pub setup_type_max: Option<u32>,
    /// The variable-length data, bytes `size..size_total` of the structure. Each chunk starts with a 4-character
    /// magic and a 4-byte size; this crate does not interpret them.
    pub variable: &'a [u8],
}

impl X86Setup<'_> {
    /// Reads `kernel_info` at `kernel_info_offset` from the start of the protected-mode image.
    ///
    /// Returns `Ok(None)` when the header is older than protocol 2.15 and has no such field.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when the structure does not lie inside `d` or its `size` and `size_total` are not
    /// consistent (`12 <= size <= size_total`), [`Error::BadMagic`] when `LToP` is not at the offset.
    pub fn kernel_info<'d>(&self, d: &'d [u8]) -> Result<Option<KernelInfo<'d>>, Error> {
        let Some(rel) = self.kernel_info_offset else {
            return Ok(None);
        };
        let rel = usize::try_from(rel).map_err(|_| Error::OutOfRange)?;
        let offset = self
            .protected_mode_offset()
            .checked_add(rel)
            .ok_or(Error::OutOfRange)?;
        let head = slice(d, offset, KERNEL_INFO_MIN as usize).map_err(|_| Error::OutOfRange)?;
        if head.get(..4) != Some(b"LToP") {
            return Err(Error::BadMagic);
        }
        let size = u32_le(d, offset + 4)?;
        let size_total = u32_le(d, offset + 8)?;
        if size < KERNEL_INFO_MIN || size_total < size {
            return Err(Error::OutOfRange);
        }
        // The whole structure must be inside the image before any of it is used.
        let whole = slice(
            d,
            offset,
            usize::try_from(size_total).map_err(|_| Error::OutOfRange)?,
        )
        .map_err(|_| Error::OutOfRange)?;
        let setup_type_max = if size >= KERNEL_INFO_WITH_SETUP_TYPE {
            Some(u32_le(whole, 12)?)
        } else {
            None
        };
        let variable = whole
            .get(usize::try_from(size).map_err(|_| Error::OutOfRange)?..)
            .ok_or(Error::OutOfRange)?;
        Ok(Some(KernelInfo {
            offset,
            size,
            size_total,
            setup_type_max,
            variable,
        }))
    }
}
