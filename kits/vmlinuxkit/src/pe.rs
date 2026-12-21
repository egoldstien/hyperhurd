use crate::Error;
use crate::bytes::{slice, u16_le, u32_le};

/// The DOS stub's pointer and the COFF machine of a PE image: all that is needed to say "this is an
/// EFI stub image of architecture X". Sections and Authenticode belong to `pekit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeHeader {
    /// File offset of the `PE\0\0` signature (the `e_lfanew` field at offset 0x3C).
    pub pe_offset: u32,
    /// COFF `Machine` field.
    pub machine: u16,
}

impl PeHeader {
    /// Reads the DOS stub's `MZ` and `e_lfanew`, checks the `PE\0\0` signature there and reads the machine.
    ///
    /// # Errors
    ///
    /// [`Error::BadMagic`] when `MZ` or the signature is wrong, [`Error::Truncated`] or
    /// [`Error::OutOfRange`] when the slice is too short.
    pub fn parse(d: &[u8]) -> Result<Self, Error> {
        if slice(d, 0, 2)? != b"MZ" {
            return Err(Error::BadMagic);
        }
        let pe_offset = u32_le(d, 0x3c)?;
        let at = usize::try_from(pe_offset).map_err(|_| Error::OutOfRange)?;
        let sig = slice(d, at, 4).map_err(|_| Error::OutOfRange)?;
        if sig != b"PE\0\0" {
            return Err(Error::BadMagic);
        }
        let machine = u16_le(d, at + 4).map_err(|_| Error::OutOfRange)?;
        Ok(Self { pe_offset, machine })
    }
}
