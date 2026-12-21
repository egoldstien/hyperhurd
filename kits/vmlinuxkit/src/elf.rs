use crate::Error;
use crate::bytes::{Endian, slice, u8_at, u16_e, u32_e, u64_e};

/// The ELF file type, `e_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ElfType {
    /// `ET_EXEC`, an executable file (a fixed-address `vmlinux`).
    Executable,
    /// `ET_DYN`, a shared object (a relocatable `vmlinux`).
    Dynamic,
    /// `ET_REL`, a relocatable object.
    Relocatable,
    /// Any other value.
    Other(u16),
}

/// The fields of the ELF header a kernel identification needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ElfHeader {
    /// 32 or 64, from `EI_CLASS`.
    pub bits: u8,
    /// Byte order from `EI_DATA`.
    pub endian: Endian,
    /// File type.
    pub file_type: ElfType,
    /// `e_machine`.
    pub machine: u16,
    /// `e_entry`, the entry point address.
    pub entry: u64,
}

impl ElfHeader {
    /// Reads the identification bytes and the header up to `e_entry`.
    ///
    /// # Errors
    ///
    /// [`Error::BadMagic`] when the class or data encoding is not one the format defines or the magic is
    /// wrong; [`Error::Truncated`] when the slice ends early.
    pub fn parse(d: &[u8]) -> Result<Self, Error> {
        if slice(d, 0, 4)? != b"\x7fELF" {
            return Err(Error::BadMagic);
        }
        let bits = match u8_at(d, 4)? {
            1 => 32,
            2 => 64,
            _ => return Err(Error::BadMagic),
        };
        let endian = match u8_at(d, 5)? {
            1 => Endian::Little,
            2 => Endian::Big,
            _ => return Err(Error::BadMagic),
        };
        let file_type = match u16_e(d, 16, endian)? {
            2 => ElfType::Executable,
            3 => ElfType::Dynamic,
            1 => ElfType::Relocatable,
            other => ElfType::Other(other),
        };
        let machine = u16_e(d, 18, endian)?;
        let entry = if bits == 64 {
            u64_e(d, 24, endian)?
        } else {
            u64::from(u32_e(d, 24, endian)?)
        };
        Ok(Self {
            bits,
            endian,
            file_type,
            machine,
            entry,
        })
    }
}
