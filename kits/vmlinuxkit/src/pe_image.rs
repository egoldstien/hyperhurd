//! A small PE/COFF reader: the headers, the section table and the `.compat` entries of an EFI-stub image.
//!
//! Layouts are from the Microsoft PE format document (`pe-format`, "MS-DOS Stub", "Signature", "COFF File Header",
//! "Optional Header Standard Fields", "Section Table"); the `.compat` entry layout is from the x86 kernel's
//! `arch/x86/boot/header.S` (v6.12), the only place it is defined. Authenticode, imports, relocations and the
//! other data directories belong to `pekit`.

use core::fmt;

use crate::Error;
use crate::bytes::{slice, u8_at, u16_le, u32_le};

/// Size of one section header.
const SECTION_HEADER: usize = 40;
/// The Windows loader limits an image to 96 sections (PE format, "COFF File Header"); a larger count is refused
/// before any table is sized from it.
const MAX_SECTIONS: u16 = 96;
/// `PE32` optional header magic.
const OPT_PE32: u16 = 0x10b;
/// `PE32+` optional header magic.
const OPT_PE32_PLUS: u16 = 0x20b;

/// One section header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeSection {
    name: [u8; 8],
    /// `VirtualSize`.
    pub virtual_size: u32,
    /// `VirtualAddress`, an RVA.
    pub virtual_address: u32,
    /// `SizeOfRawData`.
    pub size_of_raw_data: u32,
    /// `PointerToRawData`, a file offset.
    pub pointer_to_raw_data: u32,
    /// `Characteristics`.
    pub characteristics: u32,
}

impl PeSection {
    /// The name without its NUL padding. A name that fills all 8 bytes has no terminator.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(8);
        self.name.get(..end).unwrap_or(&[])
    }

    /// The section's bytes in the file.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when `PointerToRawData` and `SizeOfRawData` do not lie inside `d`.
    pub fn raw_data<'d>(&self, d: &'d [u8]) -> Result<&'d [u8], Error> {
        let at = usize::try_from(self.pointer_to_raw_data).map_err(|_| Error::OutOfRange)?;
        let len = usize::try_from(self.size_of_raw_data).map_err(|_| Error::OutOfRange)?;
        slice(d, at, len).map_err(|_| Error::OutOfRange)
    }
}

/// The headers of a PE/COFF image and a view of its section table.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeImage<'a> {
    data: &'a [u8],
    table: usize,
    /// File offset of the `PE\0\0` signature.
    pub pe_offset: u32,
    /// COFF `Machine`.
    pub machine: u16,
    /// COFF `NumberOfSections` (at most 96).
    pub section_count: u16,
    /// Optional header `Magic`: 0x10b for PE32, 0x20b for PE32+.
    pub optional_magic: u16,
    /// `AddressOfEntryPoint`, an RVA.
    pub entry_rva: u32,
}

impl fmt::Debug for PeImage<'_> {
    /// The header fields; the image bytes are not printed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeImage")
            .field("pe_offset", &self.pe_offset)
            .field("machine", &self.machine)
            .field("section_count", &self.section_count)
            .field("optional_magic", &self.optional_magic)
            .field("entry_rva", &self.entry_rva)
            .finish_non_exhaustive()
    }
}

impl<'a> PeImage<'a> {
    /// Reads the DOS stub pointer, the signature, the COFF header, the start of the optional header and checks
    /// that the whole section table is inside `d`.
    ///
    /// # Errors
    ///
    /// [`Error::BadMagic`] for a wrong `MZ`, signature or optional header magic; [`Error::OutOfRange`] when a
    /// header, the optional header or the section table is not inside `d`, the optional header is too small to
    /// hold `AddressOfEntryPoint`, or the section count exceeds 96.
    pub fn parse(d: &'a [u8]) -> Result<Self, Error> {
        if slice(d, 0, 2)? != b"MZ" {
            return Err(Error::BadMagic);
        }
        let pe_offset = u32_le(d, 0x3c)?;
        let at = usize::try_from(pe_offset).map_err(|_| Error::OutOfRange)?;
        let oor = |_| Error::OutOfRange;
        if slice(d, at, 4).map_err(oor)? != b"PE\0\0" {
            return Err(Error::BadMagic);
        }
        let coff = at.checked_add(4).ok_or(Error::OutOfRange)?;
        let machine = u16_le(d, coff).map_err(oor)?;
        let section_count = u16_le(d, coff + 2).map_err(oor)?;
        let opt_size = usize::from(u16_le(d, coff + 16).map_err(oor)?);
        let opt = coff + 20;
        let optional = slice(d, opt, opt_size).map_err(oor)?;
        // Magic at 0 and AddressOfEntryPoint at 16..20 are the standard fields read here.
        if optional.len() < 20 {
            return Err(Error::OutOfRange);
        }
        let optional_magic = u16_le(optional, 0)?;
        if optional_magic != OPT_PE32 && optional_magic != OPT_PE32_PLUS {
            return Err(Error::BadMagic);
        }
        let entry_rva = u32_le(optional, 16)?;
        if section_count > MAX_SECTIONS {
            return Err(Error::OutOfRange);
        }
        let table = opt + opt_size;
        slice(d, table, usize::from(section_count) * SECTION_HEADER).map_err(oor)?;
        Ok(Self {
            data: d,
            table,
            pe_offset,
            machine,
            section_count,
            optional_magic,
            entry_rva,
        })
    }

    /// The `index`th section header, or `None` past the table.
    #[must_use]
    pub fn section_at(&self, index: u16) -> Option<PeSection> {
        if index >= self.section_count {
            return None;
        }
        let s = self.table + usize::from(index) * SECTION_HEADER;
        let name: [u8; 8] = slice(self.data, s, 8).ok()?.try_into().ok()?;
        Some(PeSection {
            name,
            virtual_size: u32_le(self.data, s + 8).ok()?,
            virtual_address: u32_le(self.data, s + 12).ok()?,
            size_of_raw_data: u32_le(self.data, s + 16).ok()?,
            pointer_to_raw_data: u32_le(self.data, s + 20).ok()?,
            characteristics: u32_le(self.data, s + 36).ok()?,
        })
    }

    /// The section headers in table order.
    pub fn sections(&self) -> impl Iterator<Item = PeSection> + '_ {
        (0..self.section_count).filter_map(|i| self.section_at(i))
    }

    /// The first section with this exact name (for example `b".sbat"`).
    #[must_use]
    pub fn section(&self, name: &[u8]) -> Option<PeSection> {
        self.sections().find(|s| s.name() == name)
    }

    /// The file offset the entry point RVA maps to, through the file-backed section that contains it.
    #[must_use]
    pub fn entry_file_offset(&self) -> Option<usize> {
        let rva = self.entry_rva;
        self.sections().find_map(|s| {
            let delta = rva.checked_sub(s.virtual_address)?;
            if delta >= s.size_of_raw_data {
                return None;
            }
            let at = usize::try_from(s.pointer_to_raw_data.checked_add(delta)?).ok()?;
            (at < self.data.len()).then_some(at)
        })
    }

    /// The entries of the `.compat` section (empty when there is none or its data is outside the file).
    #[must_use]
    pub fn compat_entries(&self) -> CompatEntries<'a> {
        let data = self
            .section(b".compat")
            .and_then(|s| s.raw_data(self.data).ok())
            .unwrap_or(&[]);
        CompatEntries { rest: data }
    }
}

/// One `.compat` entry: another machine type the image can run as, and its entry point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CompatEntry {
    /// The PE machine type (0x14c for the IA-32 entry of an x86-64 kernel).
    pub machine: u16,
    /// The entry point RVA.
    pub entry_rva: u32,
}

/// Iterator over `.compat` entries. An entry is a version byte (1), a size byte (8), a `u16` machine and a `u32`
/// entry point; a zero version byte ends the list. Anything else ends the iteration, so an unknown version is not
/// guessed at.
#[derive(Debug, Clone)]
pub struct CompatEntries<'a> {
    rest: &'a [u8],
}

impl Iterator for CompatEntries<'_> {
    type Item = CompatEntry;

    fn next(&mut self) -> Option<CompatEntry> {
        let r = self.rest;
        if u8_at(r, 0).ok()? != 1 || u8_at(r, 1).ok()? != 8 {
            self.rest = &[];
            return None;
        }
        let entry = CompatEntry {
            machine: u16_le(r, 2).ok()?,
            entry_rva: u32_le(r, 4).ok()?,
        };
        self.rest = r.get(8..).unwrap_or(&[]);
        Some(entry)
    }
}
