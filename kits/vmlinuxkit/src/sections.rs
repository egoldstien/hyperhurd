//! The section headers and the symbol table of an ELF `vmlinux` (`vmlinux.sections`): a small in-crate reader
//! with no allocation and no `elfreader` dependency.
//!
//! Layouts are the System V gABI's (doc `gabi`, sections `4.eheader`, `4.sheader`, `4.strtab` and `4.symtab`). A
//! stripped `vmlinux` still has its section headers but no `.symtab`; [`Sections::symbols`] then returns `None`.
//! Relocation entries are not read.

use crate::Error;
use crate::bytes::{Endian, slice, u8_at, u16_e, u32_e, u64_e};
use crate::elf::ElfHeader;

/// `sh_type` of an inactive entry.
pub const SHT_NULL: u32 = 0;
/// `sh_type` of a symbol table.
pub const SHT_SYMTAB: u32 = 2;
/// `sh_type` of a string table.
pub const SHT_STRTAB: u32 = 3;
/// `sh_type` of a section that occupies no file space (`.bss`).
pub const SHT_NOBITS: u32 = 8;
/// `sh_type` of the extended section indexes of a symbol table.
pub const SHT_SYMTAB_SHNDX: u32 = 18;

/// Section index meaning "undefined".
pub const SHN_UNDEF: u16 = 0;
/// The first reserved section index.
pub const SHN_LORESERVE: u16 = 0xff00;
/// Section index of an absolute value.
pub const SHN_ABS: u16 = 0xfff1;
/// Section index meaning "the real index is elsewhere".
pub const SHN_XINDEX: u16 = 0xffff;

/// The most section headers this reader accepts. The table must also lie inside the image, so this only bounds the
/// work a very large hostile file can ask for.
pub const MAX_SECTIONS: u64 = 1 << 20;
/// The longest section or symbol name this reader returns, so that asking for every name of a hostile table costs
/// a bounded amount each time.
pub const MAX_NAME: usize = 1 << 16;

const SHDR32: usize = 40;
const SHDR64: usize = 64;
const SYM32: usize = 16;
const SYM64: usize = 24;

/// One section header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Section {
    /// `sh_name`, an offset into the section name string table.
    pub name_offset: u32,
    /// `sh_type`.
    pub kind: u32,
    /// `sh_flags` (1 writable, 2 allocated, 4 executable).
    pub flags: u64,
    /// `sh_addr`.
    pub addr: u64,
    /// `sh_offset`.
    pub offset: u64,
    /// `sh_size`.
    pub size: u64,
    /// `sh_link`.
    pub link: u32,
    /// `sh_info`.
    pub info: u32,
    /// `sh_addralign`.
    pub addralign: u64,
    /// `sh_entsize`.
    pub entsize: u64,
}

impl Section {
    /// The bytes of the section in the file; empty for an `SHT_NOBITS` section, which has none.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when `sh_offset` and `sh_size` do not lie inside `d`.
    pub fn data<'d>(&self, d: &'d [u8]) -> Result<&'d [u8], Error> {
        if self.kind == SHT_NOBITS {
            return Ok(&[]);
        }
        let off = usize::try_from(self.offset).map_err(|_| Error::OutOfRange)?;
        let len = usize::try_from(self.size).map_err(|_| Error::OutOfRange)?;
        slice(d, off, len).map_err(|_| Error::OutOfRange)
    }
}

/// The NUL-terminated string at `at` in a string table. Offset 0 means "no name", even in an empty table.
fn string_at(table: &[u8], at: u32) -> Result<&[u8], Error> {
    if at == 0 {
        return Ok(&[]);
    }
    let start = usize::try_from(at).map_err(|_| Error::OutOfRange)?;
    let rest = table.get(start..).ok_or(Error::OutOfRange)?;
    if rest.is_empty() {
        return Err(Error::OutOfRange);
    }
    match rest.iter().take(MAX_NAME + 1).position(|&b| b == 0) {
        Some(n) => Ok(&rest[..n]),
        None if rest.len() > MAX_NAME => Err(Error::Limit),
        None => Err(Error::Malformed),
    }
}

/// The section header table of an ELF file, validated to lie inside the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sections<'a> {
    data: &'a [u8],
    header: ElfHeader,
    table: usize,
    entry_size: usize,
    count: u32,
    names_index: u32,
}

impl<'a> Sections<'a> {
    /// Reads the ELF header and checks that the whole section header table is inside `d`, following the extended
    /// numbering of section 0 (`e_shnum` of 0, `e_shstrndx` of `SHN_XINDEX`).
    ///
    /// # Errors
    ///
    /// [`Error::BadMagic`] or [`Error::Truncated`] from the ELF header; [`Error::Missing`] when the file has no
    /// section headers (`e_shoff` 0, or a count of 0 with nothing in section 0); [`Error::Malformed`] when
    /// `e_shentsize` is smaller than the class's section header; [`Error::Limit`] past [`MAX_SECTIONS`];
    /// [`Error::OutOfRange`] when the table is not inside `d`.
    pub fn parse(d: &'a [u8]) -> Result<Self, Error> {
        let header = ElfHeader::parse(d)?;
        let e = header.endian;
        let (shoff, entsize, shnum, shstrndx, min) = if header.bits == 64 {
            (
                u64_e(d, 40, e)?,
                u16_e(d, 58, e)?,
                u16_e(d, 60, e)?,
                u16_e(d, 62, e)?,
                SHDR64,
            )
        } else {
            (
                u64::from(u32_e(d, 32, e)?),
                u16_e(d, 46, e)?,
                u16_e(d, 48, e)?,
                u16_e(d, 50, e)?,
                SHDR32,
            )
        };
        if shoff == 0 {
            return Err(Error::Missing);
        }
        let entry_size = usize::from(entsize);
        if entry_size < min {
            return Err(Error::Malformed);
        }
        let table = usize::try_from(shoff).map_err(|_| Error::OutOfRange)?;
        let mut all = Self {
            data: d,
            header,
            table,
            entry_size,
            count: 1,
            names_index: u32::from(shstrndx),
        };
        let mut count = u64::from(shnum);
        if shnum == 0 || shstrndx == SHN_XINDEX {
            slice(d, table, entry_size).map_err(|_| Error::OutOfRange)?;
            let zero = all.get(0).ok_or(Error::OutOfRange)?;
            if shnum == 0 {
                count = zero.size;
            }
            if shstrndx == SHN_XINDEX {
                all.names_index = zero.link;
            }
        }
        if count == 0 {
            return Err(Error::Missing);
        }
        if count > MAX_SECTIONS {
            return Err(Error::Limit);
        }
        all.count = u32::try_from(count).map_err(|_| Error::Limit)?;
        let total = entry_size
            .checked_mul(usize::try_from(count).map_err(|_| Error::Limit)?)
            .ok_or(Error::OutOfRange)?;
        slice(d, table, total).map_err(|_| Error::OutOfRange)?;
        Ok(all)
    }

    /// The ELF header fields.
    #[must_use]
    pub const fn header(&self) -> &ElfHeader {
        &self.header
    }

    /// The number of section headers, the reserved index 0 included.
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// The `index`th section header, or `None` past the table.
    #[must_use]
    pub fn get(&self, index: u32) -> Option<Section> {
        if index >= self.count {
            return None;
        }
        let at = usize::try_from(index)
            .ok()?
            .checked_mul(self.entry_size)?
            .checked_add(self.table)?;
        let d = self.data;
        let e = self.header.endian;
        let w = |off: usize| u32_e(d, at + off, e).ok();
        if self.header.bits == 64 {
            let x = |off: usize| u64_e(d, at + off, e).ok();
            Some(Section {
                name_offset: w(0)?,
                kind: w(4)?,
                flags: x(8)?,
                addr: x(16)?,
                offset: x(24)?,
                size: x(32)?,
                link: w(40)?,
                info: w(44)?,
                addralign: x(48)?,
                entsize: x(56)?,
            })
        } else {
            Some(Section {
                name_offset: w(0)?,
                kind: w(4)?,
                flags: u64::from(w(8)?),
                addr: u64::from(w(12)?),
                offset: u64::from(w(16)?),
                size: u64::from(w(20)?),
                link: w(24)?,
                info: w(28)?,
                addralign: u64::from(w(32)?),
                entsize: u64::from(w(36)?),
            })
        }
    }

    /// Every section header in table order.
    pub fn iter(&self) -> impl Iterator<Item = Section> + '_ {
        (0..self.count).filter_map(|i| self.get(i))
    }

    /// The bytes of the section name string table.
    fn names(&self) -> Result<&'a [u8], Error> {
        if self.names_index == u32::from(SHN_UNDEF) {
            return Err(Error::Missing);
        }
        let s = self.get(self.names_index).ok_or(Error::OutOfRange)?;
        if s.kind != SHT_STRTAB {
            return Err(Error::Malformed);
        }
        s.data(self.data)
    }

    /// The name of a section (empty when it has none).
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when the file has no section name table, [`Error::Malformed`] when that table is not a
    /// string table or the name is not terminated, [`Error::OutOfRange`] when the table or the offset is outside,
    /// [`Error::Limit`] for a name longer than [`MAX_NAME`].
    pub fn name(&self, s: &Section) -> Result<&'a [u8], Error> {
        if s.name_offset == 0 {
            return Ok(&[]);
        }
        string_at(self.names()?, s.name_offset)
    }

    /// The first section with this exact name (for example `b"__ksymtab"`), with its index. Costs one bounded
    /// comparison per section.
    #[must_use]
    pub fn find(&self, name: &[u8]) -> Option<(u32, Section)> {
        let table = self.names().ok()?;
        (0..self.count).find_map(|i| {
            let s = self.get(i)?;
            let start = usize::try_from(s.name_offset).ok()?;
            let rest = table.get(start..)?;
            (rest.get(..name.len()) == Some(name) && rest.get(name.len()) == Some(&0))
                .then_some((i, s))
        })
    }

    /// The `SHT_SYMTAB` symbol table (`.symtab`), or `None` for a stripped file.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] when `sh_entsize` is smaller than the class's symbol, the size is not a whole number of
    /// entries or the linked section is not a string table; [`Error::OutOfRange`] when the table, its strings or
    /// its extended indexes are outside the file.
    pub fn symbols(&self) -> Result<Option<SymbolTable<'a>>, Error> {
        let Some((index, s)) = (0..self.count)
            .find_map(|i| self.get(i).filter(|s| s.kind == SHT_SYMTAB).map(|s| (i, s)))
        else {
            return Ok(None);
        };
        let min = if self.header.bits == 64 { SYM64 } else { SYM32 };
        let entry_size = usize::try_from(s.entsize).map_err(|_| Error::Malformed)?;
        if entry_size < min {
            return Err(Error::Malformed);
        }
        let data = s.data(self.data)?;
        if data.len() % entry_size != 0 {
            return Err(Error::Malformed);
        }
        let strings = self.get(s.link).ok_or(Error::OutOfRange)?;
        if strings.kind != SHT_STRTAB {
            return Err(Error::Malformed);
        }
        let shndx = match self
            .iter()
            .find(|x| x.kind == SHT_SYMTAB_SHNDX && x.link == index)
        {
            Some(x) => Some(x.data(self.data)?),
            None => None,
        };
        Ok(Some(SymbolTable {
            data,
            strings: strings.data(self.data)?,
            shndx,
            entry_size,
            first_global: s.info,
            bits: self.header.bits,
            endian: self.header.endian,
        }))
    }
}

/// One symbol table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ElfSymbol {
    /// `st_name`, an offset into the symbol string table.
    pub name_offset: u32,
    /// `st_value`: in an executable, the virtual address.
    pub value: u64,
    /// `st_size`.
    pub size: u64,
    /// `st_info`: binding in the high four bits, type in the low four.
    pub info: u8,
    /// `st_other`.
    pub other: u8,
    /// `st_shndx`; see [`SymbolTable::section_index`] for `SHN_XINDEX`.
    pub shndx: u16,
}

impl ElfSymbol {
    /// The binding (`ELF_ST_BIND`): 0 local, 1 global, 2 weak.
    #[must_use]
    pub const fn binding(&self) -> u8 {
        self.info >> 4
    }

    /// The type (`ELF_ST_TYPE`): 0 none, 1 object, 2 function, 3 section, 4 file.
    #[must_use]
    pub const fn kind(&self) -> u8 {
        self.info & 0xf
    }

    /// The visibility (`ELF_ST_VISIBILITY`): 0 default, 2 hidden.
    #[must_use]
    pub const fn visibility(&self) -> u8 {
        self.other & 3
    }
}

/// A `.symtab` with its string table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymbolTable<'a> {
    data: &'a [u8],
    strings: &'a [u8],
    shndx: Option<&'a [u8]>,
    entry_size: usize,
    first_global: u32,
    bits: u8,
    endian: Endian,
}

impl<'a> SymbolTable<'a> {
    /// The number of entries, the reserved index 0 included.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.data.len() / self.entry_size
    }

    /// True when the table holds no entry at all.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `sh_info`: the index of the first symbol that is not local.
    #[must_use]
    pub const fn first_global(&self) -> u32 {
        self.first_global
    }

    /// The `index`th symbol, or `None` past the table.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<ElfSymbol> {
        if index >= self.len() {
            return None;
        }
        let d = self.data.get(index * self.entry_size..)?;
        let e = self.endian;
        if self.bits == 64 {
            Some(ElfSymbol {
                name_offset: u32_e(d, 0, e).ok()?,
                info: u8_at(d, 4).ok()?,
                other: u8_at(d, 5).ok()?,
                shndx: u16_e(d, 6, e).ok()?,
                value: u64_e(d, 8, e).ok()?,
                size: u64_e(d, 16, e).ok()?,
            })
        } else {
            Some(ElfSymbol {
                name_offset: u32_e(d, 0, e).ok()?,
                value: u64::from(u32_e(d, 4, e).ok()?),
                size: u64::from(u32_e(d, 8, e).ok()?),
                info: u8_at(d, 12).ok()?,
                other: u8_at(d, 13).ok()?,
                shndx: u16_e(d, 14, e).ok()?,
            })
        }
    }

    /// Every symbol in table order.
    pub fn iter(&self) -> impl Iterator<Item = ElfSymbol> + '_ {
        (0..self.len()).filter_map(|i| self.get(i))
    }

    /// The name of a symbol (empty when it has none).
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] for an offset outside the string table, [`Error::Malformed`] when the name is not
    /// terminated, [`Error::Limit`] for a name longer than [`MAX_NAME`].
    pub fn name(&self, s: &ElfSymbol) -> Result<&'a [u8], Error> {
        string_at(self.strings, s.name_offset)
    }

    /// The name of a symbol when its terminator is within `cap` bytes: for a caller that compares every name of a
    /// table against short ones, so that a long name costs `cap` and not [`MAX_NAME`].
    pub(crate) fn name_up_to(&self, s: &ElfSymbol, cap: usize) -> Option<&'a [u8]> {
        let start = usize::try_from(s.name_offset).ok()?;
        let rest = self.strings.get(start..)?;
        let window = rest.get(..cap).unwrap_or(rest);
        window
            .iter()
            .position(|&b| b == 0)
            .and_then(|n| window.get(..n))
    }

    /// The section a symbol is defined in: `st_shndx`, or, when that is `SHN_XINDEX`, the matching word of the
    /// `SHT_SYMTAB_SHNDX` section. The reserved values (`SHN_ABS` and the like) are returned as they are.
    /// `None` when the index is past the table or the extended word is absent.
    #[must_use]
    pub fn section_index(&self, index: usize) -> Option<u32> {
        let s = self.get(index)?;
        if s.shndx != SHN_XINDEX {
            return Some(u32::from(s.shndx));
        }
        u32_e(self.shndx?, index.checked_mul(4)?, self.endian).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_up_to_stops_at_the_cap() {
        let table = SymbolTable {
            data: &[],
            entry_size: 24,
            strings: b"abcdefgh\0",
            shndx: None,
            first_global: 0,
            bits: 64,
            endian: Endian::Little,
        };
        let symbol = ElfSymbol {
            name_offset: 0,
            info: 0,
            other: 0,
            shndx: 0,
            value: 0,
            size: 0,
        };
        assert_eq!(table.name_up_to(&symbol, 9), Some(&b"abcdefgh"[..]));
        assert_eq!(table.name_up_to(&symbol, 8), None);
    }
}
