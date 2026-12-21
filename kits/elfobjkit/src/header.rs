//! The ELF header of both classes and both byte orders (E2 to E6), and the location of the program and section header
//! tables. Offsets and sizes are the derived ones of `docs/sources.md` E2.

use crate::error::{Error, Violation};
use crate::ident::{Class, Ident};
use crate::limits::Limits;
use crate::rd::{Rd, check_table};

const EHDR32: u16 = 52;
const EHDR64: u16 = 64;
pub(crate) const PHDR32: u16 = 32;
pub(crate) const PHDR64: u16 = 56;
pub(crate) const SHDR32: u16 = 40;
pub(crate) const SHDR64: u16 = 64;
/// `SHN_LORESERVE`: a section count or name index at or above this is carried by the escapes of E6.
const SHN_LORESERVE: u64 = 0xff00;
/// `SHN_XINDEX`: the `e_shstrndx` escape.
const SHN_XINDEX: u16 = 0xffff;

/// Which range an `e_type` value falls in (E3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeClass {
    /// 0 to 4, named by the gABI.
    Standard,
    /// 0xfe00 to 0xfeff.
    OsSpecific,
    /// 0xff00 to 0xffff.
    ProcessorSpecific,
    /// Everything else (5 to 0xfdff): reserved.
    Reserved,
}

/// A located header table: where it is and how many entries it holds, already checked against the buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    /// File offset of entry 0.
    pub offset: u64,
    /// Bytes between the starts of two entries (at least the structure size).
    pub entsize: u16,
    /// Number of entries.
    pub count: u64,
    /// The count came from the escape in section header 0 (E6).
    pub escaped: bool,
    /// Rules this table's header fields do not follow.
    pub violations: Vec<Violation>,
}

/// A parsed ELF header. Every field is kept raw; widths are those of the class, widened to the largest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// The identification.
    pub ident: Ident,
    /// `e_type`.
    pub e_type: u16,
    /// `e_machine`.
    pub machine: u16,
    /// `e_version`.
    pub version: u32,
    /// `e_entry`.
    pub entry: u64,
    /// `e_phoff`.
    pub phoff: u64,
    /// `e_shoff`.
    pub shoff: u64,
    /// `e_flags`.
    pub flags: u32,
    /// `e_ehsize`.
    pub ehsize: u16,
    /// `e_phentsize`.
    pub phentsize: u16,
    /// `e_phnum`.
    pub phnum: u16,
    /// `e_shentsize`.
    pub shentsize: u16,
    /// `e_shnum`.
    pub shnum: u16,
    /// `e_shstrndx`.
    pub shstrndx: u16,
}

impl Header {
    /// Reads the ELF header at the start of `bytes`.
    ///
    /// # Errors
    ///
    /// Any error of [`Ident::parse`], and [`Error::Truncated`] when the buffer is shorter than the header of the class.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let ident = Ident::parse(bytes)?;
        let size = match ident.class {
            Class::Elf32 => EHDR32,
            Class::Elf64 => EHDR64,
        };
        let Some(hdr) = bytes.get(..usize::from(size)) else {
            return Err(Error::Truncated {
                need: u64::from(size),
                have: bytes.len() as u64,
            });
        };
        let r = Rd {
            b: hdr,
            data: ident.data,
        };
        let (entry, phoff, shoff, tail) = match ident.class {
            Class::Elf32 => (
                u64::from(r.u32(24)?),
                u64::from(r.u32(28)?),
                u64::from(r.u32(32)?),
                36,
            ),
            Class::Elf64 => (r.u64(24)?, r.u64(32)?, r.u64(40)?, 48),
        };
        Ok(Self {
            ident,
            e_type: r.u16(16)?,
            machine: r.u16(18)?,
            version: r.u32(20)?,
            entry,
            phoff,
            shoff,
            flags: r.u32(tail)?,
            ehsize: r.u16(tail + 4)?,
            phentsize: r.u16(tail + 6)?,
            phnum: r.u16(tail + 8)?,
            shentsize: r.u16(tail + 10)?,
            shnum: r.u16(tail + 12)?,
            shstrndx: r.u16(tail + 14)?,
        })
    }

    /// The size of the ELF header for this class (52 or 64, derived: E2).
    #[must_use]
    pub const fn header_size(&self) -> u16 {
        match self.ident.class {
            Class::Elf32 => EHDR32,
            Class::Elf64 => EHDR64,
        }
    }

    /// The rules of E2 and E7 the header fields do not follow.
    #[must_use]
    pub fn violations(&self) -> Vec<Violation> {
        let mut v = self.ident.violations();
        if self.ehsize != self.header_size() {
            v.push(Violation::EhSize {
                got: self.ehsize,
                expected: self.header_size(),
            });
        }
        v
    }

    /// The name of `e_type` for 0 to 4 (E3).
    #[must_use]
    pub const fn type_name(&self) -> Option<&'static str> {
        match self.e_type {
            0 => Some("NONE"),
            1 => Some("REL"),
            2 => Some("EXEC"),
            3 => Some("DYN"),
            4 => Some("CORE"),
            _ => None,
        }
    }

    /// The range `e_type` falls in (E3).
    #[must_use]
    pub const fn type_class(&self) -> TypeClass {
        match self.e_type {
            0..=4 => TypeClass::Standard,
            0xfe00..=0xfeff => TypeClass::OsSpecific,
            0xff00..=0xffff => TypeClass::ProcessorSpecific,
            _ => TypeClass::Reserved,
        }
    }

    /// The name of `e_machine` for the subset of E4 and X1 to X3 this crate names; other values are kept raw.
    #[must_use]
    pub const fn machine_name(&self) -> Option<&'static str> {
        machine_name(self.machine)
    }

    /// Where the program header table is, or `None` when the file has none (`e_phoff` or `e_phnum` is 0; E5).
    ///
    /// # Errors
    ///
    /// [`Error::TooMany`] above `limits.max_program_headers`, [`Error::EntrySize`] when `e_phentsize` is smaller than
    /// a program header of the class, [`Error::OutOfBounds`] when the last structure of the table ends past `bytes`
    /// (the padding that a larger `e_phentsize` puts after it need not be there).
    pub fn program_table(&self, bytes: &[u8], limits: &Limits) -> Result<Option<Table>, Error> {
        if self.phoff == 0 || self.phnum == 0 {
            return Ok(None);
        }
        let count = u64::from(self.phnum);
        if count > limits.max_program_headers {
            return Err(Error::TooMany {
                what: "program headers",
                count,
                cap: limits.max_program_headers,
            });
        }
        let need = match self.ident.class {
            Class::Elf32 => PHDR32,
            Class::Elf64 => PHDR64,
        };
        if self.phentsize < need {
            return Err(Error::EntrySize {
                what: "program header",
                got: u64::from(self.phentsize),
                need: u64::from(need),
            });
        }
        check_entries(
            "program header table",
            self.phoff,
            (self.phentsize, need),
            count,
            bytes.len(),
        )?;
        Ok(Some(Table {
            offset: self.phoff,
            entsize: self.phentsize,
            count,
            escaped: false,
            violations: Vec::new(),
        }))
    }

    /// Section header 0's `sh_size` and `sh_link` (the escapes of E6), read from the buffer.
    fn shdr0(&self, bytes: &[u8]) -> Result<(u64, u32), Error> {
        let need = match self.ident.class {
            Class::Elf32 => SHDR32,
            Class::Elf64 => SHDR64,
        };
        if self.shentsize < need {
            return Err(Error::EntrySize {
                what: "section header",
                got: u64::from(self.shentsize),
                need: u64::from(need),
            });
        }
        check_table(
            "section header 0",
            self.shoff,
            u64::from(need),
            1,
            bytes.len(),
        )?;
        // The check above proves shoff + need <= bytes.len(), so both conversions and the slice are in range.
        let start = usize::try_from(self.shoff).map_err(|_| Error::OutOfBounds {
            what: "section header 0",
            offset: self.shoff,
            len: u64::from(need),
            file_len: bytes.len() as u64,
        })?;
        let entry = bytes
            .get(start..start + usize::from(need))
            .ok_or(Error::Truncated {
                need: self.shoff.saturating_add(u64::from(need)),
                have: bytes.len() as u64,
            })?;
        let r = Rd {
            b: entry,
            data: self.ident.data,
        };
        match self.ident.class {
            Class::Elf32 => Ok((u64::from(r.u32(20)?), r.u32(24)?)),
            Class::Elf64 => Ok((r.u64(32)?, r.u32(40)?)),
        }
    }

    /// Where the section header table is, or `None` when the file has none (`e_shoff` is 0, or the count is 0; E5, E6).
    /// A count of 0 with a non-zero `e_shoff` is the escape: the count is `sh_size` of section header 0.
    ///
    /// # Errors
    ///
    /// [`Error::TooMany`] above `limits.max_sections`, [`Error::EntrySize`] when `e_shentsize` is smaller than a
    /// section header of the class, [`Error::OutOfBounds`] when the last structure of the table (or header 0, for the
    /// escape) ends past `bytes`; the padding that a larger `e_shentsize` puts after it need not be there.
    pub fn section_table(&self, bytes: &[u8], limits: &Limits) -> Result<Option<Table>, Error> {
        if self.shoff == 0 {
            return Ok(None);
        }
        let (count, escaped) = if self.shnum == 0 {
            (self.shdr0(bytes)?.0, true)
        } else {
            (u64::from(self.shnum), false)
        };
        if count == 0 {
            return Ok(None);
        }
        if count > limits.max_sections {
            return Err(Error::TooMany {
                what: "sections",
                count,
                cap: limits.max_sections,
            });
        }
        let need = match self.ident.class {
            Class::Elf32 => SHDR32,
            Class::Elf64 => SHDR64,
        };
        if self.shentsize < need {
            return Err(Error::EntrySize {
                what: "section header",
                got: u64::from(self.shentsize),
                need: u64::from(need),
            });
        }
        check_entries(
            "section header table",
            self.shoff,
            (self.shentsize, need),
            count,
            bytes.len(),
        )?;
        let mut violations = Vec::new();
        if escaped && count < SHN_LORESERVE {
            violations.push(Violation::SmallEscapedSectionCount(count));
        }
        Ok(Some(Table {
            offset: self.shoff,
            entsize: self.shentsize,
            count,
            escaped,
            violations,
        }))
    }

    /// The index of the section-name string table, or `None` when the file has no names (`SHN_UNDEF`, or no section
    /// header table). `e_shstrndx` 0xffff means the index is `sh_link` of section header 0 (E6).
    ///
    /// # Errors
    ///
    /// The errors of [`Header::section_table`], and [`Error::IndexOutOfRange`] when the index is not below the section
    /// count (checked here, when names are asked for, not when the header is parsed).
    pub fn section_names_index(&self, bytes: &[u8], limits: &Limits) -> Result<Option<u32>, Error> {
        let index = if self.shstrndx == SHN_XINDEX {
            if self.shoff == 0 {
                return Ok(None);
            }
            self.shdr0(bytes)?.1
        } else {
            u32::from(self.shstrndx)
        };
        if index == 0 {
            return Ok(None);
        }
        let count = self.section_table(bytes, limits)?.map_or(0, |t| t.count);
        if u64::from(index) >= count {
            return Err(Error::IndexOutOfRange {
                what: "section name table",
                index: u64::from(index),
                count,
            });
        }
        Ok(Some(index))
    }
}

/// Checks that `count` (at least 1) entries `entsize` apart, the last one `need` bytes long, lie inside the buffer.
fn check_entries(
    what: &'static str,
    offset: u64,
    (entsize, need): (u16, u16),
    count: u64,
    file_len: usize,
) -> Result<(), Error> {
    let len = u64::from(entsize)
        .checked_mul(count.saturating_sub(1))
        .and_then(|l| l.checked_add(u64::from(need)))
        .unwrap_or(u64::MAX);
    check_table(what, offset, len, 1, file_len)
}

/// The name of an `e_machine` value for the subset this crate names (E4, X1 to X3); other values are kept raw.
#[must_use]
pub const fn machine_name(machine: u16) -> Option<&'static str> {
    Some(match machine {
        0 => "NONE",
        3 => "386",
        8 => "MIPS",
        20 => "PPC",
        21 => "PPC64",
        40 => "ARM",
        62 => "X86_64",
        183 => "AARCH64",
        243 => "RISCV",
        _ => return None,
    })
}
