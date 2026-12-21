//! Relocation entries (E21): listed, never applied. Relocation type numbers are processor-specific (E21) and are never
//! named here; the type is returned as the raw number.

use crate::elf::Elf;
use crate::error::{Error, Violation};
use crate::ident::{Class, Data};
use crate::rd::Rd;
use crate::shdr::{SHT_REL, SHT_RELA, SectionHeader};

/// One relocation entry, widened to the largest class (E21).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relocation {
    /// `r_offset`: a section offset in a relocatable file, a virtual address in an executable or shared object (E21).
    pub offset: u64,
    /// `r_info`, whole.
    pub info: u64,
    /// The symbol table index: `r_info >> 8` in ELF32, `r_info >> 32` in ELF64. 0 is `STN_UNDEF` (E21).
    pub symbol: u32,
    /// The relocation type: `r_info & 0xff` in ELF32, `r_info & 0xffffffff` in ELF64. Processor-specific, so only a
    /// number (E21).
    pub r_type: u32,
    /// `r_addend` for `SHT_RELA` entries (signed, E2, E21); `None` for `SHT_REL`, whose addend is implicit.
    pub addend: Option<i64>,
}

/// The structure size of E2 (derived): `Rel` 8 or 16, `Rela` 12 or 24.
const fn entry_size(class: Class, rela: bool) -> usize {
    match (class, rela) {
        (Class::Elf32, false) => 8,
        (Class::Elf32, true) => 12,
        (Class::Elf64, false) => 16,
        (Class::Elf64, true) => 24,
    }
}

/// The entries of one `SHT_REL` or `SHT_RELA` section, read lazily one at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relocations<'a> {
    bytes: &'a [u8],
    class: Class,
    data: Data,
    rela: bool,
    /// The section index `sh_link` names (the symbol table), through [`Elf::linked_section`] (E13).
    pub symbol_table: Option<u32>,
    /// The section index `sh_info` names (the section the entries apply to), through [`Elf::info_section`] (E13).
    pub target: Option<u32>,
}

impl Relocations<'_> {
    /// The size of one entry in this file's class: 8 or 12 (ELF32), 16 or 24 (ELF64), derived in E2.
    #[must_use]
    pub const fn entry_size(&self) -> usize {
        entry_size(self.class, self.rela)
    }

    /// Whether the entries carry an explicit addend (`SHT_RELA`).
    #[must_use]
    pub const fn has_addend(&self) -> bool {
        self.rela
    }

    /// Number of whole entries; bytes after the last whole entry are not listed (and are reported by
    /// [`Elf::relocation_violations`]).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.bytes.len() / self.entry_size()
    }

    /// Whether there is no whole entry.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Entry `index`, or `None` past the end.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<Relocation> {
        let size = self.entry_size();
        let start = index.checked_mul(size)?;
        let entry = self.bytes.get(start..start.checked_add(size)?)?;
        let rd = Rd {
            b: entry,
            data: self.data,
        };
        match self.class {
            Class::Elf32 => {
                let info = rd.u32(4).ok()?;
                let addend = if self.rela {
                    Some(i64::from(i32::from_ne_bytes(rd.u32(8).ok()?.to_ne_bytes())))
                } else {
                    None
                };
                Some(Relocation {
                    offset: u64::from(rd.u32(0).ok()?),
                    info: u64::from(info),
                    symbol: info >> 8,
                    r_type: info & 0xff,
                    addend,
                })
            }
            Class::Elf64 => {
                let info = rd.u64(8).ok()?;
                let [s0, s1, s2, s3, t0, t1, t2, t3] = info.to_be_bytes();
                let addend = if self.rela {
                    Some(i64::from_ne_bytes(rd.u64(16).ok()?.to_ne_bytes()))
                } else {
                    None
                };
                Some(Relocation {
                    offset: rd.u64(0).ok()?,
                    info,
                    symbol: u32::from_be_bytes([s0, s1, s2, s3]),
                    r_type: u32::from_be_bytes([t0, t1, t2, t3]),
                    addend,
                })
            }
        }
    }

    /// All entries in order.
    pub fn iter(&self) -> impl Iterator<Item = Relocation> + '_ {
        (0..self.len()).map_while(|i| self.get(i))
    }
}

impl<'a> Elf<'a> {
    /// The relocation entries of a `SHT_REL` or `SHT_RELA` section; `None` for other sections (E21). The entry size is
    /// the structure's (E2), not `sh_entsize`; a mismatch is a reported violation.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfBounds`] when the section's bytes leave the buffer.
    pub fn relocations(&self, sh: &SectionHeader) -> Result<Option<Relocations<'a>>, Error> {
        let rela = match sh.sh_type {
            SHT_REL => false,
            SHT_RELA => true,
            _ => return Ok(None),
        };
        Ok(Some(Relocations {
            bytes: self.section_bytes(sh)?,
            class: self.header.ident.class,
            data: self.header.ident.data,
            rela,
            symbol_table: self.linked_section(sh),
            target: self.info_section(sh),
        }))
    }

    /// Every relocation section whose `sh_entsize` differs from the structure size or whose size is not a multiple of
    /// it (E2, E21). [`Elf::violations`] includes these.
    #[must_use]
    pub fn relocation_violations(&self) -> Vec<Violation> {
        let mut v = Vec::new();
        let Ok(shs) = self.section_headers() else {
            return v;
        };
        for (section, sh) in (0u64..).zip(shs.iter()) {
            if sh.sh_type != SHT_REL && sh.sh_type != SHT_RELA {
                continue;
            }
            let expected = entry_size(self.header.ident.class, sh.sh_type == SHT_RELA) as u64;
            if sh.entsize != expected {
                v.push(Violation::RelocationEntrySize {
                    section,
                    got: sh.entsize,
                    expected,
                });
            }
            if sh.size % expected != 0 {
                v.push(Violation::RelocationSizeNotMultiple {
                    section,
                    size: sh.size,
                    expected,
                });
            }
        }
        v
    }
}
