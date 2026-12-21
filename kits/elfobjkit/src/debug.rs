//! Section bytes by name, for `dwarfkit` (E16, E14). Any section is handed out as plain bytes with its byte order and its
//! `SHF_COMPRESSED` bit visible: `.debug_*` and `.zdebug_*` get no special treatment, and nothing is decoded or
//! decompressed here.

use crate::elf::Elf;
use crate::error::Error;
use crate::ident::Data;
use crate::shdr::{SHF_COMPRESSED, SectionHeader, SectionHeaders};

/// One section header with its index and name (the name lookup may fail on its own).
#[derive(Debug, Clone)]
pub struct SectionEntry<'a> {
    /// The section header index.
    pub index: u64,
    /// The header.
    pub header: SectionHeader,
    /// The name, as [`Elf::section_name`] reads it.
    pub name: Result<Option<&'a [u8]>, Error>,
}

/// The sections in table order with their names, read lazily; no allocation.
#[derive(Debug, Clone)]
pub struct SectionEntries<'e, 'a> {
    elf: &'e Elf<'a>,
    headers: SectionHeaders<'a>,
    next: u64,
}

impl<'a> Iterator for SectionEntries<'_, 'a> {
    type Item = SectionEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let index = self.next;
        let header = self.headers.get(index)?;
        self.next += 1;
        Some(SectionEntry {
            index,
            header,
            name: self.elf.section_name(&header),
        })
    }
}

/// A section found by name: its bytes exactly as the file holds them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamedSection<'a> {
    /// The section header index.
    pub index: u64,
    /// The header.
    pub header: SectionHeader,
    /// The name that matched.
    pub name: &'a [u8],
    /// The section's file bytes (empty for `SHT_NOBITS`); when [`NamedSection::compressed`] is set they begin with a
    /// compression header and are not the uncompressed data.
    pub bytes: &'a [u8],
    /// The file's byte order, which the section's contents are in.
    pub byte_order: Data,
    /// Whether `SHF_COMPRESSED` is set (E14).
    pub compressed: bool,
}

impl<'a> Elf<'a> {
    /// Every section with its name, in table order.
    ///
    /// # Errors
    ///
    /// The error from locating the section header table.
    pub fn section_entries(&self) -> Result<SectionEntries<'_, 'a>, Error> {
        Ok(SectionEntries {
            elf: self,
            headers: self.section_headers()?,
            next: 0,
        })
    }

    /// The first section whose name is exactly `name` (for example `.debug_info` or `.zdebug_info`; E16), with its bytes.
    /// `Ok(None)` when no section has the name and every name could be read. The empty name matches nothing (index 0 and
    /// every unnamed section have it).
    ///
    /// # Errors
    ///
    /// The error from locating the section header table; the section's own [`Error::OutOfBounds`]; and, when nothing
    /// matched, the first error met reading a section's name, because the section asked for may be the one whose name
    /// could not be read.
    pub fn section_by_name(&self, name: &[u8]) -> Result<Option<NamedSection<'a>>, Error> {
        if name.is_empty() {
            return Ok(None);
        }
        let mut first_error = None;
        for entry in self.section_entries()? {
            match entry.name {
                Ok(Some(n)) if n == name => {
                    return Ok(Some(NamedSection {
                        index: entry.index,
                        header: entry.header,
                        name: n,
                        bytes: self.section_bytes(&entry.header)?,
                        byte_order: self.header.ident.data,
                        compressed: entry.header.flags & SHF_COMPRESSED != 0,
                    }));
                }
                Ok(_) => {}
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        first_error.map_or(Ok(None), Err)
    }
}
