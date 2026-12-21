//! String tables (E17): a string is the bytes from an index to the first NUL, inside the table.

use crate::elf::Elf;
use crate::error::{Error, Violation};
use crate::limits::MAX_NAME_LEN;
use crate::shdr::{SHT_STRTAB, SectionHeader};
use core::ffi::CStr;

/// The string at `index` of the string table `table`, without its NUL (E17). Index 0 is the empty string even in an empty
/// table; an index at or past the table size, or a string with no NUL before the table's end, is an error.
///
/// At most [`MAX_NAME_LEN`] + 1 bytes are searched, so a string that long with more table after it is
/// [`Error::NameTooLong`] whether or not a NUL follows. For many lookups in one table use [`StringTable`].
///
/// # Errors
///
/// [`Error::BadStringIndex`], [`Error::Unterminated`] or [`Error::NameTooLong`].
pub fn string_at(table: &[u8], index: u64) -> Result<&[u8], Error> {
    lookup(table, table.len(), index, MAX_NAME_LEN)
}

/// The length of the part of `table` up to and including its last NUL: a string starting at or after it has no
/// terminator. Constant time for a table that ends in NUL.
pub(crate) const fn terminated_len(table: &[u8]) -> usize {
    let mut end = table.len();
    while end > 0 && table[end - 1] != 0 {
        end -= 1;
    }
    end
}

/// [`string_at`] with the caller's cap. `end` is [`terminated_len`] of `table`, which makes an unterminated string fail
/// in constant time, or `table.len()` when it has not been computed.
pub(crate) fn lookup(table: &[u8], end: usize, index: u64, cap: u64) -> Result<&[u8], Error> {
    if index == 0 {
        return Ok(&[]);
    }
    let size = table.len() as u64;
    let start = usize::try_from(index)
        .ok()
        .filter(|&s| s < table.len())
        .ok_or(Error::BadStringIndex { index, size })?;
    let unterminated = Error::Unterminated { what: "string" };
    let tail = table
        .get(start..end)
        .filter(|t| !t.is_empty())
        .ok_or(unterminated.clone())?;
    // The longest name and its NUL.
    let window = usize::try_from(cap.saturating_add(1)).map_or(tail.len(), |w| w.min(tail.len()));
    match CStr::from_bytes_until_nul(&tail[..window]) {
        Ok(s) => Ok(s.to_bytes()),
        Err(_) if window < tail.len() => Err(Error::NameTooLong { index, cap }),
        Err(_) => Err(unterminated),
    }
}

/// A string-table section's bytes (E17) with the lookups of this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringTable<'a> {
    bytes: &'a [u8],
    end: usize,
    max_name_len: u64,
}

impl<'a> StringTable<'a> {
    /// Wraps the bytes of a string table, with the default name cap ([`MAX_NAME_LEN`]). Nothing is checked here (see
    /// [`StringTable::violations`]); the last NUL is found once, from the end, so that lookups past it cost nothing.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            end: terminated_len(bytes),
            max_name_len: MAX_NAME_LEN,
        }
    }

    /// The table's bytes.
    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The string at `index` (see [`string_at`]); the cap is the one of the reader that handed the table out.
    ///
    /// # Errors
    ///
    /// [`Error::BadStringIndex`], [`Error::Unterminated`] or [`Error::NameTooLong`].
    pub fn get(&self, index: u64) -> Result<&'a [u8], Error> {
        lookup(self.bytes, self.end, index, self.max_name_len)
    }

    /// The rules of E17 the bytes do not follow: the first and the last byte are NUL. An empty table is allowed and
    /// breaks neither. `section` is the section index reported.
    #[must_use]
    pub fn violations(&self, section: u64) -> Vec<Violation> {
        let mut v = Vec::new();
        end_rules(self.bytes, section, &mut v);
        v
    }
}

/// The E17 rules on the first and last byte.
fn end_rules(table: &[u8], section: u64, v: &mut Vec<Violation>) {
    if let (Some(&first), Some(&last)) = (table.first(), table.last()) {
        if first != 0 {
            v.push(Violation::StringTableFirstByte { section });
        }
        if last != 0 {
            v.push(Violation::StringTableLastByte { section });
        }
    }
}

impl<'a> Elf<'a> {
    /// The string table in `sh`, which must be of type `SHT_STRTAB` (E10, E17).
    ///
    /// # Errors
    ///
    /// [`Error::NotStringTable`] for any other type, and [`Error::OutOfBounds`] for the section bytes.
    pub fn string_table(&self, sh: &SectionHeader) -> Result<StringTable<'a>, Error> {
        if sh.sh_type != SHT_STRTAB {
            return Err(Error::NotStringTable {
                sh_type: sh.sh_type,
            });
        }
        self.string_table_any_type(sh)
    }

    /// The bytes of `sh` as a string table whatever its type: the caller's explicit request to look strings up in a
    /// section that is not `SHT_STRTAB`.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfBounds`] for the section bytes.
    pub fn string_table_any_type(&self, sh: &SectionHeader) -> Result<StringTable<'a>, Error> {
        self.section_bytes(sh).map(|b| self.name_table(b))
    }

    /// A [`StringTable`] carrying this reader's name cap.
    fn name_table(&self, bytes: &'a [u8]) -> StringTable<'a> {
        StringTable {
            max_name_len: self.limits.max_name_len,
            ..StringTable::new(bytes)
        }
    }

    /// The string table in section `index`, as [`Elf::string_table`].
    ///
    /// # Errors
    ///
    /// The errors of [`Elf::section_headers`], [`Error::IndexOutOfRange`], and those of [`Elf::string_table`].
    pub fn string_table_at(&self, index: u64) -> Result<StringTable<'a>, Error> {
        self.string_table_bytes(index).map(|b| self.name_table(b))
    }

    /// The bytes behind [`Elf::string_table_at`], without the search for the last NUL.
    pub(crate) fn string_table_bytes(&self, index: u64) -> Result<&'a [u8], Error> {
        let shs = self.section_headers()?;
        let sh = shs.get(index).ok_or(Error::IndexOutOfRange {
            what: "string table",
            index,
            count: shs.len(),
        })?;
        if sh.sh_type != SHT_STRTAB {
            return Err(Error::NotStringTable {
                sh_type: sh.sh_type,
            });
        }
        self.section_bytes(&sh)
    }

    /// The E17 violations of every `SHT_STRTAB` section whose bytes can be read.
    #[must_use]
    pub fn string_table_violations(&self) -> Vec<Violation> {
        let mut v = Vec::new();
        if let Ok(shs) = self.section_headers() {
            for (i, sh) in (0u64..).zip(shs.iter()) {
                // Not through `StringTable`: many headers may cover the same bytes, and nothing here may scan them.
                if sh.sh_type == SHT_STRTAB {
                    if let Ok(b) = self.section_bytes(&sh) {
                        end_rules(b, i, &mut v);
                    }
                }
            }
        }
        v
    }
}
