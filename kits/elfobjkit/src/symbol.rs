//! Symbol tables (E18 to E20): `SHT_SYMTAB`, `SHT_DYNSYM` and the extended section-index table. Entries are read lazily,
//! one at a time; the count is derived from the section size and never stored or used to size an allocation.

use crate::elf::Elf;
use crate::error::{Error, Violation};
use crate::ident::{Class, Data};
use crate::rd::Rd;
use crate::shdr::{SHT_DYNSYM, SHT_SYMTAB, SHT_SYMTAB_SHNDX, SectionHeader, SectionHeaders};
use crate::strtab::{lookup, terminated_len};
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// `STB_LOCAL`.
pub const STB_LOCAL: u8 = 0;
/// `STB_GLOBAL`.
pub const STB_GLOBAL: u8 = 1;
/// `STB_WEAK`.
pub const STB_WEAK: u8 = 2;
/// `STT_NOTYPE`.
pub const STT_NOTYPE: u8 = 0;
/// `STT_OBJECT`.
pub const STT_OBJECT: u8 = 1;
/// `STT_FUNC`.
pub const STT_FUNC: u8 = 2;
/// `STT_SECTION`.
pub const STT_SECTION: u8 = 3;
/// `STT_FILE`.
pub const STT_FILE: u8 = 4;
/// `STT_COMMON`.
pub const STT_COMMON: u8 = 5;
/// `STT_TLS`.
pub const STT_TLS: u8 = 6;
/// `SHN_UNDEF`.
pub const SHN_UNDEF: u16 = 0;
/// `SHN_ABS`.
pub const SHN_ABS: u16 = 0xfff1;
/// `SHN_COMMON`.
pub const SHN_COMMON: u16 = 0xfff2;
/// `SHN_XINDEX`: the real index is in the `SHT_SYMTAB_SHNDX` section.
pub const SHN_XINDEX: u16 = 0xffff;

/// Structure sizes, derived from E1 and the field order of E2.
const SYM32: usize = 16;
const SYM64: usize = 24;

/// Which range a binding or a type (4 bits each) falls in (E18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolClass {
    /// Named by the gABI: bindings 0 to 2, types 0 to 6.
    Standard,
    /// 10 to 12.
    OsSpecific,
    /// 13 to 15.
    ProcessorSpecific,
    /// Everything else (bindings 3 to 9, types 7 to 9). `STT_GNU_IFUNC` is not named by the gABI and is not
    /// classified here beyond the range its number falls in.
    Reserved,
}

const fn class_of(v: u8) -> SymbolClass {
    match v {
        10..=12 => SymbolClass::OsSpecific,
        13..=15 => SymbolClass::ProcessorSpecific,
        _ => SymbolClass::Reserved,
    }
}

/// What a raw `st_shndx` means (E9, E18, E19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShndxKind {
    /// `SHN_UNDEF`.
    Undef,
    /// `SHN_ABS`.
    Abs,
    /// `SHN_COMMON`.
    Common,
    /// `SHN_XINDEX`: the index is in the extended section-index table.
    XIndex,
    /// A section header index (below `SHN_LORESERVE`, or the resolved escape).
    Index(u32),
    /// 0xff00 to 0xff1f.
    ProcessorSpecific(u16),
    /// 0xff20 to 0xff3f.
    OsSpecific(u16),
    /// The other reserved values.
    Reserved(u16),
}

impl ShndxKind {
    /// Classifies a raw `st_shndx`.
    #[must_use]
    pub const fn of(raw: u16) -> Self {
        match raw {
            SHN_UNDEF => Self::Undef,
            SHN_ABS => Self::Abs,
            SHN_COMMON => Self::Common,
            SHN_XINDEX => Self::XIndex,
            0xff00..=0xff1f => Self::ProcessorSpecific(raw),
            0xff20..=0xff3f => Self::OsSpecific(raw),
            0xff40..=0xfff0 | 0xfff3..=0xfffe => Self::Reserved(raw),
            _ => Self::Index(raw as u32),
        }
    }
}

/// One symbol, widened to the largest class. Every field is kept raw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Symbol {
    /// `st_name`: index into the linked string table; 0 is no name.
    pub name: u32,
    /// `st_value`.
    pub value: u64,
    /// `st_size`.
    pub size: u64,
    /// `st_info`: binding in the high 4 bits, type in the low 4.
    pub info: u8,
    /// `st_other`: visibility in the low 2 bits.
    pub other: u8,
    /// `st_shndx`, raw (may be the escape).
    pub shndx: u16,
}

impl Symbol {
    fn read(entry: &[u8], class: Class, data: Data) -> Result<Self, Error> {
        let r = Rd { b: entry, data };
        Ok(match class {
            Class::Elf32 => Self {
                name: r.u32(0)?,
                value: u64::from(r.u32(4)?),
                size: u64::from(r.u32(8)?),
                info: entry.get(12).copied().ok_or_else(|| trunc(entry))?,
                other: entry.get(13).copied().ok_or_else(|| trunc(entry))?,
                shndx: r.u16(14)?,
            },
            Class::Elf64 => Self {
                name: r.u32(0)?,
                info: entry.get(4).copied().ok_or_else(|| trunc(entry))?,
                other: entry.get(5).copied().ok_or_else(|| trunc(entry))?,
                shndx: r.u16(6)?,
                value: r.u64(8)?,
                size: r.u64(16)?,
            },
        })
    }

    /// The binding: the high 4 bits of `st_info` (E18).
    #[must_use]
    pub const fn bind(&self) -> u8 {
        self.info >> 4
    }

    /// The type: the low 4 bits of `st_info` (E18).
    #[must_use]
    pub const fn sym_type(&self) -> u8 {
        self.info & 0xf
    }

    /// The visibility: the low 2 bits of `st_other` (E18); the other bits are kept in [`Symbol::other`].
    #[must_use]
    pub const fn visibility(&self) -> u8 {
        self.other & 0x3
    }

    /// The gABI name of the binding for 0 to 2.
    #[must_use]
    pub const fn bind_name(&self) -> Option<&'static str> {
        match self.bind() {
            STB_LOCAL => Some("LOCAL"),
            STB_GLOBAL => Some("GLOBAL"),
            STB_WEAK => Some("WEAK"),
            _ => None,
        }
    }

    /// The range of the binding.
    #[must_use]
    pub const fn bind_class(&self) -> SymbolClass {
        match self.bind() {
            STB_LOCAL..=STB_WEAK => SymbolClass::Standard,
            b => class_of(b),
        }
    }

    /// The gABI name of the type for 0 to 6. Nothing else is named: not `STT_GNU_IFUNC`, whose number the corpus does
    /// not hold (X5).
    #[must_use]
    pub const fn type_name(&self) -> Option<&'static str> {
        match self.sym_type() {
            STT_NOTYPE => Some("NOTYPE"),
            STT_OBJECT => Some("OBJECT"),
            STT_FUNC => Some("FUNC"),
            STT_SECTION => Some("SECTION"),
            STT_FILE => Some("FILE"),
            STT_COMMON => Some("COMMON"),
            STT_TLS => Some("TLS"),
            _ => None,
        }
    }

    /// The range of the type.
    #[must_use]
    pub const fn type_class(&self) -> SymbolClass {
        match self.sym_type() {
            STT_NOTYPE..=STT_TLS => SymbolClass::Standard,
            t => class_of(t),
        }
    }

    /// The gABI name of the visibility (0 to 3).
    #[must_use]
    pub const fn visibility_name(&self) -> &'static str {
        match self.visibility() {
            0 => "DEFAULT",
            1 => "INTERNAL",
            2 => "HIDDEN",
            _ => "PROTECTED",
        }
    }

    /// What `st_shndx` means; `XIndex` is not resolved here (see [`SymbolTable::section_of`]).
    #[must_use]
    pub const fn shndx_kind(&self) -> ShndxKind {
        ShndxKind::of(self.shndx)
    }

    /// Whether every field is zero: the reserved symbol 0 (E18).
    #[must_use]
    pub const fn is_null(&self) -> bool {
        self.name == 0
            && self.value == 0
            && self.size == 0
            && self.info == 0
            && self.other == 0
            && self.shndx == 0
    }
}

fn trunc(entry: &[u8]) -> Error {
    Error::Truncated {
        need: entry.len() as u64 + 1,
        have: entry.len() as u64,
    }
}

/// The sections of one type, in table order, with their indices; read lazily.
#[derive(Debug, Clone)]
pub struct SectionsOfType<'a> {
    shs: SectionHeaders<'a>,
    sh_type: u32,
    next: u64,
}

impl Iterator for SectionsOfType<'_> {
    type Item = (u64, SectionHeader);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let i = self.next;
            let sh = self.shs.get(i)?;
            self.next = i.saturating_add(1);
            if sh.sh_type == self.sh_type {
                return Some((i, sh));
            }
        }
    }
}

/// A symbol table section: its entries, read lazily, and the sections it names through `sh_link` (E13).
#[derive(Debug, Clone)]
pub struct SymbolTable<'a> {
    section: u64,
    header: SectionHeader,
    bytes: &'a [u8],
    class: Class,
    data: Data,
    strtab: Result<&'a [u8], Error>,
    /// `terminated_len` of the string table, found at the first name lookup and kept.
    strtab_end: OnceLock<usize>,
    max_name_len: u64,
    shndx: Result<Option<(u64, &'a [u8])>, Error>,
}

impl<'a> SymbolTable<'a> {
    /// The section index of the table.
    #[must_use]
    pub const fn section(&self) -> u64 {
        self.section
    }

    /// The table's section header.
    #[must_use]
    pub const fn header(&self) -> &SectionHeader {
        &self.header
    }

    /// The entry size the crate uses: the structure size of the class (16 or 24, derived), whatever `sh_entsize` says.
    #[must_use]
    pub const fn entry_size(&self) -> u64 {
        match self.class {
            Class::Elf32 => SYM32 as u64,
            Class::Elf64 => SYM64 as u64,
        }
    }

    /// Number of whole entries: `sh_size / entry size` rounded down (E9, E18).
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.bytes.len() as u64 / self.entry_size()
    }

    /// Whether the table has no whole entry.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes after the last whole entry, which are never read.
    #[must_use]
    pub const fn tail_len(&self) -> u64 {
        self.bytes.len() as u64 % self.entry_size()
    }

    /// Symbol `index`, or `None` past the last whole entry.
    #[must_use]
    pub fn get(&self, index: u64) -> Option<Symbol> {
        if index >= self.len() {
            return None;
        }
        let size = self.entry_size();
        let start = usize::try_from(index.checked_mul(size)?).ok()?;
        let end = start.checked_add(usize::try_from(size).ok()?)?;
        Symbol::read(self.bytes.get(start..end)?, self.class, self.data).ok()
    }

    /// All whole entries in order.
    pub fn iter(&self) -> impl Iterator<Item = Symbol> + '_ {
        (0..self.len()).map_while(|i| self.get(i))
    }

    /// The name of `sym`, through the string table `sh_link` names (E13, E17). `st_name` 0 is no name and needs no
    /// table.
    ///
    /// # Errors
    ///
    /// [`Error::MissingSection`] when `sh_link` names no section, [`Error::NotStringTable`] when it is not a
    /// `SHT_STRTAB`, [`Error::OutOfBounds`] for its bytes, and [`Error::BadStringIndex`], [`Error::Unterminated`] or
    /// [`Error::NameTooLong`].
    pub fn name(&self, sym: &Symbol) -> Result<Option<&'a [u8]>, Error> {
        if sym.name == 0 {
            return Ok(None);
        }
        let table = self.strtab.clone()?;
        let end = *self.strtab_end.get_or_init(|| terminated_len(table));
        lookup(table, end, u64::from(sym.name), self.max_name_len).map(Some)
    }

    /// The section `sym`, the entry at `index`, is defined in. The escape `SHN_XINDEX` reads the matching word of the
    /// `SHT_SYMTAB_SHNDX` section linked to this table (E19); every other value is classified as it stands.
    ///
    /// # Errors
    ///
    /// For an escape only: [`Error::MissingSection`] when no extended section is linked, [`Error::OutOfBounds`] for its
    /// bytes, [`Error::Truncated`] when it has no word for `index`.
    pub fn section_of(&self, index: u64, sym: &Symbol) -> Result<ShndxKind, Error> {
        if sym.shndx != SHN_XINDEX {
            return Ok(sym.shndx_kind());
        }
        let (_, words) = self.shndx.clone()?.ok_or(Error::MissingSection {
            what: "SHT_SYMTAB_SHNDX",
        })?;
        let off = index
            .checked_mul(4)
            .and_then(|o| usize::try_from(o).ok())
            .ok_or(Error::Truncated {
                need: u64::MAX,
                have: words.len() as u64,
            })?;
        Rd {
            b: words,
            data: self.data,
        }
        .u32(off)
        .map(ShndxKind::Index)
    }

    /// The rules of E9, E13, E18 and E19 this table does not follow. Per-entry rules report the first offender only,
    /// so the result is a handful of values whatever the file holds.
    #[must_use]
    pub fn violations(&self) -> Vec<Violation> {
        self.violations_scanning(self.len())
    }

    /// [`SymbolTable::violations`], with the per-entry rules applied to the first `entries` symbols only.
    fn violations_scanning(&self, entries: u64) -> Vec<Violation> {
        let section = self.section;
        let mut v = Vec::new();
        let expected = self.entry_size();
        if self.header.entsize != expected {
            v.push(Violation::SymbolEntsize {
                section,
                got: self.header.entsize,
                expected,
            });
        }
        if self.tail_len() != 0 {
            v.push(Violation::SymbolPartialTail {
                section,
                tail: self.tail_len(),
            });
        }
        if self.get(0).is_some_and(|s| !s.is_null()) {
            v.push(Violation::SymbolFirstNotNull { section });
        }
        let count = self.len();
        let info = u64::from(self.header.info);
        if info == 0 && count != 0 {
            v.push(Violation::SymbolInfoZero { section });
        }
        if info > count {
            v.push(Violation::SymbolInfoBeyondTable {
                section,
                info: self.header.info,
            });
        }
        let (mut local_late, mut nonlocal_early) = (false, false);
        let words = self.shndx.as_ref().ok().and_then(Option::as_ref);
        let mut word_bad = false;
        let scanned = (0..count.min(entries)).map_while(|i| self.get(i));
        for (i, s) in (0u64..).zip(scanned) {
            if i != 0 {
                if i >= info && s.bind() == STB_LOCAL && !local_late {
                    local_late = true;
                    v.push(Violation::LocalAfterFirstNonLocal { section, index: i });
                }
                if i < info && s.bind() != STB_LOCAL && !nonlocal_early {
                    nonlocal_early = true;
                    v.push(Violation::NonLocalBeforeInfo { section, index: i });
                }
            }
            if let (Some((sx, w)), false) = (words, word_bad) {
                let r = Rd {
                    b: w,
                    data: self.data,
                };
                let word = r.u32(usize::try_from(i).unwrap_or(usize::MAX).saturating_mul(4));
                if s.shndx != SHN_XINDEX && word.is_ok_and(|w| w != 0) {
                    word_bad = true;
                    v.push(Violation::ShndxWordNotZero {
                        section: *sx,
                        index: i,
                    });
                }
            }
        }
        if let Some((sx, w)) = words {
            let want = count.saturating_mul(4);
            if w.len() as u64 != want {
                v.push(Violation::ShndxSizeMismatch {
                    section: *sx,
                    got: w.len() as u64,
                    expected: want,
                });
            }
        }
        v
    }
}

impl<'a> Elf<'a> {
    /// The sections of type `sh_type`, found by type and never by name (E10, E16), in table order.
    ///
    /// # Errors
    ///
    /// The errors of [`Elf::section_headers`].
    pub fn sections_of_type(&self, sh_type: u32) -> Result<SectionsOfType<'a>, Error> {
        Ok(SectionsOfType {
            shs: self.section_headers()?,
            sh_type,
            next: 0,
        })
    }

    /// The symbol table in section `index`, which must be `SHT_SYMTAB` or `SHT_DYNSYM`. The linked string table and
    /// extended section-index section are located now, but their problems are reported when a name or an escape is
    /// asked for, not here.
    ///
    /// # Errors
    ///
    /// The errors of [`Elf::section_headers`], [`Error::IndexOutOfRange`], [`Error::NotSymbolTable`] and
    /// [`Error::OutOfBounds`] for the table's bytes.
    pub fn symbol_table(&self, index: u64) -> Result<SymbolTable<'a>, Error> {
        let shs = self.section_headers()?;
        let header = shs.get(index).ok_or(Error::IndexOutOfRange {
            what: "symbol table",
            index,
            count: shs.len(),
        })?;
        if header.sh_type != SHT_SYMTAB && header.sh_type != SHT_DYNSYM {
            return Err(Error::NotSymbolTable {
                sh_type: header.sh_type,
            });
        }
        let links = self.shndx_links.get_or_init(|| {
            let mut m = BTreeMap::new();
            for (i, sh) in (0u64..).zip(shs.iter()) {
                if sh.sh_type == SHT_SYMTAB_SHNDX {
                    m.entry(sh.link).or_insert(i);
                }
            }
            m
        });
        let shndx = u32::try_from(index)
            .ok()
            .and_then(|l| links.get(&l))
            .and_then(|&i| shs.get(i).map(|sh| (i, sh)));
        self.table_from(index, header, shndx)
    }

    /// [`Elf::symbol_table`] once the header is read and the `SHT_SYMTAB_SHNDX` section linked to it is found.
    fn table_from(
        &self,
        index: u64,
        header: SectionHeader,
        shndx: Option<(u64, SectionHeader)>,
    ) -> Result<SymbolTable<'a>, Error> {
        let bytes = self.section_bytes(&header)?;
        let strtab = match self.linked_section(&header) {
            Some(link) => self.string_table_bytes(u64::from(link)),
            None => Err(Error::MissingSection {
                what: "symbol string table",
            }),
        };
        let shndx = match shndx {
            Some((i, sh)) => self.section_bytes(&sh).map(|b| Some((i, b))),
            None => Ok(None),
        };
        Ok(SymbolTable {
            section: index,
            header,
            bytes,
            class: self.header.ident.class,
            data: self.header.ident.data,
            strtab,
            strtab_end: OnceLock::new(),
            max_name_len: self.limits.max_name_len,
            shndx,
        })
    }

    /// The first `SHT_SYMTAB` section as a symbol table, if any (E10). Further ones are reachable through
    /// [`Elf::sections_of_type`].
    ///
    /// # Errors
    ///
    /// As [`Elf::symbol_table`].
    pub fn symtab(&self) -> Result<Option<SymbolTable<'a>>, Error> {
        self.first_table(SHT_SYMTAB)
    }

    /// The first `SHT_DYNSYM` section as a symbol table, if any (E10).
    ///
    /// # Errors
    ///
    /// As [`Elf::symbol_table`].
    pub fn dynsym(&self) -> Result<Option<SymbolTable<'a>>, Error> {
        self.first_table(SHT_DYNSYM)
    }

    fn first_table(&self, sh_type: u32) -> Result<Option<SymbolTable<'a>>, Error> {
        match self.sections_of_type(sh_type)?.next() {
            Some((i, _)) => self.symbol_table(i).map(Some),
            None => Ok(None),
        }
    }

    /// The violations of every `SHT_SYMTAB` and `SHT_DYNSYM` section that can be read. The per-entry rules read at most
    /// `Limits::max_scanned_symbols` entries over all the tables together; passing that is reported
    /// ([`Violation::SymbolScanLimit`]).
    #[must_use]
    pub fn symbol_violations(&self) -> Vec<Violation> {
        let mut v = Vec::new();
        let Ok(shs) = self.section_headers() else {
            return v;
        };
        // The first `SHT_SYMTAB_SHNDX` section naming each table, gathered once rather than searched per table.
        let mut shndx = BTreeMap::new();
        for (i, sh) in (0u64..).zip(shs.iter()) {
            if sh.sh_type == SHT_SYMTAB_SHNDX {
                shndx.entry(u64::from(sh.link)).or_insert((i, sh));
            }
        }
        let cap = self.limits.max_scanned_symbols;
        let (mut left, mut reported) = (cap, false);
        for ty in [SHT_SYMTAB, SHT_DYNSYM] {
            for (i, sh) in (0u64..).zip(shs.iter()) {
                if sh.sh_type != ty {
                    continue;
                }
                let Ok(t) = self.table_from(i, sh, shndx.get(&i).copied()) else {
                    continue;
                };
                v.extend(t.violations_scanning(left));
                if t.len() > left && !reported {
                    reported = true;
                    v.push(Violation::SymbolScanLimit { section: i, cap });
                }
                left = left.saturating_sub(t.len());
            }
        }
        v
    }
}
