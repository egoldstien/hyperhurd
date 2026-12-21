//! Errors (bytes that cannot be read) and violations (rules the gABI states about well-formed files, reported and never
//! refused: `AGENTS.md` invariant 6).

use core::fmt;

/// Bytes that cannot be read as the structure asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The first four bytes are not the ELF magic.
    NotElf,
    /// The buffer ends before a fixed-size structure does.
    Truncated {
        /// Bytes the structure needs.
        need: u64,
        /// Bytes the buffer has.
        have: u64,
    },
    /// `EI_CLASS` is neither 1 nor 2; the byte is kept.
    BadClass(u8),
    /// `EI_DATA` is neither 1 nor 2; the byte is kept.
    BadData(u8),
    /// A table's entry size is smaller than the structure it must hold (read only when the table is read).
    EntrySize {
        /// Which table.
        what: &'static str,
        /// The size the file gives.
        got: u64,
        /// The smallest size that holds the structure.
        need: u64,
    },
    /// An offset plus a length leaves the buffer, or the arithmetic overflows.
    OutOfBounds {
        /// What was being located.
        what: &'static str,
        /// The offset the file gives.
        offset: u64,
        /// The length, as far as it could be computed.
        len: u64,
        /// The buffer length.
        file_len: u64,
    },
    /// A count is above the cap in [`crate::Limits`].
    TooMany {
        /// What is counted.
        what: &'static str,
        /// The count the file gives.
        count: u64,
        /// The cap.
        cap: u64,
    },
    /// A string-table index is not inside the table.
    BadStringIndex {
        /// The index.
        index: u64,
        /// The table size in bytes.
        size: u64,
    },
    /// A string or path has no terminating NUL inside its bytes.
    Unterminated {
        /// What was being read.
        what: &'static str,
    },
    /// A section's size is not what its type requires.
    BadSize {
        /// What was being read.
        what: &'static str,
        /// The size in the file.
        size: u64,
        /// The size must be a multiple of this (and at least this).
        multiple: u64,
    },
    /// A section index is not below the section count.
    IndexOutOfRange {
        /// What the index names.
        what: &'static str,
        /// The index.
        index: u64,
        /// The number of sections.
        count: u64,
    },
    /// A string lookup was asked of a section that is not `SHT_STRTAB` (E10, E17); the type is kept.
    NotStringTable {
        /// The section's `sh_type`.
        sh_type: u32,
    },
    /// A symbol table was asked of a section that is neither `SHT_SYMTAB` nor `SHT_DYNSYM` (E10); the type is kept.
    NotSymbolTable {
        /// The section's `sh_type`.
        sh_type: u32,
    },
    /// A section the lookup needs is not there: no `sh_link` string table, or no `SHT_SYMTAB_SHNDX` for an escape.
    MissingSection {
        /// What was needed.
        what: &'static str,
    },
    /// A dynamic table entry the lookup needs is absent (for example `DT_STRTAB`).
    MissingTag {
        /// The tag, as `DT_STRTAB`.
        what: &'static str,
    },
    /// A virtual address range lies in no `PT_LOAD` segment's file-backed bytes, or its arithmetic overflows (E25).
    NotMapped {
        /// What was being located.
        what: &'static str,
        /// The virtual address.
        addr: u64,
        /// The length in bytes.
        len: u64,
    },
    /// A string-table name is longer than `Limits::max_name_len`.
    NameTooLong {
        /// The index of the name in its table.
        index: u64,
        /// The cap, in bytes without the NUL.
        cap: u64,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotElf => write!(f, "not an ELF file (bad magic)"),
            Self::Truncated { need, have } => {
                write!(f, "truncated: need {need} bytes, have {have}")
            }
            Self::BadClass(b) => write!(f, "invalid EI_CLASS {b}"),
            Self::BadData(b) => write!(f, "invalid EI_DATA {b}"),
            Self::EntrySize { what, got, need } => {
                write!(
                    f,
                    "{what} entry size {got} is smaller than the {need} bytes of the structure"
                )
            }
            Self::OutOfBounds {
                what,
                offset,
                len,
                file_len,
            } => {
                write!(
                    f,
                    "{what} at offset {offset} length {len} leaves the {file_len}-byte buffer"
                )
            }
            Self::TooMany { what, count, cap } => {
                write!(f, "{count} {what} is above the cap {cap}")
            }
            Self::BadStringIndex { index, size } => {
                write!(
                    f,
                    "string index {index} is not inside the {size}-byte table"
                )
            }
            Self::Unterminated { what } => write!(f, "{what} has no terminating NUL"),
            Self::BadSize {
                what,
                size,
                multiple,
            } => {
                write!(
                    f,
                    "{what} size {size} is not a multiple of {multiple} (and at least that)"
                )
            }
            Self::IndexOutOfRange { what, index, count } => {
                write!(
                    f,
                    "{what} index {index} is not below the section count {count}"
                )
            }
            Self::NotStringTable { sh_type } => {
                write!(f, "section of type {sh_type} is not a string table")
            }
            Self::NotSymbolTable { sh_type } => {
                write!(f, "section of type {sh_type} is not a symbol table")
            }
            Self::MissingSection { what } => write!(f, "no {what} section"),
            Self::MissingTag { what } => write!(f, "the dynamic table has no {what}"),
            Self::NotMapped { what, addr, len } => {
                write!(
                    f,
                    "{what} at virtual address {addr:#x} length {len} is in no load segment"
                )
            }
            Self::NameTooLong { index, cap } => {
                write!(
                    f,
                    "name at string index {index} is longer than the cap {cap}"
                )
            }
        }
    }
}

impl core::error::Error for Error {}

/// A rule the gABI states about well-formed files that this file does not follow. Never an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Violation {
    /// `EI_VERSION` is not 1 (E7).
    IdentVersion(u8),
    /// The padding bytes of `e_ident` (index 9 to 15) are not all zero (E7).
    IdentPadNonZero,
    /// `e_ehsize` is not the size of the ELF header of the file's class (E2).
    EhSize {
        /// The value in the file.
        got: u16,
        /// The header size for the class.
        expected: u16,
    },
    /// The section count escape (`e_shnum` 0) holds a count below 0xff00 (E6).
    SmallEscapedSectionCount(u64),
    /// A `PT_LOAD` segment has `p_filesz` above `p_memsz` (E22).
    FileSizeAboveMemSize {
        /// Program header index.
        index: u64,
    },
    /// A `PT_LOAD` segment has a lower `p_vaddr` than the `PT_LOAD` before it (E22).
    LoadNotAscending {
        /// Program header index.
        index: u64,
    },
    /// A second `PT_INTERP` (E22).
    InterpRepeated {
        /// Program header index.
        index: u64,
    },
    /// A `PT_INTERP` after a `PT_LOAD` (E22).
    InterpAfterLoad {
        /// Program header index.
        index: u64,
    },
    /// A second `PT_PHDR` (E22).
    PhdrRepeated {
        /// Program header index.
        index: u64,
    },
    /// A `PT_PHDR` after a `PT_LOAD` (E22).
    PhdrAfterLoad {
        /// Program header index.
        index: u64,
    },
    /// `p_align` is not 0, 1 or a power of two (E22).
    BadAlign {
        /// Program header index.
        index: u64,
    },
    /// A `PT_LOAD` segment whose `p_vaddr` and `p_offset` are not congruent modulo `p_align` (E22).
    AlignNotCongruent {
        /// Program header index.
        index: u64,
    },
    /// Section header 0 has a non-zero `sh_type` or `sh_info` (E12).
    Index0NotNull,
    /// A section's `sh_link`, which its type says is a section index, is not below the section count (E13).
    LinkOutOfRange {
        /// The section.
        section: u64,
        /// The `sh_link` value.
        link: u32,
    },
    /// A section's `sh_info`, which its type or `SHF_INFO_LINK` says is a section index, is not below the count (E13).
    InfoOutOfRange {
        /// The section.
        section: u64,
        /// The `sh_info` value.
        info: u32,
    },
    /// Two sections' file bytes overlap (E9).
    SectionOverlap {
        /// The section that reaches furthest so far.
        a: u64,
        /// The later-starting section that overlaps it.
        b: u64,
    },
    /// A section's file bytes overlap the ELF header or a header table (E9).
    SectionOverlapsHeader {
        /// The section.
        section: u64,
        /// `"ELF header"`, `"program header table"` or `"section header table"`.
        what: &'static str,
    },
    /// A `SHT_REL` or `SHT_RELA` section whose `sh_entsize` is not the size of its entry structure (E2, E21).
    RelocationEntrySize {
        /// The section.
        section: u64,
        /// The `sh_entsize` in the file.
        got: u64,
        /// The structure size for the class and type.
        expected: u64,
    },
    /// A `SHT_REL` or `SHT_RELA` section whose `sh_size` is not a whole number of entries; the trailing bytes are
    /// never listed (E2, E21).
    RelocationSizeNotMultiple {
        /// The section.
        section: u64,
        /// The `sh_size` in the file.
        size: u64,
        /// The structure size for the class and type.
        expected: u64,
    },
    /// A string table's first byte is not NUL (E17); an empty table is exempt.
    StringTableFirstByte {
        /// The section.
        section: u64,
    },
    /// A string table's last byte is not NUL (E17); an empty table is exempt.
    StringTableLastByte {
        /// The section.
        section: u64,
    },
    /// A symbol table's `sh_entsize` is 0 or is not the structure size; the structure size is used (E9, E18).
    SymbolEntsize {
        /// The section.
        section: u64,
        /// `sh_entsize` in the file.
        got: u64,
        /// The structure size of the class (16 or 24, derived, E2).
        expected: u64,
    },
    /// A symbol table's size is not a multiple of the entry size; `tail` bytes are left over and not read (E9, E18).
    SymbolPartialTail {
        /// The section.
        section: u64,
        /// The bytes after the last whole entry.
        tail: u64,
    },
    /// Symbol 0 is not the all-zero undefined symbol (E18).
    SymbolFirstNotNull {
        /// The section.
        section: u64,
    },
    /// `sh_info` of a symbol table is above the symbol count (E13).
    SymbolInfoBeyondTable {
        /// The section.
        section: u64,
        /// `sh_info` in the file.
        info: u32,
    },
    /// A `STB_LOCAL` symbol at or after the index `sh_info` names as the first non-local (E13, E18). The first one only.
    LocalAfterFirstNonLocal {
        /// The section.
        section: u64,
        /// The symbol index.
        index: u64,
    },
    /// A non-local symbol before the index `sh_info` names as the first non-local (E13, E18). The first one only.
    NonLocalBeforeInfo {
        /// The section.
        section: u64,
        /// The symbol index.
        index: u64,
    },
    /// An extended section-index word is not 0 for a symbol whose `st_shndx` is not the escape (E19). The first only.
    ShndxWordNotZero {
        /// The `SHT_SYMTAB_SHNDX` section.
        section: u64,
        /// The symbol index.
        index: u64,
    },
    /// An extended section-index section does not hold one word per symbol of its table (E19).
    ShndxSizeMismatch {
        /// The `SHT_SYMTAB_SHNDX` section.
        section: u64,
        /// Its size in bytes.
        got: u64,
        /// Four bytes per symbol of the linked table.
        expected: u64,
    },
    /// The dynamic array ends with the bytes, without a `DT_NULL` (E25).
    DynamicNotTerminated,
    /// The dynamic array's bytes end inside an entry (the size is not a multiple of the entry size).
    DynamicTrailingBytes {
        /// Bytes after the last whole entry.
        extra: u64,
    },
    /// The program header table cannot be located, so no program header rule was checked;
    /// [`crate::Elf::program_headers`] gives the reason.
    ProgramHeaderTableUnreadable,
    /// The section header table cannot be located, so no section rule was checked; [`crate::Elf::section_headers`]
    /// gives the reason.
    SectionHeaderTableUnreadable,
    /// The section header table reads but the section-name table's index does not (`e_shstrndx`, or its escape, E6).
    SectionNameTableUnreadable,
    /// The file bytes of a section of non-zero size cannot be read, so nothing inside it was checked (E9).
    SectionUnreadable {
        /// The section.
        section: u64,
    },
    /// The file bytes of a used (not `PT_NULL`) segment with a non-zero `p_filesz` cannot be read (E22).
    SegmentUnreadable {
        /// Program header index.
        index: u64,
    },
    /// The dynamic array has more entries than `Limits::max_dynamic_entries`, so it was not walked.
    DynamicAboveCap {
        /// The cap.
        cap: u64,
    },
    /// `e_shstrndx` names a section that is not `SHT_STRTAB`; names are still read from it (E17).
    SectionNameTableNotStringTable {
        /// The section.
        section: u64,
        /// Its `sh_type`.
        sh_type: u32,
    },
    /// A symbol table with at least one entry has `sh_info` 0, although symbol 0 is local and `sh_info` is the index of
    /// the first non-local symbol (E13, E18).
    SymbolInfoZero {
        /// The section.
        section: u64,
    },
    /// Not a rule of the gABI: the symbol entries of all tables together passed `Limits::max_scanned_symbols`, so the
    /// per-entry rules were not checked from some entry of this table on, nor for the tables after it. Reported once.
    SymbolScanLimit {
        /// The first table not wholly scanned.
        section: u64,
        /// The cap.
        cap: u64,
    },
    /// A `SHT_DYNAMIC` section whose `sh_link` is not a `SHT_STRTAB` section: 0, or a section of another type (E13, Figure 4-14).
    DynamicLinkNotStringTable {
        /// The section.
        section: u64,
        /// Its `sh_link`.
        link: u32,
    },
    /// A `PT_INTERP` segment with `p_filesz` 0 holds no path name (E22).
    EmptyInterpSegment {
        /// Program header index.
        index: u64,
    },
    /// A `PT_DYNAMIC` segment with `p_filesz` 0 holds no dynamic array (E22, E25).
    EmptyDynamicSegment {
        /// Program header index.
        index: u64,
    },
}
