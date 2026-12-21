//! Caps on counts taken from a file. The documents state almost no limits, so these are this crate's, lowerable by the
//! caller (`docs/sources.md`, "Hostile-input caps"; `ROADMAP.md` D4).

/// Default cap on section headers (including the escaped count).
pub const MAX_SECTIONS: u64 = 1_048_576;
/// Default cap on program headers; `e_phnum` is 16 bits, so this is also its width.
pub const MAX_PROGRAM_HEADERS: u64 = 65_535;
/// Default cap on dynamic entries walked (used from M3).
pub const MAX_DYNAMIC_ENTRIES: u64 = 65_536;
/// Default cap on notes walked in one section or segment (used from M3).
pub const MAX_NOTES: u64 = 1_048_576;
/// Default cap on the symbol entries [`Elf::symbol_violations`](crate::Elf::symbol_violations) reads across all symbol
/// tables together: any number of section headers may cover the same bytes, so the file size alone does not bound it.
pub const MAX_SCANNED_SYMBOLS: u64 = 16_777_216;
/// Default cap on the length in bytes of one string-table name, without its NUL.
pub const MAX_NAME_LEN: u64 = 65_536;

/// The caps. Build with [`Limits::default`] and lower a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Section headers.
    pub max_sections: u64,
    /// Program headers.
    pub max_program_headers: u64,
    /// Dynamic entries (M3).
    pub max_dynamic_entries: u64,
    /// Notes per walk (M3).
    pub max_notes: u64,
    /// Symbol entries read by one symbol-violations pass, all tables together.
    pub max_scanned_symbols: u64,
    /// Bytes in one name, without its NUL.
    pub max_name_len: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_sections: MAX_SECTIONS,
            max_program_headers: MAX_PROGRAM_HEADERS,
            max_dynamic_entries: MAX_DYNAMIC_ENTRIES,
            max_notes: MAX_NOTES,
            max_scanned_symbols: MAX_SCANNED_SYMBOLS,
            max_name_len: MAX_NAME_LEN,
        }
    }
}
