//! Caps on hostile input. Defaults are generous; a caller may lower them.

/// Caps applied before any count or length from the file is trusted.
///
/// `max_sections` defaults to 96, the loader limit the PE format page states (P4); the other
/// defaults are this crate's choice (owner decision D6 in `ROADMAP.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Most section headers accepted (`coff.sections-cap`).
    pub max_sections: u16,
    /// Most certificate table entries walked (`cert.walk`).
    pub max_certificate_entries: u32,
    /// Largest certificate table, in bytes, accepted (`cert.walk`).
    pub max_certificate_table: u32,
    /// Largest chunk, in bytes, passed to a digest function (`digest.stream`).
    pub digest_chunk: usize,
    /// Most debug directory entries accepted (`debug.entries`).
    pub max_debug_entries: u32,
}

impl Limits {
    /// The default for [`Limits::max_sections`].
    pub const DEFAULT_MAX_SECTIONS: u16 = 96;
    /// The default for [`Limits::max_certificate_entries`].
    pub const DEFAULT_MAX_CERTIFICATE_ENTRIES: u32 = 4096;
    /// The default for [`Limits::max_certificate_table`] (64 MiB).
    pub const DEFAULT_MAX_CERTIFICATE_TABLE: u32 = 64 * 1024 * 1024;
    /// The default for [`Limits::digest_chunk`].
    pub const DEFAULT_DIGEST_CHUNK: usize = 64 * 1024;
    /// The default for [`Limits::max_debug_entries`]. Real images carry a handful; this is the
    /// crate's choice.
    pub const DEFAULT_MAX_DEBUG_ENTRIES: u32 = 64;
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_sections: Self::DEFAULT_MAX_SECTIONS,
            max_certificate_entries: Self::DEFAULT_MAX_CERTIFICATE_ENTRIES,
            max_certificate_table: Self::DEFAULT_MAX_CERTIFICATE_TABLE,
            digest_chunk: Self::DEFAULT_DIGEST_CHUNK,
            max_debug_entries: Self::DEFAULT_MAX_DEBUG_ENTRIES,
        }
    }
}
