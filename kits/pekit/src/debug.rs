//! The debug directory of an image (data directory 6): an array of 28-byte
//! `IMAGE_DEBUG_DIRECTORY` entries (P25). Only the directory is read here. What an entry points at
//! (a `CodeView` record, a hash, FPO data) is the caller's to interpret: [`DebugEntry::data`] hands
//! out the borrowed bytes and nothing more.

use crate::bytes;
use crate::error::{Error, Result};

/// Size of one debug directory entry in bytes (P25).
pub const DEBUG_ENTRY_SIZE: u64 = 28;
const ENTRY_LEN: usize = 28;

/// Index of the debug directory among the data directories. Derived from the page's row order,
/// like the certificate table's index (P13), not printed by the page (P25).
pub const DEBUG_DIRECTORY_INDEX: usize = 6;

/// `IMAGE_DEBUG_TYPE_UNKNOWN`: ignored by all tools (P26).
pub const IMAGE_DEBUG_TYPE_UNKNOWN: u32 = 0;
/// `IMAGE_DEBUG_TYPE_COFF`: COFF line numbers, symbol table and string table (P26).
pub const IMAGE_DEBUG_TYPE_COFF: u32 = 1;
/// `IMAGE_DEBUG_TYPE_CODEVIEW`: Visual C++ debug information (P26).
pub const IMAGE_DEBUG_TYPE_CODEVIEW: u32 = 2;
/// `IMAGE_DEBUG_TYPE_FPO`: frame pointer omission information (P26).
pub const IMAGE_DEBUG_TYPE_FPO: u32 = 3;
/// `IMAGE_DEBUG_TYPE_MISC`: the location of a DBG file (P26).
pub const IMAGE_DEBUG_TYPE_MISC: u32 = 4;
/// `IMAGE_DEBUG_TYPE_EXCEPTION`: a copy of the `.pdata` section (P26).
pub const IMAGE_DEBUG_TYPE_EXCEPTION: u32 = 5;
/// `IMAGE_DEBUG_TYPE_FIXUP`: reserved (P26).
pub const IMAGE_DEBUG_TYPE_FIXUP: u32 = 6;
/// `IMAGE_DEBUG_TYPE_OMAP_TO_SRC`: RVA in the image to RVA in the source image (P26).
pub const IMAGE_DEBUG_TYPE_OMAP_TO_SRC: u32 = 7;
/// `IMAGE_DEBUG_TYPE_OMAP_FROM_SRC`: RVA in the source image to RVA in the image (P26).
pub const IMAGE_DEBUG_TYPE_OMAP_FROM_SRC: u32 = 8;
/// `IMAGE_DEBUG_TYPE_BORLAND`: reserved for Borland (P26).
pub const IMAGE_DEBUG_TYPE_BORLAND: u32 = 9;
/// `IMAGE_DEBUG_TYPE_RESERVED10`: reserved (P26).
pub const IMAGE_DEBUG_TYPE_RESERVED10: u32 = 10;
/// `IMAGE_DEBUG_TYPE_CLSID`: reserved (P26).
pub const IMAGE_DEBUG_TYPE_CLSID: u32 = 11;
/// `IMAGE_DEBUG_TYPE_REPRO`: the image was built to be deterministic (P26).
pub const IMAGE_DEBUG_TYPE_REPRO: u32 = 16;
/// Type 17, which the page lists as "Undefined": debug information embedded in the file at
/// `PointerToRawData` (P26). The page gives it no constant name.
pub const DEBUG_TYPE_EMBEDDED_17: u32 = 17;
/// Type 19, which the page lists as "Undefined": a crypto hash of the content of the symbol file
/// used to build the image (P26). The page gives it no constant name.
pub const DEBUG_TYPE_SYMBOL_HASH_19: u32 = 19;
/// `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`: extended DLL characteristics bits (P26).
pub const IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS: u32 = 20;

/// One `IMAGE_DEBUG_DIRECTORY` entry (P25). Fields are the raw values from the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DebugEntry {
    /// Offset 0. Reserved, "must be zero" (P25); kept raw, not enforced.
    pub characteristics: u32,
    /// Offset 4: when the debug data was created (raw `u32`; hash-derived in a reproducible build).
    pub time_date_stamp: u32,
    /// Offset 8: major version of the debug data format.
    pub major_version: u16,
    /// Offset 10: minor version of the debug data format.
    pub minor_version: u16,
    /// Offset 12: the format of the debug information; see the `IMAGE_DEBUG_TYPE_*` constants.
    pub kind: u32,
    /// Offset 16: size of the debug data, not including the directory itself.
    pub size_of_data: u32,
    /// Offset 20: address of the data when loaded, relative to the image base; may be zero when the
    /// data is not mapped (P25).
    pub address_of_raw_data: u32,
    /// Offset 24: file pointer to the data.
    pub pointer_to_raw_data: u32,
}

impl DebugEntry {
    /// The documented name of `kind`, or `None` for a value the page does not define (P26).
    #[must_use]
    pub fn kind_name(&self) -> Option<&'static str> {
        Some(match self.kind {
            IMAGE_DEBUG_TYPE_UNKNOWN => "UNKNOWN",
            IMAGE_DEBUG_TYPE_COFF => "COFF",
            IMAGE_DEBUG_TYPE_CODEVIEW => "CODEVIEW",
            IMAGE_DEBUG_TYPE_FPO => "FPO",
            IMAGE_DEBUG_TYPE_MISC => "MISC",
            IMAGE_DEBUG_TYPE_EXCEPTION => "EXCEPTION",
            IMAGE_DEBUG_TYPE_FIXUP => "FIXUP",
            IMAGE_DEBUG_TYPE_OMAP_TO_SRC => "OMAP_TO_SRC",
            IMAGE_DEBUG_TYPE_OMAP_FROM_SRC => "OMAP_FROM_SRC",
            IMAGE_DEBUG_TYPE_BORLAND => "BORLAND",
            IMAGE_DEBUG_TYPE_RESERVED10 => "RESERVED10",
            IMAGE_DEBUG_TYPE_CLSID => "CLSID",
            IMAGE_DEBUG_TYPE_REPRO => "REPRO",
            DEBUG_TYPE_EMBEDDED_17 => "EMBEDDED",
            DEBUG_TYPE_SYMBOL_HASH_19 => "SYMBOL_HASH",
            IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS => "EX_DLLCHARACTERISTICS",
            _ => return None,
        })
    }

    /// The entry's data as a borrowed slice of `file`, located by `PointerToRawData` and
    /// `SizeOfData`. `None` when that range leaves the buffer; an entry with `SizeOfData` zero
    /// gives an empty slice when its pointer is inside (or at the end of) the buffer.
    #[must_use]
    pub fn data<'a>(&self, file: &'a [u8]) -> Option<&'a [u8]> {
        bytes::slice(
            file,
            u64::from(self.pointer_to_raw_data),
            u64::from(self.size_of_data),
        )
        .ok()
    }
}

/// The debug directory: a borrowed run of 28-byte entries, already checked to lie inside the
/// buffer and under the entry cap. Entries are read on demand; nothing is copied or allocated.
#[derive(Debug, Clone, Copy)]
pub struct DebugDirectory<'a> {
    raw: &'a [u8],
}

impl<'a> DebugDirectory<'a> {
    /// Read the directory from `size` bytes at file offset `offset` of `buf`.
    ///
    /// A `size` that is not a multiple of 28 leaves a partial last entry, which is ignored (the
    /// count is `size / 28`, rounded down). The count is checked against
    /// `max_entries` before the table is touched.
    ///
    /// # Errors
    /// [`Error::Limit`] when the count exceeds `max_entries`; [`Error::Truncated`] when the range
    /// leaves `buf`.
    pub fn parse(buf: &'a [u8], offset: u64, size: u32, max_entries: u32) -> Result<Self> {
        let count = u64::from(size) / DEBUG_ENTRY_SIZE;
        if count > u64::from(max_entries) {
            return Err(Error::Limit("debug directory entries above the cap"));
        }
        let raw = bytes::slice(buf, offset, count * DEBUG_ENTRY_SIZE)?;
        Ok(Self { raw })
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.raw.len() / ENTRY_LEN
    }

    /// True when there are no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    /// Entry `i`, or `None` beyond [`DebugDirectory::len`].
    #[must_use]
    pub fn get(&self, i: usize) -> Option<DebugEntry> {
        let at = u64::try_from(i).ok()?.checked_mul(DEBUG_ENTRY_SIZE)?;
        let r = |o: u64| bytes::u32_at(self.raw, at + o).ok();
        let h = |o: u64| bytes::u16_at(self.raw, at + o).ok();
        Some(DebugEntry {
            characteristics: r(0)?,
            time_date_stamp: r(4)?,
            major_version: h(8)?,
            minor_version: h(10)?,
            kind: r(12)?,
            size_of_data: r(16)?,
            address_of_raw_data: r(20)?,
            pointer_to_raw_data: r(24)?,
        })
    }

    /// The entries in file order.
    pub fn iter(&self) -> impl Iterator<Item = DebugEntry> + '_ {
        (0..self.len()).filter_map(|i| self.get(i))
    }
}
