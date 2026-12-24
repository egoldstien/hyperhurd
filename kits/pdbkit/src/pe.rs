//! What a PE image says about its symbols: the `TimeDateStamp` and `SizeOfImage` that name the image, and the `CodeView`
//! `RSDS` record that names its PDB. Headers and the debug directory are read by `pekit`.
//!
//! **Unconfirmed**: the `RSDS` layout used here (the four bytes `RSDS`, a 16-byte GUID, a 4-byte little-endian age, a
//! NUL-terminated path; `symsrvkit` `docs/protocol.md` row 25) has no source `primarysource` serves. The same holds for the padding
//! and case of the id made by [`pe_id`] (row 8) and for the PDB id text (rows 6 and 7).
//!
//! Refusals beyond those of `pekit`, this crate's choice: an image with no sections; a `CodeView` entry whose data
//! overlaps another entry's data; two `RSDS` records that disagree; a debug directory the headers give a non-zero size
//! but `pekit` finds nothing to read in (its address maps to no file bytes, or the size is under one entry). The PE page
//! allows a directory in no section, so this also refuses such an image, rather than report that it names no PDB.

use core::fmt;

use pekit::debug::{
    DEBUG_DIRECTORY_INDEX, DebugDirectory, DebugEntry, IMAGE_DEBUG_TYPE_CODEVIEW,
    IMAGE_DEBUG_TYPE_REPRO,
};
use pekit::{Image, Limits};

use crate::key::{FileName, KeyError, SymbolId};
use crate::pdb::pdb_id;

/// The longest PDB path accepted, in bytes, not counting the NUL. This crate's choice.
pub const MAX_PDB_PATH: usize = 4096;

const RSDS: &[u8; 4] = b"RSDS";

/// Why an image was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeError {
    /// `pekit` refused the headers, the sections or the debug directory.
    Image(pekit::Error),
    /// The image has no sections.
    NoSections,
    /// The debug data breaks a rule (the string names it).
    Debug(&'static str),
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Image(e) => write!(f, "not a readable PE image: {e}"),
            Self::NoSections => f.write_str("image has no sections"),
            Self::Debug(why) => write!(f, "bad debug data: {why}"),
        }
    }
}

impl std::error::Error for PeError {}

impl From<pekit::Error> for PeError {
    fn from(e: pekit::Error) -> Self {
        Self::Image(e)
    }
}

/// The `CodeView` record that binds an image to its PDB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rsds<'a> {
    /// The 16 GUID bytes as stored.
    pub guid: [u8; 16],
    /// The age.
    pub age: u32,
    /// The PDB path as the linker wrote it, without the NUL. Its encoding is not assumed, and it is untrusted text.
    pub path: &'a [u8],
}

impl Rsds<'_> {
    /// The id of the PDB this record names.
    ///
    /// # Errors
    ///
    /// As [`pdb_id`].
    pub fn pdb_id(&self) -> Result<SymbolId, KeyError> {
        pdb_id(self.guid, self.age)
    }

    /// The last component of the path, split at `\` and `/`, as a validated name.
    ///
    /// # Errors
    ///
    /// [`KeyError::FileName`] when it is not a usable file name.
    pub fn pdb_file_name(&self) -> Result<FileName, KeyError> {
        let last = self
            .path
            .rsplit(|&b| b == b'\\' || b == b'/')
            .next()
            .unwrap_or_default();
        FileName::new(core::str::from_utf8(last).map_err(|_| KeyError::FileName)?)
    }
}

/// What an image says about its symbols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeInfo<'a> {
    /// The COFF file header's `TimeDateStamp`, as stored.
    pub time_date_stamp: u32,
    /// The optional header's `SizeOfImage`.
    pub size_of_image: u32,
    /// The debug directory has a reproducibility entry, so the stamp is a hash and not a time.
    pub reproducible: bool,
    /// The `RSDS` record, when the image has one. Other `CodeView` formats are passed over.
    pub codeview: Option<Rsds<'a>>,
}

impl PeInfo<'_> {
    /// The id of the image itself.
    ///
    /// # Errors
    ///
    /// As [`pe_id`].
    pub fn id(&self) -> Result<SymbolId, KeyError> {
        pe_id(self.time_date_stamp, self.size_of_image)
    }
}

/// The id text of an image: the stamp as 8 hex digits, then the size unpadded. Padding and case are unconfirmed.
///
/// # Errors
///
/// None in practice: the text is always 9 to 16 hex digits, which [`SymbolId::new`] accepts.
pub fn pe_id(time_date_stamp: u32, size_of_image: u32) -> Result<SymbolId, KeyError> {
    SymbolId::new(&format!("{time_date_stamp:08X}{size_of_image:X}"))
}

/// The COFF machine and the debug directory of an image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugSummary {
    /// The COFF file header's `Machine`.
    pub machine: u16,
    /// `(type, size of data)` of each debug directory entry.
    pub entries: Vec<(u32, u32)>,
}

/// Reads the machine and the debug directory entries of the image in `file`.
///
/// # Errors
///
/// [`PeError`] when `pekit` refuses the image or the directory.
pub fn debug_summary(file: &[u8]) -> Result<DebugSummary, PeError> {
    let image = Image::parse(file, &Limits::default())?;
    let entries = debug_directory(&image)?.map_or_else(Vec::new, |d| {
        d.iter().map(|e| (e.kind, e.size_of_data)).collect()
    });
    Ok(DebugSummary {
        machine: image.headers().machine(),
        entries,
    })
}

/// Reads the symbol identity of the image in `file`.
///
/// # Errors
///
/// [`PeError`] when the image or its debug data is refused. An image with no debug directory is not an error.
pub fn read(file: &[u8]) -> Result<PeInfo<'_>, PeError> {
    let image = Image::parse(file, &Limits::default())?;
    if image.sections().is_empty() {
        return Err(PeError::NoSections);
    }
    let headers = image.headers();
    let mut info = PeInfo {
        time_date_stamp: headers.time_date_stamp(),
        size_of_image: headers.size_of_image(),
        reproducible: false,
        codeview: None,
    };
    let Some(directory) = debug_directory(&image)? else {
        return Ok(info);
    };
    for (index, entry) in directory.iter().enumerate() {
        if entry.kind == IMAGE_DEBUG_TYPE_REPRO {
            info.reproducible = true;
        }
        if entry.kind != IMAGE_DEBUG_TYPE_CODEVIEW {
            continue;
        }
        let data = entry
            .data(file)
            .ok_or(PeError::Debug("CodeView data outside the file"))?;
        // The directory is capped, so comparing every pair is cheap.
        if directory
            .iter()
            .enumerate()
            .any(|(other, o)| other != index && overlaps(&entry, &o))
        {
            return Err(PeError::Debug("CodeView data overlaps another entry"));
        }
        if let Some(record) = parse_rsds(data)? {
            if info.codeview.is_some_and(|first| first != record) {
                return Err(PeError::Debug("RSDS records disagree"));
            }
            info.codeview = Some(record);
        }
    }
    Ok(info)
}

/// `Ok(None)` only when the image declares no debug directory.
fn debug_directory<'a>(image: &Image<'a>) -> Result<Option<DebugDirectory<'a>>, PeError> {
    let directory = image.debug_directory()?;
    let declared = image
        .headers()
        .directory(DEBUG_DIRECTORY_INDEX)
        .is_some_and(|d| d.size != 0);
    if declared && directory.is_none() {
        return Err(PeError::Debug("debug directory cannot be read"));
    }
    Ok(directory)
}

fn overlaps(a: &DebugEntry, b: &DebugEntry) -> bool {
    let range = |e: &DebugEntry| {
        let start = u64::from(e.pointer_to_raw_data);
        (start, start + u64::from(e.size_of_data))
    };
    let ((a_start, a_end), (b_start, b_end)) = (range(a), range(b));
    a.size_of_data != 0 && b.size_of_data != 0 && a_start < b_end && b_start < a_end
}

/// `Ok(None)` for data that is not an `RSDS` record.
fn parse_rsds(data: &[u8]) -> Result<Option<Rsds<'_>>, PeError> {
    let Some(body) = data.strip_prefix(RSDS) else {
        return Ok(None);
    };
    let short = PeError::Debug("RSDS record too short");
    let (guid, rest) = body.split_first_chunk::<16>().ok_or(short)?;
    let (age, tail) = rest.split_first_chunk::<4>().ok_or(short)?;
    let end = tail
        .iter()
        .take(MAX_PDB_PATH + 1)
        .position(|&b| b == 0)
        .ok_or(PeError::Debug("PDB path unterminated or too long"))?;
    Ok(Some(Rsds {
        guid: *guid,
        age: u32::from_le_bytes(*age),
        path: &tail[..end],
    }))
}
