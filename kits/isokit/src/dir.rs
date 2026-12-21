//! Directory records (ECMA-119 10.1).

use alloc::vec::Vec;

use crate::volume::{both16, both32};
use crate::{DateTime, Error};

/// The file flags byte of a directory record (10.1.7, Table 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileFlags(pub u8);

impl FileFlags {
    /// Bit 0: the existence of the file need not be made known to the user.
    #[must_use]
    pub const fn is_hidden(self) -> bool {
        self.0 & 0x01 != 0
    }

    /// Bit 1: the record identifies a directory.
    #[must_use]
    pub const fn is_directory(self) -> bool {
        self.0 & 0x02 != 0
    }

    /// Bit 2: the file is an associated file.
    #[must_use]
    pub const fn is_associated(self) -> bool {
        self.0 & 0x04 != 0
    }

    /// Bit 7: this is not the final directory record for the file.
    #[must_use]
    pub const fn is_multi_extent(self) -> bool {
        self.0 & 0x80 != 0
    }
}

/// A later file section of a file recorded in more than one (7.5.1), in the order of its records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSection {
    /// Logical block number of the first block of the extent.
    pub extent: u32,
    /// Extended attribute record length in blocks.
    pub extended_attribute_len: u8,
    /// Data length of this section in bytes.
    pub data_len: u32,
    /// File unit size, nonzero only if interleaved.
    pub file_unit_size: u8,
    /// Interleave gap size, nonzero only if interleaved.
    pub interleave_gap: u8,
    /// Volume sequence number.
    pub volume_sequence_number: u16,
}

/// One file or directory: its directory record, or for a file in several sections its records joined by
/// [`Iso::read_dir`](crate::Iso::read_dir). The fields describe the first record, except `system_use`, which
/// is the last record's (SUSP 4), and `further_sections`. `identifier` is the raw file identifier: for a directory the bytes of its name,
/// or the single byte 0x00 (itself) or 0x01 (parent); for a file `NAME.EXT;1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirRecord {
    /// Length of the whole record, `LEN_DR` (BP 1).
    pub len: u8,
    /// Extended attribute record length in blocks (BP 2).
    pub extended_attribute_len: u8,
    /// Logical block number of the first block of the extent (BP 3 to 10).
    pub extent: u32,
    /// Data length of the first file section in bytes, without any extended attribute record (BP 11 to 18).
    /// [`size`](Self::size) is the length of the whole file.
    pub data_len: u32,
    /// Recording date and time, seven raw bytes (BP 19 to 25).
    pub recorded: [u8; 7],
    /// File flags (BP 26).
    pub flags: FileFlags,
    /// File unit size, nonzero only if interleaved (BP 27).
    pub file_unit_size: u8,
    /// Interleave gap size, nonzero only if interleaved (BP 28).
    pub interleave_gap: u8,
    /// Volume sequence number (BP 29 to 32).
    pub volume_sequence_number: u16,
    /// The file identifier (BP 34 to 33 + `LEN_FI`).
    pub identifier: Vec<u8>,
    /// The system use field, which includes a trailing padding byte if the record needed one.
    pub system_use: Vec<u8>,
    /// The file sections after the first; empty for almost every file.
    pub further_sections: Vec<FileSection>,
}

impl DirRecord {
    /// Parse the record that starts at `buf[0]`. `buf` ends at the end of the logical sector (a record
    /// must end in the sector it begins in, 7.8.1.2). Returns the record and its length.
    pub(crate) fn parse(buf: &[u8]) -> Result<(Self, usize), Error> {
        let len = usize::from(*buf.first().ok_or(Error::BadRecord("empty"))?);
        if len < 34 {
            return Err(Error::BadRecord("shorter than 34 bytes"));
        }
        if len > buf.len() {
            return Err(Error::BadRecord("runs past its logical sector"));
        }
        let fi = usize::from(buf[32]);
        if fi == 0 {
            return Err(Error::BadRecord("empty file identifier"));
        }
        // 10.1.13: a padding byte follows the identifier when LEN_FI is even.
        let su_start = 33 + fi + usize::from(fi % 2 == 0);
        if su_start > len {
            return Err(Error::BadRecord("identifier runs past the record"));
        }
        let mut recorded = [0u8; 7];
        recorded.copy_from_slice(&buf[18..25]);
        let record = Self {
            #[allow(clippy::cast_possible_truncation)] // len <= 255 because it came from a byte
            len: len as u8,
            extended_attribute_len: buf[1],
            extent: both32(&buf[2..10], "extent location")?,
            data_len: both32(&buf[10..18], "data length")?,
            recorded,
            flags: FileFlags(buf[25]),
            file_unit_size: buf[26],
            interleave_gap: buf[27],
            volume_sequence_number: both16(&buf[28..32], "volume sequence number")?,
            identifier: buf[33..33 + fi].to_vec(),
            system_use: buf[su_start..len].to_vec(),
            further_sections: Vec::new(),
        };
        Ok((record, len))
    }

    /// The length of the file in bytes: the sum of its sections (7.5.2).
    #[must_use]
    pub fn size(&self) -> u64 {
        self.further_sections
            .iter()
            .fold(u64::from(self.data_len), |sum, s| {
                sum.saturating_add(u64::from(s.data_len))
            })
    }

    /// Append the next record of a multi-extent file (10.2: same identifier and associated bit).
    pub(crate) fn join(&mut self, next: Self) -> Result<(), Error> {
        if next.identifier != self.identifier
            || next.is_directory()
            || next.flags.is_associated() != self.flags.is_associated()
        {
            return Err(Error::BadRecord("multi-extent file has no final record"));
        }
        self.further_sections.push(FileSection {
            extent: next.extent,
            extended_attribute_len: next.extended_attribute_len,
            data_len: next.data_len,
            file_unit_size: next.file_unit_size,
            interleave_gap: next.interleave_gap,
            volume_sequence_number: next.volume_sequence_number,
        });
        self.system_use = next.system_use;
        Ok(())
    }

    /// The recording date and time decoded from [`recorded`](Self::recorded); `None` when it is not
    /// specified. See [`DateTime::from_recording_bytes`].
    ///
    /// # Errors
    ///
    /// [`Error::BadDateTime`] when the recorded bytes are not a date and time.
    pub fn recording_time(&self) -> Result<Option<DateTime>, Error> {
        DateTime::from_recording_bytes(&self.recorded)
    }

    /// Whether the record identifies a directory.
    #[must_use]
    pub const fn is_directory(&self) -> bool {
        self.flags.is_directory()
    }

    /// The `.` entry: the directory itself (identifier 0x00, 7.8.2.3).
    #[must_use]
    pub fn is_self(&self) -> bool {
        self.identifier == [0x00]
    }

    /// The `..` entry: the parent directory (identifier 0x01, 7.8.2.3).
    #[must_use]
    pub fn is_parent(&self) -> bool {
        self.identifier == [0x01]
    }

    /// Whether any file section is recorded in interleaved mode (10.1.8, 10.1.9).
    #[must_use]
    pub fn is_interleaved(&self) -> bool {
        self.file_unit_size != 0
            || self.interleave_gap != 0
            || self
                .further_sections
                .iter()
                .any(|s| s.file_unit_size != 0 || s.interleave_gap != 0)
    }

    /// Whether `name` names this record, comparing ASCII case-insensitively. A file name matches with
    /// or without its `;version`, and without a trailing `.` when the extension is empty. This is the
    /// plain ISO 9660 name; Rock Ridge names are a separate, unbuilt row.
    #[must_use]
    pub fn matches_name(&self, name: &str) -> bool {
        if self.is_self() || self.is_parent() {
            return false;
        }
        let name = name.as_bytes();
        let id = self.identifier.as_slice();
        if id.eq_ignore_ascii_case(name) {
            return true;
        }
        if self.is_directory() {
            return false;
        }
        let mut stem = id;
        if let Some(i) = id.iter().rposition(|&b| b == b';') {
            let version = &id[i + 1..];
            if !version.is_empty() && version.iter().all(u8::is_ascii_digit) {
                stem = &id[..i];
            }
        }
        if stem.eq_ignore_ascii_case(name) {
            return true;
        }
        stem.strip_suffix(b".")
            .is_some_and(|s| s.eq_ignore_ascii_case(name))
    }
}
