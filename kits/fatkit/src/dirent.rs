//! One 32-byte directory entry (`docs/sources.md` S20, S21, S22, S30), parsed from a byte slice.
//!
//! The parser classifies; it does not walk. The first byte decides End, Free, or an active entry, and an active
//! entry is a long part or a short entry by the attribute test of S30. Reserved fields are carried and never
//! checked (S30).

use crate::Error;
use crate::Kind;
use crate::le;
use crate::lfn::LongEntry;

/// Size of a directory entry in bytes (S20).
pub const ENTRY_SIZE: usize = 32;

/// `ATTR_READ_ONLY` (S20).
pub const ATTR_READ_ONLY: u8 = 0x01;
/// `ATTR_HIDDEN` (S20).
pub const ATTR_HIDDEN: u8 = 0x02;
/// `ATTR_SYSTEM` (S20).
pub const ATTR_SYSTEM: u8 = 0x04;
/// `ATTR_VOLUME_ID` (S20).
pub const ATTR_VOLUME_ID: u8 = 0x08;
/// `ATTR_DIRECTORY` (S20).
pub const ATTR_DIRECTORY: u8 = 0x10;
/// `ATTR_ARCHIVE` (S20).
pub const ATTR_ARCHIVE: u8 = 0x20;
/// `ATTR_LONG_NAME`: read-only, hidden, system and volume id together (S20).
pub const ATTR_LONG_NAME: u8 = ATTR_READ_ONLY | ATTR_HIDDEN | ATTR_SYSTEM | ATTR_VOLUME_ID;
/// `ATTR_LONG_NAME_MASK`: the six defined attribute bits (S24).
pub const ATTR_LONG_NAME_MASK: u8 = ATTR_LONG_NAME | ATTR_DIRECTORY | ATTR_ARCHIVE;

/// First byte of a free entry (S21).
pub const FREE_MARK: u8 = 0xE5;
/// First byte of a free entry after which nothing is allocated (S21).
pub const END_MARK: u8 = 0x00;
/// First byte standing for 0xE5 in a name (S21).
pub const E5_ESCAPE: u8 = 0x05;

/// What a short entry is, by its DIRECTORY and `VOLUME_ID` bits (S30).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShortClass {
    /// Neither bit set.
    File,
    /// Only DIRECTORY set.
    Directory,
    /// Only `VOLUME_ID` set.
    VolumeLabel,
    /// Both set (and the entry is not a long part): invalid (S30).
    Invalid,
}

/// A short (8.3) directory entry at the offsets of S20.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortEntry {
    /// `DIR_Name` as stored, 11 bytes; the checksum of a long name is taken over these (S26).
    pub raw_name: [u8; 11],
    /// `DIR_Name` with a leading 0x05 mapped back to 0xE5 (S21).
    pub name: [u8; 11],
    /// `DIR_Attr`.
    pub attr: u8,
    /// `DIR_NTRes`, reserved: carried, never checked (S30).
    pub nt_res: u8,
    /// `DIR_CrtTimeTenth`, raw; see [`crate::time::decode_tenths`].
    pub crt_time_tenth: u8,
    /// `DIR_CrtTime`, raw word.
    pub crt_time: u16,
    /// `DIR_CrtDate`, raw word.
    pub crt_date: u16,
    /// `DIR_LstAccDate`, raw word (a date only).
    pub acc_date: u16,
    /// `DIR_FstClusHI`.
    pub first_cluster_hi: u16,
    /// `DIR_WrtTime`, raw word.
    pub wrt_time: u16,
    /// `DIR_WrtDate`, raw word.
    pub wrt_date: u16,
    /// `DIR_FstClusLO`.
    pub first_cluster_lo: u16,
    /// `DIR_FileSize`, raw; see [`Self::size_bytes`].
    pub size: u32,
}

impl ShortEntry {
    /// Whether `READ_ONLY` is set.
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.attr & ATTR_READ_ONLY != 0
    }

    /// Whether HIDDEN is set.
    #[must_use]
    pub const fn is_hidden(&self) -> bool {
        self.attr & ATTR_HIDDEN != 0
    }

    /// Whether SYSTEM is set.
    #[must_use]
    pub const fn is_system(&self) -> bool {
        self.attr & ATTR_SYSTEM != 0
    }

    /// Whether `VOLUME_ID` is set.
    #[must_use]
    pub const fn has_volume_id_bit(&self) -> bool {
        self.attr & ATTR_VOLUME_ID != 0
    }

    /// Whether DIRECTORY is set.
    #[must_use]
    pub const fn has_directory_bit(&self) -> bool {
        self.attr & ATTR_DIRECTORY != 0
    }

    /// Whether ARCHIVE is set.
    #[must_use]
    pub const fn is_archive(&self) -> bool {
        self.attr & ATTR_ARCHIVE != 0
    }

    /// Classify by the DIRECTORY and `VOLUME_ID` bits (S30).
    #[must_use]
    pub const fn class(&self) -> ShortClass {
        match self.attr & (ATTR_DIRECTORY | ATTR_VOLUME_ID) {
            0 => ShortClass::File,
            ATTR_DIRECTORY => ShortClass::Directory,
            ATTR_VOLUME_ID => ShortClass::VolumeLabel,
            _ => ShortClass::Invalid,
        }
    }

    /// Whether this is a volume label (S30: `VOLUME_ID` set, DIRECTORY clear).
    #[must_use]
    pub const fn is_volume_label(&self) -> bool {
        matches!(self.class(), ShortClass::VolumeLabel)
    }

    /// Whether this is a directory (S30: DIRECTORY set, `VOLUME_ID` clear).
    #[must_use]
    pub const fn is_directory(&self) -> bool {
        matches!(self.class(), ShortClass::Directory)
    }

    /// Whether both DIRECTORY and `VOLUME_ID` are set, which S30 calls invalid.
    #[must_use]
    pub const fn is_invalid(&self) -> bool {
        matches!(self.class(), ShortClass::Invalid)
    }

    /// Whether the name is `.` followed by ten spaces (S22).
    #[must_use]
    pub fn is_dot(&self) -> bool {
        is_dot_name(&self.raw_name)
    }

    /// Whether the name is `..` followed by nine spaces (S22).
    #[must_use]
    pub fn is_dotdot(&self) -> bool {
        is_dotdot_name(&self.raw_name)
    }

    /// The first cluster number: `hi << 16 | lo` on FAT32, `lo` alone on FAT12 and FAT16 where the high word
    /// is "always 0" (S20).
    #[must_use]
    pub fn first_cluster(&self, kind: Kind) -> u32 {
        match kind {
            Kind::Fat32 => {
                (u32::from(self.first_cluster_hi) << 16) | u32::from(self.first_cluster_lo)
            }
            Kind::Fat12 | Kind::Fat16 => u32::from(self.first_cluster_lo),
        }
    }

    /// Whether the high cluster word is non-zero on a FAT12 or FAT16 volume. S20 says it is always 0 there;
    /// the word is ignored by [`Self::first_cluster`] and this reports it. Not an error.
    #[must_use]
    pub fn high_word_set_on_fat12_16(&self, kind: Kind) -> bool {
        kind != Kind::Fat32 && self.first_cluster_hi != 0
    }

    /// The file size, or 0 for a directory, whose `DIR_FileSize` is not used (S22).
    #[must_use]
    pub const fn size_bytes(&self) -> u32 {
        if self.has_directory_bit() {
            0
        } else {
            self.size
        }
    }
}

/// Whether an 11-byte on-disk name is the dot entry: `.` and ten spaces (S22).
#[must_use]
pub fn is_dot_name(raw: &[u8; 11]) -> bool {
    raw[0] == b'.' && raw[1..].iter().all(|&b| b == b' ')
}

/// Whether an 11-byte on-disk name is the dotdot entry: `..` and nine spaces (S22).
#[must_use]
pub fn is_dotdot_name(raw: &[u8; 11]) -> bool {
    raw[0] == b'.' && raw[1] == b'.' && raw[2..].iter().all(|&b| b == b' ')
}

/// One parsed directory entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirEntry {
    /// First byte 0x00: free, and no allocated entry follows (S21). A walk stops here.
    End,
    /// First byte 0xE5: free (S21). A walk skips it.
    Free,
    /// An active long-name part (S30).
    Long(LongEntry),
    /// An active short entry.
    Short(ShortEntry),
}

impl DirEntry {
    /// Parse the first 32 bytes of `buf`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when `buf` is shorter than [`ENTRY_SIZE`]. Nothing else fails: reserved fields are
    /// never an error (S30).
    pub fn parse(buf: &[u8]) -> Result<Self, Error> {
        let b = buf.get(..ENTRY_SIZE).ok_or(Error::Truncated)?;
        let first = le::u8_at(b, 0)?;
        if first == END_MARK {
            return Ok(Self::End);
        }
        if first == FREE_MARK {
            return Ok(Self::Free);
        }
        let attr = le::u8_at(b, 11)?;
        if attr & ATTR_LONG_NAME_MASK == ATTR_LONG_NAME {
            return Ok(Self::Long(LongEntry::parse(b)?));
        }
        let mut raw_name = [0u8; 11];
        raw_name.copy_from_slice(&b[..11]);
        let mut name = raw_name;
        if name[0] == E5_ESCAPE {
            name[0] = FREE_MARK;
        }
        Ok(Self::Short(ShortEntry {
            raw_name,
            name,
            attr,
            nt_res: le::u8_at(b, 12)?,
            crt_time_tenth: le::u8_at(b, 13)?,
            crt_time: le::u16_at(b, 14)?,
            crt_date: le::u16_at(b, 16)?,
            acc_date: le::u16_at(b, 18)?,
            first_cluster_hi: le::u16_at(b, 20)?,
            wrt_time: le::u16_at(b, 22)?,
            wrt_date: le::u16_at(b, 24)?,
            first_cluster_lo: le::u16_at(b, 26)?,
            size: le::u32_at(b, 28)?,
        }))
    }
}
