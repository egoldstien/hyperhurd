//! The one error type.

use core::fmt;

/// Everything that can go wrong. No variant carries input bytes, so an error never leaks content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A read went past the end of the source.
    Truncated,
    /// The source holds the bytes but could not deliver them.
    Source,
    /// The sector at the named logical sector number is not a volume descriptor (no `CD001`).
    NotIso9660 {
        /// Logical sector number.
        sector: u32,
    },
    /// The volume descriptor set has no primary volume descriptor.
    NoPrimary,
    /// The volume descriptor set did not end in a terminator within the descriptor cap.
    NoTerminator,
    /// A descriptor field has a value the text does not allow.
    BadDescriptor(&'static str),
    /// The two halves of a both-byte-order field disagree (8.2.4, 8.3.4).
    BothByteOrder(&'static str),
    /// The logical block size is not 512, 1 024 or 2 048.
    BadBlockSize(u32),
    /// A directory record is malformed.
    BadRecord(&'static str),
    /// A system use entry, or a chain of them, is malformed.
    BadSystemUse(&'static str),
    /// An extent lies outside the volume space the descriptor declares.
    OutOfVolume,
    /// A length exceeds the cap the caller or the crate set.
    TooLarge,
    /// The path names nothing on the volume.
    NotFound,
    /// A path component other than the last is not a directory.
    NotADirectory,
    /// A file operation was asked of a directory.
    IsADirectory,
    /// The path has a `.` or `..` component.
    InvalidPath,
    /// The file section is recorded in interleaved mode (not built yet).
    Interleaved,
    /// A date and time field has a byte or a value the tables do not allow (Table 5, Table 9).
    BadDateTime(&'static str),
    /// An identifier field holds a byte outside the character set the text names for it (8.4.1).
    BadCharacter {
        /// Offset of the first such byte in the field.
        position: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("read past the end of the source"),
            Self::Source => f.write_str("the byte source failed"),
            Self::NotIso9660 { sector } => write!(f, "sector {sector} is not a volume descriptor"),
            Self::NoPrimary => f.write_str("no primary volume descriptor"),
            Self::NoTerminator => f.write_str("no volume descriptor set terminator"),
            Self::BadDescriptor(w) => write!(f, "bad volume descriptor: {w}"),
            Self::BothByteOrder(w) => write!(f, "both-byte-order halves disagree: {w}"),
            Self::BadBlockSize(n) => write!(f, "unsupported logical block size {n}"),
            Self::BadRecord(w) => write!(f, "bad directory record: {w}"),
            Self::BadSystemUse(w) => write!(f, "bad system use entry: {w}"),
            Self::OutOfVolume => f.write_str("extent outside the volume space"),
            Self::TooLarge => f.write_str("length over the cap"),
            Self::NotFound => f.write_str("no such file or directory"),
            Self::NotADirectory => f.write_str("not a directory"),
            Self::IsADirectory => f.write_str("is a directory"),
            Self::InvalidPath => f.write_str("invalid path"),
            Self::Interleaved => f.write_str("interleaved file section"),
            Self::BadDateTime(w) => write!(f, "bad date and time: {w}"),
            Self::BadCharacter { position } => {
                write!(f, "character outside the allowed set at byte {position}")
            }
        }
    }
}

impl core::error::Error for Error {}
